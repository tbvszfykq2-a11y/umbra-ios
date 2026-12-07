# Umbra — implementation notes

The parts of the build that are hard, and the decisions taken in them. This is
the document a future maintainer reads before changing the stack.

## The provider

`UmbraTunnel/PacketTunnelProvider.swift` is the entry point named by
`NSExtensionPrincipalClass` in the extension's `Info.plist`. It is the only
class the system instantiates.

Its shape is fixed by the fail-closed ordering in `docs/ARCHITECTURE.md`:
policy, settings, `setTunnelNetworkSettings`, stack, read loop. Any throw
before the read loop calls `cancelTunnelWithError`, and because
`includeAllNetworks` is set by the app the system holds traffic while on-demand
restarts the provider.

Two details that are easy to get wrong:

- **Outbound packets are batched per run-loop turn.** One `writePackets` call
  per segment is correct but slow; the flush is scheduled once and drains the
  whole queue.
- **The read loop re-arms itself on the provider's serial queue**, not on the
  `packetFlow` callback queue, so packet order is preserved into the stack.

## The userspace stack

A local tunnel has no remote peer, so the extension must terminate TCP itself.
There is no shortcut: `NEPacketTunnelProvider` hands you raw IP packets and
expects IP packets back.

### What is implemented

- IPv4 and IPv6 header parse and build, no options, no extension headers, no
  fragments. A packet carrying any of those is dropped rather than
  half-understood.
- TCP: full state machine (`CLOSED → SYN_SENT → ESTABLISHED → FIN_WAIT →
  CLOSE_WAIT → LAST_ACK → CLOSED`), sequence and acknowledgement tracking,
  receive window, retransmit with exponential backoff, RST on unreachable and
  on flow-cap exhaustion.
- UDP: relay with a 60-second idle timeout.
- Outbound side over `NWConnection`, one per flow.

### What is deliberately simplified

Stated so nobody assumes more than is there:

1. **No congestion control.** The stack sends at the rate the app offers, capped
   by the in-flight byte limit (128 KiB). On a lossy link this is worse than
   Cubic or BBR. It is correct, not optimal.
2. **No SACK, no window scaling.** The receive window is fixed at 64 KiB, which
   caps throughput on a high-latency path at roughly 64 KiB per RTT.
3. **No path MTU discovery.** MTU is pinned at 1400, which fits a 1500-byte
   path with outer headers and avoids PMTUD black holes on mobile.
4. **No TCP options beyond MSS.** Timestamps and SACK-permitted are not
   negotiated.
5. **No reassembly of IP fragments.** A fragmented datagram is dropped. Rare on
   modern paths, and dropping is the fail-closed choice.

These are the right trade for a personal tool. They are the wrong trade for a
product with a support queue.

### Flow cap

512 concurrent flows. Past that, new SYNs get an immediate RST rather than
every existing flow degrading. A visible failure beats a slow one.

## Flow classification

The packet layer gives you addresses and ports, not bundle identifiers. On
macOS the classifier reads the process table with `libproc`; the iOS SDK does
not ship those APIs, and a packet tunnel has no supported way to learn which
app owns a socket. On iOS, therefore, attribution is unavailable and every
flow takes the default posture. The lookup order is:

1. **The process table** (`proc_pidinfo` / `proc_name`), on macOS only.
2. **A reverse lookup of the destination** against the audit log's recent
   hosts, which is cheap and usually right for a repeat connection.
3. **The default posture**, when neither answers. Default is deny.

The classifier caches decisions in a small LRU keyed by
`(bundleID, host, port)`. A cache miss is not an error; it is a default-posture
decision, and it is logged as such so the user can see what got blocked and
classify it.

## DNS

DNS is claimed inside the tunnel and answered by `DNSSink`:

1. Parse the question from the DNS message.
2. If the name is the canary, answer from the sink table without a network
   round trip. This is what makes the canary check meaningful.
3. If the name is the DoH endpoint's own host, answer from a pinned bootstrap
   table. Without this step the resolver recurses: resolving `dns.quad9.net`
   needs DoH, which needs `dns.quad9.net` resolved. The addresses are Quad9's
   published service addresses, pinned so a poisoned bootstrap cannot redirect
   the resolver.
4. Otherwise POST the message to the DoH endpoint as `application/dns-message`.
5. On any failure, return SERVFAIL.

**Never fall back to the system resolver.** A fallback is plaintext DNS on the
local network, which is exactly the leak the tunnel exists to prevent. The cost
is that a DoH outage looks like a total DNS outage. That is the correct
failure.

**The resolver is never subject to the app policy.** A blocked app still gets
DNS, because the query is answered by the sink on the tunnel's own address, not
by a socket the policy gates. Blocking the resolver would block every name
lookup and therefore everything downstream of one.

## The remote exit

Mode selection happens before `setTunnelNetworkSettings`: the settings for
`remoteExit` claim the same default routes but use a different tunnel address
(from the profile, or `10.66.66.2/32`), a different MTU, and the exit's
resolver instead of the local DNS sink. Claiming the routes before installing
the transport means a failed switch holds packets instead of leaking them.

`applyExit` is the only runtime transition. It stops the old transport (and,
when leaving local mode, the userspace stack) before reading the new profile,
tears down the stack, applies settings, then starts either the stack or the
WireGuard device. From the first line until the new transport is installed the
provider's read loop drops everything.

The transport is `WireGuardGoMobileStart` from the gomobile framework, with a
fake TUN fed by `readPackets` and a callback sink that feeds `writePackets`.
`wireguard-go` owns the handshake, replay window and rekeying. The app-layer
policy does not run in remote mode: the exit sees the flows, and per-app rules
would require attribution the packet tunnel does not have.

Failure is explicit, not a fallback:

- no handshake after three 15 s probes → `down`; every packet is dropped;
- handshake older than 180 s → same;
- no profile selected → the tunnel comes up with no transport and drops;
- `writePacket` throws (MTU or malformed) → the packet is dropped, never sent
  in the clear.

## Fail-closed ordering

The order of operations in `startTunnel` is load-bearing:

```
1. read policy
2. build settings
3. setTunnelNetworkSettings   ← routes now claimed, traffic now held
4. start the stack
5. start the read loop
```

If the stack started before step 3, packets would arrive with nowhere to go. If
step 3 happened before the policy was read, the first flows would be classified
against a stale or empty policy. Both are covered by tests on the pure parts.

On any throw between 1 and 5, `cancelTunnelWithError` is called. Because
`includeAllNetworks` is set, the system holds traffic while on-demand restarts
the provider. The user sees "Reconnecting", not a silent leak.

## Key handling in the extension

The extension reads the root secret from the shared keychain access group on
start and holds it in memory for the process lifetime. It never writes it.

The capture buffer key rotates on 64 MiB or 15 minutes. Rotation is a fresh
HKDF derivation under a new epoch, so a compromised epoch key reveals nothing
about its neighbours.

If rotation fails, the extension keeps serving under the old key rather than
dropping the tunnel. A stale key is a smaller problem than a dead tunnel.

## Logging

`TunnelLog` batches `AuditEntry` values and flushes on a timer or at 64 entries.
Each entry is sealed by `AuditLog` before it touches disk, and the chain link is
computed over the previous record's tag, so a deleted line is detectable.

Hosts only. No paths, no query strings, no bodies. A log with URLs is a log
that leaks your reading list.

## Testing

`UmbraCore` is testable on Linux with no simulator, which is why the crypto,
scoring and models live there. 87 tests, including the RFC 8439 and RFC 5869
vectors and the exit-profile model.

The WireGuard shim has its own tests: two real `wireguard-go` devices exchange
a handshake and an IP packet over loopback, and an env-gated integration test
(`TestLiveExitICMP`) dials a real kernel WireGuard exit and waits for an ICMP
reply through the tunnel.

The extension sources also compile and run on Linux against small framework
shims, which is how the DNS sink, the packet path and the probe set are
exercised without a device. What that does **not** cover is anything the system
does: the provider being started, the settings being accepted, the enclave, and
real DoH round trips. Those need a device: build, arm the tunnel, run the
sweep, read the extension log.

## Known gaps

- No congestion control (above).
- No IPv6 extension headers.
- No fragment reassembly.
- The classifier's reverse lookup is a heuristic, not an attribution.
- No unit tests for the stack's TCP state machine; device testing only.
- QUIC is carried as UDP and therefore not terminated — it passes through, so
  per-flow policy applies at the datagram level, not the stream level.
- No IPv6 exit: `::/0` is claimed so it cannot leak, but the exit has no IPv6
  address, so IPv6 is blackholed until NAT66 exists.
- Exit profiles are add/switch/delete by paste only; no QR scanner yet.
- `wifi.private` and `captive.bypass` are inferred, not measured: the extension
  cannot read the per-network Wi-Fi toggle, and the captive exception is a
  system behaviour. Both are reported as `warn`/`inferred` rather than `pass`.
