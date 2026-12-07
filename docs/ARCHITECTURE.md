# Umbra — architecture

## Shape

Three targets, one App Group, no third-party dependencies.

```
Umbra.app                     SwiftUI container. Policy UI, leak sweep, log view.
UmbraTunnel.appex             NEPacketTunnelProvider. The chokepoint.
UmbraCore.framework           Shared: models, record layer, scoring, tokens.
```

The two processes talk over one narrow channel: `sendProviderMessage` with a
`ProviderRequest` and a `ProviderReply`, both defined in `UmbraCore` so neither
side can drift from the other. The channel is a control plane only — no packet
bytes cross it. The app asks for a snapshot, a policy reload, a key rotation, a
log read, or a sweep; the extension answers.

The sweep is dispatched *into* the extension rather than run in the app,
because the app cannot see the route table, the resolver or the key schedule.
The app attaches the two observations only it can make (the manager's
`includeAllNetworks` flag and on-demand state) and the extension merges them
over its own inferred versions.

`UmbraCore` is a local Swift package (`UmbraCore/`) so it can be unit-tested
without a simulator. It has no UIKit, no NetworkExtension and no SwiftUI
dependency outside the `Design` folder, which is `#if canImport(SwiftUI)`.

## Why a packet tunnel and nothing else

Apple's deployment matrix (TN3134) is the constraint:

| Provider | iOS, unsupervised | Verdict |
|---|---|---|
| Packet tunnel | works | **used** |
| DNS proxy | supervised only | not used |
| Content filter | supervised / Screen Time child / managed per-app | not used |
| App proxy | managed only | not used |
| URL filter | works, iOS 26+, but needs a PIR server | not used (no server) |

A DNS proxy provider would be the natural home for DNS work, but it does not
run on a normal phone. So the packet tunnel claims DNS by installing a
resolver on the tunnel interface and by claiming `:53` in the included routes.
That is the documented fallback Apple's own DTS points at.

## Data flow

```
app → socket → utun (tunnel) → extension readPackets
                                    │
                          ┌─────────┴─────────┐
                          │ flow classifier   │  bundle id + host + port
                          └─────────┴─────────┘
                                    │
                    ┌───────────────┼───────────────┐
                 block            allow           tunnel
                    │               │               │
                 drop            forward         forward + seal
                                    │               │
                          ┌─────────┴─────────┐     │
                          │ userspace stack   │◄────┘
                          │ (TCP/UDP reassembly)
                          └─────────┬─────────┘
                                    │
                          extension's own sockets
                                    │
                                 network
```

The userspace stack is the piece that makes a local tunnel work at all: the
extension must terminate TCP itself, because there is no remote peer to do it.
`docs/IMPLEMENTATION.md` covers the stack choice and the reassembly rules.

## Fail-closed rules

The extension is the only thing standing between an app and the network, so
every error path is decided in advance:

1. **Settings not yet applied** → no routes installed → the system holds
   traffic. Never apply settings before the stack is ready.
2. **Stack fails to start** → `cancelTunnelWithError` → on-demand restarts,
   traffic stays held by `includeAllNetworks`.
3. **A flow cannot be classified** → apply `DefaultPosture`. Default is deny.
4. **A DNS query cannot be resolved** → return SERVFAIL, do not fall back to
   the system resolver. A silent fallback is a leak.
5. **Key schedule exhausted** → rotate; if rotation fails, keep serving under
   the old key rather than dropping the tunnel.
6. **Extension killed by the system** → `includeAllNetworks` holds traffic;
   on-demand brings it back.

Rule 4 is the one people get wrong. Falling back to the system resolver when
DoH fails feels helpful and is a leak, because the fallback is plaintext on the
local network.

## Kill switch

Two mechanisms, and only one of them blocks:

- `includeAllNetworks = true` — the system drops anything not in the tunnel.
  This is the block.
- `isOnDemandEnabled` with `onDemandRules` — restarts the tunnel after a drop.
  This is the recovery.

On-demand alone is not a kill switch; there is a window between the drop and
the restart where traffic flows in the clear. Both are set, and the UI says
which one is doing what.

Exceptions are kept minimal on purpose. `excludeLocalNetworks` is **off** by
default (AirDrop and AirPlay break, which is a fair trade for a privacy tool);
`excludeCellularServices`, `excludeAPNs` and `excludeDeviceCommunication` are
on, because blocking them breaks calling and push in ways users read as bugs.

## App Group

`group.<bundle>.umbra`, one container:

```
policy.json          app → extension, plaintext (not secret)
policy.sealed        extension's sealed mirror of the policy
audit.log            sealed records, append-only
root.key             enclave key, shared access group, never exported
leak/last.json       last sweep, sealed
```

The app writes policy; the extension reads it and never writes it back. The
extension writes the log; the app reads it. One writer per file, so no locking
beyond an atomic replace.

The root secret is not a file. It is derived in each process from the enclave
key, so `root.key` above is the keychain item, not a path.

## Remote exit

`remoteExit` is implemented as an additive mode, not a new protocol:

- The packet tunnel keeps its settings and read loop. In remote mode the
  read loop hands each IP packet to an embedded `wireguard-go` device instead
  of the local userspace stack; decrypted packets come back through the same
  `writePackets` path.
- `UmbraTunnel/WireGuardExit.swift` owns one device per active profile. The Go
  side (`WireGuardGo/mobile/tunnel.go`) supplies a fake `tun.Device` and a UDP
  `conn.Bind`; Noise IK, replay protection and rekeying are wireguard-go's,
  not reimplemented.
- Profiles live in `exits.json` in the App Group (public fields only). Client
  private keys are keychain items keyed by profile UUID, in the same access
  group as the root secret. No profile is compiled in.
- Switching is a message to the running provider (`setExit`), which tears down
  the old transport before installing the new one and drops packets throughout.
  A missing handshake after 45 s, or one older than 180 s, marks the exit down
  and the tunnel holds traffic rather than falling back to the carrier.
- The threat model changes: the exit operator becomes a trusted party. That is
  documented in `docs/THREAT-MODEL.md` § 3.I and is why the mode is optional.

See `docs/EXIT.md` for the server, the import payload and the verified packet
path.

## Deliberate omissions

- **No analytics, no crash reporting, no SDKs.** Every SDK is a network
  connection you did not ask for.
- **No account.** Nothing to log in to, nothing to correlate.
- **No iCloud sync.** The log stays on the device it was made on.
- **No MITM of TLS.** Re-encrypting other apps' traffic means shipping a root
  CA and pinning it, which is a large ongoing maintenance surface for a
  personal tool.
- **No packet capture export by default.** A pcap of your week is the most
  sensitive file the app could produce; it is opt-in.
