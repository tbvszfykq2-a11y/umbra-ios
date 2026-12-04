# Umbra — threat model

Umbra is a local-only privacy tunnel for iPhone. This document says what it
defends against, what it does not, and where the honest gaps are. It is
written to be argued with. If a claim here is wrong, the code is wrong.

Read the "What Umbra cannot do" section before the rest. Most privacy apps
oversell, and the overselling is what gets people hurt.

---

## 1. What Umbra is

A Network Extension packet tunnel that runs entirely on the device. There is
no exit server. Packets come from the system into the extension, the extension
terminates them itself, and the extension's own sockets carry the traffic out
over whatever network the phone is on.

That architecture has one large consequence, stated up front:

> **A local tunnel does not change your IP address.** The far end still sees
> the address your carrier or Wi-Fi gave you. What a local tunnel buys is
> control: which apps may talk, to what, with what metadata, and a sealed
> record of it. It does not buy you a different location.

If you want a different IP, you need a remote exit. Umbra is built so that
adding one later is a protocol change, not a rewrite — see
`docs/ARCHITECTURE.md` § "Adding a remote exit".

## 2. Assets

Ranked by what actually hurts if it goes.

| # | Asset | Why it matters |
|---|---|---|
| 1 | The set of destinations contacted, and when | Browsing history is the highest-signal artefact a phone produces. It reveals health, politics, relationships, finances, location. |
| 2 | Which app contacted which destination | Distinguishes "read the news" from "opened a dating app at 1am". |
| 3 | DNS queries | Readable in the clear on most networks, and they name every domain even when the traffic itself is TLS. |
| 4 | Traffic volume and timing | Reveals sleep, work hours, travel, and correlates across networks. |
| 5 | The device's link-layer identity | A fixed Wi-Fi MAC lets a network recognise the same phone across visits. |
| 6 | Key material | Compromise retroactively opens sealed buffers and logs. |

## 3. Adversaries

### A. Passive network observer — **in scope, well covered**

Someone on the same Wi-Fi, the café router, the hotel AP, a neighbour with a
deauth tool. Sees frames, DNS, SNI, IP headers.

Covered by: DNS moved inside the tunnel and answered over DoH; per-app
default-deny so an app cannot quietly reach out; private Wi-Fi address
enforced; a leak sweep that names the specific hole when one exists.

Not covered: the far end of any connection still sees your IP, and TLS SNI is
still visible to the network unless ECH is in play. Umbra cannot fix ECH from
the tunnel — that is a client-and-server negotiation.

### B. The access network operator (ISP, carrier, campus) — **in scope, partly covered**

Covered by: DNS no longer readable, destination IPs no longer visible to the
local segment, per-app policy, sealed local log.

Not covered: the carrier still sees which IPs you talk to and how much, because
the traffic still leaves through their network. Volume and timing analysis
against a known site is straightforward. This is the single biggest honest gap
and no local-only design closes it.

### C. Someone holding the device — **in scope, partly covered**

Covered by: the audit log is sealed with a key in the Secure Enclave-backed
keychain, so a forensic image of the container yields ciphertext; the log is
chain-linked so deletion is detectable; the capture buffer is sealed.

Not covered: a jailbroken device with the passcode, or a live unlocked phone,
can read the keychain. Umbra does not defend against a kernel-level attacker
on an unlocked device. Nothing user-space does.

### D. Forensic tooling on a seized phone (Cellebrite class) — **partly covered**

Covered by: sealed log, sealed buffer, no plaintext history on disk, no
third-party SDK, no analytics, no account.

Not covered: if the tool can unlock the device and read the keychain, the log
opens. Umbra's answer is to make the log *optional and time-boxed* — a 7-day
retention default means a phone seized after a fortnight holds almost nothing.

### E. A hostile app on the same phone — **in scope, covered**

Covered by: default-deny. An app you have not classified cannot reach the
network at all. An app that is allowed is logged, so a surprise destination is
visible.

Not covered: an app can still fingerprint the device through what it *can*
reach, and a blocked app can tell it is blocked.

### F. A global passive adversary with bulk storage — **partly covered**

The harvest-now-decrypt-later case. Covered for the local artefacts by using
modern AEAD with per-epoch keys. Not covered for the network path, because the
network path is TLS negotiated by other people's apps.

### G. Apple — **out of scope by design, with one caveat**

Umbra uses no Apple service for its own function. No iCloud sync, no account,
no push. The caveat: iOS itself is Apple's, and the tunnel runs inside Apple's
Network Extension sandbox. A malicious OS defeats any app.

### H. A quantum computer — **out of scope for the tunnel, noted**

The local record layer is symmetric (ChaCha20-Poly1305), which Grover halves
but does not break. There is no public-key exchange in the local path to
threaten. When a remote exit is added, the handshake must be hybrid
X-Wing (ML-KEM-768 + X25519), which CryptoKit provides from iOS 26 — see
`docs/CRYPTO.md` § "Post-quantum".

## 4. What Umbra cannot do

Stated plainly, because these are the claims that get oversold.

1. **Change your IP.** No exit server, no new address.
2. **Hide traffic volume or timing from the carrier.** The bytes still cross
   their network.
3. **Defeat a compromised OS.** If iOS is owned, Umbra is owned.
4. **Stop the far end from identifying you.** A logged-in account identifies
   you regardless of tunnel.
5. **Make you anonymous.** Privacy and anonymity are different. Umbra is
   privacy. Anonymity needs a remote exit plus discipline about accounts.
6. **Survive a jailbreak with the passcode.** The keychain is readable.
7. **Encrypt other apps' TLS.** Umbra does not MITM. It moves and gates
   traffic; it does not re-encrypt what is already encrypted end to end.
8. **Work perfectly on a supervised or MDM-managed phone without setup.**
   See § 6.

## 5. Trust boundaries

```
┌──────────────────────────────────────────────────────────┐
│ app process (SwiftUI)                                    │
│   no network access of its own except to the extension   │
└───────────────────────────┬──────────────────────────────┘
                            │ App Group container (policy, sealed log)
┌───────────────────────────┴──────────────────────────────┐
│ packet tunnel extension  ← the plaintext chokepoint      │
│   sees every packet, decides, seals, forwards            │
└───────────────────────────┬──────────────────────────────┘
                            │ extension's own sockets
┌───────────────────────────┴──────────────────────────────┐
│ the network (untrusted)                                  │
└──────────────────────────────────────────────────────────┘
```

The extension is the only component that sees plaintext. It is also the only
component that can leak. Everything in `docs/ARCHITECTURE.md` about fail-closed
behaviour exists because of that.

The app process is treated as untrusted by the extension: it can change policy
but cannot read the capture buffer or the log key.

## 6. Platform constraints that shape the design

These are not opinions, they are Apple's rules, and they are why the design
looks the way it does.

- **A DNS proxy provider (`NEDNSProxyProvider`) only works on supervised
  devices.** Apple's DTS confirmed in March 2026 that this is enforced at
  runtime and that a packet tunnel is the only App Store-viable alternative
  for general devices. So Umbra does not use a DNS proxy provider. It claims
  DNS inside the packet tunnel and installs a DoH resolver on the tunnel.
- **A content filter provider (`NEFilterDataProvider`) is supervised-only, or
  Screen Time child-only, or per-app on managed devices.** Same conclusion:
  the packet tunnel does the gating.
- **A packet tunnel provider works on any device.** It is self-serve to
  entitle — no Apple request form since 2016.
- **App Store guideline 5.4** requires `NEVPNManager`, an organisation
  developer account, a pre-use data declaration, and a no-resale commitment in
  the privacy policy. Umbra meets all four trivially because it collects
  nothing.
- **`includeAllNetworks` is the only real kill switch.** On-demand rules
  restart a tunnel but do not block while it is down. Umbra sets
  `includeAllNetworks` and treats on-demand as the recovery mechanism, not the
  block.

## 7. Residual risk, ranked

| Risk | Likelihood | Impact | Mitigation | Accepted? |
|---|---|---|---|---|
| Carrier sees destination IPs and volume | Certain | Medium | None available locally | Yes, documented |
| Device seized unlocked | Medium | High | Sealed log, 7-day retention | Yes |
| Device seized locked, tool unlocks it | Medium | High | Keychain-backed key | Partly |
| User disables the tunnel and forgets | High | High | On-demand, fail-closed, home-screen state | Yes |
| App update adds a tracker | Medium | Medium | No SDKs; dependency-free build | Yes |
| iOS bug in Network Extension | Low | High | Leak sweep surfaces it | Yes |
| User's own account logins identify them | Certain | Medium | Documented, not solved | Yes |

## 8. What would change this model

- **Adding a remote exit** moves adversary B from "partly covered" to
  "covered" and makes anonymity possible. It also introduces a new trusted
  party, which is why it is optional rather than default.
- **A supervised device** unlocks DNS proxy and content filter providers,
  which would let Umbra gate at the flow layer with app attribution instead of
  inferring it. Better, but not portable.
- **A jailbroken device** inverts several assumptions; the keychain stops
  being a boundary.
