# Roadmap

Status is what the repository can prove, not what is planned. Anything marked
done has a test or a recorded command in the docs.

## M0 — Local-only tunnel (done)

- Packet tunnel extension, fail-closed default, kill switch.
- In-process userspace stack: DNS sink, TCP/UDP handling, policy per flow.
- Secure Enclave root key, per-epoch key schedule, sealed audit log.
- Leak sweep with graded report.
- 71 tests in `UmbraCore` (now 80 with exit profiles).

## M1 — Attribution and policy (done, with a hard limit)

- Policy store in the App Group, tamper detection, seeded rules.
- `NEFilterDataProvider` is the only source of app identity on iOS. It is not
  part of this build; without it, every flow is `unattributed`.
- Unknown flows default to allow. Per-app policy is enforced only when a
  bundle identifier is known; no data source exists today.

## M2 — Changeable remote exit (done)

- `localOnly` and `remoteExit` modes, one active at a time.
- WireGuard transport embedded via gomobile (`WireGuardGo/`), no hand-rolled
  crypto, no compiled-in profile.
- Exit profiles in the App Group (public fields) plus keychain private keys,
  including the exit-assigned client address so one exit serves many devices.
- Add by paste, switch with confirmation, delete wipes the key.
- Fail behavior: no handshake in 45 s or a stale handshake marks the exit down
  and the tunnel holds all traffic.
- Verified end-to-end against a kernel WireGuard exit: handshake, ICMP, DNS
  over DoH, full-tunnel egress.

## M3 — Distribution and signing (in progress)

- Unsigned IPA built by GitHub Actions on every push to `main`.
- Free Apple ID + Xcode direct-to-device is the primary path; paid membership
  buys duration, not capability.
- Re-signers rewrite the App Group with a team prefix. The resolver tries the
  configured value, the prefix-stripped value and the canonical id; a
  provisioning-profile fallback is the next step for SideStore.
- QR import for exit profiles: payload shape is ready, UI is not.

## M4 — Hardening (not started)

- IPv6 exit support (server address, NAT66, DNS).
- Packet-size/PMTU probing instead of a fixed 1280 MTU.
- Exit health surfaced as a notification when it goes down while backgrounded.
- Reproducible builds and a signed release manifest.
