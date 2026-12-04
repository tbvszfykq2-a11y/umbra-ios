# Umbra — build and run

A local-only, fail-closed packet tunnel for iOS. No server, no account, no SDKs.

## What you need

- macOS with Xcode 16 or later, and the iOS 17 SDK.
- An Apple Developer account. A free personal team works for a device build;
  the Network Extension entitlement is self-serve, so no request to Apple is
  needed.
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`).
  The project file is generated from `project.yml` so the target layout is
  reviewable as text.

## Build

```sh
xcodegen generate
open Umbra.xcodeproj
```

Then, in Xcode:

1. Select the `Umbra` target, **Signing & Capabilities**, and pick your team.
   Do the same for `UmbraTunnel`. Both must use the same team or the shared
   keychain and App Group will not line up.
2. Set `DEVELOPMENT_TEAM` in `project.yml` if you would rather not click.
3. Change the bundle identifiers if `com.umbra.app.umbra` is taken on your
   account. If you do, change all four places: `project.yml`, both
   `Info.plist`s, both `.entitlements` files, and the two constants in
   `Umbra/Support/TunnelController.swift` and `UmbraTunnel/TunnelConstants.swift`.
4. Build to a **device**. The simulator has no Network Extension and no Secure
   Enclave; the app runs against the mock controller there and says so.

## First run

1. Open the app. It creates the enclave key on first launch.
2. **Install profile** — this writes the VPN configuration.
3. **Arm tunnel** — this sets `includeAllNetworks` and starts the provider.
4. Open **Sweep** and run it. A first sweep on a working build grades A or B.
   Anything worse names the specific hole.

## Verify the crypto without a device

`UmbraCore` is platform-independent and its tests run on Linux:

```sh
cd UmbraCore && swift test
```

71 tests, including the RFC 8439 ChaCha20-Poly1305 vectors and the RFC 5869
HKDF vectors, the replay window, the record layer's tamper cases, and the leak
scoring rules.

## Layout

```
Umbra/                 SwiftUI container: policy, sweep, log, keys
UmbraTunnel/           NEPacketTunnelProvider, userspace stack, DNS sink, probes
UmbraCore/             Shared models, record layer, key schedule, scoring
docs/                  Architecture, crypto, threat model, implementation notes
```

## What is verified, and what is not

Verified here, on Linux, by compiling and running the real extension sources
against framework shims:

- The DNS sink answers the canary from its own table, answers the DoH
  bootstrap name without recursing, and returns SERVFAIL for anything else
  rather than falling back to a plaintext resolver.
- A blocked app's SYN is refused with a correctly addressed RST; a blocked
  UDP datagram is dropped; DNS to the tunnel's own resolver is answered even
  under deny-all.
- All 14 catalogue checks have a probe, and the sweep grades.
- The app-side kill-switch checks pass when armed and fail when disarmed.
- The IPv6 formatter emits RFC 5952 canonical form.
- The sealed log writes a real file, the host name is not readable in it, and
  a relaunch replays the entry rather than starting empty.

Not verified here, because they need a device:

- `NEPacketTunnelProvider` actually being started by the system, and the
  settings being accepted.
- The Secure Enclave ECDH, and the shared keychain access group resolving.
- Real DoH round trips, and `getaddrinfo` inside the tunnel.
- Throughput and memory under load.

## Known limits

Read `docs/THREAT-MODEL.md` before trusting this with anything. The short
version: a local tunnel hides your traffic from the local network and from
anyone reading the device's storage. It does **not** hide your IP from the far
end, because there is no far end to hide behind. That is the trade you chose
by going serverless.
