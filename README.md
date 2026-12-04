# Umbra — build and run

A local-only, fail-closed packet tunnel for iOS. No server, no account, no SDKs.

## What you need

- macOS with Xcode 16 or later, and the iOS 17 SDK.
- A **paid** Apple Developer Program membership. A free Personal Team cannot
  provision `com.apple.developer.networking.networkextension`
  (`packet-tunnel-provider`) or App Groups — Apple grants neither to free
  teams, and SideStore/AltStore re-signing cannot add them. On a paid team the
  entitlement is self-serve in the developer portal, so no request to Apple is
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
   Add **Network Extensions** (Packet Tunnel), **App Groups**
   (`group.com.umbra.app.umbra`) and **Keychain Sharing**. Do the same for
   `UmbraTunnel`. Both must use the same team and the same group, or the
   shared keychain and App Group will not line up.
2. Set `DEVELOPMENT_TEAM` in `project.yml` if you would rather not click.
3. Change the bundle identifiers if `com.umbra.app.umbra` is taken on your
   account. If you do, change every place: `project.yml`, both `Info.plist`s,
   both `.entitlements` files, and the two constants in
   `Umbra/Support/TunnelController.swift` and `UmbraTunnel/TunnelConstants.swift`.
4. Build to a **device**. The simulator has no Network Extension and no Secure
   Enclave; the app runs against the mock controller there and says so.

`project.yml` deliberately has no `info:` block: XcodeGen would regenerate and
overwrite the hand-written `Info.plist`s, dropping `NSExtension` and the
`Umbra*` keys. `INFOPLIST_FILE` points at the committed files instead.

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

Verified in this repo:

- `UmbraCore` builds and all 71 tests pass on Linux with Swift 6.4.3,
  including the RFC 8439 ChaCha20-Poly1305 vectors and the RFC 5869 HKDF
  vectors, the replay window, the record layer's tamper cases, and the leak
  scoring rules. Run them with `cd UmbraCore && swift test`.
- The iOS app and its packet-tunnel extension compile for arm64 against the
  iOS 18.5 SDK, and the IPA contains a correctly structured `.appex`
  (`NSExtensionPointIdentifier = com.apple.networkextension.packet-tunnel`).
  CI does this on every push.

Not verified in this repo:

- The extension actually being started by the system, and its settings being
  accepted. That needs a signed device build.
- The DNS sink, packet codec, userspace stack and probes at runtime. They
  compile, but no harness here executes them.
- Real DoH round trips, `getaddrinfo` inside the tunnel, throughput and memory
  under load.

## Known limits

Read `docs/THREAT-MODEL.md` before trusting this with anything. The short
version: a local tunnel hides your traffic from the local network and from
anyone reading the device's storage. It does **not** hide your IP from the far
end, because there is no far end to hide behind. That is the trade you chose
by going serverless.

Two limits are worth stating up front:

- **Per-app policy does not work on iOS.** A packet tunnel receives packets,
  not bundle identifiers. `libproc` is macOS-only and private on iOS, so on a
  device every flow is `unknown` and takes the default posture. The supported
  per-app mechanism is a `NEFilterDataProvider`, which is a different
  extension type. See `docs/IMPLEMENTATION.md`.
- **A free Personal Team cannot run this.** The Network Extension and App
  Group entitlements require a paid team and a signed build from Xcode.
