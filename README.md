# Umbra — build and run

A fail-closed packet tunnel for iOS with two modes: **local only** (no exit, DNS and the kill switch do the work) and **remote exit** (all off-device traffic is encapsulated to a WireGuard exit you can add, switch and delete at runtime). No account, no SDKs, no vendor.

## What you need

- macOS with Xcode 16 or later, and the iOS 17 SDK.
- An Apple ID. **Xcode's free provisioning is enough to build and install directly to your own device**; it writes the profile itself. Whether a given Xcode version offers Network Extensions to a free team is the thing to test first — if it refuses, that is the trigger to pay, not a code change. A paid membership buys duration (365-day profiles, no 3-App-ID cap) instead of 7-day re-signs and a 3-app limit. The app plus its tunnel extension already use two App IDs; a third extension would hit the free cap.
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`).
- For the exit transport: Go 1.24+ and `gomobile` (`go install golang.org/x/mobile/cmd/gomobile@latest`). CI builds the framework; a local Xcode build needs it generated first.

The App Group is `$(UMBRA_APP_GROUP)`, set once in `project.yml` from `$(TeamIdentifierPrefix)group.com.umbra.app.umbra`. An unsigned build expands both prefixes to nothing, and a re-signer rewrites the entitlements with its own team prefix; the app therefore reads the exact grants from its embedded provisioning profile first, then the configured value, the prefix-stripped value and the canonical id.

## Build

```sh
make -C WireGuardGo ios          # builds UmbraTunnel/Frameworks/WireGuardGo.xcframework
xcodegen generate
open Umbra.xcodeproj
```

Then, in Xcode:

1. Select the `Umbra` target, **Signing & Capabilities**, and pick your team.
   Add **Network Extensions** (Packet Tunnel), **App Groups**
   (`group.com.umbra.app.umbra`) and **Keychain Sharing**. Do the same for
   `UmbraTunnel`. Both must use the same team and the same keychain group, or
   the extension falls back to a different key and the split-secret bug returns.
2. Set `DEVELOPMENT_TEAM` in `project.yml` if you would rather not click.
3. Change the bundle identifiers if `com.umbra.app.umbra` is taken on your
   account. If you do, change every place: `project.yml`, both `Info.plist`s,
   both `.entitlements` files, and the constants in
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
5. For a remote exit: run `make exit-key` under `deploy/exit/`, paste the
   **import payload** (the JSON block that contains the private key) into
   **Exit → Add exit**, then select **Remote exit**. The transport handshakes on
   activation and is probed every 15 seconds; three consecutive failures mark
   the exit down and the tunnel holds all traffic. See `docs/EXIT.md`.

## Verify the crypto without a device

`UmbraCore` is platform-independent and its tests run on Linux:

```sh
cd UmbraCore && swift test
```

92 tests, including the RFC 8439 ChaCha20-Poly1305 vectors and the RFC 5869
HKDF vectors, the replay window, the record layer's tamper cases, the leak
scoring rules, and exit-profile validation.

The WireGuard transport has its own end-to-end test: two real `wireguard-go`
devices, two fake TUNs and two UDP binds complete a handshake and carry an IP
packet over loopback.

```sh
cd WireGuardGo && go test ./...
```

## Layout

```
Umbra/                 SwiftUI container: policy, sweep, log, keys, exit
UmbraTunnel/           NEPacketTunnelProvider, userspace stack, DNS sink, WireGuard exit
UmbraCore/             Shared models, record layer, key schedule, scoring, exit profiles
WireGuardGo/           Fake tun.Device + UDP conn.Bind, gomobile surface, dual-device test
deploy/exit/           WireGuard server, DNS forwarder, health endpoint, key minting
docs/                  Architecture, crypto, threat model, exit, roadmap
```

## What is verified, and what is not

Verified in this repo:

- `UmbraCore` builds and all 80 tests pass on Linux with Swift 6.4.3,
  including the RFC 8439 ChaCha20-Poly1305 vectors and the RFC 5869 HKDF
  vectors, the replay window, the record layer's tamper cases, the leak
  scoring rules, and exit-profile validation. Run them with
  `cd UmbraCore && swift test`.
- The WireGuard bridge completes a real handshake and moves an IP packet
  between two `wireguard-go` devices over loopback, using the same fake TUN
  and UDP bind the extension uses. Run it with `cd WireGuardGo && go test ./...`.
- The iOS app and its packet-tunnel extension compile for arm64 against the
  iOS SDK, and the IPA contains a correctly structured `.appex`
  (`NSExtensionPointIdentifier = com.apple.networkextension.packet-tunnel`).
  CI does this on every push.

Not verified in this repo:

- The extension actually being started by the system, and its settings being
  accepted. That needs a signed device build.
- The gomobile framework linking into the extension and running on a device,
  the packet-flow bridge, the 15s handshake probe, throughput and memory under
  load. The Go device itself is tested on Linux; the iOS plumbing is not.
- Real DoH round trips, `getaddrinfo` inside the tunnel, and exit failover on
  a live network.

## Known limits

Read `docs/THREAT-MODEL.md` before trusting this with anything.

- **In local-only mode there is no far end to hide behind.** The tunnel hides traffic from the local segment and controls what leaves, but the destination still sees the carrier or Wi-Fi address. Use `remoteExit` for a different IP.
- **In remoteExit mode the exit operator sees ingress IP ↔ traffic correlation.** It hides your IP from the far end; it does not hide it from the exit. That is the trust you accept when you add a profile. Exit choice is the mitigation; multi-hop is later.
- **Per-app policy has no data source on iOS.** A packet tunnel receives packets, not bundle identifiers. `NEFilterFlow.sourceAppIdentifier` belongs to `NEFilterDataProvider`, which is supervised-only / Screen Time child / managed per-app — not a normal personal iPhone. `sourceAppUniqueIdentifier` and `sourceProcessAuditToken` have the same deployment wall. So every flow is `unknown`, and the product default is **allow unknown**: the kill switch, pinned DNS and plaintext-DNS blocking do the work. Per-app rules remain in the model for a future filter extension but do not gate traffic today. See `docs/IMPLEMENTATION.md`.
- **The packet tunnel needs a paid Apple Developer Program membership.** `NEPacketTunnelProvider` requires `com.apple.developer.networking.networkextension` (`packet-tunnel-provider`) in the provisioning profile, and Apple's capability table does not grant Network Extensions to free accounts. Xcode refuses even to build with a Personal Team. SideStore and AltStore re-sign only with what the profile grants, so no re-signer can add it, and iOS answers `NEVPNErrorDomain` code 5. On a paid account the capability is self-service — no request form, no Apple approval.
  - **What still works on a free account:** a signed configuration profile. `com.apple.dnsSettings.managed` needs no entitlement, no supervision and no membership, and a hand-installed profile applies to cellular as well as Wi-Fi. `make dns-profile` builds one that trusts the home CA and pins DoH to the home resolver; the app links it from Home. That buys filtering and encrypted DNS, not a kill switch.
  - Deprecated from iOS 27 in favour of the declarative `com.apple.configuration.network.dns-settings` form, which needs device management to install. The managed payload still installs by hand on 27.x.
- **DNS in remoteExit is encrypted device→exit, not end-to-end to the resolver.** The exit forwards queries over DoH. End-to-end DoH through the exit needs a userspace TCP stack (gVisor-class); that is phase 2, and the current hop is documented in `docs/EXIT.md`.
