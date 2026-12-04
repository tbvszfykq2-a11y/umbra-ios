# Sources

Every platform claim in `docs/` traces to one of these. Fetched during the
build session on 2026-12-04.

## Network Extension deployment constraints

- **TN3134: Network Extension provider deployment** — the deployment matrix.
  Packet tunnel works on unsupervised iOS; DNS proxy is "supervised devices
  only"; content filter is supervised / Screen Time child / managed per-app;
  app proxy is managed only.
  https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment
- **Apple DTS, March 2026** — confirms the DNS proxy restriction is enforced at
  runtime, that a packet tunnel is the only App Store-viable alternative, and
  points at the DNS settings API and URL filters instead.
  https://developer.apple.com/forums/thread/820849
- **TN3120: Expected use cases for packet tunnel providers** — the "do not use
  a packet tunnel to intercept all DNS" caveat and its alternatives.
  https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers
- **NEDNSProxyProvider** — class reference, supervised-device framing.
  https://developer.apple.com/documentation/networkextension/nednsproxyprovider
- **Network Extension entitlement** — packet tunnel, app proxy, content filter
  and DNS proxy are self-serve since November 2016; only Hotspot Helper and the
  NE app push provider need an Apple request.
  https://newly.app/how-to/network-extension-entitlement

## App Store

- **App Review Guidelines, § 5.4 VPN Apps** — requires `NEVPNManager`, an
  organisation account, a pre-use data declaration, and a no-resale privacy
  policy. Last updated 2026-10-16.
  https://developer.apple.com/app-store/review/guidelines/

## Kill switch behaviour

- **includeAllNetworks vs on-demand** — on-demand restarts a tunnel but does
  not block while it is down; `includeAllNetworks` is the block. Reported
  reconnect-gap leaks without it.
  https://github.com/netbirdio/ios-client/issues/157
  https://digitaldtech.com/blog/vpn-kill-switch-how-it-works/

## Cryptography

- **Quantum-secure cryptography in Apple operating systems** — CryptoKit gains
  ML-KEM-768/1024 and ML-DSA-65/87 from iOS 26; Apple's own position is hybrid,
  not pure PQC. Published 2026-01-28.
  https://support.apple.com/guide/security/quantum-secure-cryptography-apple-devices-secc7c82e533/web
- **HPKE.KEM.XWingMLKEM768X25519** — the hybrid KEM available to developers.
  https://developer.apple.com/documentation/cryptokit/hpke/kem/xwingmlkem768x25519
- **SecureEnclave.P256** — the enclave supports P-256 only, for signing and key
  agreement; it does not hold arbitrary symmetric keys.
  https://developer.apple.com/documentation/cryptokit/secureenclave/p256
- **RFC 8439** — ChaCha20-Poly1305. Test vector § 2.8.2 is in
  `UmbraCore/Tests/UmbraCoreTests/ShimTests.swift`.
- **RFC 5869** — HKDF. Test case 1 is in the same file.
- **FIPS 180-4** — SHA-256. Vectors in the same file.

## iOS 26 / 27 platform notes

- **WWDC25 session 234, Filter and tunnel network traffic with NetworkExtension**
  — relays, VPN, content filters, URL filters; `includeAllNetworks` and the
  exception flags.
  https://developer.apple.com/videos/play/wwdc2025/234
- **DNS proxy declarative configuration** — iOS 27 adds a declarative DNS proxy
  config that does not require supervision, but it is still MDM-delivered.
  https://support.apple.com/guide/deployment/dns-proxy-declarative-configuration-dep670eca99b/web
- **NEDNSOverHTTPSSettings** — DoH resolver settings installable on a tunnel.
  https://developer.apple.com/documentation/networkextension/nednssettings

## Resolver

- **Quad9 service addresses and DoH endpoint** — the pinned bootstrap table in
  `DNSSink` comes from here: 9.9.9.9 / 149.112.112.112 and
  `https://dns.quad9.net/dns-query`. Fetched 2026-12-04.
  https://docs.quad9.net/services

## Prior art consulted

- **Lockdown Privacy** — an on-device, open-source iOS firewall using a local
  packet tunnel with no server, which is the same architectural bet.
  https://lockdownprivacy.com/faq
  https://github.com/confirmedcode/Lockdown-iOS
