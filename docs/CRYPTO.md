# Umbra — cryptography

Scope note first: **Umbra is a local tunnel.** There is no remote peer, so
there is no key exchange in the network path. The cryptography here protects
*local artefacts* — the capture buffer, the audit log, the policy store — and
enforces key hygiene. It does not encrypt traffic on the wire; the apps' own
TLS does that.

Anyone claiming a local-only VPN "encrypts your traffic with military-grade
crypto" is describing something real but narrower than it sounds. This
document is the narrow version.

## What is protected, and from whom

| Artefact | Threat | Mechanism |
|---|---|---|
| Capture buffer | Extension killed, container imaged | ChaCha20-Poly1305, key in Secure Enclave-backed keychain |
| Audit log | Forensic copy of the container | Same, plus a hash chain so deletion is detectable |
| Policy store | Tampering by another app | Sealed, key in the shared access group |
| Root secret | Extraction from disk | `kSecAttrTokenIDSecureEnclave` where available |

## Primitives

| Use | Algorithm | Why this one |
|---|---|---|
| AEAD | ChaCha20-Poly1305 (RFC 8439) | Constant-time in software without a lookup table. No GHASH carry structure. Fast on the ARM cores the extension runs on. |
| KDF | HKDF-SHA256 (RFC 5869) | Standard, extract-then-expand, distinct `info` per purpose. |
| Hash | SHA-256 (FIPS 180-4) | Chain links, fingerprints. |
| Random | `SecRandomCopyBytes` / `SystemRandomNumberGenerator` | CSPRNG, never `arc4random` for key material. |
| Key storage | Keychain, `kSecAttrTokenIDSecureEnclave` | Key never leaves the SEP. |

AES-256-GCM would also be correct. ChaCha20-Poly1305 is chosen because the
failure mode of a bad AES implementation is cache-timing, and the failure mode
of a bad ChaCha implementation is a wrong answer that a test vector catches.
The RFC 8439 vectors are in `UmbraCore/Tests/UmbraCoreTests/ShimTests.swift`
and they run on every build.

## Key hierarchy

```
Secure Enclave P-256 key (non-exportable, shared access group)
   │  ECDH with its own public half, X9.63 SHA-256
   ▼
root secret (256-bit, in memory only)
   │
   ├── HKDF(info="umbra/v1/capture",    salt=epoch) → capture key
   ├── HKDF(info="umbra/v1/audit",      salt=epoch) → log key
   ├── HKDF(info="umbra/v1/leakreport", salt=epoch) → report key
   └── HKDF(info="umbra/v1/policy",     salt=epoch) → policy key
```

One root, four purposes, unlimited epochs. A compromise of one purpose key
does not touch another, and a compromise of one epoch does not touch another
epoch, because the epoch is in the salt.

The root secret is never random bytes sitting in a file. It is the ECDH output
of an enclave key with its own public half, so the private half never leaves
the Secure Enclave and a container image yields nothing usable. Both processes
derive the same secret independently through `RootSecretStore`; neither ever
writes it anywhere. Losing the enclave key means losing the log — which is the
correct trade, because a recoverable log is a recoverable-by-attacker log.

The key is created `AfterFirstUnlockThisDeviceOnly`, not `WhenUnlocked`: the
extension has to derive it while the phone is locked in a pocket, which is
exactly when a tunnel matters most.

## Nonce discipline

96-bit nonce, structured:

```
epoch (4 bytes, big-endian) || counter (8 bytes, big-endian)
```

- The counter is per-key and strictly increasing. It starts at 0 for each
  epoch, and the epoch is part of the nonce, so two epochs can never collide
  even at the same counter value.
- The counter is advanced only after a successful seal, so a failed seal does
  not burn a nonce.
- At `2^64 - 1` the layer throws `counterExhausted` rather than wrapping.
  `KeySchedule` rotates long before that: 64 MiB or 15 minutes, whichever
  comes first, for the capture buffer.

The tests pin all of this: `testCountersAreStrictlyIncreasingAndDistinct`,
`testDifferentEpochsProduceDifferentNoncesForSameCounter`,
`testCounterExhaustionThrowsRatherThanWrapping`.

## Record format

```
magic "UB" (2) │ version (1) │ epoch (4) │ counter (8) │ length (2) │ ciphertext │ tag (16)
└──────────────────── AAD, authenticated ────────────────────┘
```

The whole 17-byte header is the AAD. That means epoch, counter and length are
all authenticated: a truncated record, a reordered record, or a record with a
flipped length byte fails to open. `testTamperedLengthFails`,
`testTamperedHeaderCounterFails` and `testTruncatedRecordFails` cover it.

Plaintext is capped at 16 KiB so one record fits one tunnel read and the
2-byte length field cannot overflow.

## Replay window

A strict "next counter only" rule breaks on the first lost record. A sliding
window of 512 accepts reordering and rejects replays.

Order of checks matters and is deliberate:

1. Structural (magic, version, length, total size) — cheap, no crypto.
2. Tag verification.
3. Replay window.

The window is advanced **after** the tag verifies. Advancing on an
unauthenticated counter would let an attacker poison the window with a forged
record.

A jump larger than the window is accepted and the window slides, because that
is what a rekey or a stream restart looks like from the receiver's side.

## What is deliberately absent

- **No RSA.** Nothing here needs it.
- **No ECDH in the local path.** There is no peer. When a remote exit is
  added, the handshake is hybrid X-Wing (ML-KEM-768 + X25519) via CryptoKit
  `HPKE`, available from iOS 26. Hybrid, not pure PQC, so a break in either
  half does not break the whole.
- **No custom cipher.** Every primitive is a standard, and the shim used for
  Linux tests is checked against the RFC vectors rather than trusted.
- **No compression before encryption.** CRIME/BREACH-class attacks are not
  worth the complexity for a local buffer.

## Post-quantum position

The local record layer is symmetric. Grover halves the effective key length,
so 256-bit ChaCha20-Poly1305 is 128-bit post-quantum — fine.

The network path is not Umbra's to control. It is whatever TLS the apps
negotiate, and iOS 26+ negotiates hybrid `X25519MLKEM768` by default in
`URLSession` and Network.framework. So the traffic Umbra carries is already
post-quantum-protected at the transport layer on a current OS, by Apple, not
by Umbra. That is worth knowing and worth not taking credit for.

## Verification

`UmbraCore/Tests/UmbraCoreTests/` holds 71 tests. The ones that matter most:

- RFC 8439 § 2.8.2 ChaCha20-Poly1305 vector — exact ciphertext and tag.
- RFC 5869 test case 1 HKDF vector.
- FIPS 180-4 SHA-256 vectors.
- Nonce monotonicity and epoch separation.
- Tamper detection on every header field, the ciphertext and the tag.
- Replay rejection, in-window reordering, out-of-window rejection.
- Key separation across purposes and epochs.

Run them with `swift test` in `UmbraCore/`. They pass on Linux against the
shim and on macOS against CryptoKit, because the call sites are identical.
