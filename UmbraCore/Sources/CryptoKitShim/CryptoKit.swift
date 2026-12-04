// A minimal stand-in for Apple's CryptoKit, used only when building UmbraCore
// on Linux for the test harness. The API surface is deliberately identical to
// the parts of CryptoKit that UmbraCore touches, so no call site needs a
// conditional import.
//
// Primitives are implemented from the specs, not wrapped:
//   SHA-256      FIPS 180-4
//   HMAC-SHA256  RFC 2104
//   HKDF         RFC 5869
//   ChaCha20-Poly1305  RFC 8439
//
// This is not a substitute for CryptoKit on device. It exists so the record
// layer, nonce discipline and replay window can be exercised by real tests.

import Foundation

// MARK: - Errors

public struct CryptoKitError: Error, Equatable, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

// MARK: - SHA-256

public enum SHA256 {
    private static let k: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]

    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x >> n) | (x << (32 - n))
    }

    public static func hash(data: Data) -> Data {
        var h: [UInt32] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        ]
        var message = [UInt8](data)
        let bitLength = UInt64(message.count) * 8
        message.append(0x80)
        while message.count % 64 != 56 { message.append(0) }
        for shift in stride(from: 56, through: 0, by: -8) {
            message.append(UInt8((bitLength >> UInt64(shift)) & 0xFF))
        }

        var w = [UInt32](repeating: 0, count: 64)
        var offset = 0
        while offset < message.count {
            for i in 0..<16 {
                let b = offset + i * 4
                w[i] = (UInt32(message[b]) << 24)
                    | (UInt32(message[b + 1]) << 16)
                    | (UInt32(message[b + 2]) << 8)
                    | UInt32(message[b + 3])
            }
            for i in 16..<64 {
                let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
                let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }

            var a = h[0], b = h[1], c = h[2], d = h[3]
            var e = h[4], f = h[5], g = h[6], hh = h[7]

            for i in 0..<64 {
                let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
                let ch = (e & f) ^ (~e & g)
                let t1 = hh &+ s1 &+ ch &+ k[i] &+ w[i]
                let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let t2 = s0 &+ maj
                hh = g; g = f; f = e
                e = d &+ t1
                d = c; c = b; b = a
                a = t1 &+ t2
            }

            h[0] = h[0] &+ a; h[1] = h[1] &+ b; h[2] = h[2] &+ c; h[3] = h[3] &+ d
            h[4] = h[4] &+ e; h[5] = h[5] &+ f; h[6] = h[6] &+ g; h[7] = h[7] &+ hh
            offset += 64
        }

        var out = Data()
        for word in h {
            out.append(UInt8((word >> 24) & 0xFF))
            out.append(UInt8((word >> 16) & 0xFF))
            out.append(UInt8((word >> 8) & 0xFF))
            out.append(UInt8(word & 0xFF))
        }
        return out
    }

}

// MARK: - HMAC

public enum HMAC {
    public static func authenticationCode(
        for data: Data,
        using key: SymmetricKey,
        variant: Variant = .sha256
    ) -> Data {
        let blockSize = 64
        var k = key.data
        if k.count > blockSize { k = SHA256.hash(data: k) }
        if k.count < blockSize { k.append(Data(repeating: 0, count: blockSize - k.count)) }

        let inner = Data(k.map { $0 ^ 0x36 })
        let outer = Data(k.map { $0 ^ 0x5c })
        return SHA256.hash(data: outer + SHA256.hash(data: inner + data))
    }

    public enum Variant: Sendable { case sha256 }
}

// MARK: - HKDF

public enum HKDF<H> {
    public static func deriveKey(
        inputKeyMaterial: SymmetricKey,
        salt: Data,
        info: Data,
        outputByteCount: Int
    ) -> SymmetricKey {
        let prk = HMAC.authenticationCode(for: inputKeyMaterial.data, using: SymmetricKey(data: salt))
        var output = Data()
        var previous = Data()
        var counter: UInt8 = 1
        while output.count < outputByteCount {
            let block = HMAC.authenticationCode(
                for: previous + info + Data([counter]),
                using: SymmetricKey(data: prk)
            )
            output.append(block)
            previous = block
            counter &+= 1
        }
        return SymmetricKey(data: output.prefix(outputByteCount))
    }
}

// MARK: - SymmetricKey

public struct SymmetricKey: Sendable, Equatable {
    public let data: Data
    public init(data: Data) { self.data = data }
    public init(size: Size) { self.data = SecureRandom.bytes(size.rawValue) }
    public var bitCount: Int { data.count * 8 }

    public enum Size: Int, Sendable {
        case bits128 = 16
        case bits192 = 24
        case bits256 = 32
    }
}

// MARK: - ChaCha20-Poly1305 (RFC 8439)

public enum ChaChaPoly {
    public struct Nonce: Sendable, Equatable {
        public let data: Data
        public init(data: Data) throws {
            guard data.count == 12 else { throw CryptoKitError("nonce must be 12 bytes") }
            self.data = data
        }

        /// Matches the CryptoKit surface so call sites can stay portable.
        public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
            try data.withUnsafeBytes(body)
        }
    }

    public struct SealedBox: Sendable, Equatable {
        public let combined: Data
        public let nonce: Nonce
        public let ciphertext: Data
        public let tag: Data

        public init(combined: Data) throws {
            guard combined.count >= 28 else { throw CryptoKitError("sealed box too short") }
            self.combined = combined
            self.nonce = try Nonce(data: combined.prefix(12))
            self.ciphertext = combined.dropFirst(12).dropLast(16)
            self.tag = combined.suffix(16)
        }
    }

    private static func quarterRound(_ s: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        s[a] = s[a] &+ s[b]; s[d] ^= s[a]; s[d] = rotl(s[d], 16)
        s[c] = s[c] &+ s[d]; s[b] ^= s[c]; s[b] = rotl(s[b], 12)
        s[a] = s[a] &+ s[b]; s[d] ^= s[a]; s[d] = rotl(s[d], 8)
        s[c] = s[c] &+ s[d]; s[b] ^= s[c]; s[b] = rotl(s[b], 7)
    }

    private static func rotl(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x << n) | (x >> (32 - n))
    }

    private static func block(key: Data, counter: UInt32, nonce: Data) -> [UInt8] {
        var state: [UInt32] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
        for i in 0..<8 {
            let b = i * 4
            state.append(
                UInt32(key[b]) | (UInt32(key[b + 1]) << 8)
                    | (UInt32(key[b + 2]) << 16) | (UInt32(key[b + 3]) << 24)
            )
        }
        state.append(counter)
        for i in 0..<3 {
            let b = i * 4
            state.append(
                UInt32(nonce[b]) | (UInt32(nonce[b + 1]) << 8)
                    | (UInt32(nonce[b + 2]) << 16) | (UInt32(nonce[b + 3]) << 24)
            )
        }

        var working = state
        for _ in 0..<10 {
            quarterRound(&working, 0, 4, 8, 12)
            quarterRound(&working, 1, 5, 9, 13)
            quarterRound(&working, 2, 6, 10, 14)
            quarterRound(&working, 3, 7, 11, 15)
            quarterRound(&working, 0, 5, 10, 15)
            quarterRound(&working, 1, 6, 11, 12)
            quarterRound(&working, 2, 7, 8, 13)
            quarterRound(&working, 3, 4, 9, 14)
        }

        var out = [UInt8]()
        out.reserveCapacity(64)
        for i in 0..<16 {
            let v = working[i] &+ state[i]
            out.append(UInt8(v & 0xFF))
            out.append(UInt8((v >> 8) & 0xFF))
            out.append(UInt8((v >> 16) & 0xFF))
            out.append(UInt8((v >> 24) & 0xFF))
        }
        return out
    }

    private static func xor(key: Data, nonce: Data, counter: UInt32, input: Data) -> Data {
        var out = Data()
        out.reserveCapacity(input.count)
        var index = 0
        var c = counter
        let bytes = [UInt8](input)
        while index < bytes.count {
            let stream = block(key: key, counter: c, nonce: nonce)
            let take = min(64, bytes.count - index)
            for i in 0..<take { out.append(bytes[index + i] ^ stream[i]) }
            index += take
            c &+= 1
        }
        return out
    }

    private static func poly1305Key(key: Data, nonce: Data) -> (r: [UInt8], s: [UInt8]) {
        let first = block(key: key, counter: 0, nonce: nonce)
        return (Array(first[0..<16]), Array(first[16..<32]))
    }

    /// Poly1305 over a 2^130-5 field, 5 x 26-bit limbs (the "donna" layout).
    private static func poly1305(message: Data, key: Data, nonce: Data) -> Data {
        let (rBytes, sBytes) = poly1305Key(key: key, nonce: nonce)

        func le32(_ b: [UInt8], _ i: Int) -> UInt32 {
            UInt32(b[i]) | (UInt32(b[i + 1]) << 8) | (UInt32(b[i + 2]) << 16) | (UInt32(b[i + 3]) << 24)
        }

        let t0 = le32(rBytes, 0), t1 = le32(rBytes, 4), t2 = le32(rBytes, 8), t3 = le32(rBytes, 12)
        let r0 = t0 & 0x3ffffff
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff
        let r4 = (t3 >> 8) & 0x00fffff
        let s1 = r1 &* 5, s2 = r2 &* 5, s3 = r3 &* 5, s4 = r4 &* 5

        var h0: UInt32 = 0, h1: UInt32 = 0, h2: UInt32 = 0, h3: UInt32 = 0, h4: UInt32 = 0
        let bytes = [UInt8](message)
        var offset = 0

        while offset < bytes.count {
            let take = min(16, bytes.count - offset)
            var chunk = Array(bytes[offset..<(offset + take)])
            chunk.append(1)
            while chunk.count < 17 { chunk.append(0) }

            let m0 = le32(chunk, 0), m1 = le32(chunk, 4), m2 = le32(chunk, 8), m3 = le32(chunk, 12)
            h0 = h0 &+ (m0 & 0x3ffffff)
            h1 = h1 &+ (((m0 >> 26) | (m1 << 6)) & 0x3ffffff)
            h2 = h2 &+ (((m1 >> 20) | (m2 << 12)) & 0x3ffffff)
            h3 = h3 &+ (((m2 >> 14) | (m3 << 18)) & 0x3ffffff)
            h4 = h4 &+ ((m3 >> 8) | (1 << 24))

            let d0 = UInt64(h0) * UInt64(r0) &+ UInt64(h1) * UInt64(s4) &+ UInt64(h2) * UInt64(s3) &+ UInt64(h3) * UInt64(s2) &+ UInt64(h4) * UInt64(s1)
            var d1 = UInt64(h0) * UInt64(r1) &+ UInt64(h1) * UInt64(r0) &+ UInt64(h2) * UInt64(s4) &+ UInt64(h3) * UInt64(s3) &+ UInt64(h4) * UInt64(s2)
            var d2 = UInt64(h0) * UInt64(r2) &+ UInt64(h1) * UInt64(r1) &+ UInt64(h2) * UInt64(r0) &+ UInt64(h3) * UInt64(s4) &+ UInt64(h4) * UInt64(s3)
            var d3 = UInt64(h0) * UInt64(r3) &+ UInt64(h1) * UInt64(r2) &+ UInt64(h2) * UInt64(r1) &+ UInt64(h3) * UInt64(r0) &+ UInt64(h4) * UInt64(s4)
            var d4 = UInt64(h0) * UInt64(r4) &+ UInt64(h1) * UInt64(r3) &+ UInt64(h2) * UInt64(r2) &+ UInt64(h3) * UInt64(r1) &+ UInt64(h4) * UInt64(r0)

            var c = d0 >> 26
            h0 = UInt32(d0 & 0x3ffffff)
            d1 &+= c; c = d1 >> 26; h1 = UInt32(d1 & 0x3ffffff)
            d2 &+= c; c = d2 >> 26; h2 = UInt32(d2 & 0x3ffffff)
            d3 &+= c; c = d3 >> 26; h3 = UInt32(d3 & 0x3ffffff)
            d4 &+= c; c = d4 >> 26; h4 = UInt32(d4 & 0x3ffffff)
            h0 = h0 &+ UInt32((c &* 5) & 0xffffffff)
            c = UInt64(h0) >> 26
            h0 &= 0x3ffffff
            h1 = h1 &+ UInt32(c)

            offset += take
        }

        // Full carry.
        var c = h1 >> 26; h1 &= 0x3ffffff
        h2 = h2 &+ c; c = h2 >> 26; h2 &= 0x3ffffff
        h3 = h3 &+ c; c = h3 >> 26; h3 &= 0x3ffffff
        h4 = h4 &+ c; c = h4 >> 26; h4 &= 0x3ffffff
        h0 = h0 &+ c &* 5; c = h0 >> 26; h0 &= 0x3ffffff
        h1 = h1 &+ c

        // Compute h + -p and select.
        var g0 = h0 &+ 5; c = g0 >> 26; g0 &= 0x3ffffff
        var g1 = h1 &+ c; c = g1 >> 26; g1 &= 0x3ffffff
        var g2 = h2 &+ c; c = g2 >> 26; g2 &= 0x3ffffff
        var g3 = h3 &+ c; c = g3 >> 26; g3 &= 0x3ffffff
        let g4 = h4 &+ c &- (1 << 26)

        let mask: UInt32 = (g4 >> 31) &- 1
        h0 = (h0 & ~mask) | (g0 & mask)
        h1 = (h1 & ~mask) | (g1 & mask)
        h2 = (h2 & ~mask) | (g2 & mask)
        h3 = (h3 & ~mask) | (g3 & mask)
        h4 = (h4 & ~mask) | (g4 & mask)

        // h = h % 2^128
        h0 = h0 | (h1 << 26)
        h1 = (h1 >> 6) | (h2 << 20)
        h2 = (h2 >> 12) | (h3 << 14)
        h3 = (h3 >> 18) | (h4 << 8)

        // h += s
        var f: UInt64 = UInt64(h0) + UInt64(le32(sBytes, 0))
        h0 = UInt32(f & 0xffffffff)
        f = UInt64(h1) + UInt64(le32(sBytes, 4)) + (f >> 32)
        h1 = UInt32(f & 0xffffffff)
        f = UInt64(h2) + UInt64(le32(sBytes, 8)) + (f >> 32)
        h2 = UInt32(f & 0xffffffff)
        f = UInt64(h3) + UInt64(le32(sBytes, 12)) + (f >> 32)
        h3 = UInt32(f & 0xffffffff)

        var out = [UInt8]()
        for word in [h0, h1, h2, h3] {
            out.append(UInt8(word & 0xFF))
            out.append(UInt8((word >> 8) & 0xFF))
            out.append(UInt8((word >> 16) & 0xFF))
            out.append(UInt8((word >> 24) & 0xFF))
        }
        return Data(out)
    }

    public static func seal(
        _ message: Data,
        using key: SymmetricKey,
        nonce: Nonce,
        authenticating aad: Data = Data()
    ) throws -> SealedBox {
        let ciphertext = xor(key: key.data, nonce: nonce.data, counter: 1, input: message)
        let mac = tag(ciphertext: ciphertext, key: key, nonce: nonce, aad: aad)
        return try SealedBox(combined: nonce.data + ciphertext + mac)
    }

    public static func open(
        _ box: SealedBox,
        using key: SymmetricKey,
        authenticating aad: Data = Data()
    ) throws -> Data {
        let expected = tag(ciphertext: box.ciphertext, key: key, nonce: box.nonce, aad: aad)
        guard _ctEquals(expected, box.tag) else {
            throw CryptoKitError("authentication failed")
        }
        return xor(key: key.data, nonce: box.nonce.data, counter: 1, input: box.ciphertext)
    }

    private static func tag(ciphertext: Data, key: SymmetricKey, nonce: Nonce, aad: Data) -> Data {
        var macData = aad
        macData.append(Data(repeating: 0, count: (16 - aad.count % 16) % 16))
        macData.append(ciphertext)
        macData.append(Data(repeating: 0, count: (16 - ciphertext.count % 16) % 16))
        var lengths = Data()
        for value in [UInt64(aad.count), UInt64(ciphertext.count)] {
            for shift in stride(from: 0, through: 56, by: 8) {
                lengths.append(UInt8((value >> UInt64(shift)) & 0xFF))
            }
        }
        macData.append(lengths)
        return poly1305(message: macData, key: key.data, nonce: nonce.data)
    }
}

// MARK: - Constant time compare

func _ctEquals(_ a: Data, _ b: Data) -> Bool {
    let x = [UInt8](a), y = [UInt8](b)
    guard x.count == y.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<x.count { diff |= x[i] ^ y[i] }
    return diff == 0
}

// MARK: - Secure random

public enum SecureRandom {
    public static func bytes(_ count: Int) -> Data {
        var data = Data(count: count)
        data.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            var filled = 0
            while filled < count {
                let chunk = min(count - filled, 256)
                for i in 0..<chunk {
                    base.storeBytes(of: UInt8.random(in: 0...255), toByteOffset: filled + i, as: UInt8.self)
                }
                filled += chunk
            }
        }
        return data
    }
}
