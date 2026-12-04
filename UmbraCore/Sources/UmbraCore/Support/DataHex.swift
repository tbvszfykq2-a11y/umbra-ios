import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

/// Small helpers that exist on every platform, so call sites never need a
/// conditional import just to format a fingerprint.
public extension Data {
    /// Lowercase hex, no separators. Used for fingerprints and key IDs.
    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }

    /// Hex in groups of four, for anything a human has to compare by eye.
    var groupedHex: String {
        stride(from: 0, to: count, by: 2)
            .map { String(format: "%02x", self[$0]) }
            .enumerated()
            .map { $0.offset % 2 == 1 ? $0.element + " " : $0.element }
            .joined()
            .trimmingCharacters(in: .whitespaces)
    }

    init(hex: String) {
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2, limitedBy: hex.endIndex) ?? hex.endIndex
            if let byte = UInt8(hex[index..<next], radix: 16) { bytes.append(byte) }
            index = next
        }
        self.init(bytes)
    }
}

/// Comparison that does not return early on the first differing byte.
///
/// Used for tags and fingerprints, where an early return leaks how much of a
/// guess was correct.
public func constantTimeEquals(_ a: Data, _ b: Data) -> Bool {
    let x = [UInt8](a), y = [UInt8](b)
    guard x.count == y.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<x.count { diff |= x[i] ^ y[i] }
    return diff == 0
}

/// A short, stable, human-comparable fingerprint of a public key or secret.
///
/// 96 bits of SHA-256 in six groups of four hex characters. Long enough that a
/// collision is not a practical concern, short enough to read aloud.
public func fingerprint(of data: Data) -> String {
    let digest = SHA256.hash(data: data)
    return Data(digest.prefix(12)).groupedHex
}
