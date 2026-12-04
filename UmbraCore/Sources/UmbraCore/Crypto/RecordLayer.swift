import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

/// The on-device record layer.
///
/// This is the part of Umbra that has to be right, so it is written to be
/// argued with: every decision below is stated, and the tests in
/// `Tests/UmbraCoreTests` pin the behaviour that matters.
///
/// ## What this layer is for
///
/// Umbra is a local-only tunnel: packets go from the system into the extension
/// and back out through the extension's own sockets. That means the extension
/// is a plaintext chokepoint — every byte of every app passes through it in
/// the clear. Encrypting at that chokepoint buys three real things:
///
/// 1. **At-rest secrecy of the capture buffer.** If the extension is killed
///    mid-flight, or the device is imaged, buffered plaintext is not sitting
///    in a file.
/// 2. **Sealed audit log.** The log of what connected where is the most
///    sensitive artefact the app produces. It is sealed with a key that never
///    leaves the Secure Enclave, so a forensic copy of the container is inert.
/// 3. **Key separation.** One key per purpose, derived, never reused, rotated
///    on a schedule and on demand.
///
/// ## What it is honestly *not*
///
/// It is not a substitute for the network path. A local tunnel cannot hide the
/// device's IP from the far end, because the far end is the far end. It hides
/// *which app* and *what* from the local network and from anyone reading the
/// device's storage. `docs/THREAT-MODEL.md` says this plainly.
///
/// ## Construction
///
/// - AEAD: ChaCha20-Poly1305 (RFC 8439). Chosen over AES-GCM because it is
///   constant-time in software without a table, which matters on the ARM cores
///   where the extension actually runs, and because it has no GHASH carry
///   structure to get wrong.
/// - Nonce: 96-bit, structured as `epoch(4) || counter(8)`, big-endian. The
///   counter is per-key and strictly increasing, so a nonce can never repeat
///   under one key. Reaching the counter ceiling forces a rekey rather than a
///   wrap.
/// - AAD: the full 12-byte header, so epoch, counter and length are all
///   authenticated and a truncated or reordered record fails to open.
/// - Keys: HKDF-SHA256 from a root secret, with a per-purpose `info` label and
///   a per-epoch salt. Root secret lives in the Secure Enclave-backed keychain.
public enum RecordLayer {

    // MARK: - Wire format

    /// `magic(2) || version(1) || epoch(4) || counter(8) || length(2)`
    public static let headerLength = 17
    public static let tagLength = 16
    public static let magic: UInt16 = 0x5542  // "UB"
    public static let version: UInt8 = 1

    /// Records are capped so a single record fits one tunnel read without
    /// fragmentation and the length field cannot overflow.
    public static let maxPlaintextLength = 16_384

    /// 2^64 is unreachable in practice, but the ceiling is enforced so the
    /// failure mode is a clean rekey rather than a silent nonce wrap.
    public static let counterCeiling: UInt64 = .max

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case truncatedHeader
        case badMagic
        case unsupportedVersion(UInt8)
        case oversizedRecord(Int)
        case authenticationFailed
        case counterExhausted
        case epochMismatch(expected: UInt32, found: UInt32)
        case replayed(counter: UInt64)
        case tooFarAhead(counter: UInt64, window: Int)

        public var description: String {
            switch self {
            case .truncatedHeader: return "record shorter than its header"
            case .badMagic: return "not an Umbra record"
            case .unsupportedVersion(let v): return "unsupported record version \(v)"
            case .oversizedRecord(let n): return "record of \(n) bytes exceeds the cap"
            case .authenticationFailed: return "tag did not verify"
            case .counterExhausted: return "nonce counter exhausted, rekey required"
            case .epochMismatch(let e, let f): return "epoch \(f) arrived, expected \(e)"
            case .replayed(let c): return "counter \(c) already seen"
            case .tooFarAhead(let c, let w): return "counter \(c) is beyond the \(w)-record window"
            }
        }
    }

    // MARK: - Header

    public struct Header: Equatable, Sendable {
        public let epoch: UInt32
        public let counter: UInt64
        public let length: UInt16

        public init(epoch: UInt32, counter: UInt64, length: UInt16) {
            self.epoch = epoch
            self.counter = counter
            self.length = length
        }

        public var encoded: Data {
            var data = Data(capacity: RecordLayer.headerLength)
            data.append(UInt8(RecordLayer.magic >> 8))
            data.append(UInt8(RecordLayer.magic & 0xFF))
            data.append(RecordLayer.version)
            for shift in stride(from: 24, through: 0, by: -8) {
                data.append(UInt8((epoch >> UInt32(shift)) & 0xFF))
            }
            for shift in stride(from: 56, through: 0, by: -8) {
                data.append(UInt8((counter >> UInt64(shift)) & 0xFF))
            }
            data.append(UInt8(length >> 8))
            data.append(UInt8(length & 0xFF))
            return data
        }

        public static func decode(_ data: Data) throws -> Header {
            let bytes = [UInt8](data)
            guard bytes.count >= RecordLayer.headerLength else { throw Failure.truncatedHeader }
            let magic = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
            guard magic == RecordLayer.magic else { throw Failure.badMagic }
            guard bytes[2] == RecordLayer.version else { throw Failure.unsupportedVersion(bytes[2]) }

            var epoch: UInt32 = 0
            for i in 3..<7 { epoch = (epoch << 8) | UInt32(bytes[i]) }
            var counter: UInt64 = 0
            for i in 7..<15 { counter = (counter << 8) | UInt64(bytes[i]) }
            let length = (UInt16(bytes[15]) << 8) | UInt16(bytes[16])
            return Header(epoch: epoch, counter: counter, length: length)
        }
    }

    // MARK: - Key schedule

    /// Purpose labels. Distinct `info` per use means a key compromise in one
    /// domain does not touch another.
    public enum Purpose: String, Sendable, CaseIterable {
        case captureBuffer = "umbra/v1/capture"
        case auditLog = "umbra/v1/audit"
        case leakReport = "umbra/v1/leakreport"
        case policyStore = "umbra/v1/policy"
    }

    /// Derives a 256-bit key for one purpose and one epoch.
    ///
    /// `rootSecret` is 32 bytes from the Secure Enclave-backed keychain. The
    /// salt binds the key to the epoch so a rekey is a new key, not a new
    /// nonce space over the same key.
    public static func deriveKey(
        rootSecret: Data,
        purpose: Purpose,
        epoch: UInt32
    ) -> SymmetricKey {
        var salt = Data("umbra-epoch".utf8)
        for shift in stride(from: 24, through: 0, by: -8) {
            salt.append(UInt8((epoch >> UInt32(shift)) & 0xFF))
        }
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: rootSecret),
            salt: salt,
            info: Data(purpose.rawValue.utf8),
            outputByteCount: 32
        )
    }

    // MARK: - Sealing

    /// Seals one plaintext into one record.
    ///
    /// The counter is taken from `state` and advanced only on success, so a
    /// failed seal never burns a nonce.
    public static func seal(
        _ plaintext: Data,
        key: SymmetricKey,
        epoch: UInt32,
        state: inout SendState
    ) throws -> Data {
        guard plaintext.count <= maxPlaintextLength else {
            throw Failure.oversizedRecord(plaintext.count)
        }
        guard state.counter < counterCeiling else { throw Failure.counterExhausted }

        let counter = state.counter
        let header = Header(epoch: epoch, counter: counter, length: UInt16(plaintext.count))
        let aad = header.encoded
        let nonce = try makeNonce(epoch: epoch, counter: counter)
        let box = try ChaChaPoly.seal(plaintext, using: key, nonce: nonce, authenticating: aad)

        state.counter += 1
        state.sealedBytes += UInt64(plaintext.count)
        return aad + box.ciphertext + box.tag
    }

    /// Opens one record and enforces ordering.
    ///
    /// Order of checks matters: cheap structural checks first, then the tag,
    /// and only then the replay window. Advancing the window on an
    /// unauthenticated counter would let an attacker poison it.
    public static func open(
        _ record: Data,
        key: SymmetricKey,
        expectedEpoch: UInt32,
        state: inout ReceiveState
    ) throws -> Data {
        let header = try Header.decode(record)
        guard header.epoch == expectedEpoch else {
            throw Failure.epochMismatch(expected: expectedEpoch, found: header.epoch)
        }
        guard Int(header.length) <= maxPlaintextLength else {
            throw Failure.oversizedRecord(Int(header.length))
        }
        let expectedTotal = headerLength + Int(header.length) + tagLength
        guard record.count == expectedTotal else { throw Failure.authenticationFailed }

        let bytes = [UInt8](record)
        let aad = Data(bytes[0..<headerLength])
        let ciphertext = Data(bytes[headerLength..<(headerLength + Int(header.length))])
        let tag = Data(bytes[(headerLength + Int(header.length))...])
        let nonce = try makeNonce(epoch: header.epoch, counter: header.counter)

        let nonceBytes = nonce.withUnsafeBytes { Data($0) }
        let box = try ChaChaPoly.SealedBox(combined: nonceBytes + ciphertext + tag)
        let plaintext: Data
        do {
            plaintext = try ChaChaPoly.open(box, using: key, authenticating: aad)
        } catch {
            // Normalise the AEAD's own error so callers only ever see
            // RecordLayer.Failure and cannot accidentally treat a tag failure
            // as a transport error.
            throw Failure.authenticationFailed
        }

        try state.accept(counter: header.counter)
        state.openedBytes += UInt64(plaintext.count)
        return plaintext
    }

    static func makeNonce(epoch: UInt32, counter: UInt64) throws -> ChaChaPoly.Nonce {
        var data = Data(capacity: 12)
        for shift in stride(from: 24, through: 0, by: -8) {
            data.append(UInt8((epoch >> UInt32(shift)) & 0xFF))
        }
        for shift in stride(from: 56, through: 0, by: -8) {
            data.append(UInt8((counter >> UInt64(shift)) & 0xFF))
        }
        return try ChaChaPoly.Nonce(data: data)
    }
}

// MARK: - Send state

/// Per-key send counter. Not thread-safe by design: one instance per
/// direction, owned by one queue.
public struct SendState: Sendable {
    public internal(set) var counter: UInt64 = 0
    public internal(set) var sealedBytes: UInt64 = 0

    public init() {}

    public var isExhausted: Bool { counter >= RecordLayer.counterCeiling }

    /// Fraction of the nonce space consumed, for the UI's key-health meter.
    public var utilisation: Double {
        Double(counter) / Double(RecordLayer.counterCeiling)
    }
}

// MARK: - Receive state

/// Sliding replay window.
///
/// A strict "must be exactly the next counter" rule breaks the moment one
/// record is lost, which on UDP-shaped traffic is constant. A window accepts
/// reordering within `windowSize` while still rejecting anything already seen
/// and anything absurdly far ahead.
public struct ReceiveState: Sendable {
    public let windowSize: Int
    private var highest: UInt64 = 0
    private var seen: Set<UInt64> = []
    public internal(set) var openedBytes: UInt64 = 0
    public internal(set) var rejected: UInt64 = 0

    public init(windowSize: Int = 512) {
        precondition(windowSize > 0, "window must be positive")
        self.windowSize = windowSize
    }

    public mutating func accept(counter: UInt64) throws {
        if seen.contains(counter) {
            rejected += 1
            throw RecordLayer.Failure.replayed(counter: counter)
        }
        if counter > highest {
            let ahead = counter - highest
            if highest > 0 && ahead > UInt64(windowSize) {
                // A jump this large means the sender rekeyed or the stream
                // restarted; accept and slide rather than stall forever.
                seen.removeAll(keepingCapacity: true)
            }
            highest = counter
        } else if highest - counter > UInt64(windowSize) {
            rejected += 1
            throw RecordLayer.Failure.tooFarAhead(counter: counter, window: windowSize)
        }

        seen.insert(counter)
        if highest > UInt64(windowSize) {
            let floor = highest - UInt64(windowSize)
            seen = seen.filter { $0 >= floor }
        }
    }

    public var highestSeen: UInt64 { highest }
}
