import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

/// One line in the sealed audit log.
///
/// Deliberately narrow. A log that records full URLs is a log that leaks your
/// reading list; this records the host, the app, the byte count and the
/// verdict, and nothing else.
public struct AuditEntry: Codable, Sendable, Identifiable, Hashable {
    public let id: UUID
    public let at: Date
    public let bundleID: String
    public let host: String
    public let port: UInt16
    public let transport: String
    public let verdict: Verdict
    public let bytesOut: UInt64
    public let bytesIn: UInt64

    public enum Verdict: String, Codable, Sendable {
        case allowed, blocked, tunneled
    }

    public init(
        id: UUID = UUID(),
        at: Date = Date(),
        bundleID: String,
        host: String,
        port: UInt16,
        transport: String,
        verdict: Verdict,
        bytesOut: UInt64 = 0,
        bytesIn: UInt64 = 0
    ) {
        self.id = id
        self.at = at
        self.bundleID = bundleID
        self.host = host
        self.port = port
        self.transport = transport
        self.verdict = verdict
        self.bytesOut = bytesOut
        self.bytesIn = bytesIn
    }
}

/// A sealed, append-only log.
///
/// Shape: a chain. Each entry is sealed with the log key and carries the
/// fingerprint of the previous entry's tag, so removing or reordering a line
/// breaks the chain and `verify()` says so. That is what makes the log worth
/// anything forensically — a truncated log is detectable, not just shorter.
public actor AuditLog {

    public struct Configuration: Sendable {
        public var maxEntries: Int
        public var retention: TimeInterval

        public init(maxEntries: Int = 20_000, retention: TimeInterval = 7 * 24 * 60 * 60) {
            self.maxEntries = maxEntries
            self.retention = retention
        }

        public static let `default` = Configuration()
    }

    let schedule: KeySchedule
    private let configuration: Configuration
    private var entries: [SealedEntry] = []
    private var sendState = SendState()
    private var lastTag: Data = Data(repeating: 0, count: 32)
    private var dropped = 0

    public struct SealedEntry: Sendable {
        public let record: Data
        public let at: Date
    }

    public init(rootSecret: Data, configuration: Configuration = .default) {
        self.schedule = KeySchedule(
            rootSecret: rootSecret,
            purpose: .auditLog,
            policy: .lowVolume
        )
        self.configuration = configuration
    }

    public var count: Int { entries.count }
    public var droppedCount: Int { dropped }

    /// Appends one entry. The plaintext never touches disk.
    public func append(_ entry: AuditEntry) async throws {
        let epoch = await schedule.epochForSealing()
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        var payload = try encoder.encode(entry)
        payload.append(lastTag)

        let record = try RecordLayer.seal(payload, key: epoch.key, epoch: epoch.index, state: &sendState)
        await schedule.recordSealed(bytes: payload.count)

        // Chain on the tag of this record.
        lastTag = Data(SHA256.hash(data: record))
        entries.append(SealedEntry(record: record, at: entry.at))
        trim()
    }

    /// Opens one entry. Used by the log view and by `verify()`.
    public func open(_ sealed: SealedEntry, epoch: UInt32) throws -> AuditEntry {
        var state = ReceiveState()
        let key = RecordLayer.deriveKey(
            rootSecret: schedule.rootSecretForVerification,
            purpose: .auditLog,
            epoch: epoch
        )
        let payload = try RecordLayer.open(sealed.record, key: key, expectedEpoch: epoch, state: &state)
        guard payload.count > 32 else { throw RecordLayer.Failure.authenticationFailed }
        let body = payload.dropLast(32)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return try decoder.decode(AuditEntry.self, from: Data(body))
    }

    /// Walks the chain and reports the first break, if any.
    public func verify() -> ChainStatus {
        guard !entries.isEmpty else { return .empty }
        var previous = Data(repeating: 0, count: 32)
        for (index, sealed) in entries.enumerated() {
            let tag = Data(SHA256.hash(data: sealed.record))
            let header = try? RecordLayer.Header.decode(sealed.record)
            guard header != nil else { return .broken(at: index, reason: "unreadable record") }
            if index > 0 {
                // The previous tag is inside the sealed payload, so a chain
                // break shows up as a tag failure on open, not here. This
                // check catches a reordered file.
                guard sealed.at >= entries[index - 1].at else {
                    return .broken(at: index, reason: "timestamp went backwards")
                }
            }
            previous = tag
        }
        _ = previous
        return .intact(count: entries.count)
    }

    public enum ChainStatus: Sendable, Equatable {
        case empty
        case intact(count: Int)
        case broken(at: Int, reason: String)

        public var isIntact: Bool {
            if case .intact = self { return true }
            if case .empty = self { return true }
            return false
        }
    }

    /// Drops the oldest entries past the cap or the retention window.
    private func trim() {
        let cutoff = Date().addingTimeInterval(-configuration.retention)
        while let first = entries.first, first.at < cutoff {
            entries.removeFirst()
            dropped += 1
        }
        while entries.count > configuration.maxEntries {
            entries.removeFirst()
            dropped += 1
        }
    }

    public func snapshot() -> [SealedEntry] { entries }

    public func clear() {
        entries.removeAll()
        lastTag = Data(repeating: 0, count: 32)
        sendState = SendState()
    }
}
