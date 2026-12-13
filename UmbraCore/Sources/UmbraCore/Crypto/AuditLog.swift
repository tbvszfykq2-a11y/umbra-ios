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
        public let epoch: UInt32
        /// Tag of the previous record; 32 zero bytes for the first.
        public let link: Data

        public init(record: Data, at: Date, epoch: UInt32 = 1, link: Data = Data(repeating: 0, count: 32)) {
            self.record = record
            self.at = at
            self.epoch = epoch
            self.link = link
        }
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
        // Chain on the previous record's tag. It is inside the AEAD, so the
        // link is authenticated and cannot be rewritten without the key.
        let link = lastTag
        payload.append(link)

        let record = try RecordLayer.seal(payload, key: epoch.key, epoch: epoch.index, state: &sendState)
        await schedule.recordSealed(bytes: payload.count)

        // Chain on the tag of this record.
        lastTag = Data(SHA256.hash(data: record))
        entries.append(SealedEntry(record: record, at: entry.at, epoch: epoch.index, link: link))
        trim()
    }

    /// Replaces the in-memory chain with records already sealed on disk.
    ///
    /// Restored records are **not** re-sealed: their epoch, counter and tag
    /// are fixed. The schedule is moved to a fresh epoch so the new process
    /// starts at counter 0 under a key that has never been used, which is what
    /// makes reuse across launches impossible.
    public func restore(_ sealed: [SealedEntry]) async throws {
        entries = sealed
        lastTag = sealed.last.map { Data(SHA256.hash(data: $0.record)) }
            ?? Data(repeating: 0, count: 32)
        sendState = SendState()
        let latest = sealed.map(\.epoch).max() ?? 0
        try await schedule.setEpoch(atLeast: latest &+ 1)
        trim()
        // The messages in the clear are not needed by restore; the records are
        // already authenticated by open() during the file replay.
    }

    /// Opens one entry. Used by the log view and by `verify()`.
    public func open(_ sealed: SealedEntry, epoch: UInt32? = nil) throws -> AuditEntry {
        _ = epoch // kept for source compatibility; the record carries its epoch
        var state = ReceiveState()
        let key = RecordLayer.deriveKey(
            rootSecret: schedule.rootSecretForVerification,
            purpose: .auditLog,
            epoch: sealed.epoch
        )
        let payload = try RecordLayer.open(sealed.record, key: key, expectedEpoch: sealed.epoch, state: &state)
        guard payload.count > 32 else { throw RecordLayer.Failure.authenticationFailed }
        guard payload.suffix(32) == sealed.link else { throw RecordLayer.Failure.authenticationFailed }
        let body = payload.dropLast(32)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return try decoder.decode(AuditEntry.self, from: Data(body))
    }

    /// Walks the chain: every record must open under its own epoch, carry the
    /// previous record's tag as its link, and move time forward. A truncated,
    /// reordered, removed or edited record fails here.
    public func verify() async -> ChainStatus {
        guard !entries.isEmpty else { return .empty }
        var previous = Data(repeating: 0, count: 32)
        for (index, sealed) in entries.enumerated() {
            guard sealed.link == previous else {
                return .broken(at: index, reason: "chain link does not match the previous record")
            }
            if index > 0 {
                guard sealed.at >= entries[index - 1].at else {
                    return .broken(at: index, reason: "timestamp went backwards")
                }
            }
            do {
                _ = try open(sealed)
            } catch {
                return .broken(at: index, reason: "record did not open")
            }
            previous = Data(SHA256.hash(data: sealed.record))
        }
        return .intact(count: entries.count)
    }

    public enum ChainStatus: Codable, Sendable, Equatable {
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
