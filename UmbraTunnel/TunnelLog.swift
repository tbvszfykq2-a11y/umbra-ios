import Foundation
import UmbraCore
#if canImport(CryptoKit)
import CryptoKit
#endif

/// Writes `AuditEntry` records into the sealed `AuditLog` in the App Group.
///
/// ## Shape
///
/// `AuditLog` is an actor that seals each entry and chains it to the last tag.
/// Sealing is cheap but not free, and a busy tunnel produces a flow every few
/// hundred milliseconds, so entries are buffered and flushed on a timer or
/// when the buffer fills. The buffer is bounded: past the cap the oldest entry
/// is dropped and counted, because a log that grows without limit in a 50 MB
/// extension is a jetsam kill waiting to happen.
///
/// ## Fail-closed behaviour
///
/// The log is not on the traffic path. If it cannot be written, traffic still
/// passes — but `isDegraded` is set so the UI can say the record is incomplete
/// rather than quietly showing a short log. That is the honest reading of
/// `docs/ARCHITECTURE.md` rule 5's spirit: keep serving, surface the
/// degradation.
///
/// ## Persistence
///
/// Sealed records are appended to `audit.log` as length-prefixed frames. The
/// in-memory `AuditLog` owns the chain; the file is the durable copy. On start
/// the file is replayed so the chain survives a restart — a chain that reset
/// every launch would make deletion undetectable across launches.
actor TunnelLog {

    private let log: AuditLog
    private let rootSecret: Data?
    private let fileURL: URL?
    private var buffer: [AuditEntry] = []
    private var display: [AuditEntry] = []
    private var flushTask: Task<Void, Never>?
    private var running = false
    private var persistedRecords = 0
    private(set) var dropped = 0
    private(set) var isDegraded = false

    private let bufferCap = 256

    init(containerURL: URL?, rootSecret: Data?) {
        self.fileURL = containerURL?.appendingPathComponent(TunnelConstants.auditLogFileName)
        self.rootSecret = rootSecret
        // No root secret means no key, which means no sealed log. The
        // extension still runs; the log is simply empty.
        self.log = AuditLog(rootSecret: rootSecret ?? Data())
    }

    var isAvailable: Bool { rootSecret != nil }

    /// Entries currently held in memory. Used by the sweep's log probe.
    var entryCount: Int { persistedRecords }

    /// Recent entries in the clear, for the log view.
    ///
    /// The sealed file is the durable record; this is a bounded display cache
    /// so the view does not have to open and verify every record to draw a
    /// list. It is capped for the same jetsam reason as the buffer.
    func entries() -> [AuditEntry] { display }

    func start() async {
        guard !running else { return }
        running = true
        flushTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                await self?.flush()
            }
        }
    }

    func stop() async {
        running = false
        flushTask?.cancel()
        flushTask = nil
        await flush()
    }

    /// Queues one entry. Never throws: a log failure must not fail a flow.
    func append(_ entry: AuditEntry) {
        guard isAvailable else { return }
        if buffer.count >= bufferCap {
            buffer.removeFirst()
            dropped += 1
        }
        buffer.append(entry)
        display.append(entry)
        if display.count > Self.recentCap {
            display.removeFirst(display.count - Self.recentCap)
        }
    }

    /// Records a flow already persisted by the DNS bridge, for display only.
    /// `flush` must not seal these a second time or the file would gain a
    /// duplicate record for every bridged query.
    func displayOnly(_ entry: AuditEntry) {
        display.append(entry)
        if display.count > Self.recentCap {
            display.removeFirst(display.count - Self.recentCap)
        }
    }

    private static let recentCap = 500

    /// Seals and persists everything buffered.
    func flush() async {
        guard !buffer.isEmpty else { return }
        let batch = buffer
        buffer.removeAll(keepingCapacity: true)
        for entry in batch {
            do {
                try await log.append(entry)
            } catch {
                // Rule 5 in spirit: keep serving, mark the record incomplete.
                isDegraded = true
                dropped += 1
            }
        }
        await persistNewRecords()
    }

    /// Appends records sealed since the last call to the file.
    ///
    /// Frame: `u32 big-endian length || record`. A torn tail frame is dropped
    /// on restore rather than trusted.
    private func persistNewRecords() async {
        let all = await log.snapshot()
        guard all.count > persistedRecords else { return }
        let fresh = all[persistedRecords...]
        // Advance even with no file: `persistedRecords` is also what the
        // `log.sealed` probe reports, and leaving it at 0 made a working log
        // look empty.
        persistedRecords = all.count
        guard let fileURL else { return }

        var blob = Data()
        for sealed in fresh {
            let length = UInt32(sealed.record.count)
            blob.append(contentsOf: withUnsafeBytes(of: length.bigEndian, Array.init))
            blob.append(sealed.record)
        }
        do {
            if FileManager.default.fileExists(atPath: fileURL.path) {
                let handle = try FileHandle(forWritingTo: fileURL)
                defer { try? handle.close() }
                try handle.seekToEnd()
                try handle.write(contentsOf: blob)
            } else {
                try blob.write(to: fileURL, options: [.atomic, .completeFileProtectionUnlessOpen])
            }
        } catch {
            isDegraded = true
        }
    }

    /// Replays the file into the in-memory chain so the chain is continuous
    /// across launches.
    ///
    /// Records are opened directly through `RecordLayer` and handed to
    /// `AuditLog.restore` unmodified, so their epoch, counter and tag survive.
    /// Re-appending them would re-seal under a fresh counter and break open()
    /// on the old file. A torn tail stops the replay.
    func restore() async {
        guard let fileURL, let rootSecret,
              let data = try? Data(contentsOf: fileURL) else { return }
        let bytes = [UInt8](data)
        var offset = 0
        var sealed: [AuditLog.SealedEntry] = []
        var previous = Data(repeating: 0, count: 32)
        while offset + 4 <= bytes.count {
            let length = Int((UInt32(bytes[offset]) << 24)
                | (UInt32(bytes[offset + 1]) << 16)
                | (UInt32(bytes[offset + 2]) << 8)
                | UInt32(bytes[offset + 3]))
            guard length > 0, offset + 4 + length <= bytes.count else { break }
            let record = Data(bytes[(offset + 4)..<(offset + 4 + length)])
            offset += 4 + length
            guard let header = try? RecordLayer.Header.decode(record) else { break }
            let key = RecordLayer.deriveKey(
                rootSecret: rootSecret,
                purpose: .auditLog,
                epoch: header.epoch
            )
            var state = ReceiveState()
            guard let payload = try? RecordLayer.open(
                record,
                key: key,
                expectedEpoch: header.epoch,
                state: &state
            ), payload.count > 32 else {
                // A torn tail stops the replay; the in-memory chain must not
                // contain an entry it cannot authenticate.
                break
            }
            let link = Data(payload.suffix(32))
            guard link == previous else { break }
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .secondsSince1970
            guard let entry = try? decoder.decode(AuditEntry.self, from: Data(payload.dropLast(32))) else {
                break
            }
            sealed.append(AuditLog.SealedEntry(record: record, at: entry.at, epoch: header.epoch, link: link))
            previous = Data(SHA256.hash(data: record))
        }
        guard !sealed.isEmpty else { return }
        // Keep only what the retention policy would keep, from the newest end,
        // so a long file cannot balloon memory during the replay.
        let cutoff = Date().addingTimeInterval(-AuditLog.Configuration.default.retention)
        var kept = sealed.filter { $0.at >= cutoff }
        if kept.count > AuditLog.Configuration.default.maxEntries {
            kept = Array(kept.suffix(AuditLog.Configuration.default.maxEntries))
        }
        try? await log.restore(kept)
        persistedRecords = await log.count

        func openEntry(_ sealed: AuditLog.SealedEntry) -> AuditEntry? {
            var state = ReceiveState()
            guard let payload = try? RecordLayer.open(
                sealed.record,
                key: RecordLayer.deriveKey(rootSecret: rootSecret, purpose: .auditLog, epoch: sealed.epoch),
                expectedEpoch: sealed.epoch,
                state: &state
            ) else { return nil }
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .secondsSince1970
            return try? decoder.decode(AuditEntry.self, from: Data(payload.dropLast(32)))
        }
        display = kept.suffix(Self.recentCap).compactMap(openEntry)
    }

    /// Chain state of the in-memory log, opened and verified.
    func chainStatus() async -> AuditLog.ChainStatus {
        await log.verify()
    }
}
