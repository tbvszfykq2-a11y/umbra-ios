import XCTest
@testable import UmbraCore

final class AuditLogTests: XCTestCase {

    private let root = Data(repeating: 0x42, count: 32)

    private func entry(_ host: String = "example.com", at: Date = Date()) -> AuditEntry {
        AuditEntry(
            at: at,
            bundleID: "com.example.app",
            host: host,
            port: 443,
            transport: "tcp",
            verdict: .tunneled,
            bytesOut: 120,
            bytesIn: 4096
        )
    }

    func testAppendAndOpenRoundTrips() async throws {
        let log = AuditLog(rootSecret: root)
        let original = entry()
        try await log.append(original)

        let snapshot = await log.snapshot()
        XCTAssertEqual(snapshot.count, 1)

        let epoch = await log.epochIndexForTesting
        let opened = try await log.open(snapshot[0], epoch: epoch)
        XCTAssertEqual(opened.host, original.host)
        XCTAssertEqual(opened.bundleID, original.bundleID)
        XCTAssertEqual(opened.verdict, .tunneled)
    }

    func testChainIsIntactAfterAppends() async throws {
        let log = AuditLog(rootSecret: root)
        for i in 0..<20 { try await log.append(entry("host\(i).example")) }
        let status = await log.verify()
        XCTAssertEqual(status, .intact(count: 20))
        XCTAssertTrue(status.isIntact)
    }

    func testEmptyLogVerifiesAsEmpty() async {
        let log = AuditLog(rootSecret: root)
        let status = await log.verify()
        XCTAssertEqual(status, .empty)
    }

    func testTamperedRecordFailsToOpen() async throws {
        let log = AuditLog(rootSecret: root)
        try await log.append(entry())
        let snapshot = await log.snapshot()
        var record = snapshot[0].record
        record[RecordLayer.headerLength] ^= 0xFF
        let epoch = await log.epochIndexForTesting
        do {
            _ = try await log.open(AuditLog.SealedEntry(record: record, at: Date()), epoch: epoch)
            XCTFail("tampered record opened")
        } catch {
            XCTAssertEqual(error as? RecordLayer.Failure, .authenticationFailed)
        }
    }

    func testRetentionDropsOldEntries() async throws {
        let log = AuditLog(rootSecret: root, configuration: .init(maxEntries: 5, retention: 3600))
        for i in 0..<12 { try await log.append(entry("h\(i)")) }
        let count = await log.count
        let dropped = await log.droppedCount
        XCTAssertEqual(count, 5)
        XCTAssertEqual(dropped, 7)
    }

    func testClearResetsLog() async throws {
        let log = AuditLog(rootSecret: root)
        try await log.append(entry())
        await log.clear()
        let count = await log.count
        XCTAssertEqual(count, 0)
        let status = await log.verify()
        XCTAssertEqual(status, .empty)
    }

    func testEntriesAreIndividuallySealed() async throws {
        let log = AuditLog(rootSecret: root)
        try await log.append(entry("a.example"))
        try await log.append(entry("b.example"))
        let snapshot = await log.snapshot()
        // Two records must not share a prefix beyond the fixed header fields.
        XCTAssertNotEqual(snapshot[0].record.prefix(15), snapshot[1].record.prefix(15))
    }

    func testVerifyDetectsReorderedRecords() async throws {
        let log = AuditLog(rootSecret: root)
        try await log.append(entry("a.example", at: Date().addingTimeInterval(-10)))
        try await log.append(entry("b.example", at: Date()))
        var snapshot = await log.snapshot()
        snapshot.swapAt(0, 1)
        try await log.restore(snapshot)
        let status = await log.verify()
        guard case .broken(let index, _) = status else {
            return XCTFail("reorder should break the chain, got \(status)")
        }
        XCTAssertEqual(index, 0)
    }

    func testVerifyDetectsDroppedRecord() async throws {
        let log = AuditLog(rootSecret: root)
        for host in ["a", "b", "c"] {
            try await log.append(entry(host))
        }
        var snapshot = await log.snapshot()
        snapshot.remove(at: 1)
        try await log.restore(snapshot)
        let status = await log.verify()
        XCTAssertFalse(status.isIntact)
    }

    func testVerifyDetectsForgedLink() async throws {
        let log = AuditLog(rootSecret: root)
        try await log.append(entry("a.example"))
        try await log.append(entry("b.example"))
        var snapshot = await log.snapshot()
        let second = snapshot[1]
        snapshot[1] = AuditLog.SealedEntry(
            record: second.record,
            at: second.at,
            epoch: second.epoch,
            link: Data(repeating: 7, count: 32)
        )
        try await log.restore(snapshot)
        let status = await log.verify()
        XCTAssertFalse(status.isIntact)
    }

    func testRestoreKeepsRecordsOpenableAndAdvancesEpoch() async throws {
        let log = AuditLog(rootSecret: root)
        try await log.append(entry("a.example"))
        try await log.append(entry("b.example"))
        let snapshot = await log.snapshot()
        let originalLast = snapshot.last!

        try await log.restore(snapshot)
        // The restored records must still open under their own epoch, not a
        // freshly re-sealed counter.
        let opened = try await log.open(originalLast)
        XCTAssertEqual(opened.host, "b.example")
        let restoredStatus = await log.verify()
        XCTAssertEqual(restoredStatus, .intact(count: 2))

        // The next append must use a new epoch, so a crash cannot reuse a
        // counter with a key that has already sealed data.
        try await log.append(entry("c.example"))
        let after = await log.snapshot()
        XCTAssertGreaterThan(after.last!.epoch, originalLast.epoch)
        let afterStatus = await log.verify()
        XCTAssertEqual(afterStatus, .intact(count: 3))
    }
}

extension AuditLog {
    /// Test-only convenience: the epoch the log is currently sealing under.
    var epochIndexForTesting: UInt32 {
        get async { await schedule.epoch.index }
    }
}
