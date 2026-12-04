import XCTest
import CryptoKit
@testable import UmbraCore

final class KeyScheduleTests: XCTestCase {

    private let root = Data(repeating: 0x11, count: 32)

    func testStartsAtRequestedEpoch() async {
        let schedule = KeySchedule(rootSecret: root, purpose: .auditLog, startingEpoch: 4)
        let epoch = await schedule.epoch
        XCTAssertEqual(epoch.index, 4)
        XCTAssertEqual(epoch.key.bitCount, 256)
    }

    func testRotateAdvancesEpochAndChangesKey() async {
        let schedule = KeySchedule(rootSecret: root, purpose: .auditLog)
        let before = await schedule.epoch
        let after = await schedule.rotate()
        XCTAssertEqual(after.index, before.index + 1)
        XCTAssertNotEqual(after.key.data, before.key.data)
        let rotations = await schedule.rotationCount
        XCTAssertEqual(rotations, 1)
    }

    func testByteBudgetTriggersRotation() async {
        let schedule = KeySchedule(
            rootSecret: root,
            purpose: .captureBuffer,
            policy: .init(byteBudget: 100, interval: 3600)
        )
        await schedule.recordSealed(bytes: 60)
        var due = await schedule.shouldRotate()
        XCTAssertFalse(due)
        await schedule.recordSealed(bytes: 60)
        due = await schedule.shouldRotate()
        XCTAssertTrue(due)
    }

    func testTimeBudgetTriggersRotation() async {
        let schedule = KeySchedule(
            rootSecret: root,
            purpose: .captureBuffer,
            policy: .init(byteBudget: .max, interval: 60)
        )
        let later = Date().addingTimeInterval(61)
        let due = await schedule.shouldRotate(now: later)
        XCTAssertTrue(due)
    }

    func testEpochForSealingRotatesWhenDue() async {
        let schedule = KeySchedule(
            rootSecret: root,
            purpose: .captureBuffer,
            policy: .init(byteBudget: 1, interval: 3600)
        )
        let first = await schedule.epochForSealing()
        await schedule.recordSealed(bytes: 1)
        let second = await schedule.epochForSealing()
        XCTAssertEqual(second.index, first.index + 1)
    }

    func testEpochForSealingDoesNotRotateWhenFresh() async {
        let schedule = KeySchedule(rootSecret: root, purpose: .captureBuffer)
        let first = await schedule.epochForSealing()
        let second = await schedule.epochForSealing()
        XCTAssertEqual(first.index, second.index)
    }

    func testHealthReportsDueAtBudget() async {
        let schedule = KeySchedule(
            rootSecret: root,
            purpose: .captureBuffer,
            policy: .init(byteBudget: 10, interval: 3600)
        )
        await schedule.recordSealed(bytes: 10)
        let health = await schedule.health()
        XCTAssertTrue(health.isDue)
        XCTAssertEqual(health.band, .due)
        XCTAssertEqual(health.utilisation, 1.0, accuracy: 0.0001)
    }

    func testHealthBands() async {
        let schedule = KeySchedule(
            rootSecret: root,
            purpose: .captureBuffer,
            policy: .init(byteBudget: 100, interval: 3600)
        )
        var health = await schedule.health()
        XCTAssertEqual(health.band, .fresh)
        await schedule.recordSealed(bytes: 70)
        health = await schedule.health()
        XCTAssertEqual(health.band, .warm)
    }

    func testRotationResetsByteCounter() async {
        let schedule = KeySchedule(
            rootSecret: root,
            purpose: .captureBuffer,
            policy: .init(byteBudget: 100, interval: 3600)
        )
        await schedule.recordSealed(bytes: 100)
        await schedule.rotate()
        let health = await schedule.health()
        XCTAssertEqual(health.utilisation, 0, accuracy: 0.0001)
        XCTAssertFalse(health.isDue)
    }
}
