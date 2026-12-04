import XCTest
@testable import UmbraCore

final class LeakEngineTests: XCTestCase {

    private func schedule() -> KeySchedule {
        KeySchedule(rootSecret: Data(repeating: 0x5A, count: 32), purpose: .leakReport)
    }

    private func engine(
        _ probes: [FakeProbe],
        timeout: Duration = .seconds(4)
    ) -> LeakEngine {
        LeakEngine(probes: probes, configuration: .init(timeout: timeout))
    }

    private func outcome(_ report: LeakReport, _ id: String) -> CheckOutcome? {
        report.results.first { $0.check.id == id }?.outcome
    }

    // MARK: - Happy path

    func testAllPassGradesA() async {
        let report = await engine(FakeProbe.allPassing).sweep(keySchedule: schedule())
        XCTAssertEqual(report.results.count, LeakCatalogue.all.count)
        XCTAssertTrue(report.results.allSatisfy { $0.outcome == .pass })
        XCTAssertEqual(report.score, 100)
        XCTAssertEqual(report.grade, .a)
        XCTAssertFalse(report.hasSkipped)
    }

    func testAllFailGradesF() async {
        let report = await engine(FakeProbe.allFailing).sweep(keySchedule: schedule())
        XCTAssertEqual(report.results.count, LeakCatalogue.all.count)
        XCTAssertTrue(report.results.allSatisfy { $0.outcome == .fail })
        XCTAssertEqual(report.score, 0)
        XCTAssertEqual(report.grade, .f)
    }

    // MARK: - Missing probe

    func testMissingProbeIsSkippedNotPass() async {
        let probes = FakeProbe.allPassing.filter { $0.kind != .defaultRoute }
        let report = await engine(probes).sweep(keySchedule: schedule())

        XCTAssertEqual(outcome(report, "route.default"), .skipped)
        let skipped = report.results.first { $0.check.id == "route.default" }
        XCTAssertEqual(skipped?.confidence, .unavailable)
        XCTAssertTrue(skipped?.observed.contains("No probe") == true)
        // Everything else still ran.
        XCTAssertEqual(report.results.filter { $0.outcome == .pass }.count, LeakCatalogue.all.count - 1)
    }

    func testEmptyEngineSkipsEveryCheck() async {
        let report = await engine([]).sweep(keySchedule: schedule())
        XCTAssertEqual(report.results.count, LeakCatalogue.all.count)
        XCTAssertTrue(report.results.allSatisfy { $0.outcome == .skipped })
        XCTAssertEqual(report.score, 50)
        XCTAssertNotEqual(report.grade, .a)
    }

    func testReportWithAnySkippedCheckCannotGradeA() async {
        // One light check missing, everything else perfect.
        let probes = FakeProbe.allPassing.filter { $0.kind != .clockSanity }
        let report = await engine(probes).sweep(keySchedule: schedule())

        XCTAssertTrue(report.hasSkipped)
        XCTAssertEqual(report.skipped.count, 1)
        XCTAssertNotEqual(report.grade, .a)
        XCTAssertGreaterThanOrEqual(report.score, 95)
    }

    // MARK: - Timeout

    func testTimeoutBecomesFail() async {
        var probes = FakeProbe.allPassing
        probes.append(.hanging(.canaryResolution))
        let report = await engine(probes, timeout: .milliseconds(120)).sweep(keySchedule: schedule())

        XCTAssertEqual(outcome(report, "dns.canary"), .fail)
        let failed = report.results.first { $0.check.id == "dns.canary" }
        XCTAssertTrue(failed?.observed.contains("No answer within") == true)
        XCTAssertEqual(failed?.confidence, .unavailable)
        // A slow-but-answering probe under the timeout still passes.
        XCTAssertEqual(outcome(report, "tunnel.up"), .pass)
    }

    func testSlowProbeUnderTimeoutPasses() async {
        var probes = FakeProbe.allPassing
        probes.append(.slow(.clockSanity, .milliseconds(20)))
        let report = await engine(probes, timeout: .seconds(2)).sweep(keySchedule: schedule())
        XCTAssertEqual(outcome(report, "clock.sane"), .pass)
    }

    // MARK: - Throwing probe

    func testThrowingProbeBecomesFailWithText() async {
        var probes = FakeProbe.allPassing
        probes.append(.throwing(.logSealed, ProbeFailure("keychain locked")))
        let report = await engine(probes).sweep(keySchedule: schedule())

        XCTAssertEqual(outcome(report, "log.sealed"), .fail)
        let failed = report.results.first { $0.check.id == "log.sealed" }
        XCTAssertTrue(failed?.observed.contains("keychain locked") == true)
    }

    func testNonLocalizedErrorStillProducesText() async {
        struct Opaque: Error {}
        var probes = FakeProbe.allPassing
        probes.append(.throwing(.proxyBypass, Opaque()))
        let report = await engine(probes).sweep(keySchedule: schedule())

        XCTAssertEqual(outcome(report, "proxy.bypass"), .fail)
        XCTAssertFalse(report.results.first { $0.check.id == "proxy.bypass" }!.observed.isEmpty)
    }

    // MARK: - Cancellation

    func testCancellationReturnsPartialReportWithoutThrowing() async {
        var probes = FakeProbe.allPassing
        probes.append(.hanging(.canaryResolution))
        let engine = engine(probes, timeout: .seconds(30))

        let sched = schedule()
        let task = Task { await engine.sweep(keySchedule: sched) }
        try? await Task.sleep(for: .milliseconds(60))
        task.cancel()
        let report = await task.value

        XCTAssertEqual(report.results.count, LeakCatalogue.all.count)
        XCTAssertEqual(outcome(report, "dns.canary"), .skipped)
        XCTAssertTrue(report.results.first { $0.check.id == "dns.canary" }!.observed.contains("cancelled"))
    }

    func testAlreadyCancelledTaskSkipsEverything() async {
        let engine = engine(FakeProbe.allPassing)
        let sched = schedule()
        let task = Task { () -> LeakReport in
            withUnsafeCurrentTask { $0?.cancel() }
            return await engine.sweep(keySchedule: sched)
        }
        let report = await task.value
        XCTAssertEqual(report.results.count, LeakCatalogue.all.count)
        XCTAssertTrue(report.results.allSatisfy { $0.outcome == .skipped })
    }

    // MARK: - Ordering and shape

    func testResultsComeBackInCatalogueOrder() async {
        var probes = FakeProbe.allPassing
        probes.append(.failing(.tunnelStatus, "down"))
        let report = await engine(probes).sweep(keySchedule: schedule())
        XCTAssertEqual(report.results.map(\.check.id), LeakCatalogue.all.map(\.id))
    }

    func testDisplayOrderPutsFailuresFirst() async {
        var probes = FakeProbe.allPassing
        probes.append(.failing(.clockSanity, "skewed"))
        probes.append(.warning(.privateWiFiAddress, "fixed address"))
        let report = await engine(probes).sweep(keySchedule: schedule())

        let ordered = report.orderedForDisplay.map(\.outcome)
        XCTAssertEqual(ordered.first, .fail)
        XCTAssertEqual(ordered[1], .warn)
        XCTAssertEqual(ordered.last, .pass)
        // Catalogue order is preserved inside a band.
        XCTAssertEqual(report.orderedForDisplay.first?.check.id, "clock.sane")
    }

    func testReportCarriesTimingAndScore() async {
        let report = await engine(FakeProbe.allPassing).sweep(keySchedule: schedule())
        XCTAssertLessThanOrEqual(report.startedAt, report.finishedAt)
        XCTAssertEqual(report.score, LeakScoring.score(report.results))
        XCTAssertEqual(report.grade, LeakScoring.grade(score: report.score, results: report.results))
    }

    // MARK: - Catalogue coverage

    func testEveryCatalogueCheckHasAFakeKind() {
        let ids = Set(FakeProbe.Kind.allCases.map(\.id))
        for check in LeakCatalogue.all {
            XCTAssertTrue(ids.contains(check.id), "no fake probe kind for \(check.id)")
        }
        XCTAssertEqual(ids.count, LeakCatalogue.all.count)
    }

    func testRegisteredIDsReflectProbes() {
        let engine = engine([.passing(.tunnelStatus)])
        XCTAssertTrue(engine.hasProbe(for: "tunnel.up"))
        XCTAssertFalse(engine.hasProbe(for: "route.default"))
        XCTAssertEqual(engine.registeredIDs, ["tunnel.up"])
    }

    func testCanarySinkIsNotARoutableAddress() {
        XCTAssertTrue(LeakCanary.name.hasSuffix(".invalid"))
        XCTAssertTrue(LeakCanary.sinkAddresses.contains(LeakCanary.sinkIPv4))
        XCTAssertTrue(LeakCanary.sinkAddresses.contains(LeakCanary.sinkIPv6))
    }
}
