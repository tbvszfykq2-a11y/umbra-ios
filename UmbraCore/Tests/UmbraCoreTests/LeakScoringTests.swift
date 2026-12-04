import XCTest
@testable import UmbraCore

final class LeakScoringTests: XCTestCase {

    private func result(_ id: String, _ outcome: CheckOutcome, confidence: CheckConfidence = .measured) -> LeakCheckResult {
        LeakCheckResult(
            check: LeakCatalogue.check(id: id)!,
            outcome: outcome,
            confidence: confidence,
            observed: "test"
        )
    }

    func testAllPassScoresHundred() {
        let results = LeakCatalogue.all.map { result($0.id, .pass) }
        XCTAssertEqual(LeakScoring.score(results), 100)
        XCTAssertEqual(LeakScoring.grade(score: 100, results: results), .a)
    }

    func testAllFailScoresZero() {
        let results = LeakCatalogue.all.map { result($0.id, .fail) }
        XCTAssertEqual(LeakScoring.score(results), 0)
        XCTAssertEqual(LeakScoring.grade(score: 0, results: results), .f)
    }

    func testSkippedScoresHalfCredit() {
        let results = LeakCatalogue.all.map { result($0.id, .skipped, confidence: .unavailable) }
        XCTAssertEqual(LeakScoring.score(results), 50)
        // Half credit everywhere cannot reach an A.
        XCTAssertNotEqual(LeakScoring.grade(score: 50, results: results), .a)
    }

    func testWarnScoresHalfCredit() {
        let results = LeakCatalogue.all.map { result($0.id, .warn) }
        XCTAssertEqual(LeakScoring.score(results), 50)
    }

    func testHeavyFailureCapsGrade() {
        // Everything passes except the heaviest check.
        var results = LeakCatalogue.all.map { result($0.id, .pass) }
        results[0] = result("tunnel.up", .fail)
        let score = LeakScoring.score(results)
        XCTAssertGreaterThan(score, 60)
        XCTAssertEqual(LeakScoring.grade(score: score, results: results), .d)
    }

    func testTwoHeavyFailuresGradeF() {
        var results = LeakCatalogue.all.map { result($0.id, .pass) }
        results[0] = result("tunnel.up", .fail)
        results[1] = result("route.default", .fail)
        let score = LeakScoring.score(results)
        XCTAssertEqual(LeakScoring.grade(score: score, results: results), .f)
    }

    func testLightFailureDoesNotCapGrade() {
        var results = LeakCatalogue.all.map { result($0.id, .pass) }
        results[results.count - 1] = result("clock.sane", .fail)
        let score = LeakScoring.score(results)
        XCTAssertEqual(LeakScoring.grade(score: score, results: results), .a)
    }

    func testEmptyResultsScoreZero() {
        XCTAssertEqual(LeakScoring.score([]), 0)
    }

    func testCatalogueIdsAreUnique() {
        let ids = LeakCatalogue.all.map(\.id)
        XCTAssertEqual(Set(ids).count, ids.count)
    }

    func testEveryCheckHasConsequenceAndMethod() {
        for check in LeakCatalogue.all {
            XCTAssertFalse(check.consequence.isEmpty, "\(check.id) has no consequence")
            XCTAssertFalse(check.method.isEmpty, "\(check.id) has no method")
            XCTAssertGreaterThan(check.weight, 0)
        }
    }

    func testReportCarriesFailuresAndWarnings() {
        let results = [
            result("tunnel.up", .pass),
            result("dns.claimed", .fail),
            result("clock.sane", .warn)
        ]
        let report = LeakScoring.report(results: results, startedAt: Date())
        XCTAssertEqual(report.failures.count, 1)
        XCTAssertEqual(report.warnings.count, 1)
        XCTAssertEqual(report.failures.first?.check.id, "dns.claimed")
    }
}
