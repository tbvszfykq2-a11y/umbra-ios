import Foundation

/// How much a check's result can be trusted.
///
/// This exists because a privacy tool that reports "all clear" from a check it
/// could not actually run is worse than one that admits the gap.
public enum CheckConfidence: String, Codable, Sendable {
    /// Observed directly on this device, this run.
    case measured
    /// Inferred from configuration rather than observed traffic.
    case inferred
    /// Could not be run in this environment.
    case unavailable

    public var label: String {
        switch self {
        case .measured: return "measured"
        case .inferred: return "inferred"
        case .unavailable: return "not run"
        }
    }
}

public enum CheckOutcome: String, Codable, Sendable {
    case pass
    case warn
    case fail
    case skipped

    public var label: String {
        switch self {
        case .pass: return "pass"
        case .warn: return "warn"
        case .fail: return "fail"
        case .skipped: return "skipped"
        }
    }
}

/// One leak check.
public struct LeakCheck: Identifiable, Codable, Sendable, Hashable {
    public let id: String
    public let title: String
    /// What a failure would actually mean for the user, in plain words.
    public let consequence: String
    /// The technique used, so the result can be argued with.
    public let method: String
    public let weight: Int

    public init(id: String, title: String, consequence: String, method: String, weight: Int) {
        self.id = id
        self.title = title
        self.consequence = consequence
        self.method = method
        self.weight = weight
    }
}

public struct LeakCheckResult: Identifiable, Codable, Sendable, Hashable {
    public var id: String { check.id }
    public let check: LeakCheck
    public let outcome: CheckOutcome
    public let confidence: CheckConfidence
    public let observed: String
    public let at: Date

    public init(
        check: LeakCheck,
        outcome: CheckOutcome,
        confidence: CheckConfidence,
        observed: String,
        at: Date = Date()
    ) {
        self.check = check
        self.outcome = outcome
        self.confidence = confidence
        self.observed = observed
        self.at = at
    }
}

/// A whole sweep.
public struct LeakReport: Codable, Sendable, Identifiable {
    public let id: UUID
    public let startedAt: Date
    public let finishedAt: Date
    public let results: [LeakCheckResult]
    public let score: Int
    public let grade: Grade

    public init(
        id: UUID = UUID(),
        startedAt: Date,
        finishedAt: Date = Date(),
        results: [LeakCheckResult],
        score: Int,
        grade: Grade
    ) {
        self.id = id
        self.startedAt = startedAt
        self.finishedAt = finishedAt
        self.results = results
        self.score = score
        self.grade = grade
    }

    public var failures: [LeakCheckResult] { results.filter { $0.outcome == .fail } }
    public var warnings: [LeakCheckResult] { results.filter { $0.outcome == .warn } }
}

public enum Grade: String, Codable, Sendable, CaseIterable {
    case a, b, c, d, f

    public var label: String { rawValue.uppercased() }

    public var summary: String {
        switch self {
        case .a: return "Nothing found. Keep the tunnel on."
        case .b: return "Minor gaps. Read the warnings."
        case .c: return "Real gaps. Fix the failures before trusting this network."
        case .d: return "Leaking in more than one place."
        case .f: return "Assume this device is visible."
        }
    }
}
