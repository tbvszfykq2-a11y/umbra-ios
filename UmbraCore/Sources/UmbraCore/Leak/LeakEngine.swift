import Foundation

/// Runs the whole leak catalogue and returns a scored report.
///
/// Three rules shape this type, and all three exist because a leak sweep that
/// lies is worse than no sweep at all:
///
/// 1. **A check with no probe is `skipped`, never `pass`.** A build that
///    cannot see the route table must say so, not report all-clear.
/// 2. **A probe that hangs or throws is `fail`, not silence.** The user gets a
///    result for every catalogue entry, always.
/// 3. **`sweep` never throws.** The caller is a view; it should not have to
///    handle errors to draw a screen.
///
/// Checks run concurrently, each under its own timeout, and the results come
/// back in catalogue order so two runs of the same device are comparable.
public struct LeakEngine: Sendable {

    public struct Configuration: Sendable {
        /// How long one check may take before it is failed as unresponsive.
        public var timeout: Duration

        public init(timeout: Duration = .seconds(4)) {
            self.timeout = timeout
        }

        public static let `default` = Configuration()
    }

    private let probes: [String: any LeakProbe]
    private let configuration: Configuration
    private let now: @Sendable () -> Date

    /// - Parameter probes: one probe per check. Duplicate ids: last wins. Ids
    ///   that are not in the catalogue are kept but never run.
    public init(
        probes: [any LeakProbe],
        configuration: Configuration = .default,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        var indexed: [String: any LeakProbe] = [:]
        for probe in probes { indexed[probe.id] = probe }
        self.probes = indexed
        self.configuration = configuration
        self.now = now
    }

    /// Ids this engine can actually run. Anything in the catalogue outside
    /// this set will come back `skipped`.
    public var registeredIDs: Set<String> { Set(probes.keys) }

    public func hasProbe(for id: String) -> Bool { probes[id] != nil }

    /// Runs every check and returns a scored report. Never throws.
    ///
    /// Cancelling the calling task does not lose the report: checks that had
    /// not started, or were mid-flight, come back `skipped` and the partial
    /// report is still scored and returned.
    public func sweep(
        keySchedule: KeySchedule,
        checks: [LeakCheck] = LeakCatalogue.all
    ) async -> LeakReport {
        let startedAt = now()
        let context = LeakContext(keySchedule: keySchedule, now: now)

        var collected: [String: LeakCheckResult] = [:]
        await withTaskGroup(of: LeakCheckResult.self) { group in
            for check in checks {
                group.addTask { await self.result(for: check, context: context) }
            }
            for await result in group {
                collected[result.check.id] = result
            }
        }

        // Catalogue order, not completion order: a report is a document, and
        // two reports of the same device should line up.
        let ordered = checks.compactMap { collected[$0.id] }
        let score = LeakScoring.score(ordered)
        return LeakReport(
            startedAt: startedAt,
            results: ordered,
            score: score,
            grade: Self.grade(score: score, results: ordered)
        )
    }

    /// Delegates to the single grading rule in `LeakScoring`, which already
    /// caps an A at B when any check was skipped. Kept as a named entry point
    /// so the engine reads as one story.
    static func grade(score: Int, results: [LeakCheckResult]) -> Grade {
        LeakScoring.grade(score: score, results: results)
    }

    // MARK: - One check

    enum Race: Sendable {
        case observation(LeakObservation)
        case failed(String)
        case timedOut
        case cancelled
    }

    private func result(for check: LeakCheck, context: LeakContext) async -> LeakCheckResult {
        let at = now()

        if Task.isCancelled {
            return LeakCheckResult(
                check: check,
                outcome: .skipped,
                confidence: .unavailable,
                observed: "Sweep was cancelled before this check ran.",
                at: at
            )
        }

        guard let probe = probes[check.id] else {
            return LeakCheckResult(
                check: check,
                outcome: .skipped,
                confidence: .unavailable,
                observed: "No probe for \(check.id) in this build, so the check did not run.",
                at: at
            )
        }

        switch await race(probe, context: context) {
        case .observation(let observation):
            return LeakCheckResult(
                check: check,
                outcome: observation.outcome,
                confidence: observation.confidence,
                observed: observation.observed,
                at: at
            )
        case .failed(let text):
            return LeakCheckResult(
                check: check,
                outcome: .fail,
                confidence: .unavailable,
                observed: "Probe threw: \(text)",
                at: at
            )
        case .timedOut:
            return LeakCheckResult(
                check: check,
                outcome: .fail,
                confidence: .unavailable,
                observed: "No answer within \(Self.seconds(configuration.timeout)).",
                at: at
            )
        case .cancelled:
            return LeakCheckResult(
                check: check,
                outcome: .skipped,
                confidence: .unavailable,
                observed: "Sweep was cancelled while this check was running.",
                at: at
            )
        }
    }

    /// Runs the probe against the timeout, first answer wins.
    ///
    /// The probe runs in an unstructured task so a probe that ignores
    /// cancellation is *abandoned* rather than awaited — a task group would
    /// block on it forever. The loser is cancelled either way.
    private func race(_ probe: any LeakProbe, context: LeakContext) async -> Race {
        let timeout = configuration.timeout
        let box = RaceBox()

        let probeTask = Task<Race, Never> {
            do {
                return .observation(try await probe.measure(context))
            } catch {
                return .failed(Self.describe(error))
            }
        }
        let timeoutTask = Task<Void, Never> {
            try? await Task.sleep(for: timeout)
        }

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                box.attach(continuation)
                Task {
                    let answer = await probeTask.value
                    timeoutTask.cancel()
                    box.finish(answer)
                }
                Task {
                    await timeoutTask.value
                    box.finish(.timedOut)
                }
            }
        } onCancel: {
            probeTask.cancel()
            timeoutTask.cancel()
            box.finish(.cancelled)
        }
    }

    private static func describe(_ error: any Error) -> String {
        if let localized = (error as? any LocalizedError)?.errorDescription {
            return localized
        }
        return String(describing: error)
    }

    private static func seconds(_ duration: Duration) -> String {
        let components = duration.components
        let value = Double(components.seconds) + Double(components.attoseconds) / 1e18
        return String(format: "%.1fs", value)
    }
}

/// First-answer-wins latch for one check.
///
/// A continuation can only be resumed once, and the probe, the timeout and a
/// cancellation can all arrive at the same moment, so the winner is decided
/// under a lock.
private final class RaceBox: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<LeakEngine.Race, Never>?
    private var decided: LeakEngine.Race?

    func attach(_ continuation: CheckedContinuation<LeakEngine.Race, Never>) {
        lock.lock()
        if let decided {
            lock.unlock()
            continuation.resume(returning: decided)
            return
        }
        self.continuation = continuation
        lock.unlock()
    }

    func finish(_ answer: LeakEngine.Race) {
        lock.lock()
        guard decided == nil else {
            lock.unlock()
            return
        }
        decided = answer
        let waiting = continuation
        continuation = nil
        lock.unlock()
        waiting?.resume(returning: answer)
    }
}

// MARK: - Display order

extension LeakReport {
    /// Results in the order a person should read them: failures, then
    /// warnings, then checks that never ran, then passes. Catalogue order
    /// inside each band.
    ///
    /// The engine hands back catalogue order; the view layer calls this.
    public var orderedForDisplay: [LeakCheckResult] {
        let rank: [CheckOutcome: Int] = [.fail: 0, .warn: 1, .skipped: 2, .pass: 3]
        let index = Dictionary(
            uniqueKeysWithValues: LeakCatalogue.all.enumerated().map { ($1.id, $0) }
        )
        return results.sorted { lhs, rhs in
            let left = rank[lhs.outcome] ?? 4
            let right = rank[rhs.outcome] ?? 4
            if left != right { return left < right }
            return (index[lhs.check.id] ?? .max) < (index[rhs.check.id] ?? .max)
        }
    }

    /// Checks that never ran. A report with any of these cannot be a clean
    /// bill of health.
    public var skipped: [LeakCheckResult] { results.filter { $0.outcome == .skipped } }

    public var hasSkipped: Bool { results.contains { $0.outcome == .skipped } }
}
