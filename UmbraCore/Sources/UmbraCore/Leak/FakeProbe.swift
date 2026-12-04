import Foundation

/// A probe that answers from a script instead of from the device.
///
/// One type covers every check so a test can build a whole sweep from a
/// dictionary of behaviours, and can leave a check out simply by not adding it.
/// It is `Sendable` and its behaviour is fixed at construction, so it is safe
/// to hand the same instance to concurrent tasks.
public struct FakeProbe: Sendable {

    /// Which check this fake answers.
    public enum Kind: String, Sendable, CaseIterable {
        case tunnelStatus = "tunnel.up"
        case defaultRoute = "route.default"
        case ipv6Claim = "route.ipv6"
        case dnsClaim = "dns.claimed"
        case dnsTransport = "dns.encrypted"
        case canaryResolution = "dns.canary"
        case killSwitchArmed = "killswitch.armed"
        case failClosedMode = "killswitch.failclosed"
        case proxyBypass = "proxy.bypass"
        case captiveBypass = "captive.bypass"
        case privateWiFiAddress = "wifi.private"
        case keyFreshness = "keys.fresh"
        case logSealed = "log.sealed"
        case clockSanity = "clock.sane"

        public var id: String { rawValue }
    }

    /// What the fake does when measured.
    public enum Behaviour: Sendable {
        /// Answer immediately with this observation.
        case answer(LeakObservation)
        /// Answer after a delay, honouring cancellation.
        case answerAfter(LeakObservation, Duration)
        /// Throw this error.
        case throwError(any Error)
        /// Never answer at all, and ignore cancellation.
        case hang
    }

    public let kind: Kind
    public let behaviour: Behaviour

    public var id: String { kind.id }

    public init(_ kind: Kind, _ behaviour: Behaviour) {
        self.kind = kind
        self.behaviour = behaviour
    }

    // MARK: - Convenience

    public static func passing(_ kind: Kind, _ text: String = "ok") -> FakeProbe {
        FakeProbe(kind, .answer(.pass(text)))
    }

    public static func warning(_ kind: Kind, _ text: String) -> FakeProbe {
        FakeProbe(kind, .answer(.warn(text)))
    }

    public static func failing(_ kind: Kind, _ text: String) -> FakeProbe {
        FakeProbe(kind, .answer(.fail(text)))
    }

    public static func skipping(_ kind: Kind, _ text: String = "not available here") -> FakeProbe {
        FakeProbe(kind, .answer(.skipped(text)))
    }

    public static func slow(_ kind: Kind, _ delay: Duration, _ text: String = "late") -> FakeProbe {
        FakeProbe(kind, .answerAfter(.pass(text), delay))
    }

    public static func throwing(_ kind: Kind, _ error: any Error) -> FakeProbe {
        FakeProbe(kind, .throwError(error))
    }

    public static func hanging(_ kind: Kind) -> FakeProbe {
        FakeProbe(kind, .hang)
    }

    /// One fake per catalogue entry, all passing.
    public static var allPassing: [FakeProbe] {
        Kind.allCases.map { .passing($0) }
    }

    /// One fake per catalogue entry, all failing.
    public static var allFailing: [FakeProbe] {
        Kind.allCases.map { .failing($0, "leaking") }
    }

    // MARK: - Measure

    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        switch behaviour {
        case .answer(let observation):
            return observation
        case .answerAfter(let observation, let delay):
            try await Task.sleep(for: delay)
            return observation
        case .throwError(let error):
            throw error
        case .hang:
            // Deliberately not cancellation-aware: a real probe that ignores
            // cancellation must still be timed out by the engine.
            while true {
                try? await Task.sleep(for: .seconds(3600))
            }
        }
    }
}

// MARK: - Protocol conformance

extension FakeProbe: TunnelStatusProbe, RouteTableProbe, IPv6ClaimProbe,
    DNSClaimProbe, DNSTransportProbe, CanaryResolutionProbe,
    KillSwitchProbe, FailClosedProbe, ProxyBypassProbe, CaptiveBypassProbe,
    PrivateWiFiProbe, KeyFreshnessProbe, LogSealedProbe, ClockSanityProbe {

    public func tunnelStatus(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func defaultRoute(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func ipv6Claim(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func dnsClaim(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func dnsTransport(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func canaryResolution(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func killSwitchArmed(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func failClosedMode(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func proxyBypass(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func captiveBypass(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func privateWiFiAddress(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func keyFreshness(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func logSealed(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
    public func clockSanity(_ context: LeakContext) async throws -> LeakObservation { try await measure(context) }
}

/// A probe error with a message a test can assert on.
public struct ProbeFailure: LocalizedError, Sendable {
    public let message: String

    public init(_ message: String) {
        self.message = message
    }

    public var errorDescription: String? { message }
}
