import Foundation

/// What a probe saw.
///
/// A probe never returns a bare `Bool`. It returns an outcome, a confidence and
/// the observation that justifies both, so the UI can show *why* a check
/// failed and the user can argue with it.
public struct LeakObservation: Sendable, Equatable {
    public let outcome: CheckOutcome
    public let confidence: CheckConfidence
    public let observed: String

    public init(outcome: CheckOutcome, confidence: CheckConfidence, observed: String) {
        self.outcome = outcome
        self.confidence = confidence
        self.observed = observed
    }

    /// Observed directly, this run.
    public static func pass(_ observed: String, confidence: CheckConfidence = .measured) -> LeakObservation {
        LeakObservation(outcome: .pass, confidence: confidence, observed: observed)
    }

    /// Observed, but not clean.
    public static func warn(_ observed: String, confidence: CheckConfidence = .measured) -> LeakObservation {
        LeakObservation(outcome: .warn, confidence: confidence, observed: observed)
    }

    /// Observed, and leaking.
    public static func fail(_ observed: String, confidence: CheckConfidence = .measured) -> LeakObservation {
        LeakObservation(outcome: .fail, confidence: confidence, observed: observed)
    }

    /// The probe exists but could not answer here. Never a pass.
    public static func skipped(_ observed: String) -> LeakObservation {
        LeakObservation(outcome: .skipped, confidence: .unavailable, observed: observed)
    }
}

/// Everything a probe is allowed to know about the sweep.
///
/// Passed in rather than reached for, so a probe has no ambient state and a
/// test can hand it a fixed clock and a throwaway key schedule.
public struct LeakContext: Sendable {
    /// The live key schedule, for the freshness check. Read-only: the sweep
    /// reports on rotation, it does not force one.
    public let keySchedule: KeySchedule
    public let now: @Sendable () -> Date

    public init(keySchedule: KeySchedule, now: @escaping @Sendable () -> Date = { Date() }) {
        self.keySchedule = keySchedule
        self.now = now
    }
}

/// The base every probe shares.
///
/// `measure` is the only thing the engine calls. Each concrete protocol below
/// supplies a default `measure` that forwards to its own named method, so a
/// real probe implements one method and a fake can implement any subset.
public protocol LeakProbe: Sendable {
    /// The `LeakCheck.id` this probe answers. Must match a catalogue entry.
    var id: String { get }
    func measure(_ context: LeakContext) async throws -> LeakObservation
}

// MARK: - Tunnel

/// `tunnel.up` — is the provider carrying traffic at all.
public protocol TunnelStatusProbe: LeakProbe {
    func tunnelStatus(_ context: LeakContext) async throws -> LeakObservation
}

extension TunnelStatusProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await tunnelStatus(context)
    }
}

/// `route.default` — is the default route claimed by the tunnel interface.
public protocol RouteTableProbe: LeakProbe {
    func defaultRoute(_ context: LeakContext) async throws -> LeakObservation
}

extension RouteTableProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await defaultRoute(context)
    }
}

/// `route.ipv6` — is IPv6 claimed inside the tunnel, or off entirely.
public protocol IPv6ClaimProbe: LeakProbe {
    func ipv6Claim(_ context: LeakContext) async throws -> LeakObservation
}

extension IPv6ClaimProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await ipv6Claim(context)
    }
}

// MARK: - DNS

/// `dns.claimed` — is DNS answered inside the tunnel.
public protocol DNSClaimProbe: LeakProbe {
    func dnsClaim(_ context: LeakContext) async throws -> LeakObservation
}

extension DNSClaimProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await dnsClaim(context)
    }
}

/// `dns.encrypted` — is the resolver transport DoH/DoT rather than UDP 53.
public protocol DNSTransportProbe: LeakProbe {
    func dnsTransport(_ context: LeakContext) async throws -> LeakObservation
}

extension DNSTransportProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await dnsTransport(context)
    }
}

/// `dns.canary` — does the canary name resolve to the sink the tunnel installs.
public protocol CanaryResolutionProbe: LeakProbe {
    func canaryResolution(_ context: LeakContext) async throws -> LeakObservation
}

extension CanaryResolutionProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await canaryResolution(context)
    }
}

// MARK: - Kill switch

/// `killswitch.armed` — is the on-demand rule plus include-all-networks set.
public protocol KillSwitchProbe: LeakProbe {
    func killSwitchArmed(_ context: LeakContext) async throws -> LeakObservation
}

extension KillSwitchProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await killSwitchArmed(context)
    }
}

/// `killswitch.failclosed` — does the provider hold traffic on error.
public protocol FailClosedProbe: LeakProbe {
    func failClosedMode(_ context: LeakContext) async throws -> LeakObservation
}

extension FailClosedProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await failClosedMode(context)
    }
}

// MARK: - Bypasses

/// `proxy.bypass` — is a stale system proxy sending traffic around the tunnel.
public protocol ProxyBypassProbe: LeakProbe {
    func proxyBypass(_ context: LeakContext) async throws -> LeakObservation
}

extension ProxyBypassProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await proxyBypass(context)
    }
}

/// `captive.bypass` — is the captive-portal exception scoped or permanent.
public protocol CaptiveBypassProbe: LeakProbe {
    func captiveBypass(_ context: LeakContext) async throws -> LeakObservation
}

extension CaptiveBypassProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await captiveBypass(context)
    }
}

// MARK: - Link layer

/// `wifi.private` — is the current network's private address on.
public protocol PrivateWiFiProbe: LeakProbe {
    func privateWiFiAddress(_ context: LeakContext) async throws -> LeakObservation
}

extension PrivateWiFiProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await privateWiFiAddress(context)
    }
}

// MARK: - Local state

/// `keys.fresh` — is key material inside its byte and time budget.
///
/// Reads `KeySchedule.health` through the context rather than owning a
/// schedule, so the sweep sees the same schedule the record layer seals under.
public protocol KeyFreshnessProbe: LeakProbe {
    func keyFreshness(_ context: LeakContext) async throws -> LeakObservation
}

extension KeyFreshnessProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await keyFreshness(context)
    }
}

/// `log.sealed` — is the audit log sealed with a keychain-backed key.
public protocol LogSealedProbe: LeakProbe {
    func logSealed(_ context: LeakContext) async throws -> LeakObservation
}

extension LogSealedProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await logSealed(context)
    }
}

/// `clock.sane` — is the device clock close to the newest signed log entry.
public protocol ClockSanityProbe: LeakProbe {
    func clockSanity(_ context: LeakContext) async throws -> LeakObservation
}

extension ClockSanityProbe {
    public func measure(_ context: LeakContext) async throws -> LeakObservation {
        try await clockSanity(context)
    }
}

// MARK: - Canary

/// The canary the sweep resolves.
///
/// `.invalid` is reserved by RFC 2606 and never resolves publicly, so *any*
/// answer proves something intercepted the query. The sink is in the RFC 2544
/// benchmarking range for the same reason: it is never a real destination, so
/// a canary that resolves to it can only have come from the tunnel resolver.
public enum LeakCanary {
    /// The name the tunnel resolver is configured to answer.
    public static let name = "canary.umbra.invalid"

    /// The IPv4 sink the tunnel installs for the canary.
    public static let sinkIPv4 = "198.18.0.1"

    /// The IPv6 sink the tunnel installs for the canary.
    public static let sinkIPv6 = "fd00::1"

    /// Every address the canary is allowed to resolve to.
    public static let sinkAddresses: Set<String> = [sinkIPv4, sinkIPv6]
}
