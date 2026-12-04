import Foundation

/// The single source of truth for what the tunnel is doing.
///
/// Deliberately small. Every state maps to exactly one sentence the UI can
/// show and exactly one signal colour, so the app can never render a state
/// that has no words.
public enum TunnelState: String, Codable, Sendable, CaseIterable {
    /// No configuration installed yet.
    case unconfigured
    /// Configured, not running.
    case idle
    /// Provider is starting, network settings not yet applied.
    case starting
    /// Fully up: routes claimed, DNS claimed, kill switch armed.
    case active
    /// Up, but a subsystem is degraded (stale resolver, key rotation due).
    case degraded
    /// Provider stopped by the user.
    case stopping
    /// Provider stopped by the system, will be restarted by on-demand.
    case interrupted
    /// Provider failed. Traffic is blocked, not leaking.
    case failed

    public var isUp: Bool {
        self == .active || self == .degraded
    }

    /// True when traffic is being held rather than allowed out in the clear.
    public var isBlocking: Bool {
        switch self {
        case .starting, .interrupted, .failed: return true
        default: return false
        }
    }

    public var headline: String {
        switch self {
        case .unconfigured: return "Not set up"
        case .idle: return "Off"
        case .starting: return "Starting"
        case .active: return "Protected"
        case .degraded: return "Protected, degraded"
        case .stopping: return "Stopping"
        case .interrupted: return "Reconnecting"
        case .failed: return "Failed, traffic held"
        }
    }

    public var detail: String {
        switch self {
        case .unconfigured:
            return "Install the tunnel profile to begin."
        case .idle:
            return "Traffic is going out in the clear."
        case .starting:
            return "Claiming routes and DNS. Nothing escapes yet."
        case .active:
            return "All traffic is inside the tunnel and DNS is encrypted."
        case .degraded:
            return "Tunnel is up but a check needs attention."
        case .stopping:
            return "Releasing routes."
        case .interrupted:
            return "The system stopped the tunnel. On-demand is bringing it back."
        case .failed:
            return "The tunnel could not start. Traffic is held, not leaked."
        }
    }
}

/// Why the last transition happened. Kept separate from `TunnelState` so the
/// UI can explain a state without the state itself carrying prose.
public enum TunnelTransitionReason: String, Codable, Sendable {
    case userStarted
    case userStopped
    case onDemand
    case networkChanged
    case sleepWake
    case providerError
    case configurationChanged
    case watchdogRestart
    case unknown
}

/// A single transition, appended to the in-memory ring buffer and, if the
/// audit log is unlocked, to the signed log.
public struct TunnelTransition: Codable, Sendable, Identifiable {
    public let id: UUID
    public let state: TunnelState
    public let reason: TunnelTransitionReason
    public let at: Date
    public let note: String?

    public init(
        id: UUID = UUID(),
        state: TunnelState,
        reason: TunnelTransitionReason,
        at: Date = Date(),
        note: String? = nil
    ) {
        self.id = id
        self.state = state
        self.reason = reason
        self.at = at
        self.note = note
    }
}
