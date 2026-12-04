import Foundation

/// What the tunnel does with a given app's traffic.
///
/// `block` is the only mode that is enforced by dropping the flow before it
/// leaves the device. `allow` and `tunnel` both pass traffic; the difference
/// is what the audit log records and whether the app is subject to the
/// strict-metadata rules.
public enum AppPolicy: String, Codable, Sendable, CaseIterable {
    /// Pass traffic, log destinations.
    case allow
    /// Pass traffic, log destinations, strip as much metadata as the stack can.
    case tunnel
    /// Drop every flow. The app sees a dead network.
    case block

    public var label: String {
        switch self {
        case .allow: return "Allow"
        case .tunnel: return "Tunnel"
        case .block: return "Block"
        }
    }

    public var detail: String {
        switch self {
        case .allow: return "Traffic passes and is logged."
        case .tunnel: return "Traffic passes, logged, metadata minimised."
        case .block: return "Every connection is dropped."
        }
    }
}

/// A per-app rule. Keyed by bundle identifier because that is the only stable
/// handle the packet layer can recover from a flow.
public struct AppRule: Codable, Sendable, Identifiable, Hashable {
    public var id: String { bundleID }
    public let bundleID: String
    public var displayName: String
    public var policy: AppPolicy
    /// Set when the rule was created by the first-run sweep rather than by hand.
    public var isDefault: Bool

    public init(
        bundleID: String,
        displayName: String,
        policy: AppPolicy,
        isDefault: Bool = false
    ) {
        self.bundleID = bundleID
        self.displayName = displayName
        self.policy = policy
        self.isDefault = isDefault
    }
}

/// The default posture for an app the user has never seen before.
///
/// Default-deny is the honest choice for a privacy tool: a new app that cannot
/// reach the network is a visible problem, whereas a new app that silently
/// phones home is an invisible one.
public enum DefaultPosture: String, Codable, Sendable, CaseIterable {
    case deny
    case allow

    public var label: String {
        switch self {
        case .deny: return "Block new apps"
        case .allow: return "Allow new apps"
        }
    }

    public var detail: String {
        switch self {
        case .deny: return "An app you have not classified cannot reach the network."
        case .allow: return "An app you have not classified passes and is logged."
        }
    }
}
