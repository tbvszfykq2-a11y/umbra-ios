import Foundation

/// The message channel between the container app and the tunnel extension.
///
/// These live in `UmbraCore` rather than in the app target because *both*
/// processes have to agree on them. When they lived in the app, the extension
/// could not see the type at all and the channel was one-sided.
///
/// The channel is deliberately tiny and string-keyed: it is a control plane,
/// not a data plane. Nothing here carries packet bytes.
public enum ProviderMessage: String, Codable, Sendable {
    /// Key health, flow count, DNS counters.
    case snapshot
    /// Re-read the policy from the App Group and drop the classifier cache.
    case setPolicy
    /// Run the leak sweep and return a sealed report.
    case sweep
    /// Force a key rotation.
    case rotateKey
    /// Open the sealed audit log and return the entries in the clear.
    case sealLog
    /// Apply a mode/profile change. Payload is `ExitControlRequest`.
    case setExit
}

public struct ProviderReply: Codable, Sendable {
    public var ok: Bool
    public var note: String?
    public var payload: Data?

    public init(ok: Bool, note: String? = nil, payload: Data? = nil) {
        self.ok = ok
        self.note = note
        self.payload = payload
    }

    public static let accepted = ProviderReply(ok: true)

    public static func refused(_ note: String) -> ProviderReply {
        ProviderReply(ok: false, note: note)
    }
}

/// `KeyHealth` is not `Codable` and its memberwise init is internal, so this
/// mirror is what crosses the process boundary and reaches the views.
public struct KeyHealthSnapshot: Codable, Sendable, Equatable {
    public var epoch: UInt32
    public var utilisation: Double
    public var rotations: UInt32
    public var age: TimeInterval
    public var isDue: Bool

    public init(epoch: UInt32, utilisation: Double, rotations: UInt32, age: TimeInterval, isDue: Bool) {
        self.epoch = epoch
        self.utilisation = utilisation
        self.rotations = rotations
        self.age = age
        self.isDue = isDue
    }

    public init(_ health: KeyHealth) {
        epoch = health.epoch
        utilisation = health.utilisation
        rotations = health.rotations
        age = health.age
        isDue = health.isDue
    }

    public var band: Band {
        if isDue || utilisation >= 0.9 { return .due }
        if utilisation >= 0.6 { return .warm }
        return .fresh
    }

    public enum Band: String, Sendable {
        case fresh, warm, due

        public var label: String {
            switch self {
            case .fresh: return "fresh"
            case .warm: return "warm"
            case .due: return "rotation due"
            }
        }
    }
}

/// What the extension reports about itself. Separate from `TunnelSnapshot`
/// (which is the app's view of the manager) because this is the only part the
/// extension can actually know.
public struct ProviderStatus: Codable, Sendable {
    public var keyHealth: KeyHealthSnapshot
    public var flows: Int
    public var dnsAnswered: Int
    public var dnsFailed: Int
    public var logDegraded: Bool
    public var attributionAvailable: Bool
    public var policyTampered: Bool
    /// Totals across live flows. The app cannot read these from
    /// `NEVPNConnection` (it has no byte counters), so the extension reports
    /// them here.
    public var bytesIn: UInt64
    public var bytesOut: UInt64
    /// Which mode is live and how the exit is doing.
    public var exit: ExitSnapshot

    public init(
        keyHealth: KeyHealthSnapshot,
        flows: Int,
        dnsAnswered: Int,
        dnsFailed: Int,
        logDegraded: Bool,
        attributionAvailable: Bool,
        policyTampered: Bool,
        bytesIn: UInt64 = 0,
        bytesOut: UInt64 = 0,
        exit: ExitSnapshot = ExitSnapshot()
    ) {
        self.keyHealth = keyHealth
        self.flows = flows
        self.dnsAnswered = dnsAnswered
        self.dnsFailed = dnsFailed
        self.logDegraded = logDegraded
        self.attributionAvailable = attributionAvailable
        self.policyTampered = policyTampered
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.exit = exit
    }
}
