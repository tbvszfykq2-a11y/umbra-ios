import Foundation
import UmbraCore

/// Every literal the extension and the container app have to agree on.
///
/// These are duplicated on the app side on purpose: the extension must not
/// depend on the app target, and a shared file would have to live in
/// `UmbraCore`, which is platform-independent and has no business knowing
/// about an App Group. If one of these changes, it changes in both targets.
enum TunnelConstants {

    // MARK: - App Group

    /// The one container both processes can see. `docs/ARCHITECTURE.md`
    /// § "App Group" fixes the layout: the app writes policy, the extension
    /// reads it; the extension writes the log, the app reads it. One writer
    /// per file.
    ///
    /// The value comes from the build setting `UMBRA_APP_GROUP`, not from a
    /// literal. A free-team re-signer may rewrite the entitlement with a team
    /// prefix, so `appGroupContainer` tries the configured value, then the
    /// same value with the prefix stripped, then the canonical id.
    static var appGroupID: String {
        (Bundle.main.object(forInfoDictionaryKey: "UmbraAppGroupIdentifier") as? String)
            ?? "group.com.umbra.app.umbra"
    }

    static var appGroupContainer: URL? {
        var candidates = [appGroupID]
        if let range = appGroupID.range(of: "group.") {
            candidates.append(String(appGroupID[range.lowerBound...]))
        }
        candidates.append("group.com.umbra.app.umbra")
        var seen = Set<String>()
        for id in candidates where seen.insert(id).inserted {
            if let url = FileManager.default
                .containerURL(forSecurityApplicationGroupIdentifier: id) {
                return url
            }
        }
        return nil
    }

    static let policyFileName = "policy.json"
    static let sealedPolicyFileName = "policy.sealed"
    static let auditLogFileName = "audit.log"
    static let stateFileName = "tunnel-state.json"

    // MARK: - Keychain

    /// The root secret is an enclave-derived ECDH output, not a stored
    /// password, so there is no service/account pair to look up.
    /// `RootSecretStore` owns the query.
    static var keychainAccessGroup: String { RootSecretStore.accessGroup }

    // MARK: - Tunnel geometry

    /// A /32 and a /128: the tunnel address is a label, not a subnet. Nothing
    /// is routed to a peer, because there is no peer.
    static let tunnelIPv4 = "10.7.0.2"
    static let tunnelIPv6 = "fd00:7::2"

    /// Inner addresses used while a remote exit is active. They must match the
    /// exit's `AllowedIPs` for the client peer in `deploy/exit`.
    static let exitClientIPv4 = "10.66.66.2"
    static let exitClientIPv6 = "fd00:66::2"
    static let exitServerIPv4 = "10.66.66.1"
    static let exitDNSServer = "10.66.66.1"
    static let exitMTU: UInt16 = 1280

    /// How often the extension checks the WireGuard handshake, and how stale it
    /// may be before the exit is considered down.
    static let exitProbeInterval: TimeInterval = 15
    static let exitHandshakeMaxAge: Int = 180

    /// 1400 leaves room for the outer IPv6 + UDP/TCP headers on a 1500-byte
    /// path without relying on PMTUD, which is unreliable on mobile.
    static let mtu = 1400

    static let dnsPort: UInt16 = 53

    /// DoH endpoint. Quad9 because it is a resolver with a published privacy
    /// policy and no account, which matches "no server of our own".
    ///
    /// The hostname is also in `DNSSink.bootstrap`, pinned to Quad9's
    /// published addresses. If this URL changes, that table changes with it or
    /// the resolver recurses.
    static let dohURL = URL(string: "https://dns.quad9.net/dns-query")!

    // MARK: - Limits

    /// Hard cap on concurrent terminated flows. Past this the stack refuses
    /// new flows with RST rather than degrading every existing one.
    static let maxFlows = 512

    /// Idle timeout for a UDP flow, in seconds.
    static let udpIdleTimeout: TimeInterval = 60

    /// Idle timeout for an established TCP flow with nothing in flight.
    static let tcpIdleTimeout: TimeInterval = 300

    /// Retransmit backoff base, in seconds. Doubles per attempt.
    static let retransmitBase: TimeInterval = 0.4

    /// Attempts before the flow is reset.
    static let retransmitLimit = 6

    /// How much outbound data we will hold for a peer that is not reading.
    static let maxInFlightBytes = 128 * 1024
}
