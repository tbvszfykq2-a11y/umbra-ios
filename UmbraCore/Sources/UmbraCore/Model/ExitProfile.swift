import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Which exit path the tunnel is using. Exactly one is active at a time.
public enum TunnelMode: String, Codable, Sendable, CaseIterable {
    /// No remote peer. The stack terminates flows locally, DNS is answered by
    /// the sink, and the kill switch holds anything that would leave.
    case localOnly
    /// Every off-device packet is encapsulated to the selected WireGuard exit.
    case remoteExit

    public var label: String {
        switch self {
        case .localOnly: return "Local only"
        case .remoteExit: return "Remote exit"
        }
    }

    public var detail: String {
        switch self {
        case .localOnly: return "No exit. DNS and the kill switch do the privacy work."
        case .remoteExit: return "Traffic leaves through a WireGuard exit you choose."
        }
    }
}

/// A WireGuard exit the user can switch to.
///
/// This type never contains the client private key. Keys live in the keychain,
/// keyed by `id`, so a profile can be copied, logged, or backed up without
/// carrying the secret with it.
public struct ExitProfile: Codable, Sendable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    /// `host:port`, or `[v6]:port`.
    public var endpoint: String
    /// Base64 WireGuard public key of the exit.
    public var serverPubKey: String
    /// What is routed into the tunnel. Defaults to the whole internet.
    public var allowedIPs: [String]
    public var persistentKeepalive: UInt16
    public var mtu: UInt16
    /// Resolver reachable through the exit. `nil` uses the bundled default.
    public var dns: String?
    /// The address the exit assigned to this client, as CIDR. Optional so old
    /// documents decode; when absent the app uses 10.66.66.2/32.
    public var address: String?

    public init(
        id: UUID = UUID(),
        name: String,
        endpoint: String,
        serverPubKey: String,
        allowedIPs: [String] = ["0.0.0.0/0", "::/0"],
        persistentKeepalive: UInt16 = 25,
        mtu: UInt16 = 1280,
        dns: String? = nil,
        address: String? = nil
    ) {
        self.id = id
        self.name = name
        self.endpoint = endpoint
        self.serverPubKey = serverPubKey
        self.allowedIPs = allowedIPs
        self.persistentKeepalive = persistentKeepalive
        self.mtu = mtu
        self.dns = dns
        self.address = address
    }
}

/// The paste/QR payload. It is the only shape that carries the private key,
/// and it is never persisted as a profile.
public struct ExitProfileImport: Codable, Sendable {
    public var id: UUID?
    public var name: String
    public var endpoint: String
    public var serverPubKey: String
    public var privateKey: String
    public var allowedIPs: [String]?
    public var persistentKeepalive: UInt16?
    public var mtu: UInt16?
    public var dns: String?
    public var address: String?

    public init(
        id: UUID? = nil,
        name: String,
        endpoint: String,
        serverPubKey: String,
        privateKey: String,
        allowedIPs: [String]? = nil,
        persistentKeepalive: UInt16? = nil,
        mtu: UInt16? = nil,
        dns: String? = nil,
        address: String? = nil
    ) {
        self.id = id
        self.name = name
        self.endpoint = endpoint
        self.serverPubKey = serverPubKey
        self.privateKey = privateKey
        self.allowedIPs = allowedIPs
        self.persistentKeepalive = persistentKeepalive
        self.mtu = mtu
        self.dns = dns
        self.address = address
    }

    /// Splits the import into the public profile and the key that goes to the
    /// keychain. The caller persists them separately and must not write the key
    /// into the App Group.
    public func split() throws -> (profile: ExitProfile, privateKey: Data) {
        let key = try WireGuardKey.validate(privateKey)
        let profile = ExitProfile(
            id: id ?? UUID(),
            name: name,
            endpoint: endpoint,
            serverPubKey: serverPubKey,
            allowedIPs: allowedIPs ?? ["0.0.0.0/0", "::/0"],
            persistentKeepalive: persistentKeepalive ?? 25,
            mtu: mtu ?? 1280,
            dns: dns,
            address: address
        )
        try profile.validate()
        return (profile, key)
    }
}

/// The whole App Group document. One writer: the app.
public struct ExitDocument: Codable, Sendable, Equatable {
    public var mode: TunnelMode
    public var activeProfileID: UUID?
    public var profiles: [ExitProfile]

    public init(mode: TunnelMode = .localOnly, activeProfileID: UUID? = nil, profiles: [ExitProfile] = []) {
        self.mode = mode
        self.activeProfileID = activeProfileID
        self.profiles = profiles
    }

    public static let empty = ExitDocument()

    public var activeProfile: ExitProfile? {
        guard let activeProfileID else { return nil }
        return profiles.first { $0.id == activeProfileID }
    }

    /// A document with the active id pointing at a profile that no longer
    /// exists is invalid rather than silently local-only.
    public func validate() throws {
        if let activeProfileID {
            guard profiles.contains(where: { $0.id == activeProfileID }) else {
                throw ExitValidationError.activeProfileMissing
            }
        }
        for profile in profiles { try profile.validate() }
        if Set(profiles.map(\.id)).count != profiles.count {
            throw ExitValidationError.duplicateProfile
        }
    }
}

public enum ExitValidationError: Error, Equatable, CustomStringConvertible {
    case nameEmpty
    case endpointMalformed
    case portOutOfRange
    case keyMalformed
    case allowedIPsEmpty
    case allowedIPMalformed(String)
    case mtuOutOfRange
    case activeProfileMissing
    case duplicateProfile
    case clientAddressMalformed(String)

    public var description: String {
        switch self {
        case .nameEmpty: return "The profile needs a name."
        case .endpointMalformed: return "The endpoint must be host:port."
        case .portOutOfRange: return "The endpoint port must be 1–65535."
        case .keyMalformed: return "The WireGuard key is not 32 bytes of base64."
        case .allowedIPsEmpty: return "At least one allowed IP is required."
        case .allowedIPMalformed(let value): return "\(value) is not a CIDR range."
        case .mtuOutOfRange: return "MTU must be between 1280 and 1420."
        case .activeProfileMissing: return "The selected exit no longer exists."
        case .duplicateProfile: return "Two exits share the same id."
        case .clientAddressMalformed(let value):
            return "The exit address is not an IPv4 CIDR: \(value)."
        }
    }
}

public enum WireGuardKey {
    /// Validates a base64 WireGuard key and returns the raw 32 bytes.
    public static func validate(_ string: String) throws -> Data {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = Data(base64Encoded: trimmed), data.count == 32 else {
            throw ExitValidationError.keyMalformed
        }
        return data
    }

    public static func isValid(_ string: String) -> Bool {
        (try? validate(string)) != nil
    }
}

public extension ExitProfile {
    func validate() throws {
        if name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            throw ExitValidationError.nameEmpty
        }
        try Self.validateEndpoint(endpoint)
        _ = try WireGuardKey.validate(serverPubKey)
        guard !allowedIPs.isEmpty else { throw ExitValidationError.allowedIPsEmpty }
        for ip in allowedIPs where !Self.isCIDR(ip) {
            throw ExitValidationError.allowedIPMalformed(ip)
        }
        if let address {
            guard Self.isCIDR(address), Self.isIPv4CIDR(address) else {
                throw ExitValidationError.clientAddressMalformed(address)
            }
        }
        if mtu < 1280 || mtu > 1420 { throw ExitValidationError.mtuOutOfRange }
    }

    static func validateEndpoint(_ endpoint: String) throws {
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw ExitValidationError.endpointMalformed }
        let host: String
        let portString: String
        if trimmed.hasPrefix("[") {
            guard let close = trimmed.firstIndex(of: "]") else {
                throw ExitValidationError.endpointMalformed
            }
            let after = trimmed.index(after: close)
            guard after < trimmed.endIndex, trimmed[after] == ":" else {
                throw ExitValidationError.endpointMalformed
            }
            host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<close])
            portString = String(trimmed[trimmed.index(after: after)...])
        } else {
            guard let colon = trimmed.lastIndex(of: ":") else {
                throw ExitValidationError.endpointMalformed
            }
            host = String(trimmed[..<colon])
            portString = String(trimmed[trimmed.index(after: colon)...])
        }
        guard !host.isEmpty, !host.contains(" "), !host.contains("/") else {
            throw ExitValidationError.endpointMalformed
        }
        guard let port = Int(portString), (1...65535).contains(port) else {
            throw ExitValidationError.portOutOfRange
        }
    }

    static func isCIDR(_ value: String) -> Bool {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]) else { return false }
        var address = in_addr()
        if inet_pton(AF_INET, String(parts[0]), &address) == 1 {
            return (0...32).contains(prefix)
        }
        var address6 = in6_addr()
        if inet_pton(AF_INET6, String(parts[0]), &address6) == 1 {
            return (0...128).contains(prefix)
        }
        return false
    }

    static func isIPv4CIDR(_ value: String) -> Bool {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return false }
        var address = in_addr()
        return inet_pton(AF_INET, String(parts[0]), &address) == 1
    }
}

/// What the extension reports about the exit. Kept small and Codable so it
/// crosses the provider message channel.
public struct ExitSnapshot: Codable, Sendable, Equatable {
    public enum State: String, Codable, Sendable {
        case off
        case connecting
        case up
        case down
        case unavailable
    }

    public var mode: TunnelMode
    public var state: State
    public var profileID: UUID?
    public var profileName: String?
    public var handshakeAge: Int
    public var consecutiveFailures: Int
    public var lastError: String?

    public init(
        mode: TunnelMode = .localOnly,
        state: State = .off,
        profileID: UUID? = nil,
        profileName: String? = nil,
        handshakeAge: Int = -1,
        consecutiveFailures: Int = 0,
        lastError: String? = nil
    ) {
        self.mode = mode
        self.state = state
        self.profileID = profileID
        self.profileName = profileName
        self.handshakeAge = handshakeAge
        self.consecutiveFailures = consecutiveFailures
        self.lastError = lastError
    }
}

/// Requests carried in `ProviderRequest.payload` for the exit messages.
public struct ExitControlRequest: Codable, Sendable {
    public var mode: TunnelMode
    public var profileID: UUID?

    public init(mode: TunnelMode, profileID: UUID? = nil) {
        self.mode = mode
        self.profileID = profileID
    }
}
