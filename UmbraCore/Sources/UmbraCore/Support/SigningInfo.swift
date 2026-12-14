import Foundation

/// What the signer actually granted, as opposed to what an unsigned build put
/// in Info.plist.
///
/// An unsigned IPA expands `$(AppIdentifierPrefix)` to nothing and
/// `$(TeamIdentifierPrefix)` to nothing, so both plists say
/// `group.com.umbra.app.umbra` / `com.umbra.app.umbra`. A re-signer then
/// rewrites the entitlements with its own team prefix. The bundle cannot read
/// its entitlements through a public API, but the provisioning profile the
/// signer embeds carries the exact strings, so that is the source of truth.
public enum SigningInfo {

    public struct Embedded: Sendable, Equatable {
        public var teamID: String?
        public var appGroups: [String]
        public var keychainGroups: [String]
        /// `com.apple.developer.networking.networkextension`, verbatim. A free
        /// Apple ID cannot provision this list, so an empty value here is the
        /// difference between "the tunnel cannot start" and a bug.
        public var networkExtensions: [String]
        public var expiry: Date?

        public init(
            teamID: String? = nil,
            appGroups: [String] = [],
            keychainGroups: [String] = [],
            networkExtensions: [String] = [],
            expiry: Date? = nil
        ) {
            self.teamID = teamID
            self.appGroups = appGroups
            self.keychainGroups = keychainGroups
            self.networkExtensions = networkExtensions
            self.expiry = expiry
        }

        /// What iOS checks before it will save or start an NEVPN configuration.
        public var hasPacketTunnel: Bool {
            networkExtensions.contains("packet-tunnel-provider")
        }
    }

    /// Parses `embedded.mobileprovision`. The file is CMS-wrapped, so the XML
    /// plist payload is sliced out before decoding. Returns nil on the
    /// simulator and for unsigned builds, where no profile exists.
    public static func embedded(in bundle: Bundle = .main) -> Embedded? {
        guard let url = bundle.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url)
        else { return nil }
        return parse(data)
    }

    /// The CMS wrapper around a profile is not plist; the XML payload inside
    /// is. Exposed for tests, which have no signed bundle.
    public static func parse(_ data: Data) -> Embedded? {
        guard let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex)
        else { return nil }

        let payload = Data(data[start.lowerBound..<end.upperBound])
        guard let object = try? PropertyListSerialization.propertyList(from: payload, options: [], format: nil),
              let root = object as? [String: Any] else { return nil }

        let team = (root["TeamIdentifier"] as? [String])?.first
        let entitlements = root["Entitlements"] as? [String: Any] ?? [:]
        let appGroups = entitlements["com.apple.security.application-groups"] as? [String] ?? []
        let keychain = entitlements["keychain-access-groups"] as? [String] ?? []
        let extensions = entitlements["com.apple.developer.networking.networkextension"] as? [String] ?? []
        let expiry = root["ExpirationDate"] as? Date
        return Embedded(
            teamID: team,
            appGroups: appGroups,
            keychainGroups: keychain,
            networkExtensions: extensions,
            expiry: expiry
        )
    }

    /// The tunnel extension's own profile. The host app's profile says nothing
    /// about what the appex was granted, and the appex is what iOS polices.
    public static func tunnelProfile(in app: Bundle = .main) -> Embedded? {
        guard let appex = tunnelAppex(in: app) else { return nil }
        return embedded(in: appex)
    }

    /// The extension's bundle identifier as it exists on disk. A re-signer may
    /// rewrite it to dodge an App ID collision, and a hardcoded expectation
    /// then points `NETunnelProviderProtocol` at a bundle that is not there.
    public static func tunnelBundleIdentifier(in app: Bundle = .main) -> String? {
        tunnelAppex(in: app)?.bundleIdentifier
    }

    public static func tunnelAppex(in app: Bundle = .main) -> Bundle? {
        let plugins = app.bundleURL.appendingPathComponent("PlugIns", isDirectory: true)
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: plugins.path) else {
            return nil
        }
        for name in names.sorted() where name.hasSuffix(".appex") {
            if let bundle = Bundle(url: plugins.appendingPathComponent(name, isDirectory: true)) {
                return bundle
            }
        }
        return nil
    }

    /// Most specific first: the profile's exact grants, then the plist value,
    /// then the same value with any team prefix removed, then the team-prefixed
    /// canonical id, then the canonical id.
    public static func appGroupCandidates(
        configured: String?,
        canonical: String,
        embedded source: Embedded? = embedded()
    ) -> [String] {
        var ids = source?.appGroups ?? []
        if let configured {
            ids.append(configured)
            if let range = configured.range(of: "group.") {
                ids.append(String(configured[range.lowerBound...]))
            }
        }
        if let team = source?.teamID { ids.append("\(team).\(canonical)") }
        ids.append(canonical)
        return unique(ids)
    }

    /// The keychain group is the entitlement value, which is the team prefix
    /// plus the app's group suffix.
    public static func keychainCandidates(
        configured: String?,
        suffix: String,
        embedded source: Embedded? = embedded()
    ) -> [String] {
        var groups = source?.keychainGroups ?? []
        if let configured { groups.append(configured) }
        if let team = source?.teamID { groups.append("\(team).\(suffix)") }
        groups.append(suffix)
        return unique(groups)
    }

    /// First group id for which the system actually hands back a container.
    /// Not available on Linux, where UmbraCore's test harness runs.
    public static func appGroupContainer(
        configured: String?,
        canonical: String
    ) -> URL? {
        #if canImport(Darwin)
        for id in appGroupCandidates(configured: configured, canonical: canonical) {
            if let url = FileManager.default
                .containerURL(forSecurityApplicationGroupIdentifier: id) {
                return url
            }
        }
        #endif
        return nil
    }

    private static func unique(_ values: [String]) -> [String] {
        var seen = Set<String>()
        return values.filter {
            !$0.isEmpty && !$0.contains("$(") && seen.insert($0).inserted
        }
    }
}
