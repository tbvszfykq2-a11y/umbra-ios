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

        public init(teamID: String? = nil, appGroups: [String] = [], keychainGroups: [String] = []) {
            self.teamID = teamID
            self.appGroups = appGroups
            self.keychainGroups = keychainGroups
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
        return Embedded(teamID: team, appGroups: appGroups, keychainGroups: keychain)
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
