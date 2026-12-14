import Foundation

/// The one thing that still works on a build signed without Network
/// Extension: a configuration profile that pins DNS to the home resolver over
/// DoH. Profiles are installed by the user in Settings and need no
/// entitlement, no paid account and no supervision.
///
/// The app cannot install the profile itself and cannot read whether it is
/// active — `NEDNSSettingsManager` is another entitlement, and there is no
/// public API for "which profile is installed". It can still be told: Safari
/// hands an `application/x-apple-aspen-config` response to Settings, and the
/// open callback returns through the `umbra://` scheme, so the app learns the
/// user finished, and can offer the uninstall path afterwards.
enum HomeDNSProfile {
    /// Displayed and used for the install link. Read from Info.plist so the
    /// deployed address lives in one place.
    static var url: URL? {
        guard let raw = Bundle.main.object(forInfoDictionaryKey: "UmbraDNSProfileURL") as? String else {
            return nil
        }
        return URL(string: raw)
    }

    static var urlString: String { url?.absoluteString ?? "" }

    /// Fires once Safari has handed the profile over. `done` is the case the
    /// install returns as; `cancel` means they backed out.
    static let callbackScheme = "umbra"
    static let doneHost = "dns-profile"
    static let cancelHost = "dns-profile-cancelled"

    enum Callback: Equatable {
        case done
        case cancelled
        case unrelated
    }

    static func callback(from incoming: URL) -> Callback {
        guard incoming.scheme == callbackScheme else { return .unrelated }
        switch incoming.host {
        case doneHost: return .done
        case cancelHost: return .cancelled
        default: return .unrelated
        }
    }

    /// `App-Prefs:root=General&path=VPN_DEVICE_MANAGEMENT` goes straight to the
    /// management screen. iOS 26 and later ignored the path and land on Settings
    /// root, so the detail text names the screen rather than trusting the link.
    static var settingsURL: URL? {
        URL(string: "App-Prefs:root=General&path=VPN_DEVICE_MANAGEMENT")
    }

    static let title = "Send DNS to your own resolver"

    static let detail = """
        Pins every lookup to AdGuard Home over DNS-over-HTTPS and installs the \
        home CA it is signed with. Safari hands it to Settings; nothing is \
        installed until you approve it there and enter your passcode.

        This is filtering, not a kill switch, and it only resolves while a \
        WireGuard tunnel is up. If the resolver cannot be reached the system \
        falls back to the normal one, so a flat tunnel does not brick DNS.
        """

    static let installedDetail = """
        Marked installed — from the install callback, not a measurement. The app \
        cannot read the profile back. Remove it under Settings → General → VPN & \
        Device Management → Configuration Profile if you want the old resolver.
        """

    /// The DNS pin on its own, with no CA payload. A tunnel client that carries
    /// the Network Extension entitlement already does DNS itself, so handing it
    /// the pin twice (its own plus a profile) is just two places to keep.
    /// Parameterised so it does not go stale like this file's constants would.
    static func dnsOnly(serverURL: String, addresses: [String]) -> Data {
        let payload: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": "com.umbra.dns.home.only",
            "PayloadUUID": UUID().uuidString,
            "PayloadDisplayName": "Umbra DNS only (AdGuard Home)",
            "PayloadOrganization": "Umbra",
            "PayloadDescription": "Pins DNS to AdGuard Home over HTTPS. The home CA is assumed to be trusted already.",
            "PayloadContent": [
                [
                    "PayloadType": "com.apple.dnsSettings.managed",
                    "PayloadVersion": 1,
                    "PayloadIdentifier": "com.umbra.dns.home.only.settings",
                    "PayloadUUID": UUID().uuidString,
                    "PayloadDisplayName": "Encrypted DNS via AdGuard Home",
                    "DNSSettings": [
                        "DNSProtocol": "HTTPS",
                        "ServerURL": serverURL,
                        "ServerAddresses": addresses,
                        "AllowFailover": true,
                    ],
                ]
            ],
        ]
        // A manifest plist is not `Codable`, so it goes through
        // PropertyListSerialization rather than an encoder.
        return (try? PropertyListSerialization.data(fromPropertyList: payload, format: .xml, options: 0)) ?? Data()
    }
}

/// Local record of the install. Small and boring on purpose: the flag is a
/// note the user left, not a reading.
enum HomeDNSProfileStore {
    private static let key = "umbra.dnsProfileInstalled"

    static func load() -> Bool { UserDefaults.standard.bool(forKey: key) }

    static func save(_ value: Bool) { UserDefaults.standard.set(value, forKey: key) }
}
