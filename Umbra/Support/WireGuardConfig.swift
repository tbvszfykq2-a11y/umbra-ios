import Foundation
import UmbraCore

/// Renders an exit as a WireGuard `.conf` for another client.
///
/// This is the borrowed-tunnel path: when the signature cannot carry
/// `packet-tunnel-provider`, a WireGuard client from the App Store can run the
/// exit instead, and Umbra keeps the profiles, the audit window and the sweep.
enum WireGuardConfig {

    /// Mirrors the extension's fallback. Kept local so the app target does not
    /// need the provider's constants file.
    static let fallbackClientAddress = "10.66.66.2/32"

    static func render(profile: ExitProfile, privateKey: Data) -> Data? {
        guard privateKey.count == 32 else { return nil }
        let address = profile.address ?? fallbackClientAddress

        var lines: [String] = [
            "[Interface]",
            "PrivateKey = \(privateKey.base64EncodedString())",
            "Address = \(address)",
            "MTU = \(profile.mtu)",
        ]

        // Only when one was configured: the export should not invent a resolver
        // the profile did not ask for.
        if let dns = profile.dns, !dns.isEmpty {
            lines.append("DNS = \(dns)")
        }

        lines += [
            "",
            "[Peer]",
            "PublicKey = \(profile.serverPubKey)",
            "Endpoint = \(profile.endpoint)",
            "AllowedIPs = \(profile.allowedIPs.joined(separator: ", "))",
            "PersistentKeepalive = \(profile.persistentKeepalive)",
            "",
        ]

        return lines.joined(separator: "\n").data(using: .utf8)
    }

    /// Share-sheet items want a real file with a real name; `Data` alone gives
    /// the receiving app nothing to go on.
    static func file(profile: ExitProfile, privateKey: Data) -> URL? {
        guard let data = render(profile: profile, privateKey: privateKey) else { return nil }
        let stem = profile.name
            .replacingOccurrences(of: "/", with: "-")
            .replacingOccurrences(of: ":", with: "-")
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(stem.isEmpty ? "umbra-exit" : stem).conf")
        guard (try? data.write(to: url, options: .atomic)) != nil else { return nil }
        return url
    }
}
