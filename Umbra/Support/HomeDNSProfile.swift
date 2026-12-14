import Foundation

/// The one thing that still works on a build signed without Network
/// Extension: a configuration profile that pins DNS to the home resolver over
/// DoH. Profiles are installed by the user in Settings and need no
/// entitlement, no paid account and no supervision.
///
/// The host is the deployment's WireGuard address, reachable only while a
/// tunnel is up — including someone else's WireGuard client.
enum HomeDNSProfile {
    static let urlString = "http://10.200.200.1:9090/ipa/umbra-dns-adguard.mobileconfig"

    static var url: URL? { URL(string: urlString) }

    static let title = "Send DNS to your own resolver"

    static let detail = """
        Pins every lookup to AdGuard Home over DNS-over-HTTPS and installs the \
        home CA it is signed with. Safari will hand it to Settings; nothing is \
        installed until you approve it there and enter your passcode.

        This is filtering, not a kill switch. If the resolver is unreachable the \
        system falls back to the normal one, so a flat tunnel does not brick DNS.
        """
}
