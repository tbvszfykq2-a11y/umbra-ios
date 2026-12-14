import SwiftUI
import UmbraCore

/// The conscience screen.
///
/// Verbatim from `docs/THREAT-MODEL.md` § "What Umbra cannot do". Nothing is
/// softened, nothing is reordered, and the count is stated so a future edit
/// cannot quietly drop one.
struct AboutView: View {
    private static let limits: [String] = [
        "Change your IP. No exit server, no new address.",
        "Hide traffic volume or timing from the carrier. The bytes still cross their network.",
        "Defeat a compromised OS. If iOS is owned, Umbra is owned.",
        "Stop the far end from identifying you. A logged-in account identifies you regardless of tunnel.",
        "Make you anonymous. Privacy and anonymity are different. Umbra is privacy. Anonymity needs a remote exit plus discipline about accounts.",
        "Survive a jailbreak with the passcode. The keychain is readable.",
        "Encrypt other apps' TLS. Umbra does not MITM. It moves and gates traffic; it does not re-encrypt what is already encrypted end to end.",
        "Work perfectly on a supervised or MDM-managed phone without setup."
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Tokens.Metric.sectionGap) {
                intro
                signingBlock
                limitsBlock
                closing
            }
            .padding(.horizontal, Tokens.Metric.gutter)
            .padding(.vertical, 24)
        }
        .background(Tokens.Ground.base)
        .navigationTitle("About")
        .navigationBarTitleDisplayMode(.inline)
    }

    private var intro: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("What Umbra cannot do")
                .font(Tokens.Typography.title)
                .foregroundStyle(Tokens.Ink.primary)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
            Text("A local tunnel does not change your IP address. The far end still sees the address your carrier or Wi-Fi gave you. What a local tunnel buys is control: which apps may talk, to what, with what metadata, and a sealed record of it.")
                .font(Tokens.Typography.body)
                .foregroundStyle(Tokens.Ink.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var signingBlock: some View {
        let profile = SigningInfo.tunnelProfile()
        let appexID = SigningInfo.tunnelBundleIdentifier()
        let granted = profile.map { $0.hasPacketTunnel }
        return VStack(alignment: .leading, spacing: 0) {
            SectionHeader(
                title: "This build's signature",
                detail: "Read from the embedded provisioning profile, not from the entitlements file."
            )
            fact("Tunnel extension", appexID ?? "no .appex found", nil)
            fact("Signing team", profile?.teamID ?? "none (unsigned build)", nil)
            fact(
                "packet-tunnel-provider",
                granted == nil
                    ? "no profile to read"
                    : (granted == true ? "granted" : "NOT granted"),
                granted == false ? Tokens.Signal.alarm : nil
            )
            if let expiry = profile?.expiry {
                fact("Profile expires", expiry.formatted(date: .abbreviated, time: .shortened), nil)
            }
            if granted == false {
                Text("A free Apple ID cannot provision Network Extensions, so a re-signer keeps only what the profile grants and the tunnel is refused before it starts. Only a paid Apple Developer Program membership can grant it.")
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Signal.alarm)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 8)
            }
        }
    }

    private func fact(_ label: String, _ value: String, _ tint: Color?) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(Tokens.Typography.caption)
                .foregroundStyle(Tokens.Ink.tertiary)
            Spacer(minLength: 12)
            Text(value)
                .font(Tokens.Typography.body)
                .foregroundStyle(tint ?? Tokens.Ink.primary)
                .multilineTextAlignment(.trailing)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 12)
        .overlay(alignment: .bottom) {
            Rectangle().fill(Tokens.Line.hairline).frame(height: Tokens.Metric.hairline)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(label): \(value)")
    }

    private var limitsBlock: some View {
        VStack(alignment: .leading, spacing: 0) {
            SectionHeader(title: "\(Self.limits.count) limits", detail: "Stated plainly, because these are the claims that get oversold.")
            ForEach(Array(Self.limits.enumerated()), id: \.offset) { index, limit in
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text("\(index + 1)")
                        .font(Tokens.Typography.numeric(13))
                        .foregroundStyle(Tokens.Ink.tertiary)
                        .frame(minWidth: 20, alignment: .trailing)
                    Text(limit)
                        .font(Tokens.Typography.body)
                        .foregroundStyle(Tokens.Ink.primary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.vertical, 12)
                .frame(minHeight: Tokens.Metric.rowMinHeight)
                .overlay(alignment: .bottom) {
                    Rectangle().fill(Tokens.Line.hairline).frame(height: Tokens.Metric.hairline)
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("Limit \(index + 1): \(limit)")
            }
        }
    }

    private var closing: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionHeader(title: "The one that matters most", detail: nil)
            Text("The carrier still sees which addresses you talk to and how much, because the traffic still leaves through their network. Volume and timing analysis against a known site is straightforward. No local-only design closes that.")
                .font(Tokens.Typography.body)
                .foregroundStyle(Tokens.Ink.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Text("If you want a different IP, you need a remote exit. Umbra is built so adding one later is a protocol change, not a rewrite.")
                .font(Tokens.Typography.caption)
                .foregroundStyle(Tokens.Ink.tertiary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}
