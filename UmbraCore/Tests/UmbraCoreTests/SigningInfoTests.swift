import XCTest
@testable import UmbraCore

final class SigningInfoTests: XCTestCase {

    private let canonicalGroup = "group.com.umbra.app.umbra"
    private let suffix = "com.umbra.app.umbra"

    func testProfileGrantsWinOverUnsignedPlist() {
        let embedded = SigningInfo.Embedded(
            teamID: "ABCDE12345",
            appGroups: ["ABCDE12345.group.com.umbra.app.umbra"],
            keychainGroups: ["ABCDE12345.com.umbra.app.umbra"]
        )
        let groups = SigningInfo.appGroupCandidates(
            configured: canonicalGroup,
            canonical: canonicalGroup,
            embedded: embedded
        )
        XCTAssertEqual(groups.first, "ABCDE12345.group.com.umbra.app.umbra")
        XCTAssertEqual(Set(groups).count, groups.count)
        XCTAssertTrue(groups.contains(canonicalGroup))

        let keychain = SigningInfo.keychainCandidates(
            configured: suffix,
            suffix: suffix,
            embedded: embedded
        )
        XCTAssertEqual(keychain.first, "ABCDE12345.com.umbra.app.umbra")
        XCTAssertEqual(Set(keychain).count, keychain.count)
    }

    func testConfiguredTeamPrefixedValueIsTriedBeforeCanonical() {
        let configured = "TEAM123456.group.com.umbra.app.umbra"
        let groups = SigningInfo.appGroupCandidates(
            configured: configured,
            canonical: canonicalGroup,
            embedded: nil
        )
        XCTAssertEqual(groups, [configured, canonicalGroup])
    }

    func testUnresolvedBuildSettingIsSkipped() {
        let groups = SigningInfo.appGroupCandidates(
            configured: "$(TeamIdentifierPrefix)group.com.umbra.app.umbra",
            canonical: canonicalGroup,
            embedded: nil
        )
        XCTAssertEqual(groups, [canonicalGroup])
    }

    func testNoProfileFallsBackToSuffix() {
        let groups = SigningInfo.keychainCandidates(configured: nil, suffix: suffix, embedded: nil)
        XCTAssertEqual(groups, [suffix])
    }

    func testParsesCMSWrappedProfile() throws {
        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>TeamIdentifier</key><array><string>ABCDE12345</string></array>
        <key>Entitlements</key><dict>
          <key>com.apple.security.application-groups</key>
          <array><string>ABCDE12345.group.com.umbra.app.umbra</string></array>
          <key>keychain-access-groups</key>
          <array><string>ABCDE12345.com.umbra.app.umbra</string></array>
        </dict>
        </dict></plist>
        """
        var data = Data("cms-signature-junk".utf8)
        data.append(Data(plist.utf8))
        data.append(Data("cms-trailer".utf8))

        let parsed = try XCTUnwrap(SigningInfo.parse(data))
        XCTAssertEqual(parsed.teamID, "ABCDE12345")
        XCTAssertEqual(parsed.appGroups, ["ABCDE12345.group.com.umbra.app.umbra"])
        XCTAssertEqual(parsed.keychainGroups, ["ABCDE12345.com.umbra.app.umbra"])
        // A free-team profile has no networkextension key at all.
        XCTAssertEqual(parsed.networkExtensions, [])
        XCTAssertFalse(parsed.hasPacketTunnel)
    }

    /// The exact shape a paid profile takes, and the case that decides whether
    /// the tunnel can start at all.
    func testParsesPacketTunnelGrant() throws {
        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>TeamIdentifier</key><array><string>ABCDE12345</string></array>
        <key>ExpirationDate</key><date>2027-01-02T03:04:05Z</date>
        <key>Entitlements</key><dict>
          <key>com.apple.developer.networking.networkextension</key>
          <array><string>packet-tunnel-provider</string></array>
        </dict>
        </dict></plist>
        """
        let parsed = try XCTUnwrap(SigningInfo.parse(Data(plist.utf8)))
        XCTAssertTrue(parsed.hasPacketTunnel)
        XCTAssertEqual(parsed.networkExtensions, ["packet-tunnel-provider"])
        XCTAssertNotNil(parsed.expiry)
    }

    /// Other Network Extension kinds must not be mistaken for a packet tunnel.
    func testContentFilterIsNotAPacketTunnel() throws {
        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>Entitlements</key><dict>
          <key>com.apple.developer.networking.networkextension</key>
          <array><string>content-filter-provider</string></array>
        </dict>
        </dict></plist>
        """
        let parsed = try XCTUnwrap(SigningInfo.parse(Data(plist.utf8)))
        XCTAssertFalse(parsed.hasPacketTunnel)
    }
}
