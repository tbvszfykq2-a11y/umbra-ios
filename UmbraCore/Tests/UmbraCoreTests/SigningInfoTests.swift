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
}
