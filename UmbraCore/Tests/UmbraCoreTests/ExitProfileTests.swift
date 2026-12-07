import XCTest
@testable import UmbraCore

final class ExitProfileTests: XCTestCase {

    private func profile(
        name: String = "Amsterdam",
        endpoint: String = "exit.example.net:51820",
        key: String = Data(repeating: 7, count: 32).base64EncodedString(),
        allowedIPs: [String] = ["0.0.0.0/0", "::/0"],
        mtu: UInt16 = 1280,
        address: String? = nil
    ) -> ExitProfile {
        ExitProfile(name: name, endpoint: endpoint, serverPubKey: key,
                    allowedIPs: allowedIPs, mtu: mtu, address: address)
    }

    func testValidProfilePasses() throws {
        try profile().validate()
        try profile(endpoint: "[2001:db8::1]:51820").validate()
        try profile(allowedIPs: ["10.0.0.0/8", "fd00::/64"]).validate()
    }

    func testRejectsBadEndpoint() {
        XCTAssertThrowsError(try profile(endpoint: "no-port").validate())
        XCTAssertThrowsError(try profile(endpoint: "host:0").validate())
        XCTAssertThrowsError(try profile(endpoint: "host:70000").validate())
        XCTAssertThrowsError(try profile(endpoint: "[::1]51820").validate())
    }

    func testRejectsBadKey() {
        XCTAssertThrowsError(try profile(key: "short").validate())
        XCTAssertThrowsError(try profile(key: Data(repeating: 1, count: 31).base64EncodedString()).validate())
    }

    func testRejectsBadCIDR() {
        XCTAssertThrowsError(try profile(allowedIPs: ["0.0.0.0/33"]).validate())
        XCTAssertThrowsError(try profile(allowedIPs: ["::/129"]).validate())
        XCTAssertThrowsError(try profile(allowedIPs: ["example.com/24"]).validate())
        XCTAssertThrowsError(try profile(allowedIPs: []).validate())
    }

    func testMTUWindow() {
        XCTAssertThrowsError(try profile(mtu: 1279).validate())
        XCTAssertThrowsError(try profile(mtu: 1421).validate())
        XCTAssertNoThrow(try profile(mtu: 1280).validate())
        XCTAssertNoThrow(try profile(mtu: 1420).validate())
    }

    func testClientAddressIsOptionalAndMustBeIPv4() throws {
        XCTAssertNoThrow(try profile().validate())
        XCTAssertNoThrow(try profile(address: "10.66.66.3/32").validate())
        XCTAssertThrowsError(try profile(address: "10.66.66.3").validate())
        XCTAssertThrowsError(try profile(address: "fd00:66::3/128").validate())
        XCTAssertThrowsError(try profile(address: "not-an-address/32").validate())
    }

    func testImportCarriesAddress() throws {
        let json = """
        {"name":"Exit","endpoint":"198.51.100.7:51820",
         "serverPubKey":"\(Data(repeating: 3, count: 32).base64EncodedString())",
         "privateKey":"\(Data(repeating: 9, count: 32).base64EncodedString())",
         "address":"10.66.66.4/32"}
        """
        let payload = try JSONDecoder().decode(ExitProfileImport.self, from: Data(json.utf8))
        let (stored, _) = try payload.split()
        XCTAssertEqual(stored.address, "10.66.66.4/32")
    }

    func testOldDocumentWithoutAddressStillDecodes() throws {
        let json = """
        {"mode":"localOnly","profiles":[{"id":"\(UUID().uuidString)",
         "name":"Old","endpoint":"198.51.100.7:51820",
         "serverPubKey":"\(Data(repeating: 3, count: 32).base64EncodedString())",
         "allowedIPs":["0.0.0.0/0"],"persistentKeepalive":25,"mtu":1280}]}
        """
        let doc = try JSONDecoder().decode(ExitDocument.self, from: Data(json.utf8))
        XCTAssertNil(doc.profiles[0].address)
    }

    func testImportSplitsKeyFromProfile() throws {
        let key = Data(repeating: 9, count: 32)
        let payload = ExitProfileImport(
            name: "  Home  ",
            endpoint: "198.51.100.7:51820",
            serverPubKey: Data(repeating: 3, count: 32).base64EncodedString(),
            privateKey: key.base64EncodedString()
        )
        let (stored, secret) = try payload.split()
        XCTAssertEqual(secret, key)
        XCTAssertEqual(stored.name, "  Home  ")
        let encoded = try JSONEncoder().encode(stored)
        XCTAssertFalse(String(decoding: encoded, as: UTF8.self).contains(key.base64EncodedString()))
    }

    func testDocumentRejectsMissingActiveProfile() {
        var doc = ExitDocument(mode: .remoteExit, activeProfileID: UUID(), profiles: [])
        XCTAssertThrowsError(try doc.validate())
        doc = ExitDocument(mode: .remoteExit, profiles: [profile()])
        doc.activeProfileID = doc.profiles[0].id
        XCTAssertNoThrow(try doc.validate())
        XCTAssertEqual(doc.activeProfile?.name, "Amsterdam")
    }

    func testDocumentRejectsDuplicateIDs() {
        let p = profile()
        let doc = ExitDocument(mode: .localOnly, profiles: [p, p])
        XCTAssertThrowsError(try doc.validate())
    }

    func testDocumentRoundTrip() throws {
        let doc = ExitDocument(mode: .remoteExit, profiles: [profile()])
        let data = try JSONEncoder().encode(doc)
        let decoded = try JSONDecoder().decode(ExitDocument.self, from: data)
        XCTAssertEqual(decoded, doc)
    }
}
