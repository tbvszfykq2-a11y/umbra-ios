import XCTest

// These vectors exercise the Linux CryptoKit shim, which is not built on
// Apple platforms (there the real CryptoKit is linked instead). The whole
// file is Linux-only so `xcodebuild test` does not try to @testable import
// the SDK's CryptoKit.
#if os(Linux)
@testable import CryptoKit

final class ShimTests: XCTestCase {
    func testSHA256Vectors() {
        XCTAssertEqual(SHA256.hash(data: Data()).hexString,
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        XCTAssertEqual(SHA256.hash(data: Data("abc".utf8)).hexString,
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }
    func testChaChaPolyRFC8439() throws {
        let key = SymmetricKey(data: Data(hex: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"))
        let nonce = try ChaChaPoly.Nonce(data: Data(hex: "070000004041424344454647"))
        let aad = Data(hex: "50515253c0c1c2c3c4c5c6c7")
        let plain = Data("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".utf8)
        let box = try ChaChaPoly.seal(plain, using: key, nonce: nonce, authenticating: aad)
        XCTAssertEqual(box.tag.hexString, "1ae10b594f09e26a7e902ecbd0600691")
        XCTAssertEqual(try ChaChaPoly.open(box, using: key, authenticating: aad), plain)
    }
    func testHKDFRFC5869Case1() {
        let ikm = SymmetricKey(data: Data(hex: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"))
        let okm = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: Data(hex: "000102030405060708090a0b0c"), info: Data(hex: "f0f1f2f3f4f5f6f7f8f9"), outputByteCount: 42)
        XCTAssertEqual(okm.data.hexString, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    }
}
#endif
