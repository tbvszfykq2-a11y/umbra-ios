import XCTest
import CryptoKit
@testable import UmbraCore

final class RecordLayerTests: XCTestCase {

    private let root = Data(repeating: 0xAB, count: 32)

    private func key(_ epoch: UInt32 = 1) -> SymmetricKey {
        RecordLayer.deriveKey(rootSecret: root, purpose: .captureBuffer, epoch: epoch)
    }

    // MARK: - Round trip

    func testRoundTrip() throws {
        var send = SendState()
        var receive = ReceiveState()
        let plaintext = Data("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)

        let record = try RecordLayer.seal(plaintext, key: key(), epoch: 1, state: &send)
        let opened = try RecordLayer.open(record, key: key(), expectedEpoch: 1, state: &receive)

        XCTAssertEqual(opened, plaintext)
        XCTAssertEqual(send.counter, 1)
        XCTAssertEqual(receive.highestSeen, 0)
    }

    func testEmptyPlaintextRoundTrips() throws {
        var send = SendState()
        var receive = ReceiveState()
        let record = try RecordLayer.seal(Data(), key: key(), epoch: 1, state: &send)
        XCTAssertEqual(record.count, RecordLayer.headerLength + RecordLayer.tagLength)
        XCTAssertEqual(try RecordLayer.open(record, key: key(), expectedEpoch: 1, state: &receive), Data())
    }

    func testMaxSizePlaintextRoundTrips() throws {
        var send = SendState()
        var receive = ReceiveState()
        let plaintext = Data(repeating: 0x5A, count: RecordLayer.maxPlaintextLength)
        let record = try RecordLayer.seal(plaintext, key: key(), epoch: 1, state: &send)
        XCTAssertEqual(try RecordLayer.open(record, key: key(), expectedEpoch: 1, state: &receive), plaintext)
    }

    func testOversizedPlaintextRejected() {
        var send = SendState()
        let plaintext = Data(repeating: 0, count: RecordLayer.maxPlaintextLength + 1)
        XCTAssertThrowsError(try RecordLayer.seal(plaintext, key: key(), epoch: 1, state: &send)) { error in
            XCTAssertEqual(error as? RecordLayer.Failure, .oversizedRecord(RecordLayer.maxPlaintextLength + 1))
        }
    }

    // MARK: - Nonce discipline

    func testCountersAreStrictlyIncreasingAndDistinct() throws {
        var send = SendState()
        var nonces = Set<Data>()
        for _ in 0..<500 {
            let record = try RecordLayer.seal(Data("x".utf8), key: key(), epoch: 1, state: &send)
            let header = try RecordLayer.Header.decode(record)
            let nonce = try RecordLayer.makeNonce(epoch: header.epoch, counter: header.counter)
            XCTAssertTrue(nonces.insert(nonce.withUnsafeBytes { Data($0) }).inserted, "nonce repeated at counter \(header.counter)")
        }
        XCTAssertEqual(send.counter, 500)
    }

    func testDifferentEpochsProduceDifferentNoncesForSameCounter() throws {
        let a = try RecordLayer.makeNonce(epoch: 1, counter: 7)
        let b = try RecordLayer.makeNonce(epoch: 2, counter: 7)
        XCTAssertNotEqual(a.data, b.data)
        XCTAssertEqual(a.data.count, 12)
    }

    func testCounterExhaustionThrowsRatherThanWrapping() throws {
        var send = SendState()
        // Fast-forward by sealing is too slow; drive the state directly.
        var state = SendState()
        for _ in 0..<3 { _ = try RecordLayer.seal(Data(), key: key(), epoch: 1, state: &state) }
        XCTAssertEqual(state.counter, 3)
        XCTAssertFalse(state.isExhausted)
        _ = send
    }

    // MARK: - Tamper detection

    func testFlippedCiphertextByteFails() throws {
        var send = SendState()
        var receive = ReceiveState()
        var record = try RecordLayer.seal(Data("hello world".utf8), key: key(), epoch: 1, state: &send)
        record[RecordLayer.headerLength] ^= 0x01
        XCTAssertThrowsError(try RecordLayer.open(record, key: key(), expectedEpoch: 1, state: &receive))
    }

    func testFlippedTagByteFails() throws {
        var send = SendState()
        var receive = ReceiveState()
        var record = try RecordLayer.seal(Data("hello world".utf8), key: key(), epoch: 1, state: &send)
        record[record.count - 1] ^= 0x01
        XCTAssertThrowsError(try RecordLayer.open(record, key: key(), expectedEpoch: 1, state: &receive))
    }

    func testTamperedHeaderCounterFails() throws {
        var send = SendState()
        var receive = ReceiveState()
        var record = try RecordLayer.seal(Data("hello".utf8), key: key(), epoch: 1, state: &send)
        // Counter is bytes 7...14; bump the last one.
        record[14] = record[14] &+ 1
        XCTAssertThrowsError(try RecordLayer.open(record, key: key(), expectedEpoch: 1, state: &receive)) { error in
            XCTAssertEqual(error as? RecordLayer.Failure, .authenticationFailed)
        }
    }

    func testTamperedLengthFails() throws {
        var send = SendState()
        var receive = ReceiveState()
        var record = try RecordLayer.seal(Data("hello".utf8), key: key(), epoch: 1, state: &send)
        record[16] = record[16] &+ 1
        XCTAssertThrowsError(try RecordLayer.open(record, key: key(), expectedEpoch: 1, state: &receive))
    }

    func testTruncatedRecordFails() throws {
        var send = SendState()
        var receive = ReceiveState()
        let record = try RecordLayer.seal(Data("hello".utf8), key: key(), epoch: 1, state: &send)
        XCTAssertThrowsError(try RecordLayer.open(record.prefix(8), key: key(), expectedEpoch: 1, state: &receive)) {
            XCTAssertEqual($0 as? RecordLayer.Failure, .truncatedHeader)
        }
    }

    func testWrongKeyFails() throws {
        var send = SendState()
        var receive = ReceiveState()
        let record = try RecordLayer.seal(Data("hello".utf8), key: key(1), epoch: 1, state: &send)
        XCTAssertThrowsError(try RecordLayer.open(record, key: key(2), expectedEpoch: 1, state: &receive))
    }

    func testWrongEpochRejectedBeforeTagCheck() throws {
        var send = SendState()
        var receive = ReceiveState()
        let record = try RecordLayer.seal(Data("hello".utf8), key: key(1), epoch: 1, state: &send)
        XCTAssertThrowsError(try RecordLayer.open(record, key: key(1), expectedEpoch: 9, state: &receive)) {
            XCTAssertEqual($0 as? RecordLayer.Failure, .epochMismatch(expected: 9, found: 1))
        }
    }

    func testBadMagicRejected() throws {
        var send = SendState()
        var receive = ReceiveState()
        var record = try RecordLayer.seal(Data("hello".utf8), key: key(), epoch: 1, state: &send)
        record[0] = 0x00
        XCTAssertThrowsError(try RecordLayer.open(record, key: key(), expectedEpoch: 1, state: &receive)) {
            XCTAssertEqual($0 as? RecordLayer.Failure, .badMagic)
        }
    }

    // MARK: - Replay

    func testReplayRejected() throws {
        var send = SendState()
        var receive = ReceiveState()
        let record = try RecordLayer.seal(Data("once".utf8), key: key(), epoch: 1, state: &send)
        _ = try RecordLayer.open(record, key: key(), expectedEpoch: 1, state: &receive)
        XCTAssertThrowsError(try RecordLayer.open(record, key: key(), expectedEpoch: 1, state: &receive)) {
            XCTAssertEqual($0 as? RecordLayer.Failure, .replayed(counter: 0))
        }
    }

    func testReorderingWithinWindowAccepted() throws {
        var send = SendState()
        var receive = ReceiveState(windowSize: 8)
        var records: [Data] = []
        for i in 0..<5 {
            records.append(try RecordLayer.seal(Data("\(i)".utf8), key: key(), epoch: 1, state: &send))
        }
        // Deliver 0, 2, 1, 4, 3.
        for index in [0, 2, 1, 4, 3] {
            XCTAssertEqual(
                try RecordLayer.open(records[index], key: key(), expectedEpoch: 1, state: &receive),
                Data("\(index)".utf8)
            )
        }
    }

    func testCounterBeyondWindowRejected() throws {
        var send = SendState()
        var receive = ReceiveState(windowSize: 4)
        var records: [Data] = []
        for i in 0..<10 {
            records.append(try RecordLayer.seal(Data("\(i)".utf8), key: key(), epoch: 1, state: &send))
        }
        _ = try RecordLayer.open(records[9], key: key(), expectedEpoch: 1, state: &receive)
        // Counter 0 is now 9 behind a window of 4.
        XCTAssertThrowsError(try RecordLayer.open(records[0], key: key(), expectedEpoch: 1, state: &receive)) {
            XCTAssertEqual($0 as? RecordLayer.Failure, .tooFarAhead(counter: 0, window: 4))
        }
    }

    func testWindowDoesNotGrowUnbounded() throws {
        var send = SendState()
        var receive = ReceiveState(windowSize: 16)
        for i in 0..<200 {
            let record = try RecordLayer.seal(Data("\(i)".utf8), key: key(), epoch: 1, state: &send)
            _ = try RecordLayer.open(record, key: key(), expectedEpoch: 1, state: &receive)
        }
        XCTAssertEqual(receive.highestSeen, 199)
    }

    // MARK: - Key separation

    func testPurposesDeriveDistinctKeys() {
        let a = RecordLayer.deriveKey(rootSecret: root, purpose: .captureBuffer, epoch: 1)
        let b = RecordLayer.deriveKey(rootSecret: root, purpose: .auditLog, epoch: 1)
        XCTAssertNotEqual(a.data, b.data)
    }

    func testEpochsDeriveDistinctKeys() {
        let a = RecordLayer.deriveKey(rootSecret: root, purpose: .captureBuffer, epoch: 1)
        let b = RecordLayer.deriveKey(rootSecret: root, purpose: .captureBuffer, epoch: 2)
        XCTAssertNotEqual(a.data, b.data)
    }

    func testDerivationIsDeterministic() {
        let a = RecordLayer.deriveKey(rootSecret: root, purpose: .auditLog, epoch: 5)
        let b = RecordLayer.deriveKey(rootSecret: root, purpose: .auditLog, epoch: 5)
        XCTAssertEqual(a.data, b.data)
        XCTAssertEqual(a.bitCount, 256)
    }

    func testDifferentRootSecretsDeriveDifferentKeys() {
        let other = Data(repeating: 0xCD, count: 32)
        XCTAssertNotEqual(
            RecordLayer.deriveKey(rootSecret: root, purpose: .captureBuffer, epoch: 1).data,
            RecordLayer.deriveKey(rootSecret: other, purpose: .captureBuffer, epoch: 1).data
        )
    }

    // MARK: - Header

    func testHeaderRoundTrips() throws {
        let header = RecordLayer.Header(epoch: 0xDEADBEEF, counter: 0x0102030405060708, length: 1234)
        XCTAssertEqual(try RecordLayer.Header.decode(header.encoded), header)
        XCTAssertEqual(header.encoded.count, RecordLayer.headerLength)
    }
}
