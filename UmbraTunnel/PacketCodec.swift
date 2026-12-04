import Foundation

/// Parsing and building of the IP and transport headers the stack terminates.
///
/// Deliberately narrow: no options, no fragments, no extension headers. A
/// packet that carries any of those is dropped rather than half-understood,
/// which is the fail-closed choice (see `docs/ARCHITECTURE.md` rule 3 — an
/// unclassifiable flow gets the default posture, and a flow we cannot parse is
/// unclassifiable).
///
/// Everything here is pure and synchronous so it can be tested without a
/// tunnel.
enum PacketCodec {

    static let ipv4 = 4
    static let ipv6 = 6

    static let protoTCP: UInt8 = 6
    static let protoUDP: UInt8 = 17

    static let tcpFIN: UInt8 = 0x01
    static let tcpSYN: UInt8 = 0x02
    static let tcpRST: UInt8 = 0x04
    static let tcpPSH: UInt8 = 0x08
    static let tcpACK: UInt8 = 0x10

    enum ParseFailure: Error {
        case tooShort
        case notIP
        case fragmented
        case badLength
        case unsupportedProtocol(UInt8)
        case truncatedTransport
    }

    /// One decoded packet, addresses kept as raw bytes so both families share
    /// one code path.
    struct Packet {
        let version: Int
        let source: [UInt8]
        let destination: [UInt8]
        let proto: UInt8
        let transport: Data

        var sourceString: String { Self.string(source) }
        var destinationString: String { Self.string(destination) }

        static func string(_ bytes: [UInt8]) -> String {
            if bytes.count == 4 {
                return bytes.map(String.init).joined(separator: ".")
            }
            // RFC 5952: compress the longest run of zero groups, leftmost on a
            // tie, and only when the run is two groups or more.
            let groups: [String] = stride(from: 0, to: 16, by: 2).map {
                String(format: "%x", (UInt16(bytes[$0]) << 8) | UInt16(bytes[$0 + 1]))
            }
            var bestStart = -1
            var bestLength = 0
            var index = 0
            while index < groups.count {
                guard groups[index] == "0" else { index += 1; continue }
                var end = index
                while end < groups.count, groups[end] == "0" { end += 1 }
                if end - index > bestLength {
                    bestStart = index
                    bestLength = end - index
                }
                index = end
            }
            guard bestLength > 1 else { return groups.joined(separator: ":") }

            let head = groups[..<bestStart].joined(separator: ":")
            let tail = groups[(bestStart + bestLength)...].joined(separator: ":")
            return head + "::" + tail
        }
    }

    // MARK: - Parsing

    static func parse(_ data: Data) throws -> Packet {
        let bytes = [UInt8](data)
        guard bytes.count >= 20 else { throw ParseFailure.tooShort }
        switch bytes[0] >> 4 {
        case 4:
            return try parseIPv4(bytes)
        case 6:
            return try parseIPv6(bytes)
        default:
            throw ParseFailure.notIP
        }
    }

    private static func parseIPv4(_ bytes: [UInt8]) throws -> Packet {
        let headerLength = Int(bytes[0] & 0x0F) * 4
        guard headerLength >= 20, bytes.count >= headerLength else { throw ParseFailure.tooShort }
        // Fragments: only the first fragment carries the transport header, and
        // reassembly is not implemented, so drop anything with MF set or a
        // non-zero offset.
        let flagsAndOffset = (UInt16(bytes[6]) << 8) | UInt16(bytes[7])
        if flagsAndOffset & 0x3FFF != 0 { throw ParseFailure.fragmented }

        let totalLength = Int((UInt16(bytes[2]) << 8) | UInt16(bytes[3]))
        guard totalLength >= headerLength, totalLength <= bytes.count else {
            throw ParseFailure.badLength
        }
        let proto = bytes[9]
        guard proto == protoTCP || proto == protoUDP else {
            throw ParseFailure.unsupportedProtocol(proto)
        }
        let transport = Data(bytes[headerLength..<totalLength])
        try validateTransport(transport, proto: proto)
        return Packet(
            version: 4,
            source: Array(bytes[12..<16]),
            destination: Array(bytes[16..<20]),
            proto: proto,
            transport: transport
        )
    }

    private static func parseIPv6(_ bytes: [UInt8]) throws -> Packet {
        guard bytes.count >= 40 else { throw ParseFailure.tooShort }
        let payloadLength = Int((UInt16(bytes[4]) << 8) | UInt16(bytes[5]))
        guard payloadLength > 0, 40 + payloadLength <= bytes.count else {
            throw ParseFailure.badLength
        }
        let proto = bytes[6]
        // 44 is a fragment header, 0/43/60 are extension headers. All dropped.
        guard proto == protoTCP || proto == protoUDP else {
            throw ParseFailure.unsupportedProtocol(proto)
        }
        let transport = Data(bytes[40..<(40 + payloadLength)])
        try validateTransport(transport, proto: proto)
        return Packet(
            version: 6,
            source: Array(bytes[8..<24]),
            destination: Array(bytes[24..<40]),
            proto: proto,
            transport: transport
        )
    }

    private static func validateTransport(_ transport: Data, proto: UInt8) throws {
        let minimum = proto == protoTCP ? 20 : 8
        guard transport.count >= minimum else { throw ParseFailure.truncatedTransport }
    }

    // MARK: - Transport header access

    struct TCPHeader {
        let sourcePort: UInt16
        let destinationPort: UInt16
        let sequence: UInt32
        let acknowledgement: UInt32
        let flags: UInt8
        let window: UInt16
        let payload: Data
    }

    static func tcpHeader(_ transport: Data) -> TCPHeader? {
        let bytes = [UInt8](transport)
        guard bytes.count >= 20 else { return nil }
        let dataOffset = Int(bytes[12] >> 4) * 4
        guard dataOffset >= 20, dataOffset <= bytes.count else { return nil }
        return TCPHeader(
            sourcePort: (UInt16(bytes[0]) << 8) | UInt16(bytes[1]),
            destinationPort: (UInt16(bytes[2]) << 8) | UInt16(bytes[3]),
            sequence: readUInt32(bytes, 4),
            acknowledgement: readUInt32(bytes, 8),
            flags: bytes[13],
            window: (UInt16(bytes[14]) << 8) | UInt16(bytes[15]),
            payload: Data(bytes[dataOffset...])
        )
    }

    struct UDPHeader {
        let sourcePort: UInt16
        let destinationPort: UInt16
        let payload: Data
    }

    static func udpHeader(_ transport: Data) -> UDPHeader? {
        let bytes = [UInt8](transport)
        guard bytes.count >= 8 else { return nil }
        let length = Int((UInt16(bytes[4]) << 8) | UInt16(bytes[5]))
        guard length >= 8, length <= bytes.count else { return nil }
        return UDPHeader(
            sourcePort: (UInt16(bytes[0]) << 8) | UInt16(bytes[1]),
            destinationPort: (UInt16(bytes[2]) << 8) | UInt16(bytes[3]),
            payload: Data(bytes[8..<length])
        )
    }

    // MARK: - Building

    /// Builds one TCP segment from the tunnel's side.
    ///
    /// `source`/`destination` are the tunnel's view: source is the address the
    /// app sent to, destination is the app's own address.
    static func buildTCP(
        version: Int,
        source: [UInt8],
        destination: [UInt8],
        sourcePort: UInt16,
        destinationPort: UInt16,
        sequence: UInt32,
        acknowledgement: UInt32,
        flags: UInt8,
        window: UInt16,
        payload: Data
    ) -> Data {
        var segment = Data(capacity: 20 + payload.count)
        segment.append(contentsOf: withUnsafeBytes(of: sourcePort.bigEndian, Array.init))
        segment.append(contentsOf: withUnsafeBytes(of: destinationPort.bigEndian, Array.init))
        segment.append(contentsOf: withUnsafeBytes(of: sequence.bigEndian, Array.init))
        segment.append(contentsOf: withUnsafeBytes(of: acknowledgement.bigEndian, Array.init))
        segment.append(0x50)  // data offset 5, no options
        segment.append(flags)
        segment.append(contentsOf: withUnsafeBytes(of: window.bigEndian, Array.init))
        segment.append(contentsOf: [0, 0])  // checksum placeholder
        segment.append(contentsOf: [0, 0])  // urgent pointer
        segment.append(payload)

        let checksum = transportChecksum(
            version: version,
            source: source,
            destination: destination,
            proto: protoTCP,
            segment: segment
        )
        segment[16] = UInt8(checksum >> 8)
        segment[17] = UInt8(checksum & 0xFF)
        return wrap(version: version, source: source, destination: destination, proto: protoTCP, segment: segment)
    }

    static func buildUDP(
        version: Int,
        source: [UInt8],
        destination: [UInt8],
        sourcePort: UInt16,
        destinationPort: UInt16,
        payload: Data
    ) -> Data {
        var segment = Data(capacity: 8 + payload.count)
        segment.append(contentsOf: withUnsafeBytes(of: sourcePort.bigEndian, Array.init))
        segment.append(contentsOf: withUnsafeBytes(of: destinationPort.bigEndian, Array.init))
        let length = UInt16(8 + payload.count)
        segment.append(contentsOf: withUnsafeBytes(of: length.bigEndian, Array.init))
        segment.append(contentsOf: [0, 0])
        segment.append(payload)

        var checksum = transportChecksum(
            version: version,
            source: source,
            destination: destination,
            proto: protoUDP,
            segment: segment
        )
        // A computed zero is transmitted as all ones for UDP (RFC 768).
        if checksum == 0 { checksum = 0xFFFF }
        segment[6] = UInt8(checksum >> 8)
        segment[7] = UInt8(checksum & 0xFF)
        return wrap(version: version, source: source, destination: destination, proto: protoUDP, segment: segment)
    }

    private static func wrap(
        version: Int,
        source: [UInt8],
        destination: [UInt8],
        proto: UInt8,
        segment: Data
    ) -> Data {
        var packet = Data(capacity: 40 + segment.count)
        if version == 4 {
            packet.append(0x45)
            packet.append(0)  // DSCP/ECN
            let total = UInt16(20 + segment.count)
            packet.append(contentsOf: withUnsafeBytes(of: total.bigEndian, Array.init))
            packet.append(contentsOf: [0, 0])  // identification
            packet.append(contentsOf: [0x40, 0])  // don't fragment
            packet.append(64)  // TTL
            packet.append(proto)
            packet.append(contentsOf: [0, 0])  // header checksum placeholder
            packet.append(contentsOf: source)
            packet.append(contentsOf: destination)
            let headerChecksum = onesComplementSum(packet)
            packet[10] = UInt8(headerChecksum >> 8)
            packet[11] = UInt8(headerChecksum & 0xFF)
        } else {
            packet.append(0x60)
            packet.append(contentsOf: [0, 0, 0])  // traffic class / flow label
            let payloadLength = UInt16(segment.count)
            packet.append(contentsOf: withUnsafeBytes(of: payloadLength.bigEndian, Array.init))
            packet.append(proto)
            packet.append(64)  // hop limit
            packet.append(contentsOf: source)
            packet.append(contentsOf: destination)
        }
        packet.append(segment)
        return packet
    }

    // MARK: - Checksums

    private static func transportChecksum(
        version: Int,
        source: [UInt8],
        destination: [UInt8],
        proto: UInt8,
        segment: Data
    ) -> UInt16 {
        var pseudo = Data()
        pseudo.append(contentsOf: source)
        pseudo.append(contentsOf: destination)
        if version == 4 {
            pseudo.append(0)
            pseudo.append(proto)
            let length = UInt16(segment.count)
            pseudo.append(contentsOf: withUnsafeBytes(of: length.bigEndian, Array.init))
        } else {
            let length = UInt32(segment.count)
            pseudo.append(contentsOf: withUnsafeBytes(of: length.bigEndian, Array.init))
            pseudo.append(contentsOf: [0, 0, 0, proto])
        }
        pseudo.append(segment)
        return onesComplementSum(pseudo)
    }

    /// RFC 1071 one's complement sum, folded and complemented.
    static func onesComplementSum(_ data: Data) -> UInt16 {
        var sum: UInt32 = 0
        let bytes = [UInt8](data)
        var index = 0
        while index + 1 < bytes.count {
            sum &+= (UInt32(bytes[index]) << 8) | UInt32(bytes[index + 1])
            index += 2
        }
        if index < bytes.count {
            sum &+= UInt32(bytes[index]) << 8
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    private static func readUInt32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }
}
