import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import UmbraCore

/// Answers DNS that arrives inside the tunnel.
///
/// ## Why this exists at all
///
/// A DNS proxy provider would be the natural home for this, but it only runs
/// on supervised devices (`docs/THREAT-MODEL.md` § 6). So the packet tunnel
/// claims `:53` and answers it here, which is the documented fallback.
///
/// ## The rule that matters
///
/// Fail-closed rule 4 (`docs/ARCHITECTURE.md`): if DoH fails, answer SERVFAIL.
/// Do **not** fall back to the system resolver. The system resolver is
/// plaintext on the local network, so a "helpful" fallback is a leak that
/// looks like success. The one exception is a query that is not DoH-shaped at
/// all (mDNS, LLMNR, a malformed packet) — those are answered SERVFAIL too,
/// for the same reason.
///
/// ## What is simplified, honestly
///
/// - One question per message. A query with `QDCOUNT != 1` gets SERVFAIL.
/// - No EDNS0 OPT record is added to the outbound query, so a large answer
///   relies on the DoH server's own truncation behaviour. TCP fallback inside
///   the tunnel is not implemented; a truncated answer is passed through with
///   TC set and the client's retry over TCP goes to the real destination.
/// - No local cache. Every query is a round trip. A cache would be a
///   fingerprinting surface as much as a speed-up, and the DoH resolver
///   already caches.
actor DNSSink {

    private let session: URLSession
    private let hosts: HostMap
    private let endpoint: URL

    /// Counters for the state file, so the UI can show that DNS is actually
    /// being answered rather than silently failing.
    private(set) var answered = 0
    private(set) var failed = 0

    var counters: (answered: Int, failed: Int) { (answered, failed) }

    /// Names answered without a network round trip.
    ///
    /// The DoH endpoint's own hostname has to be here or the resolver
    /// recurses: resolving `dns.quad9.net` would need DoH, which needs
    /// `dns.quad9.net` resolved. The addresses are Quad9's published service
    /// addresses (docs.quad9.net/services), pinned so a poisoned bootstrap
    /// cannot redirect the resolver.
    static let bootstrap: [String: [String]] = [
        "dns.quad9.net": ["9.9.9.9", "149.112.112.112"],
        "dns10.quad9.net": ["9.9.9.10", "149.112.112.10"],
        "dns11.quad9.net": ["9.9.9.11", "149.112.112.11"]
    ]

    init(hosts: HostMap, endpoint: URL = TunnelConstants.dohURL) {
        self.hosts = hosts
        self.endpoint = endpoint
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 5
        configuration.timeoutIntervalForResource = 8
        configuration.httpMaximumConnectionsPerHost = 4
        // No cookie jar, no credential store, no disk cache: the resolver
        // should not be able to correlate two runs.
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        self.session = URLSession(configuration: configuration)
    }

    /// Handles one DNS payload. Always returns a response payload.
    func handle(_ query: Data) async -> Data {
        guard let question = DNSMessage.question(in: query) else {
            failed += 1
            return DNSMessage.failure(for: query, rcode: .formatError)
        }

        // The canary is answered here, without a network round trip. That is
        // what makes the canary check meaningful: if the answer came from
        // anywhere else, the query did not reach this sink.
        if question.name == LeakCanary.name {
            answered += 1
            return DNSMessage.canaryAnswer(for: query, question: question)
        }

        // The DoH endpoint's own name is answered from a fixed bootstrap
        // table. Without this the resolver recurses: resolving the DoH host
        // needs DoH, which needs the DoH host resolved.
        if let addresses = Self.bootstrap[question.name] {
            answered += 1
            return DNSMessage.addressAnswer(for: query, question: question, addresses: addresses)
        }

        do {
            let answer = try await resolve(query)
            answered += 1
            await recordAnswers(answer, question: question)
            return answer
        } catch {
            // Fail-closed rule 4: SERVFAIL, never the system resolver.
            failed += 1
            return DNSMessage.failure(for: query, rcode: .serverFailure)
        }
    }

    private func resolve(_ query: Data) async throws -> Data {
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        request.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        request.httpBody = query

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw DNSError.badStatus
        }
        guard let parsed = DNSMessage.question(in: data) else { throw DNSError.malformedAnswer }
        // The resolver echoes the ID, but a proxy in the path might not, and
        // the client will drop a mismatched ID. Rewrite it to be sure.
        var answer = data
        if let id = DNSMessage.id(of: query) {
            answer[0] = UInt8(id >> 8)
            answer[1] = UInt8(id & 0xFF)
        }
        _ = parsed
        return answer
    }

    /// Feeds A/AAAA answers back into the host map so the classifier can name
    /// the flow that follows.
    private func recordAnswers(_ message: Data, question: DNSMessage.Question) async {
        for record in DNSMessage.answers(in: message) {
            guard let address = record.address else { continue }
            await hosts.record(address: address, name: question.name)
        }
    }

    enum DNSError: Error {
        case badStatus
        case malformedAnswer
    }
}

/// Minimal DNS wire parsing. Only what the sink needs: the header, the single
/// question, and A/AAAA answers.
enum DNSMessage {

    struct Question {
        let name: String
        let type: UInt16
        let endOffset: Int
    }

    struct Answer {
        let address: String?
    }

    enum RCode: UInt8 {
        case formatError = 1
        case serverFailure = 2
    }

    static func id(of message: Data) -> UInt16? {
        guard message.count >= 2 else { return nil }
        return (UInt16(message[0]) << 8) | UInt16(message[1])
    }

    static func question(in message: Data) -> Question? {
        let bytes = [UInt8](message)
        guard bytes.count >= 12 else { return nil }
        let questionCount = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        guard questionCount == 1 else { return nil }

        var offset = 12
        var labels: [String] = []
        while offset < bytes.count {
            let length = Int(bytes[offset])
            if length == 0 {
                offset += 1
                break
            }
            // Compression pointers are legal in a question but rare; a pointer
            // here means a malformed or exotic query, so bail rather than
            // follow it.
            guard length & 0xC0 == 0 else { return nil }
            guard offset + 1 + length <= bytes.count else { return nil }
            let label = String(decoding: bytes[(offset + 1)..<(offset + 1 + length)], as: UTF8.self)
            labels.append(label)
            offset += 1 + length
        }
        guard offset + 4 <= bytes.count, !labels.isEmpty else { return nil }
        let type = (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
        return Question(name: labels.joined(separator: "."), type: type, endOffset: offset + 4)
    }

    /// Walks the answer section for A and AAAA records.
    static func answers(in message: Data) -> [Answer] {
        let bytes = [UInt8](message)
        guard bytes.count >= 12 else { return [] }
        let questionCount = Int((UInt16(bytes[4]) << 8) | UInt16(bytes[5]))
        let answerCount = Int((UInt16(bytes[6]) << 8) | UInt16(bytes[7]))
        guard answerCount > 0 else { return [] }

        var offset = 12
        for _ in 0..<questionCount {
            guard let question = question(in: Data(bytes)) else { return [] }
            offset = question.endOffset
            break
        }

        var results: [Answer] = []
        for _ in 0..<answerCount {
            guard let (_, afterName) = skipName(bytes, at: offset) else { break }
            offset = afterName
            guard offset + 10 <= bytes.count else { break }
            let type = (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
            let length = Int((UInt16(bytes[offset + 8]) << 8) | UInt16(bytes[offset + 9]))
            offset += 10
            guard offset + length <= bytes.count else { break }
            if type == 1, length == 4 {
                results.append(Answer(address: bytes[offset..<(offset + 4)].map(String.init).joined(separator: ".")))
            } else if type == 28, length == 16 {
                let raw = Array(bytes[offset..<(offset + 16)])
                results.append(Answer(address: PacketCodec.Packet.string(raw)))
            } else {
                results.append(Answer(address: nil))
            }
            offset += length
        }
        return results
    }

    private static func skipName(_ bytes: [UInt8], at start: Int) -> (String, Int)? {
        var offset = start
        var labels: [String] = []
        var jumped = false
        var resume = start
        var hops = 0
        while offset < bytes.count, hops < 64 {
            hops += 1
            let length = Int(bytes[offset])
            if length == 0 {
                offset += 1
                if !jumped { resume = offset }
                break
            }
            if length & 0xC0 == 0xC0 {
                guard offset + 1 < bytes.count else { return nil }
                let pointer = (Int(bytes[offset] & 0x3F) << 8) | Int(bytes[offset + 1])
                if !jumped { resume = offset + 2 }
                jumped = true
                offset = pointer
                continue
            }
            guard offset + 1 + length <= bytes.count else { return nil }
            labels.append(String(decoding: bytes[(offset + 1)..<(offset + 1 + length)], as: UTF8.self))
            offset += 1 + length
            if !jumped { resume = offset }
        }
        return (labels.joined(separator: "."), resume)
    }

    /// Builds a response that echoes the question and carries `rcode`.
    static func failure(for query: Data, rcode: RCode) -> Data {
        let bytes = [UInt8](query)
        guard bytes.count >= 12 else {
            // Not even a header: synthesise one so the client sees something
            // it can time out on rather than silence.
            return Data([0, 0, 0x81, 0x82, 0, 0, 0, 0, 0, 0, 0, 0])
        }
        var response = Data(bytes.prefix(12))
        // QR set, RD copied from the query, RA set, rcode applied.
        let queryFlags = (UInt16(bytes[2]) << 8) | UInt16(bytes[3])
        let flags = UInt16(0x8000) | (queryFlags & 0x0100) | 0x0080 | UInt16(rcode.rawValue)
        response[2] = UInt8(flags >> 8)
        response[3] = UInt8(flags & 0xFF)
        response[6] = 0
        response[7] = 0
        response[8] = 0
        response[9] = 0
        response[10] = 0
        response[11] = 0
        if let question = question(in: query) {
            response.append(contentsOf: bytes[12..<question.endOffset])
        } else {
            response[4] = 0
            response[5] = 0
        }
        return response
    }

    /// Answers the canary with the sink address, in the family the question
    /// asked for. A canary that resolves to the sink can only have come from
    /// this sink, because the sink is in a range nothing else uses.
    static func canaryAnswer(for query: Data, question: Question) -> Data {
        let wantsIPv6 = question.type == 28
        let address: [UInt8] = wantsIPv6
            ? [0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]
            : [198, 18, 0, 1]
        return addressAnswer(for: query, question: question, raw: [address])
    }

    /// Answers with a list of literal addresses, filtered to the family asked
    /// for. Used for the canary and for the DoH bootstrap names.
    static func addressAnswer(for query: Data, question: Question, addresses: [String]) -> Data {
        let raw = addresses.compactMap { parse($0) }
        return addressAnswer(for: query, question: question, raw: raw)
    }

    static func addressAnswer(for query: Data, question: Question, raw: [[UInt8]]) -> Data {
        let bytes = [UInt8](query)
        guard bytes.count >= 12 else { return failure(for: query, rcode: .serverFailure) }

        let wanted = question.type == 28 ? 16 : 4
        let matching = raw.filter { $0.count == wanted }

        var response = Data(bytes.prefix(12))
        let queryFlags = (UInt16(bytes[2]) << 8) | UInt16(bytes[3])
        // QR, RD copied, RA, NOERROR.
        let flags = UInt16(0x8000) | (queryFlags & 0x0100) | 0x0080
        response[2] = UInt8(flags >> 8)
        response[3] = UInt8(flags & 0xFF)
        response[6] = UInt8(matching.count >> 8)
        response[7] = UInt8(matching.count & 0xFF)
        response[8] = 0
        response[9] = 0
        response[10] = 0
        response[11] = 0

        response.append(contentsOf: bytes[12..<question.endOffset])
        for address in matching {
            // Answer name: a compression pointer to the question at offset 12.
            response.append(contentsOf: [0xC0, 0x0C])
            response.append(contentsOf: [0, UInt8(wanted == 16 ? 28 : 1)])  // type
            response.append(contentsOf: [0, 1])  // class IN
            response.append(contentsOf: [0, 0, 0, 60])  // TTL 60
            let length = UInt16(address.count)
            response.append(UInt8(length >> 8))
            response.append(UInt8(length & 0xFF))
            response.append(contentsOf: address)
        }
        return response
    }

    /// Parses a literal IPv4 or IPv6 address into its bytes.
    static func parse(_ text: String) -> [UInt8]? {
        if text.contains(":") {
            var bytes: [UInt8] = []
            let halves = text.components(separatedBy: "::")
            guard halves.count <= 2 else { return nil }
            func groups(_ part: String) -> [UInt16]? {
                guard !part.isEmpty else { return [] }
                var out: [UInt16] = []
                for group in part.split(separator: ":") {
                    guard let value = UInt16(group, radix: 16) else { return nil }
                    out.append(value)
                }
                return out
            }
            guard let head = groups(halves[0]) else { return nil }
            let tail = halves.count == 2 ? groups(halves[1]) : []
            guard let tail else { return nil }
            let fill = 8 - head.count - tail.count
            guard halves.count == 2 ? fill >= 0 : fill == 0 else { return nil }
            let all = head + Array(repeating: UInt16(0), count: max(fill, 0)) + tail
            guard all.count == 8 else { return nil }
            for group in all {
                bytes.append(UInt8(group >> 8))
                bytes.append(UInt8(group & 0xFF))
            }
            return bytes
        }
        let parts = text.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var bytes: [UInt8] = []
        for part in parts {
            guard let value = UInt8(part) else { return nil }
            bytes.append(value)
        }
        return bytes
    }
}
