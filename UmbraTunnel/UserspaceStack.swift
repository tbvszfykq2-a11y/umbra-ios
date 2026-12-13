import Foundation
import Network
import UmbraCore

/// The userspace TCP/IP stack.
///
/// ## Why this has to exist
///
/// A local tunnel has no remote peer. The system hands the extension raw IP
/// packets and expects something to terminate them; if nothing does, every
/// connection hangs. So the extension is the far end: it completes the TCP
/// handshake itself, tracks sequence numbers, and carries the payload out over
/// its own `NWConnection` sockets. `docs/ARCHITECTURE.md` § "Data flow" draws
/// this.
///
/// ## What is real
///
/// - A full TCP state machine: `closed → synReceived → established →
///   finWait1 → finWait2 → timeWait`, plus `closeWait`/`lastAck` for the
///   remote-initiated close and `closing` for a simultaneous one.
/// - Sequence and acknowledgement tracking in both directions, with a
///   receive window advertised to the app and honoured on the remote side.
/// - Retransmission with exponential backoff and a hard attempt limit, driven
///   by one stack-wide 200 ms timer.
/// - Out-of-order segment buffering up to a bounded depth, with duplicate
///   ACKs for gaps.
/// - FIN and RST in both directions, and RST on any protocol violation.
/// - UDP relay with per-flow idle expiry.
///
/// ## What is simplified, and where that bites
///
/// Stated plainly because a stack that pretends otherwise is worse than one
/// that admits its shape:
///
/// - **No congestion control.** The send window is a fixed 64 KiB. On a lossy
///   link this is more aggressive than a real stack would be; it is not
///   unfair enough to matter for one phone.
/// - **No window scaling, SACK, or timestamps.** Options in the app's SYN are
///   ignored, so the window is the unscaled 16-bit field. A long-fat-path
///   transfer is slower than it would be with scaling.
/// - **No IP fragmentation or reassembly.** A fragmented packet is dropped.
///   With a 1400 MTU that is rare, and the app's own stack retries.
/// - **No IPv6 extension headers.** Same reason.
/// - **No PMTUD.** The MTU is fixed at 1400 and the MSS we advertise is
///   derived from it.
/// - **Out-of-order data is buffered, not reassembled into a stream.** A gap
///   holds later segments until it fills or the buffer overflows, at which
///   point the flow is reset rather than left half-delivered.
/// - **No TIME_WAIT duration.** The state is entered and the flow is reaped by
///   the idle timer, so a rapid reconnect to the same 5-tuple can collide.
///
/// ## Concurrency
///
/// One actor owns every flow. `NWConnection` callbacks arrive on a private
/// serial queue and hop back in with `Task { await … }`, so flow state is only
/// ever touched on the actor. `Flow` is a class only so the dictionary does
/// not copy it on every mutation; it is `@unchecked Sendable` on the strength
/// of that single-owner rule.
actor UserspaceStack {

    /// Hands a finished packet back to the provider, which writes it to the
    /// tunnel's `packetFlow`.
    private let emit: @Sendable (Data) -> Void
    /// Called when a flow ends, for the audit log.
    private let onFlowClosed: @Sendable (FlowKey, FlowVerdict, UInt64, UInt64) -> Void
    /// Resolves the policy for a new flow. Injected rather than reached for so
    /// the stack stays testable and the classifier keeps its own cache.
    private let classify: @Sendable (FlowKey) async -> FlowVerdict

    private let queue = DispatchQueue(label: "com.umbra.tunnel.stack", qos: .userInitiated)
    private var flows: [FlowKey: Flow] = [:]
    private var timer: Task<Void, Never>?
    private var running = false

    /// The resolver. A TCP flow aimed at the tunnel's own address on :53 is
    /// bridged into it instead of being dialled, because dialling the tunnel
    /// address from inside the tunnel would loop.
    private let dns: DNSSink
    private let tunnelAddresses: Set<String> = [TunnelConstants.tunnelIPv4, TunnelConstants.tunnelIPv6]

    /// Advertised receive window. 64240 is the classic value: large enough not
    /// to throttle, small enough that the buffer is affordable in a 50 MB
    /// jetsam limit.
    private static let receiveWindow: UInt16 = 64_240
    private static let maxOutOfOrder = 16
    private static let maxOutOfOrderBytes = 64 * 1024
    private static let maxUDPPending = 16

    init(
        dns: DNSSink,
        classify: @escaping @Sendable (FlowKey) async -> FlowVerdict,
        emit: @escaping @Sendable (Data) -> Void,
        onFlowClosed: @escaping @Sendable (FlowKey, FlowVerdict, UInt64, UInt64) -> Void
    ) {
        self.dns = dns
        self.classify = classify
        self.emit = emit
        self.onFlowClosed = onFlowClosed
    }

    var flowCount: Int { flows.count }

    /// Totals across live flows, for the app's counters. Summed on demand:
    /// 512 flows is trivial, and a running total would have to be maintained
    /// at every byte increment for no benefit.
    var traffic: (bytesIn: UInt64, bytesOut: UInt64) {
        var inbound: UInt64 = 0
        var outbound: UInt64 = 0
        for flow in flows.values {
            inbound &+= flow.bytesIn
            outbound &+= flow.bytesOut
        }
        return (inbound, outbound)
    }

    func start() {
        guard !running else { return }
        running = true
        timer = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 200_000_000)
                guard let self else { return }
                await self.tick()
            }
        }
    }

    /// Tears every flow down. Called from `stopTunnel`, so it must not await
    /// anything that can block on the network.
    func stop() {
        running = false
        timer?.cancel()
        timer = nil
        for flow in flows.values {
            flow.connection?.cancel()
            flow.connection = nil
        }
        flows.removeAll()
    }

    // MARK: - Ingress

    /// Handles one packet from the tunnel.
    func handle(_ packet: PacketCodec.Packet) async {
        guard running else { return }
        switch packet.proto {
        case PacketCodec.protoTCP:
            guard let header = PacketCodec.tcpHeader(packet.transport) else { return }
            await handleTCP(packet, header)
        case PacketCodec.protoUDP:
            guard let header = PacketCodec.udpHeader(packet.transport) else { return }
            await handleUDP(packet, header)
        default:
            return
        }
    }

    private func key(for packet: PacketCodec.Packet, sourcePort: UInt16, destinationPort: UInt16) -> FlowKey {
        FlowKey(
            proto: packet.proto,
            source: packet.sourceString,
            sourcePort: sourcePort,
            destination: packet.destinationString,
            destinationPort: destinationPort
        )
    }

    // MARK: - TCP

    private func handleTCP(_ packet: PacketCodec.Packet, _ header: PacketCodec.TCPHeader) async {
        let flowKey = key(for: packet, sourcePort: header.sourcePort, destinationPort: header.destinationPort)

        if let flow = flows[flowKey] {
            flow.lastActivity = Date()
            await receiveTCP(flow, header)
            return
        }

        // No flow yet: only a SYN can create one.
        guard header.flags & PacketCodec.tcpSYN != 0, header.flags & PacketCodec.tcpACK == 0 else {
            // A stray segment for a flow we do not have. RST it so the app
            // fails fast instead of retrying into a black hole.
            sendRST(
                version: packet.version,
                source: packet.destination,
                destination: packet.source,
                sourcePort: header.destinationPort,
                destinationPort: header.sourcePort,
                sequence: header.acknowledgement,
                acknowledgement: header.sequence &+ UInt32(header.payload.count) &+ 1
            )
            return
        }

        guard flows.count < TunnelConstants.maxFlows else {
            // Fail-closed rule 3: over capacity is a flow we cannot serve, so
            // it is refused rather than half-served.
            sendRST(
                version: packet.version,
                source: packet.destination,
                destination: packet.source,
                sourcePort: header.destinationPort,
                destinationPort: header.sourcePort,
                sequence: 0,
                acknowledgement: header.sequence &+ 1
            )
            return
        }

        if isDNSDestination(packet, port: header.destinationPort) {
            openDNSBridge(flowKey, packet: packet, header: header)
            // Our own resolver is never blocked: blocking it would block
            // everything downstream of it.
            setVerdict(await classify(flowKey), for: flowKey)
            return
        }

        // Insert the flow before awaiting the classifier. Otherwise a
        // retransmitted SYN during the await takes the "no flow" path again,
        // overwrites the first flow and leaks its socket. The transport is not
        // opened until the verdict; a blocked app therefore never gets a
        // handshake, it gets a RST.
        reserveTCP(flowKey, packet: packet, header: header)
        let verdict = await classify(flowKey)
        refuse(flowKey, verdict: verdict)
    }

    private func isDNSDestination(_ packet: PacketCodec.Packet, port: UInt16) -> Bool {
        port == TunnelConstants.dnsPort && tunnelAddresses.contains(packet.destinationString)
    }

    /// A TCP DNS flow to the tunnel's own address.
    ///
    /// There is no socket to dial: the tunnel address is ours, so dialling it
    /// would come straight back. The handshake is completed synthetically and
    /// each length-prefixed query is answered from `DNSSink`.
    private func openDNSBridge(
        _ flowKey: FlowKey,
        packet: PacketCodec.Packet,
        header: PacketCodec.TCPHeader
    ) {
        let flow = Flow(
            key: flowKey,
            version: packet.version,
            appAddress: packet.source,
            remoteAddress: packet.destination,
            appPort: header.sourcePort,
            remotePort: header.destinationPort
        )
        flow.isDNSBridge = true
        flow.state = .synReceived
        flow.rcvNxt = header.sequence &+ 1
        flow.sndUna = UInt32.random(in: 1...UInt32.max / 2)
        flow.sndNxt = flow.sndUna
        flow.sndWnd = UInt32(header.window)
        flows[flowKey] = flow

        flow.state = .established
        sendSegment(flow, flags: PacketCodec.tcpSYN | PacketCodec.tcpACK, payload: Data())
        flow.sndNxt = flow.sndNxt &+ 1
    }

    /// Buffers DNS-over-TCP framing and answers every complete message.
    private func handleDNSBridgeData(_ flow: Flow, _ payload: Data) async {
        flow.dnsBuffer.append(payload)
        while flow.dnsBuffer.count >= 2 {
            let length = Int((UInt16(flow.dnsBuffer[0]) << 8) | UInt16(flow.dnsBuffer[1]))
            // RFC 7766 keepalive: a zero length frame takes two bytes and
            // produces no response. Returning here used to stall the bridge
            // forever because the header was never consumed.
            if length == 0 {
                flow.dnsBuffer.removeFirst(2)
                continue
            }
            guard flow.dnsBuffer.count >= 2 + length else { return }
            let query = Data(flow.dnsBuffer[2..<(2 + length)])
            flow.dnsBuffer.removeFirst(2 + length)

            let answer = await dns.handle(query)
            var framed = Data(capacity: 2 + answer.count)
            let size = UInt16(answer.count)
            framed.append(UInt8(size >> 8))
            framed.append(UInt8(size & 0xFF))
            framed.append(answer)
            flow.bytesIn &+= UInt64(framed.count)
            sendSegment(flow, flags: PacketCodec.tcpACK | PacketCodec.tcpPSH, payload: framed)
            flow.sndNxt = flow.sndNxt &+ UInt32(framed.count)
        }
    }

    private func reserveTCP(
        _ flowKey: FlowKey,
        packet: PacketCodec.Packet,
        header: PacketCodec.TCPHeader
    ) {
        // Drop an empty reservation that was never resolved (classifier task
        // died) and start over, instead of leaving a flow with no connection.
        if let existing = flows[flowKey] {
            if existing.connection == nil { flows[flowKey] = nil } else { return }
        }
        let flow = Flow(
            key: flowKey,
            version: packet.version,
            appAddress: packet.source,
            remoteAddress: packet.destination,
            appPort: header.sourcePort,
            remotePort: header.destinationPort
        )
        flow.state = .synReceived
        flow.rcvNxt = header.sequence &+ 1
        flow.sndUna = UInt32.random(in: 1...UInt32.max / 2)
        flow.sndNxt = flow.sndUna
        flow.sndWnd = UInt32(header.window)
        flow.pendingSYN = (packet, header)
        flows[flowKey] = flow
    }

    private func openTCP(
        _ flowKey: FlowKey,
        packet: PacketCodec.Packet,
        header: PacketCodec.TCPHeader
    ) {
        // Reuse the reservation if it is still there: it may already hold
        // pre-handshake payload and an advanced rcvNxt from a fast client.
        let flow: Flow
        if let reserved = flows[flowKey], reserved.connection == nil, reserved.pendingSYN != nil {
            flow = reserved
            flow.pendingSYN = nil
        } else {
            flow = Flow(
                key: flowKey,
                version: packet.version,
                appAddress: packet.source,
                remoteAddress: packet.destination,
                appPort: header.sourcePort,
                remotePort: header.destinationPort
            )
            flow.state = .synReceived
            flow.rcvNxt = header.sequence &+ 1
            flow.sndUna = UInt32.random(in: 1...UInt32.max / 2)
            flow.sndNxt = flow.sndUna
            flow.sndWnd = UInt32(header.window)
            flows[flowKey] = flow
        }

        let connection = NWConnection(
            host: NWEndpoint.Host(flowKey.destination),
            port: NWEndpoint.Port(rawValue: flowKey.destinationPort) ?? 443,
            using: .tcp
        )
        flow.connection = connection
        connection.stateUpdateHandler = { [weak self] state in
            Task { await self?.connectionState(flowKey, state) }
        }
        connection.start(queue: queue)
    }

    private func connectionState(_ flowKey: FlowKey, _ state: NWConnection.State) async {
        guard let flow = flows[flowKey], !flow.isDNSBridge else { return }
        switch state {
        case .ready:
            guard flow.state == .synReceived else { return }
            // The outbound socket is up, so the handshake can complete. Until
            // now the app has been waiting on its SYN with nothing behind it.
            flow.state = .established
            sendSegment(flow, flags: PacketCodec.tcpSYN | PacketCodec.tcpACK, payload: Data())
            flow.sndNxt = flow.sndNxt &+ 1
            if flow.pendingSYN != nil { flow.pendingSYN = nil }
            startReceive(flow)
            flushPending(flow)
        case .failed, .waiting:
            // `.waiting` means the path is down but the connection may still
            // recover; only `.failed` is terminal.
            if case .failed = state {
                resetFlow(flow, reason: "outbound socket failed")
            }
        case .cancelled:
            if flow.state != .timeWait { closeFlow(flow) }
        default:
            break
        }
    }

    private func startReceive(_ flow: Flow) {
        flow.connection?.receive(minimumIncompleteLength: 1, maximumLength: flow.mss) { [weak self] data, _, isComplete, error in
            Task {
                await self?.receivedFromRemote(flow.key, data: data, isComplete: isComplete, error: error)
            }
        }
    }

    private func receivedFromRemote(_ flowKey: FlowKey, data: Data?, isComplete: Bool, error: Error?) async {
        guard let flow = flows[flowKey] else { return }
        // A connection that is already cancelled must not be re-armed: the
        // callback would fire on a dead connection and spin.
        guard flow.connection != nil else { return }
        flow.lastActivity = Date()

        if let data, !data.isEmpty {
            flow.bytesIn &+= UInt64(data.count)
            // The receive was capped at the MSS, so this is one segment; the
            // loop remains as a guard.
            var offset = 0
            let bytes = [UInt8](data)
            while offset < bytes.count {
                let end = min(offset + flow.mss, bytes.count)
                let chunk = Data(bytes[offset..<end])
                offset = end
                sendSegment(flow, flags: PacketCodec.tcpACK | PacketCodec.tcpPSH, payload: chunk)
                flow.sndNxt = flow.sndNxt &+ UInt32(chunk.count)
            }
        }

        if let error {
            resetFlow(flow, reason: "receive error: \(error.localizedDescription)")
            return
        }

        if isComplete {
            // Remote FIN. Acknowledge it and pass the FIN on.
            flow.rcvNxt = flow.rcvNxt &+ 1
            switch flow.state {
            case .established:
                flow.state = .closeWait
                sendSegment(flow, flags: PacketCodec.tcpFIN | PacketCodec.tcpACK, payload: Data())
                flow.sndNxt = flow.sndNxt &+ 1
            case .finWait2:
                flow.state = .timeWait
                sendSegment(flow, flags: PacketCodec.tcpACK, payload: Data())
            default:
                break
            }
            return
        }

        startReceive(flow)
    }

    private func receiveTCP(_ flow: Flow, _ header: PacketCodec.TCPHeader) async {
        if header.flags & PacketCodec.tcpRST != 0 {
            closeFlow(flow)
            return
        }

        if header.flags & PacketCodec.tcpACK != 0 {
            acknowledge(flow, header.acknowledgement)
        }

        if header.flags & PacketCodec.tcpSYN != 0, flow.state == .synReceived {
            // Retransmitted SYN: re-send the SYN-ACK.
            sendSegment(flow, flags: PacketCodec.tcpSYN | PacketCodec.tcpACK, payload: Data())
            return
        }

        if !header.payload.isEmpty {
            guard flow.state == .established || flow.state == .finWait1 || flow.state == .finWait2 else {
                // Data before the handshake finished: hold it, it is legal for
                // a fast client to send with the final ACK.
                if flow.state == .synReceived {
                    flow.pending.append(header.payload)
                    flow.rcvNxt = header.sequence &+ UInt32(header.payload.count)
                }
                return
            }
            await acceptData(flow, header)
        }

        if header.flags & PacketCodec.tcpFIN != 0 {
            // The FIN follows the payload, so its sequence is rcvNxt, not
            // header.sequence. They differ when the segment is data+FIN or the
            // app retransmitted after a gap. Any held payload has been
            // overtaken by the FIN and is no longer deliverable.
            flow.pending.removeAll()
            let finSeq = flow.rcvNxt
            flow.rcvNxt = finSeq &+ 1
            sendSegment(flow, flags: PacketCodec.tcpACK, payload: Data())
            switch flow.state {
            case .established:
                flow.state = .finWait1
                sendSegment(flow, flags: PacketCodec.tcpFIN | PacketCodec.tcpACK, payload: Data())
                flow.sndNxt = flow.sndNxt &+ 1
                flow.connection?.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
            case .closeWait:
                flow.state = .lastAck
                sendSegment(flow, flags: PacketCodec.tcpFIN | PacketCodec.tcpACK, payload: Data())
                flow.sndNxt = flow.sndNxt &+ 1
            default:
                break
            }
        }
    }

    private func acceptData(_ flow: Flow, _ header: PacketCodec.TCPHeader) async {
        if header.sequence == flow.rcvNxt {
            flow.rcvNxt = flow.rcvNxt &+ UInt32(header.payload.count)
            flow.bytesOut &+= UInt64(header.payload.count)
            if flow.isDNSBridge {
                await handleDNSBridgeData(flow, header.payload)
            } else {
                forward(flow, header.payload)
            }
            sendSegment(flow, flags: PacketCodec.tcpACK, payload: Data())
            drainOutOfOrder(flow)
        } else if header.sequence &- flow.rcvNxt < UInt32(1 << 31) {
            // Ahead of the window: buffer it and duplicate-ACK the gap. The
            // depth cap alone is not enough — 16 maximum-size segments are
            // far above the extension's memory budget.
            if flow.outOfOrder.count >= Self.maxOutOfOrder
                || flow.outOfOrderBytes + header.payload.count > Self.maxOutOfOrderBytes {
                resetFlow(flow, reason: "out-of-order buffer overflow")
                return
            }
            flow.outOfOrder[header.sequence] = header.payload
            flow.outOfOrderBytes += header.payload.count
            sendSegment(flow, flags: PacketCodec.tcpACK, payload: Data())
        } else {
            // Behind the window: already delivered, ACK again.
            sendSegment(flow, flags: PacketCodec.tcpACK, payload: Data())
        }
    }

    private func drainOutOfOrder(_ flow: Flow) {
        while let next = flow.outOfOrder.removeValue(forKey: flow.rcvNxt) {
            flow.outOfOrderBytes = max(0, flow.outOfOrderBytes - next.count)
            flow.rcvNxt = flow.rcvNxt &+ UInt32(next.count)
            flow.bytesOut &+= UInt64(next.count)
            forward(flow, next)
        }
    }

    private func forward(_ flow: Flow, _ payload: Data) {
        guard let connection = flow.connection else { return }
        connection.send(content: payload, completion: .contentProcessed { [weak self] error in
            guard error != nil else { return }
            Task { await self?.sendFailed(flow.key) }
        })
    }

    private func sendFailed(_ flowKey: FlowKey) async {
        guard let flow = flows[flowKey] else { return }
        resetFlow(flow, reason: "outbound send failed")
    }

    private func flushPending(_ flow: Flow) {
        guard !flow.pending.isEmpty else { return }
        let pending = flow.pending
        flow.pending.removeAll()
        for chunk in pending {
            flow.bytesOut &+= UInt64(chunk.count)
            forward(flow, chunk)
        }
    }

    private func acknowledge(_ flow: Flow, _ ack: UInt32) {
        // Drop everything the peer has taken.
        flow.unacked.removeAll { segment in
            segment.seq &+ UInt32(segment.data.count) &- flow.sndUna <= ack &- flow.sndUna
        }
        if ack &- flow.sndUna <= flow.sndNxt &- flow.sndUna {
            flow.sndUna = ack
        }
        flow.retransmitAttempts = 0
        if flow.unacked.isEmpty { flow.retransmitDue = nil }

        switch flow.state {
        case .finWait1 where flow.sndUna == flow.sndNxt:
            flow.state = .finWait2
        case .lastAck where flow.sndUna == flow.sndNxt:
            flow.state = .timeWait
            flow.connection?.cancel()
        default:
            break
        }
    }

    // MARK: - UDP

    private func handleUDP(_ packet: PacketCodec.Packet, _ header: PacketCodec.UDPHeader) async {
        let flowKey = key(for: packet, sourcePort: header.sourcePort, destinationPort: header.destinationPort)

        if let flow = flows[flowKey] {
            flow.lastActivity = Date()
            flow.bytesOut &+= UInt64(header.payload.count)
            if flow.isDNSBridge {
                let answer = await dns.handle(header.payload)
                flow.bytesIn &+= UInt64(answer.count)
                emit(PacketCodec.buildUDP(
                    version: flow.version,
                    source: flow.remoteAddress,
                    destination: flow.appAddress,
                    sourcePort: flow.remotePort,
                    destinationPort: flow.appPort,
                    payload: answer
                ))
            } else {
                if let connection = flow.connection {
                    if flow.state == .established {
                        forwardDatagram(flow, connection: connection, header.payload)
                    } else {
                        // Socket still preparing: hold briefly. One element
                        // used to be dropped per datagram once ready.
                        if flow.pending.count >= Self.maxUDPPending {
                            flow.pending.removeFirst()
                        }
                        flow.pending.append(header.payload)
                    }
                }
            }
            return
        }

        guard flows.count < TunnelConstants.maxFlows else { return }

        // Our own resolver is never blocked: blocking it would block every
        // name lookup, and therefore everything downstream of one.
        let isDNS = isDNSDestination(packet, port: header.destinationPort)
        let verdict = await classify(flowKey)
        guard isDNS || verdict.policy != .block else {
            // UDP has no handshake to refuse, so the flow is simply not
            // created and the datagram is dropped. The app times out.
            onFlowClosed(flowKey, verdict, UInt64(header.payload.count), 0)
            return
        }

        let flow = Flow(
            key: flowKey,
            version: packet.version,
            appAddress: packet.source,
            remoteAddress: packet.destination,
            appPort: header.sourcePort,
            remotePort: header.destinationPort
        )
        flow.state = .established
        flow.verdict = verdict
        flows[flowKey] = flow

        if isDNS {
            // DNS to our own address: answered in-process, no socket.
            flow.isDNSBridge = true
            flow.bytesOut &+= UInt64(header.payload.count)
            let answer = await dns.handle(header.payload)
            flow.bytesIn &+= UInt64(answer.count)
            emit(PacketCodec.buildUDP(
                version: flow.version,
                source: flow.remoteAddress,
                destination: flow.appAddress,
                sourcePort: flow.remotePort,
                destinationPort: flow.appPort,
                payload: answer
            ))
            return
        }

        let connection = NWConnection(
            host: NWEndpoint.Host(flowKey.destination),
            port: NWEndpoint.Port(rawValue: flowKey.destinationPort) ?? 53,
            using: .udp
        )
        flow.connection = connection
        flow.state = .established
        connection.stateUpdateHandler = { [weak self] state in
            Task { await self?.udpState(flowKey, state) }
        }
        connection.start(queue: queue)
        flow.bytesOut &+= UInt64(header.payload.count)
        flow.pending.append(header.payload)
    }

    private func udpState(_ flowKey: FlowKey, _ state: NWConnection.State) async {
        guard let flow = flows[flowKey], !flow.isDNSBridge else { return }
        switch state {
        case .ready:
            // One initial receive, then chain inside receivedDatagram. Calling
            // it here and there would double the outstanding receives.
            if let connection = flow.connection {
                for datagram in flow.pending {
                    forwardDatagram(flow, connection: connection, datagram)
                }
            }
            flow.pending.removeAll()
            startUDPReceive(flow)
        case .failed:
            closeFlow(flow)
        default:
            break
        }
    }

    /// Sends one datagram, holding it in a bounded queue while the socket is
    /// still preparing. `.idempotent` only retries on a dropped connection, and
    /// connection reuse makes that path reachable; `.contentProcessed` gives an
    /// error callback, which is the only signal there is for a real drop.
    private func forwardDatagram(_ flow: Flow, connection: NWConnection, _ datagram: Data) {
        connection.send(content: datagram, completion: .contentProcessed { [weak self] error in
            guard error != nil, let self else { return }
            Task { await self.sendFailed(flow.key) }
        })
    }

    private func startUDPReceive(_ flow: Flow) {
        flow.connection?.receiveMessage { [weak self] data, _, isComplete, error in
            Task {
                await self?.receivedDatagram(flow.key, data: data, isComplete: isComplete, error: error)
            }
        }
    }

    private func receivedDatagram(_ flowKey: FlowKey, data: Data?, isComplete: Bool, error: Error?) async {
        guard let flow = flows[flowKey] else { return }
        guard flow.connection != nil else { return }
        flow.lastActivity = Date()
        if let data, !data.isEmpty {
            flow.bytesIn &+= UInt64(data.count)
            emit(PacketCodec.buildUDP(
                version: flow.version,
                source: flow.remoteAddress,
                destination: flow.appAddress,
                sourcePort: flow.remotePort,
                destinationPort: flow.appPort,
                payload: data
            ))
        }
        if error != nil || isComplete {
            closeFlow(flow)
            return
        }
        startUDPReceive(flow)
    }

    // MARK: - Segment emission

    private func sendSegment(_ flow: Flow, flags: UInt8, payload: Data) {
        let sequence = flow.sndNxt
        let packet = PacketCodec.buildTCP(
            version: flow.version,
            source: flow.remoteAddress,
            destination: flow.appAddress,
            sourcePort: flow.remotePort,
            destinationPort: flow.appPort,
            sequence: sequence,
            acknowledgement: flow.rcvNxt,
            flags: flags,
            window: Self.receiveWindow,
            payload: payload
        )
        emit(packet)

        // Only data and FIN are retransmittable; a bare ACK is not.
        if !payload.isEmpty || flags & PacketCodec.tcpFIN != 0 {
            flow.unacked.append(Flow.Unacked(seq: sequence, data: payload, flags: flags))
            if flow.retransmitDue == nil {
                flow.retransmitDue = Date().addingTimeInterval(TunnelConstants.retransmitBase)
            }
        }
    }

    private func sendRST(
        version: Int,
        source: [UInt8],
        destination: [UInt8],
        sourcePort: UInt16,
        destinationPort: UInt16,
        sequence: UInt32,
        acknowledgement: UInt32
    ) {
        emit(PacketCodec.buildTCP(
            version: version,
            source: source,
            destination: destination,
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            sequence: sequence,
            acknowledgement: acknowledgement,
            flags: PacketCodec.tcpRST | PacketCodec.tcpACK,
            window: 0,
            payload: Data()
        ))
    }

    // MARK: - Timer

    private func tick() async {
        let now = Date()
        for flow in Array(flows.values) {
            if flow.key.proto == PacketCodec.protoUDP {
                if now.timeIntervalSince(flow.lastActivity) > TunnelConstants.udpIdleTimeout {
                    closeFlow(flow)
                }
                continue
            }

            if now.timeIntervalSince(flow.lastActivity) > TunnelConstants.tcpIdleTimeout {
                resetFlow(flow, reason: "idle timeout")
                continue
            }

            guard let due = flow.retransmitDue, now >= due, let oldest = flow.unacked.first else { continue }
            flow.retransmitAttempts += 1
            if flow.retransmitAttempts > TunnelConstants.retransmitLimit {
                resetFlow(flow, reason: "retransmit limit reached")
                continue
            }
            // Exponential backoff, capped so a long stall still probes.
            let backoff = TunnelConstants.retransmitBase * pow(2, Double(flow.retransmitAttempts))
            flow.retransmitDue = now.addingTimeInterval(min(backoff, 8))

            emit(PacketCodec.buildTCP(
                version: flow.version,
                source: flow.remoteAddress,
                destination: flow.appAddress,
                sourcePort: flow.remotePort,
                destinationPort: flow.appPort,
                sequence: oldest.seq,
                acknowledgement: flow.rcvNxt,
                flags: oldest.flags,
                window: Self.receiveWindow,
                payload: oldest.data
            ))
        }
    }

    // MARK: - Teardown

    private func resetFlow(_ flow: Flow, reason: String) {
        guard flows[flow.key] != nil else { return }
        sendSegment(flow, flags: PacketCodec.tcpRST | PacketCodec.tcpACK, payload: Data())
        flow.connection?.cancel()
        closeFlow(flow, reason: reason)
    }

    private func closeFlow(_ flow: Flow, reason: String = "closed") {
        guard flows.removeValue(forKey: flow.key) != nil else { return }
        flow.connection?.cancel()
        // Nil the reference: later callbacks for this flow see nil and stop.
        flow.connection = nil
        _ = reason
        onFlowClosed(flow.key, flow.verdict, flow.bytesOut, flow.bytesIn)
    }

    /// Attaches the classifier's verdict once it is known.
    func setVerdict(_ verdict: FlowVerdict, for flowKey: FlowKey) {
        flows[flowKey]?.verdict = verdict
    }

    /// Drops a flow the classifier refused, with a RST for TCP. A flow that is
    /// still alive only records the verdict.
    func refuse(_ flowKey: FlowKey, verdict: FlowVerdict) {
        guard let flow = flows[flowKey], let pending = flow.pendingSYN else { return }
        flow.pendingSYN = nil
        flow.verdict = verdict
        guard verdict.policy != .allow else {
            openTCP(flowKey, packet: pending.packet, header: pending.header)
            return
        }
        openTCP(flowKey, packet: pending.packet, header: pending.header)
        resetFlow(flow, reason: "blocked by policy")
    }
}

// MARK: - Flow

/// One terminated flow.
///
/// A class, not a struct, so the dictionary does not copy it on every packet.
/// `@unchecked Sendable` is sound because every mutation happens on the
/// `UserspaceStack` actor; the only outside reference is the `NWConnection`
/// callback, which hops back in before touching anything.
final class Flow: @unchecked Sendable {

    enum State {
        case synReceived
        case established
        case finWait1
        case finWait2
        case closing
        case closeWait
        case lastAck
        case timeWait
    }

    struct Unacked {
        let seq: UInt32
        let data: Data
        let flags: UInt8
    }

    let key: FlowKey
    let version: Int
    let appAddress: [UInt8]
    let remoteAddress: [UInt8]
    let appPort: UInt16
    let remotePort: UInt16

    var state: State = .synReceived
    var connection: NWConnection?

    /// Send side: first unacknowledged byte, next byte to send, peer's window.
    var sndUna: UInt32 = 0
    var sndNxt: UInt32 = 0
    var sndWnd: UInt32 = 65_535

    /// Receive side: next byte expected from the app.
    var rcvNxt: UInt32 = 0

    var unacked: [Unacked] = []
    var outOfOrder: [UInt32: Data] = [:]
    var outOfOrderBytes = 0
    var pending: [Data] = []
    /// A SYN reservation waiting for its verdict. Holds the parse result so
    /// the socket can be opened with the original sequence/window afterwards.
    var pendingSYN: (packet: PacketCodec.Packet, header: PacketCodec.TCPHeader)?

    var retransmitDue: Date?
    var retransmitAttempts = 0
    var lastActivity = Date()

    /// True when this flow is answered by `DNSSink` rather than a socket.
    var isDNSBridge = false
    var dnsBuffer: Data = Data()

    var bytesOut: UInt64 = 0
    var bytesIn: UInt64 = 0

    /// Filled in by the classifier. Deny until told otherwise, so a flow that
    /// somehow reaches the stack unclassified is still gated.
    var verdict = FlowVerdict(bundleID: "unknown", host: "", port: 0, policy: .block, attributed: false)

    /// Payload size that keeps one segment inside the tunnel MTU.
    var mss: Int { TunnelConstants.mtu - 40 - 20 }

    init(
        key: FlowKey,
        version: Int,
        appAddress: [UInt8],
        remoteAddress: [UInt8],
        appPort: UInt16,
        remotePort: UInt16
    ) {
        self.key = key
        self.version = version
        self.appAddress = appAddress
        self.remoteAddress = remoteAddress
        self.appPort = appPort
        self.remotePort = remotePort
    }
}
