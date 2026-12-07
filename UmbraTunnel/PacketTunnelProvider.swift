import Foundation
import Network
import NetworkExtension
import UmbraCore
#if canImport(FoundationExt)
// Linux-only: supplies `FileManager.containerURL(forSecurityApplicationGroupIdentifier:)`,
// which lives in Foundation on Apple platforms.
import FoundationExt
#endif

/// The tunnel provider. This is the chokepoint: every packet the device sends
/// while the tunnel is armed arrives here, and nothing leaves unless this class
/// hands it to a socket.
///
/// ## Start order is load-bearing
///
/// `docs/ARCHITECTURE.md` § "Fail-closed ordering" fixes the sequence, and it
/// is not cosmetic:
///
/// ```
/// 1. read policy          (so the first flow is classified against real rules)
/// 2. build settings
/// 3. setTunnelNetworkSettings   (routes now claimed, traffic now held)
/// 4. start the stack
/// 5. start the read loop
/// ```
///
/// Starting the stack before step 3 means packets arrive with nowhere to go.
/// Applying settings before step 1 means the first flows are classified against
/// an empty policy, which under default-deny blocks everything for a moment.
///
/// Any throw between 1 and 5 calls `cancelTunnelWithError`. Because
/// `includeAllNetworks` is set by the app, the system holds traffic while
/// on-demand restarts the provider, so the user sees "Reconnecting" rather than
/// a silent leak.
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {

    private let queue = DispatchQueue(label: "com.umbra.tunnel.provider", qos: .userInitiated)

    private var stack: UserspaceStack?
    private var dns: DNSSink?
    private var hosts: HostMap?
    private var classifier: FlowClassifier?
    private var store: PolicyStore?
    private var log: TunnelLog?
    private var schedule: KeySchedule?
    private var containerURL: URL?

    // Exit state. `mode` and `exitSnapshot` are only mutated on `queue`.
    private var exitStore: ExitDocumentStore?
    private var exitDocument: ExitDocument = .empty
    private var mode: TunnelMode = .localOnly
    private var exit: ExitTransport?
    private var exitSnapshot = ExitSnapshot()
    private var exitProbe: Task<Void, Never>?
    private var switching = false

    private var readLoopRunning = false
    private var started = false

    /// Packets produced by the stack, batched per run-loop turn so one busy
    /// flow does not cost one `writePackets` call per segment.
    private var outbound: [Data] = []
    private var outboundFlushScheduled = false

    // MARK: - Lifecycle

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        // NetworkExtension's completion handler is not Sendable, and `Task`
        // takes a sending closure. Transfer it explicitly; it is called once.
        let completion = StartCompletion(handler: completionHandler)
        Task {
            do {
                try await bringUp()
                completion.call(nil)
            } catch {
                await tearDown()
                completion.call(error)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let completion = StopCompletion(handler: completionHandler)
        Task {
            await tearDown()
            completion.call()
        }
    }

    /// Called when the system is about to suspend the process. The stack is
    /// left up: `disconnectOnSleep` is false, so the tunnel stays armed and
    /// traffic keeps being held rather than released.
    override func sleep(completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func wake() {}

    private func bringUp() async throws {
        guard !started else { return }

        // 1. Policy first. A failure here is fatal, not a default.
        guard let container = TunnelConstants.appGroupContainer else {
            throw ProviderError.noAppGroup
        }
        containerURL = container

        let store = PolicyStore(containerURL: container)
        self.store = store
        _ = await store.load()

        let exitStore = ExitDocumentStore(containerURL: container)
        self.exitStore = exitStore
        let document = exitStore.load()
        self.exitDocument = document
        self.mode = document.mode

        // The root secret is derived here, in this process, from the enclave
        // key the app created. It is never read from a file.
        let rootSecret = try RootSecret.require()

        let schedule = KeySchedule(rootSecret: rootSecret, purpose: .captureBuffer)
        self.schedule = schedule

        let hosts = HostMap()
        self.hosts = hosts

        let dns = DNSSink(hosts: hosts)
        self.dns = dns

        let classifier = FlowClassifier(store: store, hosts: hosts)
        self.classifier = classifier

        let log = TunnelLog(containerURL: container, rootSecret: rootSecret)
        self.log = log

        // 2. Settings, mode-aware.
        let settings = makeSettings(mode: document.mode, profile: document.activeProfile)

        // 3. Claim routes. From here the system holds anything not in the
        //    tunnel, so a later failure is a hold, not a leak.
        try setSettings(settings)

        // 4. Stack or exit. A missing exit key is not fatal to the provider:
        //    the tunnel comes up and every off-device packet is dropped.
        if document.mode == .localOnly {
            await startStack()
            exitSnapshot = ExitSnapshot(mode: .localOnly, state: .off)
        } else {
            startExit(profile: document.activeProfile)
        }

        // 5. Read loop.
        started = true
        readLoopRunning = true
        await log.start()
        startExitProbe()
        readPackets()
    }

    /// Builds and starts the local userspace stack. Only used in `localOnly`.
    private func startStack() async {
        guard let classifier, let dns else { return }
        let stack = UserspaceStack(
            dns: dns,
            classify: { [weak classifier] key in
                guard let classifier else {
                    return FlowVerdict(bundleID: "unknown", host: key.destination, port: key.destinationPort, policy: .block, attributed: false)
                }
                return await classifier.classify(key)
            },
            emit: { [weak self] packet in
                self?.enqueue(packet)
            },
            onFlowClosed: { [weak self] key, verdict, out, inbound in
                self?.recordFlow(key, verdict: verdict, bytesOut: out, bytesIn: inbound)
            }
        )
        self.stack = stack
        await stack.start()
    }

    /// Starts one WireGuard device. A failure leaves `exit` nil and the snapshot
    /// down, which makes `handle` drop every packet.
    private func startExit(profile: ExitProfile?) {
        guard let profile else {
            exitSnapshot = ExitSnapshot(
                mode: .remoteExit,
                state: .unavailable,
                lastError: "No exit profile is selected."
            )
            return
        }
        do {
            let key = try ExitKeychain.load(for: profile.id)
            let transport = WireGuardExit()
            transport.onPacket = { [weak self] packet in
                self?.enqueue(packet)
            }
            try transport.start(profile: profile, privateKey: key)
            exit = transport
            exitSnapshot = ExitSnapshot(
                mode: .remoteExit,
                state: .connecting,
                profileID: profile.id,
                profileName: profile.name
            )
        } catch {
            exit = nil
            exitSnapshot = ExitSnapshot(
                mode: .remoteExit,
                state: .down,
                profileID: profile.id,
                profileName: profile.name,
                lastError: String(describing: error)
            )
        }
    }

    private func tearDown() async {
        readLoopRunning = false
        started = false
        exitProbe?.cancel()
        exitProbe = nil
        exit?.stop()
        exit = nil
        switching = false
        exitSnapshot = ExitSnapshot()
        if let stack {
            await stack.stop()
        }
        stack = nil
        if let log {
            await log.stop()
        }
        log = nil
        classifier = nil
        hosts = nil
        dns = nil
        store = nil
        schedule = nil
        outbound.removeAll()
    }

    // MARK: - Settings

    private func makeSettings(mode: TunnelMode, profile: ExitProfile?) -> NEPacketTunnelNetworkSettings {
        let remote = mode == .remoteExit
        let interface = remote ? Self.ipv4Interface(profile?.address) : nil
        let address4 = interface?.address ?? (remote ? TunnelConstants.exitClientIPv4 : TunnelConstants.tunnelIPv4)
        let mask4 = interface?.mask ?? "255.255.255.255"
        let address6 = remote ? TunnelConstants.exitClientIPv6 : TunnelConstants.tunnelIPv6
        let remoteAddress = remote ? TunnelConstants.exitServerIPv4 : TunnelConstants.tunnelIPv4
        let mtu = remote ? Int(profile?.mtu ?? TunnelConstants.exitMTU) : Int(TunnelConstants.mtu)

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteAddress)
        settings.mtu = NSNumber(value: mtu)

        // A /32 and a /128: the tunnel address is a label, not a subnet.
        let ipv4 = NEIPv4Settings(
            addresses: [address4],
            subnetMasks: [mask4]
        )
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(
            addresses: [address6],
            networkPrefixLengths: [128]
        )
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6

        // Local mode answers DNS in-process. Remote mode points at the exit's
        // resolver, so the query is carried inside WireGuard and never reaches
        // the local resolver; the exit forwards it over DoH.
        let dnsServer = remote
            ? (profile?.dns ?? TunnelConstants.exitDNSServer)
            : TunnelConstants.tunnelIPv4
        let dnsSettings = NEDNSSettings(servers: [dnsServer])
        dnsSettings.matchDomains = [""]
        settings.dnsSettings = dnsSettings

        return settings
    }

    /// Turns the exit-assigned CIDR into the address and dotted mask NeIPv4
    /// wants. Invalid values are rejected by ExitProfile.validate before this
    /// runs; nil means the profile did not carry one.
    private static func ipv4Interface(_ cidr: String?) -> (address: String, mask: String)? {
        guard let cidr else { return nil }
        let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let prefix = UInt32(parts[1]), prefix <= 32,
              parts[0].split(separator: ".").count == 4 else { return nil }
        let value = prefix == 0 ? 0 : UInt32.max << (32 - prefix)
        let mask = [24, 16, 8, 0].map { String((value >> UInt32($0)) & 0xff) }.joined(separator: ".")
        return (String(parts[0]), mask)
    }

    private func setSettings(_ settings: NEPacketTunnelNetworkSettings) throws {
        let semaphore = DispatchSemaphore(value: 0)
        var failure: Error?
        setTunnelNetworkSettings(settings) { error in
            failure = error
            semaphore.signal()
        }
        semaphore.wait()
        if let failure { throw failure }
    }

    // MARK: - Packet path

    private func readPackets() {
        guard readLoopRunning else { return }
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            self.queue.async {
                guard self.readLoopRunning else { return }
                for packet in packets {
                    self.handle(packet)
                }
                self.readPackets()
            }
            _ = protocols
        }
    }

    private func handle(_ data: Data) {
        if switching { return }
        switch mode {
        case .localOnly:
            guard let stack else { return }
            guard let packet = try? PacketCodec.parse(data) else {
                // Unparseable: dropped rather than half-understood. The app's own
                // stack retries, so this is a slow failure, not a silent one.
                return
            }
            Task { await stack.handle(packet) }

        case .remoteExit:
            // `connecting` is safe to write: wireguard-go queues or drops until
            // the handshake lands, and never emits plaintext. `down` and
            // `unavailable` are the kill switch.
            guard exitSnapshot.state == .up || exitSnapshot.state == .connecting else {
                return
            }
            guard let exit else { return }
            _ = exit.write(data)
        }
    }

    /// Queues an outbound packet and schedules one flush per turn.
    ///
    /// The stack calls this from its own actor, so every mutation of
    /// `outbound` is hopped onto the provider's serial queue first.
    private func enqueue(_ packet: Data) {
        queue.async { [weak self] in
            guard let self else { return }
            self.outbound.append(packet)
            guard !self.outboundFlushScheduled else { return }
            self.outboundFlushScheduled = true
            self.queue.async { [weak self] in
                guard let self else { return }
                self.outboundFlushScheduled = false
                guard !self.outbound.isEmpty else { return }
                let batch = self.outbound
                self.outbound.removeAll(keepingCapacity: true)
                // writePackets needs the address family per packet. Sending an
                // IPv6 packet as AF_INET is silently dropped by the system.
                let families = batch.map { packet -> NSNumber in
                    let version = packet.first.map { $0 >> 4 } ?? 4
                    return NSNumber(value: version == 6 ? AF_INET6 : AF_INET)
                }
                self.packetFlow.writePackets(batch, withProtocols: families)
            }
        }
    }

    // MARK: - Logging

    private func recordFlow(_ key: FlowKey, verdict: FlowVerdict, bytesOut: UInt64, bytesIn: UInt64) {
        queue.async { [weak self] in
            guard let self, let log = self.log else { return }
            let entry = AuditEntry(
                bundleID: verdict.bundleID,
                host: verdict.host,
                port: verdict.port,
                transport: key.transport,
                verdict: Self.auditVerdict(verdict.policy),
                bytesOut: bytesOut,
                bytesIn: bytesIn
            )
            Task { await log.append(entry) }
        }
    }

    private static func auditVerdict(_ policy: AppPolicy) -> AuditEntry.Verdict {
        switch policy {
        case .block: return .blocked
        case .allow: return .allowed
        case .tunnel: return .tunneled
        }
    }

    // MARK: - Exit switching

    /// Applies a mode/profile change on a running provider. Traffic is dropped
    /// from the first line until the new transport is installed, so there is no
    /// window where a packet could take the old path.
    private func applyExit(payload: Data?) async -> ProviderReply {
        guard started else { return .refused("tunnel is not running") }
        guard let payload,
              let request = try? JSONDecoder().decode(ExitControlRequest.self, from: payload) else {
            return .refused("unreadable exit request")
        }

        // The app writes `exits.json` before sending this message. Reload so a
        // stale in-memory document cannot resurrect a deleted profile.
        let document = exitStore?.load() ?? .empty
        exitDocument = document

        switching = true
        exit?.stop()
        exit = nil
        if let stack {
            await stack.stop()
        }
        stack = nil

        switch request.mode {
        case .localOnly:
            mode = .localOnly
            do {
                try setSettings(makeSettings(mode: .localOnly, profile: nil))
            } catch {
                switching = false
                exitSnapshot = ExitSnapshot(mode: .localOnly, state: .down,
                                            lastError: "settings: \(error)")
                return .refused("could not apply local settings")
            }
            await startStack()
            exitSnapshot = ExitSnapshot(mode: .localOnly, state: .off)

        case .remoteExit:
            mode = .remoteExit
            let id = request.profileID ?? document.activeProfileID
            guard let profile = document.profiles.first(where: { $0.id == id }) else {
                exitSnapshot = ExitSnapshot(mode: .remoteExit, state: .unavailable,
                                            lastError: "No exit profile is selected.")
                switching = false
                return .refused("no such exit")
            }
            do {
                try setSettings(makeSettings(mode: .remoteExit, profile: profile))
            } catch {
                switching = false
                exitSnapshot = ExitSnapshot(mode: .remoteExit, state: .down,
                                            lastError: "settings: \(error)")
                return .refused("could not apply exit settings")
            }
            startExit(profile: profile)
        }

        switching = false
        return ProviderReply(ok: true, payload: try? JSONEncoder().encode(exitSnapshot))
    }

    /// One probe per interval while the provider is up. Three consecutive
    /// failures mark the exit down; `handle` then drops everything.
    private func startExitProbe() {
        exitProbe?.cancel()
        exitProbe = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(TunnelConstants.exitProbeInterval))
                guard !Task.isCancelled, let self else { return }
                self.queue.async { self.probeExit() }
            }
        }
    }

    private func probeExit() {
        guard !switching, mode == .remoteExit, let exit else { return }
        let status = exit.status()
        let healthy = status.state == .up
            && status.handshakeAge >= 0
            && status.handshakeAge <= TunnelConstants.exitHandshakeMaxAge

        if healthy {
            exitSnapshot = status
            exitSnapshot.consecutiveFailures = 0
        } else {
            let failures = exitSnapshot.consecutiveFailures + 1
            exitSnapshot.handshakeAge = status.handshakeAge
            exitSnapshot.lastError = status.lastError
            exitSnapshot.consecutiveFailures = failures
            if failures >= 3 {
                exitSnapshot.state = .down
            } else if exitSnapshot.state != .down {
                exitSnapshot.state = .connecting
            }
        }
    }

    // MARK: - App channel

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let completion = MessageCompletion(handler: completionHandler)
        Task {
            let reply = await respond(to: messageData)
            completion.call(try? JSONEncoder().encode(reply))
        }
    }

    private func respond(to messageData: Data) async -> ProviderReply {
        guard let request = try? JSONDecoder().decode(ProviderRequest.self, from: messageData) else {
            return .refused("unreadable request")
        }
        switch request.kind {
        case .snapshot:
            return await statusReply()
        case .setPolicy:
            await classifier?.policyChanged()
            return .accepted
        case .setExit:
            return await applyExit(payload: request.payload)
        case .rotateKey:
            guard let schedule else { return .refused("no key schedule") }
            let epoch = await schedule.rotate()
            let health = await schedule.health()
            _ = epoch
            return ProviderReply(ok: true, payload: try? JSONEncoder().encode(KeyHealthSnapshot(health)))
        case .sealLog:
            return await logReply()
        case .sweep:
            return await sweepReply(appSupplied: request.payload)
        }
    }

    private func statusReply() async -> ProviderReply {
        guard let schedule else { return .refused("not running") }
        let health = await schedule.health()
        let flows = await stack?.flowCount ?? 0
        let traffic = await stack?.traffic
        let dnsCounters = await dns?.counters
        let degraded = await log?.isDegraded ?? false
        let attribution = await classifier?.attributionAvailable ?? false
        let tampered = await store?.isTampered ?? false

        let status = ProviderStatus(
            keyHealth: KeyHealthSnapshot(health),
            flows: flows,
            dnsAnswered: dnsCounters?.answered ?? 0,
            dnsFailed: dnsCounters?.failed ?? 0,
            logDegraded: degraded,
            attributionAvailable: attribution,
            policyTampered: tampered,
            bytesIn: traffic?.bytesIn ?? 0,
            bytesOut: traffic?.bytesOut ?? 0,
            exit: exitSnapshot
        )
        return ProviderReply(ok: true, payload: try? JSONEncoder().encode(status))
    }

    private func logReply() async -> ProviderReply {
        guard let log else { return .refused("no log") }
        await log.flush()
        let entries = await log.entries()
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        return ProviderReply(ok: true, payload: try? encoder.encode(entries))
    }

    /// Runs the sweep here, where the tunnel state actually is, and merges the
    /// observations only the app process can make.
    ///
    /// The app's results win on a duplicate id: it can read the manager's
    /// `includeAllNetworks` flag, and the extension's version of that check is
    /// inferred rather than measured.
    private func sweepReply(appSupplied: Data?) async -> ProviderReply {
        guard let schedule, let store, let log, let classifier else {
            return .refused("not running")
        }
        let engine = LeakEngine(probes: TunnelProbes.make(
            schedule: schedule,
            store: store,
            log: log,
            classifier: classifier,
            settings: makeSettings(mode: mode, profile: exitDocument.activeProfile)
        ))
        let report = await engine.sweep(keySchedule: schedule)

        guard let appSupplied,
              let extra = try? JSONDecoder().decode([LeakCheckResult].self, from: appSupplied),
              !extra.isEmpty else {
            return ProviderReply(ok: true, payload: try? JSONEncoder().encode(report))
        }

        let overrides = Dictionary(uniqueKeysWithValues: extra.map { ($0.check.id, $0) })
        let merged = report.results.map { overrides[$0.check.id] ?? $0 }
        let combined = LeakScoring.report(results: merged, startedAt: report.startedAt)
        return ProviderReply(ok: true, payload: try? JSONEncoder().encode(combined))
    }
}

enum ProviderError: Error, CustomStringConvertible {
    case noAppGroup

    var description: String {
        switch self {
        case .noAppGroup: return "The App Group container is unavailable. Check the entitlement."
        }
    }
}

// MARK: - Completion transfer
//
// The NetworkExtension completion handlers are plain escaping closures, which
// are not `Sendable`. `Task` takes a sending closure in Swift 6, so the
// handlers are moved into these boxes first. Each handler is invoked exactly
// once, from one task.

private struct StartCompletion: @unchecked Sendable {
    let handler: (Error?) -> Void
    func call(_ error: Error?) { handler(error) }
}

private struct StopCompletion: @unchecked Sendable {
    let handler: () -> Void
    func call() { handler() }
}

private struct MessageCompletion: @unchecked Sendable {
    let handler: ((Data?) -> Void)?
    func call(_ data: Data?) { handler?(data) }
}
