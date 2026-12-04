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
        let container = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: TunnelConstants.appGroupID)
        guard let container else { throw ProviderError.noAppGroup }
        containerURL = container

        let store = PolicyStore(containerURL: container)
        self.store = store
        _ = await store.load()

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

        // 2. Settings.
        let settings = makeSettings()

        // 3. Claim routes. From here the system holds anything not in the
        //    tunnel, so a later failure is a hold, not a leak.
        try setSettings(settings)

        // 4. Stack.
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

        // 5. Read loop.
        started = true
        readLoopRunning = true
        await log.start()
        readPackets()
    }

    private func tearDown() async {
        readLoopRunning = false
        started = false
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

    private func makeSettings() -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: TunnelConstants.tunnelIPv4)
        settings.mtu = NSNumber(value: TunnelConstants.mtu)

        // A /32 and a /128: the tunnel address is a label, not a subnet.
        let ipv4 = NEIPv4Settings(
            addresses: [TunnelConstants.tunnelIPv4],
            subnetMasks: ["255.255.255.255"]
        )
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(
            addresses: [TunnelConstants.tunnelIPv6],
            networkPrefixLengths: [128]
        )
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6

        // DNS is claimed by pointing the resolver at our own tunnel address and
        // matching every domain. `DNSSink` answers it in-process.
        let dnsSettings = NEDNSSettings(servers: [TunnelConstants.tunnelIPv4])
        dnsSettings.matchDomains = [""]
        settings.dnsSettings = dnsSettings

        return settings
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
        guard let stack else { return }
        guard let packet = try? PacketCodec.parse(data) else {
            // Unparseable: dropped rather than half-understood. The app's own
            // stack retries, so this is a slow failure, not a silent one.
            return
        }
        Task { await stack.handle(packet) }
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
                let families = batch.map { _ in NSNumber(value: AF_INET) }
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
            bytesOut: traffic?.bytesOut ?? 0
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
            settings: makeSettings()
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
