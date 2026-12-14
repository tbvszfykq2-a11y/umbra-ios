import Foundation
import NetworkExtension
import UmbraCore

/// Everything the app is allowed to ask the extension to do.
///
/// The app never touches packets. It installs a profile, arms and disarms, and
/// exchanges small JSON messages with the provider over the documented
/// `sendProviderMessage` channel. Keeping this behind a protocol is what makes
/// `AppModel` testable without a device.
protocol TunnelController: Sendable {
    func installProfile() async throws
    func start() async throws
    func stop() async throws
    func setOnDemand(_ enabled: Bool) async throws
    func setIncludeAllNetworks(_ enabled: Bool) async throws
    func send(_ message: ProviderMessage, payload: Data?) async throws -> ProviderReply
    func snapshot() async -> TunnelSnapshot
    func sweep() async throws -> LeakReport
    func log() async -> AuditLogSnapshot
    func providerStatus() async -> ProviderStatus?
    func rotateKey() async throws -> KeyHealthSnapshot
    func rootFingerprint() async -> String?
}

struct TunnelSnapshot: Sendable {
    var state: TunnelState
    var bytesIn: UInt64
    var bytesOut: UInt64
    var installed: Bool
    var onDemand: Bool
    var includeAllNetworks: Bool

    static let empty = TunnelSnapshot(
        state: .unconfigured,
        bytesIn: 0,
        bytesOut: 0,
        installed: false,
        onDemand: false,
        includeAllNetworks: false
    )
}

struct AuditLogSnapshot: Sendable {
    var entries: [AuditEntry]
    var status: AuditLog.ChainStatus
}

enum TunnelControllerError: Error, CustomStringConvertible {
    case noConfiguration
    case providerUnreachable
    case providerRefused(String)
    case malformedReply
    /// The extension's provisioning profile does not grant
    /// `com.apple.developer.networking.networkextension`.
    case entitlementMissing(String)
    /// `saveToPreferences` returned success but the profile is not there when
    /// read back, so the system rejected it.
    case profileDidNotPersist

    var description: String {
        switch self {
        case .noConfiguration: return "No tunnel profile is installed."
        case .providerUnreachable: return "The extension is not answering."
        case .providerRefused(let note): return "The extension refused: \(note)"
        case .malformedReply: return "The extension sent a reply the app could not read."
        case .entitlementMissing(let note): return note
        case .profileDidNotPersist:
            return "iOS accepted the save but kept no profile. That is what a missing Network Extension entitlement looks like from here."
        }
    }
}

/// The real thing: `NETunnelProviderManager`.
///
/// Two flags carry the whole kill switch and they are set separately on
/// purpose, because they do different jobs. `includeAllNetworks` is the block;
/// on-demand is only the recovery. The UI says which is which.
final class SystemTunnelController: TunnelController {

    /// Read from the appex on disk, not hardcoded. A re-signer may rewrite the
    /// extension's identifier to dodge an App ID collision, and a stale literal
    /// then points `NETunnelProviderProtocol` at a bundle that is not installed.
    static var providerBundleID: String {
        SigningInfo.tunnelBundleIdentifier()
            ?? Bundle.main.bundleIdentifier.map { "\($0).tunnel" }
            ?? "com.umbra.app.umbra.tunnel"
    }
    static var appGroupID: String {
        let configured = Bundle.main.object(forInfoDictionaryKey: "UmbraAppGroupIdentifier") as? String
        return SigningInfo.appGroupCandidates(
            configured: configured,
            canonical: "group.com.umbra.app.umbra"
        ).first ?? "group.com.umbra.app.umbra"
    }
    static let configurationName = "Umbra"

    // MARK: - Profile

    func installProfile() async throws {
        // A free Apple ID cannot provision Network Extensions, and a re-signer
        // keeps only what the profile grants. Check the extension's own profile
        // first so the failure is named, instead of letting the system answer
        // with NEVPNErrorDomain 5 "permission denied" or, worse, accept the
        // save and silently drop it.
        if let profile = SigningInfo.tunnelProfile(), !profile.hasPacketTunnel {
            let team = profile.teamID.map { " (team \($0))" } ?? ""
            throw TunnelControllerError.entitlementMissing(
                "This build was signed without the packet-tunnel-provider entitlement\(team). "
                + "A free Apple ID cannot grant it, and neither SideStore nor AltStore can add it. "
                + "The tunnel needs a paid Apple Developer Program membership."
            )
        }
        let manager = try await loadOrCreateManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.providerBundleID
        proto.serverAddress = "Umbra (local)"
        proto.providerConfiguration = [
            "appGroup": Self.appGroupID,
            "failClosed": true,
            "version": 1
        ]
        proto.disconnectOnSleep = false
        manager.protocolConfiguration = proto
        manager.localizedDescription = Self.configurationName
        manager.isEnabled = true
        manager.isOnDemandEnabled = true
        manager.onDemandRules = Self.defaultRules()
        try await save(manager)
        // Saving is not the same as the system accepting it. A rejected profile
        // is simply absent on the next read, which used to leave the UI showing
        // the same "Install profile" button forever.
        guard let confirmed = try await loadManager(), confirmed.isEnabled else {
            throw TunnelControllerError.profileDidNotPersist
        }
    }

    func start() async throws {
        let manager = try await requireManager()
        manager.isEnabled = true
        // includeAllNetworks is the block. Set it before the tunnel comes up so
        // there is no window where traffic escapes.
        manager.protocolConfiguration?.includeAllNetworks = true
        try await save(manager)
        // `NEVPNConnection` has no completion-handler form: the throw reports
        // a configuration/start failure, and status changes arrive through
        // the manager's notification.
        try manager.connection.startVPNTunnel()
    }

    func stop() async throws {
        let manager = try await requireManager()
        manager.connection.stopVPNTunnel()
    }

    func setOnDemand(_ enabled: Bool) async throws {
        let manager = try await requireManager()
        manager.isOnDemandEnabled = enabled
        manager.onDemandRules = enabled ? Self.defaultRules() : []
        try await save(manager)
    }

    func setIncludeAllNetworks(_ enabled: Bool) async throws {
        let manager = try await requireManager()
        manager.protocolConfiguration?.includeAllNetworks = enabled
        try await save(manager)
    }

    /// On-demand rules: always connect, and reconnect on any network change.
    /// Deliberately no "disconnect on trusted network" rule — a rule that turns
    /// the tunnel off on your home Wi-Fi is a rule that leaks at home.
    private static func defaultRules() -> [NEOnDemandRule] {
        let any = NEOnDemandRuleConnect()
        any.interfaceTypeMatch = .any
        return [any]
    }

    // MARK: - Provider channel

    func send(_ message: ProviderMessage, payload: Data? = nil) async throws -> ProviderReply {
        let manager = try await requireManager()
        guard let session = manager.connection as? NETunnelProviderSession else {
            throw TunnelControllerError.providerUnreachable
        }
        let body = try JSONEncoder().encode(ProviderRequest(kind: message, payload: payload))
        let data: Data = try await withCheckedThrowingContinuation { continuation in
            do {
                try session.sendProviderMessage(body) { reply in
                    guard let reply else {
                        continuation.resume(throwing: TunnelControllerError.providerUnreachable)
                        return
                    }
                    continuation.resume(returning: reply)
                }
            } catch {
                continuation.resume(throwing: error)
            }
        }
        let decoded = try JSONDecoder().decode(ProviderReply.self, from: data)
        guard decoded.ok else {
            throw TunnelControllerError.providerRefused(decoded.note ?? "no reason given")
        }
        return decoded
    }

    // MARK: - Reads

    func snapshot() async -> TunnelSnapshot {
        guard let manager = try? await requireManager() else { return .empty }
        let proto = manager.protocolConfiguration as? NETunnelProviderProtocol
        // `NEVPNConnection` exposes no byte counters; the extension reports
        // them in its status. A provider that is not running yields zeroes.
        var status: ProviderStatus?
        if let reply = try? await send(.snapshot), let payload = reply.payload {
            status = try? JSONDecoder().decode(ProviderStatus.self, from: payload)
        }
        return TunnelSnapshot(
            state: Self.state(from: manager.connection.status, installed: true),
            bytesIn: status?.bytesIn ?? 0,
            bytesOut: status?.bytesOut ?? 0,
            installed: true,
            onDemand: manager.isOnDemandEnabled,
            includeAllNetworks: proto?.includeAllNetworks ?? false
        )
    }

    /// Runs the sweep in the extension, with the two observations only this
    /// process can make attached.
    ///
    /// The kill-switch checks are measured here because the flags live on the
    /// manager, which the extension cannot read from inside itself. Sending
    /// them over means the report is measured rather than inferred.
    func sweep() async throws -> LeakReport {
        let manager = try await requireManager()
        let proto = manager.protocolConfiguration as? NETunnelProviderProtocol
        let includeAll = proto?.includeAllNetworks ?? false
        let onDemand = manager.isOnDemandEnabled

        let appChecks = Self.killSwitchChecks(includeAllNetworks: includeAll, onDemand: onDemand)
        let payload = try JSONEncoder().encode(appChecks)

        let reply = try await send(.sweep, payload: payload)
        guard let body = reply.payload else { throw TunnelControllerError.malformedReply }
        return try JSONDecoder().decode(LeakReport.self, from: body)
    }

    static func killSwitchChecks(includeAllNetworks: Bool, onDemand: Bool) -> [LeakCheckResult] {
        var results: [LeakCheckResult] = []
        let now = Date()

        if let check = LeakCatalogue.check(id: "killswitch.armed") {
            let outcome: CheckOutcome = includeAllNetworks ? .pass : .fail
            results.append(LeakCheckResult(
                check: check,
                outcome: outcome,
                confidence: .measured,
                observed: includeAllNetworks
                    ? "include-all-networks is set on the configuration."
                    : "include-all-networks is off, so a drop releases traffic.",
                at: now
            ))
        }

        if let check = LeakCatalogue.check(id: "killswitch.failclosed") {
            let armed = includeAllNetworks && onDemand
            results.append(LeakCheckResult(
                check: check,
                outcome: armed ? .pass : .fail,
                confidence: .measured,
                observed: armed
                    ? "The block is set and on-demand will restart the provider."
                    : "The block and the restart are not both armed.",
                at: now
            ))
        }
        return results
    }

    func log() async -> AuditLogSnapshot {
        guard let reply = try? await send(.sealLog), let payload = reply.payload else {
            return AuditLogSnapshot(entries: [], status: .empty)
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        guard let snapshot = try? decoder.decode(AuditReply.self, from: payload) else {
            return AuditLogSnapshot(entries: [], status: .empty)
        }
        return AuditLogSnapshot(entries: snapshot.entries, status: snapshot.chain)
    }

    func providerStatus() async -> ProviderStatus? {
        guard let reply = try? await send(.snapshot),
              let payload = reply.payload,
              let status = try? JSONDecoder().decode(ProviderStatus.self, from: payload) else {
            return nil
        }
        return status
    }

    func rotateKey() async throws -> KeyHealthSnapshot {
        let reply = try await send(.rotateKey)
        guard let payload = reply.payload,
              let health = try? JSONDecoder().decode(KeyHealthSnapshot.self, from: payload) else {
            throw TunnelControllerError.malformedReply
        }
        return health
    }

    func rootFingerprint() async -> String? {
        try? Keychain.rootFingerprint()
    }

    // MARK: - Manager plumbing

    private func loadOrCreateManager() async throws -> NETunnelProviderManager {
        if let existing = try await loadManager() { return existing }
        return NETunnelProviderManager()
    }

    private func requireManager() async throws -> NETunnelProviderManager {
        guard let manager = try await loadManager() else { throw TunnelControllerError.noConfiguration }
        return manager
    }

    private func loadManager() async throws -> NETunnelProviderManager? {
        // `NETunnelProviderManager` is not Sendable and `resume(returning:)`
        // takes a sending value, so the array crosses the continuation in an
        // unchecked box.
        let box = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<ManagerBox, Error>) in
            NETunnelProviderManager.loadAllFromPreferences { managers, error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ManagerBox(managers ?? []))
                }
            }
        }
        return box.managers.first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.providerBundleID
        }
    }

    private func save(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.saveToPreferences { error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume() }
            }
        }
        // Reload so the connection object is the one the system is tracking.
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.loadFromPreferences { error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume() }
            }
        }
    }

    /// `.invalid` means "not configured" for a connection, but a profile that
    /// is saved and has never been started reports it too. Reading that as
    /// "unconfigured" made the install button re-install forever without ever
    /// offering "Arm tunnel".
    static func state(from status: NEVPNStatus, installed: Bool) -> TunnelState {
        switch status {
        case .invalid: return installed ? .idle : .unconfigured
        case .disconnected: return .idle
        case .connecting: return .starting
        case .connected: return .active
        case .reasserting: return .interrupted
        case .disconnecting: return .stopping
        @unknown default: return .idle
        }
    }
}

/// Carries `NETunnelProviderManager` values across a continuation.
/// `NETunnelProviderManager` is not `Sendable`; the box is only read on the
/// task that resumes the continuation.
private final class ManagerBox: @unchecked Sendable {
    let managers: [NETunnelProviderManager]
    init(_ managers: [NETunnelProviderManager]) { self.managers = managers }
}

/// Deterministic stand-in used by previews and by the app when no profile can
/// be installed (simulator without the entitlement). Same protocol, so nothing
/// in the views knows the difference.
final class MockTunnelController: TunnelController, @unchecked Sendable {

    private let lock = NSLock()
    private var state: TunnelState = .idle
    private var bytesIn: UInt64 = 0
    private var bytesOut: UInt64 = 0
    private var rotations: UInt32 = 3
    private var epoch: UInt32 = 4

    func installProfile() async throws { state = .idle }

    func start() async throws {
        state = .starting
        try? await Task.sleep(nanoseconds: 300_000_000)
        state = .active
    }

    func stop() async throws {
        state = .stopping
        try? await Task.sleep(nanoseconds: 200_000_000)
        state = .idle
    }

    func setOnDemand(_ enabled: Bool) async throws {}
    func setIncludeAllNetworks(_ enabled: Bool) async throws {}

    func send(_ message: ProviderMessage, payload: Data? = nil) async throws -> ProviderReply {
        switch message {
        case .sweep:
            let results = LeakCatalogue.all.map { check -> LeakCheckResult in
                let outcome: CheckOutcome = check.id == "captive.bypass" ? .warn : .pass
                let confidence: CheckConfidence = check.id == "wifi.private" ? .inferred : .measured
                return LeakCheckResult(
                    check: check,
                    outcome: outcome,
                    confidence: confidence,
                    observed: "observed on this device"
                )
            }
            let report = LeakScoring.report(results: results, startedAt: Date())
            return ProviderReply(ok: true, payload: try JSONEncoder().encode(report))
        case .rotateKey:
            lock.withLock { epoch += 1; rotations += 1 }
            return ProviderReply(ok: true, payload: try JSONEncoder().encode(healthNow()))
        case .sealLog:
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .secondsSince1970
            return ProviderReply(ok: true, payload: try encoder.encode(MockTunnelController.sampleEntries))
        case .snapshot:
            let status = ProviderStatus(
                keyHealth: healthNow(),
                flows: 12,
                dnsAnswered: 340,
                dnsFailed: 1,
                logDegraded: false,
                attributionAvailable: true,
                policyTampered: false
            )
            return ProviderReply(ok: true, payload: try JSONEncoder().encode(status))
        case .setPolicy:
            return .accepted
        case .setExit:
            return .accepted
        }
    }

    func snapshot() async -> TunnelSnapshot {
        lock.withLock {
            bytesIn += 41_233
            bytesOut += 9_871
            return TunnelSnapshot(
                state: state,
                bytesIn: bytesIn,
                bytesOut: bytesOut,
                installed: true,
                onDemand: true,
                includeAllNetworks: true
            )
        }
    }

    func sweep() async throws -> LeakReport {
        let reply = try await send(.sweep)
        return try JSONDecoder().decode(LeakReport.self, from: reply.payload ?? Data())
    }

    func log() async -> AuditLogSnapshot {
        AuditLogSnapshot(entries: MockTunnelController.sampleEntries, status: .intact(count: MockTunnelController.sampleEntries.count))
    }

    func providerStatus() async -> ProviderStatus? {
        ProviderStatus(
            keyHealth: healthNow(),
            flows: 12,
            dnsAnswered: 340,
            dnsFailed: 1,
            logDegraded: false,
            attributionAvailable: true,
            policyTampered: false,
            exit: ExitSnapshot(mode: .remoteExit, state: .up, profileName: "Demo exit", handshakeAge: 12)
        )
    }

    func rotateKey() async throws -> KeyHealthSnapshot {
        lock.withLock { epoch += 1; rotations += 1 }
        return healthNow()
    }

    func rootFingerprint() async -> String? {
        "9f2c 41ab 7d03 e6b8 55c1 0a94"
    }

    private func healthNow() -> KeyHealthSnapshot {
        lock.lock(); defer { lock.unlock() }
        return KeyHealthSnapshot(epoch: epoch, utilisation: 0.34, rotations: rotations, age: 640, isDue: false)
    }

    static let sampleEntries: [AuditEntry] = [
        AuditEntry(bundleID: "com.apple.mobilesafari", host: "example.org", port: 443, transport: "tcp", verdict: .tunneled, bytesOut: 1_204, bytesIn: 18_442),
        AuditEntry(bundleID: "com.apple.mail", host: "imap.fastmail.com", port: 993, transport: "tcp", verdict: .tunneled, bytesOut: 3_881, bytesIn: 9_120),
        AuditEntry(bundleID: "com.spotify.client", host: "ap-gew4.spotify.com", port: 443, transport: "tcp", verdict: .allowed, bytesOut: 2_010, bytesIn: 44_900),
        AuditEntry(bundleID: "com.tinyspeck.slackmacgap", host: "wss-primary.slack.com", port: 443, transport: "tcp", verdict: .blocked, bytesOut: 0, bytesIn: 0)
    ]
}
