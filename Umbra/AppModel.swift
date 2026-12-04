import Foundation
import Observation
import UmbraCore
#if canImport(FoundationExt)
import FoundationExt
#endif

/// App state.
///
/// Everything the screens read lives here and nothing else does. The model
/// never touches packets and never invents a state: it mirrors what the
/// extension reports and, when the extension cannot be reached, says so rather
/// than guessing.
@Observable
@MainActor
final class AppModel {

    // MARK: - Observed state

    private(set) var state: TunnelState = .unconfigured
    private(set) var transitions: [TunnelTransition] = []
    private(set) var rules: [AppRule] = []
    var defaultPosture: DefaultPosture = .deny {
        didSet { persistPolicy() }
    }
    private(set) var lastReport: LeakReport?
    private(set) var keyHealth: KeyHealthSnapshot?
    private(set) var fingerprint: String?
    private(set) var logEntries: [AuditEntry] = []
    private(set) var chainStatus: AuditLog.ChainStatus = .empty
    private(set) var bytesIn: UInt64 = 0
    private(set) var bytesOut: UInt64 = 0
    private(set) var installed = false
    private(set) var onDemand = false
    private(set) var includeAllNetworks = false

    /// Last thing that went wrong, in words. Cleared on the next success.
    private(set) var fault: String?
    private(set) var isBusy = false
    private(set) var isSweeping = false
    private(set) var isRotating = false

    /// Ring buffer cap. A transition list is a debugging aid, not a history.
    private let transitionLimit = 200

    private let controller: TunnelController
    private var pollTask: Task<Void, Never>?

    init(controller: TunnelController) {
        self.controller = controller
    }

    // MARK: - Derived

    var isArmed: Bool { state.isUp || state == .starting || state == .interrupted }

    var primaryActionLabel: String {
        switch state {
        case .unconfigured: return "Install profile"
        case .idle, .failed: return "Arm tunnel"
        case .active, .degraded: return "Disarm tunnel"
        case .starting: return "Starting…"
        case .stopping: return "Stopping…"
        case .interrupted: return "Disarm tunnel"
        }
    }

    var blockingSentence: String? {
        guard state.isBlocking else { return nil }
        return "Traffic is being held. Nothing is leaving the device in the clear."
    }

    var grade: Grade? { lastReport?.grade }

    var filteredRules: (String) -> [AppRule] {
        { [rules] query in
            let trimmed = query.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { return rules }
            return rules.filter {
                $0.displayName.localizedCaseInsensitiveContains(trimmed)
                    || $0.bundleID.localizedCaseInsensitiveContains(trimmed)
            }
        }
    }

    // MARK: - Lifecycle

    func start() async {
        // First run: create the enclave key before anything else, so the
        // extension finds it rather than racing to create its own. Failure is
        // not fatal — the tunnel still runs, the sealed log just stays empty
        // and the Keys screen says so.
        _ = try? Keychain.rootSecret()
        await refresh()
        await loadPolicy()
        await refreshLog()
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                await self?.refresh()
            }
        }
    }

    func stopPolling() {
        pollTask?.cancel()
        pollTask = nil
    }

    // MARK: - Tunnel

    func performPrimaryAction() async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        fault = nil
        do {
            switch state {
            case .unconfigured:
                try await controller.installProfile()
                installed = true
                record(.idle, reason: .configurationChanged, note: "profile installed")
            case .idle, .failed:
                try await controller.start()
                record(.starting, reason: .userStarted)
            case .active, .degraded, .interrupted:
                try await controller.stop()
                record(.stopping, reason: .userStopped)
            case .starting, .stopping:
                break
            }
        } catch {
            fault = String(describing: error)
            record(.failed, reason: .providerError, note: String(describing: error))
        }
        await refresh()
    }

    func setOnDemand(_ enabled: Bool) async {
        fault = nil
        do {
            try await controller.setOnDemand(enabled)
            onDemand = enabled
        } catch {
            fault = String(describing: error)
        }
    }

    func setIncludeAllNetworks(_ enabled: Bool) async {
        fault = nil
        do {
            try await controller.setIncludeAllNetworks(enabled)
            includeAllNetworks = enabled
        } catch {
            fault = String(describing: error)
        }
    }

    func refresh() async {
        let snapshot = await controller.snapshot()
        if snapshot.state != state {
            record(snapshot.state, reason: .unknown)
        }
        state = snapshot.state
        bytesIn = snapshot.bytesIn
        bytesOut = snapshot.bytesOut
        installed = snapshot.installed
        onDemand = snapshot.onDemand
        includeAllNetworks = snapshot.includeAllNetworks
        keyHealth = await controller.keyHealth()
        if fingerprint == nil { fingerprint = await controller.rootFingerprint() }
    }

    private func record(_ state: TunnelState, reason: TunnelTransitionReason, note: String? = nil) {
        transitions.insert(TunnelTransition(state: state, reason: reason, note: note), at: 0)
        if transitions.count > transitionLimit {
            transitions.removeLast(transitions.count - transitionLimit)
        }
    }

    // MARK: - Policy

    func setPolicy(_ policy: AppPolicy, for bundleID: String) {
        guard let index = rules.firstIndex(where: { $0.bundleID == bundleID }) else { return }
        rules[index].policy = policy
        persistPolicy()
    }

    func setDefaultPosture(_ posture: DefaultPosture) {
        defaultPosture = posture
    }

    private var policyURL: URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: SystemTunnelController.appGroupID)?
            .appendingPathComponent("policy.json")
    }

    private struct PolicyFile: Codable {
        var defaultPosture: DefaultPosture
        var rules: [AppRule]
    }

    private func loadPolicy() async {
        guard let url = policyURL, let data = try? Data(contentsOf: url),
              let file = try? JSONDecoder().decode(PolicyFile.self, from: data) else {
            if rules.isEmpty { rules = AppModel.seedRules }
            return
        }
        defaultPosture = file.defaultPosture
        rules = file.rules
    }

    private func persistPolicy() {
        guard let url = policyURL else { return }
        let file = PolicyFile(defaultPosture: defaultPosture, rules: rules)
        guard let data = try? JSONEncoder().encode(file) else { return }
        try? data.write(to: url, options: .atomic)
    }

    // MARK: - Sweep

    func runSweep() async {
        guard !isSweeping else { return }
        isSweeping = true
        fault = nil
        defer { isSweeping = false }
        do {
            lastReport = try await controller.sweep()
        } catch {
            fault = String(describing: error)
        }
    }

    // MARK: - Log

    func refreshLog() async {
        let snapshot = await controller.log()
        logEntries = snapshot.entries
        chainStatus = snapshot.status
    }

    // MARK: - Keys

    func rotateKey() async {
        guard !isRotating else { return }
        isRotating = true
        fault = nil
        defer { isRotating = false }
        do {
            keyHealth = try await controller.rotateKey()
        } catch {
            fault = String(describing: error)
        }
    }

    // MARK: - Seed

    /// First-run rules. Default posture is deny, so anything not listed here is
    /// blocked; these are the apps a phone cannot work without.
    static let seedRules: [AppRule] = [
        AppRule(bundleID: "com.apple.mobilesafari", displayName: "Safari", policy: .tunnel, isDefault: true),
        AppRule(bundleID: "com.apple.mail", displayName: "Mail", policy: .tunnel, isDefault: true),
        AppRule(bundleID: "com.apple.MobileSMS", displayName: "Messages", policy: .allow, isDefault: true),
        AppRule(bundleID: "com.apple.mobilephone", displayName: "Phone", policy: .allow, isDefault: true),
        AppRule(bundleID: "com.apple.AppStore", displayName: "App Store", policy: .allow, isDefault: true),
        AppRule(bundleID: "com.apple.Maps", displayName: "Maps", policy: .allow, isDefault: true),
        AppRule(bundleID: "com.apple.weather", displayName: "Weather", policy: .allow, isDefault: true),
        AppRule(bundleID: "com.spotify.client", displayName: "Spotify", policy: .tunnel, isDefault: true),
        AppRule(bundleID: "com.tinyspeck.slackmacgap", displayName: "Slack", policy: .tunnel, isDefault: true),
        AppRule(bundleID: "com.hammerandchisel.discord", displayName: "Discord", policy: .tunnel, isDefault: true),
        AppRule(bundleID: "com.burbn.instagram", displayName: "Instagram", policy: .tunnel, isDefault: true),
        AppRule(bundleID: "com.zhiliaoapp.musically", displayName: "TikTok", policy: .block, isDefault: true),
        AppRule(bundleID: "com.facebook.Facebook", displayName: "Facebook", policy: .block, isDefault: true),
        AppRule(bundleID: "com.amazon.Amazon", displayName: "Amazon", policy: .allow, isDefault: true)
    ]
}
