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
    var defaultPosture: DefaultPosture = .allow {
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
    private(set) var exitDocument: ExitDocument = .empty
    private(set) var exitSnapshot = ExitSnapshot()
    private(set) var isSwitchingExit = false

    /// Last thing that went wrong, in words. Cleared on the next success.
    private(set) var fault: String?
    /// Same message, shown as a modal. A fault block further down the page is
    /// easy to miss, and a tap that does nothing visible reads as a dead button.
    var alertFault: String?

    /// `installed` is what the user told us by finishing the profile install.
    /// There is no API to read it back, so it is recorded, not measured.
    private(set) var dnsProfileInstalled = HomeDNSProfileStore.load()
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
        loadExits()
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
            let message = Self.describe(error)
            fault = message
            alertFault = message
            record(.failed, reason: .providerError, note: message)
        }
        await refresh()
    }

    /// NetworkExtension reports failures as opaque domain/code pairs. Name the
    /// ones with a known cause and keep the rest verbatim, rather than showing
    /// "The operation couldn’t be completed."
    static func describe(_ error: Error) -> String {
        if let known = error as? TunnelControllerError { return known.description }
        let ns = error as NSError
        if ns.domain == "NEVPNErrorDomain" {
            let hint: String
            switch ns.code {
            case 1: hint = "the configuration is invalid"
            case 2: hint = "the configuration is disabled"
            case 3: hint = "the connection failed"
            case 4: hint = "the configuration is stale"
            case 5: hint = "permission denied — this signature does not carry the entitlement iOS requires"
            default: hint = "code \(ns.code)"
            }
            return "NEVPNErrorDomain: \(hint)."
        }
        let text = ns.localizedDescription
        return text.isEmpty ? String(describing: error) : "\(ns.domain) \(ns.code): \(text)"
    }

    // MARK: - DNS profile

    /// Called from the `umbra://` open callback. Safari opens it after handing
    /// the profile to Settings, so this is the only signal the app gets.
    func handle(_ url: URL) {
        switch HomeDNSProfile.callback(from: url) {
        case .done:
            dnsProfileInstalled = true
            HomeDNSProfileStore.save(true)
        case .cancelled:
            dnsProfileInstalled = false
            HomeDNSProfileStore.save(false)
        case .unrelated:
            break
        }
    }

    func clearDNSProfile() {
        dnsProfileInstalled = false
        HomeDNSProfileStore.save(false)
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

    /// Last rendered status, to avoid touching observable state when the poll
    /// returns the same bytes. `bytesIn/Out` change constantly, so they are
    /// excluded from the comparison and updated only when they differ.
    func refresh() async {
        let snapshot = await controller.snapshot()
        if snapshot.state != state {
            record(snapshot.state, reason: .unknown)
            state = snapshot.state
        }
        if bytesIn != snapshot.bytesIn { bytesIn = snapshot.bytesIn }
        if bytesOut != snapshot.bytesOut { bytesOut = snapshot.bytesOut }
        if installed != snapshot.installed { installed = snapshot.installed }
        if onDemand != snapshot.onDemand { onDemand = snapshot.onDemand }
        if includeAllNetworks != snapshot.includeAllNetworks {
            includeAllNetworks = snapshot.includeAllNetworks
        }
        if let status = await controller.providerStatus() {
            if status.keyHealth != keyHealth { keyHealth = status.keyHealth }
            if exitSnapshot != status.exit { exitSnapshot = status.exit }
        }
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
            // Persist the first-run posture. Without this the extension sees a
            // missing file and falls back to deny-all, which on iOS means all
            // TCP/UDP is dropped because no flow is attributable.
            persistPolicy()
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

    // MARK: - Exits

    var exitMode: TunnelMode { exitDocument.mode }
    var activeExit: ExitProfile? { exitDocument.activeProfile }
    var exitHeadline: String {
        switch exitSnapshot.state {
        case .up: return "Exit up"
        case .connecting: return "Exit connecting"
        case .down: return "Exit down, traffic held"
        case .unavailable: return "Exit unavailable"
        case .off: return exitMode == .localOnly ? "Local only" : "Exit off"
        }
    }

    private var exitContainerURL: URL? {
        FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: SystemTunnelController.appGroupID
        )
    }

    private func loadExits() {
        guard let url = exitContainerURL else { return }
        exitDocument = ExitDocumentStore(containerURL: url).load()
    }

    private func persistExits() throws {
        guard let url = exitContainerURL else { throw ExitValidationError.nameEmpty }
        try ExitDocumentStore(containerURL: url).save(exitDocument)
    }

    /// Persists, then asks the running provider to apply. The provider is the
    /// only place a mode actually takes effect; persisting alone is for the
    /// next start.
    private func pushExitControl() async {
        guard state.isUp || state == .starting || state == .interrupted else { return }
        isSwitchingExit = true
        fault = nil
        defer { isSwitchingExit = false }
        do {
            let request = ExitControlRequest(mode: exitDocument.mode, profileID: exitDocument.activeProfileID)
            let payload = try JSONEncoder().encode(request)
            let reply = try await controller.send(.setExit, payload: payload)
            if let data = reply.payload,
               let snapshot = try? JSONDecoder().decode(ExitSnapshot.self, from: data) {
                exitSnapshot = snapshot
            }
        } catch {
            fault = String(describing: error)
        }
    }

    func setExitMode(_ mode: TunnelMode) async {
        exitDocument.mode = mode
        if mode == .remoteExit, exitDocument.activeProfileID == nil {
            exitDocument.activeProfileID = exitDocument.profiles.first?.id
        }
        do {
            try persistExits()
        } catch {
            fault = String(describing: error)
            return
        }
        await pushExitControl()
    }

    func setDefaultExit(_ id: UUID) async {
        guard exitDocument.profiles.contains(where: { $0.id == id }) else { return }
        exitDocument.activeProfileID = id
        do {
            try persistExits()
        } catch {
            fault = String(describing: error)
            return
        }
        // Only a running remote tunnel uses the default; reloading the restarts
        // the active exit for no reason.
        if exitMode == .remoteExit {
            await pushExitControl()
        }
    }

    func switchToExit(_ id: UUID) async {
        guard exitDocument.profiles.contains(where: { $0.id == id }) else { return }
        exitDocument.activeProfileID = id
        exitDocument.mode = .remoteExit
        do {
            try persistExits()
        } catch {
            fault = String(describing: error)
            return
        }
        await pushExitControl()
    }

    /// Returns a message on failure so the import sheet can show it in place.
    func importExit(_ text: String) async -> String? {
        // Refuse before doing key chain work; otherwise a duplicate import
        // leaves an orphan key item behind.
        guard RootSecretStore.hasKey else {
            return "Start the tunnel once before importing an exit; the exit key is sealed with the enclave root."
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = trimmed.data(using: .utf8) else { return "The profile is not text." }
        let payload: ExitProfileImport
        do {
            payload = try JSONDecoder().decode(ExitProfileImport.self, from: data)
        } catch {
            return "That is not an exit profile JSON: \(error.localizedDescription)"
        }
        do {
            let (profile, key) = try payload.split()
            guard !exitDocument.profiles.contains(where: { $0.id == profile.id }) else {
                return "An exit with that id already exists."
            }
            try ExitKeychain.store(key, for: profile.id)
            exitDocument.profiles.append(profile)
            if exitDocument.activeProfileID == nil {
                exitDocument.activeProfileID = profile.id
            }
            try persistExits()
            // A new profile is not live until the exit is selected; otherwise
            // importing while remote just leaves the tunnel on the old one.
            if exitMode == .remoteExit {
                exitDocument.activeProfileID = profile.id
                try persistExits()
                await pushExitControl()
            }
            return nil
        } catch {
            return String(describing: error)
        }
    }

    func deleteExit(_ id: UUID) async {
        exitDocument.profiles.removeAll { $0.id == id }
        ExitKeychain.delete(for: id)
        if exitDocument.activeProfileID == id {
            exitDocument.activeProfileID = exitDocument.profiles.first?.id
        }
        // No profiles left is not a remote tunnel: say so in the document,
        // otherwise the provider retries an exit that cannot exist.
        if exitDocument.profiles.isEmpty {
            exitDocument.mode = .localOnly
        }
        do {
            try persistExits()
        } catch {
            fault = String(describing: error)
            return
        }
        await pushExitControl()
    }

    /// A `.conf` file for a client that carries the Network Extension
    /// entitlement — a WireGuard client from the App Store can run the exit
    /// this build cannot start. `nil` when the keychain has no key, because a
    /// conf without one is useless.
    func wireGuardConfigFile(for profile: ExitProfile) -> URL? {
        guard let key = try? ExitKeychain.load(for: profile.id) else { return nil }
        return WireGuardConfig.file(profile: profile, privateKey: key)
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
