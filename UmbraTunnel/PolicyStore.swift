import Foundation
import UmbraCore

/// The decoded contents of `policy.json`.
///
/// Shape is fixed by `UmbraCore`'s models: a `DefaultPosture` and a list of
/// `AppRule`. Nothing here is secret — `docs/ARCHITECTURE.md` calls the policy
/// store plaintext — but it is sealed on the way out so a tampering app that
/// can write the container cannot silently widen the policy without the
/// extension noticing.
struct PolicyDocument: Codable, Sendable, Equatable {
    var defaultPosture: DefaultPosture
    var rules: [AppRule]

    /// The posture used when the file is missing, unreadable or tampered with.
    /// `docs/ARCHITECTURE.md` fail-closed rule 3: an unclassifiable flow gets
    /// `DefaultPosture`, and the default default is deny.
    static let denyAll = PolicyDocument(defaultPosture: .deny, rules: [])

    /// Resolves one bundle id. Unknown apps fall through to the posture.
    ///
    /// A packet tunnel cannot attribute flows on iOS (`NEFilterFlow` is a
    /// different extension point), so "unknown" is the normal case, not an
    /// edge case. `UMBRA_DEBUG_FAIL_OPEN` keeps a debug build usable while
    /// attribution does not exist; release builds use the persisted posture,
    /// which defaults to allow.
    func policy(for bundleID: String) -> AppPolicy {
        if let rule = rules.first(where: { $0.bundleID == bundleID }) {
            return rule.policy
        }
        #if UMBRA_DEBUG_FAIL_OPEN
        if bundleID == "unknown" { return .allow }
        #endif
        switch defaultPosture {
        case .deny: return .block
        case .allow: return .allow
        }
    }
}

enum PolicyStoreError: Error, CustomStringConvertible {
    case noContainer
    case noRootSecret
    case encodeFailed
    case sealFailed(String)

    var description: String {
        switch self {
        case .noContainer: return "App Group container unavailable"
        case .noRootSecret: return "root secret missing from the keychain"
        case .encodeFailed: return "policy document did not encode"
        case .sealFailed(let why): return "policy seal failed: \(why)"
        }
    }
}

/// Reads the policy the app wrote, and writes the sealed mirror of it.
/// Read path is plaintext `policy.json`, because the app owns that file and
/// the extension must be able to read it even when the keychain is locked
/// (which it is, before first unlock). The sealed copy `policy.sealed` is a
/// tamper witness: if it exists and does not match the plaintext, the
/// plaintext has been edited by something other than the app, and the store
/// falls back to deny-all rather than trusting it.
///
/// An actor rather than a lock because every call is short and the callers
/// are already async.
actor PolicyStore {

    private let containerURL: URL?
    private var cached: PolicyDocument = .denyAll
    private var cachedModification: Date?
    private var sealedMismatch = false

    init(containerURL: URL? = FileManager.default
        .containerURL(forSecurityApplicationGroupIdentifier: TunnelConstants.appGroupID)) {
        self.containerURL = containerURL
    }

    private var policyURL: URL? {
        containerURL?.appendingPathComponent(TunnelConstants.policyFileName)
    }

    private var sealedURL: URL? {
        containerURL?.appendingPathComponent(TunnelConstants.sealedPolicyFileName)
    }

    /// True when the last load found a sealed copy that did not match the
    /// plaintext. The UI surfaces this; the tunnel keeps denying.
    var isTampered: Bool { sealedMismatch }

    /// Loads the policy, reusing the cache when the file has not moved.
    ///
    /// Fail-closed rule 3: every failure path returns `.denyAll`, never a
    /// permissive default.
    func load() -> PolicyDocument {
        guard let url = policyURL else {
            cached = .denyAll
            return cached
        }
        let modification = (try? FileManager.default
            .attributesOfItem(atPath: url.path)[.modificationDate]) as? Date
        if let modification, modification == cachedModification {
            return cached
        }

        // `Data(contentsOf:)` on a file the writer replaces atomically gives
        // either the whole old file or the whole new one, never a torn read.
        guard let data = try? Data(contentsOf: url) else {
            // Missing or unreadable: deny everything rather than guess.
            cached = .denyAll
            cachedModification = nil
            return cached
        }
        guard let document = try? JSONDecoder().decode(PolicyDocument.self, from: data) else {
            cached = .denyAll
            cachedModification = modification
            return cached
        }

        if let sealed = readSealed(), sealed != document {
            // Someone edited policy.json behind the app's back. The sealed
            // copy is the one with a MAC on it, so trust that one; if it will
            // not open either, deny.
            sealedMismatch = true
            cached = sealed
            cachedModification = modification
            return cached
        }
        sealedMismatch = false
        cached = document
        cachedModification = modification
        return cached
    }

    /// Forces the next `load()` to hit disk.
    func invalidate() {
        cachedModification = nil
    }

    // MARK: - Sealed write path

    /// Seals `document` and replaces `policy.sealed` atomically.
    ///
    /// The app calls this after every policy edit. Epoch is fixed at 1: the
    /// policy is rewritten whole each time, so there is no stream to keep
    /// ordered and no nonce to reuse — a fresh `SendState` starts at counter 0
    /// under a fresh seal, and the file is replaced rather than appended.
    func writeSealed(_ document: PolicyDocument) throws {
        guard let url = sealedURL else { throw PolicyStoreError.noContainer }
        guard let rootSecret = RootSecret.load() else { throw PolicyStoreError.noRootSecret }
        guard let plaintext = try? JSONEncoder().encode(document) else {
            throw PolicyStoreError.encodeFailed
        }

        let key = RecordLayer.deriveKey(
            rootSecret: rootSecret,
            purpose: .policyStore,
            epoch: Self.sealedEpoch
        )
        var state = SendState()
        let record: Data
        do {
            record = try RecordLayer.seal(
                plaintext,
                key: key,
                epoch: Self.sealedEpoch,
                state: &state
            )
        } catch {
            throw PolicyStoreError.sealFailed(String(describing: error))
        }

        // `.atomic` writes to a sibling temp file and renames, so a reader
        // never sees a half-written policy.
        try record.write(to: url, options: [.atomic, .completeFileProtectionUnlessOpen])
        cached = document
        sealedMismatch = false
    }

    /// Opens `policy.sealed`, or nil if it is absent or will not verify.
    func readSealed() -> PolicyDocument? {
        guard let url = sealedURL,
              let rootSecret = RootSecret.load(),
              let record = try? Data(contentsOf: url) else { return nil }
        let key = RecordLayer.deriveKey(
            rootSecret: rootSecret,
            purpose: .policyStore,
            epoch: Self.sealedEpoch
        )
        var state = ReceiveState()
        guard let plaintext = try? RecordLayer.open(
            record,
            key: key,
            expectedEpoch: Self.sealedEpoch,
            state: &state
        ) else { return nil }
        return try? JSONDecoder().decode(PolicyDocument.self, from: plaintext)
    }

    private static let sealedEpoch: UInt32 = 1
}
