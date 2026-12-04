import Foundation
import CryptoKit

#if canImport(Security)
import Security

/// Root secret custody, shared by both processes.
///
/// ## Why this is one type and not two
///
/// The app and the extension must derive *the same* secret. When each had its
/// own copy of the logic they disagreed: the app derived from the enclave key
/// and cached it in memory, while the extension looked for a keychain item the
/// app never wrote, so the extension always came up with no key and the sealed
/// log and policy were silently inert.
///
/// ## How the secret is made
///
/// The secret is never random bytes stored somewhere. It is the X9.63 SHA-256
/// output of an ECDH of a P-256 key with its own public half. The private half
/// is created with `kSecAttrTokenIDSecureEnclave`, so it never leaves the
/// enclave and a container image yields nothing usable. Both processes can run
/// the same ECDH because the key is in the shared access group.
///
/// The derived bytes are held in memory only, for the process lifetime.
public enum RootSecretStore {

    /// The access group. Must match the `keychain-access-groups` entitlement,
    /// which is `$(AppIdentifierPrefix)` + this value, so the team prefix is
    /// resolved by the system at signing time and read back here.
    public static let groupSuffix = "com.umbra.app.umbra"
    public static let keyTag = "com.umbra.app.umbra.root.se"

    public enum Failure: Error, CustomStringConvertible {
        case secureEnclaveUnavailable
        case keyCreationFailed(String)
        case derivationFailed
        case unexpectedStatus(OSStatus)

        public var description: String {
            switch self {
            case .secureEnclaveUnavailable: return "Secure Enclave is not available on this device."
            case .keyCreationFailed(let reason): return "Could not create the root key: \(reason)"
            case .derivationFailed: return "Could not derive the root secret from the enclave key."
            case .unexpectedStatus(let status): return "Keychain returned status \(status)."
            }
        }
    }

    private static let cache = Cache()

    private final class Cache: @unchecked Sendable {
        private let lock = NSLock()
        private var secret: Data?
        func get() -> Data? { lock.lock(); defer { lock.unlock() }; return secret }
        func set(_ value: Data?) { lock.lock(); defer { lock.unlock() }; secret = value }
    }

    /// True when the device can hold a non-exportable key. The simulator
    /// cannot, and says so rather than pretending.
    public static var secureEnclaveAvailable: Bool {
        #if targetEnvironment(simulator)
        return false
        #else
        return true
        #endif
    }

    /// The access group as the system sees it, with the team prefix resolved.
    ///
    /// `SecItem` wants the fully qualified group, and the prefix is not
    /// available to Swift. It is read back from the process's own signed
    /// entitlement, which the system has already expanded by the time the
    /// process runs. The Info.plist key is the fallback for the simulator,
    /// where there is no entitlement.
    public static var accessGroup: String {
        if let task = SecTaskCreateFromSelf(nil),
           let value = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil),
           let groups = value as? [String],
           let first = groups.first {
            return first
        }
        if let declared = Bundle.main.object(forInfoDictionaryKey: "UmbraKeychainAccessGroup") as? String,
           !declared.isEmpty {
            return declared
        }
        return groupSuffix
    }

    /// Returns the root secret, creating the enclave key on first use.
    ///
    /// Both processes call this. Whichever runs first creates the key; the
    /// other finds it, because the access group is shared.
    public static func require() throws -> Data {
        if let cached = cache.get() { return cached }
        let key = try existingKey() ?? createKey()
        guard let publicKey = SecKeyCopyPublicKey(key) else { throw Failure.derivationFailed }
        var error: Unmanaged<CFError>?
        guard let shared = SecKeyCopyKeyExchangeResult(
            key,
            .ecdhKeyExchangeStandardX963SHA256,
            publicKey,
            [:] as CFDictionary,
            &error
        ) else {
            throw Failure.derivationFailed
        }
        guard let secret = shared as? Data, secret.count >= 32 else {
            throw Failure.derivationFailed
        }
        cache.set(secret)
        return secret
    }

    /// Non-throwing form for callers that can degrade.
    public static func load() -> Data? {
        try? require()
    }

    /// 96-bit fingerprint of the root secret, for the Keys screen.
    public static func fingerprint() throws -> String {
        let secret = try require()
        let digest = SHA256.hash(data: secret)
        let hex = digest.map { String(format: "%02x", $0) }.joined()
        return stride(from: 0, to: 24, by: 4)
            .map { start -> String in
                let from = hex.index(hex.startIndex, offsetBy: start)
                let to = hex.index(from, offsetBy: 4)
                return String(hex[from..<to])
            }
            .joined(separator: " ")
    }

    /// Destroys the enclave key. Every sealed record becomes unreadable.
    public static func destroy() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(keyTag.utf8),
            kSecAttrAccessGroup as String: accessGroup
        ]
        let status = SecItemDelete(query as CFDictionary)
        cache.set(nil)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw Failure.unexpectedStatus(status)
        }
    }

    public static var hasKey: Bool {
        (try? existingKey()) != nil
    }

    private static func existingKey() throws -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(keyTag.utf8),
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let key = item as! SecKey? else {
            throw Failure.unexpectedStatus(status)
        }
        return key
    }

    private static func createKey() throws -> SecKey {
        var privateAttributes: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: Data(keyTag.utf8),
            kSecAttrAccessGroup as String: accessGroup,
            // AfterFirstUnlock, not WhenUnlocked: the extension has to be able
            // to derive the key while the phone is locked in a pocket, which is
            // exactly when a tunnel matters most.
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        if secureEnclaveAvailable {
            privateAttributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: privateAttributes
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let reason = (error?.takeRetainedValue()).map { String(describing: $0) } ?? "unknown"
            throw Failure.keyCreationFailed(reason)
        }
        return key
    }
}

#else

/// Linux stand-in so `UmbraCore` still builds for the test harness. The
/// extension and the app are the only real callers.
public enum RootSecretStore {
    public enum Failure: Error, CustomStringConvertible {
        case secureEnclaveUnavailable
        public var description: String { "Secure Enclave is not available on this platform." }
    }

    public static let groupSuffix = "com.umbra.app.umbra"
    public static let keyTag = "com.umbra.app.umbra.root.se"
    public static var secureEnclaveAvailable: Bool { false }
    public static var accessGroup: String { groupSuffix }
    public static var hasKey: Bool { false }

    public static func require() throws -> Data { throw Failure.secureEnclaveUnavailable }
    public static func load() -> Data? { nil }
    public static func fingerprint() throws -> String { throw Failure.secureEnclaveUnavailable }
    public static func destroy() throws {}
}

#endif
