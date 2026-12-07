import Foundation
#if canImport(Security)
import Security
#endif

/// The App Group document the app writes and the extension reads.
///
/// It contains public profile data only. The private key is a separate
/// keychain item, so this file can be inspected without exposing a secret.
public final class ExitDocumentStore: @unchecked Sendable {
    public static let fileName = "exits.json"

    private let url: URL
    private let lock = NSLock()

    public init(containerURL: URL) {
        self.url = containerURL.appendingPathComponent(Self.fileName)
    }

    public func load() -> ExitDocument {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: url),
              let document = try? JSONDecoder().decode(ExitDocument.self, from: data),
              (try? document.validate()) != nil else {
            return .empty
        }
        return document
    }

    public func save(_ document: ExitDocument) throws {
        try document.validate()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(document)
        lock.lock()
        defer { lock.unlock() }
        try data.write(to: url, options: [.atomic])
    }

    public var fileURL: URL { url }
}

/// Client private keys, one generic-password item per profile UUID.
///
/// The service is shared by both processes; the access group is the same one
/// the root secret uses, so the app can write a key and the extension can read
/// it without either carrying the other's key material in the group container.
public enum ExitKeychain {
    public static let service = "com.umbra.app.umbra.exit"

    public enum Failure: Error, CustomStringConvertible {
        case unavailable
        case missing
        case status(Int32)

        public var description: String {
            switch self {
            case .unavailable: return "Keychain is unavailable on this platform."
            case .missing: return "No key is stored for that exit."
            case .status(let code): return "Keychain returned status \(code)."
            }
        }
    }

    #if canImport(Security)
    private static var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccessGroup as String: RootSecretStore.accessGroup
        ]
    }

    public static func save(_ key: Data, for id: UUID) throws {
        guard key.count == 32 else { throw Failure.status(errSecParam) }
        var query = baseQuery
        query[kSecAttrAccount as String] = id.uuidString
        let attributes: [String: Any] = [
            kSecValueData as String: key,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess { return }
        guard updateStatus == errSecItemNotFound else { throw Failure.status(updateStatus) }
        var add = query
        add.merge(attributes) { _, new in new }
        let addStatus = SecItemAdd(add as CFDictionary, nil)
        guard addStatus == errSecSuccess else { throw Failure.status(addStatus) }
    }

    public static func load(for id: UUID) throws -> Data {
        var query = baseQuery
        query[kSecAttrAccount as String] = id.uuidString
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status != errSecItemNotFound else { throw Failure.missing }
        guard status == errSecSuccess, let data = item as? Data else {
            throw Failure.status(status)
        }
        return data
    }

    public static func delete(for id: UUID) {
        var query = baseQuery
        query[kSecAttrAccount as String] = id.uuidString
        SecItemDelete(query as CFDictionary)
    }

    public static func hasKey(for id: UUID) -> Bool {
        (try? load(for: id)) != nil
    }
    #else
    public static func save(_ key: Data, for id: UUID) throws { throw Failure.unavailable }
    public static func load(for id: UUID) throws -> Data { throw Failure.unavailable }
    public static func delete(for id: UUID) {}
    public static func hasKey(for id: UUID) -> Bool { false }
    #endif
}
