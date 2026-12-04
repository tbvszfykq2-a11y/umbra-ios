import Foundation
import UmbraCore

/// Root secret custody, app side.
///
/// The logic lives in `RootSecretStore` in `UmbraCore` because the extension
/// needs the identical derivation. This is the app's naming over it, kept so
/// the views and `TunnelController` read naturally.
enum Keychain {

    static var secureEnclaveAvailable: Bool { RootSecretStore.secureEnclaveAvailable }
    static var hasRootKey: Bool { RootSecretStore.hasKey }

    static func rootSecret() throws -> Data { try RootSecretStore.require() }
    static func rootFingerprint() throws -> String { try RootSecretStore.fingerprint() }
    static func destroyRootKey() throws { try RootSecretStore.destroy() }
}
