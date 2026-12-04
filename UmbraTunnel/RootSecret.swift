import Foundation
import UmbraCore

/// Reads the root secret the app generated on first run.
///
/// Thin wrapper over `RootSecretStore` so the extension's call sites read as
/// what they are. The extension never creates the key on its own initiative:
/// if it is absent, the app has not finished first-run setup and the tunnel
/// still comes up (policy reads work without it) but the sealed log stays
/// empty. `RootSecretStore.require()` does create it if missing, which is the
/// right behaviour once the tunnel is armed.
enum RootSecret {

    static func load() -> Data? {
        RootSecretStore.load()
    }

    static func require() throws -> Data {
        try RootSecretStore.require()
    }
}
