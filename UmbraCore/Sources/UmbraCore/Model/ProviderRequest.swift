import Foundation

/// The request envelope. `kind` picks the operation, `payload` carries the
/// app-side observations for a sweep and nothing else.
///
/// It lives here because both processes encode and decode it: the app builds
/// one, the extension parses it.
public struct ProviderRequest: Codable, Sendable {
    public var kind: ProviderMessage
    public var payload: Data?

    public init(kind: ProviderMessage, payload: Data? = nil) {
        self.kind = kind
        self.payload = payload
    }
}
