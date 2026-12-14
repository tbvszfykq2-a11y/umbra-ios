import Foundation
import UmbraCore

/// The packet interface the provider needs from an exit. The WireGuard
/// implementation is the only production one; tests can substitute a fake.
protocol ExitTransport: AnyObject {
    /// Decrypted packets coming back from the exit. Returns false when the
    /// provider could not take the packet, so the Go side can count the drop.
    var onPacket: ((Data) -> Bool)? { get set }

    func start(profile: ExitProfile, privateKey: Data) throws
    func stop()
    /// Returns false when the packet could not be handed to the transport.
    func write(_ packet: Data) -> Bool
    func status() -> ExitSnapshot
    /// Stops the transport and detaches its packet callback.
    func detach()
}

enum ExitTransportError: Error, CustomStringConvertible {
    case unavailable
    case badConfiguration(String)

    var description: String {
        switch self {
        case .unavailable:
            return "This build does not contain the WireGuard transport."
        case .badConfiguration(let why):
            return "The exit configuration is invalid: \(why)"
        }
    }
}
