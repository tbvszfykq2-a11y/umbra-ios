import Foundation
import UmbraCore
#if canImport(WireGuardGo)
import WireGuardGo

/// WireGuard exit backed by the embedded `wireguard-go` device.
///
/// The Go side owns Noise, replay protection and rekeying. This class owns the
/// lifetime: one device per active profile, torn down before a switch, and a
/// nil device means no packets can be written.
///
/// The lock covers the slot, not the call: `Stop` takes the device out and
/// closes it without holding it, so a slow `WritePacket` cannot deadlock
/// against teardown and a double `stop()` cannot double-close.
final class WireGuardExit: NSObject, ExitTransport, WireGuardGoMobilePacketSinkProtocol {
    private let onPacketStorage = PacketHandler()

    var onPacket: ((Data) -> Bool)? {
        get { onPacketStorage.handler }
        set { onPacketStorage.handler = newValue }
    }

    private var tunnel: WireGuardGoMobileTunnel?
    private var profileID: UUID?
    private var profileName: String?
    private var lastError: String?
    private let lock = NSLock()

    func start(profile: ExitProfile, privateKey: Data) throws {
        try profile.validate()
        stop()

        let config: [String: Any] = [
            "privateKey": privateKey.base64EncodedString(),
            "peerPublicKey": profile.serverPubKey,
            "endpoint": profile.endpoint,
            "allowedIPs": profile.allowedIPs,
            "persistentKeepalive": Int(profile.persistentKeepalive),
            "mtu": Int(profile.mtu)
        ]
        guard JSONSerialization.isValidJSONObject(config),
              let data = try? JSONSerialization.data(withJSONObject: config),
              let json = String(data: data, encoding: .utf8) else {
            throw ExitTransportError.badConfiguration("could not encode the profile")
        }

        do {
            var error: NSError?
            guard let device = WireGuardGoMobileStart(json, self, &error) else {
                throw ExitTransportError.badConfiguration(
                    error?.localizedDescription ?? "the transport returned no device"
                )
            }
            lock.lock()
            tunnel = device
            profileID = profile.id
            profileName = profile.name
            lastError = nil
            lock.unlock()
        } catch {
            lock.lock()
            lastError = error.localizedDescription
            lock.unlock()
            throw ExitTransportError.badConfiguration(error.localizedDescription)
        }
    }
    func stop() {
        lock.lock()
        let device = tunnel
        tunnel = nil
        lock.unlock()
        device?.stop()
    }

    /// Takes the packet handler out first, so anything still holding this
    /// object cannot write into a provider that has already torn down.
    func detach() {
        onPacketStorage.handler = nil
        stop()
    }

    func write(_ packet: Data) -> Bool {
        lock.lock()
        let device = tunnel
        lock.unlock()
        guard let device else { return false }
        // Go's WritePacket is safe against a concurrent Stop (it takes the
        // device's read lock and returns "stopped"), so no lock is held here.
        do {
            try device.writePacket(packet)
            return true
        } catch {
            lock.lock()
            lastError = error.localizedDescription
            lock.unlock()
            return false
        }
    }

    func status() -> ExitSnapshot {
        lock.lock()
        let device = tunnel
        let id = profileID
        let name = profileName
        let error = lastError
        lock.unlock()

        guard let device else {
            return ExitSnapshot(
                mode: .remoteExit,
                state: error == nil ? .off : .down,
                profileID: id,
                profileName: name,
                lastError: error
            )
        }
        var handshake = -1
        if let data = device.statusJSON().data(using: .utf8),
           let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let age = object["handshakeAge"] as? Int {
            handshake = age
        }
        return ExitSnapshot(
            mode: .remoteExit,
            state: handshake >= 0 ? .up : .connecting,
            profileID: id,
            profileName: name,
            handshakeAge: handshake,
            lastError: error
        )
    }

    // MARK: - WireGuardGoPacketSink

    @objc func deliver(_ packet: Data?) -> Bool {
        guard let packet, !packet.isEmpty, let onPacket = onPacketStorage.handler else { return false }
        return onPacket(packet)
    }
}

/// Small locked box for the callback. `deliver` runs on a Go thread while
/// `start` may be assigning the handler on another.
private final class PacketHandler: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: ((Data) -> Bool)?

    var handler: ((Data) -> Bool)? {
        get { lock.lock(); defer { lock.unlock() }; return stored }
        set { lock.lock(); defer { lock.unlock() }; stored = newValue }
    }
}

#else

/// Built without the Go framework: remoteExit is refused rather than faked.
final class WireGuardExit: NSObject, ExitTransport {
    var onPacket: ((Data) -> Bool)?

    func start(profile: ExitProfile, privateKey: Data) throws {
        throw ExitTransportError.unavailable
    }
    func stop() {}
    func write(_ packet: Data) -> Bool { false }
    func detach() {}
    func status() -> ExitSnapshot {
        ExitSnapshot(mode: .remoteExit, state: .unavailable,
                     lastError: ExitTransportError.unavailable.description)
    }
}

#endif
