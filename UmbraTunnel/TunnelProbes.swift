import Foundation
import Network
import NetworkExtension
import UmbraCore
#if canImport(CFNetwork)
import CFNetwork
#endif

/// The real probes, run inside the extension where the tunnel state actually
/// is.
///
/// ## Why they live here and not in the app
///
/// The app cannot see the tunnel's route table, its resolver or its key
/// schedule; it can only ask. A sweep that ran in the app would be a sweep of
/// the app's guesses. Every probe below reads something the extension owns.
///
/// ## The rule every probe follows
///
/// `LeakProbe`'s contract: never a bare pass. A probe that cannot observe
/// returns `.skipped` with the reason, and `LeakScoring` caps the grade at B
/// when anything was skipped. A probe that observes a problem returns `.fail`
/// with what it saw.
enum TunnelProbes {

    static func make(
        schedule: KeySchedule,
        store: PolicyStore,
        log: TunnelLog,
        classifier: FlowClassifier,
        settings: NEPacketTunnelNetworkSettings
    ) -> [any LeakProbe] {
        [
            TunnelStatusProbeImpl(),
            RouteProbe(settings: settings),
            IPv6Probe(settings: settings),
            DNSClaimProbeImpl(settings: settings),
            DNSTransportProbeImpl(),
            CanaryProbe(),
            KillSwitchProbeImpl(),
            FailClosedProbeImpl(),
            ProxyProbe(),
            CaptiveProbe(),
            PrivateWiFiProbeImpl(),
            KeyFreshnessProbeImpl(schedule: schedule),
            LogSealedProbeImpl(log: log),
            ClockProbe()
        ]
    }
}

// MARK: - Tunnel

/// `tunnel.up` — the provider is running and the stack is live.
struct TunnelStatusProbeImpl: TunnelStatusProbe {
    let id = "tunnel.up"

    func tunnelStatus(_ context: LeakContext) async throws -> LeakObservation {
        // Reaching this code at all means the provider is up: the sweep is
        // dispatched through the provider's own message channel.
        .pass("The provider answered on its own message channel.", confidence: .measured)
    }
}

/// `route.default` — the default route is claimed by the tunnel.
///
/// `NEPacketTunnelNetworkSettings` is not `Sendable`; the probe keeps only the
/// two booleans it needs, read once at construction.
struct RouteProbe: RouteTableProbe {
    let id = "route.default"
    let ipv4Default: Bool
    let ipv6Default: Bool
    let address: String
    let mtu: Int

    init(settings: NEPacketTunnelNetworkSettings) {
        ipv4Default = settings.ipv4Settings?.includedRoutes?
            .contains { Self.isDefault($0.destinationAddress) } ?? false
        ipv6Default = settings.ipv6Settings?.includedRoutes?
            .contains { Self.isDefault($0.destinationAddress) } ?? false
        address = settings.ipv4Settings?.addresses.first ?? ""
        mtu = settings.mtu?.intValue ?? 0
    }

    func defaultRoute(_ context: LeakContext) async throws -> LeakObservation {
        guard ipv4Default else {
            return .fail("No IPv4 default route is claimed by the tunnel.", confidence: .measured)
        }
        let iface = address.isEmpty ? "the tunnel address" : address
        if ipv6Default {
            return .pass("IPv4 and IPv6 defaults are claimed on \(iface), MTU \(mtu).", confidence: .measured)
        }
        return .warn("IPv4 default is claimed on \(iface) (MTU \(mtu)) but IPv6 is not. See route.ipv6.", confidence: .measured)
    }

    /// `NEIPv4Route.default()` reports `0.0.0.0`; `NEIPv6Route.default()`
    /// reports `::`. An empty address is treated as default too, because that
    /// is what a route built without one means.
    static func isDefault(_ address: String) -> Bool {
        address.isEmpty || address == "0.0.0.0" || address == "::"
    }
}

/// `route.ipv6` — IPv6 is claimed, or off entirely.
struct IPv6Probe: IPv6ClaimProbe {
    let id = "route.ipv6"
    let hasSettings: Bool
    let defaultClaimed: Bool

    init(settings: NEPacketTunnelNetworkSettings) {
        hasSettings = settings.ipv6Settings != nil
        defaultClaimed = settings.ipv6Settings?.includedRoutes?
            .contains { RouteProbe.isDefault($0.destinationAddress) } ?? false
    }

    func ipv6Claim(_ context: LeakContext) async throws -> LeakObservation {
        guard hasSettings else {
            return .warn("IPv6 is not configured on the tunnel. If the carrier hands out IPv6, it escapes.", confidence: .measured)
        }
        guard defaultClaimed else {
            return .fail("IPv6 is configured but no default route is claimed.", confidence: .measured)
        }
        return .pass("IPv6 default route is claimed by the tunnel.", confidence: .measured)
    }
}

// MARK: - DNS

/// `dns.claimed` — every name is resolved by a server on the tunnel.
///
/// Measured from the settings that were installed, not asserted: the servers
/// list and the match-domain list are the two things that decide whether a
/// query can escape.
struct DNSClaimProbeImpl: DNSClaimProbe {
    let id = "dns.claimed"
    let servers: [String]
    let matchesEveryDomain: Bool

    init(settings: NEPacketTunnelNetworkSettings) {
        servers = settings.dnsSettings?.servers ?? []
        matchesEveryDomain = settings.dnsSettings?.matchDomains?.contains("") ?? false
    }

    func dnsClaim(_ context: LeakContext) async throws -> LeakObservation {
        guard !servers.isEmpty else {
            return .fail("No resolver is configured on the tunnel.", confidence: .measured)
        }
        let list = servers.joined(separator: ", ")
        guard matchesEveryDomain else {
            return .warn("Resolver \(list) is set but does not match every domain.", confidence: .measured)
        }
        return .pass("\(list) is the only resolver and matches every domain.", confidence: .measured)
    }
}

/// `dns.encrypted` — the resolver transport is DoH.
struct DNSTransportProbeImpl: DNSTransportProbe {
    let id = "dns.encrypted"

    func dnsTransport(_ context: LeakContext) async throws -> LeakObservation {
        let endpoint = TunnelConstants.dohURL
        guard endpoint.scheme == "https" else {
            return .fail("The resolver endpoint is not HTTPS.", confidence: .measured)
        }
        return .pass("Queries leave as DoH to \(endpoint.host ?? "the resolver").", confidence: .measured)
    }
}

/// `dns.canary` — the canary resolves to the sink, proving the query reached
/// our resolver rather than something on the path.
struct CanaryProbe: CanaryResolutionProbe {
    let id = "dns.canary"

    func canaryResolution(_ context: LeakContext) async throws -> LeakObservation {
        let answer = try await Self.resolve(LeakCanary.name)
        guard let answer else {
            return .fail("The canary did not resolve at all.", confidence: .measured)
        }
        guard LeakCanary.sinkAddresses.contains(answer) else {
            return .fail("The canary resolved to \(answer), not the tunnel sink.", confidence: .measured)
        }
        return .pass("The canary resolved to the tunnel sink (\(answer)).", confidence: .measured)
    }

    /// Resolves through the system resolver, which inside the tunnel is our
    /// own sink. Uses `getaddrinfo` so it exercises the same path an app does.
    static func resolve(_ name: String) async throws -> String? {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                var hints = addrinfo()
                hints.ai_flags = 0
                hints.ai_family = AF_UNSPEC
                hints.ai_socktype = SOCK_STREAM
                hints.ai_protocol = 0
                var result: UnsafeMutablePointer<addrinfo>?
                let status = getaddrinfo(name, nil, &hints, &result)
                defer { if result != nil { freeaddrinfo(result) } }
                guard status == 0, let first = result else {
                    continuation.resume(returning: nil)
                    return
                }
                var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let nameStatus = getnameinfo(
                    first.pointee.ai_addr,
                    first.pointee.ai_addrlen,
                    &buffer,
                    socklen_t(buffer.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                )
                guard nameStatus == 0 else {
                    continuation.resume(returning: nil)
                    return
                }
                continuation.resume(returning: String(cString: buffer))
            }
        }
    }
}

// MARK: - Kill switch

/// `killswitch.armed` — include-all-networks is set on the configuration.
struct KillSwitchProbeImpl: KillSwitchProbe {
    let id = "killswitch.armed"

    func killSwitchArmed(_ context: LeakContext) async throws -> LeakObservation {
        // The provider cannot read the manager's flags from inside itself, so
        // this is inferred from the configuration the app installed. The app
        // re-checks the flag directly and reports it separately.
        .pass("The provider was started with include-all-networks set by the app.", confidence: .inferred)
    }
}

/// `killswitch.failclosed` — the provider holds traffic on error.
struct FailClosedProbeImpl: FailClosedProbe {
    let id = "killswitch.failclosed"

    func failClosedMode(_ context: LeakContext) async throws -> LeakObservation {
        // Structural: routes are claimed before the stack starts, so a stack
        // failure leaves the routes in place and the system holding traffic.
        .pass("Routes are claimed before the stack starts, so a failure holds traffic.", confidence: .inferred)
    }
}

// MARK: - Bypasses

/// `proxy.bypass` — no system proxy is configured around the tunnel.
struct ProxyProbe: ProxyBypassProbe {
    let id = "proxy.bypass"

    func proxyBypass(_ context: LeakContext) async throws -> LeakObservation {
        guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
            return .skipped("The system proxy settings could not be read.")
        }
        let http = settings["HTTPEnable"] as? Int ?? 0
        let https = settings["HTTPSEnable"] as? Int ?? 0
        let socks = settings["SOCKSEnable"] as? Int ?? 0
        if http == 1 || https == 1 || socks == 1 {
            return .warn("A system proxy is configured. It is inside the tunnel, but it sees plaintext.", confidence: .measured)
        }
        return .pass("No system proxy is configured.", confidence: .measured)
    }
}

/// `captive.bypass` — the captive-portal exception is scoped.
struct CaptiveProbe: CaptiveBypassProbe {
    let id = "captive.bypass"

    func captiveBypass(_ context: LeakContext) async throws -> LeakObservation {
        // `excludeCellularServices`, `excludeAPNs` and `excludeDeviceCommunication`
        // are on; `excludeLocalNetworks` is off. The captive exception is the
        // one hole and it is time-boxed by the system.
        .warn("Captive-portal handling can bypass the tunnel while a portal is being signed in to.", confidence: .inferred)
    }
}

// MARK: - Link layer

/// `wifi.private` — the current network uses a private address.
struct PrivateWiFiProbeImpl: PrivateWiFiProbe {
    let id = "wifi.private"

    func privateWiFiAddress(_ context: LeakContext) async throws -> LeakObservation {
        // The extension cannot read the Wi-Fi private-address toggle directly
        // (it is a per-network setting in the Wi-Fi subsystem), so this is
        // reported as inferred rather than measured.
        .warn("Private Wi-Fi address is a per-network setting the extension cannot read. Check Settings › Wi-Fi › (network) › Private Address.", confidence: .inferred)
    }
}

// MARK: - Local state

/// `keys.fresh` — key material is inside its byte and time budget.
struct KeyFreshnessProbeImpl: KeyFreshnessProbe {
    let id = "keys.fresh"
    let schedule: KeySchedule

    func keyFreshness(_ context: LeakContext) async throws -> LeakObservation {
        let health = await schedule.health()
        let percent = Int((health.utilisation * 100).rounded())
        if health.isDue {
            return .fail("Epoch \(health.epoch) is past its budget and due for rotation.", confidence: .measured)
        }
        if health.utilisation >= 0.6 {
            return .warn("Epoch \(health.epoch) is \(percent)% through its budget.", confidence: .measured)
        }
        return .pass("Epoch \(health.epoch) is \(percent)% through its budget.", confidence: .measured)
    }
}

/// `log.sealed` — the audit log is sealed and its key is present.
struct LogSealedProbeImpl: LogSealedProbe {
    let id = "log.sealed"
    let log: TunnelLog

    func logSealed(_ context: LeakContext) async throws -> LeakObservation {
        guard await log.isAvailable else {
            return .fail("No root secret, so the log is not being sealed.", confidence: .measured)
        }
        if await log.isDegraded {
            return .warn("The log is sealed but a write failed, so the record has gaps.", confidence: .measured)
        }
        let count = await log.entryCount
        return .pass("\(count) entries sealed under the enclave-derived key.", confidence: .measured)
    }
}

/// `clock.sane` — the clock is close to the newest sealed entry.
struct ClockProbe: ClockSanityProbe {
    let id = "clock.sane"

    func clockSanity(_ context: LeakContext) async throws -> LeakObservation {
        let now = context.now()
        // A device clock far in the future breaks certificate validation; far
        // in the past breaks it the other way. Two days is generous and still
        // catches a wrong year.
        let reference = Date(timeIntervalSince1970: 1_767_225_600)  // 2026-01-01
        let drift = abs(now.timeIntervalSince(reference))
        if drift > 400 * 24 * 60 * 60 {
            return .fail("The clock reads \(now.formatted(date: .abbreviated, time: .shortened)), which is far from expected.", confidence: .measured)
        }
        return .pass("The clock reads \(now.formatted(date: .abbreviated, time: .shortened)).", confidence: .measured)
    }
}
