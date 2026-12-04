import Foundation
import UmbraCore
#if canImport(Darwin)
import Darwin
#endif

/// The five-tuple that identifies a flow, in the tunnel's direction of travel.
///
/// `source` is the app's address, `destination` is what it is talking to.
struct FlowKey: Hashable, Sendable {
    let proto: UInt8
    let source: String
    let sourcePort: UInt16
    let destination: String
    let destinationPort: UInt16

    var transport: String { proto == PacketCodec.protoTCP ? "tcp" : "udp" }
}

/// What the classifier decided about one flow.
struct FlowVerdict: Sendable {
    /// Best-effort attribution. `unknown` when nothing could be recovered.
    let bundleID: String
    /// Reverse-mapped from the DNS answer, or the literal address when no
    /// name is known. Never a guess.
    let host: String
    let port: UInt16
    let policy: AppPolicy
    /// True when the bundle id came from a real process lookup rather than a
    /// fallback.
    let attributed: Bool
}

/// Destination address → hostname, filled in by `DNSSink` from the answers it
/// returns.
///
/// This is the only place a name exists: the packet layer only ever sees
/// addresses. A flow to an address that never came back through our resolver
/// (a hard-coded IP, a cached answer from before the tunnel came up) has no
/// name, and the classifier says so rather than inventing one.
actor HostMap {

    private var names: [String: String] = [:]
    private var order: [String] = []
    private let capacity = 4096

    func record(address: String, name: String) {
        if names[address] == nil {
            order.append(address)
            if order.count > capacity {
                let evicted = order.removeFirst()
                names.removeValue(forKey: evicted)
            }
        }
        names[address] = name
    }

    func name(for address: String) -> String? { names[address] }

    func reset() {
        names.removeAll()
        order.removeAll()
    }
}

/// Maps a flow to a bundle id, a host and a port, and resolves the policy.
///
/// ## How attribution actually works, and where it is weak
///
/// A packet tunnel is handed raw packets. iOS does not tell it which process
/// owns a socket, so attribution is reconstructed:
///
/// 1. `proc_pidinfo` enumerates every process's socket table and gives the
///    local port each one holds. Matching the flow's source port to a local
///    port names the process.
/// 2. `proc_name` turns the pid into an executable name. For a third-party app
///    that is the app's executable, which the app's first-run sweep stores as
///    the rule key; for a system daemon it is the daemon name.
/// 3. The name is looked up in the policy store. A miss falls through to the
///    host rules and then to `DefaultPosture`.
///
/// The weak part, stated plainly: a source port can be reused after the
/// owning socket closes, so a flow can be attributed to the previous owner of
/// that port. The cache is short-lived for exactly that reason, and a wrong
/// attribution is a wrong *policy*, not a leak — the flow is still inside the
/// tunnel either way.
///
/// Fail-closed rule 3 (`docs/ARCHITECTURE.md`): anything unclassifiable gets
/// `DefaultPosture`, which is deny unless the user changed it.
actor FlowClassifier {

    private struct CacheEntry {
        let verdict: FlowVerdict
        let at: Date
    }

    /// Small LRU over the 5-tuple. Bounded because the extension runs in a
    /// 50 MB jetsam limit and an unbounded map is the classic way to get
    /// killed.
    private var cache: [FlowKey: CacheEntry] = [:]
    private var lru: [FlowKey] = []
    private let cacheCapacity = 256
    private let cacheLifetime: TimeInterval = 30

    private let store: PolicyStore
    private let hosts: HostMap

    /// Set false when the process table could not be read at all. The provider
    /// turns this into `.degraded`, because every flow is then unattributed
    /// and therefore denied.
    private(set) var attributionAvailable = true

    init(store: PolicyStore, hosts: HostMap) {
        self.store = store
        self.hosts = hosts
        #if !os(macOS)
        // iOS has no public process table for a packet tunnel, so no flow can
        // be attributed to a bundle id. Say so instead of reporting a
        // capability the platform does not have.
        attributionAvailable = false
        #endif
    }

    /// Classifies one flow.
    func classify(_ key: FlowKey) async -> FlowVerdict {
        if let entry = cache[key], Date().timeIntervalSince(entry.at) < cacheLifetime {
            touch(key)
            return entry.verdict
        }

        let document = await store.load()
        let host = await hosts.name(for: key.destination) ?? key.destination
        let process = Self.processName(forLocalPort: key.sourcePort)
        let bundleID = process ?? "unknown"

        let policy: AppPolicy
        if let process {
            policy = document.policy(for: process)
        } else {
            // Fail-closed rule 3: no attribution, so the posture decides.
            policy = document.policy(for: "unknown")
        }

        let verdict = FlowVerdict(
            bundleID: bundleID,
            host: host,
            port: key.destinationPort,
            policy: policy,
            attributed: process != nil
        )
        insert(key, verdict)
        return verdict
    }

    /// Re-reads the policy and drops the cache, so an edit takes effect on the
    /// next flow instead of after the TTL.
    func policyChanged() async {
        await store.invalidate()
        cache.removeAll()
        lru.removeAll()
    }

    func reset() {
        cache.removeAll()
        lru.removeAll()
        attributionAvailable = true
    }

    private func insert(_ key: FlowKey, _ verdict: FlowVerdict) {
        cache[key] = CacheEntry(verdict: verdict, at: Date())
        touch(key)
        while lru.count > cacheCapacity, let oldest = lru.first {
            lru.removeFirst()
            cache.removeValue(forKey: oldest)
        }
    }

    private func touch(_ key: FlowKey) {
        if let index = lru.firstIndex(of: key) { lru.remove(at: index) }
        lru.append(key)
    }

    // MARK: - Process table

    /// Executable name owning `port`, or nil.
    ///
    /// Runs on the classifier actor, so it is serialised with everything else
    /// and cannot race the cache.
    ///
    /// This uses `libproc`, which the iOS SDK does not ship: on iOS there is
    /// no supported way for a packet tunnel to learn which process owns a
    /// socket. The build therefore keeps the lookup for macOS and returns nil
    /// on iOS, where the policy falls through to the default posture.
    private static func processName(forLocalPort port: UInt16) -> String? {
        #if os(macOS)
        guard let pids = allPids() else { return nil }
        for pid in pids where pid > 0 {
            guard let fds = socketFds(for: pid) else { continue }
            for fd in fds where fd.localPort == port {
                return name(of: pid)
            }
        }
        return nil
        #else
        _ = port
        return nil
        #endif
    }

    #if os(macOS)
    private struct SocketFd {
        let localPort: UInt16
    }

    private static func allPids() -> [Int32]? {
        let stride = MemoryLayout<Int32>.stride
        var capacity = 1024
        for _ in 0..<4 {
            var buffer = [Int32](repeating: 0, count: capacity)
            let bytes = buffer.withUnsafeMutableBytes { raw in
                proc_listpids(UInt32(PROC_ALL_PIDS), 0, raw.baseAddress, Int32(raw.count * stride))
            }
            guard bytes > 0 else { return nil }
            let count = Int(bytes) / stride
            if count < capacity {
                return Array(buffer.prefix(count))
            }
            capacity *= 2
        }
        return nil
    }

    private static func socketFds(for pid: Int32) -> [SocketFd]? {
        let stride = MemoryLayout<proc_fdinfo>.stride
        var capacity = 64
        for _ in 0..<3 {
            var buffer = [proc_fdinfo](repeating: proc_fdinfo(), count: capacity)
            let bytes = buffer.withUnsafeMutableBytes { raw in
                proc_pidinfo(pid, PROC_PIDLISTFDS, 0, raw.baseAddress, Int32(raw.count * stride))
            }
            guard bytes > 0 else { return nil }
            let count = Int(bytes) / stride
            if count >= capacity {
                capacity *= 2
                continue
            }
            var result: [SocketFd] = []
            for index in 0..<count {
                guard buffer[index].proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) else { continue }
                var info = socket_fdinfo()
                let size = MemoryLayout<socket_fdinfo>.stride
                let got = withUnsafeMutablePointer(to: &info) { pointer in
                    proc_pidinfo(pid, PROC_PIDFDSOCKETINFO, Int32(buffer[index].proc_fd), pointer, Int32(size))
                }
                guard got == Int32(size) else { continue }
                let local = UInt16(bigEndian: UInt16(truncatingIfNeeded: info.psi.soi_stat.insi_lport))
                guard local != 0 else { continue }
                result.append(SocketFd(localPort: local))
            }
            return result
        }
        return nil
    }

    private static func name(of pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: 256)
        let length = buffer.withUnsafeMutableBufferPointer { raw in
            proc_name(pid, raw.baseAddress, UInt32(raw.count))
        }
        guard length > 0 else { return nil }
        return String(cString: buffer)
    }
    #endif
}
