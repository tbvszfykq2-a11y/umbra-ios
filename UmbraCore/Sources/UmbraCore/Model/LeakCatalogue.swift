import Foundation

/// The catalogue of leak checks.
///
/// Every check states what a failure would actually cost, because "DNS leak"
/// means nothing to most people and "your ISP can see every site you visit"
/// means everything. The catalogue is static so the UI, the docs and the tests
/// all agree on the same set.
public enum LeakCatalogue {

    public static let all: [LeakCheck] = [
        LeakCheck(
            id: "tunnel.up",
            title: "Tunnel is carrying traffic",
            consequence: "Without this, nothing else on this screen means anything.",
            method: "Read the provider status and the byte counters on the virtual interface.",
            weight: 30
        ),
        LeakCheck(
            id: "route.default",
            title: "Default route is claimed",
            consequence: "If the default route escapes, apps reach the internet without passing the tunnel.",
            method: "Inspect the installed IPv4 and IPv6 default routes on the tunnel interface.",
            weight: 25
        ),
        LeakCheck(
            id: "route.ipv6",
            title: "IPv6 is claimed or disabled",
            consequence: "An unclaimed IPv6 route is the most common way a tunnel leaks in silence.",
            method: "Check for an IPv6 default route on the tunnel, or confirm IPv6 is off entirely.",
            weight: 20
        ),
        LeakCheck(
            id: "dns.claimed",
            title: "DNS is answered inside the tunnel",
            consequence: "DNS outside the tunnel tells your network every domain you visit, even over HTTPS.",
            method: "Resolve a canary name and confirm the answer came from the tunnel resolver.",
            weight: 25
        ),
        LeakCheck(
            id: "dns.encrypted",
            title: "Resolver transport is encrypted",
            consequence: "Plain DNS on port 53 is readable by anyone on the path.",
            method: "Confirm the tunnel resolver is DoH or DoT rather than UDP 53.",
            weight: 20
        ),
        LeakCheck(
            id: "dns.canary",
            title: "Canary domain resolves to the tunnel sink",
            consequence: "A canary that resolves to the real address proves the resolver is being bypassed.",
            method: "Resolve the canary name and compare against the sink address the tunnel installs.",
            weight: 20
        ),
        LeakCheck(
            id: "killswitch.armed",
            title: "Kill switch is armed",
            consequence: "Without it, a tunnel drop silently exposes every open connection.",
            method: "Read the on-demand rule and the include-all-networks flag from the configuration.",
            weight: 30
        ),
        LeakCheck(
            id: "killswitch.failclosed",
            title: "Failure mode is fail-closed",
            consequence: "A tunnel that fails open is a tunnel that is off exactly when you need it.",
            method: "Confirm the provider holds traffic on error instead of releasing routes.",
            weight: 20
        ),
        LeakCheck(
            id: "proxy.bypass",
            title: "No proxy bypass is configured",
            consequence: "A stale HTTP proxy setting sends traffic around the tunnel.",
            method: "Compare the system proxy configuration against the tunnel's own settings.",
            weight: 15
        ),
        LeakCheck(
            id: "captive.bypass",
            title: "Captive portal handling is scoped",
            consequence: "A permanent captive-portal exception is a permanent hole.",
            method: "Check whether the captive-bypass exception is enabled and whether it is time-boxed.",
            weight: 10
        ),
        LeakCheck(
            id: "wifi.private",
            title: "Private Wi-Fi address is on",
            consequence: "A fixed hardware address lets a network follow you between visits.",
            method: "Read the current network's private-address setting.",
            weight: 10
        ),
        LeakCheck(
            id: "keys.fresh",
            title: "Key material is fresh",
            consequence: "A key used past its budget is a key with more ciphertext to attack.",
            method: "Read the key schedule's utilisation and age against its policy.",
            weight: 15
        ),
        LeakCheck(
            id: "log.sealed",
            title: "Audit log is sealed",
            consequence: "An unsealed log is a plaintext record of everywhere you have been.",
            method: "Confirm the log's key is present in the Secure Enclave-backed keychain and the file is sealed.",
            weight: 15
        ),
        LeakCheck(
            id: "clock.sane",
            title: "Clock is not obviously wrong",
            consequence: "A wrong clock breaks certificate validation and key expiry.",
            method: "Compare the device clock against the newest signed log entry.",
            weight: 5
        )
    ]

    public static func check(id: String) -> LeakCheck? {
        all.first { $0.id == id }
    }

    public static var totalWeight: Int {
        all.reduce(0) { $0 + $1.weight }
    }
}

/// Turns a set of results into a score and a grade.
///
/// Weighted, and a `skipped` check is scored as half credit rather than full,
/// so a report full of checks that could not run cannot grade an A.
public enum LeakScoring {

    public static func score(_ results: [LeakCheckResult]) -> Int {
        guard !results.isEmpty else { return 0 }
        var earned = 0.0
        var possible = 0.0
        for result in results {
            let weight = Double(result.check.weight)
            possible += weight
            switch result.outcome {
            case .pass: earned += weight
            case .warn: earned += weight * 0.5
            case .fail: earned += 0
            case .skipped: earned += weight * 0.5
            }
        }
        guard possible > 0 else { return 0 }
        return Int((earned / possible * 100).rounded())
    }

    public static func grade(score: Int, results: [LeakCheckResult]) -> Grade {
        // A hard failure caps the grade no matter how good the score is: one
        // heavy failure can never grade above D, two can never grade above F.
        let hardFailures = results.filter { $0.outcome == .fail && $0.check.weight >= 20 }
        if hardFailures.count >= 2 { return .f }
        if hardFailures.count == 1 { return score >= 60 ? .d : .f }

        // A check that never ran cannot be a clean bill of health. The scorer
        // already halves a skipped check's credit, but a single light skip
        // still lands on 99 and an A, and the sweep does not know what that
        // check would have found. The honest ceiling is B.
        let ceiling: Grade = results.contains { $0.outcome == .skipped } ? .b : .a

        switch score {
        case 95...: return ceiling
        case 85..<95: return .b
        case 70..<85: return .c
        case 50..<70: return .d
        default: return .f
        }
    }

    public static func report(results: [LeakCheckResult], startedAt: Date) -> LeakReport {
        let value = score(results)
        return LeakReport(
            startedAt: startedAt,
            results: results,
            score: value,
            grade: grade(score: value, results: results)
        )
    }
}
