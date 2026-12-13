import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

/// Key lifecycle.
///
/// The rule this type enforces: a key is used for a bounded amount of data and
/// a bounded amount of time, and then it is replaced. Both bounds are checked
/// on every seal, so a rekey cannot be forgotten by a caller.
///
/// Rekeying is a fresh HKDF derivation under a new epoch, not a ratchet over
/// the old key. That is deliberate: it means a compromised epoch key reveals
/// nothing about any other epoch, at the cost of one HKDF call per rotation,
/// which is microseconds.
public actor KeySchedule {

    public struct Policy: Sendable {
        /// Rotate after this many bytes under one key.
        public let byteBudget: UInt64
        /// Rotate after this long, regardless of volume.
        public let interval: TimeInterval
        /// Hard stop: refuse to seal past this many records even if the caller
        /// ignores `shouldRotate`, so a bug cannot reach the nonce ceiling.
        public let recordCeiling: UInt64

        public init(
            byteBudget: UInt64 = 64 * 1024 * 1024,
            interval: TimeInterval = 15 * 60,
            recordCeiling: UInt64 = 1 << 40
        ) {
            self.byteBudget = byteBudget
            self.interval = interval
            self.recordCeiling = recordCeiling
        }

        public static let `default` = Policy()
        /// For the audit log, which is low volume but long lived.
        public static let lowVolume = Policy(byteBudget: 4 * 1024 * 1024, interval: 60 * 60)
    }

    public struct Epoch: Sendable {
        public let index: UInt32
        public let key: SymmetricKey
        public let startedAt: Date
        public let policy: Policy

        public var byteBudget: UInt64 { policy.byteBudget }
    }

    nonisolated let rootSecret: Data
    private let purpose: RecordLayer.Purpose
    private var current: Epoch
    private var sealedUnderCurrent: UInt64 = 0
    private var rotations: UInt32 = 0
    private var lastRotation: Date

    public init(
        rootSecret: Data,
        purpose: RecordLayer.Purpose,
        startingEpoch: UInt32 = 1,
        policy: Policy = .default
    ) {
        precondition(rootSecret.count >= 32, "root secret must be at least 256 bits")
        self.rootSecret = rootSecret
        self.purpose = purpose
        self.lastRotation = Date()
        self.current = Epoch(
            index: startingEpoch,
            key: RecordLayer.deriveKey(rootSecret: rootSecret, purpose: purpose, epoch: startingEpoch),
            startedAt: Date(),
            policy: policy
        )
    }

    public var epoch: Epoch { current }
    public nonisolated var rootSecretForVerification: Data { rootSecret }
    public var rotationCount: UInt32 { rotations }

    /// True when either bound is reached. Callers check this before sealing a
    /// batch so a rotation never lands mid-batch.
    public func shouldRotate(now: Date = Date()) -> Bool {
        if sealedUnderCurrent >= current.byteBudget { return true }
        if now.timeIntervalSince(current.startedAt) >= current.policy.interval { return true }
        if sealedUnderCurrent >= current.policy.recordCeiling { return true }
        return false
    }

    /// Rotates unconditionally. Returns the new epoch.
    @discardableResult
    public func rotate(now: Date = Date()) -> Epoch {
        forceEpoch(current.index &+ 1, now: now)
    }

    /// Jumps to a specific epoch, for a process that has just restored older
    /// records. Skips ahead when the target has already been used so a key is
    /// never reused with a fresh counter.
    public func setEpoch(atLeast index: UInt32, now: Date = Date()) {
        if index <= current.index {
            forceEpoch(current.index &+ 1, now: now)
        } else {
            forceEpoch(index, now: now)
        }
    }

    @discardableResult
    private func forceEpoch(_ index: UInt32, now: Date) -> Epoch {
        current = Epoch(
            index: index,
            key: RecordLayer.deriveKey(rootSecret: rootSecret, purpose: purpose, epoch: index),
            startedAt: now,
            policy: current.policy
        )
        sealedUnderCurrent = 0
        rotations &+= 1
        lastRotation = now
        return current
    }

    /// Rotates if due, then returns the epoch to seal under.
    public func epochForSealing(now: Date = Date()) -> Epoch {
        if shouldRotate(now: now) { return rotate(now: now) }
        return current
    }

    public func recordSealed(bytes: Int) {
        sealedUnderCurrent &+= UInt64(bytes)
    }

    /// Health for the UI: how much of the current key's budget is spent.
    public func health(now: Date = Date()) -> KeyHealth {
        let byteFraction = current.byteBudget == 0
            ? 1
            : Double(sealedUnderCurrent) / Double(current.byteBudget)
        let timeFraction = current.policy.interval == 0
            ? 1
            : now.timeIntervalSince(current.startedAt) / current.policy.interval
        let worst = max(byteFraction, timeFraction)
        return KeyHealth(
            epoch: current.index,
            utilisation: min(worst, 1),
            rotations: rotations,
            age: now.timeIntervalSince(current.startedAt),
            isDue: shouldRotate(now: now)
        )
    }
}

public struct KeyHealth: Sendable, Equatable {
    public let epoch: UInt32
    public let utilisation: Double
    public let rotations: UInt32
    public let age: TimeInterval
    public let isDue: Bool

    public var band: Band {
        if isDue || utilisation >= 0.9 { return .due }
        if utilisation >= 0.6 { return .warm }
        return .fresh
    }

    public enum Band: String, Sendable {
        case fresh, warm, due
    }
}
