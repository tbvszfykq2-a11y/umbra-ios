import Foundation

/// Provider → app reply for `.sealLog`: the entries plus the result of walking
/// their chain. Kept together so the UI cannot show a green chain for a
/// different list of entries.
public struct AuditReply: Codable, Sendable {
    public let entries: [AuditEntry]
    public let chain: AuditLog.ChainStatus

    public init(entries: [AuditEntry], chain: AuditLog.ChainStatus) {
        self.entries = entries
        self.chain = chain
    }
}
