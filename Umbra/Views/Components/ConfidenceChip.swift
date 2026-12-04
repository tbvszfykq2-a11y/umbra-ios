import SwiftUI
import UmbraCore

/// How much a result can be trusted. "not run" is deliberately as loud as a
/// failure, because a check that did not run is not a pass.
struct ConfidenceChip: View {
    let confidence: CheckConfidence

    var body: some View {
        Text(confidence.label)
            .font(Tokens.Typography.mono)
            .foregroundStyle(tint)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(tint.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(tint.opacity(0.4), lineWidth: Tokens.Metric.hairline)
            )
            .accessibilityLabel("Confidence: \(confidence.label)")
    }

    private var tint: Color {
        switch confidence {
        case .measured: return Tokens.Ink.secondary
        case .inferred: return Tokens.Signal.caution
        case .unavailable: return Tokens.Signal.alarm
        }
    }
}
