import SwiftUI
import UmbraCore

/// State as a word in a bordered pill. The colour is a second signal; the word
/// is the first, so the pill still reads in greyscale.
struct StatePill: View {
    let state: TunnelState

    var body: some View {
        Text(state.headline)
            .font(Tokens.Typography.monoStrong)
            .foregroundStyle(tint)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(tint.opacity(0.10))
            .clipShape(Capsule())
            .overlay(Capsule().strokeBorder(tint.opacity(0.45), lineWidth: Tokens.Metric.hairline))
            .accessibilityLabel("Tunnel state: \(state.headline)")
    }

    private var tint: Color {
        switch state {
        case .active: return Tokens.Signal.secure
        case .degraded, .starting, .interrupted, .stopping: return Tokens.Signal.caution
        case .failed: return Tokens.Signal.alarm
        case .idle, .unconfigured: return Tokens.Ink.secondary
        }
    }
}
