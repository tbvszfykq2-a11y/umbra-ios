import SwiftUI
import UmbraCore

/// A sweep grade. Always rendered with the word "grade" so a bare letter is
/// never mistaken for something else.
struct GradeChip: View {
    let grade: Grade
    var compact = false

    var body: some View {
        HStack(spacing: 6) {
            Text("grade")
                .font(Tokens.Typography.caption)
                .foregroundStyle(Tokens.Ink.tertiary)
            Text(grade.label)
                .font(Tokens.Typography.numeric(compact ? 13 : 15))
                .foregroundStyle(tint)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(Tokens.Ground.inset)
        .clipShape(RoundedRectangle(cornerRadius: Tokens.Metric.controlRadius, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Tokens.Metric.controlRadius, style: .continuous)
                .strokeBorder(tint.opacity(0.5), lineWidth: Tokens.Metric.hairline)
        )
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Last sweep grade \(grade.label). \(grade.summary)")
    }

    private var tint: Color {
        switch grade {
        case .a: return Tokens.Signal.secure
        case .b, .c: return Tokens.Signal.caution
        case .d, .f: return Tokens.Signal.alarm
        }
    }
}
