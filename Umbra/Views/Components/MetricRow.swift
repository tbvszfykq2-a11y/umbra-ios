import SwiftUI
import UmbraCore

/// Label on the left, monospaced value on the right, hairline underneath.
/// Used for counters and key facts so numbers always line up.
struct MetricRow: View {
    let label: String
    let value: String
    var detail: String?
    var tint: Color = Tokens.Ink.primary

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .firstTextBaseline) {
                Text(label)
                    .font(Tokens.Typography.body)
                    .foregroundStyle(Tokens.Ink.secondary)
                Spacer(minLength: 12)
                Text(value)
                    .font(Tokens.Typography.numeric(15))
                    .foregroundStyle(tint)
                    .monospacedDigit()
            }
            if let detail {
                Text(detail)
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.tertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, 9)
        .frame(minHeight: Tokens.Metric.rowMinHeight)
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(Tokens.Line.hairline)
                .frame(height: Tokens.Metric.hairline)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(label): \(value)\(detail.map { ". \($0)" } ?? "")")
    }
}
