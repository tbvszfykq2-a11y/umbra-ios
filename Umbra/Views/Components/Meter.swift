import SwiftUI
import UmbraCore

/// A flat utilisation bar. No animation on the fill, no gradient.
struct Meter: View {
    let fraction: Double
    let tint: Color
    var label: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            GeometryReader { proxy in
                ZStack(alignment: .leading) {
                    Rectangle().fill(Tokens.Ground.inset)
                    Rectangle()
                        .fill(tint)
                        .frame(width: max(2, proxy.size.width * min(max(fraction, 0), 1)))
                }
            }
            .frame(height: 6)
            .clipShape(Capsule())
            .overlay(Capsule().strokeBorder(Tokens.Line.hairline, lineWidth: Tokens.Metric.hairline))
            Text(label)
                .font(Tokens.Typography.caption)
                .foregroundStyle(Tokens.Ink.tertiary)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(label)
        .accessibilityValue("\(Int((min(max(fraction, 0), 1)) * 100)) percent")
    }
}
