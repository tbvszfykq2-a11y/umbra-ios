import SwiftUI
import UmbraCore

/// The only container in the app: raised ground, one hairline, no shadow.
struct HairlineCard<Content: View>: View {
    var padding: CGFloat = 16
    @ViewBuilder var content: Content

    var body: some View {
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Tokens.Ground.raised)
            .clipShape(RoundedRectangle(cornerRadius: Tokens.Metric.cardRadius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Tokens.Metric.cardRadius, style: .continuous)
                    .strokeBorder(Tokens.Line.hairline, lineWidth: Tokens.Metric.hairline)
            )
    }
}
