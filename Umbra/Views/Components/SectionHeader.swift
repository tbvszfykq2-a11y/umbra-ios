import SwiftUI
import UmbraCore

/// A section label with an optional one-line explanation. The explanation is
/// not decoration: it is where the screen states what the section means.
struct SectionHeader: View {
    let title: String
    var detail: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title.uppercased())
                .font(Tokens.Typography.caption)
                .tracking(1.2)
                .foregroundStyle(Tokens.Ink.tertiary)
            if let detail {
                Text(detail)
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isHeader)
    }
}
