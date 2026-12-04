import SwiftUI
import UmbraCore

/// Per-app policy.
///
/// The default posture sits at the top because it is the decision that governs
/// every app not on this list, and its consequence sentence is shown with it.
struct PolicyView: View {
    @Environment(AppModel.self) private var model
    @State private var query = ""

    var body: some View {
        @Bindable var model = model

        ScrollView {
            VStack(alignment: .leading, spacing: Tokens.Metric.sectionGap) {
                postureBlock
                searchBlock
                rulesBlock
            }
            .padding(.horizontal, Tokens.Metric.gutter)
            .padding(.vertical, 24)
        }
        .background(Tokens.Ground.base)
        .navigationTitle("Apps")
        .navigationBarTitleDisplayMode(.inline)
    }

    // MARK: - Posture

    private var postureBlock: some View {
        @Bindable var model = model
        return VStack(alignment: .leading, spacing: 10) {
            SectionHeader(
                title: "Default posture",
                detail: "What happens to an app you have never classified."
            )
            Picker("Default posture", selection: Binding(
                get: { model.defaultPosture },
                set: { model.setDefaultPosture($0) }
            )) {
                ForEach(DefaultPosture.allCases, id: \.self) { posture in
                    Text(posture.label).tag(posture)
                }
            }
            .pickerStyle(.segmented)
            .accessibilityLabel("Default posture for unclassified apps")
            .accessibilityValue(model.defaultPosture.label)

            Text(model.defaultPosture.detail)
                .font(Tokens.Typography.caption)
                .foregroundStyle(Tokens.Ink.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityLabel("Consequence: \(model.defaultPosture.detail)")
        }
    }

    // MARK: - Search

    private var searchBlock: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .font(Tokens.Typography.caption)
                .foregroundStyle(Tokens.Ink.tertiary)
                .accessibilityHidden(true)
            TextField("Filter by name or bundle id", text: $query)
                .font(Tokens.Typography.body)
                .foregroundStyle(Tokens.Ink.primary)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .accessibilityLabel("Filter apps")
            if !query.isEmpty {
                Button {
                    query = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(Tokens.Ink.tertiary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear filter")
            }
        }
        .padding(.horizontal, 12)
        .frame(minHeight: Tokens.Metric.rowMinHeight)
        .background(Tokens.Ground.raised)
        .clipShape(RoundedRectangle(cornerRadius: Tokens.Metric.controlRadius, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Tokens.Metric.controlRadius, style: .continuous)
                .strokeBorder(Tokens.Line.hairline, lineWidth: Tokens.Metric.hairline)
        )
    }

    // MARK: - Rules

    private var rulesBlock: some View {
        let visible = model.filteredRules(query)
        return VStack(alignment: .leading, spacing: 0) {
            SectionHeader(
                title: "Apps",
                detail: "\(model.rules.count) classified. Block is the only mode enforced by dropping the flow."
            )
            if visible.isEmpty {
                Text("No app matches “\(query)”.")
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.tertiary)
                    .padding(.top, 12)
            } else {
                ForEach(visible) { rule in
                    PolicyRow(rule: rule) { policy in
                        model.setPolicy(policy, for: rule.bundleID)
                    }
                }
            }
        }
    }
}

private struct PolicyRow: View {
    let rule: AppRule
    let onChange: (AppPolicy) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(rule.displayName)
                    .font(Tokens.Typography.body)
                    .foregroundStyle(Tokens.Ink.primary)
                if rule.isDefault {
                    Text("default")
                        .font(Tokens.Typography.mono)
                        .foregroundStyle(Tokens.Ink.tertiary)
                }
                Spacer(minLength: 8)
            }
            Text(rule.bundleID)
                .font(Tokens.Typography.mono)
                .foregroundStyle(Tokens.Ink.tertiary)
                .lineLimit(1)
                .truncationMode(.middle)

            Picker("Policy for \(rule.displayName)", selection: Binding(
                get: { rule.policy },
                set: { onChange($0) }
            )) {
                ForEach(AppPolicy.allCases, id: \.self) { policy in
                    Text(policy.label).tag(policy)
                }
            }
            .pickerStyle(.segmented)
            .accessibilityLabel("Policy for \(rule.displayName)")
            .accessibilityValue(rule.policy.label)
            .accessibilityHint(rule.policy.detail)

            Text(rule.policy.detail)
                .font(Tokens.Typography.caption)
                .foregroundStyle(Tokens.Ink.tertiary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 12)
        .frame(minHeight: Tokens.Metric.rowMinHeight)
        .overlay(alignment: .bottom) {
            Rectangle().fill(Tokens.Line.hairline).frame(height: Tokens.Metric.hairline)
        }
    }
}
