import SwiftUI
import UmbraCore

/// The sweep.
///
/// Ordering is the point: failures first, then warnings, then passes, then the
/// checks that could not run. A report that buries a failure under fourteen
/// passes is a report nobody reads.
struct LeakView: View {
    @Environment(AppModel.self) private var model
    @State private var expanded: Set<String> = []

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Tokens.Metric.sectionGap) {
                runBlock
                if let report = model.lastReport {
                    summary(report)
                    results(report)
                } else {
                    emptyBlock
                }
            }
            .padding(.horizontal, Tokens.Metric.gutter)
            .padding(.vertical, 24)
        }
        .background(Tokens.Ground.base)
        .navigationTitle("Sweep")
        .navigationBarTitleDisplayMode(.inline)
    }

    // MARK: - Run

    private var runBlock: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeader(
                title: "Leak sweep",
                detail: "Runs on this device against the live tunnel. Nothing is sent anywhere."
            )
            Button {
                Task { await model.runSweep() }
            } label: {
                HStack {
                    Text(model.isSweeping ? "Sweeping…" : "Run sweep")
                        .font(Tokens.Typography.heading)
                    Spacer()
                    if model.isSweeping {
                        ProgressView().tint(Tokens.Ink.inverse)
                    }
                }
                .foregroundStyle(Tokens.Ink.inverse)
                .padding(.horizontal, 18)
                .frame(maxWidth: .infinity, minHeight: 54)
                .background(Tokens.Ink.primary)
                .clipShape(RoundedRectangle(cornerRadius: Tokens.Metric.controlRadius, style: .continuous))
            }
            .buttonStyle(.plain)
            .disabled(model.isSweeping)
            .accessibilityLabel(model.isSweeping ? "Sweeping" : "Run leak sweep")
            .accessibilityHint("Checks \(LeakCatalogue.all.count) conditions on this device")

            if let fault = model.fault {
                Text(fault)
                    .font(Tokens.Typography.mono)
                    .foregroundStyle(Tokens.Signal.alarm)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var emptyBlock: some View {
        Text("No sweep has run yet. Until one has, nothing on the Home screen about leaks is measured.")
            .font(Tokens.Typography.caption)
            .foregroundStyle(Tokens.Ink.tertiary)
            .fixedSize(horizontal: false, vertical: true)
    }

    // MARK: - Summary

    private func summary(_ report: LeakReport) -> some View {
        HairlineCard {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    Text(report.grade.label)
                        .font(Tokens.Typography.numeric(44))
                        .foregroundStyle(gradeTint(report.grade))
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(report.score)/100")
                            .font(Tokens.Typography.numeric(15))
                            .foregroundStyle(Tokens.Ink.secondary)
                        Text(report.finishedAt.formatted(.dateTime.hour().minute()))
                            .font(Tokens.Typography.mono)
                            .foregroundStyle(Tokens.Ink.tertiary)
                    }
                    Spacer()
                }
                Text(report.grade.summary)
                    .font(Tokens.Typography.body)
                    .foregroundStyle(Tokens.Ink.primary)
                    .fixedSize(horizontal: false, vertical: true)
                Text("\(report.failures.count) failed · \(report.warnings.count) warned · \(report.results.count) checks")
                    .font(Tokens.Typography.mono)
                    .foregroundStyle(Tokens.Ink.tertiary)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Grade \(report.grade.label), score \(report.score) of 100. \(report.grade.summary)")
    }

    private func gradeTint(_ grade: Grade) -> Color {
        switch grade {
        case .a: return Tokens.Signal.secure
        case .b, .c: return Tokens.Signal.caution
        case .d, .f: return Tokens.Signal.alarm
        }
    }

    // MARK: - Results

    private func results(_ report: LeakReport) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            SectionHeader(title: "Results", detail: "Failures first. Tap a row for the method used.")
            ForEach(sorted(report.results)) { result in
                ResultRow(
                    result: result,
                    isExpanded: expanded.contains(result.id),
                    toggle: {
                        withAnimation(Tokens.Motion.reveal) {
                            if expanded.contains(result.id) {
                                expanded.remove(result.id)
                            } else {
                                expanded.insert(result.id)
                            }
                        }
                    }
                )
            }
        }
    }

    private func sorted(_ results: [LeakCheckResult]) -> [LeakCheckResult] {
        let rank: [CheckOutcome: Int] = [.fail: 0, .warn: 1, .pass: 2, .skipped: 3]
        return results.sorted {
            let left = rank[$0.outcome] ?? 4
            let right = rank[$1.outcome] ?? 4
            if left != right { return left < right }
            return $0.check.weight > $1.check.weight
        }
    }
}

private struct ResultRow: View {
    let result: LeakCheckResult
    let isExpanded: Bool
    let toggle: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button(action: toggle) {
                HStack(alignment: .top, spacing: 10) {
                    Rectangle()
                        .fill(outcomeTint)
                        .frame(width: 2)
                        .frame(maxHeight: .infinity)
                    VStack(alignment: .leading, spacing: 6) {
                        Text(result.check.title)
                            .font(Tokens.Typography.body)
                            .foregroundStyle(Tokens.Ink.primary)
                            .multilineTextAlignment(.leading)
                            .fixedSize(horizontal: false, vertical: true)
                        HStack(spacing: 6) {
                            outcomeChip
                            ConfidenceChip(confidence: result.confidence)
                            Spacer(minLength: 4)
                            Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                                .font(Tokens.Typography.caption)
                                .foregroundStyle(Tokens.Ink.tertiary)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("\(result.check.title). Outcome \(result.outcome.label). Confidence \(result.confidence.label)")
            .accessibilityHint(isExpanded ? "Collapse detail" : "Show consequence and method")

            if isExpanded {
                VStack(alignment: .leading, spacing: 8) {
                    Text(result.check.consequence)
                        .font(Tokens.Typography.caption)
                        .foregroundStyle(Tokens.Ink.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Text("method")
                        .font(Tokens.Typography.caption)
                        .foregroundStyle(Tokens.Ink.tertiary)
                    Text(result.check.method)
                        .font(Tokens.Typography.mono)
                        .foregroundStyle(Tokens.Ink.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Text("observed: \(result.observed)")
                        .font(Tokens.Typography.mono)
                        .foregroundStyle(Tokens.Ink.tertiary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.leading, 12)
            }
        }
        .padding(.vertical, 12)
        .frame(minHeight: Tokens.Metric.rowMinHeight)
        .overlay(alignment: .bottom) {
            Rectangle().fill(Tokens.Line.hairline).frame(height: Tokens.Metric.hairline)
        }
    }

    private var outcomeChip: some View {
        Text(result.outcome.label)
            .font(Tokens.Typography.monoStrong)
            .foregroundStyle(outcomeTint)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(outcomeTint.opacity(0.10))
            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(outcomeTint.opacity(0.45), lineWidth: Tokens.Metric.hairline)
            )
            .accessibilityHidden(true)
    }

    private var outcomeTint: Color {
        switch result.outcome {
        case .pass: return Tokens.Signal.secure
        case .warn: return Tokens.Signal.caution
        case .fail: return Tokens.Signal.alarm
        case .skipped: return Tokens.Ink.tertiary
        }
    }
}
