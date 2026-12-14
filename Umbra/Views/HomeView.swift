import SwiftUI
import UmbraCore

/// The hero. One state, one control, and the numbers that prove the state.
struct HomeView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL
    @State private var showTransitions = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Tokens.Metric.sectionGap) {
                stateBlock
                primaryControl
                dnsProfileBlock
                if let sentence = model.blockingSentence {
                    blockingBanner(sentence)
                }
                counters
                exitBlock
                keyHealth
                sweep
                if let fault = model.fault {
                    faultBlock(fault)
                }
                transitionsBlock
            }
            .padding(.horizontal, Tokens.Metric.gutter)
            .padding(.vertical, 24)
        }
        .background(Tokens.Ground.base)
        .navigationTitle("Umbra")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                StatePill(state: model.state)
            }
        }
        // A tap that fails must say so on the spot. The fault block below the
        // fold is not enough: the button looked dead.
        .alert(
            "Tunnel error",
            isPresented: Binding(
                get: { model.alertFault != nil },
                set: { if !$0 { model.alertFault = nil } }
            ),
            presenting: model.alertFault
        ) { _ in
            Button("OK", role: .cancel) {}
        } message: { text in
            Text(text)
        }
    }

    // MARK: - State

    private var stateBlock: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(model.state.headline)
                .font(Tokens.Typography.title)
                .foregroundStyle(stateTint)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
            Text(model.state.detail)
                .font(Tokens.Typography.body)
                .foregroundStyle(Tokens.Ink.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private var stateTint: Color {
        switch model.state {
        case .active: return Tokens.Signal.secure
        case .degraded, .starting, .interrupted, .stopping: return Tokens.Signal.caution
        case .failed: return Tokens.Signal.alarm
        case .idle, .unconfigured: return Tokens.Ink.primary
        }
    }

    // MARK: - Control

    private var primaryControl: some View {
        Button {
            Task { await model.performPrimaryAction() }
        } label: {
            HStack {
                Text(model.primaryActionLabel)
                    .font(Tokens.Typography.heading)
                Spacer()
                if model.isBusy {
                    ProgressView().tint(Tokens.Ink.inverse)
                }
            }
            .foregroundStyle(Tokens.Ink.inverse)
            .padding(.horizontal, 18)
            .frame(maxWidth: .infinity, minHeight: 54)
            .background(model.isArmed ? Tokens.Signal.secure : Tokens.Ink.primary)
            .clipShape(RoundedRectangle(cornerRadius: Tokens.Metric.controlRadius, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(model.isBusy || model.state == .starting || model.state == .stopping)
        .accessibilityLabel(model.primaryActionLabel)
        .accessibilityHint(model.state.detail)
    }

    /// Offered regardless of the tunnel's state: it is the only capability
    /// that survives a free-account signature, and it is useful on its own.
    private var dnsProfileBlock: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionHeader(
                title: "Encrypted DNS",
                detail: model.dnsProfileInstalled ? HomeDNSProfile.installedDetail : HomeDNSProfile.detail
            )
            if model.dnsProfileInstalled, let settings = HomeDNSProfile.settingsURL {
                statusRow("Profile installed", "checkmark.circle.fill", Tokens.Signal.secure)
                Link("Open VPN & Device Management", destination: settings)
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Signal.accent)
                // The flag is a note, so it can go stale if the profile was
                // deleted in Settings. One tap resets it.
                Button("Deleted it? Reset this") {
                    model.clearDNSProfile()
                    openURL(settings)
                }
                .font(Tokens.Typography.caption)
                .foregroundStyle(Tokens.Ink.tertiary)
            } else if let url = HomeDNSProfile.url {
                Link(destination: url) {
                    HStack {
                        Text(HomeDNSProfile.title)
                            .font(Tokens.Typography.heading)
                        Spacer()
                        Image(systemName: "arrow.up.right")
                            .font(Tokens.Typography.caption)
                    }
                    .foregroundStyle(Tokens.Ink.primary)
                    .padding(.horizontal, 16)
                    .frame(maxWidth: .infinity, minHeight: 48)
                    .background(Tokens.Ground.raised)
                    .clipShape(RoundedRectangle(cornerRadius: Tokens.Metric.controlRadius, style: .continuous))
                }
                .accessibilityHint("Opens the profile in Safari; approve it in Settings")
                Text(HomeDNSProfile.urlString)
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.tertiary)
            }
        }
    }

    private func statusRow(_ text: String, _ symbol: String, _ tint: Color) -> some View {
        HStack(spacing: 8) {
            Image(systemName: symbol).font(Tokens.Typography.caption).foregroundStyle(tint)
            Text(text).font(Tokens.Typography.body).foregroundStyle(Tokens.Ink.primary)
        }
        .accessibilityElement(children: .combine)
    }

    private func blockingBanner(_ sentence: String) -> some View {
        HairlineCard(padding: 14) {
            HStack(alignment: .top, spacing: 10) {
                Rectangle()
                    .fill(Tokens.Signal.alarm)
                    .frame(width: 2)
                VStack(alignment: .leading, spacing: 4) {
                    Text("Traffic held")
                        .font(Tokens.Typography.monoStrong)
                        .foregroundStyle(Tokens.Signal.alarm)
                    Text(sentence)
                        .font(Tokens.Typography.caption)
                        .foregroundStyle(Tokens.Ink.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .accessibilityElement(children: .combine)
    }

    // MARK: - Counters

    private var counters: some View {
        VStack(alignment: .leading, spacing: 0) {
            SectionHeader(title: "Throughput", detail: "Counted on the tunnel interface since it came up.")
            MetricRow(label: "In", value: ByteFormat.string(model.bytesIn))
            MetricRow(label: "Out", value: ByteFormat.string(model.bytesOut))
            MetricRow(
                label: "Kill switch",
                value: model.includeAllNetworks ? "armed" : "off",
                detail: model.includeAllNetworks
                    ? "includeAllNetworks is set: anything outside the tunnel is dropped."
                    : "Without includeAllNetworks a tunnel drop leaks until on-demand restarts it.",
                tint: model.includeAllNetworks ? Tokens.Signal.secure : Tokens.Signal.alarm
            )
            MetricRow(
                label: "On-demand",
                value: model.onDemand ? "on" : "off",
                detail: "Recovery only. It restarts the tunnel; it does not block."
            )
        }
    }

    // MARK: - Exit

    private var exitBlock: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeader(
                title: "Exit",
                detail: "Local only, or a WireGuard exit you choose. One at a time."
            )
            NavigationLink {
                ExitView()
            } label: {
                HairlineCard(padding: 14) {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(model.exitHeadline)
                                .font(Tokens.Typography.heading)
                                .foregroundStyle(exitTint)
                            Text(model.exitMode == .localOnly
                                 ? "No exit. DNS and the kill switch do the work."
                                 : (model.activeExit?.name ?? "No exit selected"))
                                .font(Tokens.Typography.caption)
                                .foregroundStyle(Tokens.Ink.secondary)
                        }
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(Tokens.Typography.caption)
                            .foregroundStyle(Tokens.Ink.tertiary)
                    }
                }
            }
            .buttonStyle(.plain)
        }
    }

    private var exitTint: Color {
        switch model.exitSnapshot.state {
        case .up: return Tokens.Signal.secure
        case .down, .unavailable: return Tokens.Signal.alarm
        case .connecting: return Tokens.Signal.caution
        case .off: return model.exitMode == .localOnly ? Tokens.Ink.primary : Tokens.Signal.caution
        }
    }

    // MARK: - Keys

    private var keyHealth: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeader(title: "Key material", detail: "Rotated on a byte and time budget, whichever comes first.")
            if let health = model.keyHealth {
                Meter(
                    fraction: health.utilisation,
                    tint: health.band == .due ? Tokens.Signal.alarm
                        : health.band == .warm ? Tokens.Signal.caution
                        : Tokens.Signal.secure,
                    label: "epoch \(health.epoch) · \(Int(health.utilisation * 100))% of budget · \(health.band.label)"
                )
            } else {
                Text("Key health unavailable — the extension is not answering.")
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.tertiary)
            }
        }
    }

    // MARK: - Sweep

    private var sweep: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeader(title: "Last sweep", detail: "A sweep names the specific hole, or says it could not look.")
            if let report = model.lastReport {
                HStack(spacing: 10) {
                    GradeChip(grade: report.grade)
                    Text("\(report.score)/100")
                        .font(Tokens.Typography.numeric(15))
                        .foregroundStyle(Tokens.Ink.secondary)
                    Spacer()
                }
                Text(report.grade.summary)
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Text("\(report.failures.count) failed · \(report.warnings.count) warned · \(report.results.count) checks")
                    .font(Tokens.Typography.mono)
                    .foregroundStyle(Tokens.Ink.tertiary)
            } else {
                Text("No sweep has run on this device yet.")
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.tertiary)
            }
        }
    }

    private func faultBlock(_ fault: String) -> some View {
        HairlineCard(padding: 14) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Last error")
                    .font(Tokens.Typography.monoStrong)
                    .foregroundStyle(Tokens.Signal.alarm)
                Text(fault)
                    .font(Tokens.Typography.mono)
                    .foregroundStyle(Tokens.Ink.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    // MARK: - Transitions

    private var transitionsBlock: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button {
                withAnimation(Tokens.Motion.reveal) { showTransitions.toggle() }
            } label: {
                HStack {
                    SectionHeader(title: "Transitions", detail: "In memory only. The sealed log is the durable record.")
                    Image(systemName: showTransitions ? "chevron.up" : "chevron.down")
                        .font(Tokens.Typography.caption)
                        .foregroundStyle(Tokens.Ink.tertiary)
                }
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Transitions, \(model.transitions.count) recorded")
            .accessibilityHint(showTransitions ? "Collapse" : "Expand")

            if showTransitions {
                if model.transitions.isEmpty {
                    Text("Nothing recorded this session.")
                        .font(Tokens.Typography.caption)
                        .foregroundStyle(Tokens.Ink.tertiary)
                } else {
                    ForEach(model.transitions.prefix(20)) { transition in
                        HStack(alignment: .firstTextBaseline, spacing: 10) {
                            Text(TimeFormat.clock(transition.at))
                                .font(Tokens.Typography.mono)
                                .foregroundStyle(Tokens.Ink.tertiary)
                            Text(transition.state.headline)
                                .font(Tokens.Typography.mono)
                                .foregroundStyle(Tokens.Ink.secondary)
                            Spacer(minLength: 8)
                            Text(transition.reason.rawValue)
                                .font(Tokens.Typography.mono)
                                .foregroundStyle(Tokens.Ink.tertiary)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
        }
    }
}

/// Byte counts, decimal units, monospaced at the call site.
enum ByteFormat {
    static func string(_ bytes: UInt64) -> String {
        let units = ["B", "kB", "MB", "GB", "TB"]
        var value = Double(bytes)
        var index = 0
        while value >= 1000, index < units.count - 1 {
            value /= 1000
            index += 1
        }
        return index == 0
            ? "\(bytes) B"
            : String(format: "%.1f %@", value, units[index])
    }
}

enum TimeFormat {
    static func clock(_ date: Date) -> String {
        date.formatted(.dateTime.hour().minute().second())
    }

    static func day(_ date: Date) -> String {
        date.formatted(.dateTime.weekday(.wide).day().month(.wide))
    }
}
