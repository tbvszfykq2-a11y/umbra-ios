import SwiftUI
import UmbraCore

/// The sealed log.
///
/// Chain integrity is the banner at the top because a log you cannot trust is
/// worse than no log: it looks like evidence.
struct LogView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Tokens.Metric.sectionGap) {
                chainBanner
                if model.logEntries.isEmpty {
                    Text("The log is empty. Entries appear as apps reach the network through the tunnel.")
                        .font(Tokens.Typography.caption)
                        .foregroundStyle(Tokens.Ink.tertiary)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    ForEach(days, id: \.self) { day in
                        daySection(day)
                    }
                }
            }
            .padding(.horizontal, Tokens.Metric.gutter)
            .padding(.vertical, 24)
        }
        .background(Tokens.Ground.base)
        .navigationTitle("Log")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    Task { await model.refreshLog() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .foregroundStyle(Tokens.Ink.secondary)
                }
                .accessibilityLabel("Reload log")
            }
        }
        .task { await model.refreshLog() }
    }

    // MARK: - Chain

    private var chainBanner: some View {
        HairlineCard(padding: 14) {
            HStack(alignment: .top, spacing: 10) {
                Rectangle()
                    .fill(chainTint)
                    .frame(width: 2)
                VStack(alignment: .leading, spacing: 4) {
                    Text(chainTitle)
                        .font(Tokens.Typography.monoStrong)
                        .foregroundStyle(chainTint)
                    Text(chainDetail)
                        .font(Tokens.Typography.caption)
                        .foregroundStyle(Tokens.Ink.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(chainTitle). \(chainDetail)")
    }

    private var chainTitle: String {
        switch model.chainStatus {
        case .empty: return "Chain empty"
        case .intact: return "Chain intact"
        case .broken: return "Chain broken"
        }
    }

    private var chainDetail: String {
        switch model.chainStatus {
        case .empty:
            return "Nothing sealed yet. An empty log proves nothing either way."
        case .intact(let count):
            return "\(count) entries, each sealed and linked to the one before. Removing a line breaks the chain."
        case .broken(let index, let reason):
            return "Entry \(index) does not follow the one before it: \(reason). Treat everything after it as suspect."
        }
    }

    private var chainTint: Color {
        switch model.chainStatus {
        case .empty: return Tokens.Ink.tertiary
        case .intact: return Tokens.Signal.secure
        case .broken: return Tokens.Signal.alarm
        }
    }

    // MARK: - Days

    private var days: [Date] {
        let calendar = Calendar.current
        let unique = Set(model.logEntries.map { calendar.startOfDay(for: $0.at) })
        return unique.sorted(by: >)
    }

    private func daySection(_ day: Date) -> some View {
        let entries = model.logEntries
            .filter { Calendar.current.isDate($0.at, inSameDayAs: day) }
            .sorted { $0.at > $1.at }
        return VStack(alignment: .leading, spacing: 0) {
            SectionHeader(
                title: TimeFormat.day(day),
                detail: "\(entries.count) entries · \(ByteFormat.string(entries.reduce(0) { $0 + $1.bytesIn + $1.bytesOut }))"
            )
            ForEach(entries) { entry in
                LogRow(entry: entry)
            }
        }
    }
}

private struct LogRow: View {
    let entry: AuditEntry

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(entry.host)
                    .font(Tokens.Typography.mono)
                    .foregroundStyle(Tokens.Ink.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 8)
                Text(verdictLabel)
                    .font(Tokens.Typography.monoStrong)
                    .foregroundStyle(verdictTint)
            }
            HStack(spacing: 8) {
                Text(entry.bundleID)
                    .font(Tokens.Typography.mono)
                    .foregroundStyle(Tokens.Ink.tertiary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 8)
                Text("\(entry.transport)/\(String(entry.port))")
                    .font(Tokens.Typography.mono)
                    .foregroundStyle(Tokens.Ink.tertiary)
            }
            HStack(spacing: 10) {
                Text(TimeFormat.clock(entry.at))
                    .font(Tokens.Typography.mono)
                    .foregroundStyle(Tokens.Ink.tertiary)
                Text("↑ \(ByteFormat.string(entry.bytesOut))")
                    .font(Tokens.Typography.mono)
                    .foregroundStyle(Tokens.Ink.secondary)
                Text("↓ \(ByteFormat.string(entry.bytesIn))")
                    .font(Tokens.Typography.mono)
                    .foregroundStyle(Tokens.Ink.secondary)
                Spacer()
            }
        }
        .padding(.vertical, 10)
        .frame(minHeight: Tokens.Metric.rowMinHeight)
        .overlay(alignment: .bottom) {
            Rectangle().fill(Tokens.Line.hairline).frame(height: Tokens.Metric.hairline)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(
            "\(entry.host), \(entry.bundleID), \(verdictLabel), \(ByteFormat.string(entry.bytesOut)) out, \(ByteFormat.string(entry.bytesIn)) in, \(TimeFormat.clock(entry.at))"
        )
    }

    private var verdictLabel: String {
        switch entry.verdict {
        case .allowed: return "allowed"
        case .blocked: return "blocked"
        case .tunneled: return "tunneled"
        }
    }

    private var verdictTint: Color {
        switch entry.verdict {
        case .allowed: return Tokens.Ink.secondary
        case .blocked: return Tokens.Signal.alarm
        case .tunneled: return Tokens.Signal.secure
        }
    }
}
