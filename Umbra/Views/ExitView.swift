import SwiftUI
import UmbraCore

/// Mode and exit profiles. One active path at a time; switching is a state
/// transition, not a reinstall.
struct ExitView: View {
    @Environment(AppModel.self) private var model
    @State private var showImport = false
    @State private var pending: PendingAction?

    private enum PendingAction: Identifiable {
        case switchTo(ExitProfile)
        case delete(ExitProfile)

        var id: String {
            switch self {
            case .switchTo(let profile): return "switch-\(profile.id)"
            case .delete(let profile): return "delete-\(profile.id)"
            }
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Tokens.Metric.sectionGap) {
                modeSection
                statusSection
                profilesSection
                addSection
                if let fault = model.fault {
                    Text(fault)
                        .font(Tokens.Typography.caption)
                        .foregroundStyle(Tokens.Signal.alarm)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.horizontal, Tokens.Metric.gutter)
            .padding(.vertical, 24)
        }
        .background(Tokens.Ground.base)
        .navigationTitle("Exit")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $showImport) {
            ExitImportView()
        }
        .confirmationDialog(
            pendingTitle,
            isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }),
            presenting: pending
        ) { action in
            switch action {
            case .switchTo(let profile):
                Button("Switch to \(profile.name)") {
                    Task { await model.switchToExit(profile.id) }
                    pending = nil
                }
            case .delete(let profile):
                Button("Delete \(profile.name)", role: .destructive) {
                    Task { await model.deleteExit(profile.id) }
                    pending = nil
                }
            }
            Button("Cancel", role: .cancel) { pending = nil }
        } message: { action in
            switch action {
            case .switchTo(let profile):
                Text("Traffic is dropped while the tunnel tears down and rekeys to \(profile.endpoint). Nothing leaves unencapsulated.")
            case .delete(let profile):
                Text("This removes \(profile.name) and wipes its private key from the keychain. It cannot be undone.")
            }
        }
    }

    private var pendingTitle: String {
        switch pending {
        case .switchTo: return "Switch exit?"
        case .delete: return "Delete exit?"
        case .none: return ""
        }
    }

    // MARK: - Mode

    private var modeSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionHeader(
                title: "Mode",
                detail: "Exactly one path is active. Switching does not restart the tunnel."
            )
            HStack(spacing: 10) {
                ForEach(TunnelMode.allCases, id: \.self) { mode in
                    modeButton(mode)
                }
            }
        }
    }

    private func modeButton(_ mode: TunnelMode) -> some View {
        let selected = model.exitMode == mode
        return Button {
            Task { await model.setExitMode(mode) }
        } label: {
            VStack(alignment: .leading, spacing: 6) {
                Text(mode.label)
                    .font(Tokens.Typography.heading)
                    .foregroundStyle(Tokens.Ink.primary)
                Text(mode.detail)
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .multilineTextAlignment(.leading)
            }
            .padding(14)
            .frame(maxWidth: .infinity, minHeight: 96, alignment: .topLeading)
            .background(selected ? Tokens.Ground.overlay : Tokens.Ground.raised)
            .clipShape(RoundedRectangle(cornerRadius: Tokens.Metric.cardRadius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Tokens.Metric.cardRadius, style: .continuous)
                    .strokeBorder(selected ? Tokens.Line.focus : Tokens.Line.hairline,
                                  lineWidth: selected ? 1.5 : Tokens.Metric.hairline)
            )
        }
        .buttonStyle(.plain)
        .disabled(model.isSwitchingExit)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    // MARK: - Status

    private var statusSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionHeader(title: "Live", detail: "Reported by the extension, not inferred here.")
            HairlineCard {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text(model.exitHeadline)
                            .font(Tokens.Typography.heading)
                            .foregroundStyle(statusTint)
                        Spacer()
                        if model.isSwitchingExit { ProgressView().tint(Tokens.Ink.secondary) }
                    }
                    if let profile = model.activeExit {
                        row("Exit", profile.name)
                        row("Endpoint", profile.endpoint, mono: true)
                    }
                    row("Mode", model.exitMode.label)
                    row("Handshake", model.exitSnapshot.handshakeAge >= 0
                        ? "\(model.exitSnapshot.handshakeAge)s ago" : "none")
                    row("Failures", "\(model.exitSnapshot.consecutiveFailures)")
                    if let error = model.exitSnapshot.lastError {
                        Text(error)
                            .font(Tokens.Typography.caption)
                            .foregroundStyle(Tokens.Signal.alarm)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            if model.exitMode == .remoteExit && model.activeExit == nil {
                Text("No exit is selected. The tunnel is up and every off-device packet is being dropped.")
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Signal.caution)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var statusTint: Color {
        switch model.exitSnapshot.state {
        case .up: return Tokens.Signal.secure
        case .connecting: return Tokens.Signal.caution
        case .down, .unavailable: return Tokens.Signal.alarm
        case .off: return model.exitMode == .localOnly ? Tokens.Ink.primary : Tokens.Signal.caution
        }
    }

    private func row(_ label: String, _ value: String, mono: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label)
                .font(Tokens.Typography.caption)
                .foregroundStyle(Tokens.Ink.tertiary)
            Spacer(minLength: 12)
            Text(value)
                .font(mono ? Tokens.Typography.mono : Tokens.Typography.body)
                .foregroundStyle(Tokens.Ink.secondary)
                .multilineTextAlignment(.trailing)
        }
    }

    // MARK: - Profiles

    private var profilesSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionHeader(
                title: "Exits",
                detail: "Keys live in the keychain. Profiles never contain a private key."
            )
            if model.exitDocument.profiles.isEmpty {
                HairlineCard {
                    Text("No exits yet. Run `make exit-key` on your server, then paste its import payload.")
                        .font(Tokens.Typography.body)
                        .foregroundStyle(Tokens.Ink.secondary)
                }
            } else {
                ForEach(model.exitDocument.profiles) { profile in
                    profileRow(profile)
                }
            }
        }
    }

    private func profileRow(_ profile: ExitProfile) -> some View {
        let active = model.activeExit?.id == profile.id
        return HairlineCard(padding: 14) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(profile.name)
                        .font(Tokens.Typography.heading)
                        .foregroundStyle(Tokens.Ink.primary)
                    if active {
                        Text("ACTIVE")
                            .font(Tokens.Typography.caption)
                            .tracking(1.1)
                            .foregroundStyle(Tokens.Signal.secure)
                    }
                    Spacer()
                    Text(profile.endpoint)
                        .font(Tokens.Typography.mono)
                        .foregroundStyle(Tokens.Ink.tertiary)
                }
                HStack(spacing: 18) {
                    Button("Use") { pending = .switchTo(profile) }
                        .font(Tokens.Typography.caption)
                        .foregroundStyle(Tokens.Signal.accent)
                    if model.exitMode == .remoteExit && !active {
                        Button("Set default") {
                            Task { await model.setDefaultExit(profile.id) }
                        }
                        .font(Tokens.Typography.caption)
                        .foregroundStyle(Tokens.Ink.secondary)
                    }
                    Spacer()
                    Button("Delete") { pending = .delete(profile) }
                        .font(Tokens.Typography.caption)
                        .foregroundStyle(Tokens.Signal.alarm)
                    // The borrowed-tunnel path: hand the exit to a client that
                    // carries the entitlement, alongside this app.
                    if let conf = model.wireGuardConfigFile(for: profile) {
                        ShareLink(item: conf, preview: SharePreview("\(profile.name).conf")) {
                            Text("Export")
                                .font(Tokens.Typography.caption)
                                .foregroundStyle(Tokens.Ink.secondary)
                        }
                    }
                }
                Text("\(profile.allowedIPs.joined(separator: ", ")) · keepalive \(profile.persistentKeepalive)s · MTU \(profile.mtu)")
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.tertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    // MARK: - Add

    private var addSection: some View {
        Button {
            showImport = true
        } label: {
            HStack {
                Text("Add exit")
                    .font(Tokens.Typography.heading)
                Spacer()
                Image(systemName: "plus")
            }
            .foregroundStyle(Tokens.Ink.primary)
            .padding(.horizontal, 16)
            .frame(maxWidth: .infinity, minHeight: 50)
            .background(Tokens.Ground.raised)
            .clipShape(RoundedRectangle(cornerRadius: Tokens.Metric.controlRadius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Tokens.Metric.controlRadius, style: .continuous)
                    .strokeBorder(Tokens.Line.hairline, lineWidth: Tokens.Metric.hairline)
            )
        }
        .buttonStyle(.plain)
    }
}

/// Paste-only import. QR is a later phase; the payload shape is the same.
private struct ExitImportView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var error: String?
    @State private var busy = false

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                Text("Paste the import payload printed by `make exit-key` (the block that contains the private key). The key is moved to the keychain and is not written to the App Group.")
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                TextEditor(text: $text)
                    .font(.system(.footnote, design: .monospaced))
                    .scrollContentBackground(.hidden)
                    .padding(10)
                    .background(Tokens.Ground.raised)
                    .clipShape(RoundedRectangle(cornerRadius: Tokens.Metric.cardRadius, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: Tokens.Metric.cardRadius, style: .continuous)
                            .strokeBorder(Tokens.Line.hairline, lineWidth: Tokens.Metric.hairline)
                    )
                    .frame(minHeight: 220)

                if let error {
                    Text(error)
                        .font(Tokens.Typography.caption)
                        .foregroundStyle(Tokens.Signal.alarm)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Button {
                    Task {
                        busy = true
                        if let message = await model.importExit(text) {
                            error = message
                        } else {
                            dismiss()
                        }
                        busy = false
                    }
                } label: {
                    HStack {
                        Text("Add")
                            .font(Tokens.Typography.heading)
                        Spacer()
                        if busy { ProgressView().tint(Tokens.Ink.inverse) }
                    }
                    .foregroundStyle(Tokens.Ink.inverse)
                    .padding(.horizontal, 18)
                    .frame(maxWidth: .infinity, minHeight: 50)
                    .background(Tokens.Ink.primary)
                    .clipShape(RoundedRectangle(cornerRadius: Tokens.Metric.controlRadius, style: .continuous))
                }
                .buttonStyle(.plain)
                .disabled(busy || text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                Spacer(minLength: 0)
            }
            .padding(Tokens.Metric.gutter)
            .background(Tokens.Ground.base)
            .navigationTitle("Add exit")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Cancel") { dismiss() }
                        .foregroundStyle(Tokens.Ink.secondary)
                }
            }
        }
        .preferredColorScheme(.dark)
    }
}
