import SwiftUI
import UmbraCore

/// Key material.
///
/// The fingerprint is here so the user can compare it against the extension's
/// own record by eye. It is grouped hex, monospaced, and selectable.
struct KeysView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Tokens.Metric.sectionGap) {
                epochBlock
                utilisationBlock
                fingerprintBlock
                rotateBlock
            }
            .padding(.horizontal, Tokens.Metric.gutter)
            .padding(.vertical, 24)
        }
        .background(Tokens.Ground.base)
        .navigationTitle("Keys")
        .navigationBarTitleDisplayMode(.inline)
    }

    private var epochBlock: some View {
        VStack(alignment: .leading, spacing: 0) {
            SectionHeader(
                title: "Epoch",
                detail: "A rekey is a fresh derivation under a new epoch, not a ratchet over the old key."
            )
            if let health = model.keyHealth {
                MetricRow(label: "Current epoch", value: String(health.epoch))
                MetricRow(label: "Rotations", value: String(health.rotations))
                MetricRow(
                    label: "Age",
                    value: duration(health.age),
                    detail: "Rotates on a byte budget or a time budget, whichever is reached first."
                )
            } else {
                Text("Key health unavailable — the extension is not answering.")
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.tertiary)
                    .padding(.top, 10)
            }
        }
    }

    private var utilisationBlock: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeader(title: "Utilisation", detail: "Share of the current key's budget already spent.")
            if let health = model.keyHealth {
                Meter(
                    fraction: health.utilisation,
                    tint: health.band == .due ? Tokens.Signal.alarm
                        : health.band == .warm ? Tokens.Signal.caution
                        : Tokens.Signal.secure,
                    label: "\(Int(health.utilisation * 100))% · \(health.band.label)"
                )
                Text(health.isDue
                     ? "Rotation is due. The next seal will rotate before it writes."
                     : "Within budget. Nothing to do.")
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(health.isDue ? Tokens.Signal.alarm : Tokens.Ink.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("No reading available.")
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.tertiary)
            }
        }
    }

    private var fingerprintBlock: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionHeader(
                title: "Root fingerprint",
                detail: "96 bits of SHA-256 over the root secret. Compare it by eye if you ever need to."
            )
            if let fingerprint = model.fingerprint {
                Text(fingerprint)
                    .font(Tokens.Typography.mono)
                    .foregroundStyle(Tokens.Ink.primary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityLabel("Root fingerprint \(fingerprint)")
            } else {
                Text("No root key yet. It is created on first use.")
                    .font(Tokens.Typography.caption)
                    .foregroundStyle(Tokens.Ink.tertiary)
            }
            Text(Keychain.secureEnclaveAvailable
                 ? "Held in the Secure Enclave. The private half never leaves it."
                 : "No Secure Enclave on this device: the key is a software key in the keychain.")
                .font(Tokens.Typography.caption)
                .foregroundStyle(Tokens.Ink.tertiary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var rotateBlock: some View {
        VStack(alignment: .leading, spacing: 10) {
            Button {
                Task { await model.rotateKey() }
            } label: {
                HStack {
                    Text(model.isRotating ? "Rotating…" : "Rotate now")
                        .font(Tokens.Typography.heading)
                    Spacer()
                    if model.isRotating {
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
            .disabled(model.isRotating)
            .accessibilityLabel("Rotate key now")
            .accessibilityHint("Starts a new epoch immediately")

            Text("Rotating does not re-seal anything already written. Old epochs stay readable, which is why the log survives a rotation.")
                .font(Tokens.Typography.caption)
                .foregroundStyle(Tokens.Ink.tertiary)
                .fixedSize(horizontal: false, vertical: true)

            if let fault = model.fault {
                Text(fault)
                    .font(Tokens.Typography.mono)
                    .foregroundStyle(Tokens.Signal.alarm)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func duration(_ seconds: TimeInterval) -> String {
        let total = Int(seconds)
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        if hours > 0 { return "\(hours)h \(minutes)m" }
        return "\(minutes)m \(total % 60)s"
    }
}
