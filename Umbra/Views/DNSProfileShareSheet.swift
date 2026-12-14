import SwiftUI
import UmbraCore

/// Configuration profile. Two shapes, because the reason differs: the full one
/// (CA + pin) for a separate client when the tunnel cannot run, and the pin
/// alone when a tunnel that already does DNS wants it.
struct DNSProfileShare: Identifiable {
    let id = UUID()
    let title: String
    let subtitle: String
    let file: URL

    /// Profile-addressed CSS runs on macOS too, which is where the pasteboard
    /// path below is exercised first.
    static func write(_ data: Data, name: String, base: URL) -> URL? {
        guard !data.isEmpty else { return nil }
        let url = base.appendingPathComponent(name)
        return (try? data.write(to: url, options: .atomic)) != nil ? url : nil
    }
}

/// Wraps the profile sources so a view can offer both without knowing how they
/// are built. `items` are prepared lazily on tap: they are only noticed in the
/// share sheet when they are files with names (`payloadContent`), so the
/// lazily-built variants are files carrying `payloadContent` and this view
/// writes the CA payload to the clipboard before presenting, since only one
/// payload of each type can be `payloadContent`.
struct DNSProfileShareSheet: UIViewControllerRepresentable {
    let sources: [DNSProfileShare]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        let items = sources.map { $0.file }
        return UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}
