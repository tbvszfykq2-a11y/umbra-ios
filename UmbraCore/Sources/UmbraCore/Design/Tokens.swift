#if canImport(SwiftUI)
import SwiftUI

/// Design tokens for Umbra.
///
/// The visual language is an instrument panel, not a consumer VPN app:
/// near-black ground, hairline borders, monospaced numerals, one signal
/// colour that only appears when something is actually true. Nothing is
/// decorative. Every colour here has a meaning that is also stated in words
/// somewhere on screen, because colour alone is not an accessible signal.
public enum Tokens {

    // MARK: - Ground

    public enum Ground {
        public static let base = Color(hex: 0x07080A)
        public static let raised = Color(hex: 0x0E1014)
        public static let overlay = Color(hex: 0x14171D)
        public static let inset = Color(hex: 0x1A1E26)
    }

    // MARK: - Line

    public enum Line {
        public static let hairline = Color(hex: 0x23272F)
        public static let strong = Color(hex: 0x343A45)
        public static let focus = Color(hex: 0x5EEAD4)
    }

    // MARK: - Ink

    public enum Ink {
        public static let primary = Color(hex: 0xF2F4F8)
        public static let secondary = Color(hex: 0xA8AFBD)
        public static let tertiary = Color(hex: 0x6E7686)
        public static let inverse = Color(hex: 0x07080A)
    }

    // MARK: - Signal
    //
    // Reserved. A signal colour means a state, never emphasis.

    public enum Signal {
        /// Tunnel up, checks passing, key material fresh.
        public static let secure = Color(hex: 0x4ADE80)
        /// Degraded: tunnel up but something is stale, partial or unverified.
        public static let caution = Color(hex: 0xFBBF24)
        /// Down, leaking, or failed.
        public static let alarm = Color(hex: 0xF87171)
        /// Neutral accent used for selection and focus only.
        public static let accent = Color(hex: 0x5EEAD4)
    }

    // MARK: - Typography
    //
    // Not `Type`: a nested member with that name collides with the
    // `Foo.Type` metatype expression.

    public enum Typography {
        /// Display numerals: tunnel uptime, byte counters, key counters.
        public static func numeric(_ size: CGFloat) -> Font {
            .system(size: size, weight: .medium, design: .monospaced)
        }
        public static let title = Font.system(size: 28, weight: .semibold, design: .default)
        public static let heading = Font.system(size: 17, weight: .semibold, design: .default)
        public static let body = Font.system(size: 15, weight: .regular, design: .default)
        public static let caption = Font.system(size: 12, weight: .regular, design: .default)
        /// Fingerprints, key IDs, hex, log lines.
        public static let mono = Font.system(size: 12, weight: .regular, design: .monospaced)
        public static let monoStrong = Font.system(size: 12, weight: .medium, design: .monospaced)
    }

    // MARK: - Metrics

    public enum Metric {
        public static let gutter: CGFloat = 20
        public static let cardRadius: CGFloat = 14
        public static let controlRadius: CGFloat = 10
        public static let hairline: CGFloat = 1
        public static let rowMinHeight: CGFloat = 44
        public static let sectionGap: CGFloat = 28
    }

    // MARK: - Motion

    public enum Motion {
        /// State changes only. Nothing idles, nothing bounces.
        public static let stateChange = Animation.easeOut(duration: 0.22)
        public static let reveal = Animation.easeOut(duration: 0.35)
    }
}

public extension Color {
    /// Builds a colour from a 24-bit literal so tokens stay readable as hex.
    init(hex: UInt32) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xFF) / 255.0,
            green: Double((hex >> 8) & 0xFF) / 255.0,
            blue: Double(hex & 0xFF) / 255.0,
            opacity: 1.0
        )
    }
}
#endif
