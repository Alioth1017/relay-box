import SwiftUI
import Combine
import UIKit

public enum AppThemeMode: String, CaseIterable, Identifiable, Codable, Sendable {
    case system
    case light
    case dark
    case trueBlack

    public var id: String { rawValue }

    public var localizationKey: String {
        switch self {
        case .system: return "theme_system"
        case .light: return "theme_light"
        case .dark: return "theme_dark"
        case .trueBlack: return "theme_true_black"
        }
    }

    public var preferredColorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark, .trueBlack: return .dark
        }
    }

    public var userInterfaceStyle: UIUserInterfaceStyle {
        switch self {
        case .system: return .unspecified
        case .light: return .light
        case .dark, .trueBlack: return .dark
        }
    }

    public var isTrueBlack: Bool {
        self == .trueBlack
    }

    public var icon: String {
        switch self {
        case .system: return "circle.lefthalf.filled"
        case .light: return "sun.max.fill"
        case .dark: return "moon.fill"
        case .trueBlack: return "moon.stars.fill"
        }
    }
}

public final class ThemeManager: ObservableObject, @unchecked Sendable {
    public static let shared = ThemeManager(syncsWindowAppearance: true)
    private static let storageKey = "app_theme_mode"

    private let defaults: UserDefaults
    private let syncsWindowAppearance: Bool

    @Published public var mode: AppThemeMode {
        didSet {
            defaults.set(mode.rawValue, forKey: Self.storageKey)
            if syncsWindowAppearance {
                applyWindowAppearance()
            }
        }
    }

    public init(
        defaults: UserDefaults = AppGroupStorage.groupDefaults ?? .standard,
        syncsWindowAppearance: Bool = false
    ) {
        self.defaults = defaults
        self.syncsWindowAppearance = syncsWindowAppearance
        if let raw = defaults.string(forKey: Self.storageKey),
           let saved = AppThemeMode(rawValue: raw) {
            self.mode = saved
        } else {
            self.mode = .system
        }
    }

    public var preferredColorScheme: ColorScheme? {
        mode.preferredColorScheme
    }

    public var isTrueBlack: Bool {
        mode.isTrueBlack
    }

    public func resolvedColorScheme(for systemScheme: ColorScheme) -> ColorScheme {
        switch mode {
        case .system: return systemScheme
        case .light: return .light
        case .dark, .trueBlack: return .dark
        }
    }

    public func applyWindowAppearance() {
        let currentMode = mode
        if Thread.isMainThread {
            MainActor.assumeIsolated {
                Self.applyAppearance(for: currentMode)
            }
        } else {
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    Self.applyAppearance(for: currentMode)
                }
            }
        }
    }

    @MainActor
    private static func applyAppearance(for mode: AppThemeMode) {
        let isTrueBlack = mode.isTrueBlack

        let tabBarAppearance = UITabBarAppearance()
        tabBarAppearance.configureWithOpaqueBackground()
        tabBarAppearance.backgroundColor = UIColor { traits in
            if traits.userInterfaceStyle == .dark {
                return isTrueBlack
                    ? UIColor(red: 0, green: 0, blue: 0, alpha: 1)
                    : UIColor(red: 0x0F/255, green: 0x12/255, blue: 0x1D/255, alpha: 1)
            }
            return UIColor(red: 1, green: 1, blue: 1, alpha: 1)
        }
        tabBarAppearance.shadowColor = UIColor { traits in
            if traits.userInterfaceStyle == .dark {
                return UIColor.white.withAlphaComponent(isTrueBlack ? 0.14 : 0.08)
            }
            return UIColor(red: 0x0F/255, green: 0x17/255, blue: 0x2A/255, alpha: 0.10)
        }

        let unselectedColor = UIColor { traits in
            if traits.userInterfaceStyle == .dark {
                return UIColor(red: 0x94/255, green: 0xA3/255, blue: 0xB8/255, alpha: 1)
            }
            return UIColor(red: 0x47/255, green: 0x55/255, blue: 0x69/255, alpha: 1)
        }
        let selectedColor = UIColor { traits in
            if traits.userInterfaceStyle == .dark {
                return UIColor(red: 0x81/255, green: 0x8C/255, blue: 0xF8/255, alpha: 1)
            }
            return UIColor(red: 0x43/255, green: 0x53/255, blue: 0xE8/255, alpha: 1)
        }

        for itemAppearance in [
            tabBarAppearance.stackedLayoutAppearance,
            tabBarAppearance.inlineLayoutAppearance,
            tabBarAppearance.compactInlineLayoutAppearance
        ] {
            itemAppearance.normal.iconColor = unselectedColor
            itemAppearance.normal.titleTextAttributes = [.foregroundColor: unselectedColor]
            itemAppearance.selected.iconColor = selectedColor
            itemAppearance.selected.titleTextAttributes = [.foregroundColor: selectedColor]
        }

        UITabBar.appearance().standardAppearance = tabBarAppearance
        UITabBar.appearance().scrollEdgeAppearance = tabBarAppearance

        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        for scene in scenes {
            for window in scene.windows {
                window.overrideUserInterfaceStyle = mode.userInterfaceStyle
                if let root = window.rootViewController {
                    applyOverrideStyle(mode.userInterfaceStyle, to: root)
                }
                updateTabBars(in: window, appearance: tabBarAppearance, tintColor: selectedColor)
            }
        }
    }

    @MainActor
    private static func applyOverrideStyle(_ style: UIUserInterfaceStyle, to viewController: UIViewController) {
        viewController.overrideUserInterfaceStyle = style
        var current = viewController.presentedViewController
        while let presented = current {
            presented.overrideUserInterfaceStyle = style
            for child in presented.children {
                child.overrideUserInterfaceStyle = style
            }
            current = presented.presentedViewController
        }
    }

    @MainActor
    private static func updateTabBars(
        in view: UIView,
        appearance: UITabBarAppearance,
        tintColor: UIColor
    ) {
        if let tabBar = view as? UITabBar {
            tabBar.standardAppearance = appearance
            tabBar.scrollEdgeAppearance = appearance
            tabBar.tintColor = tintColor
            tabBar.setNeedsLayout()
            tabBar.layoutIfNeeded()
            return
        }
        for subview in view.subviews {
            updateTabBars(in: subview, appearance: appearance, tintColor: tintColor)
        }
    }
}

public enum HiddifyPalette {
    // MARK: - Private Color Helpers
    private static func hex(_ value: Int, opacity: Double = 1.0) -> Color {
        let r = Double((value >> 16) & 0xFF) / 255.0
        let g = Double((value >> 8) & 0xFF) / 255.0
        let b = Double(value & 0xFF) / 255.0
        return Color(red: r, green: g, blue: b).opacity(opacity)
    }

    private static func uiHex(_ value: Int, alpha: CGFloat = 1.0) -> UIColor {
        let r = CGFloat((value >> 16) & 0xFF) / 255.0
        let g = CGFloat((value >> 8) & 0xFF) / 255.0
        let b = CGFloat(value & 0xFF) / 255.0
        return UIColor(red: r, green: g, blue: b, alpha: alpha)
    }

    private static func adaptive(light: Int, dark: Int) -> Color {
        Color(uiColor: UIColor { traits in
            traits.userInterfaceStyle == .dark ? uiHex(dark) : uiHex(light)
        })
    }

    // MARK: - Surfaces & Borders
    public static func canvas(_ scheme: ColorScheme, trueBlack: Bool) -> Color {
        if scheme == .light {
            return hex(0xF2F4F8)
        }
        return trueBlack ? .black : hex(0x0B0D14)
    }

    public static func surface(_ scheme: ColorScheme, trueBlack: Bool) -> Color {
        if scheme == .light {
            return .white
        }
        return trueBlack ? hex(0x0C0E14) : hex(0x141824)
    }

    public static func surfaceElevated(_ scheme: ColorScheme, trueBlack: Bool) -> Color {
        if scheme == .light {
            return hex(0xE8ECF4)
        }
        return trueBlack ? hex(0x171B26) : hex(0x1E2436)
    }

    public static func controlSurface(_ scheme: ColorScheme, trueBlack: Bool) -> Color {
        if scheme == .light {
            return .white
        }
        return trueBlack ? hex(0x171B26) : hex(0x1E2436)
    }

    public static func border(_ scheme: ColorScheme, trueBlack: Bool) -> Color {
        if scheme == .light {
            return hex(0x0F172A, opacity: 0.10)
        }
        return trueBlack ? Color.white.opacity(0.14) : Color.white.opacity(0.10)
    }

    public static func controlBorder(_ scheme: ColorScheme, trueBlack: Bool) -> Color {
        if scheme == .light {
            return hex(0x0F172A, opacity: 0.14)
        }
        return trueBlack ? Color.white.opacity(0.20) : Color.white.opacity(0.16)
    }

    public static func tabBarBackground(_ scheme: ColorScheme, trueBlack: Bool) -> Color {
        if scheme == .light {
            return .white
        }
        return trueBlack ? .black : hex(0x0F121D)
    }

    public static func unselectedLabel(_ scheme: ColorScheme) -> Color {
        scheme == .light ? hex(0x334155) : hex(0xCBD5E1)
    }

    public static func primaryText(_ scheme: ColorScheme) -> Color {
        scheme == .light ? hex(0x0F172A) : hex(0xF8FAFC)
    }

    public static func secondaryText(_ scheme: ColorScheme) -> Color {
        scheme == .light ? hex(0x475569) : hex(0x94A3B8)
    }

    public static func shadowColor(_ scheme: ColorScheme) -> Color {
        scheme == .light ? hex(0x0F172A, opacity: 0.08) : Color.black.opacity(0.42)
    }

    // MARK: - Adaptive Foreground / Icon / Tint Accents (WCAG AA >= 4.5:1)
    public static let brandIndigo = adaptive(light: 0x4353E8, dark: 0x818CF8)
    public static let brandViolet = adaptive(light: 0x6D4AFF, dark: 0xA78BFA)
    public static let connectedEmerald = adaptive(light: 0x047857, dark: 0x34D399)
    public static let connectedTeal = adaptive(light: 0x0F766E, dark: 0x2DD4BF)
    public static let connectingAmber = adaptive(light: 0xB45309, dark: 0xFBBF24)
    public static let errorRose = adaptive(light: 0xBE123C, dark: 0xFB7185)
    public static let idleSlate = adaptive(light: 0x475569, dark: 0x94A3B8)

    // MARK: - Solid Button Fill Tokens (WCAG AA >= 4.5:1 behind .white)
    public static let solidIndigo = adaptive(light: 0x4353E8, dark: 0x4B5BF0)
    public static let solidViolet = hex(0x6D4AFF)
    public static let solidEmerald = hex(0x047857)
    public static let solidTeal = hex(0x0F766E)
    public static let solidAmber = hex(0xB45309)
    public static let solidRose = hex(0xBE123C)

    // MARK: - Gradients
    public static var brandGradient: LinearGradient {
        LinearGradient(colors: [solidIndigo, solidViolet], startPoint: .topLeading, endPoint: .bottomTrailing)
    }

    public static var connectedGradient: LinearGradient {
        LinearGradient(colors: [solidEmerald, solidTeal], startPoint: .topLeading, endPoint: .bottomTrailing)
    }

    public static var connectingGradient: LinearGradient {
        LinearGradient(
            colors: [
                Color(red: 0xB4/255, green: 0x53/255, blue: 0x09/255),
                Color(red: 0x92/255, green: 0x40/255, blue: 0x0E/255)
            ],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }

    public static var errorGradient: LinearGradient {
        LinearGradient(
            colors: [
                Color(red: 0xE1/255, green: 0x1D/255, blue: 0x48/255),
                Color(red: 0xBE/255, green: 0x12/255, blue: 0x3C/255)
            ],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }

    // MARK: - Tinted Pill / Badge Helpers
    public static func pillBackground(_ tint: Color, scheme: ColorScheme, trueBlack: Bool = false) -> Color {
        tint.opacity(scheme == .light ? 0.11 : (trueBlack ? 0.22 : 0.18))
    }

    public static func pillBorder(_ tint: Color, scheme: ColorScheme, trueBlack: Bool = false) -> Color {
        tint.opacity(scheme == .light ? 0.24 : (trueBlack ? 0.40 : 0.32))
    }

    // MARK: - Latency Color
    public static func latencyColor(for ms: Int) -> Color {
        if ms < 0 { return errorRose }
        if ms < 100 { return connectedEmerald }
        if ms < 220 { return connectingAmber }
        return errorRose
    }
}
