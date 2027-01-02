import SwiftUI
import UIKit

// MARK: - Card Container

struct HiddifyCard<Content: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let cornerRadius: CGFloat
    let padding: CGFloat
    let borderColor: Color?
    @ViewBuilder let content: () -> Content

    init(
        cornerRadius: CGFloat = 18,
        padding: CGFloat = 14,
        borderColor: Color? = nil,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.cornerRadius = cornerRadius
        self.padding = padding
        self.borderColor = borderColor
        self.content = content
    }

    var body: some View {
        let isTrueBlack = themeManager.isTrueBlack
        content()
            .padding(padding)
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(HiddifyPalette.surface(colorScheme, trueBlack: isTrueBlack))
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .stroke(
                        borderColor ?? HiddifyPalette.border(colorScheme, trueBlack: isTrueBlack),
                        lineWidth: borderColor != nil ? 1.5 : 1
                    )
            )
            .shadow(
                color: colorScheme == .light ? HiddifyPalette.shadowColor(colorScheme) : .clear,
                radius: 12,
                x: 0,
                y: 4
            )
    }
}

// MARK: - Section Card

struct HiddifySectionCard<Content: View>: View {
    let title: String
    let badge: String?
    let badgeTint: Color
    @ViewBuilder let content: () -> Content

    init(
        title: String,
        badge: String? = nil,
        badgeTint: Color = HiddifyPalette.brandIndigo,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.title = title
        self.badge = badge
        self.badgeTint = badgeTint
        self.content = content
    }

    var body: some View {
        HiddifyCard(cornerRadius: 18, padding: 14) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    Text(title)
                        .font(.subheadline.weight(.bold))
                        .foregroundStyle(.primary)
                    Spacer()
                    if let badge, !badge.isEmpty {
                        HiddifyBadge(text: badge, tint: badgeTint)
                    }
                }
                content()
            }
        }
    }
}

// MARK: - Collapsible Section Card

struct HiddifyCollapsibleSectionCard<Content: View>: View {
    let title: String
    let badge: String?
    let badgeTint: Color
    @Binding var isExpanded: Bool
    @ViewBuilder let content: () -> Content

    init(
        title: String,
        badge: String? = nil,
        badgeTint: Color = HiddifyPalette.brandIndigo,
        isExpanded: Binding<Bool>,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.title = title
        self.badge = badge
        self.badgeTint = badgeTint
        self._isExpanded = isExpanded
        self.content = content
    }

    var body: some View {
        HiddifyCard(cornerRadius: 18, padding: 14) {
            VStack(alignment: .leading, spacing: 12) {
                Button {
                    withAnimation(.snappy(duration: 0.24)) {
                        isExpanded.toggle()
                    }
                    HiddifyHaptics.impact(.light)
                } label: {
                    HStack(spacing: 8) {
                        Text(title)
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(.primary)
                        Spacer()
                        if let badge, !badge.isEmpty {
                            HiddifyBadge(text: badge, tint: badgeTint)
                        }
                        Image(systemName: "chevron.down")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.secondary)
                            .rotationEffect(.degrees(isExpanded ? 180 : 0))
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityElement(children: .combine)
                .accessibilityValue(isExpanded ? L("expanded_state") : L("collapsed_state"))

                if isExpanded {
                    Divider()
                    content()
                }
            }
        }
    }
}

// MARK: - Toggle Row

struct HiddifyToggleRow: View {
    let title: String
    let subtitle: String?
    @Binding var isOn: Bool

    init(_ title: String, subtitle: String? = nil, isOn: Binding<Bool>) {
        self.title = title
        self.subtitle = subtitle
        self._isOn = isOn
    }

    var body: some View {
        Toggle(isOn: $isOn) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.primary)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .tint(HiddifyPalette.solidIndigo)
    }
}

// MARK: - Badge Pill

struct HiddifyBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager
    @ScaledMetric(relativeTo: .caption2) private var badgeFontSize: CGFloat = 10

    let text: String
    let tint: Color

    var body: some View {
        let isTrueBlack = themeManager.isTrueBlack
        Text(text)
            .font(.system(size: min(badgeFontSize, 16), weight: .semibold, design: .monospaced))
            .foregroundStyle(tint)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(
                Capsule()
                    .fill(HiddifyPalette.pillBackground(tint, scheme: colorScheme, trueBlack: isTrueBlack))
            )
            .overlay(
                Capsule()
                    .stroke(HiddifyPalette.pillBorder(tint, scheme: colorScheme, trueBlack: isTrueBlack), lineWidth: 0.75)
            )
            .lineLimit(1)
    }
}

// MARK: - Signal Bars

struct HiddifySignalBars: View {
    let latencyMs: Int?

    private var activeBars: Int {
        guard let ms = latencyMs else { return 0 }
        if ms < 0 { return 0 }
        if ms < 80 { return 4 }
        if ms < 140 { return 3 }
        if ms < 220 { return 2 }
        return 1
    }

    private var activeColor: Color {
        guard let ms = latencyMs else { return .secondary.opacity(0.35) }
        return HiddifyPalette.latencyColor(for: ms)
    }

    private var accessibilityText: String {
        guard let ms = latencyMs else { return L("unknown") }
        if ms < 0 { return L("timeout") }
        return "\(ms) ms"
    }

    var body: some View {
        Group {
            if let ms = latencyMs, ms < 0 {
                Image(systemName: "xmark.circle.fill")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(HiddifyPalette.errorRose)
            } else {
                HStack(alignment: .bottom, spacing: 2) {
                    ForEach(1...4, id: \.self) { level in
                        RoundedRectangle(cornerRadius: 1)
                            .fill(level <= activeBars ? activeColor : Color.secondary.opacity(0.25))
                            .frame(width: 3, height: CGFloat(level * 3 + 2))
                    }
                }
                .frame(height: 14, alignment: .bottom)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilityText)
    }
}

// MARK: - Centralized Haptics

enum HiddifyHaptics {
    @MainActor private static let light = UIImpactFeedbackGenerator(style: .light)
    @MainActor private static let medium = UIImpactFeedbackGenerator(style: .medium)
    @MainActor private static let heavy = UIImpactFeedbackGenerator(style: .heavy)
    @MainActor private static let soft = UIImpactFeedbackGenerator(style: .soft)
    @MainActor private static let rigid = UIImpactFeedbackGenerator(style: .rigid)
    @MainActor private static let notification = UINotificationFeedbackGenerator()

    @MainActor
    static func impact(_ style: UIImpactFeedbackGenerator.FeedbackStyle) {
        let generator: UIImpactFeedbackGenerator
        switch style {
        case .light: generator = light
        case .medium: generator = medium
        case .heavy: generator = heavy
        case .soft: generator = soft
        case .rigid: generator = rigid
        @unknown default: generator = medium
        }
        generator.prepare()
        generator.impactOccurred()
    }

    @MainActor
    static func notify(_ type: UINotificationFeedbackGenerator.FeedbackType) {
        notification.prepare()
        notification.notificationOccurred(type)
    }
}

// MARK: - Protocol Tag Helper

public enum ProtocolTagHelper {
    /// Builds a concise, non-sensitive Hiddify-style badge summary (never includes host or credentials).
    public static func summary(for server: ProxyServer) -> String {
        var parts: [String] = [displayName(for: server.type)]

        if let pbk = server.realityPublicKey, !pbk.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            parts.append("REALITY")
        } else if server.enableTLS && server.type != .hysteria2 && server.type != .tuic && server.type != .https && server.type != .trojan {
            parts.append("TLS")
        }

        if let transport = server.transportType?.trimmingCharacters(in: .whitespacesAndNewlines),
           !transport.isEmpty,
           transport.lowercased() != "tcp" {
            let normalized = transport.lowercased()
            switch normalized {
            case "grpc": parts.append("gRPC")
            case "httpupgrade": parts.append("HTTPUpgrade")
            default: parts.append(normalized.uppercased())
            }
        }

        if server.tlsFragment || server.tlsRecordFragment {
            parts.append("FRAG")
        }

        return parts.joined(separator: " · ")
    }

    private static func displayName(for type: ProxyType) -> String {
        switch type {
        case .shadowsocks: return "SS"
        case .vless: return "VLESS"
        case .vmess: return "VMess"
        case .trojan: return "Trojan"
        case .hysteria2: return "Hysteria2"
        case .anytls: return "AnyTLS"
        case .tuic: return "TUIC"
        case .wireguard: return "WireGuard"
        case .socks5: return "SOCKS5"
        case .http: return "HTTP"
        case .https: return "HTTPS"
        }
    }
}

// MARK: - Flag & Region Helper

public enum HiddifyFlagHelper {
    private static let mappings: [([String], String)] = [
        (["hk", "hong kong", "hongkong", "香港", "港"], "🇭🇰"),
        (["tw", "taiwan", "taipei", "台湾", "台灣", "台北"], "🇹🇼"),
        (["jp", "japan", "tokyo", "osaka", "日本", "东京", "東京", "大阪"], "🇯🇵"),
        (["sg", "singapore", "新加坡", "狮城"], "🇸🇬"),
        (["kr", "korea", "seoul", "韩国", "韓國", "首尔"], "🇰🇷"),
        (["us", "usa", "united states", "america", "美国", "美國", "洛杉矶", "硅谷", "西雅图", "纽约"], "🇺🇸"),
        (["uk", "gb", "britain", "london", "英国", "英國", "伦敦"], "🇬🇧"),
        (["de", "germany", "frankfurt", "德国", "德國", "法兰克福"], "🇩🇪"),
        (["fr", "france", "paris", "法国", "法國", "巴黎"], "🇫🇷"),
        (["nl", "netherlands", "amsterdam", "荷兰", "荷蘭"], "🇳🇱"),
        (["ca", "canada", "toronto", "vancouver", "加拿大"], "🇨🇦"),
        (["au", "australia", "sydney", "澳大利亚", "澳洲"], "🇦🇺"),
        (["ru", "russia", "moscow", "俄罗斯", "俄羅斯"], "🇷🇺"),
        (["tr", "turkey", "istanbul", "土耳其"], "🇹🇷"),
        (["in", "india", "mumbai", "印度"], "🇮🇳"),
        (["cn", "china", "中国", "中國"], "🇨🇳")
    ]

    public static func flag(for name: String) -> String {
        if let first = name.trimmingCharacters(in: .whitespacesAndNewlines).unicodeScalars.first,
           (0x1F1E6...0x1F1FF).contains(first.value) {
            return String(name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(1))
        }
        let lower = name.lowercased()
        let tokens = Set(lower.split { !$0.isLetter && !$0.isNumber }.map(String.init))
        for (keys, emoji) in mappings {
            for key in keys {
                if key.count <= 2 {
                    if tokens.contains(key) { return emoji }
                } else if lower.contains(key) {
                    return emoji
                }
            }
        }
        return "🌐"
    }

    public static func badge(for region: RegionPreset) -> String {
        switch region {
        case .cn: return "🇨🇳 CN"
        case .ir: return "🇮🇷 IR"
        case .ru: return "🇷🇺 RU"
        case .other: return "🌐 Global"
        }
    }
}

// MARK: - Secondary Form / List Theme Modifiers (True Black OLED Parity)

struct HiddifyFormStyleModifier: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    func body(content: Content) -> some View {
        content
            .scrollContentBackground(.hidden)
            .background(
                HiddifyPalette.canvas(colorScheme, trueBlack: themeManager.isTrueBlack)
                    .ignoresSafeArea()
            )
    }
}

extension View {
    func hiddifyFormStyle() -> some View {
        modifier(HiddifyFormStyleModifier())
    }
}

// MARK: - Unified Hiddify Design Primitives

struct HiddifyIconBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let systemName: String
    let tint: Color
    var size: CGFloat = 38
    var cornerRadius: CGFloat = 11

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                .fill(HiddifyPalette.pillBackground(tint, scheme: colorScheme, trueBlack: themeManager.isTrueBlack))
                .frame(width: size, height: size)
            Image(systemName: systemName)
                .font(.system(size: size * 0.45, weight: .semibold))
                .foregroundStyle(tint)
        }
    }
}

struct HiddifyPrimaryButton: View {
    @Environment(\.colorScheme) private var colorScheme

    let title: String
    var systemImage: String? = nil
    var isLoading: Bool = false
    var isDisabled: Bool = false
    let action: () -> Void

    var body: some View {
        let inactive = isDisabled || isLoading
        Button {
            HiddifyHaptics.impact(.light)
            action()
        } label: {
            HStack(spacing: 8) {
                if isLoading {
                    ProgressView()
                        .tint(.white)
                        .scaleEffect(0.85)
                } else if let systemImage {
                    Image(systemName: systemImage)
                        .font(.subheadline.weight(.semibold))
                }
                Text(title)
                    .font(.subheadline.weight(.bold))
            }
            .foregroundStyle(.white)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 13)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(HiddifyPalette.brandGradient)
                    .opacity(inactive ? 0.45 : 1.0)
            )
            .shadow(
                color: inactive ? .clear : HiddifyPalette.solidIndigo.opacity(colorScheme == .light ? 0.28 : 0.36),
                radius: 10,
                x: 0,
                y: 4
            )
        }
        .buttonStyle(.plain)
        .disabled(inactive)
    }
}

struct HiddifyEmptyStateView: View {
    let icon: String
    let title: String
    var subtitle: String? = nil
    var tint: Color = HiddifyPalette.brandIndigo
    var actionTitle: String? = nil
    var action: (() -> Void)? = nil

    var body: some View {
        VStack(spacing: 12) {
            HiddifyIconBadge(systemName: icon, tint: tint, size: 54, cornerRadius: 16)
            Text(title)
                .font(.subheadline.weight(.bold))
                .foregroundStyle(.primary)
                .multilineTextAlignment(.center)
            if let subtitle, !subtitle.isEmpty {
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            if let actionTitle, let action {
                Button {
                    HiddifyHaptics.impact(.light)
                    action()
                } label: {
                    Text(actionTitle)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 18)
                        .padding(.vertical, 9)
                        .background(Capsule().fill(HiddifyPalette.brandGradient))
                }
                .buttonStyle(.plain)
                .padding(.top, 2)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 36)
        .padding(.horizontal, 24)
    }
}

struct HiddifyNavigationRow: View {
    let title: String
    var subtitle: String? = nil
    let systemImage: String
    var tint: Color = HiddifyPalette.brandIndigo
    var trailingText: String? = nil

    var body: some View {
        HStack(spacing: 12) {
            HiddifyIconBadge(systemName: systemImage, tint: tint, size: 32, cornerRadius: 9)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.primary)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            Spacer()
            if let trailingText, !trailingText.isEmpty {
                Text(trailingText)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Image(systemName: "chevron.right")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
        }
        .contentShape(Rectangle())
    }
}

struct HiddifyAlertBanner: View {
    enum Kind {
        case info
        case warning
        case error
        case success

        var color: Color {
            switch self {
            case .info: return HiddifyPalette.brandIndigo
            case .warning: return HiddifyPalette.connectingAmber
            case .error: return HiddifyPalette.errorRose
            case .success: return HiddifyPalette.connectedEmerald
            }
        }

        var icon: String {
            switch self {
            case .info: return "info.circle.fill"
            case .warning: return "exclamationmark.triangle.fill"
            case .error: return "xmark.octagon.fill"
            case .success: return "checkmark.shield.fill"
            }
        }
    }

    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let kind: Kind
    let message: String

    var body: some View {
        let isTrueBlack = themeManager.isTrueBlack
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: kind.icon)
                .font(.subheadline)
                .foregroundStyle(kind.color)
            Text(message)
                .font(.caption)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(HiddifyPalette.pillBackground(kind.color, scheme: colorScheme, trueBlack: isTrueBlack))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(HiddifyPalette.pillBorder(kind.color, scheme: colorScheme, trueBlack: isTrueBlack), lineWidth: 1)
        )
    }
}
