import SwiftUI
import WidgetKit
import AppIntents
#if canImport(ActivityKit)
import ActivityKit
#endif

// MARK: - Brand Tokens

private enum WidgetPalette {
    static let brandIndigo = Color(red: 0x4F/255, green: 0x63/255, blue: 0xFF/255)
    static let connectedEmerald = Color(red: 0x10/255, green: 0xB9/255, blue: 0x81/255)
    static let connectingAmber = Color(red: 0xF5/255, green: 0x9E/255, blue: 0x0B/255)
    static let idleSlate = Color.secondary

    static func statusColor(for statusKey: String) -> Color {
        switch statusKey {
        case "connected": return connectedEmerald
        case "connecting": return connectingAmber
        default: return idleSlate
        }
    }

    private enum WidgetLocale {
        case en, zhHans, zhHant, ja, ko, es, ru
    }

    private static var activeLocale: WidgetLocale {
        let stored = UserDefaults(suiteName: WidgetStateStore.appGroupId)?
            .string(forKey: "selectedLanguage")?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let raw = (stored?.isEmpty == false && stored != "system")
            ? (stored ?? "")
            : (Locale.preferredLanguages.first ?? "en")
        let lower = raw.lowercased()
        if lower.hasPrefix("zh-hant") || lower.hasPrefix("zh-tw") || lower.hasPrefix("zh-hk") || lower.hasPrefix("zh-mo") {
            return .zhHant
        }
        if lower.hasPrefix("zh") { return .zhHans }
        if lower.hasPrefix("ja") { return .ja }
        if lower.hasPrefix("ko") { return .ko }
        if lower.hasPrefix("es") { return .es }
        if lower.hasPrefix("ru") { return .ru }
        return .en
    }

    static func statusLabel(for statusKey: String) -> String {
        switch (activeLocale, statusKey) {
        case (.zhHans, "connected"): return "已连接"
        case (.zhHans, "connecting"): return "连接中"
        case (.zhHans, _): return "未连接"
        case (.zhHant, "connected"): return "已連線"
        case (.zhHant, "connecting"): return "連線中"
        case (.zhHant, _): return "未連線"
        case (.ja, "connected"): return "接続済み"
        case (.ja, "connecting"): return "接続中"
        case (.ja, _): return "未接続"
        case (.ko, "connected"): return "연결됨"
        case (.ko, "connecting"): return "연결 중"
        case (.ko, _): return "연결 안 됨"
        case (.es, "connected"): return "Conectado"
        case (.es, "connecting"): return "Conectando"
        case (.es, _): return "Desconectado"
        case (.ru, "connected"): return "Подключено"
        case (.ru, "connecting"): return "Подключение"
        case (.ru, _): return "Отключено"
        case (.en, "connected"): return "Connected"
        case (.en, "connecting"): return "Connecting"
        default: return "Disconnected"
        }
    }

    static var totalLabel: String {
        switch activeLocale {
        case .zhHans: return "总计"
        case .zhHant: return "總計"
        case .ja: return "合計"
        case .ko: return "합계"
        case .es: return "Total"
        case .ru: return "Итого"
        case .en: return "Total"
        }
    }

    static var downloadLabel: String {
        switch activeLocale {
        case .zhHans: return "下载"
        case .zhHant: return "下載"
        case .ja: return "下り"
        case .ko: return "다운"
        case .es: return "Bajada"
        case .ru: return "Вниз"
        case .en: return "Down"
        }
    }

    static var uploadLabel: String {
        switch activeLocale {
        case .zhHans: return "上传"
        case .zhHant: return "上傳"
        case .ja: return "上り"
        case .ko: return "업"
        case .es: return "Subida"
        case .ru: return "Вверх"
        case .en: return "Up"
        }
    }

    static func modeLabel(for modeName: String) -> String {
        switch modeName.lowercased() {
        case "config", "configuration":
            switch activeLocale {
            case .zhHans: return "规则"
            case .zhHant: return "規則"
            case .ja: return "ルール"
            case .ko: return "규칙"
            case .es: return "Reglas"
            case .ru: return "Правила"
            case .en: return "Rules"
            }
        case "global", "proxy":
            switch activeLocale {
            case .zhHans: return "全局"
            case .zhHant: return "全域"
            case .ja: return "グローバル"
            case .ko: return "전체"
            case .es: return "Global"
            case .ru: return "Глобал."
            case .en: return "Global"
            }
        case "direct":
            switch activeLocale {
            case .zhHans: return "直连"
            case .zhHant: return "直連"
            case .ja: return "直接"
            case .ko: return "직접"
            case .es: return "Directo"
            case .ru: return "Прямой"
            case .en: return "Direct"
            }
        default:
            return modeName
        }
    }
}

// MARK: - Timeline Provider

struct VPNWidgetEntry: TimelineEntry {
    let date: Date
    let state: WidgetVPNState
}

struct VPNWidgetProvider: TimelineProvider {
    func placeholder(in context: Context) -> VPNWidgetEntry {
        VPNWidgetEntry(date: Date(), state: .placeholder)
    }

    func getSnapshot(in context: Context, completion: @escaping (VPNWidgetEntry) -> Void) {
        let state = context.isPreview ? .placeholder : WidgetStateStore.load()
        completion(VPNWidgetEntry(date: Date(), state: state))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<VPNWidgetEntry>) -> Void) {
        let entry = VPNWidgetEntry(date: Date(), state: WidgetStateStore.load())
        let nextUpdate = Calendar.current.date(byAdding: .minute, value: 15, to: Date()) ?? Date().addingTimeInterval(900)
        completion(Timeline(entries: [entry], policy: .after(nextUpdate)))
    }
}

// MARK: - Home & Lock Screen Status Widget

struct VPNStatusWidgetEntryView: View {
    @Environment(\.widgetFamily) private var family
    let entry: VPNWidgetEntry

    private var tint: Color { WidgetPalette.statusColor(for: entry.state.statusKey) }

    private var accessibilitySummary: String {
        var parts = [
            WidgetPalette.statusLabel(for: entry.state.statusKey),
            entry.state.nodeName.isEmpty ? "RelayBox" : entry.state.nodeName
        ]
        if !entry.state.modeName.isEmpty {
            parts.append(entry.state.modeName)
        }
        if entry.state.warpActive {
            parts.append("WARP")
        }
        return parts.joined(separator: ", ")
    }

    var body: some View {
        switch family {
        case .accessoryCircular:
            ZStack {
                AccessoryWidgetBackground()
                Image(systemName: entry.state.isConnected ? "shield.checkered" : "shield")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(entry.state.isConnected ? Color.primary : Color.secondary)
            }
            .accessibilityElement(children: .combine)
            .accessibilityLabel(accessibilitySummary)
            .widgetURL(URL(string: "relaybox://open"))
        case .accessoryRectangular:
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 4) {
                    Image(systemName: entry.state.isConnected ? "checkmark.shield.fill" : "shield")
                    Text(WidgetPalette.statusLabel(for: entry.state.statusKey))
                        .font(.headline)
                }
                Text(entry.state.nodeName.isEmpty ? "RelayBox" : entry.state.nodeName)
                    .font(.caption)
                    .lineLimit(1)
                if entry.state.isConnected, let connectedDate = entry.state.connectedDate {
                    Text(connectedDate, style: .timer)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            .accessibilityElement(children: .combine)
            .accessibilityLabel(accessibilitySummary)
            .widgetURL(URL(string: "relaybox://open"))
        case .accessoryInline:
            Label(
                entry.state.isConnected
                    ? (entry.state.nodeName.isEmpty ? "VPN ON" : entry.state.nodeName)
                    : "VPN OFF",
                systemImage: entry.state.isConnected ? "shield.fill" : "shield"
            )
            .accessibilityElement(children: .combine)
            .accessibilityLabel(accessibilitySummary)
            .widgetURL(URL(string: "relaybox://open"))
        case .systemMedium:
            mediumView
                .accessibilityElement(children: .combine)
                .accessibilityLabel(accessibilitySummary)
                .widgetURL(URL(string: "relaybox://open"))
        default:
            smallView
                .accessibilityElement(children: .combine)
                .accessibilityLabel(accessibilitySummary)
                .widgetURL(URL(string: "relaybox://open"))
        }
    }

    private var smallView: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: entry.state.isConnected ? "checkmark.shield.fill" : "shield.fill")
                    .font(.title2)
                    .foregroundStyle(tint)
                Spacer()
                if entry.state.warpActive {
                    Text("WARP")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundStyle(WidgetPalette.connectingAmber)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(WidgetPalette.connectingAmber.opacity(0.18)))
                }
            }

            Spacer(minLength: 0)

            Text(WidgetPalette.statusLabel(for: entry.state.statusKey))
                .font(.caption.weight(.bold))
                .foregroundStyle(tint)

            Text(entry.state.nodeName.isEmpty ? "RelayBox" : entry.state.nodeName)
                .font(.subheadline.weight(.semibold))
                .lineLimit(1)

            if entry.state.isConnected, let connectedDate = entry.state.connectedDate {
                Text(connectedDate, style: .timer)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            } else {
                Text(WidgetPalette.modeLabel(for: entry.state.modeName))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
    }

    private var mediumView: some View {
        HStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(tint.opacity(0.16))
                    .frame(width: 58, height: 58)
                Image(systemName: entry.state.isConnected ? "checkmark.shield.fill" : "shield.fill")
                    .font(.system(size: 26, weight: .semibold))
                    .foregroundStyle(tint)
            }

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(WidgetPalette.statusLabel(for: entry.state.statusKey))
                        .font(.caption.weight(.bold))
                        .foregroundStyle(tint)
                    if entry.state.warpActive {
                        Text("WARP")
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(WidgetPalette.connectingAmber)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(WidgetPalette.connectingAmber.opacity(0.18)))
                    }
                }
                Text(entry.state.nodeName.isEmpty ? "RelayBox" : entry.state.nodeName)
                    .font(.headline)
                    .lineLimit(1)
                HStack(spacing: 8) {
                    Text(WidgetPalette.modeLabel(for: entry.state.modeName))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if entry.state.isConnected, let connectedDate = entry.state.connectedDate {
                        Text("·")
                            .foregroundStyle(.secondary)
                        Text(connectedDate, style: .timer)
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
            }
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
    }
}

struct VPNStatusWidget: Widget {
    let kind: String = "VPNStatusWidget"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: VPNWidgetProvider()) { entry in
            VPNStatusWidgetEntryView(entry: entry)
                .containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("RelayBox VPN")
        .description("View VPN connection status, active node, and session duration.")
        .supportedFamilies([
            .systemSmall,
            .systemMedium,
            .accessoryCircular,
            .accessoryRectangular,
            .accessoryInline
        ])
    }
}

// MARK: - iOS 18 Control Center Toggle Widget

@available(iOS 18.0, *)
struct VPNControlWidget: ControlWidget {
    private static let controlKind: String = {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "RBControlWidgetKind") as? String,
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        return "io.github.alioth1017.relaybox.ios.VPNControl"
    }()

    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(
            kind: Self.controlKind,
            provider: VPNControlValueProvider()
        ) { isConnected in
            ControlWidgetToggle(
                "VPN",
                isOn: isConnected,
                action: ToggleVPNControlIntent()
            ) { isOn in
                Label(
                    isOn ? "Connected" : "Disconnected",
                    systemImage: isOn ? "checkmark.shield.fill" : "shield"
                )
            }
            .tint(WidgetPalette.connectedEmerald)
        }
        .displayName("VPN Toggle")
        .description("Quickly connect or disconnect RelayBox VPN.")
    }
}

@available(iOS 18.0, *)
struct VPNControlValueProvider: ControlValueProvider {
    var previewValue: Bool { true }

    func currentValue() async throws -> Bool {
        WidgetStateStore.load().isConnected
    }
}

// MARK: - Dynamic Island & Lock Screen Live Activity

#if canImport(ActivityKit)
struct VPNLiveActivityWidget: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: RelayBoxVPNActivityAttributes.self) { context in
            let tint = WidgetPalette.statusColor(for: context.state.statusKey)
            let nodeLabel = context.state.nodeName.isEmpty ? "RelayBox" : context.state.nodeName
            let modeText = WidgetPalette.modeLabel(for: context.state.modeName)
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 6) {
                    Image(systemName: context.state.isConnected ? "checkmark.shield.fill" : "shield.fill")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(tint)

                    Text(nodeLabel)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .layoutPriority(1)

                    if context.state.warpActive {
                        Text("WARP")
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(WidgetPalette.connectingAmber)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1.5)
                            .background(Capsule().fill(WidgetPalette.connectingAmber.opacity(0.2)))
                            .fixedSize()
                    }

                    Spacer(minLength: 8)

                    if context.state.isConnected, let connectedDate = context.state.connectedDate {
                        Text(connectedDate, style: .timer)
                            .font(.caption.weight(.medium).monospacedDigit())
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.trailing)
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                            .frame(maxWidth: 70, alignment: .trailing)
                    } else {
                        Text(WidgetPalette.statusLabel(for: context.state.statusKey))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(tint)
                            .fixedSize()
                    }
                }

                if context.state.isConnected {
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 3) {
                                Image(systemName: "arrow.down")
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(WidgetPalette.connectedEmerald)
                                Text(WidgetPalette.downloadLabel)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Text(WidgetTrafficFormatter.formatBytes(context.state.downlinkTotal))
                                .font(.headline.weight(.bold).monospacedDigit())
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                                .minimumScaleFactor(0.78)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 3) {
                                Image(systemName: "arrow.up")
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(WidgetPalette.brandIndigo)
                                Text(WidgetPalette.uploadLabel)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Text(WidgetTrafficFormatter.formatBytes(context.state.uplinkTotal))
                                .font(.headline.weight(.semibold).monospacedDigit())
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                                .minimumScaleFactor(0.78)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        VStack(alignment: .trailing, spacing: 2) {
                            Text("\(WidgetPalette.totalLabel) · \(modeText)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .minimumScaleFactor(0.8)
                            Text(WidgetTrafficFormatter.formatBytes(context.state.totalTraffic))
                                .font(.headline.weight(.semibold).monospacedDigit())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .minimumScaleFactor(0.78)
                        }
                        .frame(maxWidth: .infinity, alignment: .trailing)
                    }
                } else {
                    HStack(spacing: 6) {
                        Text(WidgetPalette.statusLabel(for: context.state.statusKey))
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(tint)
                        Spacer()
                        Text(modeText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .widgetURL(URL(string: "relaybox://open"))
        } dynamicIsland: { context in
            let tint = WidgetPalette.statusColor(for: context.state.statusKey)
            let nodeLabel = context.state.nodeName.isEmpty ? "RelayBox" : context.state.nodeName
            let modeText = WidgetPalette.modeLabel(for: context.state.modeName)
            return DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    HStack(spacing: 5) {
                        Image(systemName: context.state.isConnected ? "checkmark.shield.fill" : "shield.fill")
                            .foregroundStyle(tint)
                        Text(WidgetPalette.statusLabel(for: context.state.statusKey))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(tint)
                            .lineLimit(1)
                    }
                }
                DynamicIslandExpandedRegion(.trailing) {
                    if context.state.isConnected, let connectedDate = context.state.connectedDate {
                        Text(connectedDate, style: .timer)
                            .font(.caption.weight(.semibold).monospacedDigit())
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.trailing)
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                            .frame(maxWidth: 70, alignment: .trailing)
                    } else {
                        Text(modeText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                DynamicIslandExpandedRegion(.bottom) {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 6) {
                            Text(nodeLabel)
                                .font(.caption.weight(.semibold))
                                .lineLimit(1)
                                .layoutPriority(1)
                            if context.state.warpActive {
                                Text("WARP")
                                    .font(.system(size: 9, weight: .bold))
                                    .foregroundStyle(WidgetPalette.connectingAmber)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1)
                                    .background(Capsule().fill(WidgetPalette.connectingAmber.opacity(0.2)))
                                    .fixedSize()
                            }
                            Spacer(minLength: 6)
                            Text(modeText)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .fixedSize()
                        }

                        if context.state.isConnected {
                            HStack(spacing: 8) {
                                HStack(spacing: 3) {
                                    Image(systemName: "arrow.down")
                                        .font(.caption2.weight(.bold))
                                        .foregroundStyle(WidgetPalette.connectedEmerald)
                                    Text(WidgetTrafficFormatter.formatBytes(context.state.downlinkTotal))
                                        .font(.subheadline.weight(.bold).monospacedDigit())
                                        .lineLimit(1)
                                        .minimumScaleFactor(0.78)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)

                                HStack(spacing: 3) {
                                    Image(systemName: "arrow.up")
                                        .font(.caption2.weight(.bold))
                                        .foregroundStyle(WidgetPalette.brandIndigo)
                                    Text(WidgetTrafficFormatter.formatBytes(context.state.uplinkTotal))
                                        .font(.subheadline.weight(.semibold).monospacedDigit())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .minimumScaleFactor(0.78)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)

                                Text("\(WidgetPalette.totalLabel) \(WidgetTrafficFormatter.formatBytes(context.state.totalTraffic))")
                                    .font(.caption.weight(.medium).monospacedDigit())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .minimumScaleFactor(0.78)
                                    .frame(maxWidth: .infinity, alignment: .trailing)
                            }
                        } else {
                            HStack {
                                Text(WidgetPalette.statusLabel(for: context.state.statusKey))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(tint)
                                Spacer()
                            }
                        }
                    }
                }
            } compactLeading: {
                Image(systemName: context.state.isConnected ? "checkmark.shield.fill" : "shield")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 12, height: 12)
                    .foregroundStyle(tint)
            } compactTrailing: {
                if context.state.isConnected {
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 1.5) {
                            Image(systemName: "arrow.up.arrow.down")
                                .font(.system(size: 7, weight: .bold))
                                .foregroundStyle(.secondary)
                            Text(WidgetTrafficFormatter.formatCompactBytes(context.state.totalTraffic))
                                .font(.system(size: 10, weight: .semibold, design: .rounded))
                                .lineLimit(1)
                                .allowsTightening(true)
                        }
                        Text(WidgetTrafficFormatter.formatCompactBytes(context.state.totalTraffic))
                            .font(.system(size: 10, weight: .semibold, design: .rounded))
                            .lineLimit(1)
                            .allowsTightening(true)
                        Text(WidgetTrafficFormatter.formatUltraCompactBytes(context.state.totalTraffic))
                            .font(.system(size: 10, weight: .semibold, design: .rounded))
                            .lineLimit(1)
                            .minimumScaleFactor(0.55)
                            .allowsTightening(true)
                    }
                } else {
                    Text(modeText)
                        .font(.system(size: 10, weight: .semibold, design: .rounded))
                        .lineLimit(1)
                        .minimumScaleFactor(0.55)
                        .allowsTightening(true)
                }
            } minimal: {
                Image(systemName: context.state.isConnected ? "checkmark.shield.fill" : "shield")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 12, height: 12)
                    .foregroundStyle(tint)
            }
            .contentMargins(.horizontal, 4, for: .compactLeading)
            .contentMargins(.leading, 0, for: .compactTrailing)
            .widgetURL(URL(string: "relaybox://open"))
        }
    }
}
#endif

// MARK: - Widget Bundle Entry

@main
struct RelayBoxWidgetsBundle: WidgetBundle {
    var body: some Widget {
        VPNStatusWidget()
        if #available(iOS 18.0, *) {
            VPNControlWidget()
        }
        #if canImport(ActivityKit)
        VPNLiveActivityWidget()
        #endif
    }
}
