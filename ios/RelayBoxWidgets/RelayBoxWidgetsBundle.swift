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

    static func statusLabel(for statusKey: String) -> String {
        switch statusKey {
        case "connected": return "Connected"
        case "connecting": return "Connecting"
        default: return "Disconnected"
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
                Text(entry.state.modeName)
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
                    Text(entry.state.modeName)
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
            HStack(spacing: 12) {
                Image(systemName: context.state.isConnected ? "checkmark.shield.fill" : "shield.fill")
                    .font(.title2)
                    .foregroundStyle(tint)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(WidgetPalette.statusLabel(for: context.state.statusKey))
                            .font(.caption.weight(.bold))
                            .foregroundStyle(tint)
                        if context.state.warpActive {
                            Text("WARP")
                                .font(.system(size: 9, weight: .bold))
                                .foregroundStyle(WidgetPalette.connectingAmber)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Capsule().fill(WidgetPalette.connectingAmber.opacity(0.2)))
                        }
                    }
                    Text(context.state.nodeName)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                }

                Spacer()

                if context.state.isConnected, let connectedDate = context.state.connectedDate {
                    Text(connectedDate, style: .timer)
                        .font(.subheadline.weight(.bold).monospacedDigit())
                        .foregroundStyle(.primary)
                } else {
                    Text(context.state.modeName)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(14)
            .widgetURL(URL(string: "relaybox://open"))
        } dynamicIsland: { context in
            let tint = WidgetPalette.statusColor(for: context.state.statusKey)
            return DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    HStack(spacing: 6) {
                        Image(systemName: context.state.isConnected ? "checkmark.shield.fill" : "shield.fill")
                            .foregroundStyle(tint)
                        Text(WidgetPalette.statusLabel(for: context.state.statusKey))
                            .font(.caption.weight(.bold))
                            .foregroundStyle(tint)
                    }
                }
                DynamicIslandExpandedRegion(.trailing) {
                    if context.state.isConnected, let connectedDate = context.state.connectedDate {
                        Text(connectedDate, style: .timer)
                            .font(.caption.weight(.bold).monospacedDigit())
                    }
                }
                DynamicIslandExpandedRegion(.bottom) {
                    HStack {
                        Text(context.state.nodeName)
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(1)
                        Spacer()
                        if context.state.warpActive {
                            Text("WARP")
                                .font(.system(size: 10, weight: .bold))
                                .foregroundStyle(WidgetPalette.connectingAmber)
                        }
                        Text(context.state.modeName)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            } compactLeading: {
                Image(systemName: context.state.isConnected ? "checkmark.shield.fill" : "shield")
                    .foregroundStyle(tint)
            } compactTrailing: {
                if context.state.isConnected, let connectedDate = context.state.connectedDate {
                    Text(connectedDate, style: .timer)
                        .font(.caption2.monospacedDigit())
                        .frame(maxWidth: 52)
                } else {
                    Text(context.state.modeName)
                        .font(.caption2)
                }
            } minimal: {
                Image(systemName: context.state.isConnected ? "checkmark.shield.fill" : "shield")
                    .foregroundStyle(tint)
            }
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
