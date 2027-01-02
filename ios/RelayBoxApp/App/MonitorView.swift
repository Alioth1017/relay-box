import SwiftUI
import UIKit

// MARK: - Sparkline Chart View

struct SparklineView: View {
    let data: [Double]
    let color: Color
    let lineWidth: CGFloat
    let capacity: Int

    init(data: [Double], color: Color, lineWidth: CGFloat = 2, capacity: Int = 40) {
        self.data = data
        self.color = color
        self.lineWidth = lineWidth
        self.capacity = capacity
    }

    var body: some View {
        GeometryReader { geometry in
            if !data.isEmpty {
                let maxVal = max(data.max() ?? 1, 1)
                let denom = max(1, capacity - 1)
                let stepX = geometry.size.width / CGFloat(denom)
                let startIndex = max(0, capacity - data.count)

                Path { path in
                    let startX = CGFloat(startIndex) * stepX
                    path.move(to: CGPoint(x: startX, y: geometry.size.height))
                    for (index, value) in data.enumerated() {
                        let x = CGFloat(startIndex + index) * stepX
                        let normalized = max(0, min(1, value / maxVal))
                        let y = geometry.size.height - (geometry.size.height * 0.85 * CGFloat(normalized))
                        path.addLine(to: CGPoint(x: x, y: y))
                    }
                    path.addLine(to: CGPoint(x: geometry.size.width, y: geometry.size.height))
                    path.closeSubpath()
                }
                .fill(
                    LinearGradient(
                        colors: [color.opacity(0.32), color.opacity(0.0)],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )

                Path { path in
                    for (index, value) in data.enumerated() {
                        let x = CGFloat(startIndex + index) * stepX
                        let normalized = max(0, min(1, value / maxVal))
                        let y = geometry.size.height - (geometry.size.height * 0.85 * CGFloat(normalized))
                        if index == 0 {
                            path.move(to: CGPoint(x: x, y: y))
                        } else {
                            path.addLine(to: CGPoint(x: x, y: y))
                        }
                    }
                }
                .stroke(color, style: StrokeStyle(lineWidth: lineWidth, lineCap: .round, lineJoin: .round))
            }
        }
        .accessibilityHidden(true)
    }
}

// MARK: - Unified Hiddify Monitor & Logs View

struct MonitorView: View {
    var embedded = false
    var presentedAsSheet = false

    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var vpnManager: VPNManager
    @EnvironmentObject private var tunnelCommandService: TunnelCommandService
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var activeTab: MonitorSubTab = .logs
    @State private var logLevelFilter: LogLevelFilter = .all
    @State private var logSearchText = ""
    @State private var isLogPaused = false
    @State private var pausedLogsSnapshot: [TunnelLogItem] = []
    @State private var persistedFallbackLogs: [TunnelLogItem] = []
    @State private var copiedLogs = false
    @State private var diagnosticExportItem: DiagnosticExportFileItem?
    @State private var exportErrorMessage: String?

    @State private var connectionActiveOnly = true
    @State private var connectionSearchText = ""
    @State private var selectedConnection: TunnelConnectionItem?
    @State private var showRuleToast = false
    @State private var ruleToastMessage = ""

    struct DiagnosticExportFileItem: Identifiable {
        let id = UUID()
        let url: URL
    }

    enum MonitorSubTab: String, CaseIterable {
        case logs
        case connections
    }

    enum LogLevelFilter: String, CaseIterable {
        case all
        case debug
        case info
        case warn
        case error

        var displayLabel: String {
            switch self {
            case .all: return L("all")
            case .debug: return L("log_level_debug")
            case .info: return L("log_level_info")
            case .warn: return L("log_level_warn")
            case .error: return L("log_level_error")
            }
        }

        func matches(level: Int32) -> Bool {
            switch self {
            case .all: return true
            case .debug: return level >= 5
            case .info: return level == 4
            case .warn: return level == 3
            case .error: return level <= 2
            }
        }
    }

    private var sourceLogs: [TunnelLogItem] {
        if isLogPaused { return pausedLogsSnapshot }
        return tunnelCommandService.logs.isEmpty ? persistedFallbackLogs : tunnelCommandService.logs
    }

    private var displayedLogs: [TunnelLogItem] {
        let query = logSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return sourceLogs.reversed().filter { item in
            guard logLevelFilter.matches(level: item.level) else { return false }
            if query.isEmpty { return true }
            return item.message.lowercased().contains(query)
        }
    }

    private var displayedConnections: [TunnelConnectionItem] {
        TunnelCommandService.filterConnections(
            tunnelCommandService.connections,
            activeOnly: connectionActiveOnly,
            query: connectionSearchText,
            proxies: configManager.proxies
        )
    }

    private var headerLeading: HiddifyPageHeaderLeading {
        if embedded { return .none }
        return presentedAsSheet ? .close : .back
    }

    var body: some View {
        HiddifyPageScaffold(
            title: L("logs_and_monitor"),
            leading: headerLeading,
            hidesTabBar: !embedded && !presentedAsSheet,
            scrollable: false
        ) {
            coreLogLevelMenu
            if tunnelCommandService.isConnectedToCore {
                HiddifyBadge(text: L("core_ipc_connected"), tint: HiddifyPalette.connectedEmerald)
            }
        } content: {
            VStack(spacing: 12) {
                telemetryCard
                    .padding(.horizontal, 16)

                subTabPicker
                    .padding(.horizontal, 16)

                if activeTab == .logs {
                    logsSection
                } else {
                    connectionsSection
                }
            }
            .padding(.top, 8)
        }
        .sheet(item: $selectedConnection) { item in
            CoreConnectionDetailSheet(
                item: item,
                proxies: configManager.proxies,
                onCreateRule: { type, value, policy in
                    applyQuickRule(type: type, value: value, policy: policy)
                }
            )
            .hiddifySheetBackground()
        }
        .sheet(item: $diagnosticExportItem) { item in
            DiagnosticShareSheet(url: item.url)
                .ignoresSafeArea()
        }
        .onAppear {
            loadPersistedFallbackLogs()
        }
        .onChange(of: tunnelCommandService.isConnectedToCore) { _, _ in
            loadPersistedFallbackLogs()
        }
        .onChange(of: exportErrorMessage) { _, msg in
            guard let msg, !msg.isEmpty else { return }
            ruleToastMessage = msg
            showRuleToast = true
            exportErrorMessage = nil
        }
        .toast(isPresented: $showRuleToast, message: ruleToastMessage, type: .success)
    }

    private var coreLogLevelMenu: some View {
        let current = CoreLogLevel.normalize(configManager.coreLogLevel)
        let tint = current == CoreLogLevel.debug.rawValue ? HiddifyPalette.connectingAmber : HiddifyPalette.brandIndigo
        return Menu {
            ForEach(CoreLogLevel.allCases, id: \.self) { level in
                Button {
                    configManager.coreLogLevel = level.rawValue
                    if level == .debug {
                        ruleToastMessage = L("debug_log_active_hint")
                        showRuleToast = true
                    }
                    HiddifyHaptics.impact(.light)
                } label: {
                    Label(
                        levelDisplayName(level),
                        systemImage: current == level.rawValue ? "checkmark" : ""
                    )
                }
            }
        } label: {
            Text(current.uppercased())
                .font(.caption2.weight(.bold).monospaced())
                .foregroundStyle(tint)
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .background(
                    Capsule().fill(
                        HiddifyPalette.pillBackground(tint, scheme: colorScheme, trueBlack: themeManager.isTrueBlack)
                    )
                )
                .overlay(
                    Capsule().stroke(
                        HiddifyPalette.pillBorder(tint, scheme: colorScheme, trueBlack: themeManager.isTrueBlack),
                        lineWidth: 1
                    )
                )
        }
        .accessibilityLabel(L("core_log_level"))
    }

    private func levelDisplayName(_ level: CoreLogLevel) -> String {
        switch level {
        case .warn: return L("log_level_warn")
        case .info: return L("log_level_info")
        case .debug: return L("log_level_debug")
        }
    }

    private func loadPersistedFallbackLogs() {
        DispatchQueue.global(qos: .utility).async {
            let entries = PersistentDiagnosticLogStore.shared.readRecentEntries(limit: 400)
            let mapped = entries.map { TunnelLogItem(timestamp: $0.timestamp, level: $0.level, message: $0.message) }
            DispatchQueue.main.async {
                persistedFallbackLogs = mapped
            }
        }
    }

    private func exportDiagnostics() {
        do {
            let url = try DiagnosticBundleExporter.writeTemporaryExportFile(
                config: configManager,
                vpn: vpnManager,
                command: tunnelCommandService
            )
            diagnosticExportItem = DiagnosticExportFileItem(url: url)
            HiddifyHaptics.notify(.success)
        } catch {
            exportErrorMessage = error.localizedDescription
            HiddifyHaptics.notify(.error)
        }
    }

    private var telemetryCard: some View {
        let st = tunnelCommandService.status
        return HiddifyCard(cornerRadius: 18, padding: 14) {
            VStack(spacing: 10) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(L("live_traffic"))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text("↓ \(ConnectionMonitor.formatBytes(Double(st.downlinkSpeed)))/s")
                            .font(.subheadline.weight(.bold).monospacedDigit())
                            .foregroundStyle(HiddifyPalette.connectedEmerald)
                    }
                    Spacer()
                    VStack(alignment: .center, spacing: 2) {
                        Text("↑")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text("\(ConnectionMonitor.formatBytes(Double(st.uplinkSpeed)))/s")
                            .font(.subheadline.weight(.bold).monospacedDigit())
                            .foregroundStyle(HiddifyPalette.brandIndigo)
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 2) {
                        Text(L("connections_count"))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text("\(st.connectionsIn)")
                            .font(.subheadline.weight(.bold).monospacedDigit())
                            .foregroundStyle(.primary)
                    }
                }

                SparklineView(data: tunnelCommandService.downloadHistory, color: HiddifyPalette.connectedEmerald)
                    .frame(height: 54)
            }
        }
    }

    private var subTabPicker: some View {
        HiddifySegmentedBar(
            options: [
                (MonitorSubTab.logs, L("logs")),
                (MonitorSubTab.connections, "\(L("connections_count")) (\(displayedConnections.count))")
            ],
            selection: $activeTab
        )
    }

    // MARK: - Logs Tab

    private var logsSection: some View {
        VStack(spacing: 10) {
            HStack(spacing: 8) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(LogLevelFilter.allCases, id: \.self) { level in
                            let selected = logLevelFilter == level
                            Button {
                                logLevelFilter = level
                                HiddifyHaptics.impact(.light)
                            } label: {
                                Text(level.displayLabel)
                                    .font(.caption2.weight(.bold))
                                    .lineLimit(1)
                                    .fixedSize()
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 6)
                                    .background(
                                        Capsule()
                                            .fill(selected ? HiddifyPalette.solidIndigo : HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack))
                                    )
                                    .overlay(
                                        Capsule()
                                            .stroke(selected ? .clear : HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                                    )
                                    .foregroundStyle(selected ? Color.white : HiddifyPalette.unselectedLabel(colorScheme))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                Button {
                    if !isLogPaused {
                        pausedLogsSnapshot = tunnelCommandService.logs.isEmpty ? persistedFallbackLogs : tunnelCommandService.logs
                    }
                    isLogPaused.toggle()
                    HiddifyHaptics.impact(.light)
                } label: {
                    Image(systemName: isLogPaused ? "play.fill" : "pause.fill")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(isLogPaused ? HiddifyPalette.connectingAmber : Color.primary)
                        .frame(width: 30, height: 30)
                        .background(Circle().fill(HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack)))
                        .overlay(Circle().stroke(HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1))
                }
                .buttonStyle(.plain)
                .accessibilityLabel(isLogPaused ? L("resume") : L("pause"))

                Button {
                    let text = displayedLogs
                        .map { "[\(Self.timeFormatter.string(from: $0.timestamp))] [\(levelBadge(for: $0.level).0)] \($0.message)" }
                        .joined(separator: "\n")
                    UIPasteboard.general.string = text
                    copiedLogs = true
                    HiddifyHaptics.notify(.success)
                } label: {
                    Image(systemName: copiedLogs ? "checkmark" : "doc.on.doc")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(copiedLogs ? HiddifyPalette.connectedEmerald : Color.primary)
                        .frame(width: 30, height: 30)
                        .background(Circle().fill(HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack)))
                        .overlay(Circle().stroke(HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1))
                }
                .buttonStyle(.plain)
                .accessibilityLabel(copiedLogs ? L("copied") : L("copy"))
                .disabled(displayedLogs.isEmpty)
                .task(id: copiedLogs) {
                    guard copiedLogs else { return }
                    try? await Task.sleep(for: .seconds(1.5))
                    guard !Task.isCancelled else { return }
                    copiedLogs = false
                }

                Button {
                    exportDiagnostics()
                } label: {
                    Image(systemName: "square.and.arrow.up")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(HiddifyPalette.brandIndigo)
                        .frame(width: 30, height: 30)
                        .background(Circle().fill(HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack)))
                        .overlay(Circle().stroke(HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1))
                }
                .buttonStyle(.plain)
                .accessibilityLabel(L("export_diagnostics"))

                Button {
                    tunnelCommandService.clearLogs()
                    pausedLogsSnapshot = []
                    persistedFallbackLogs = []
                    HiddifyHaptics.impact(.light)
                } label: {
                    Image(systemName: "trash")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(HiddifyPalette.errorRose)
                        .frame(width: 30, height: 30)
                        .background(Circle().fill(HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack)))
                        .overlay(Circle().stroke(HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1))
                }
                .buttonStyle(.plain)
                .accessibilityLabel(L("delete"))
            }
            .padding(.horizontal, 16)

            HiddifySearchField(placeholder: L("search_logs"), text: $logSearchText, font: .caption)
                .padding(.horizontal, 16)

            if CoreLogLevel.normalize(configManager.coreLogLevel) == CoreLogLevel.debug.rawValue {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.caption2)
                        .foregroundStyle(HiddifyPalette.connectingAmber)
                    Text(L("debug_log_active_hint"))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(HiddifyPalette.pillBackground(HiddifyPalette.connectingAmber, scheme: colorScheme, trueBlack: themeManager.isTrueBlack))
                )
                .padding(.horizontal, 16)
            }

            ScrollView {
                LazyVStack(spacing: 0) {
                    if displayedLogs.isEmpty {
                        HiddifyEmptyStateView(
                            icon: "doc.text.magnifyingglass",
                            title: L("no_logs"),
                            tint: HiddifyPalette.idleSlate
                        )
                    } else {
                        ForEach(displayedLogs) { entry in
                            let (label, color) = levelBadge(for: entry.level)
                            HStack(alignment: .top, spacing: 8) {
                                Text(Self.timeFormatter.string(from: entry.timestamp))
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                                Text(label)
                                    .font(.caption2.weight(.bold).monospaced())
                                    .foregroundStyle(color)
                                    .frame(minWidth: 42, alignment: .leading)
                                Text(entry.message)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.primary)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .textSelection(.enabled)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            Divider().padding(.horizontal, 12)
                        }
                    }
                }
                .background(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .fill(HiddifyPalette.surface(colorScheme, trueBlack: themeManager.isTrueBlack))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .stroke(HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                )
                .padding(.horizontal, 16)
                .padding(.bottom, 20)
            }
            .scrollDismissesKeyboard(.interactively)
        }
    }

    // MARK: - Connections Tab

    private var connectionsSection: some View {
        VStack(spacing: 10) {
            HStack(spacing: 8) {
                HiddifySearchField(placeholder: L("search_connections"), text: $connectionSearchText, font: .caption)

                Button {
                    connectionActiveOnly.toggle()
                    HiddifyHaptics.impact(.light)
                } label: {
                    Text(connectionActiveOnly ? L("active") : L("all"))
                        .font(.caption.weight(.bold))
                        .foregroundStyle(connectionActiveOnly ? HiddifyPalette.brandIndigo : HiddifyPalette.unselectedLabel(colorScheme))
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(
                            Capsule()
                                .fill(
                                    connectionActiveOnly
                                        ? HiddifyPalette.pillBackground(HiddifyPalette.brandIndigo, scheme: colorScheme, trueBlack: themeManager.isTrueBlack)
                                        : HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack)
                                )
                        )
                        .overlay(
                            Capsule()
                                .stroke(
                                    connectionActiveOnly
                                        ? HiddifyPalette.pillBorder(HiddifyPalette.brandIndigo, scheme: colorScheme, trueBlack: themeManager.isTrueBlack)
                                        : HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack),
                                    lineWidth: 1
                                )
                        )
                }
                .buttonStyle(.plain)

                if tunnelCommandService.isConnectedToCore && !displayedConnections.isEmpty {
                    Button {
                        tunnelCommandService.closeAllConnections()
                        HiddifyHaptics.impact(.medium)
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.subheadline)
                            .foregroundStyle(HiddifyPalette.errorRose)
                            .frame(width: 32, height: 32)
                            .background(
                                Circle()
                                    .fill(HiddifyPalette.pillBackground(HiddifyPalette.errorRose, scheme: colorScheme, trueBlack: themeManager.isTrueBlack))
                            )
                            .overlay(
                                Circle()
                                    .stroke(HiddifyPalette.pillBorder(HiddifyPalette.errorRose, scheme: colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(L("close_connection"))
                }
            }
            .padding(.horizontal, 16)

            ScrollView {
                LazyVStack(spacing: 8) {
                    if displayedConnections.isEmpty {
                        HiddifyCard(padding: 12) {
                            HiddifyEmptyStateView(
                                icon: "network.slash",
                                title: L("no_connections"),
                                tint: HiddifyPalette.idleSlate
                            )
                        }
                    } else {
                        ForEach(displayedConnections) { conn in
                            connectionCard(conn)
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 20)
            }
            .scrollDismissesKeyboard(.interactively)
        }
    }

    private func connectionCard(_ conn: TunnelConnectionItem) -> some View {
        let displayChain = conn.chain
            .map { TunnelCommandService.resolveDisplayOutboundName(outboundTag: $0, proxies: configManager.proxies) }
            .joined(separator: " → ")

        return HiddifyCard(cornerRadius: 14, padding: 12) {
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 5) {
                    Text(conn.displayDestination)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)

                    HStack(spacing: 5) {
                        HiddifyBadge(text: conn.network.uppercased(), tint: .secondary)
                        if !conn.rule.isEmpty {
                            HiddifyBadge(text: conn.rule, tint: HiddifyPalette.brandIndigo)
                        }
                        Text(displayChain.isEmpty ? conn.outbound : displayChain)
                            .font(.caption2.weight(.semibold).monospaced())
                            .foregroundStyle(HiddifyPalette.connectedEmerald)
                            .lineLimit(1)
                    }
                }

                Spacer()

                VStack(alignment: .trailing, spacing: 4) {
                    Text("↓ \(ConnectionMonitor.formatBytes(Double(conn.downlinkTotal)))")
                        .font(.caption2.weight(.bold).monospaced())
                        .foregroundStyle(.primary)
                    if !conn.isClosed {
                        Button {
                            tunnelCommandService.closeConnection(id: conn.id)
                            HiddifyHaptics.impact(.light)
                        } label: {
                            Text(L("close_connection"))
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(HiddifyPalette.errorRose)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .contentShape(Rectangle())
            .onTapGesture { selectedConnection = conn }
        }
        .contextMenu {
            if let candidate = Rule.extractRuleCandidate(domain: conn.domain, destination: conn.displayDestination) {
                Button {
                    applyQuickRule(type: candidate.primaryType, value: candidate.primaryValue, policy: .proxy)
                } label: {
                    Label("\(L("policy_proxy")): \(candidate.primaryValue)", systemImage: "globe")
                }
                Button {
                    applyQuickRule(type: candidate.primaryType, value: candidate.primaryValue, policy: .direct)
                } label: {
                    Label("\(L("policy_direct")): \(candidate.primaryValue)", systemImage: "arrow.right")
                }
                Button {
                    applyQuickRule(type: candidate.primaryType, value: candidate.primaryValue, policy: .reject)
                } label: {
                    Label("\(L("policy_reject")): \(candidate.primaryValue)", systemImage: "nosign")
                }
            }
            if !conn.isClosed {
                Divider()
                Button(role: .destructive) {
                    tunnelCommandService.closeConnection(id: conn.id)
                } label: {
                    Label(L("close_connection"), systemImage: "xmark.circle")
                }
            }
        }
    }

    private func applyQuickRule(type: RuleType, value: String, policy: RulePolicy) {
        configManager.upsertPriorityRule(type: type, value: value, policy: policy)
        ruleToastMessage = String(format: L("rule_created_toast_format"), value, ConfigView.localizedPolicyLabel(for: policy))
        showRuleToast = true
        HiddifyHaptics.notify(.success)
    }

    private func levelBadge(for level: Int32) -> (String, Color) {
        if level <= 2 { return ("ERROR", HiddifyPalette.errorRose) }
        if level == 3 { return ("WARN", HiddifyPalette.connectingAmber) }
        if level >= 5 { return ("DEBUG", HiddifyPalette.brandIndigo) }
        return ("INFO", HiddifyPalette.connectedEmerald)
    }

    private static let timeFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        return df
    }()
}

// MARK: - Connection Detail Sheet

private struct CoreConnectionDetailSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let item: TunnelConnectionItem
    let proxies: [ProxyServer]
    let onCreateRule: (RuleType, String, RulePolicy) -> Void

    @State private var useExactDomain = false

    private var candidate: ConnectionRuleCandidate? {
        Rule.extractRuleCandidate(domain: item.domain, destination: item.displayDestination)
    }

    private var chainText: String {
        item.chain
            .map { TunnelCommandService.resolveDisplayOutboundName(outboundTag: $0, proxies: proxies) }
            .joined(separator: " → ")
    }

    var body: some View {
        HiddifyPageScaffold(
            title: L("connection_detail"),
            leading: .close
        ) {
            HiddifySectionCard(title: L("details")) {
                HiddifyInfoRow(label: L("connection_destination"), value: item.displayDestination, selectable: true)
                Divider()
                HiddifyInfoRow(label: L("connection_network"), value: item.network.uppercased())
                Divider()
                HiddifyInfoRow(label: L("connection_inbound"), value: item.inbound)
                if !item.protocolName.isEmpty {
                    Divider()
                    HiddifyInfoRow(label: L("connection_protocol"), value: item.protocolName)
                }
            }

            if let candidate {
                let targetType: RuleType = (useExactDomain && candidate.exactDomainValue != nil)
                    ? .domain
                    : candidate.primaryType
                let targetValue = (useExactDomain ? candidate.exactDomainValue : nil) ?? candidate.primaryValue

                HiddifySectionCard(title: L("quick_rule_from_conn"), badge: ConfigView.localizedRuleTypeLabel(for: targetType)) {
                    if let exact = candidate.exactDomainValue {
                        HiddifySegmentedBar(
                            options: [
                                (false, "\(L("rule_match_suffix")) · \(candidate.primaryValue)"),
                                (true, "\(L("rule_match_exact")) · \(exact)")
                            ],
                            selection: $useExactDomain
                        )
                    } else {
                        Text(targetValue)
                            .font(.caption.weight(.semibold).monospaced())
                            .foregroundStyle(.primary)
                    }

                    HStack(spacing: 8) {
                        quickRulePolicyButton(
                            title: L("policy_proxy"),
                            tint: HiddifyPalette.brandIndigo
                        ) {
                            onCreateRule(targetType, targetValue, .proxy)
                            dismiss()
                        }
                        quickRulePolicyButton(
                            title: L("policy_direct"),
                            tint: HiddifyPalette.connectingAmber
                        ) {
                            onCreateRule(targetType, targetValue, .direct)
                            dismiss()
                        }
                        quickRulePolicyButton(
                            title: L("policy_reject"),
                            tint: HiddifyPalette.errorRose
                        ) {
                            onCreateRule(targetType, targetValue, .reject)
                            dismiss()
                        }
                    }
                }
            }

            HiddifySectionCard(title: L("routing")) {
                HiddifyInfoRow(label: L("connection_rule"), value: item.rule.isEmpty ? "-" : item.rule, valueTint: HiddifyPalette.brandIndigo)
                Divider()
                HiddifyInfoRow(label: L("chain"), value: chainText.isEmpty ? item.outbound : chainText, valueTint: HiddifyPalette.connectedEmerald)
            }

            HiddifySectionCard(title: L("subscription_traffic")) {
                HiddifyInfoRow(label: "↓", value: ConnectionMonitor.formatBytes(Double(item.downlinkTotal)), valueTint: HiddifyPalette.connectedEmerald)
                Divider()
                HiddifyInfoRow(label: "↑", value: ConnectionMonitor.formatBytes(Double(item.uplinkTotal)), valueTint: HiddifyPalette.brandIndigo)
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private func quickRulePolicyButton(
        title: String,
        tint: Color,
        action: @escaping () -> Void
    ) -> some View {
        Button {
            action()
        } label: {
            Text(title)
                .font(.caption.weight(.bold))
                .foregroundStyle(tint)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 9)
                .background(
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .fill(HiddifyPalette.pillBackground(tint, scheme: colorScheme, trueBlack: themeManager.isTrueBlack))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .stroke(HiddifyPalette.pillBorder(tint, scheme: colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                )
        }
        .buttonStyle(.plain)
    }
}

struct DiagnosticShareSheet: UIViewControllerRepresentable {
    let url: URL

    func makeUIViewController(context: Context) -> UIActivityViewController {
        let controller = UIActivityViewController(activityItems: [url], applicationActivities: nil)
        if let popover = controller.popoverPresentationController {
            popover.sourceView = UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .flatMap(\.windows)
                .first { $0.isKeyWindow }
            if let sourceView = popover.sourceView {
                popover.sourceRect = CGRect(x: sourceView.bounds.midX, y: sourceView.bounds.midY, width: 1, height: 1)
                popover.permittedArrowDirections = []
            }
        }
        return controller
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}
