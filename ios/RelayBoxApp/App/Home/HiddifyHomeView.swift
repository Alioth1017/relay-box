import SwiftUI

struct HiddifyHomeView: View {
    var onOpenProxies: () -> Void
    var onOpenMonitor: () -> Void

    @Environment(\.colorScheme) var colorScheme
    @EnvironmentObject private var vpnManager: VPNManager
    @EnvironmentObject var configManager: ConfigManager
    @EnvironmentObject var tunnelCommandService: TunnelCommandService
    @EnvironmentObject var themeManager: ThemeManager

    @StateObject var exitIPService = ExitIPCheckService()
    @State var revealFullExitIP = false
    @State var showingQuickSwitcher = false
    @State private var diagnosticExportItem: MonitorView.DiagnosticExportFileItem?
    @State private var exportErrorMessage: String?
    @State private var autoExitIPTask: Task<Void, Never>?
    @State private var alertMessage: AppAlertMessage?
    @State private var showToast = false
    @State private var toastMessage = ""
    @State private var toastType: ToastView.ToastType = .success

    init(
        onOpenProxies: @escaping () -> Void,
        onOpenMonitor: @escaping () -> Void
    ) {
        self.onOpenProxies = onOpenProxies
        self.onOpenMonitor = onOpenMonitor
    }

    var isEffectiveAutoMode: Bool {
        configManager.autoSelectOutbound
    }

    var activeServer: ProxyServer? {
        if isEffectiveAutoMode {
            if let resolvedID = tunnelCommandService.activeResolvedServerID,
               let resolved = configManager.proxies.first(where: { $0.id == resolvedID }) {
                return resolved
            }
            let pool = configManager.proxies(for: configManager.activeProfileId)
            let candidates = pool.isEmpty ? configManager.proxies : pool
            if let best = candidates
                .compactMap({ s -> (ProxyServer, Int)? in
                    guard let ms = configManager.serverLatencies[s.id], ms > 0 else { return nil }
                    return (s, ms)
                })
                .min(by: { $0.1 < $1.1 })?.0 {
                return best
            }
            if let selectedId = configManager.selectedServerId,
               let selected = configManager.proxies.first(where: { $0.id == selectedId }) {
                return selected
            }
            return candidates.first
        }
        guard let selectedId = configManager.selectedServerId else {
            return configManager.proxies(for: configManager.activeProfileId).first ?? configManager.proxies.first
        }
        return configManager.proxies.first(where: { $0.id == selectedId }) ?? configManager.proxies.first
    }

    var activeServerLatency: Int? {
        guard let server = activeServer else { return nil }
        return configManager.serverLatencies[server.id]
    }

    private var primaryQuotaSubscription: ServerSubscription? {
        if let subId = activeServer?.subscriptionId,
           let matched = configManager.subscriptions.first(where: { $0.id == subId }) {
            return matched
        }
        return configManager.activeSubscription ?? configManager.subscriptions.first
    }

    private var statusDotColor: Color {
        switch vpnManager.status {
        case .connected: return HiddifyPalette.connectedEmerald
        case .connecting, .reasserting, .disconnecting: return HiddifyPalette.connectingAmber
        default:
            return (vpnManager.connectionError?.isEmpty == false)
                ? HiddifyPalette.errorRose
                : HiddifyPalette.brandIndigo
        }
    }

    private var connectionAccessibilityValue: String {
        switch vpnManager.status {
        case .connected:
            return L("connected")
        case .connecting, .reasserting:
            return L("connecting_status")
        case .disconnecting:
            return L("disconnecting_status")
        default:
            return (vpnManager.connectionError?.isEmpty == false) ? L("error") : L("not_connected")
        }
    }

    private var routingModeBinding: Binding<ConfigManager.RunningMode> {
        Binding(
            get: { configManager.runningMode },
            set: { newMode in
                guard newMode != configManager.runningMode else { return }
                configManager.setRunningMode(newMode)
                let label: String
                switch newMode {
                case .config: label = L("rules")
                case .proxy: label = L("global")
                case .direct: label = L("direct")
                }
                presentToast(String(format: L("routing_mode_switched_format"), label), type: .info)
            }
        )
    }

    var body: some View {
        ZStack {
            HiddifyPalette.canvas(colorScheme, trueBlack: themeManager.isTrueBlack)
                .ignoresSafeArea()

            VStack(spacing: 0) {
                topBar
                    .padding(.horizontal, 16)
                    .padding(.top, 10)
                    .padding(.bottom, 6)

                ScrollView(showsIndicators: false) {
                    VStack(spacing: 14) {
                        if configManager.proxies.isEmpty && configManager.subscriptions.isEmpty {
                            emptyOnboardingCard
                        }

                        if let error = vpnManager.connectionError, !error.isEmpty {
                            errorBanner(error)
                        }

                        HiddifyConnectionButton(
                            status: vpnManager.status,
                            connectedDate: vpnManager.connectedDate,
                            hasError: vpnManager.connectionError?.isEmpty == false,
                            onTap: toggleVPNAction
                        )
                        .padding(.vertical, 12)
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel(vpnManager.isConnected ? L("tap_to_disconnect") : L("tap_to_connect"))
                        .accessibilityValue(connectionAccessibilityValue)
                        .accessibilityAddTraits(.isButton)
                        .accessibilityAction {
                            toggleVPNAction()
                        }

                        // Primary 3-mode routing bar directly under power button
                        HiddifySegmentedBar(
                            options: [
                                (ConfigManager.RunningMode.config, L("rules")),
                                (ConfigManager.RunningMode.proxy, L("global")),
                                (ConfigManager.RunningMode.direct, L("direct"))
                            ],
                            selection: routingModeBinding,
                            activeTint: HiddifyPalette.solidEmerald
                        )

                        if activeServer != nil || vpnManager.isConnected {
                            routePathCard
                        }

                        telemetryDockCard
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 8)
                    .padding(.bottom, 24)
                }
            }
        }
        .toolbar(.hidden, for: .navigationBar)
        .alert(
            alertMessage?.title ?? L("error"),
            isPresented: Binding(
                get: { alertMessage != nil },
                set: { if !$0 { alertMessage = nil } }
            ),
            presenting: alertMessage
        ) { _ in
            Button(L("ok"), role: .cancel) { alertMessage = nil }
        } message: { item in
            Text(item.message)
        }
        .sheet(isPresented: $showingQuickSwitcher) {
            HiddifyQuickNodeSwitcherSheet(onOpenAllNodes: onOpenProxies)
                .hiddifySheetBackground()
        }
        .sheet(item: $diagnosticExportItem) { item in
            DiagnosticShareSheet(url: item.url)
        }
        .alert(
            L("export_diagnostics"),
            isPresented: Binding(
                get: { exportErrorMessage != nil },
                set: { if !$0 { exportErrorMessage = nil } }
            )
        ) {
            Button(L("ok"), role: .cancel) { exportErrorMessage = nil }
        } message: {
            Text(exportErrorMessage ?? "")
        }
        .toast(isPresented: $showToast, message: toastMessage, type: toastType)
        .onChange(of: vpnManager.status) { _, newStatus in
            if newStatus == .connected {
                scheduleAutoExitIPCheck(delaySeconds: 1.6)
            } else if newStatus == .disconnected || newStatus == .invalid {
                autoExitIPTask?.cancel()
                autoExitIPTask = nil
                exitIPService.clear()
                revealFullExitIP = false
            }
        }
        .onChange(of: configManager.selectedServerId) { _, _ in
            exitIPService.clear()
            revealFullExitIP = false
            if vpnManager.status == .connected {
                scheduleAutoExitIPCheck(delaySeconds: 1.6)
            }
        }
        .onChange(of: tunnelCommandService.activeResolvedServerID) { _, newID in
            guard newID != nil, vpnManager.status == .connected else { return }
            exitIPService.clear()
            revealFullExitIP = false
            scheduleAutoExitIPCheck(delaySeconds: 1.8)
        }
        .onDisappear {
            autoExitIPTask?.cancel()
            autoExitIPTask = nil
        }
    }

    private func scheduleAutoExitIPCheck(delaySeconds: Double) {
        autoExitIPTask?.cancel()
        guard configManager.autoCheckExitIP, configManager.runningMode != .direct else { return }
        autoExitIPTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(delaySeconds))
            guard !Task.isCancelled,
                  vpnManager.status == .connected,
                  configManager.autoCheckExitIP,
                  configManager.runningMode != .direct else {
                return
            }
            exitIPService.checkNow()
        }
    }

    // MARK: - Top Bar

    private var topBar: some View {
        let controlSurface = HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack)
        let controlBorder = HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack)
        let controlShadow = colorScheme == .light ? HiddifyPalette.shadowColor(colorScheme) : .clear

        return HStack(spacing: 8) {
            HStack(spacing: 8) {
                Circle()
                    .fill(statusDotColor)
                    .frame(width: 9, height: 9)
                Text(L("app_name"))
                    .font(.title3.weight(.bold))
                    .foregroundStyle(.primary)
            }

            Spacer()

            if !configManager.refreshingSubscriptionIDs.isEmpty {
                ProgressView()
                    .scaleEffect(0.72)
                    .frame(width: 32, height: 32)
                    .background(Circle().fill(controlSurface))
                    .overlay(Circle().stroke(controlBorder, lineWidth: 1))
                    .shadow(color: controlShadow, radius: 4, x: 0, y: 2)
            }

            if let sub = primaryQuotaSubscription {
                Button {
                    configManager.pendingProxySubscriptionId = sub.id
                    HiddifyHaptics.impact(.light)
                    onOpenProxies()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "link.circle.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(HiddifyPalette.brandViolet)
                        if let total = sub.totalBytes, total > 0 {
                            let used = max(0, (sub.uploadBytes ?? 0) + (sub.downloadBytes ?? 0))
                            let remaining = max(0, total - used)
                            Text(ConnectionMonitor.formatBytes(Double(remaining)))
                                .font(.caption2.weight(.bold).monospacedDigit())
                                .foregroundStyle(.primary)
                        } else {
                            Text(sub.name)
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                        }
                        if let expireAt = sub.expireAt {
                            let days = Calendar.current.dateComponents([.day], from: Date(), to: expireAt).day ?? 0
                            Text("· \(days < 0 ? L("expired") : String(format: L("days_remaining_format"), days))")
                                .font(.caption2.weight(.semibold))
                                .lineLimit(1)
                                .minimumScaleFactor(0.85)
                                .foregroundStyle(days < 0 ? HiddifyPalette.errorRose : (days <= 7 ? HiddifyPalette.connectingAmber : HiddifyPalette.connectedEmerald))
                        }
                    }
                    .padding(.horizontal, 11)
                    .padding(.vertical, 7)
                    .background(Capsule().fill(controlSurface))
                    .overlay(Capsule().stroke(controlBorder, lineWidth: 1))
                    .shadow(color: controlShadow, radius: 4, x: 0, y: 2)
                }
                .buttonStyle(.plain)
            }
        }
    }

    // MARK: - Onboarding & Error Banners

    private var emptyOnboardingCard: some View {
        HiddifyCard(cornerRadius: 20, padding: 18) {
            VStack(spacing: 12) {
                Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                    .font(.system(size: 38))
                    .foregroundStyle(HiddifyPalette.brandIndigo)
                Text(L("no_profiles_title"))
                    .font(.headline)
                Text(L("no_profiles_subtitle"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                HStack(spacing: 10) {
                    Button {
                        importFromClipboard()
                    } label: {
                        Label(L("add_from_clipboard"), systemImage: "doc.on.clipboard")
                            .font(.caption.weight(.bold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(HiddifyPalette.brandGradient)
                            .foregroundStyle(.white)
                            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    }
                    .buttonStyle(.plain)

                    Button {
                        configManager.pendingOpenAddProfile = true
                        HiddifyHaptics.impact(.light)
                        onOpenProxies()
                    } label: {
                        Label(L("add_profile"), systemImage: "plus")
                            .font(.caption.weight(.bold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack))
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .stroke(HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                            )
                            .foregroundStyle(.primary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .frame(maxWidth: .infinity)
        }
    }

    private func errorBanner(_ message: String) -> some View {
        let advice = VPNErrorAdvisor.advise(
            errorMessage: message,
            serverCount: configManager.proxies.count,
            subscriptionCount: configManager.subscriptions.count
        )
        return HiddifyCard(cornerRadius: 16, padding: 12, borderColor: HiddifyPalette.errorRose.opacity(0.45)) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top, spacing: 10) {
                    Circle()
                        .fill(HiddifyPalette.errorRose)
                        .frame(width: 8, height: 8)
                        .padding(.top, 4)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(errorHintText(for: advice.hintKind))
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.primary)
                        Text(message)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Button {
                        vpnManager.connectionError = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(.secondary)
                            .padding(8)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(L("close"))
                }

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        errorActionButton(advice.primaryAction, isPrimary: true)
                        if let secondary = advice.secondaryAction {
                            errorActionButton(secondary, isPrimary: false)
                        }
                        HiddifyPillButton(
                            title: L("export_diagnostics"),
                            systemImage: "square.and.arrow.up",
                            tint: HiddifyPalette.unselectedLabel(colorScheme)
                        ) {
                            do {
                                let url = try DiagnosticBundleExporter.writeTemporaryExportFile(
                                    config: configManager,
                                    vpn: vpnManager,
                                    command: tunnelCommandService
                                )
                                diagnosticExportItem = MonitorView.DiagnosticExportFileItem(url: url)
                                HiddifyHaptics.notify(.success)
                            } catch {
                                exportErrorMessage = error.localizedDescription
                                HiddifyHaptics.notify(.error)
                            }
                        }
                    }
                }
            }
        }
    }

    private func errorHintText(for kind: VPNErrorAdvice.HintKind) -> String {
        switch kind {
        case .unreachableNode: return L("error_hint_unreachable")
        case .subscriptionIssue: return L("error_hint_subscription")
        case .coreConfigIssue: return L("error_hint_core")
        case .noServers: return L("error_hint_no_servers")
        }
    }

    private func errorActionButton(_ action: VPNErrorRecoveryAction, isPrimary: Bool) -> some View {
        let title: String
        let icon: String
        let tint: Color = isPrimary ? HiddifyPalette.brandIndigo : HiddifyPalette.unselectedLabel(colorScheme)
        switch action {
        case .testAndSwitchNode:
            title = L("error_action_ping_switch")
            icon = "bolt.horizontal.fill"
        case .refreshSubscriptions:
            title = L("error_action_refresh_sub")
            icon = "arrow.clockwise"
        case .openLogs:
            title = L("error_action_open_logs")
            icon = "doc.text.magnifyingglass"
        case .addProfile:
            title = L("add_profile")
            icon = "plus.circle.fill"
        }
        return HiddifyPillButton(title: title, systemImage: icon, tint: tint) {
            performRecoveryAction(action)
        }
    }

    private func performRecoveryAction(_ action: VPNErrorRecoveryAction) {
        switch action {
        case .testAndSwitchNode:
            configManager.testAllLatencies()
            showingQuickSwitcher = true
        case .refreshSubscriptions:
            guard !configManager.subscriptions.isEmpty else {
                configManager.pendingOpenAddProfile = true
                onOpenProxies()
                return
            }
            for sub in configManager.subscriptions {
                configManager.refreshSubscription(sub.id)
            }
            presentToast(L("importing_subscription"), type: .info)
        case .openLogs:
            onOpenMonitor()
        case .addProfile:
            configManager.pendingOpenAddProfile = true
            onOpenProxies()
        }
    }

    // MARK: - Actions

    func presentToast(_ message: String, type: ToastView.ToastType) {
        toastMessage = message
        toastType = type
        showToast = true
    }

    private func toggleVPNAction() {
        HiddifyHaptics.impact(.medium)
        if vpnManager.isConnected {
            vpnManager.disconnect()
            return
        }
        guard let server = activeServer else {
            alertMessage = AppAlertMessage(title: L("error"), message: L("no_servers_tip"))
            return
        }
        if !configManager.autoSelectOutbound && configManager.selectedServerId != server.id {
            configManager.selectServer(id: server.id)
        }
        vpnManager.connect(with: server)
    }

    private func importFromClipboard() {
        ProfileImportCoordinator.importFromClipboard(
            configManager: configManager,
            onToast: { presentToast($0, type: $1) },
            onAlert: { alertMessage = $0 }
        )
    }
}
