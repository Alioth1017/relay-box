import SwiftUI

struct HiddifyHomeView: View {
    var embedded = false
    var onOpenProxies: () -> Void
    var onOpenMonitor: () -> Void

    @Environment(\.colorScheme) var colorScheme
    @EnvironmentObject private var vpnManager: VPNManager
    @EnvironmentObject var configManager: ConfigManager
    @EnvironmentObject var tunnelCommandService: TunnelCommandService
    @EnvironmentObject private var runtimeCoordinator: RuntimeCoordinator
    @EnvironmentObject var themeManager: ThemeManager
    @EnvironmentObject private var remoteNodeStore: RelayBoxRemoteNodeStore

    @StateObject var exitIPService = ExitIPCheckService()
    @State var revealFullExitIP = false
    @State private var isRefreshingSubscription = false
    @State var activeSheet: ActiveSheet?
    @State private var pendingSheetAction: (() -> Void)?
    @State private var showingImporter = false
    @State private var alertMessage: AppAlertMessage?
    @State private var showToast = false
    @State private var toastMessage = ""
    @State private var toastType: ToastView.ToastType = .success

    init(
        embedded: Bool = false,
        onOpenProxies: @escaping () -> Void,
        onOpenMonitor: @escaping () -> Void
    ) {
        self.embedded = embedded
        self.onOpenProxies = onOpenProxies
        self.onOpenMonitor = onOpenMonitor
    }

    enum ActiveSheet: Identifiable {
        case quickSettings
        case profiles
        case addProfile
        case qrScanner
        case manualInput
        case warpSettings

        var id: String {
            switch self {
            case .quickSettings: return "quickSettings"
            case .profiles: return "profiles"
            case .addProfile: return "addProfile"
            case .qrScanner: return "qrScanner"
            case .manualInput: return "manualInput"
            case .warpSettings: return "warpSettings"
            }
        }
    }

    var activeServer: ProxyServer? {
        if tunnelCommandService.isAutoGroupSelected,
           let resolvedID = tunnelCommandService.activeResolvedServerID,
           let resolved = configManager.proxies.first(where: { $0.id == resolvedID }) {
            return resolved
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
                        } else if let activeSub = configManager.activeSubscription,
                                  let total = activeSub.totalBytes, total > 0 {
                            quotaStrip(for: activeSub, total: total)
                        }

                        if !remoteNodeStore.nodes.isEmpty {
                            remoteGatewayQuickCard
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
                        .padding(.vertical, 14)
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel(vpnManager.isConnected ? L("tap_to_disconnect") : L("tap_to_connect"))
                        .accessibilityValue(connectionAccessibilityValue)
                        .accessibilityAddTraits(.isButton)
                        .accessibilityAction {
                            toggleVPNAction()
                        }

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
        .sheet(item: $activeSheet, onDismiss: {
            let next = pendingSheetAction
            pendingSheetAction = nil
            next?()
        }) { sheet in
            switch sheet {
            case .quickSettings:
                HiddifyQuickSettingsSheet()
                    .hiddifySheetBackground()
            case .profiles:
                HiddifyProfilesSheetView(
                    onAddProfile: {
                        pendingSheetAction = { activeSheet = .addProfile }
                        activeSheet = nil
                    },
                    onProfileSelected: {
                        presentToast(L("profile_switched"), type: .success)
                    }
                )
                .hiddifySheetBackground()
            case .addProfile:
                HiddifyAddProfileSheet(
                    onPasteImport: {
                        activeSheet = nil
                        importFromClipboard()
                    },
                    onScanQR: {
                        pendingSheetAction = { activeSheet = .qrScanner }
                        activeSheet = nil
                    },
                    onManualNode: {
                        pendingSheetAction = { activeSheet = .manualInput }
                        activeSheet = nil
                    },
                    onImportFile: {
                        pendingSheetAction = { showingImporter = true }
                        activeSheet = nil
                    },
                    onSubscriptionSubmitted: { urlString, name in
                        activeSheet = nil
                        handleSubscriptionImport(urlString: urlString, name: name)
                    }
                )
                .hiddifySheetBackground()
            case .qrScanner:
                QRScannerView { code in
                    handleImportedPayload(code)
                }
            case .manualInput:
                ServerEditView { server in
                    configManager.addServer(server)
                    presentToast(L("added_server_success"), type: .success)
                }
                .hiddifySheetBackground()
            case .warpSettings:
                WARPSettingsSheetView(configManager: configManager)
                    .hiddifySheetBackground()
            }
        }
        .fileImporter(
            isPresented: $showingImporter,
            allowedContentTypes: ProfileImportCoordinator.allowedImportContentTypes,
            allowsMultipleSelection: false
        ) { result in
            ProfileImportCoordinator.importFileResult(
                result,
                configManager: configManager,
                onToast: { presentToast($0, type: $1) },
                onAlert: { alertMessage = $0 }
            )
        }
        .onReceive(NotificationCenter.default.publisher(for: .macMenuImportConfig)) { _ in
            showingImporter = true
        }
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
        .alert(
            L("deep_link_import_title"),
            isPresented: Binding(
                get: { runtimeCoordinator.pendingDeepLinkAction != nil },
                set: { if !$0 { runtimeCoordinator.pendingDeepLinkAction = nil } }
            ),
            presenting: runtimeCoordinator.pendingDeepLinkAction
        ) { action in
            Button(L("cancel"), role: .cancel) {
                runtimeCoordinator.pendingDeepLinkAction = nil
            }
            Button(L("import")) {
                confirmDeepLinkAction(action)
                runtimeCoordinator.pendingDeepLinkAction = nil
            }
        } message: { action in
            switch action {
            case .importServer(let server):
                Text(String(format: L("deep_link_import_server_msg"), server.name, server.type.rawValue))
            case .importSubscription(let url):
                Text(String(format: L("deep_link_import_sub_msg"), AppGroupStorage.redactedHost(for: url)))
            case .pairRemoteNode(let payload):
                Text(String(
                    format: L("deep_link_pair_node_msg"),
                    AppGroupStorage.redactedHost(for: payload.url),
                    payload.spkiSHA256.map { String($0.prefix(16)) + "…" } ?? L("none")
                ))
            }
        }
        .toast(isPresented: $showToast, message: toastMessage, type: toastType)
        .onChange(of: vpnManager.status) { _, newStatus in
            if newStatus == .disconnected || newStatus == .invalid {
                exitIPService.clear()
                revealFullExitIP = false
            }
        }
        .onChange(of: configManager.selectedServerId) { _, _ in
            exitIPService.clear()
            revealFullExitIP = false
        }
    }

    // MARK: - Top Bar

    private var topBar: some View {
        let controlSurface = HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack)
        let controlBorder = HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack)
        let controlShadow = colorScheme == .light ? HiddifyPalette.shadowColor(colorScheme) : .clear
        let activeSub = configManager.activeSubscription
        let nodeCount = configManager.proxies(for: configManager.activeProfileId).count

        return HStack(spacing: 8) {
            Button {
                activeSheet = .profiles
                HiddifyHaptics.impact(.light)
            } label: {
                HStack(spacing: 7) {
                    Circle()
                        .fill(statusDotColor)
                        .frame(width: 8, height: 8)
                    Text(activeSub?.name ?? L("all_profiles"))
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text("· \(nodeCount)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Image(systemName: "chevron.down")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .background(Capsule().fill(controlSurface))
                .overlay(Capsule().stroke(controlBorder, lineWidth: 1))
                .shadow(color: controlShadow, radius: 4, x: 0, y: 2)
            }
            .buttonStyle(.plain)

            Spacer()

            if let activeSub {
                Button {
                    guard !isRefreshingSubscription else { return }
                    isRefreshingSubscription = true
                    HiddifyHaptics.impact(.light)
                    configManager.refreshSubscription(activeSub.id) { result in
                        DispatchQueue.main.async {
                            isRefreshingSubscription = false
                            switch result {
                            case .success(let count):
                                toastMessage = String(format: L("subscription_updated_nodes_format"), count)
                                showToast = true
                                HiddifyHaptics.notify(.success)
                            case .failure(let error):
                                toastMessage = error.localizedDescription
                                showToast = true
                                HiddifyHaptics.notify(.error)
                            }
                        }
                    }
                } label: {
                    Group {
                        if isRefreshingSubscription {
                            ProgressView()
                                .scaleEffect(0.72)
                        } else {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(.primary)
                        }
                    }
                    .frame(width: 36, height: 36)
                    .background(Circle().fill(controlSurface))
                    .overlay(Circle().stroke(controlBorder, lineWidth: 1))
                    .shadow(color: controlShadow, radius: 4, x: 0, y: 2)
                }
                .buttonStyle(.plain)
                .disabled(isRefreshingSubscription)
                .accessibilityLabel(L("update_now"))
            }

            HiddifyCircleIconButton(
                systemName: "slider.horizontal.3",
                accessibilityLabel: L("quick_settings")
            ) {
                activeSheet = .quickSettings
            }

            HiddifyCircleIconButton(
                systemName: "plus",
                isPrimaryGradient: true,
                accessibilityLabel: L("add_profile")
            ) {
                activeSheet = .addProfile
            }
        }
    }

    // MARK: - Quota & Onboarding Cards

    private func quotaStrip(for sub: ServerSubscription, total: Int64) -> some View {
        let used = max(0, (sub.uploadBytes ?? 0) + (sub.downloadBytes ?? 0))
        let progress = min(1.0, Double(used) / Double(total))

        return HiddifyCard(cornerRadius: 16, padding: 12) {
            VStack(spacing: 7) {
                HStack {
                    Text("\(ConnectionMonitor.formatBytes(Double(used))) / \(ConnectionMonitor.formatBytes(Double(total)))")
                        .font(.caption2.weight(.semibold).monospacedDigit())
                        .foregroundStyle(.secondary)
                    Spacer()
                    if let expireAt = sub.expireAt {
                        let days = Calendar.current.dateComponents([.day], from: Date(), to: expireAt).day ?? 0
                        Text(days < 0 ? L("expired") : String(format: L("days_remaining_format"), days))
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(days < 0 ? HiddifyPalette.errorRose : (days <= 7 ? HiddifyPalette.connectingAmber : HiddifyPalette.connectedEmerald))
                    }
                }
                GeometryReader { geo in
                    ZStack(alignment: .leading) {
                        Capsule()
                            .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack))
                        Capsule()
                            .fill(
                                LinearGradient(
                                    colors: progress > 0.9
                                        ? [HiddifyPalette.connectingAmber, HiddifyPalette.errorRose]
                                        : [HiddifyPalette.brandIndigo, HiddifyPalette.connectedTeal],
                                    startPoint: .leading,
                                    endPoint: .trailing
                                )
                            )
                            .frame(width: max(6, geo.size.width * CGFloat(progress)))
                    }
                }
                .frame(height: 5)
            }
        }
    }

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
                        activeSheet = .addProfile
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
        HiddifyCard(cornerRadius: 16, padding: 12, borderColor: HiddifyPalette.errorRose.opacity(0.45)) {
            HStack(spacing: 10) {
                Circle()
                    .fill(HiddifyPalette.errorRose)
                    .frame(width: 8, height: 8)
                Text(message)
                    .font(.caption)
                    .foregroundStyle(.primary)
                    .lineLimit(2)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Button {
                    vpnManager.connectionError = nil
                } label: {
                    Text(L("ok"))
                        .font(.caption.weight(.bold))
                        .foregroundStyle(HiddifyPalette.errorRose)
                }
                .buttonStyle(.plain)
            }
        }
    }

    // MARK: - Actions

    private func presentToast(_ message: String, type: ToastView.ToastType) {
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
        if configManager.selectedServerId != server.id {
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

    private func handleSubscriptionImport(urlString: String, name: String) {
        ProfileImportCoordinator.importSubscription(
            urlString: urlString,
            name: name,
            configManager: configManager,
            onToast: { presentToast($0, type: $1) },
            onAlert: { alertMessage = $0 }
        )
    }

    private func handleImportedPayload(_ payload: String) {
        ProfileImportCoordinator.importPayload(
            payload,
            configManager: configManager,
            onToast: { presentToast($0, type: $1) },
            onAlert: { alertMessage = $0 }
        )
    }

    private var remoteGatewayQuickCard: some View {
        let count = remoteNodeStore.nodes.count
        let onlineCount = remoteNodeStore.nodes.filter { $0.lastStatus?.running == true }.count
        return NavigationLink(destination: RelayBoxNodesView()) {
            HiddifyCard(cornerRadius: 16, padding: 12) {
                HStack(spacing: 10) {
                    Circle()
                        .fill(onlineCount > 0 ? HiddifyPalette.connectedEmerald : HiddifyPalette.idleSlate)
                        .frame(width: 8, height: 8)
                    Text(L("remote_nodes_tab"))
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.primary)
                    Spacer()
                    Text("\(onlineCount)/\(count)")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
            }
        }
        .buttonStyle(.plain)
    }

    private func confirmDeepLinkAction(_ action: DeepLinkAction) {
        switch action {
        case .importServer(let server):
            configManager.addServer(server)
            presentToast(L("added_server_success"), type: .success)
            HiddifyHaptics.notify(.success)
        case .importSubscription(let url):
            ProfileImportCoordinator.importSubscription(
                urlString: url.absoluteString,
                name: "",
                configManager: configManager,
                onToast: { presentToast($0, type: $1) },
                onAlert: { alertMessage = $0 }
            )
        case .pairRemoteNode(let payload):
            let node = RelayBoxRemoteNode(
                name: payload.name ?? (payload.url.host ?? "relay-box"),
                baseURL: payload.url,
                pinnedSPKISHA256: payload.spkiSHA256
            )
            remoteNodeStore.upsert(node)
            presentToast(L("remote_node_saved"), type: .success)
            HiddifyHaptics.notify(.success)
        }
    }
}
