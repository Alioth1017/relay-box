import SwiftUI

struct HiddifyProxiesView: View {
    var embedded = false

    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var vpnManager: VPNManager
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var tunnelCommandService: TunnelCommandService
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var searchText = ""
    @State private var sortOrder: ServerSortOrder = .latency
    @State private var filterMode: ProxyFilterMode = .all
    @State private var hasInitializedFilter = false
    @State private var activeSheet: ActiveSheet?
    @State private var pendingSheetAction: (() -> Void)?
    @State private var showingImporter = false
    @State private var isTestingAll = false
    @State private var alertMessage: AppAlertMessage?
    @State private var showToast = false
    @State private var toastMessage = ""
    @State private var toastType: ToastView.ToastType = .success

    enum ProxyFilterMode: Equatable, Hashable {
        case all
        case subscription(UUID)
        case local
    }

    static func sourceGroupCount(
        subscriptions: [ServerSubscription],
        manualProxies: [ProxyServer]
    ) -> Int {
        subscriptions.count + (manualProxies.isEmpty ? 0 : 1)
    }

    static func shouldShowFilterStrip(
        subscriptions: [ServerSubscription],
        manualProxies: [ProxyServer]
    ) -> Bool {
        sourceGroupCount(subscriptions: subscriptions, manualProxies: manualProxies) >= 2
    }

    static func resolvedFilter(
        selected: ProxyFilterMode,
        subscriptions: [ServerSubscription],
        manualProxies: [ProxyServer]
    ) -> ProxyFilterMode {
        guard shouldShowFilterStrip(subscriptions: subscriptions, manualProxies: manualProxies) else {
            return .all
        }
        switch selected {
        case .all:
            return .all
        case .subscription(let id):
            return subscriptions.contains(where: { $0.id == id }) ? .subscription(id) : .all
        case .local:
            return manualProxies.isEmpty ? .all : .local
        }
    }

    static func initialFilter(
        activeProfileId: UUID?,
        subscriptions: [ServerSubscription],
        manualProxies: [ProxyServer]
    ) -> ProxyFilterMode {
        guard let activeProfileId else { return .all }
        return resolvedFilter(
            selected: .subscription(activeProfileId),
            subscriptions: subscriptions,
            manualProxies: manualProxies
        )
    }

    enum ServerSortOrder: String, CaseIterable {
        case latency = "sort_latency"
        case name = "sort_name"
        case `default` = "sort_default"
    }

    enum ActiveSheet: Identifiable {
        case addProfile
        case qrScanner
        case manualInput
        case editServer(ProxyServer)
        case shareServer(ProxyServer)

        var id: String {
            switch self {
            case .addProfile: return "addProfile"
            case .qrScanner: return "qrScanner"
            case .manualInput: return "manualInput"
            case .editServer(let server): return "editServer_\(server.id)"
            case .shareServer(let server): return "shareServer_\(server.id)"
            }
        }
    }

    private var shouldShowFilterStrip: Bool {
        Self.shouldShowFilterStrip(
            subscriptions: configManager.subscriptions,
            manualProxies: configManager.manualProxies
        )
    }

    private var effectiveFilterMode: ProxyFilterMode {
        Self.resolvedFilter(
            selected: filterMode,
            subscriptions: configManager.subscriptions,
            manualProxies: configManager.manualProxies
        )
    }

    private var displayedProxies: [ProxyServer] {
        let base: [ProxyServer]
        switch effectiveFilterMode {
        case .all:
            base = configManager.proxies
        case .subscription(let subscriptionId):
            base = configManager.proxies(for: subscriptionId)
        case .local:
            base = configManager.manualProxies
        }

        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered: [ProxyServer]
        if query.isEmpty {
            filtered = base
        } else {
            filtered = base.filter { server in
                server.name.lowercased().contains(query)
                    || server.type.rawValue.lowercased().contains(query)
                    || ProtocolTagHelper.summary(for: server).lowercased().contains(query)
            }
        }

        return filtered.sorted { lhs, rhs in
            let lPinned = configManager.isServerPinned(lhs.id)
            let rPinned = configManager.isServerPinned(rhs.id)
            if lPinned != rPinned { return lPinned }

            switch sortOrder {
            case .default:
                return false
            case .name:
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            case .latency:
                let l = configManager.serverLatencies[lhs.id] ?? Int.max
                let r = configManager.serverLatencies[rhs.id] ?? Int.max
                let lNorm = l > 0 ? l : Int.max - 1
                let rNorm = r > 0 ? r : Int.max - 1
                if lNorm != rNorm { return lNorm < rNorm }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        }
    }

    private var autoResolvedServer: ProxyServer? {
        if let activeID = tunnelCommandService.activeResolvedServerID,
           let match = configManager.proxies.first(where: { $0.id == activeID }) {
            return match
        }
        return displayedProxies
            .compactMap { s -> (ProxyServer, Int)? in
                guard let ms = configManager.serverLatencies[s.id], ms > 0 else { return nil }
                return (s, ms)
            }
            .min(by: { $0.1 < $1.1 })?.0
            ?? displayedProxies.first
    }

    var body: some View {
        ZStack(alignment: .bottomTrailing) {
            HiddifyPalette.canvas(colorScheme, trueBlack: themeManager.isTrueBlack)
                .ignoresSafeArea()

            VStack(spacing: 10) {
                HiddifyPageHeader(title: L("proxies_tab"), leading: .none) {
                    HiddifyPillButton(
                        title: L(sortOrder.rawValue),
                        tint: HiddifyPalette.brandIndigo
                    ) {
                        let all = ServerSortOrder.allCases
                        if let idx = all.firstIndex(of: sortOrder) {
                            sortOrder = all[(idx + 1) % all.count]
                        }
                    }

                    HiddifyCircleIconButton(
                        systemName: configManager.proxyGridMode ? "list.bullet" : "square.grid.2x2",
                        accessibilityLabel: configManager.proxyGridMode ? L("list_view") : L("grid_view")
                    ) {
                        withAnimation(.spring(response: 0.25, dampingFraction: 0.8)) {
                            configManager.proxyGridMode.toggle()
                        }
                    }

                    HiddifyCircleIconButton(
                        systemName: "plus",
                        isPrimaryGradient: true,
                        accessibilityLabel: L("add_profile")
                    ) {
                        activeSheet = .addProfile
                    }
                }

                if shouldShowFilterStrip {
                    filterPillStrip
                }

                searchBar
                    .padding(.horizontal, 16)

                ScrollView(showsIndicators: false) {
                    VStack(spacing: 12) {
                        if !displayedProxies.isEmpty {
                            autoSelectHeroCard
                        }

                        if displayedProxies.isEmpty {
                            emptyState
                        } else if configManager.proxyGridMode {
                            LazyVGrid(
                                columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)],
                                spacing: 10
                            ) {
                                ForEach(displayedProxies, id: \.id) { server in
                                    nodeGridCard(server)
                                }
                            }
                        } else {
                            LazyVStack(spacing: 8) {
                                ForEach(displayedProxies, id: \.id) { server in
                                    nodeListRow(server)
                                }
                            }
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 2)
                    .padding(.bottom, 88)
                }
            }

            // Floating Ping-All Action Button
            pingAllFAB
                .padding(.trailing, 16)
                .padding(.bottom, 16)
        }
        .toolbar(.hidden, for: .navigationBar)
        .sheet(item: $activeSheet, onDismiss: {
            let next = pendingSheetAction
            pendingSheetAction = nil
            next?()
        }) { sheet in
            switch sheet {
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
                }
                .hiddifySheetBackground()
            case .editServer(let server):
                ServerEditView(server: server) { updated in
                    configManager.updateServer(updated)
                }
                .hiddifySheetBackground()
            case .shareServer(let server):
                ShareServerSheetView(server: server)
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
        .toast(isPresented: $showToast, message: toastMessage, type: toastType)
        .onAppear {
            if !hasInitializedFilter {
                hasInitializedFilter = true
                filterMode = Self.initialFilter(
                    activeProfileId: configManager.activeProfileId,
                    subscriptions: configManager.subscriptions,
                    manualProxies: configManager.manualProxies
                )
            } else {
                filterMode = effectiveFilterMode
            }
        }
        .onChange(of: configManager.activeProfileId) { _, newProfileId in
            if let newProfileId {
                filterMode = Self.resolvedFilter(
                    selected: .subscription(newProfileId),
                    subscriptions: configManager.subscriptions,
                    manualProxies: configManager.manualProxies
                )
            } else if filterMode != .local {
                filterMode = .all
            }
        }
    }

    // MARK: - Subviews

    private var filterPillStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                filterPill(
                    title: "\(L("all")) (\(configManager.proxies.count))",
                    isSelected: effectiveFilterMode == .all
                ) {
                    filterMode = .all
                    if configManager.activeProfileId != nil {
                        configManager.selectProfile(nil)
                    }
                }

                ForEach(configManager.subscriptions) { sub in
                    let count = configManager.proxies(for: sub.id).count
                    filterPill(
                        title: "\(sub.name) (\(count))",
                        isSelected: effectiveFilterMode == .subscription(sub.id)
                    ) {
                        filterMode = .subscription(sub.id)
                        if configManager.activeProfileId != sub.id {
                            configManager.selectProfile(sub.id)
                        }
                    }
                }

                if !configManager.manualProxies.isEmpty {
                    filterPill(
                        title: "\(L("local_nodes")) (\(configManager.manualProxies.count))",
                        isSelected: effectiveFilterMode == .local
                    ) {
                        filterMode = .local
                    }
                }
            }
            .padding(.horizontal, 16)
        }
    }

    private func filterPill(title: String, isSelected: Bool, action: @escaping () -> Void) -> some View {
        Button {
            action()
            HiddifyHaptics.impact(.light)
        } label: {
            Text(title)
                .font(.caption.weight(.semibold))
                .lineLimit(1)
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .background(
                    Capsule()
                        .fill(isSelected ? HiddifyPalette.solidIndigo : HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack))
                )
                .overlay(
                    Capsule()
                        .stroke(isSelected ? .clear : HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                )
                .foregroundStyle(isSelected ? Color.white : HiddifyPalette.unselectedLabel(colorScheme))
        }
        .buttonStyle(.plain)
    }

    private var searchBar: some View {
        HiddifySearchField(placeholder: L("search_servers"), text: $searchText)
    }

    private var autoSelectHeroCard: some View {
        let isAutoSelected = tunnelCommandService.isAutoGroupSelected
        let resolved = autoResolvedServer
        let resolvedLatency = resolved.flatMap { configManager.serverLatencies[$0.id] }

        return Button {
            if vpnManager.status == .connected && tunnelCommandService.isAutoGroupAvailable {
                tunnelCommandService.selectAutoOutbound()
                toastMessage = L("auto_select")
                showToast = true
            } else if let best = resolved {
                configManager.selectServer(id: best.id)
                toastMessage = best.name
                showToast = true
            }
            HiddifyHaptics.impact(.light)
        } label: {
            HiddifyCard(
                cornerRadius: 16,
                padding: 12,
                borderColor: isAutoSelected ? HiddifyPalette.connectedEmerald : nil
            ) {
                HStack(spacing: 12) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 11, style: .continuous)
                            .fill(HiddifyPalette.pillBackground(HiddifyPalette.connectedEmerald, scheme: colorScheme, trueBlack: themeManager.isTrueBlack))
                            .frame(width: 38, height: 38)
                        RoundedRectangle(cornerRadius: 11, style: .continuous)
                            .stroke(HiddifyPalette.pillBorder(HiddifyPalette.connectedEmerald, scheme: colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                            .frame(width: 38, height: 38)
                        Image(systemName: "bolt.fill")
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(HiddifyPalette.connectedEmerald)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Text(L("auto_select"))
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.primary)
                        if let resolved {
                            let msText = resolvedLatency.flatMap { $0 > 0 ? " · \($0)ms" : nil } ?? ""
                            Text("\(HiddifyFlagHelper.flag(for: resolved.name)) \(resolved.name)\(msText)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        } else {
                            Text(L("auto_select_desc"))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }

                    Spacer()

                    if isAutoSelected {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(HiddifyPalette.connectedEmerald)
                            .font(.title3)
                    }
                }
            }
        }
        .buttonStyle(.plain)
    }

    private func nodeGridCard(_ server: ProxyServer) -> some View {
        let isPinned = configManager.isServerPinned(server.id)
        let isSelected = !tunnelCommandService.isAutoGroupSelected && configManager.selectedServerId == server.id
        let isAutoActive = tunnelCommandService.isAutoGroupSelected && tunnelCommandService.activeResolvedServerID == server.id
        let latency = configManager.serverLatencies[server.id]

        return HiddifyCard(
            cornerRadius: 16,
            padding: 12,
            borderColor: isSelected ? HiddifyPalette.brandIndigo : (isAutoActive ? HiddifyPalette.connectedEmerald : nil)
        ) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .top) {
                    Text(HiddifyFlagHelper.flag(for: server.name))
                        .font(.title3)
                    Spacer()
                    Button {
                        configManager.togglePinServer(id: server.id)
                        toastMessage = isPinned ? L("unpinned_node") : L("pinned_node")
                        showToast = true
                        HiddifyHaptics.impact(.light)
                    } label: {
                        Image(systemName: isPinned ? "pin.fill" : "pin")
                            .font(.caption)
                            .foregroundStyle(isPinned ? HiddifyPalette.connectingAmber : Color.secondary.opacity(0.6))
                            .padding(4)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(isPinned ? L("unpin_node") : L("pin_node"))
                }

                Text(server.name)
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                HiddifyBadge(text: ProtocolTagHelper.summary(for: server), tint: HiddifyPalette.brandIndigo)

                HStack {
                    HiddifySignalBars(latencyMs: latency)
                    Spacer()
                    if let latency {
                        Text(latency < 0 ? L("timeout") : "\(latency)ms")
                            .font(.caption2.weight(.bold).monospacedDigit())
                            .foregroundStyle(HiddifyPalette.latencyColor(for: latency))
                    } else {
                        Text("—")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.top, 2)
            }
            .contentShape(Rectangle())
            .onTapGesture { selectNode(server) }
        }
        .contextMenu { nodeContextMenu(server, isPinned: isPinned) }
    }

    private func nodeListRow(_ server: ProxyServer) -> some View {
        let isPinned = configManager.isServerPinned(server.id)
        let isSelected = !tunnelCommandService.isAutoGroupSelected && configManager.selectedServerId == server.id
        let isAutoActive = tunnelCommandService.isAutoGroupSelected && tunnelCommandService.activeResolvedServerID == server.id
        let latency = configManager.serverLatencies[server.id]

        return HiddifyCard(
            cornerRadius: 14,
            padding: 12,
            borderColor: isSelected ? HiddifyPalette.brandIndigo : (isAutoActive ? HiddifyPalette.connectedEmerald : nil)
        ) {
            HStack(spacing: 12) {
                Text(HiddifyFlagHelper.flag(for: server.name))
                    .font(.title3)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 5) {
                        Text(server.name)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        if isPinned {
                            Image(systemName: "pin.fill")
                                .font(.caption2)
                                .foregroundStyle(HiddifyPalette.connectingAmber)
                        }
                    }
                    HiddifyBadge(text: ProtocolTagHelper.summary(for: server), tint: HiddifyPalette.brandIndigo)
                }

                Spacer()

                HiddifySignalBars(latencyMs: latency)
                if let latency {
                    Text(latency < 0 ? L("timeout") : "\(latency)ms")
                        .font(.caption2.weight(.bold).monospacedDigit())
                        .foregroundStyle(HiddifyPalette.latencyColor(for: latency))
                        .frame(width: 46, alignment: .trailing)
                }
            }
            .contentShape(Rectangle())
            .onTapGesture { selectNode(server) }
        }
        .contextMenu { nodeContextMenu(server, isPinned: isPinned) }
    }

    @ViewBuilder
    private func nodeContextMenu(_ server: ProxyServer, isPinned: Bool) -> some View {
        Button {
            selectNode(server)
        } label: {
            Label(L("select"), systemImage: "checkmark.circle")
        }
        Button {
            configManager.togglePinServer(id: server.id)
        } label: {
            Label(isPinned ? L("unpin_node") : L("pin_node"), systemImage: isPinned ? "pin.slash" : "pin")
        }
        Button {
            activeSheet = .editServer(server)
        } label: {
            Label(L("edit"), systemImage: "pencil")
        }
        if ShareLinkParser.export(server) != nil {
            Button {
                activeSheet = .shareServer(server)
            } label: {
                Label(L("share"), systemImage: "qrcode")
            }
        }
        Button(role: .destructive) {
            configManager.deleteServer(id: server.id)
            HiddifyHaptics.impact(.heavy)
        } label: {
            Label(L("delete"), systemImage: "trash")
        }
    }

    private var emptyState: some View {
        HiddifyCard(padding: 12) {
            HiddifyEmptyStateView(
                icon: "bolt.slash.circle",
                title: L("no_servers_tip"),
                tint: HiddifyPalette.idleSlate,
                actionTitle: L("add_profile")
            ) {
                activeSheet = .addProfile
            }
        }
    }

    private var pingAllFAB: some View {
        Button {
            guard !isTestingAll else { return }
            isTestingAll = true
            HiddifyHaptics.impact(.medium)
            if vpnManager.status == .connected && tunnelCommandService.isConnectedToCore {
                tunnelCommandService.runURLTest()
            } else {
                configManager.testAllLatencies()
            }
        } label: {
            HStack(spacing: 6) {
                Image(systemName: isTestingAll ? "arrow.triangle.2.circlepath" : "bolt.fill")
                    .font(.subheadline.weight(.bold))
                    .rotationEffect(.degrees(isTestingAll ? 360 : 0))
                    .animation(isTestingAll ? .linear(duration: 0.8).repeatForever(autoreverses: false) : .default, value: isTestingAll)
                Text(L("ping_all"))
                    .font(.caption.weight(.bold))
            }
            .foregroundStyle(.white)
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .background(Capsule().fill(HiddifyPalette.brandGradient))
            .shadow(color: HiddifyPalette.solidIndigo.opacity(colorScheme == .light ? 0.35 : 0.45), radius: 12, x: 0, y: 6)
        }
        .buttonStyle(.plain)
        .task(id: isTestingAll) {
            guard isTestingAll else { return }
            try? await Task.sleep(for: .seconds(1.2))
            guard !Task.isCancelled else { return }
            isTestingAll = false
        }
    }

    // MARK: - Actions

    private func selectNode(_ server: ProxyServer) {
        let wasSame = (configManager.selectedServerId == server.id)
        configManager.selectServer(id: server.id)
        if wasSame && vpnManager.status == .connected && tunnelCommandService.isAutoGroupSelected {
            tunnelCommandService.selectOutbound(serverID: server.id)
        }
        HiddifyHaptics.impact(.light)
    }

    private func presentToast(_ message: String, type: ToastView.ToastType) {
        toastMessage = message
        toastType = type
        showToast = true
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
}
