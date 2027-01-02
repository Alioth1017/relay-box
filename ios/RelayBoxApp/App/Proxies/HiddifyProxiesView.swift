import SwiftUI

struct HiddifyProxiesView: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var vpnManager: VPNManager
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var tunnelCommandService: TunnelCommandService
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var searchText = ""
    @State private var sortOrder: ServerSortOrder = .latency
    @State private var filterMode: ProxyFilterMode = .all
    @State private var selectedRegionFlag: String? = nil
    @State private var hasInitializedFilter = false
    @State private var activeSheet: ActiveSheet?
    @State private var pendingSheetAction: (() -> Void)?
    @State private var showingImporter = false
    @State private var userTriggeredBatchPing = false
    @State private var deletedNodeUndo: DeletedNodeSnapshot?
    @State private var alertMessage: AppAlertMessage?
    @State private var showToast = false
    @State private var toastMessage = ""
    @State private var toastType: ToastView.ToastType = .success

    private struct DeletedNodeSnapshot: Equatable {
        let server: ProxyServer
        let index: Int?
        let wasSelected: Bool
        let wasPinned: Bool
        let token: UUID
    }

    private var isBatchPinging: Bool {
        configManager.isTestingLatencies || tunnelCommandService.isRunningURLTest
    }

    private var isEffectiveAutoSelected: Bool {
        configManager.autoSelectOutbound
    }

    private var activeServerForIndicator: ProxyServer? {
        if isEffectiveAutoSelected,
           let resolvedID = tunnelCommandService.activeResolvedServerID,
           let resolved = configManager.proxies.first(where: { $0.id == resolvedID }) {
            return resolved
        }
        guard let selectedId = configManager.selectedServerId else { return nil }
        return configManager.proxies.first(where: { $0.id == selectedId })
    }

    enum ProxyFilterMode: Equatable, Hashable, Sendable {
        case all
        case subscription(UUID)
        case local
    }

    nonisolated static func sourceGroupCount(
        subscriptions: [ServerSubscription],
        manualProxies: [ProxyServer]
    ) -> Int {
        subscriptions.count + (manualProxies.isEmpty ? 0 : 1)
    }

    nonisolated static func shouldShowFilterStrip(
        subscriptions: [ServerSubscription],
        manualProxies: [ProxyServer]
    ) -> Bool {
        sourceGroupCount(subscriptions: subscriptions, manualProxies: manualProxies) >= 2
    }

    nonisolated static func resolvedFilter(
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

    nonisolated static func initialFilter(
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
        case manageSubscriptions
        case editSubscription(ServerSubscription)
        case qrScanner
        case manualInput
        case editServer(ProxyServer)
        case shareServer(ProxyServer)

        var id: String {
            switch self {
            case .addProfile: return "addProfile"
            case .manageSubscriptions: return "manageSubscriptions"
            case .editSubscription(let sub): return "editSub_\(sub.id)"
            case .qrScanner: return "qrScanner"
            case .manualInput: return "manualInput"
            case .editServer(let server): return "editServer_\(server.id)"
            case .shareServer(let server): return "shareServer_\(server.id)"
            }
        }
    }

    private var focusedSubscription: ServerSubscription? {
        if case .subscription(let id) = effectiveFilterMode {
            return configManager.subscriptions.first(where: { $0.id == id })
        }
        if configManager.subscriptions.count == 1 && configManager.manualProxies.isEmpty {
            return configManager.subscriptions.first
        }
        return nil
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

    struct RegionChipItem: Equatable, Identifiable, Sendable {
        let flag: String
        let count: Int
        var id: String { flag }
    }

    nonisolated static func regionChips(for servers: [ProxyServer]) -> [RegionChipItem] {
        var counts: [String: Int] = [:]
        for server in servers {
            let flag = HiddifyFlagHelper.flag(for: server.name)
            counts[flag, default: 0] += 1
        }
        guard counts.count >= 2 else { return [] }
        return counts
            .map { RegionChipItem(flag: $0.key, count: $0.value) }
            .sorted { lhs, rhs in
                if lhs.flag == "🌐" { return false }
                if rhs.flag == "🌐" { return true }
                if lhs.count != rhs.count { return lhs.count > rhs.count }
                return lhs.flag < rhs.flag
            }
    }

    private var baseFilteredProxies: [ProxyServer] {
        switch effectiveFilterMode {
        case .all:
            return configManager.proxies
        case .subscription(let subscriptionId):
            return configManager.proxies(for: subscriptionId)
        case .local:
            return configManager.manualProxies
        }
    }

    private var availableRegionChips: [RegionChipItem] {
        Self.regionChips(for: baseFilteredProxies)
    }

    private var activeRegionFlag: String? {
        guard let selectedRegionFlag,
              availableRegionChips.contains(where: { $0.flag == selectedRegionFlag }) else {
            return nil
        }
        return selectedRegionFlag
    }

    private var displayedProxies: [ProxyServer] {
        let regionScoped: [ProxyServer]
        if let flag = activeRegionFlag {
            regionScoped = baseFilteredProxies.filter { HiddifyFlagHelper.flag(for: $0.name) == flag }
        } else {
            regionScoped = baseFilteredProxies
        }

        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered: [ProxyServer]
        if query.isEmpty {
            filtered = regionScoped
        } else {
            filtered = regionScoped.filter { server in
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
                    Menu {
                        ForEach(ServerSortOrder.allCases, id: \.self) { order in
                            Button {
                                sortOrder = order
                                HiddifyHaptics.impact(.light)
                            } label: {
                                Label(
                                    L(order.rawValue),
                                    systemImage: sortOrder == order ? "checkmark" : ""
                                )
                            }
                        }
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "arrow.up.arrow.down")
                                .font(.caption2.weight(.bold))
                            Text(L(sortOrder.rawValue))
                                .font(.caption2.weight(.bold))
                                .lineLimit(1)
                        }
                        .foregroundStyle(HiddifyPalette.brandIndigo)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(
                            Capsule().fill(
                                HiddifyPalette.pillBackground(
                                    HiddifyPalette.brandIndigo,
                                    scheme: colorScheme,
                                    trueBlack: themeManager.isTrueBlack
                                )
                            )
                        )
                        .overlay(
                            Capsule().stroke(
                                HiddifyPalette.pillBorder(
                                    HiddifyPalette.brandIndigo,
                                    scheme: colorScheme,
                                    trueBlack: themeManager.isTrueBlack
                                ),
                                lineWidth: 1
                            )
                        )
                    }
                    .accessibilityLabel(L(sortOrder.rawValue))

                    if !configManager.subscriptions.isEmpty {
                        HiddifyCircleIconButton(
                            systemName: "link",
                            accessibilityLabel: L("subscriptions")
                        ) {
                            activeSheet = .manageSubscriptions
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

                if !availableRegionChips.isEmpty {
                    regionChipStrip
                }

                if let focusedSub = focusedSubscription {
                    inlineSubscriptionBanner(focusedSub)
                        .padding(.horizontal, 16)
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

            // Bottom Undo Banner + Floating Ping-All Action Button
            HStack(alignment: .bottom, spacing: 10) {
                if let undo = deletedNodeUndo {
                    undoDeleteBanner(undo)
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                        .task(id: undo.token) {
                            try? await Task.sleep(for: .seconds(4.5))
                            guard !Task.isCancelled else { return }
                            withAnimation(.snappy(duration: 0.25)) {
                                if deletedNodeUndo?.token == undo.token {
                                    deletedNodeUndo = nil
                                }
                            }
                        }
                }
                Spacer(minLength: 0)
                pingAllFAB
            }
            .padding(.horizontal, 16)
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
                    onSubscriptionSubmitted: { urlString, name, intervalHours in
                        activeSheet = nil
                        handleSubscriptionImport(urlString: urlString, name: name, updateIntervalHours: intervalHours)
                    }
                )
                .hiddifySheetBackground()
            case .manageSubscriptions:
                HiddifyProfilesSheetView(
                    onSelectSubscription: { subID in
                        filterMode = Self.resolvedFilter(
                            selected: .subscription(subID),
                            subscriptions: configManager.subscriptions,
                            manualProxies: configManager.manualProxies
                        )
                    },
                    onSelectLocalNodes: {
                        filterMode = Self.resolvedFilter(
                            selected: .local,
                            subscriptions: configManager.subscriptions,
                            manualProxies: configManager.manualProxies
                        )
                    }
                )
                .hiddifySheetBackground()
            case .editSubscription(let sub):
                NavigationStack {
                    SubscriptionEditView(mode: .edit(sub), isModalRoot: true)
                }
                .hiddifySheetBackground()
            case .qrScanner:
                QRScannerView { code in
                    handleImportedPayload(code)
                }
                .hiddifySheetBackground()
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
            consumePendingNavigationIntents()
        }
        .onChange(of: configManager.pendingProxySubscriptionId) { _, _ in
            consumePendingNavigationIntents()
        }
        .onChange(of: configManager.pendingOpenAddProfile) { _, _ in
            consumePendingNavigationIntents()
        }
        .onChange(of: isBatchPinging) { wasPinging, nowPinging in
            if wasPinging && !nowPinging && userTriggeredBatchPing {
                userTriggeredBatchPing = false
                let reachable = displayedProxies.filter { (configManager.serverLatencies[$0.id] ?? -1) > 0 }.count
                presentToast(
                    String(format: L("ping_complete_format"), Int64(reachable), Int64(displayedProxies.count)),
                    type: reachable > 0 ? .success : .info
                )
                HiddifyHaptics.notify(reachable > 0 ? .success : .warning)
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .dismissModalSheetsForDeepLink)) { _ in
            activeSheet = nil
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
        let activeSubID = activeServerForIndicator?.subscriptionId
        let hasActiveNode = activeServerForIndicator != nil
        return ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                filterPill(
                    title: "\(L("all")) (\(configManager.proxies.count))",
                    isSelected: effectiveFilterMode == .all,
                    hasActiveDot: false
                ) {
                    configManager.activeProfileId = nil
                    filterMode = .all
                }

                ForEach(configManager.subscriptions) { sub in
                    let count = configManager.proxies(for: sub.id).count
                    filterPill(
                        title: "\(sub.name) (\(count))",
                        isSelected: effectiveFilterMode == .subscription(sub.id),
                        hasActiveDot: hasActiveNode && activeSubID == sub.id
                    ) {
                        configManager.activeProfileId = sub.id
                        filterMode = .subscription(sub.id)
                    }
                }

                if !configManager.manualProxies.isEmpty {
                    filterPill(
                        title: "\(L("local_nodes")) (\(configManager.manualProxies.count))",
                        isSelected: effectiveFilterMode == .local,
                        hasActiveDot: hasActiveNode && activeSubID == nil
                    ) {
                        configManager.activeProfileId = nil
                        filterMode = .local
                    }
                }
            }
            .padding(.horizontal, 16)
        }
    }

    private func filterPill(
        title: String,
        isSelected: Bool,
        hasActiveDot: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button {
            action()
            HiddifyHaptics.impact(.light)
        } label: {
            HStack(spacing: 5) {
                if hasActiveDot {
                    Circle()
                        .fill(isSelected ? Color.white : HiddifyPalette.connectedEmerald)
                        .frame(width: 6, height: 6)
                }
                Text(title)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
            }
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

    private func inlineSubscriptionBanner(_ sub: ServerSubscription) -> some View {
        let isRefreshing = configManager.refreshingSubscriptionIDs.contains(sub.id)
        return HiddifyCard(cornerRadius: 14, padding: 11) {
            VStack(spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "link.circle.fill")
                        .font(.subheadline)
                        .foregroundStyle(HiddifyPalette.brandViolet)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(sub.name)
                                .font(.caption.weight(.bold))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            if let expireAt = sub.expireAt {
                                let days = Calendar.current.dateComponents([.day], from: Date(), to: expireAt).day ?? 0
                                HiddifyBadge(
                                    text: days < 0 ? L("expired") : String(format: L("days_remaining_format"), days),
                                    tint: days < 0 ? HiddifyPalette.errorRose : (days <= 7 ? HiddifyPalette.connectingAmber : HiddifyPalette.connectedEmerald)
                                )
                            }
                        }
                        if let total = sub.totalBytes, total > 0 {
                            let used = max(0, (sub.uploadBytes ?? 0) + (sub.downloadBytes ?? 0))
                            Text("\(ConnectionMonitor.formatBytes(Double(used))) / \(ConnectionMonitor.formatBytes(Double(total)))")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        } else {
                            Text("\(L("updated_prefix"))\(sub.lastUpdated?.formatted(date: .numeric, time: .shortened) ?? L("never"))")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }

                    Spacer(minLength: 4)

                    if let webURL = sub.webPageURL {
                        Link(destination: webURL) {
                            Image(systemName: "safari")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(HiddifyPalette.brandIndigo)
                                .frame(width: 28, height: 28)
                                .background(Circle().fill(HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack)))
                                .overlay(Circle().stroke(HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1))
                        }
                        .accessibilityLabel(L("subscription_website"))
                    }

                    if let supportURL = sub.supportURL {
                        Link(destination: supportURL) {
                            Image(systemName: "questionmark.circle")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(HiddifyPalette.connectedTeal)
                                .frame(width: 28, height: 28)
                                .background(Circle().fill(HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack)))
                                .overlay(Circle().stroke(HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1))
                        }
                        .accessibilityLabel(L("subscription_support"))
                    }

                    Button {
                        guard !isRefreshing else { return }
                        HiddifyHaptics.impact(.light)
                        configManager.refreshSubscription(sub.id) { result in
                            DispatchQueue.main.async {
                                switch result {
                                case .success(let count):
                                    presentToast(String(format: L("subscription_updated_nodes_format"), count), type: .success)
                                    HiddifyHaptics.notify(.success)
                                case .failure(let error):
                                    presentToast(error.localizedDescription, type: .error)
                                    HiddifyHaptics.notify(.error)
                                }
                            }
                        }
                    } label: {
                        Group {
                            if isRefreshing {
                                ProgressView()
                                    .scaleEffect(0.68)
                            } else {
                                Image(systemName: "arrow.clockwise")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(HiddifyPalette.brandIndigo)
                            }
                        }
                        .frame(width: 28, height: 28)
                        .background(Circle().fill(HiddifyPalette.pillBackground(HiddifyPalette.brandIndigo, scheme: colorScheme, trueBlack: themeManager.isTrueBlack)))
                        .overlay(Circle().stroke(HiddifyPalette.pillBorder(HiddifyPalette.brandIndigo, scheme: colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .disabled(isRefreshing)
                    .accessibilityLabel(L("update_now"))

                    Button {
                        activeSheet = .editSubscription(sub)
                        HiddifyHaptics.impact(.light)
                    } label: {
                        Image(systemName: "pencil")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(HiddifyPalette.unselectedLabel(colorScheme))
                            .frame(width: 28, height: 28)
                            .background(Circle().fill(HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack)))
                            .overlay(Circle().stroke(HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(L("edit_subscription"))
                }

                if let total = sub.totalBytes, total > 0 {
                    let used = max(0, (sub.uploadBytes ?? 0) + (sub.downloadBytes ?? 0))
                    let progress = min(1.0, Double(used) / Double(total))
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
                    .frame(height: 4)
                }
            }
        }
    }

    private var regionChipStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                regionChip(title: L("all_regions"), isSelected: activeRegionFlag == nil) {
                    selectedRegionFlag = nil
                }
                ForEach(availableRegionChips) { chip in
                    regionChip(title: "\(chip.flag) \(chip.count)", isSelected: activeRegionFlag == chip.flag) {
                        selectedRegionFlag = (activeRegionFlag == chip.flag) ? nil : chip.flag
                    }
                }
            }
            .padding(.horizontal, 16)
        }
    }

    private func regionChip(
        title: String,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button {
            withAnimation(.snappy(duration: 0.2)) {
                action()
            }
            HiddifyHaptics.impact(.light)
        } label: {
            Text(title)
                .font(.caption2.weight(.bold))
                .lineLimit(1)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(
                    Capsule()
                        .fill(
                            isSelected
                                ? HiddifyPalette.solidTeal
                                : HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack)
                        )
                )
                .overlay(
                    Capsule()
                        .stroke(
                            isSelected ? Color.clear : HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack),
                            lineWidth: 1
                        )
                )
                .foregroundStyle(isSelected ? Color.white : HiddifyPalette.unselectedLabel(colorScheme))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private var searchBar: some View {
        HiddifySearchField(placeholder: L("search_servers"), text: $searchText)
    }

    private var autoSelectHeroCard: some View {
        let isAutoSelected = isEffectiveAutoSelected
        let resolved = autoResolvedServer
        let resolvedLatency = resolved.flatMap { configManager.serverLatencies[$0.id] }

        return Button {
            configManager.enableAutoSelect(preferredPool: displayedProxies)
            presentToast(L("auto_select_enabled"), type: .success)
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
        let isAutoSelected = isEffectiveAutoSelected
        let isSelected = !isAutoSelected && configManager.selectedServerId == server.id
        let isAutoActive = isAutoSelected && autoResolvedServer?.id == server.id
        let isTestingThis = configManager.testingServerIDs.contains(server.id)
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
                            .padding(8)
                            .contentShape(Rectangle())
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
                    if isTestingThis {
                        ProgressView()
                            .scaleEffect(0.7)
                    } else if let latency {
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
        let isAutoSelected = isEffectiveAutoSelected
        let isSelected = !isAutoSelected && configManager.selectedServerId == server.id
        let isAutoActive = isAutoSelected && autoResolvedServer?.id == server.id
        let isTestingThis = configManager.testingServerIDs.contains(server.id)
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
                if isTestingThis {
                    ProgressView()
                        .scaleEffect(0.7)
                        .frame(width: 46, alignment: .trailing)
                } else if let latency {
                    Text(latency < 0 ? L("timeout") : "\(latency)ms")
                        .font(.caption2.weight(.bold).monospacedDigit())
                        .foregroundStyle(HiddifyPalette.latencyColor(for: latency))
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }
            }
            .contentShape(Rectangle())
            .onTapGesture { selectNode(server) }
        }
        .contextMenu { nodeContextMenu(server, isPinned: isPinned) }
    }

    @ViewBuilder
    private func nodeContextMenu(_ server: ProxyServer, isPinned: Bool) -> some View {
        if !vpnManager.isConnected {
            Button {
                connectToNode(server)
            } label: {
                Label(L("connect_this_node"), systemImage: "power")
            }
        }
        Button {
            selectNode(server)
        } label: {
            Label(L("select"), systemImage: "checkmark.circle")
        }
        Button {
            testSingleNodeLatency(server)
        } label: {
            Label(L("latency_test"), systemImage: "bolt.horizontal")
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
            deleteNodeWithUndo(server, isPinned: isPinned)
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

    private func undoDeleteBanner(_ undo: DeletedNodeSnapshot) -> some View {
        HStack(spacing: 10) {
            Text(String(format: L("deleted_node_format"), undo.server.name))
                .font(.caption.weight(.semibold))
                .foregroundStyle(.primary)
                .lineLimit(1)
            Button {
                configManager.restoreServer(
                    undo.server,
                    at: undo.index,
                    wasSelected: undo.wasSelected,
                    wasPinned: undo.wasPinned
                )
                withAnimation(.snappy(duration: 0.22)) {
                    deletedNodeUndo = nil
                }
                presentToast(L("restored_node"), type: .success)
                HiddifyHaptics.notify(.success)
            } label: {
                Text(L("undo"))
                    .font(.caption.weight(.bold))
                    .foregroundStyle(HiddifyPalette.brandIndigo)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(
            Capsule()
                .fill(HiddifyPalette.surface(colorScheme, trueBlack: themeManager.isTrueBlack))
        )
        .overlay(
            Capsule()
                .stroke(HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
        )
        .shadow(color: HiddifyPalette.shadowColor(colorScheme), radius: 10, x: 0, y: 4)
    }

    private var pingAllFAB: some View {
        let isPinging = isBatchPinging
        return Button {
            guard !isPinging else { return }
            userTriggeredBatchPing = true
            HiddifyHaptics.impact(.medium)
            if vpnManager.status == .connected && tunnelCommandService.isConnectedToCore {
                tunnelCommandService.runURLTest()
            } else {
                configManager.testAllLatencies()
            }
        } label: {
            HStack(spacing: 6) {
                if isPinging {
                    ProgressView()
                        .tint(.white)
                        .scaleEffect(0.75)
                } else {
                    Image(systemName: "bolt.fill")
                        .font(.subheadline.weight(.bold))
                }
                Text(isPinging ? L("testing_latency_short") : L("ping_all"))
                    .font(.caption.weight(.bold))
            }
            .foregroundStyle(.white)
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .background(Capsule().fill(HiddifyPalette.brandGradient))
            .opacity(isPinging ? 0.85 : 1.0)
            .shadow(color: HiddifyPalette.solidIndigo.opacity(colorScheme == .light ? 0.35 : 0.45), radius: 12, x: 0, y: 6)
        }
        .buttonStyle(.plain)
        .disabled(isPinging)
    }

    // MARK: - Actions

    private func consumePendingNavigationIntents() {
        if let subID = configManager.pendingProxySubscriptionId {
            configManager.pendingProxySubscriptionId = nil
            filterMode = Self.resolvedFilter(
                selected: .subscription(subID),
                subscriptions: configManager.subscriptions,
                manualProxies: configManager.manualProxies
            )
        }
        if configManager.pendingOpenAddProfile {
            configManager.pendingOpenAddProfile = false
            activeSheet = .addProfile
        }
    }

    private func selectNode(_ server: ProxyServer, silentToast: Bool = false) {
        configManager.selectServer(id: server.id)
        if effectiveFilterMode != .all,
           configManager.activeProfileId != nil && configManager.activeProfileId != server.subscriptionId {
            configManager.activeProfileId = server.subscriptionId
        }
        if !silentToast {
            let msg = vpnManager.status == .connected
                ? String(format: L("switched_to_node_format"), server.name)
                : String(format: L("selected_node_format"), server.name)
            presentToast(msg, type: .success)
        }
        HiddifyHaptics.impact(.light)
    }

    private func connectToNode(_ server: ProxyServer) {
        selectNode(server, silentToast: true)
        vpnManager.connect(with: server)
        HiddifyHaptics.impact(.medium)
    }

    private func testSingleNodeLatency(_ server: ProxyServer) {
        HiddifyHaptics.impact(.light)
        if vpnManager.status == .connected
            && tunnelCommandService.isConnectedToCore
            && tunnelCommandService.canSwitchOutboundSeamlessly(to: server.id) {
            configManager.testingServerIDs.insert(server.id)
            tunnelCommandService.runURLTest()
        } else {
            configManager.testLatency(for: server)
        }
    }

    private func deleteNodeWithUndo(_ server: ProxyServer, isPinned: Bool) {
        let originalIndex = configManager.proxies.firstIndex(where: { $0.id == server.id })
        let wasSelected = configManager.selectedServerId == server.id
        configManager.deleteServer(id: server.id)
        withAnimation(.snappy(duration: 0.22)) {
            deletedNodeUndo = DeletedNodeSnapshot(
                server: server,
                index: originalIndex,
                wasSelected: wasSelected,
                wasPinned: isPinned,
                token: UUID()
            )
        }
        HiddifyHaptics.impact(.heavy)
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

    private func handleSubscriptionImport(urlString: String, name: String, updateIntervalHours: Int? = nil) {
        ProfileImportCoordinator.importSubscription(
            urlString: urlString,
            name: name,
            updateIntervalHours: updateIntervalHours,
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
