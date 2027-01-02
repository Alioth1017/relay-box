import SwiftUI
import UIKit

extension Notification.Name {
    static let dismissModalSheetsForDeepLink = Notification.Name("dismissModalSheetsForDeepLink")
}

struct ContentView: View {
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var runtimeCoordinator: RuntimeCoordinator
    @EnvironmentObject private var remoteNodeStore: RelayBoxRemoteNodeStore

    @Binding var selectedPhoneTab: PhoneTab
    @Binding var selectedSidebarItem: SidebarItem
    @State private var showMonitorSheet = false
    @State private var showingImporter = false
    @State private var alertMessage: AppAlertMessage?
    @State private var showToast = false
    @State private var toastMessage = ""
    @State private var toastType: ToastView.ToastType = .success

    enum PhoneTab: String, CaseIterable, Hashable {
        case home = "home_tab"
        case proxies = "proxies_tab"
        case configOptions = "config_options_tab"
        case settings = "settings_tab"
    }

    enum SidebarItem: String, CaseIterable, Hashable {
        case home = "home_tab"
        case proxies = "proxies_tab"
        case configOptions = "config_options_tab"
        case relayBoxNodes = "remote_nodes_tab"
        case monitor = "logs_and_monitor"
        case settings = "settings_tab"

        var icon: String {
            switch self {
            case .home: return "shield.lefthalf.filled"
            case .proxies: return "bolt.fill"
            case .configOptions: return "arrow.triangle.branch"
            case .relayBoxNodes: return "server.rack"
            case .monitor: return "waveform.path.ecg"
            case .settings: return "gearshape.fill"
            }
        }
    }

    private var isMac: Bool { AppConfig.isMac }

    var body: some View {
        rootShell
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
            .onChange(of: runtimeCoordinator.pendingDeepLinkAction != nil) { _, hasPending in
                if hasPending {
                    showMonitorSheet = false
                    NotificationCenter.default.post(name: .dismissModalSheetsForDeepLink, object: nil)
                }
            }
            .onChange(of: horizontalSizeClass) { _, newSizeClass in
                if newSizeClass == .compact {
                    switch selectedSidebarItem {
                    case .home: selectedPhoneTab = .home
                    case .proxies: selectedPhoneTab = .proxies
                    case .configOptions: selectedPhoneTab = .configOptions
                    case .settings, .relayBoxNodes: selectedPhoneTab = .settings
                    case .monitor:
                        selectedPhoneTab = .home
                        showMonitorSheet = true
                    }
                } else {
                    switch selectedPhoneTab {
                    case .home: selectedSidebarItem = .home
                    case .proxies: selectedSidebarItem = .proxies
                    case .configOptions: selectedSidebarItem = .configOptions
                    case .settings: selectedSidebarItem = .settings
                    }
                }
            }
            .alert(
                L("deep_link_import_title"),
                isPresented: Binding(
                    get: { runtimeCoordinator.pendingDeepLinkAction != nil },
                    // Do not clear pendingDeepLinkAction on transient UIKit sheet-collision rejections.
                    set: { _ in }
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
                case .syncSubscriptions(let seeds):
                    if seeds.count == 1, let first = seeds.first {
                        Text(String(format: L("deep_link_import_sub_msg"), AppGroupStorage.redactedHost(for: first.url)))
                    } else {
                        Text(String(format: L("deep_link_sync_subs_msg"), Int64(seeds.count)))
                    }
                case .pairRemoteNode(let payload):
                    Text(String(
                        format: L("deep_link_pair_node_msg"),
                        AppGroupStorage.redactedHost(for: payload.url),
                        payload.spkiSHA256.map { String($0.prefix(16)) + "…" } ?? L("none")
                    ))
                }
            }
            .toast(isPresented: $showToast, message: toastMessage, type: toastType)
    }

    @ViewBuilder
    private var rootShell: some View {
        if horizontalSizeClass == .regular {
            // iPad & Mac - 6-Item Sidebar Navigation
            NavigationSplitView {
                List(
                    SidebarItem.allCases,
                    id: \.self,
                    selection: Binding<SidebarItem?>(
                        get: { selectedSidebarItem },
                        set: { newValue in
                            guard let newValue else { return }
                            selectedSidebarItem = newValue
                            HiddifyHaptics.impact(.light)
                        }
                    )
                ) { item in
                    Label(L(item.rawValue), systemImage: item.icon)
                        .foregroundStyle(selectedSidebarItem == item ? HiddifyPalette.brandIndigo : .primary)
                        .tag(item)
                        .listRowBackground(
                            selectedSidebarItem == item
                                ? HiddifyPalette.pillBackground(
                                    HiddifyPalette.brandIndigo,
                                    scheme: colorScheme,
                                    trueBlack: themeManager.isTrueBlack
                                )
                                : Color.clear
                        )
                }
                .hiddifyFormStyle()
                .navigationTitle(isMac ? "" : L("app_name"))
            } detail: {
                NavigationStack {
                    ZStack {
                        switch selectedSidebarItem {
                        case .home:
                            HiddifyHomeView(
                                onOpenProxies: { selectedSidebarItem = .proxies },
                                onOpenMonitor: { selectedSidebarItem = .monitor }
                            )
                        case .proxies:
                            HiddifyProxiesView()
                        case .configOptions:
                            HiddifyConfigOptionsView()
                        case .relayBoxNodes:
                            RelayBoxNodesView(embedded: true)
                        case .monitor:
                            MonitorView(embedded: true)
                        case .settings:
                            HiddifyMoreView(embedded: true)
                        }
                    }
                }
                .background(HiddifyPalette.canvas(colorScheme, trueBlack: themeManager.isTrueBlack))
                .onAppear {
                    if isMac {
                        #if targetEnvironment(macCatalyst)
                        if let windowScene = UIApplication.shared.connectedScenes.first as? UIWindowScene {
                            if let titlebar = windowScene.titlebar {
                                titlebar.titleVisibility = .hidden
                                titlebar.toolbar = nil
                            }
                        }
                        #endif
                    }
                }
            }
            .tint(HiddifyPalette.brandIndigo)
        } else {
            // iPhone - Clean 4-Tab Navigation: Connect / Nodes / Routing / Settings
            TabView(selection: $selectedPhoneTab) {
                Tab(L("home_tab"), systemImage: "shield.lefthalf.filled", value: .home) {
                    NavigationStack {
                        HiddifyHomeView(
                            onOpenProxies: { selectedPhoneTab = .proxies },
                            onOpenMonitor: { showMonitorSheet = true }
                        )
                        .toolbarBackground(
                            HiddifyPalette.tabBarBackground(colorScheme, trueBlack: themeManager.isTrueBlack),
                            for: .tabBar
                        )
                        .toolbarBackground(.visible, for: .tabBar)
                    }
                }

                Tab(L("proxies_tab"), systemImage: "bolt.fill", value: .proxies) {
                    NavigationStack {
                        HiddifyProxiesView()
                            .toolbarBackground(
                                HiddifyPalette.tabBarBackground(colorScheme, trueBlack: themeManager.isTrueBlack),
                                for: .tabBar
                            )
                            .toolbarBackground(.visible, for: .tabBar)
                    }
                }

                Tab(L("config_options_tab"), systemImage: "arrow.triangle.branch", value: .configOptions) {
                    NavigationStack {
                        HiddifyConfigOptionsView()
                            .toolbarBackground(
                                HiddifyPalette.tabBarBackground(colorScheme, trueBlack: themeManager.isTrueBlack),
                                for: .tabBar
                            )
                            .toolbarBackground(.visible, for: .tabBar)
                    }
                }

                Tab(L("settings_tab"), systemImage: "gearshape.fill", value: .settings) {
                    NavigationStack {
                        HiddifyMoreView()
                            .toolbarBackground(
                                HiddifyPalette.tabBarBackground(colorScheme, trueBlack: themeManager.isTrueBlack),
                                for: .tabBar
                            )
                            .toolbarBackground(.visible, for: .tabBar)
                    }
                }
            }
            .tint(HiddifyPalette.brandIndigo)
            .sheet(isPresented: $showMonitorSheet) {
                MonitorView(presentedAsSheet: true)
                    .hiddifySheetBackground()
            }
        }
    }

    private func presentToast(_ message: String, type: ToastView.ToastType) {
        toastMessage = message
        toastType = type
        showToast = true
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
        case .syncSubscriptions(let seeds):
            ProfileImportCoordinator.importSubscriptionBatch(
                seeds,
                configManager: configManager,
                onToast: { presentToast($0, type: $1) },
                onAlert: { alertMessage = $0 }
            )
        case .pairRemoteNode(let payload):
            let result = remoteNodeStore.upsertByBaseURL(payload)
            if result.pinChanged {
                Task { await RelayBoxRemoteClient.shared.lock(nodeID: result.node.id) }
            }
            presentToast(L("remote_node_saved"), type: .success)
            HiddifyHaptics.notify(.success)
        }
    }
}
