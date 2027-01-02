import SwiftUI

@main
struct RelayBoxMainApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @Environment(\.scenePhase) var scenePhase
    
    @StateObject var configManager = ConfigManager.shared
    @StateObject var vpnManager = VPNManager.shared
    @StateObject var languageManager = LanguageManager.shared
    @StateObject var runtimeCoordinator = RuntimeCoordinator.shared
    @StateObject var tunnelCommandService = TunnelCommandService.shared
    @StateObject var themeManager = ThemeManager.shared
    @StateObject var remoteNodeStore = RelayBoxRemoteNodeStore.shared
    @State private var selectedPhoneTab: ContentView.PhoneTab = .home
    @State private var selectedSidebarItem: ContentView.SidebarItem = .home
    
    init() {
        setupMacMenu()
    }
    
    var body: some Scene {
        WindowGroup {
            ContentView(
                selectedPhoneTab: $selectedPhoneTab,
                selectedSidebarItem: $selectedSidebarItem
            )
                .tint(HiddifyPalette.brandIndigo)
                .environmentObject(configManager)
                .environmentObject(vpnManager)
                .environmentObject(languageManager)
                .environmentObject(runtimeCoordinator)
                .environmentObject(tunnelCommandService)
                .environmentObject(themeManager)
                .environmentObject(remoteNodeStore)
                .id(languageManager.updateId) // Force recreate on language change
                .onAppear {
                    runtimeCoordinator.start()
                    themeManager.applyWindowAppearance()
                }
                .onChange(of: themeManager.mode) { _, _ in
                    themeManager.applyWindowAppearance()
                }
                .onOpenURL { url in
                    runtimeCoordinator.handleIncomingURL(url)
                }
                .preferredColorScheme(themeManager.preferredColorScheme)
        }
        .commands {
            macCommands
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase == .inactive {
                runtimeCoordinator.handleSceneDidBecomeInactive()
            } else if newPhase == .background {
                runtimeCoordinator.handleSceneDidEnterBackground()
                appDelegate.scheduleAppRefresh()
                Task { await RelayBoxRemoteClient.shared.lockAll() }
            } else if newPhase == .active {
                runtimeCoordinator.handleSceneDidBecomeActive()
                themeManager.applyWindowAppearance()
            }
        }
    }

    private func setupMacMenu() {
        #if targetEnvironment(macCatalyst)
        MacMenuBridge.shared.setup()
        #endif
    }
    
    // MARK: - Mac Menu Bar Commands
    @CommandsBuilder
    var macCommands: some Commands {
        // Connection menu
        CommandMenu(L("connection_menu")) {
            Button(L("toggle_connection")) {
                toggleConnectionFromMenu()
            }
            .keyboardShortcut("t", modifiers: .command)
            
            Button(L("test_latency")) {
                ConfigManager.shared.testAllLatencies()
            }
            .keyboardShortcut("l", modifiers: .command)
        }
        
        // Replace default "New Window" with import
        CommandGroup(replacing: .newItem) {
            Button(L("import_config_file")) {
                NotificationCenter.default.post(name: .macMenuImportConfig, object: nil)
            }
            .keyboardShortcut("i", modifiers: .command)
        }
    }
    
    private func toggleConnectionFromMenu() {
        let vm = VPNManager.shared
        let cm = ConfigManager.shared
        if vm.isConnected {
            vm.disconnect()
        } else {
            if let selectedId = cm.selectedServerId,
               let server = cm.proxies.first(where: { $0.id == selectedId }) {
                vm.connect(with: server)
            }
        }
    }
}
