import SwiftUI
import UIKit

struct ContentView: View {
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var selectedPhoneTab: PhoneTab = .home
    @State private var selectedSidebarItem: SidebarItem = .home
    @State private var showMonitorSheet = false

    enum PhoneTab: String, CaseIterable, Hashable {
        case home = "home_tab"
        case proxies = "proxies_tab"
        case configOptions = "config_options_tab"
        case more = "more_tab"
    }

    enum SidebarItem: String, CaseIterable, Hashable {
        case home = "home_tab"
        case proxies = "proxies_tab"
        case configOptions = "config_options_tab"
        case relayBoxNodes = "remote_nodes_tab"
        case monitor = "logs_and_monitor"
        case settings = "settings_tab"
        case about = "about"

        var icon: String {
            switch self {
            case .home: return "shield.lefthalf.filled"
            case .proxies: return "bolt.fill"
            case .configOptions: return "slider.horizontal.3"
            case .relayBoxNodes: return "server.rack"
            case .monitor: return "waveform.path.ecg"
            case .settings: return "gearshape.fill"
            case .about: return "info.circle.fill"
            }
        }
    }

    private var isMac: Bool { AppConfig.isMac }

    var body: some View {
        if horizontalSizeClass == .regular {
            // iPad & Mac - Hiddify 6-Item Sidebar Navigation
            NavigationSplitView {
                List {
                    ForEach(SidebarItem.allCases, id: \.self) { item in
                        Button {
                            selectedSidebarItem = item
                            HiddifyHaptics.impact(.light)
                        } label: {
                            Label(L(item.rawValue), systemImage: item.icon)
                                .foregroundStyle(selectedSidebarItem == item ? HiddifyPalette.brandIndigo : .primary)
                        }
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
                }
                .hiddifyFormStyle()
                .navigationTitle(isMac ? "" : L("app_name"))
            } detail: {
                NavigationStack {
                    ZStack {
                        switch selectedSidebarItem {
                        case .home:
                            HiddifyHomeView(
                                embedded: true,
                                onOpenProxies: { selectedSidebarItem = .proxies },
                                onOpenMonitor: { selectedSidebarItem = .monitor }
                            )
                        case .proxies:
                            HiddifyProxiesView(embedded: true)
                        case .configOptions:
                            HiddifyConfigOptionsView(embedded: true)
                        case .relayBoxNodes:
                            RelayBoxNodesView(embedded: true)
                        case .monitor:
                            MonitorView(embedded: true)
                        case .settings:
                            HiddifyMoreView(embedded: true)
                        case .about:
                            AboutView(embedded: true)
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
            // iPhone - Hiddify 4-Tab Navigation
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

                Tab(L("config_options_tab"), systemImage: "slider.horizontal.3", value: .configOptions) {
                    NavigationStack {
                        HiddifyConfigOptionsView()
                            .toolbarBackground(
                                HiddifyPalette.tabBarBackground(colorScheme, trueBlack: themeManager.isTrueBlack),
                                for: .tabBar
                            )
                            .toolbarBackground(.visible, for: .tabBar)
                    }
                }

                Tab(L("more_tab"), systemImage: "ellipsis.circle.fill", value: .more) {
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
}
