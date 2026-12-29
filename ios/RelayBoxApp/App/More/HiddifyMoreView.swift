import SwiftUI
import Libbox
import UIKit

struct HiddifyMoreView: View {
    var embedded = false

    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var vpnManager: VPNManager
    @EnvironmentObject private var tunnelCommandService: TunnelCommandService
    @EnvironmentObject private var remoteNodeStore: RelayBoxRemoteNodeStore

    @State private var showPermissionAlert = false

    var body: some View {
        HiddifyPageScaffold(
            title: embedded ? L("settings_tab") : L("more_tab"),
            leading: .none
        ) {
            // Hero Monitor & Logs Card
            if !embedded {
                NavigationLink(destination: MonitorView()) {
                    HiddifyCard(cornerRadius: 18, padding: 14) {
                        HStack(spacing: 14) {
                            HiddifyIconBadge(
                                systemName: "waveform.path.ecg",
                                tint: HiddifyPalette.connectedEmerald,
                                size: 44,
                                cornerRadius: 13
                            )
                            VStack(alignment: .leading, spacing: 3) {
                                Text(L("logs_and_monitor"))
                                    .font(.subheadline.weight(.bold))
                                    .foregroundStyle(.primary)
                                Text(vpnManager.isConnected
                                     ? "\(L("connections_count")): \(tunnelCommandService.status.connectionsIn)"
                                     : L("not_connected"))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if vpnManager.status == .connected {
                                Circle()
                                    .fill(HiddifyPalette.connectedEmerald)
                                    .frame(width: 8, height: 8)
                            }
                            Image(systemName: "chevron.right")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .buttonStyle(.plain)
            }

                    // 4-Theme Appearance Card
                    HiddifySectionCard(title: L("appearance")) {
                        HiddifyThemePickerGrid()
                    }

                    // Language & General
                    HiddifySectionCard(title: L("general")) {
                        HiddifyMenuRow(
                            label: L("language"),
                            valueText: LanguageManager.shared.currentLanguageDisplayName
                        ) {
                            Button(L("system_default")) { LanguageManager.shared.setLanguage("system") }
                            Button("English") { LanguageManager.shared.setLanguage("en") }
                            Button("简体中文") { LanguageManager.shared.setLanguage("zh-Hans") }
                            Button("繁體中文") { LanguageManager.shared.setLanguage("zh-Hant") }
                            Button("日本語") { LanguageManager.shared.setLanguage("ja") }
                            Button("한국어") { LanguageManager.shared.setLanguage("ko") }
                            Button("Español") { LanguageManager.shared.setLanguage("es") }
                            Button("Русский") { LanguageManager.shared.setLanguage("ru") }
                        }

                        Divider()

                        HiddifyToggleRow(L("background_refresh"), isOn: $configManager.enableBackgroundRefresh)
                            .onChange(of: configManager.enableBackgroundRefresh) { _, newValue in
                                if newValue {
                                    let status = UIApplication.shared.backgroundRefreshStatus
                                    if status == .denied || status == .restricted {
                                        configManager.enableBackgroundRefresh = false
                                        showPermissionAlert = true
                                    }
                                }
                            }

                        #if os(iOS) && !targetEnvironment(macCatalyst)
                        HiddifyToggleRow(
                            L("live_activity_toggle"),
                            subtitle: L("live_activity_desc"),
                            isOn: $configManager.enableLiveActivity
                        )
                        #endif
                    }

                    // Tools & About
                    HiddifyCard(cornerRadius: 18, padding: 14) {
                        VStack(spacing: 12) {
                            NavigationLink(destination: HiddifyProfilesSheetView(presentedAsSheet: false)) {
                                HiddifyNavigationRow(
                                    title: L("subscriptions"),
                                    systemImage: "link.circle.fill",
                                    tint: HiddifyPalette.brandViolet,
                                    trailingText: "\(configManager.subscriptions.count)"
                                )
                            }

                            Divider()

                            NavigationLink(destination: RelayBoxNodesView()) {
                                HiddifyNavigationRow(
                                    title: L("remote_nodes_tab"),
                                    systemImage: "server.rack",
                                    tint: HiddifyPalette.brandIndigo,
                                    trailingText: "\(remoteNodeStore.nodes.count)"
                                )
                            }

                            Divider()

                            NavigationLink(destination: NetworkDiagnosticsView()) {
                                HiddifyNavigationRow(
                                    title: L("network_diagnostics"),
                                    systemImage: "speedometer",
                                    tint: HiddifyPalette.brandIndigo
                                )
                            }

                            Divider()

                            NavigationLink(destination: AboutView()) {
                                HiddifyNavigationRow(
                                    title: L("about"),
                                    systemImage: "info.circle",
                                    tint: HiddifyPalette.connectedTeal,
                                    trailingText: "sing-box \(LibboxVersion())"
                                )
                            }

                            if !AppConfig.appId.isEmpty {
                                Divider()

                                Button {
                                    if let url = URL(string: "itms-apps://itunes.apple.com/app/id\(AppConfig.appId)?action=write-review") {
                                        UIApplication.shared.open(url)
                                    }
                                } label: {
                                    HiddifyNavigationRow(
                                        title: L("rate_app"),
                                        systemImage: "star.fill",
                                        tint: HiddifyPalette.connectingAmber
                                    )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    // Security Guarantee Footer Card
                    HiddifyCard(cornerRadius: 16, padding: 12) {
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: "lock.shield.fill")
                                .foregroundStyle(HiddifyPalette.connectedEmerald)
                            Text(L("security_statement"))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
        }
        .alert(L("permission_denied"), isPresented: $showPermissionAlert) {
            Button(L("settings")) {
                if let url = URL(string: UIApplication.openSettingsURLString) {
                    UIApplication.shared.open(url)
                }
            }
            Button(L("cancel"), role: .cancel) {}
        } message: {
            Text(L("enable_background_refresh_settings"))
        }
    }
}
