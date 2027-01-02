import SwiftUI
import Libbox
import UIKit

struct HiddifyMoreView: View {
    var embedded = false

    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var vpnManager: VPNManager
    @EnvironmentObject private var tunnelCommandService: TunnelCommandService
    @EnvironmentObject private var remoteNodeStore: RelayBoxRemoteNodeStore
    @EnvironmentObject private var runtimeCoordinator: RuntimeCoordinator
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var showPermissionAlert = false
    @State private var showingResetDefaultsAlert = false
    @State private var showingBackupSheet = false
    @State private var diagnosticExportItem: MonitorView.DiagnosticExportFileItem?
    @State private var exportErrorMessage: String?
    @State private var newSSIDInput = ""
    @State private var showToast = false
    @State private var toastMessage = ""
    @State private var expandDNS = false
    @State private var expandInbound = false
    @State private var lanIPv4Addresses: [String] = []
    @State private var draftProxyPort: String = ""
    @State private var draftRemoteDNSServer: String = ""
    @FocusState private var isProxyPortFocused: Bool
    @FocusState private var isRemoteDNSFocused: Bool

    private func commitProxyPortDraft() {
        let trimmed = draftProxyPort.trimmingCharacters(in: .whitespacesAndNewlines)
        if let port = UInt16(trimmed), port >= 1024 {
            configManager.localProxyPort = port
            draftProxyPort = String(port)
        } else {
            draftProxyPort = String(configManager.localProxyPort)
        }
    }

    private func commitRemoteDNSServerDraft() {
        let trimmed = draftRemoteDNSServer.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            configManager.remoteDNSServer = trimmed
            draftRemoteDNSServer = trimmed
        } else {
            draftRemoteDNSServer = configManager.remoteDNSServer
        }
    }

    private let remoteDNSTypes = ["https", "tls", "quic", "udp"]
    private let dnsStrategies = ["prefer_ipv4", "ipv4_only", "prefer_ipv6"]
    private let tunStacks = ["gvisor", "system", "mixed"]
    private let mtuOptions = [1500, 4064, 9000]

    private func tunStackLabel(_ stack: String) -> String {
        switch stack {
        case "gvisor": return L("tun_stack_gvisor")
        case "system": return L("tun_stack_system")
        case "mixed": return L("tun_stack_mixed")
        default: return stack
        }
    }

    private func tunStackDescription(_ stack: String) -> String {
        switch stack {
        case "gvisor": return L("tun_stack_gvisor_desc")
        case "system": return L("tun_stack_system_desc")
        case "mixed": return L("tun_stack_mixed_desc")
        default: return ""
        }
    }

    private func remoteDNSTypeLabel(_ type: String) -> String {
        switch type {
        case "https": return L("dns_type_doh")
        case "tls": return L("dns_type_dot")
        case "quic": return L("dns_type_doq")
        case "udp": return L("dns_type_udp")
        default: return L("dns_type_doh")
        }
    }

    private func remoteDNSTypeDescription(_ type: String) -> String {
        switch type {
        case "https": return L("dns_type_doh_desc")
        case "tls": return L("dns_type_dot_desc")
        case "quic": return L("dns_type_doq_desc")
        case "udp": return L("dns_type_udp_desc")
        default: return ""
        }
    }

    private func dnsStrategyLabel(_ strategy: String) -> String {
        switch strategy {
        case "prefer_ipv4": return L("dns_strategy_prefer_ipv4")
        case "ipv4_only": return L("dns_strategy_ipv4_only")
        case "prefer_ipv6": return L("dns_strategy_prefer_ipv6")
        default: return L("sort_default")
        }
    }
    private var autoRefreshIntervals: [(Int, String)] {
        [
            (30, "30\(L("seconds_suffix"))"),
            (60, "1\(L("minutes_suffix"))"),
            (300, "5\(L("minutes_suffix"))"),
            (600, "10\(L("minutes_suffix"))"),
            (1800, "30\(L("minutes_suffix"))"),
            (3600, "1\(L("hours_suffix"))")
        ]
    }

    private var dnsSummaryBadge: String {
        "\(remoteDNSTypeLabel(configManager.remoteDNSType)) · \(configManager.enableFakeIP ? "FakeIP" : "DNS")"
    }

    private var inboundSummaryBadge: String {
        "\(tunStackLabel(configManager.tunStack)) · MTU \(configManager.tunMTU)"
    }

    var body: some View {
        HiddifyPageScaffold(
            title: L("settings_tab"),
            leading: .none
        ) {
            // 1. Observability, Diagnostics & Remote Gateways
            HiddifyCard(cornerRadius: 18, padding: 14) {
                VStack(spacing: 12) {
                    if !embedded {
                        NavigationLink(destination: MonitorView()) {
                            HStack(spacing: 12) {
                                HiddifyIconBadge(
                                    systemName: "waveform.path.ecg",
                                    tint: HiddifyPalette.connectedEmerald,
                                    size: 32,
                                    cornerRadius: 9
                                )
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(L("logs_and_monitor"))
                                        .font(.subheadline.weight(.medium))
                                        .foregroundStyle(.primary)
                                    Text(vpnManager.isConnected
                                         ? "\(L("connections_count")): \(tunnelCommandService.status.connectionsIn)"
                                         : L("not_connected"))
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if vpnManager.status == .connected {
                                    Circle()
                                        .fill(HiddifyPalette.connectedEmerald)
                                        .frame(width: 7, height: 7)
                                }
                                Image(systemName: "chevron.right")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.secondary)
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        Divider()
                    }

                    NavigationLink(destination: NetworkDiagnosticsView()) {
                        HiddifyNavigationRow(
                            title: L("network_diagnostics"),
                            systemImage: "speedometer",
                            tint: HiddifyPalette.brandIndigo
                        )
                    }

                    if !embedded {
                        Divider()

                        NavigationLink(destination: RelayBoxNodesView()) {
                            HiddifyNavigationRow(
                                title: L("remote_nodes_tab"),
                                systemImage: "server.rack",
                                tint: HiddifyPalette.brandViolet,
                                trailingText: "\(remoteNodeStore.nodes.count)"
                            )
                        }
                    }

                    Divider()

                    Button {
                        showingBackupSheet = true
                        HiddifyHaptics.impact(.light)
                    } label: {
                        HiddifyNavigationRow(
                            title: L("backup_and_restore"),
                            systemImage: "externaldrive.fill.badge.timemachine",
                            tint: HiddifyPalette.connectedTeal
                        )
                    }
                    .buttonStyle(.plain)

                    Divider()

                    Button {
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
                    } label: {
                        HiddifyNavigationRow(
                            title: L("export_diagnostics"),
                            systemImage: "square.and.arrow.up",
                            tint: HiddifyPalette.connectingAmber
                        )
                    }
                    .buttonStyle(.plain)
                }
            }

            // 2. Connection Automation & LAN Sharing
            connectionCard

            // 3. Low-level Network & Core (Collapsed by default)
            dnsCard
            inboundCard

            // 4. Appearance & General
            HiddifySectionCard(title: L("appearance")) {
                HiddifyThemePickerGrid()
            }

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

                HiddifyToggleRow(
                    L("background_refresh"),
                    subtitle: L("background_refresh_desc"),
                    isOn: $configManager.enableBackgroundRefresh
                )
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

            // 5. About & Reset Defaults
            HiddifyCard(cornerRadius: 18, padding: 14) {
                VStack(spacing: 12) {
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

            HiddifyDestructiveButton(
                title: L("reset_network_defaults"),
                systemImage: "arrow.counterclockwise"
            ) {
                showingResetDefaultsAlert = true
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
        .onReceive(NotificationCenter.default.publisher(for: .dismissModalSheetsForDeepLink)) { _ in
            showingBackupSheet = false
        }
        .sheet(isPresented: $showingBackupSheet) {
            BackupRestoreSheetView()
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
        .alert(L("reset_network_defaults"), isPresented: $showingResetDefaultsAlert) {
            Button(L("cancel"), role: .cancel) {}
            Button(L("reset_confirm_action"), role: .destructive) {
                configManager.resetNetworkSettingsToDefaults()
                HiddifyHaptics.notify(.success)
                toastMessage = L("network_defaults_restored")
                showToast = true
            }
        } message: {
            Text(L("reset_network_defaults_desc"))
        }
        .toast(isPresented: $showToast, message: toastMessage, type: .success)
        .onAppear {
            refreshLANAddresses()
        }
        .onChange(of: configManager.allowLAN) { _, _ in
            refreshLANAddresses()
        }
        .onChange(of: runtimeCoordinator.lanProxyMode) { _, _ in
            refreshLANAddresses()
        }
    }

    // MARK: - Connection Automation & LAN Sharing

    private var connectionCard: some View {
        HiddifySectionCard(title: L("connection_options_title")) {
            HiddifyToggleRow(L("on_demand_vpn"), subtitle: L("on_demand_footer"), isOn: $configManager.enableOnDemand)

            if configManager.enableOnDemand {
                HiddifySegmentedBar(
                    options: [
                        (OnDemandMode.always, L("on_demand_mode_always")),
                        (OnDemandMode.cellularOnly, L("on_demand_mode_cellular")),
                        (OnDemandMode.untrustedWiFi, L("on_demand_mode_untrusted_wifi"))
                    ],
                    selection: $configManager.onDemandMode
                )

                if configManager.onDemandMode == .untrustedWiFi {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(L("on_demand_excluded_ssids"))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)

                        if configManager.onDemandExcludedSSIDs.isEmpty {
                            Text(L("no_trusted_ssids_hint"))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        } else {
                            LazyVGrid(
                                columns: [GridItem(.adaptive(minimum: 108), spacing: 8)],
                                spacing: 8
                            ) {
                                ForEach(configManager.onDemandExcludedSSIDs, id: \.self) { ssid in
                                    HStack(spacing: 5) {
                                        Image(systemName: "wifi")
                                            .font(.caption2.weight(.semibold))
                                            .foregroundStyle(HiddifyPalette.connectedTeal)
                                        Text(ssid)
                                            .font(.caption2.weight(.semibold))
                                            .lineLimit(1)
                                        Button {
                                            configManager.onDemandExcludedSSIDs.removeAll { $0 == ssid }
                                            HiddifyHaptics.impact(.light)
                                        } label: {
                                            Image(systemName: "xmark.circle.fill")
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                        }
                                        .buttonStyle(.plain)
                                        .accessibilityLabel(L("delete"))
                                    }
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 6)
                                    .background(
                                        Capsule().fill(
                                            HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack)
                                        )
                                    )
                                    .overlay(
                                        Capsule().stroke(
                                            HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack),
                                            lineWidth: 1
                                        )
                                    )
                                }
                            }
                        }

                        HStack(spacing: 8) {
                            TextField(L("ssid_placeholder"), text: $newSSIDInput)
                                .font(.subheadline)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .padding(.horizontal, 12)
                                .padding(.vertical, 8)
                                .background(
                                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                                        .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack))
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                                        .stroke(HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                                )
                                .onSubmit { appendSSIDChips() }

                            HiddifyPillButton(
                                title: L("add_ssid"),
                                systemImage: "plus",
                                isDisabled: newSSIDInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            ) {
                                appendSSIDChips()
                            }
                        }
                    }
                }
            }

            Divider()

            HiddifyToggleRow(
                L("auto_check_exit_ip"),
                subtitle: L("auto_check_exit_ip_desc"),
                isOn: $configManager.autoCheckExitIP
            )

            Divider()

            HiddifyToggleRow(L("allow_lan"), subtitle: L("allow_lan_desc"), isOn: $configManager.allowLAN)

            if configManager.allowLAN {
                HiddifyTextFieldRow(
                    label: L("port"),
                    placeholder: "7890",
                    text: $draftProxyPort,
                    monospaced: true,
                    keyboardType: .numberPad
                )
                .focused($isProxyPortFocused)
                .onSubmit { commitProxyPortDraft() }
                .onChange(of: isProxyPortFocused) { _, focused in
                    if !focused { commitProxyPortDraft() }
                }
                .onAppear {
                    if draftProxyPort.isEmpty {
                        draftProxyPort = String(configManager.localProxyPort)
                    }
                }
                .onDisappear { commitProxyPortDraft() }

                if case .vpnMixedInbound(let port) = runtimeCoordinator.lanProxyMode {
                    Text(String(format: L("lan_running_via_vpn"), String(port)))
                        .font(.caption2)
                        .foregroundStyle(HiddifyPalette.connectedEmerald)
                } else {
                    Text(L("lan_proxy_requires_vpn"))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }

                ForEach(lanIPv4Addresses, id: \.self) { address in
                    Text(address)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
            }

            Divider()

            HiddifyToggleRow(
                L("auto_refresh"),
                subtitle: L("auto_refresh_footer"),
                isOn: $configManager.autoRefreshLatency
            )

            if configManager.autoRefreshLatency {
                VStack(alignment: .leading, spacing: 8) {
                    Text(L("refresh_interval"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 84), spacing: 8)], spacing: 8) {
                        ForEach(autoRefreshIntervals, id: \.0) { value, label in
                            let selected = configManager.autoRefreshInterval == value
                            Button {
                                configManager.autoRefreshInterval = value
                                HiddifyHaptics.impact(.light)
                            } label: {
                                Text(label)
                                    .font(.caption.weight(.bold))
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 9)
                                    .background(
                                        RoundedRectangle(cornerRadius: 11, style: .continuous)
                                            .fill(selected ? HiddifyPalette.solidIndigo : HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack))
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 11, style: .continuous)
                                            .stroke(
                                                selected ? Color.clear : HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack),
                                                lineWidth: 1
                                            )
                                    )
                                    .foregroundStyle(selected ? Color.white : HiddifyPalette.unselectedLabel(colorScheme))
                            }
                            .buttonStyle(.plain)
                            .accessibilityAddTraits(selected ? .isSelected : [])
                        }
                    }
                }
            }
        }
    }

    // MARK: - Collapsible DNS Options

    private var dnsCard: some View {
        HiddifyCollapsibleSectionCard(
            title: L("dns_options_title"),
            badge: dnsSummaryBadge,
            isExpanded: $expandDNS
        ) {
            VStack(alignment: .leading, spacing: 6) {
                Text(L("remote_dns_type_label"))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                HiddifySegmentedBar(
                    options: remoteDNSTypes.map { ($0, remoteDNSTypeLabel($0)) },
                    selection: $configManager.remoteDNSType
                )
                Text(remoteDNSTypeDescription(configManager.remoteDNSType))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HiddifyTextFieldRow(
                label: L("remote_dns_server"),
                placeholder: "1.1.1.1",
                text: $draftRemoteDNSServer,
                monospaced: true
            )
            .focused($isRemoteDNSFocused)
            .onSubmit { commitRemoteDNSServerDraft() }
            .onChange(of: isRemoteDNSFocused) { _, focused in
                if !focused { commitRemoteDNSServerDraft() }
            }
            .onAppear {
                if draftRemoteDNSServer.isEmpty {
                    draftRemoteDNSServer = configManager.remoteDNSServer
                }
            }
            .onDisappear { commitRemoteDNSServerDraft() }

            HiddifyInfoRow(
                label: L("direct_dns_label"),
                value: L("direct_dns_local_value"),
                valueTint: HiddifyPalette.connectedEmerald,
                monospaced: false
            )

            HiddifyToggleRow(L("fake_ip"), subtitle: L("fake_ip_footer"), isOn: $configManager.enableFakeIP)
            HiddifyToggleRow(
                L("independent_dns_cache"),
                subtitle: L("independent_dns_cache_desc"),
                isOn: $configManager.independentDNSCache
            )

            HiddifyMenuRow(
                label: L("dns_strategy"),
                valueText: dnsStrategyLabel(configManager.dnsStrategy)
            ) {
                Button(L("sort_default")) { configManager.dnsStrategy = "" }
                ForEach(dnsStrategies, id: \.self) { value in
                    Button(dnsStrategyLabel(value)) { configManager.dnsStrategy = value }
                }
            }
        }
    }

    // MARK: - Collapsible TUN Inbound Options

    private var inboundCard: some View {
        HiddifyCollapsibleSectionCard(
            title: L("inbound_network_title"),
            badge: inboundSummaryBadge,
            isExpanded: $expandInbound
        ) {
            VStack(alignment: .leading, spacing: 6) {
                Text(L("tun_stack_label"))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                HiddifySegmentedBar(
                    options: tunStacks.map { ($0, tunStackLabel($0)) },
                    selection: $configManager.tunStack
                )
                Text(tunStackDescription(configManager.tunStack))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text(L("tun_mtu_label"))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                HStack(spacing: 6) {
                    ForEach(mtuOptions, id: \.self) { mtu in
                        let selected = configManager.tunMTU == mtu
                        let label = mtu == 1500 ? L("tun_mtu_recommended") : "\(mtu)"
                        Button {
                            configManager.tunMTU = mtu
                            HiddifyHaptics.impact(.light)
                        } label: {
                            Text(label)
                                .font(.caption.weight(.semibold).monospacedDigit())
                                .lineLimit(1)
                                .minimumScaleFactor(0.8)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 7)
                                .background(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .fill(selected ? HiddifyPalette.solidTeal : HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack))
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .stroke(selected ? .clear : HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                                )
                                .foregroundStyle(selected ? Color.white : HiddifyPalette.unselectedLabel(colorScheme))
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                    }
                }
                Text(L("tun_mtu_desc"))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HiddifyToggleRow(L("strict_route"), subtitle: L("strict_route_desc"), isOn: $configManager.strictRoute)
            HiddifyToggleRow(L("ipv6_support"), subtitle: L("ipv6_support_desc"), isOn: $configManager.ipv6Support)
            HiddifyToggleRow(L("udp_forwarding"), subtitle: L("udp_forwarding_desc"), isOn: $configManager.udpForwarding)
        }
    }

    private func appendSSIDChips() {
        let candidates = newSSIDInput
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !candidates.isEmpty else { return }
        var updated = configManager.onDemandExcludedSSIDs
        for ssid in candidates where !updated.contains(ssid) {
            updated.append(ssid)
        }
        configManager.onDemandExcludedSSIDs = updated
        newSSIDInput = ""
        HiddifyHaptics.impact(.light)
    }

    private func refreshLANAddresses() {
        guard configManager.allowLAN else {
            lanIPv4Addresses = []
            return
        }
        Task { @MainActor in
            let addresses = await Self.fetchLANAddresses()
            lanIPv4Addresses = addresses
        }
    }

    private nonisolated static func fetchLANAddresses() async -> [String] {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                continuation.resume(returning: NetworkUtils.getAllIPv4Addresses())
            }
        }
    }
}
