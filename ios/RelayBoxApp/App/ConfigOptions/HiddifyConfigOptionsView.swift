import SwiftUI

struct HiddifyConfigOptionsView: View {
    var embedded = false

    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var runtimeCoordinator: RuntimeCoordinator
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var showingPreview = false
    @State private var showingWARPSheet = false
    @State private var lanIPv4Addresses: [String] = []

    private let remoteDNSTypes: [(String, String)] = [
        ("https", "DoH"),
        ("tls", "DoT"),
        ("quic", "DoQ"),
        ("udp", "UDP")
    ]
    private let dnsStrategies: [(String, String)] = [
        ("prefer_ipv4", "prefer_ipv4"),
        ("ipv4_only", "ipv4_only"),
        ("prefer_ipv6", "prefer_ipv6")
    ]
    private let muxProtocols = ["h2mux", "smux", "yamux"]
    private let tunStacks = ["gvisor", "system", "mixed"]
    private let mtuOptions = [1500, 4064, 9000]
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

    var body: some View {
        HiddifyPageScaffold(
            title: L("config_options_tab"),
            leading: .none
        ) {
            HiddifyPillButton(
                title: L("redacted_preview_short"),
                systemImage: "checkmark.shield"
            ) {
                showingPreview = true
            }
        } content: {
            routeCard
            warpCard
            tlsAndMuxCard
            dnsCard
            inboundCard
            connectionCard
        }
        .sheet(isPresented: $showingPreview) {
            ConfigPreviewSheetView(configManager: configManager)
                .hiddifySheetBackground()
        }
        .sheet(isPresented: $showingWARPSheet, onDismiss: {
            if configManager.warpEnabled && !configManager.activeWARPConfig.isConfigured {
                configManager.warpEnabled = false
            }
        }) {
            WARPSettingsSheetView(configManager: configManager)
                .hiddifySheetBackground()
        }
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

    // MARK: - Card 1: Route Options

    private var routeCard: some View {
        HiddifySectionCard(
            title: L("route_options_title"),
            badge: HiddifyFlagHelper.badge(for: configManager.regionPreset)
        ) {
            HiddifySegmentedBar(
                options: RegionPreset.allCases.map { ($0, HiddifyFlagHelper.badge(for: $0)) },
                selection: $configManager.regionPreset
            )

            HiddifySegmentedBar(
                options: [
                    (ConfigManager.RunningMode.config, L("rules")),
                    (ConfigManager.RunningMode.proxy, L("global")),
                    (ConfigManager.RunningMode.direct, L("direct"))
                ],
                selection: $configManager.runningMode,
                activeTint: HiddifyPalette.connectedEmerald
            )

            HiddifyToggleRow(L("block_ads"), subtitle: L("block_ads_desc"), isOn: $configManager.blockAds)
            HiddifyToggleRow(L("bypass_lan"), subtitle: L("bypass_lan_desc"), isOn: $configManager.bypassLAN)
            HiddifyToggleRow(L("resolve_destination"), subtitle: L("resolve_destination_desc"), isOn: $configManager.resolveDestination)
            HiddifyToggleRow(L("builtin_rule_sets"), subtitle: L("builtin_rule_sets_footer"), isOn: $configManager.enableBuiltinRuleSets)

            Divider()

            NavigationLink(destination: ConfigView()) {
                HiddifyNavigationRow(
                    title: L("custom_rules_and_srs"),
                    systemImage: "list.bullet.rectangle.portrait",
                    tint: HiddifyPalette.brandIndigo,
                    trailingText: "\(configManager.rules.count) / \(configManager.customRuleSets.count)"
                )
            }
        }
    }

    // MARK: - Card 2: WARP & Chain

    private var warpCard: some View {
        let configured = configManager.activeWARPConfig.isConfigured
        return HiddifySectionCard(
            title: L("warp_chain_title"),
            badge: configured ? L("warp_configured") : L("warp_keys_required"),
            badgeTint: configured ? HiddifyPalette.connectedEmerald : HiddifyPalette.connectingAmber
        ) {
            HiddifyToggleRow(L("enable_warp"), subtitle: L("enable_warp_desc"), isOn: $configManager.warpEnabled)
                .onChange(of: configManager.warpEnabled) { _, newValue in
                    if newValue && !configManager.activeWARPConfig.isConfigured {
                        showingWARPSheet = true
                    }
                }

            if configManager.warpEnabled {
                VStack(spacing: 6) {
                    ForEach(WARPChainMode.allCases) { mode in
                        let selected = configManager.warpChainMode == mode
                        Button {
                            configManager.warpChainMode = mode
                            HiddifyHaptics.impact(.light)
                        } label: {
                            HStack {
                                Text(warpModeLabel(mode))
                                    .font(.caption.weight(.semibold))
                                Spacer()
                                if selected {
                                    Image(systemName: "checkmark.circle.fill")
                                }
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 9)
                            .background(
                                RoundedRectangle(cornerRadius: 11, style: .continuous)
                                    .fill(
                                        selected
                                            ? HiddifyPalette.pillBackground(HiddifyPalette.connectingAmber, scheme: colorScheme, trueBlack: themeManager.isTrueBlack)
                                            : HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack)
                                    )
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 11, style: .continuous)
                                    .stroke(
                                        selected
                                            ? HiddifyPalette.pillBorder(HiddifyPalette.connectingAmber, scheme: colorScheme, trueBlack: themeManager.isTrueBlack)
                                            : HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack),
                                        lineWidth: 1
                                    )
                            )
                            .foregroundStyle(selected ? HiddifyPalette.connectingAmber : Color.primary)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            Button {
                showingWARPSheet = true
                HiddifyHaptics.impact(.light)
            } label: {
                HiddifyNavigationRow(
                    title: L("warp_configure_keys"),
                    systemImage: "key.fill",
                    tint: HiddifyPalette.connectingAmber
                )
            }
            .buttonStyle(.plain)
        }
    }

    // MARK: - Card 3: TLS Tricks & Multiplex

    private var tlsAndMuxCard: some View {
        HiddifySectionCard(title: L("tls_and_mux_title"), badge: "TLS / Mux") {
            HiddifyToggleRow(L("global_tls_fragment"), subtitle: L("global_tls_fragment_desc"), isOn: $configManager.globalTLSFragment)
            HiddifyToggleRow(L("tls_record_fragment"), isOn: $configManager.globalTLSRecordFragment)
            HiddifyToggleRow(L("global_mux"), subtitle: L("global_mux_desc"), isOn: $configManager.globalMuxEnabled)

            if configManager.globalMuxEnabled {
                HiddifySegmentedBar(
                    options: muxProtocols.map { ($0, $0) },
                    selection: $configManager.globalMuxProtocol
                )
                HiddifyToggleRow(L("multiplex_padding"), isOn: $configManager.globalMuxPadding)
            }
        }
    }

    // MARK: - Card 4: DNS Options

    private var dnsCard: some View {
        HiddifySectionCard(
            title: L("dns_options_title"),
            badge: configManager.enableFakeIP ? "FakeDNS" : "DNS"
        ) {
            HiddifySegmentedBar(
                options: remoteDNSTypes,
                selection: $configManager.remoteDNSType
            )

            HiddifyTextFieldRow(
                label: L("remote_dns_server"),
                placeholder: "1.1.1.1",
                text: $configManager.remoteDNSServer,
                monospaced: true
            )

            HiddifyInfoRow(
                label: L("direct_dns_label"),
                value: "local",
                valueTint: HiddifyPalette.connectedEmerald
            )

            HiddifyToggleRow(L("fake_ip"), subtitle: L("fake_ip_footer"), isOn: $configManager.enableFakeIP)
            HiddifyToggleRow(L("independent_dns_cache"), isOn: $configManager.independentDNSCache)

            HiddifyMenuRow(
                label: L("dns_strategy"),
                valueText: configManager.dnsStrategy.isEmpty ? L("sort_default") : configManager.dnsStrategy,
                monospaced: !configManager.dnsStrategy.isEmpty
            ) {
                Button(L("sort_default")) { configManager.dnsStrategy = "" }
                ForEach(dnsStrategies, id: \.0) { value, label in
                    Button(label) { configManager.dnsStrategy = value }
                }
            }
        }
    }

    // MARK: - Card 5: Inbound & Network (TUN)

    private var inboundCard: some View {
        HiddifySectionCard(
            title: L("inbound_network_title"),
            badge: "\(configManager.tunStack) · \(configManager.tunMTU)"
        ) {
            HiddifySegmentedBar(
                options: tunStacks.map { ($0, $0) },
                selection: $configManager.tunStack
            )

            // MTU Presets
            HStack(spacing: 6) {
                Text("MTU")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.secondary)
                    .padding(.trailing, 4)
                ForEach(mtuOptions, id: \.self) { mtu in
                    let selected = configManager.tunMTU == mtu
                    Button {
                        configManager.tunMTU = mtu
                        HiddifyHaptics.impact(.light)
                    } label: {
                        Text("\(mtu)")
                            .font(.caption.weight(.semibold).monospacedDigit())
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
                }
            }

            HiddifyToggleRow(L("strict_route"), isOn: $configManager.strictRoute)
            HiddifyToggleRow(L("ipv6_support"), isOn: $configManager.ipv6Support)
            HiddifyToggleRow(L("udp_forwarding"), isOn: $configManager.udpForwarding)
            HiddifyToggleRow(L("allow_lan"), isOn: $configManager.allowLAN)

            if configManager.allowLAN {
                HiddifyTextFieldRow(
                    label: L("port"),
                    placeholder: "7890",
                    text: Binding(
                        get: { String(configManager.localProxyPort) },
                        set: { if let port = UInt16($0), port > 0 { configManager.localProxyPort = port } }
                    ),
                    monospaced: true,
                    keyboardType: .numberPad
                )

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
        }
    }

    // MARK: - Card 6: Connection & On-Demand

    private var connectionCard: some View {
        HiddifySectionCard(title: L("connection_options_title")) {
            HiddifyToggleRow(L("on_demand_vpn"), subtitle: L("on_demand_footer"), isOn: $configManager.enableOnDemand)

            if configManager.enableOnDemand {
                HiddifyTextFieldRow(
                    label: L("on_demand_excluded_ssids"),
                    placeholder: "Home WiFi, Office",
                    text: Binding(
                        get: { configManager.onDemandExcludedSSIDs.joined(separator: ", ") },
                        set: { newValue in
                            configManager.onDemandExcludedSSIDs = newValue
                                .split(separator: ",")
                                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                                .filter { !$0.isEmpty }
                        }
                    )
                )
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
                        }
                    }
                }
            }
        }
    }

    private func warpModeLabel(_ mode: WARPChainMode) -> String {
        switch mode {
        case .proxyOverWarp: return L("warp_mode_proxy_over_warp")
        case .warpOverProxy: return L("warp_mode_warp_over_proxy")
        case .standalone: return L("warp_mode_standalone")
        }
    }
}

// MARK: - WARP Credentials Sheet (Zero-Logging)

struct WARPSettingsSheetView: View {
    @ObservedObject var configManager: ConfigManager

    @State private var isGenerating = false
    @State private var statusMessage: String?
    @State private var statusIsError = false

    var body: some View {
        HiddifyPageScaffold(
            title: L("warp_configure_keys"),
            leading: .close,
            dismissKeyboardInteractively: true
        ) {
            HiddifySectionCard(title: L("warp_chain_title"), badge: "WARP", badgeTint: HiddifyPalette.connectingAmber) {
                HiddifyPrimaryButton(
                    title: isGenerating ? L("warp_generating") : L("warp_generate_free"),
                    systemImage: "bolt.shield.fill",
                    isLoading: isGenerating
                ) {
                    generateFreeWARP()
                }

                if let statusMessage {
                    HiddifyAlertBanner(
                        kind: statusIsError ? .error : .success,
                        message: statusMessage
                    )
                }

                HiddifyAlertBanner(kind: .info, message: L("warp_security_footer"))
            }

            HiddifySectionCard(title: L("details")) {
                HiddifySecureFieldRow(
                    label: L("wg_private_key"),
                    placeholder: L("wg_private_key"),
                    text: $configManager.warpPrivateKey
                )
                HiddifyTextFieldRow(
                    label: L("wg_peer_public_key"),
                    placeholder: L("wg_peer_public_key"),
                    text: $configManager.warpPeerPublicKey,
                    monospaced: true
                )
            }

            HiddifySectionCard(title: L("endpoint")) {
                HiddifyTextFieldRow(
                    label: L("host"),
                    placeholder: "engage.cloudflareclient.com",
                    text: $configManager.warpEndpointHost,
                    monospaced: true
                )
                HiddifyTextFieldRow(
                    label: L("port"),
                    placeholder: "2408",
                    text: Binding(
                        get: { String(configManager.warpEndpointPort) },
                        set: { if let p = UInt16($0), p > 0 { configManager.warpEndpointPort = p } }
                    ),
                    monospaced: true,
                    keyboardType: .numberPad
                )
                HiddifyTextFieldRow(
                    label: L("wg_local_address"),
                    placeholder: "172.16.0.2/32",
                    text: $configManager.warpLocalAddress,
                    monospaced: true
                )
                HiddifyTextFieldRow(
                    label: L("wg_reserved_optional"),
                    placeholder: "0,0,0",
                    text: $configManager.warpReserved,
                    monospaced: true
                )
            }

            if configManager.activeWARPConfig.isConfigured {
                HiddifyDestructiveButton(title: L("warp_clear_keys")) {
                    clearWARPKeys()
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private func generateFreeWARP() {
        guard !isGenerating else { return }
        isGenerating = true
        statusMessage = nil
        statusIsError = false

        Task { @MainActor in
            do {
                let result = try await Self.performWARPRegistration()
                configManager.warpPrivateKey = result.privateKey
                configManager.warpPeerPublicKey = result.peerPublicKey
                configManager.warpEndpointHost = result.endpointHost
                configManager.warpEndpointPort = result.endpointPort
                configManager.warpLocalAddress = result.localAddress
                configManager.warpReserved = result.reserved
                configManager.warpEnabled = true
                statusMessage = L("warp_generated_success")
                statusIsError = false
                isGenerating = false
                HiddifyHaptics.notify(.success)
            } catch {
                statusMessage = error.localizedDescription
                statusIsError = true
                isGenerating = false
                HiddifyHaptics.notify(.error)
            }
        }
    }

    private nonisolated static func performWARPRegistration() async throws -> WARPRegistrationResult {
        let service = WARPRegistrationService()
        return try await service.registerFreeAccount()
    }

    private func clearWARPKeys() {
        configManager.warpEnabled = false
        configManager.warpPrivateKey = ""
        configManager.warpPeerPublicKey = ""
        configManager.warpEndpointHost = WARPRegistrationService.defaultEndpointHost
        configManager.warpEndpointPort = WARPRegistrationService.defaultEndpointPort
        configManager.warpLocalAddress = "172.16.0.2/32"
        configManager.warpReserved = ""
        statusMessage = nil
        HiddifyHaptics.impact(.medium)
    }
}
