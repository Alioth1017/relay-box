import SwiftUI

struct HiddifyConfigOptionsView: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var showingPreview = false
    @State private var showingWARPSheet = false
    @State private var isUpdatingGeo = false
    @State private var geoLastUpdated: Date? = GeoAssetManager.lastUpdatedDate()
    @State private var geoUpdateFailed = false
    @State private var expandTLSMux = false

    private static let geoDateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .short
        formatter.timeStyle = .short
        return formatter
    }()

    private let muxProtocols = ["h2mux", "smux", "yamux"]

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
            customRulesCard
            warpCard
            tlsAndMuxCard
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
            geoLastUpdated = GeoAssetManager.lastUpdatedDate()
        }
    }

    // MARK: - Card 1: Region & Built-in Routing

    private var routeCard: some View {
        HiddifySectionCard(
            title: L("route_options_title"),
            badge: HiddifyFlagHelper.badge(for: configManager.regionPreset)
        ) {
            HiddifySegmentedBar(
                options: RegionPreset.allCases.map { ($0, HiddifyFlagHelper.badge(for: $0)) },
                selection: $configManager.regionPreset
            )

            HiddifyToggleRow(L("block_ads"), subtitle: L("block_ads_desc"), isOn: $configManager.blockAds)
            HiddifyToggleRow(L("bypass_lan"), subtitle: L("bypass_lan_desc"), isOn: $configManager.bypassLAN)
            HiddifyToggleRow(L("resolve_destination"), subtitle: L("resolve_destination_desc"), isOn: $configManager.resolveDestination)
            HiddifyToggleRow(L("builtin_rule_sets"), subtitle: L("builtin_rule_sets_footer"), isOn: $configManager.enableBuiltinRuleSets)

            HiddifyMenuRow(
                label: L("url_test_probe_url"),
                valueText: (URLTestProbePreset(rawValue: URLTestProbePreset.normalize(configManager.urlTestURL)) ?? .gstatic).displayName
            ) {
                ForEach(URLTestProbePreset.allCases) { preset in
                    Button {
                        configManager.urlTestURL = preset.rawValue
                    } label: {
                        if URLTestProbePreset.normalize(configManager.urlTestURL) == preset.rawValue {
                            Label(preset.displayName, systemImage: "checkmark")
                        } else {
                            Text(preset.displayName)
                        }
                    }
                }
            }

            if configManager.enableBuiltinRuleSets {
                VStack(alignment: .leading, spacing: 6) {
                    Text(L("rule_set_source"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    HiddifySegmentedBar(
                        options: [
                            (RuleSetSource.sagernet, "SagerNet"),
                            (RuleSetSource.metacubex, "MetaCubeX")
                        ],
                        selection: $configManager.ruleSetSource
                    )
                    Text(L("rule_set_source_desc"))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        if geoUpdateFailed {
                            Text(L("geo_update_failed"))
                                .font(.caption2)
                                .foregroundStyle(HiddifyPalette.errorRose)
                        } else if let geoLastUpdated {
                            Text(String(format: L("geo_last_updated_format"), Self.geoDateFormatter.string(from: geoLastUpdated)))
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        } else {
                            Text(L("geo_builtin_offline"))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }

                    Spacer(minLength: 6)

                    HiddifyPillButton(
                        title: isUpdatingGeo ? L("geo_updating") : L("geo_update_now"),
                        systemImage: "arrow.triangle.2.circlepath",
                        isDisabled: isUpdatingGeo
                    ) {
                        triggerManualGeoUpdate()
                    }
                }
            }
        }
    }

    // MARK: - Card 2: Custom Rules & .srs Rule-Sets

    private var customRulesCard: some View {
        let enabledSets = configManager.customRuleSets.filter(\.enabled).count
        return HiddifySectionCard(
            title: L("custom_rules_and_srs"),
            badge: "\(configManager.rules.count) + \(enabledSets)"
        ) {
            VStack(alignment: .leading, spacing: 8) {
                Text(L("routing_scenarios_title"))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                LazyVGrid(
                    columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)],
                    spacing: 8
                ) {
                    ForEach(RoutingScenarioPack.allCases) { pack in
                        let isEnabled = configManager.isScenarioPackEnabled(pack)
                        let tint: Color = pack.defaultPolicy == .direct
                            ? HiddifyPalette.connectedTeal
                            : HiddifyPalette.brandIndigo
                        Button {
                            configManager.setScenarioPack(pack, enabled: !isEnabled)
                            HiddifyHaptics.impact(.light)
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: pack.systemImage)
                                    .font(.caption.weight(.bold))
                                    .foregroundStyle(isEnabled ? Color.white : tint)
                                    .frame(width: 24, height: 24)
                                    .background(
                                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                                            .fill(
                                                isEnabled
                                                    ? tint
                                                    : HiddifyPalette.pillBackground(tint, scheme: colorScheme, trueBlack: themeManager.isTrueBlack)
                                            )
                                    )
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(scenarioPackLabel(pack))
                                        .font(.caption.weight(.bold))
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                    Text(pack.defaultPolicy == .direct ? L("policy_direct") : L("policy_proxy"))
                                        .font(.caption2)
                                        .foregroundStyle(isEnabled ? tint : .secondary)
                                }
                                Spacer(minLength: 2)
                                if isEnabled {
                                    Image(systemName: "checkmark.circle.fill")
                                        .font(.caption)
                                        .foregroundStyle(tint)
                                }
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .background(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .fill(
                                        isEnabled
                                            ? HiddifyPalette.pillBackground(tint, scheme: colorScheme, trueBlack: themeManager.isTrueBlack)
                                            : HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack)
                                    )
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .stroke(
                                        isEnabled
                                            ? tint
                                            : HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack),
                                        lineWidth: isEnabled ? 1.25 : 1
                                    )
                            )
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(isEnabled ? .isSelected : [])
                    }
                }
            }

            Divider()

            NavigationLink(destination: ConfigView()) {
                HiddifyNavigationRow(
                    title: L("manage_custom_rules"),
                    subtitle: "\(L("rules")): \(configManager.rules.count) · \(L("custom_rule_sets")): \(enabledSets)/\(CustomRuleSet.maxAllowedCount)",
                    systemImage: "list.bullet.rectangle.portrait",
                    tint: HiddifyPalette.brandIndigo
                )
            }
        }
    }

    private func scenarioPackLabel(_ pack: RoutingScenarioPack) -> String {
        switch pack {
        case .ai: return L("scenario_pack_ai")
        case .streaming: return L("scenario_pack_streaming")
        case .telegram: return L("scenario_pack_telegram")
        case .github: return L("scenario_pack_github")
        case .appleDirect: return L("scenario_pack_apple_direct")
        }
    }

    // MARK: - Card 3: WARP & Chain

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
                        .accessibilityAddTraits(selected ? .isSelected : [])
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

    // MARK: - Collapsible Anti-Censorship: TLS Tricks & Multiplex

    private var tlsMuxSummaryBadge: String {
        var tags: [String] = []
        if configManager.globalTLSFragment || configManager.globalTLSRecordFragment {
            tags.append(L("badge_tls_fragment"))
        }
        if configManager.globalMuxEnabled {
            tags.append(L("badge_mux"))
        }
        return tags.isEmpty ? L("default_short") : tags.joined(separator: " · ")
    }

    private var tlsAndMuxCard: some View {
        HiddifyCollapsibleSectionCard(
            title: L("tls_and_mux_title"),
            badge: tlsMuxSummaryBadge,
            isExpanded: $expandTLSMux
        ) {
            HiddifyToggleRow(L("global_tls_fragment"), subtitle: L("global_tls_fragment_desc"), isOn: $configManager.globalTLSFragment)
            HiddifyToggleRow(
                L("tls_record_fragment"),
                subtitle: L("tls_record_fragment_desc"),
                isOn: $configManager.globalTLSRecordFragment
            )
            HiddifyToggleRow(L("global_mux"), subtitle: L("global_mux_desc"), isOn: $configManager.globalMuxEnabled)

            if configManager.globalMuxEnabled {
                VStack(alignment: .leading, spacing: 6) {
                    Text(L("mux_protocol_label"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    HiddifySegmentedBar(
                        options: muxProtocols.map { ($0, $0) },
                        selection: $configManager.globalMuxProtocol
                    )
                    Text(L("mux_protocol_desc"))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HiddifyToggleRow(
                    L("multiplex_padding"),
                    subtitle: L("multiplex_padding_desc"),
                    isOn: $configManager.globalMuxPadding
                )
            }
        }
    }

    private func triggerManualGeoUpdate() {
        guard !isUpdatingGeo else { return }
        isUpdatingGeo = true
        geoUpdateFailed = false
        let source = configManager.ruleSetSource
        Task { @MainActor in
            let summary = await GeoAssetManager.refreshAssetsNow(source: source)
            isUpdatingGeo = false
            geoLastUpdated = summary.updatedAt ?? GeoAssetManager.lastUpdatedDate()
            if summary.updatedCount > 0 {
                HiddifyHaptics.notify(.success)
                VPNManager.shared.requestTunnelHotReload(reason: "geo assets updated")
            } else {
                geoUpdateFailed = true
                HiddifyHaptics.notify(.error)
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
    @State private var showClearConfirm = false
    @State private var draftPrivateKey = ""
    @State private var draftPeerPublicKey = ""
    @State private var draftEndpointHost = ""
    @State private var draftEndpointPort = ""
    @State private var draftLocalAddress = ""
    @State private var draftReserved = ""
    @State private var didLoadDrafts = false

    private func loadDraftsFromConfig() {
        draftPrivateKey = configManager.warpPrivateKey
        draftPeerPublicKey = configManager.warpPeerPublicKey
        draftEndpointHost = configManager.warpEndpointHost
        draftEndpointPort = String(configManager.warpEndpointPort)
        draftLocalAddress = configManager.warpLocalAddress
        draftReserved = configManager.warpReserved
        didLoadDrafts = true
    }

    private func commitDraftsToConfig() {
        guard didLoadDrafts else { return }
        if configManager.warpPrivateKey != draftPrivateKey {
            configManager.warpPrivateKey = draftPrivateKey
        }
        if configManager.warpPeerPublicKey != draftPeerPublicKey {
            configManager.warpPeerPublicKey = draftPeerPublicKey
        }
        let host = draftEndpointHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !host.isEmpty, configManager.warpEndpointHost != host {
            configManager.warpEndpointHost = host
        }
        if let port = UInt16(draftEndpointPort.trimmingCharacters(in: .whitespacesAndNewlines)),
           port > 0, configManager.warpEndpointPort != port {
            configManager.warpEndpointPort = port
        }
        if configManager.warpLocalAddress != draftLocalAddress {
            configManager.warpLocalAddress = draftLocalAddress
        }
        if configManager.warpReserved != draftReserved {
            configManager.warpReserved = draftReserved
        }
    }

    var body: some View {
        HiddifyPageScaffold(
            title: L("warp_configure_keys"),
            leading: .close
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
                    text: $draftPrivateKey
                )
                HiddifyTextFieldRow(
                    label: L("wg_peer_public_key"),
                    placeholder: L("wg_peer_public_key"),
                    text: $draftPeerPublicKey,
                    monospaced: true
                )
            }

            HiddifySectionCard(title: L("endpoint")) {
                HiddifyTextFieldRow(
                    label: L("host"),
                    placeholder: "engage.cloudflareclient.com",
                    text: $draftEndpointHost,
                    monospaced: true
                )
                HiddifyTextFieldRow(
                    label: L("port"),
                    placeholder: "2408",
                    text: $draftEndpointPort,
                    monospaced: true,
                    keyboardType: .numberPad
                )
                HiddifyTextFieldRow(
                    label: L("wg_local_address"),
                    placeholder: "172.16.0.2/32",
                    text: $draftLocalAddress,
                    monospaced: true
                )
                HiddifyTextFieldRow(
                    label: L("wg_reserved_optional"),
                    placeholder: "0,0,0",
                    text: $draftReserved,
                    monospaced: true
                )
            }

            if configManager.activeWARPConfig.isConfigured || !draftPrivateKey.isEmpty {
                HiddifyDestructiveButton(title: L("warp_clear_keys")) {
                    showClearConfirm = true
                }
            }
        }
        .onAppear {
            if !didLoadDrafts {
                loadDraftsFromConfig()
            }
        }
        .onDisappear {
            commitDraftsToConfig()
        }
        .confirmationDialog(L("warp_clear_keys"), isPresented: $showClearConfirm, titleVisibility: .visible) {
            Button(L("warp_clear_keys"), role: .destructive) {
                clearWARPKeys()
            }
            Button(L("cancel"), role: .cancel) {}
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
                loadDraftsFromConfig()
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
        loadDraftsFromConfig()
        statusMessage = nil
        HiddifyHaptics.impact(.medium)
    }
}
