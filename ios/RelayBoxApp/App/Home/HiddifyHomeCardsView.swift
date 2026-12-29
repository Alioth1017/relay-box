import SwiftUI

extension HiddifyHomeView {
    // MARK: - Hiddify v4 Route Path Topology Card

    var isWARPActive: Bool {
        configManager.warpEnabled && configManager.activeWARPConfig.isConfigured
    }

    var routePathCard: some View {
        HiddifyCard(cornerRadius: 18, padding: 0) {
            VStack(spacing: 0) {
                Button(action: onOpenProxies) {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text(L("route_path_title"))
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Spacer()
                            if let latency = activeServerLatency {
                                Text(latency < 0 ? L("timeout") : "\(latency)ms")
                                    .font(.caption2.weight(.bold).monospacedDigit())
                                    .foregroundStyle(HiddifyPalette.latencyColor(for: latency))
                            }
                        }

                        HStack(spacing: 6) {
                            Text("📱 \(L("this_device"))")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.primary)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 5)
                                .background(
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack))
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .stroke(HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                                )
                                .lineLimit(1)
                                .fixedSize()

                            if isWARPActive {
                                switch configManager.warpChainMode {
                                case .proxyOverWarp:
                                    if let server = activeServer {
                                        routeArrow
                                        serverBadgePill(server)
                                    }
                                    routeArrow
                                    warpBadgePill
                                case .warpOverProxy:
                                    routeArrow
                                    warpBadgePill
                                    if let server = activeServer {
                                        routeArrow
                                        serverBadgePill(server)
                                    }
                                case .standalone:
                                    routeArrow
                                    warpBadgePill
                                }
                            } else if let server = activeServer {
                                routeArrow
                                serverBadgePill(server)
                            }

                            Spacer(minLength: 4)
                            HiddifySignalBars(latencyMs: activeServerLatency)
                        }
                    }
                    .padding(14)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Divider()
                    .padding(.horizontal, 14)

                exitIPRow
                    .padding(.horizontal, 14)
                    .padding(.vertical, 9)
            }
        }
    }

    var exitIPRow: some View {
        HStack(spacing: 8) {
            if exitIPService.isChecking {
                ProgressView()
                    .scaleEffect(0.68)
                Text(L("checking_exit_ip"))
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.secondary)
                Spacer()
            } else if let info = exitIPService.info {
                Text(info.flagEmoji)
                    .font(.caption)
                Text(info.countryName)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Button {
                    revealFullExitIP.toggle()
                    HiddifyHaptics.impact(.light)
                } label: {
                    Text(revealFullExitIP ? info.ip : info.maskedIP)
                        .font(.caption2.weight(.medium).monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .buttonStyle(.plain)
                if info.isWARPActive {
                    HiddifyBadge(text: "WARP ✓", tint: HiddifyPalette.connectingAmber)
                }
                Spacer()
                Button {
                    HiddifyHaptics.impact(.light)
                    exitIPService.checkNow()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            } else if let error = exitIPService.errorMessage {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.caption2)
                    .foregroundStyle(HiddifyPalette.errorRose)
                Text(error)
                    .font(.caption2)
                    .foregroundStyle(HiddifyPalette.errorRose)
                    .lineLimit(1)
                Spacer()
                Button {
                    HiddifyHaptics.impact(.light)
                    exitIPService.checkNow()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(HiddifyPalette.brandIndigo)
                }
                .buttonStyle(.plain)
            } else {
                Button {
                    HiddifyHaptics.impact(.light)
                    exitIPService.checkNow()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "globe.americas.fill")
                            .font(.system(size: 11, weight: .semibold))
                        Text(L("check_exit_ip"))
                            .font(.caption2.weight(.semibold))
                    }
                    .foregroundStyle(HiddifyPalette.brandIndigo)
                }
                .buttonStyle(.plain)
                Spacer()
                Text(L("exit_ip_tap_reveal"))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - Telemetry Dock + Quick Status Pills

    var telemetryDockCard: some View {
        let st = tunnelCommandService.status
        return HiddifyCard(cornerRadius: 18, padding: 0) {
            VStack(spacing: 0) {
                Button(action: onOpenMonitor) {
                    HStack(spacing: 0) {
                        telemetryMetric(
                            title: "↓ \(L("live_traffic"))",
                            value: "\(ConnectionMonitor.formatBytes(Double(st.downlinkSpeed)))/s",
                            tint: HiddifyPalette.connectedEmerald
                        )
                        Divider().frame(height: 28)
                        telemetryMetric(
                            title: "↑",
                            value: "\(ConnectionMonitor.formatBytes(Double(st.uplinkSpeed)))/s",
                            tint: HiddifyPalette.brandIndigo
                        )
                        Divider().frame(height: 28)
                        telemetryMetric(
                            title: L("connections_count"),
                            value: "\(st.connectionsIn)",
                            tint: .primary
                        )
                    }
                    .padding(.vertical, 12)
                    .padding(.horizontal, 6)
                }
                .buttonStyle(.plain)

                Divider()

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 7) {
                        quickPill(
                            text: HiddifyFlagHelper.badge(for: configManager.regionPreset),
                            active: true,
                            tint: HiddifyPalette.brandIndigo
                        ) {
                            let all = RegionPreset.allCases
                            if let idx = all.firstIndex(of: configManager.regionPreset) {
                                configManager.regionPreset = all[(idx + 1) % all.count]
                                HiddifyHaptics.impact(.light)
                            }
                        }

                        quickPill(
                            text: "\(L("ads_short")) \(configManager.blockAds ? "ON" : "OFF")",
                            active: configManager.blockAds,
                            tint: HiddifyPalette.connectedEmerald
                        ) {
                            configManager.blockAds.toggle()
                            HiddifyHaptics.impact(.light)
                        }

                        quickPill(
                            text: "WARP \(isWARPActive ? "ON" : "OFF")",
                            active: isWARPActive,
                            tint: HiddifyPalette.connectingAmber
                        ) {
                            if isWARPActive || configManager.warpEnabled {
                                configManager.warpEnabled = false
                            } else if configManager.activeWARPConfig.isConfigured {
                                configManager.warpEnabled = true
                            } else {
                                activeSheet = .warpSettings
                            }
                            HiddifyHaptics.impact(.light)
                        }

                        quickPill(
                            text: "\(L("fragment_short")) \(configManager.globalTLSFragment ? "ON" : "OFF")",
                            active: configManager.globalTLSFragment,
                            tint: HiddifyPalette.brandIndigo
                        ) {
                            configManager.globalTLSFragment.toggle()
                            HiddifyHaptics.impact(.light)
                        }
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                }
            }
        }
    }

    private var routeArrow: some View {
        Image(systemName: "arrow.right")
            .font(.system(size: 10, weight: .bold))
            .foregroundStyle(.secondary)
    }

    private var warpBadgePill: some View {
        HStack(spacing: 3) {
            Image(systemName: "shield.fill")
                .font(.system(size: 9))
            Text("WARP")
                .font(.caption2.weight(.bold))
        }
        .foregroundStyle(HiddifyPalette.connectingAmber)
        .padding(.horizontal, 7)
        .padding(.vertical, 5)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(HiddifyPalette.pillBackground(HiddifyPalette.connectingAmber, scheme: colorScheme, trueBlack: themeManager.isTrueBlack))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .stroke(HiddifyPalette.pillBorder(HiddifyPalette.connectingAmber, scheme: colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
        )
        .fixedSize()
    }

    private func serverBadgePill(_ server: ProxyServer) -> some View {
        let labelPrefix = tunnelCommandService.isAutoGroupSelected ? "Auto · " : ""
        return HStack(spacing: 5) {
            Text(HiddifyFlagHelper.flag(for: server.name))
                .font(.caption)
            Text("\(labelPrefix)\(server.name)")
                .font(.caption2.weight(.bold))
                .lineLimit(1)
        }
        .foregroundStyle(HiddifyPalette.brandIndigo)
        .padding(.horizontal, 9)
        .padding(.vertical, 5)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(HiddifyPalette.pillBackground(HiddifyPalette.brandIndigo, scheme: colorScheme, trueBlack: themeManager.isTrueBlack))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .stroke(HiddifyPalette.pillBorder(HiddifyPalette.brandIndigo, scheme: colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
        )
    }

    private func telemetryMetric(title: String, value: String, tint: Color) -> some View {
        VStack(spacing: 3) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Text(value)
                .font(.caption.weight(.bold).monospacedDigit())
                .foregroundStyle(tint)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
        }
        .frame(maxWidth: .infinity)
    }

    private func quickPill(text: String, active: Bool, tint: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(text)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(active ? tint : HiddifyPalette.unselectedLabel(colorScheme))
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(
                    Capsule()
                        .fill(
                            active
                                ? HiddifyPalette.pillBackground(tint, scheme: colorScheme, trueBlack: themeManager.isTrueBlack)
                                : HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack)
                        )
                )
                .overlay(
                    Capsule()
                        .stroke(
                            active
                                ? HiddifyPalette.pillBorder(tint, scheme: colorScheme, trueBlack: themeManager.isTrueBlack)
                                : HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack),
                            lineWidth: 1
                        )
                )
        }
        .buttonStyle(.plain)
    }
}
