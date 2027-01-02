import SwiftUI

struct HiddifyQuickNodeSwitcherSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var vpnManager: VPNManager
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var tunnelCommandService: TunnelCommandService
    @EnvironmentObject private var themeManager: ThemeManager

    var onOpenAllNodes: () -> Void

    private var isEffectiveAutoSelected: Bool {
        configManager.autoSelectOutbound
    }

    private var isPinging: Bool {
        configManager.isTestingLatencies || tunnelCommandService.isRunningURLTest
    }

    private var pinnedNodes: [ProxyServer] {
        configManager.proxies.filter { configManager.isServerPinned($0.id) }
    }

    private var recommendedNodes: [ProxyServer] {
        let nonPinned = configManager.proxies.filter { !configManager.isServerPinned($0.id) }
        let sorted = nonPinned.sorted { lhs, rhs in
            let l = configManager.serverLatencies[lhs.id] ?? Int.max
            let r = configManager.serverLatencies[rhs.id] ?? Int.max
            let lNorm = l > 0 ? l : Int.max - 1
            let rNorm = r > 0 ? r : Int.max - 1
            if lNorm != rNorm { return lNorm < rNorm }
            return false
        }
        return Array(sorted.prefix(6))
    }

    private var resolvedAutoServer: ProxyServer? {
        if let activeID = tunnelCommandService.activeResolvedServerID,
           let match = configManager.proxies.first(where: { $0.id == activeID }) {
            return match
        }
        return configManager.proxies
            .compactMap { s -> (ProxyServer, Int)? in
                guard let ms = configManager.serverLatencies[s.id], ms > 0 else { return nil }
                return (s, ms)
            }
            .min(by: { $0.1 < $1.1 })?.0
            ?? configManager.proxies.first
    }

    var body: some View {
        HiddifyPageScaffold(
            title: L("quick_switch_node"),
            leading: .close
        ) {
            HiddifyCircleIconButton(
                systemName: isPinging ? "hourglass" : "bolt.horizontal.circle",
                tint: HiddifyPalette.brandIndigo,
                isDisabled: isPinging,
                accessibilityLabel: L("ping_all")
            ) {
                HiddifyHaptics.impact(.medium)
                if vpnManager.status == .connected && tunnelCommandService.isConnectedToCore {
                    tunnelCommandService.runURLTest()
                } else {
                    configManager.testAllLatencies()
                }
            }

            HiddifyPillButton(
                title: L("view_all_nodes"),
                systemImage: "arrow.right"
            ) {
                dismiss()
                onOpenAllNodes()
            }
        } content: {
            autoSelectRow

            if !pinnedNodes.isEmpty {
                HiddifySectionCard(title: L("pinned_nodes_section")) {
                    VStack(spacing: 8) {
                        ForEach(pinnedNodes, id: \.id) { server in
                            quickNodeRow(server)
                        }
                    }
                }
            }

            if !recommendedNodes.isEmpty {
                HiddifySectionCard(title: L("recommended_nodes_section")) {
                    VStack(spacing: 8) {
                        ForEach(recommendedNodes, id: \.id) { server in
                            quickNodeRow(server)
                        }
                    }
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private var autoSelectRow: some View {
        let resolved = resolvedAutoServer
        let latency = resolved.flatMap { configManager.serverLatencies[$0.id] }
        return Button {
            configManager.enableAutoSelect(preferredPool: configManager.proxies)
            HiddifyHaptics.notify(.success)
            dismiss()
        } label: {
            HiddifyCard(
                cornerRadius: 16,
                padding: 12,
                borderColor: isEffectiveAutoSelected ? HiddifyPalette.connectedEmerald : nil
            ) {
                HStack(spacing: 12) {
                    HiddifyIconBadge(
                        systemName: "bolt.fill",
                        tint: HiddifyPalette.connectedEmerald,
                        size: 36,
                        cornerRadius: 10
                    )
                    VStack(alignment: .leading, spacing: 2) {
                        Text(L("auto_select"))
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(.primary)
                        if let resolved {
                            let ms = latency.flatMap { $0 > 0 ? " · \($0)ms" : nil } ?? ""
                            Text("\(HiddifyFlagHelper.flag(for: resolved.name)) \(resolved.name)\(ms)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    Spacer()
                    if isEffectiveAutoSelected {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(HiddifyPalette.connectedEmerald)
                            .font(.title3)
                    }
                }
            }
        }
        .buttonStyle(.plain)
    }

    private func quickNodeRow(_ server: ProxyServer) -> some View {
        let isSelected = !isEffectiveAutoSelected && configManager.selectedServerId == server.id
        let latency = configManager.serverLatencies[server.id]
        return Button {
            configManager.selectServer(id: server.id)
            if configManager.activeProfileId != nil && configManager.activeProfileId != server.subscriptionId {
                configManager.activeProfileId = server.subscriptionId
            }
            HiddifyHaptics.impact(.light)
            dismiss()
        } label: {
            HStack(spacing: 10) {
                Text(HiddifyFlagHelper.flag(for: server.name))
                    .font(.title3)
                VStack(alignment: .leading, spacing: 2) {
                    Text(server.name)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    HiddifyBadge(text: ProtocolTagHelper.summary(for: server), tint: HiddifyPalette.brandIndigo)
                }
                Spacer()
                HiddifySignalBars(latencyMs: latency)
                if let latency {
                    Text(latency < 0 ? L("timeout") : "\(latency)ms")
                        .font(.caption2.weight(.bold).monospacedDigit())
                        .foregroundStyle(HiddifyPalette.latencyColor(for: latency))
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }
                if isSelected {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(HiddifyPalette.brandIndigo)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(
                        isSelected ? HiddifyPalette.brandIndigo : HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack),
                        lineWidth: isSelected ? 1.5 : 1
                    )
            )
        }
        .buttonStyle(.plain)
    }
}
