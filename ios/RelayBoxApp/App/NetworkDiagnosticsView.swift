import SwiftUI
import Libbox
import UIKit

/// Opt-in STUN NAT & External-IP diagnostic view powered by `LibboxCommandClient.startSTUNTest`.
/// Security invariant: never runs automatically in the background; runs only on explicit user tap.
struct NetworkDiagnosticsView: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var tunnelCommandService: TunnelCommandService
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var stunServer: String = LibboxSTUNDefaultServer
    @State private var selectedOutbound: String = SingBoxConfigBuilder.proxyGroupTag
    @State private var showCopiedToast = false

    var body: some View {
        HiddifyPageScaffold(
            title: L("network_diagnostics"),
            leading: .back,
            hidesTabBar: true
        ) {
            if !tunnelCommandService.isConnectedToCore {
                HiddifyAlertBanner(kind: .warning, message: L("stun_requires_vpn"))
            }

            stunCard
            networkQualityCard
        }
        .toast(isPresented: $showCopiedToast, message: L("copied_to_clipboard"), type: .success)
    }

    private var stunCard: some View {
        HiddifySectionCard(title: L("network_diagnostics"), badge: "STUN") {
            HiddifySegmentedBar(
                options: [
                    (SingBoxConfigBuilder.proxyGroupTag, L("policy_proxy")),
                    (SingBoxConfigBuilder.directOutboundTag, L("policy_direct"))
                ],
                selection: $selectedOutbound
            )

            HiddifyTextFieldRow(
                label: L("stun_server"),
                placeholder: LibboxSTUNDefaultServer,
                text: $stunServer,
                monospaced: true
            )

            if tunnelCommandService.isRunningSTUNTest {
                HStack(spacing: 10) {
                    ProgressView()
                        .tint(HiddifyPalette.brandIndigo)
                    Text(L("stun_testing"))
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button(L("cancel"), role: .cancel) {
                        tunnelCommandService.cancelSTUNTest()
                    }
                    .font(.caption.weight(.bold))
                    .foregroundStyle(HiddifyPalette.errorRose)
                }
                .padding(.vertical, 4)
            } else {
                HiddifyPrimaryButton(
                    title: L("run_stun_test"),
                    systemImage: "network",
                    isDisabled: !tunnelCommandService.isConnectedToCore
                ) {
                    tunnelCommandService.startSTUNTest(
                        server: stunServer,
                        outboundTag: selectedOutbound
                    )
                }
            }

            if let error = tunnelCommandService.stunError, !error.isEmpty {
                HiddifyAlertBanner(kind: .error, message: error)
            }

            if let result = tunnelCommandService.stunResult {
                LazyVGrid(
                    columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)],
                    spacing: 8
                ) {
                    metricTile(
                        title: L("external_address"),
                        value: result.externalAddr.isEmpty ? L("unknown") : result.externalAddr,
                        tint: HiddifyPalette.brandIndigo,
                        onTap: result.externalAddr.isEmpty ? nil : {
                            UIPasteboard.general.string = result.externalAddr
                            showCopiedToast = true
                            HiddifyHaptics.notify(.success)
                        }
                    )
                    metricTile(
                        title: L("latency_test"),
                        value: result.latencyMs > 0 ? "\(result.latencyMs)ms" : L("unknown"),
                        tint: result.latencyMs > 0 ? HiddifyPalette.latencyColor(for: result.latencyMs) : .secondary
                    )
                    metricTile(
                        title: L("nat_mapping"),
                        value: L(TunnelCommandService.natMappingLocalizationKey(for: result.natMapping)),
                        tint: .primary
                    )
                    metricTile(
                        title: L("nat_filtering"),
                        value: L(TunnelCommandService.natFilteringLocalizationKey(for: result.natFiltering)),
                        tint: .primary
                    )
                }
            }

            Text(L("stun_footer"))
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    private var networkQualityCard: some View {
        HiddifySectionCard(title: L("network_quality"), badge: "RPM") {
            if tunnelCommandService.isRunningNetworkQuality {
                HStack(spacing: 10) {
                    ProgressView()
                        .tint(HiddifyPalette.brandIndigo)
                    Text(L("network_quality_testing"))
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button(L("cancel"), role: .cancel) {
                        tunnelCommandService.cancelNetworkQualityTest()
                    }
                    .font(.caption.weight(.bold))
                    .foregroundStyle(HiddifyPalette.errorRose)
                }
                .padding(.vertical, 4)
            } else {
                HiddifyPrimaryButton(
                    title: L("run_network_quality"),
                    systemImage: "speedometer",
                    isDisabled: !tunnelCommandService.isConnectedToCore
                ) {
                    tunnelCommandService.startNetworkQualityTest(outboundTag: selectedOutbound)
                }
            }

            if let nqError = tunnelCommandService.networkQualityError, !nqError.isEmpty {
                HiddifyAlertBanner(kind: .error, message: nqError)
            }

            if let nq = tunnelCommandService.networkQualityResult {
                LazyVGrid(
                    columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)],
                    spacing: 8
                ) {
                    metricTile(
                        title: L("download"),
                        value: TunnelCommandService.formatCapacityMbps(nq.downloadCapacityBps),
                        tint: HiddifyPalette.connectedEmerald
                    )
                    metricTile(
                        title: L("upload"),
                        value: TunnelCommandService.formatCapacityMbps(nq.uploadCapacityBps),
                        tint: HiddifyPalette.brandIndigo
                    )
                    metricTile(
                        title: L("responsiveness_rpm"),
                        value: "↓ \(nq.downloadRPM) / ↑ \(nq.uploadRPM)",
                        tint: .primary
                    )
                    metricTile(
                        title: L("idle_latency"),
                        value: nq.idleLatencyMs > 0 ? "\(nq.idleLatencyMs)ms" : L("unknown"),
                        tint: nq.idleLatencyMs > 0 ? HiddifyPalette.latencyColor(for: nq.idleLatencyMs) : .secondary
                    )
                }
            }

            Text(L("network_quality_footer"))
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    private func metricTile(
        title: String,
        value: String,
        tint: Color,
        onTap: (() -> Void)? = nil
    ) -> some View {
        let tile = VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Text(value)
                .font(.caption.weight(.bold).monospaced())
                .foregroundStyle(tint)
                .lineLimit(2)
                .minimumScaleFactor(0.75)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack))
        )

        return Group {
            if let onTap {
                Button(action: onTap) { tile }
                    .buttonStyle(.plain)
            } else {
                tile
            }
        }
    }
}
