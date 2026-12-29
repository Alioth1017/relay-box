import SwiftUI

struct HiddifyQuickSettingsSheet: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var configManager: ConfigManager
    @State private var showingWARPSheet = false

    private var warpToggleBinding: Binding<Bool> {
        Binding(
            get: { configManager.warpEnabled && configManager.activeWARPConfig.isConfigured },
            set: { newValue in
                if newValue {
                    if configManager.activeWARPConfig.isConfigured {
                        configManager.warpEnabled = true
                    } else {
                        showingWARPSheet = true
                    }
                } else {
                    configManager.warpEnabled = false
                }
            }
        )
    }

    var body: some View {
        HiddifyPageScaffold(
            title: L("quick_settings"),
            leading: .close
        ) {
            HiddifySectionCard(title: L("global_routing")) {
                HiddifySegmentedBar(
                    options: [
                        (ConfigManager.RunningMode.config, L("rules")),
                        (ConfigManager.RunningMode.proxy, L("global")),
                        (ConfigManager.RunningMode.direct, L("direct"))
                    ],
                    selection: $configManager.runningMode,
                    activeTint: HiddifyPalette.solidEmerald
                )
            }

            HiddifySectionCard(title: L("appearance")) {
                HiddifyThemePickerGrid()
            }

            HiddifySectionCard(title: L("config_options_tab")) {
                VStack(spacing: 12) {
                    HiddifyToggleRow(L("warp_chain_title"), isOn: warpToggleBinding)
                    HiddifyToggleRow(L("block_ads"), isOn: $configManager.blockAds)
                    HiddifyToggleRow(L("fake_ip"), isOn: $configManager.enableFakeIP)
                    HiddifyToggleRow(L("global_tls_fragment"), isOn: $configManager.globalTLSFragment)
                    HiddifyToggleRow(L("bypass_lan"), isOn: $configManager.bypassLAN)
                }
            }

            HiddifyPrimaryButton(title: L("test_latency"), systemImage: "bolt.horizontal.circle.fill") {
                configManager.testAllLatencies()
                dismiss()
            }
        }
        .sheet(isPresented: $showingWARPSheet) {
            WARPSettingsSheetView(configManager: configManager)
                .hiddifySheetBackground()
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }
}
