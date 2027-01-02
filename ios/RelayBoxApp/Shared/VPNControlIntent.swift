import Foundation
import AppIntents

#if os(iOS) && !targetEnvironment(macCatalyst)
@available(iOS 18.0, *)
public struct ToggleVPNControlIntent: SetValueIntent, LiveActivityIntent {
    public static let title: LocalizedStringResource = "Toggle VPN"
    public static let description = IntentDescription("Connects or disconnects the VPN.")
    public static let openAppWhenRun: Bool = false

    @Parameter(title: "VPN Connected")
    public var value: Bool

    public init() {
        self.value = false
    }

    public init(value: Bool) {
        self.value = value
    }

    public func perform() async throws -> some IntentResult {
        #if WIDGET_EXTENSION
        WidgetStateStore.setPendingAction(value ? "connect" : "disconnect")
        #else
        let server: ProxyServer? = await MainActor.run {
            let config = ConfigManager.shared
            if let selectedId = config.selectedServerId,
               let match = config.proxies.first(where: { $0.id == selectedId }) {
                return match
            }
            if let first = config.proxies.first {
                config.selectServer(id: first.id)
                return first
            }
            return nil
        }
        await VPNManager.shared.setTunnelConnectedFromIntent(value, server: server)
        #endif
        return .result()
    }
}
#endif
