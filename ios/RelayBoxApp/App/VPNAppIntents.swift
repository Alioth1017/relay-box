import AppIntents
import Foundation

public enum RoutingModeAppEnum: String, AppEnum {
    case config
    case proxy
    case direct

    public static let typeDisplayRepresentation = TypeDisplayRepresentation(name: "Routing Mode")

    public static let caseDisplayRepresentations: [RoutingModeAppEnum: DisplayRepresentation] = [
        .config: "Rules",
        .proxy: "Global",
        .direct: "Direct"
    ]

    public var routingMode: RoutingMode {
        switch self {
        case .config: return .config
        case .proxy: return .proxy
        case .direct: return .direct
        }
    }

    public init(routingMode: RoutingMode) {
        switch routingMode {
        case .config: self = .config
        case .proxy: self = .proxy
        case .direct: self = .direct
        }
    }
}

/// Connects the currently selected VPN server without exposing host/IP/credentials in Siri dialog.
struct ConnectVPNIntent: AppIntent {
    static let title: LocalizedStringResource = "Connect VPN"
    static let description = IntentDescription("Connects the VPN using the currently selected node.")
    static let openAppWhenRun: Bool = false

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let ready = await VPNManager.shared.waitUntilReady()
        guard ready else {
            return .result(dialog: "VPN manager is still initializing. Please try again.")
        }
        let server = ConfigManager.shared.selectedServerId
            .flatMap { id in ConfigManager.shared.proxies.first(where: { $0.id == id }) }
            ?? ConfigManager.shared.proxies.first
        guard let server else {
            return .result(dialog: "No server is currently selected.")
        }
        VPNManager.shared.connect(with: server)
        return .result(dialog: "Connecting VPN.")
    }
}

struct DisconnectVPNIntent: AppIntent {
    static let title: LocalizedStringResource = "Disconnect VPN"
    static let description = IntentDescription("Disconnects the active VPN tunnel.")
    static let openAppWhenRun: Bool = false

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let ready = await VPNManager.shared.waitUntilReady()
        guard ready else {
            return .result(dialog: "VPN manager is still initializing. Please try again.")
        }
        VPNManager.shared.disconnect()
        return .result(dialog: "Disconnecting VPN.")
    }
}

struct ToggleVPNIntent: AppIntent {
    static let title: LocalizedStringResource = "Toggle VPN"
    static let description = IntentDescription("Toggles the VPN connection on or off.")
    static let openAppWhenRun: Bool = false

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let ready = await VPNManager.shared.waitUntilReady()
        guard ready else {
            return .result(dialog: "VPN manager is still initializing. Please try again.")
        }
        if VPNManager.shared.isConnected {
            VPNManager.shared.disconnect()
            return .result(dialog: "Disconnecting VPN.")
        }
        let server = ConfigManager.shared.selectedServerId
            .flatMap { id in ConfigManager.shared.proxies.first(where: { $0.id == id }) }
            ?? ConfigManager.shared.proxies.first
        guard let server else {
            return .result(dialog: "No server is currently selected.")
        }
        VPNManager.shared.connect(with: server)
        return .result(dialog: "Connecting VPN.")
    }
}

struct SetRoutingModeIntent: AppIntent {
    static let title: LocalizedStringResource = "Set Routing Mode"
    static let description = IntentDescription("Changes the VPN routing mode between Rules, Global, and Direct.")
    static let openAppWhenRun: Bool = false

    @Parameter(title: "Mode")
    var mode: RoutingModeAppEnum

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        _ = await VPNManager.shared.waitUntilReady()
        ConfigManager.shared.setRunningMode(mode.routingMode)
        ConfigManager.shared.flushPendingPersistence()
        VPNManager.shared.requestTunnelHotReload(reason: "app intent routing mode", immediate: true)
        return .result(dialog: "Routing mode set to \(mode.routingMode.rawValue).")
    }
}

struct RelayBoxShortcutsProvider: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: ConnectVPNIntent(),
            phrases: [
                "Connect VPN with \(.applicationName)",
                "Start \(.applicationName)"
            ],
            shortTitle: "Connect VPN",
            systemImageName: "lock.shield.fill"
        )
        AppShortcut(
            intent: DisconnectVPNIntent(),
            phrases: [
                "Disconnect VPN with \(.applicationName)",
                "Stop \(.applicationName)"
            ],
            shortTitle: "Disconnect VPN",
            systemImageName: "lock.slash.fill"
        )
        AppShortcut(
            intent: ToggleVPNIntent(),
            phrases: [
                "Toggle VPN with \(.applicationName)"
            ],
            shortTitle: "Toggle VPN",
            systemImageName: "power"
        )
        AppShortcut(
            intent: SetRoutingModeIntent(),
            phrases: [
                "Set routing mode in \(.applicationName)"
            ],
            shortTitle: "Set Routing Mode",
            systemImageName: "arrow.triangle.branch"
        )
    }
}
