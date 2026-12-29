import Foundation
import AppIntents
#if canImport(ActivityKit) && !targetEnvironment(macCatalyst)
import ActivityKit
#endif

/// Display-only VPN state shared with WidgetKit, Control Center, and Live Activity.
/// Security invariant: NEVER store hostnames, IPs, passwords, UUIDs, or keys here.
public struct WidgetVPNState: Codable, Equatable, Sendable {
    public var isConnected: Bool
    public var statusKey: String
    public var nodeName: String
    public var modeName: String
    public var warpActive: Bool
    public var connectedDate: Date?
    public var updatedAt: Date

    public init(
        isConnected: Bool = false,
        statusKey: String = "disconnected",
        nodeName: String = "",
        modeName: String = "Config",
        warpActive: Bool = false,
        connectedDate: Date? = nil,
        updatedAt: Date = Date()
    ) {
        self.isConnected = isConnected
        self.statusKey = statusKey
        self.nodeName = nodeName
        self.modeName = modeName
        self.warpActive = warpActive
        self.connectedDate = connectedDate
        self.updatedAt = updatedAt
    }

    public static let placeholder = WidgetVPNState(
        isConnected: true,
        statusKey: "connected",
        nodeName: "Auto Select",
        modeName: "Config",
        warpActive: false,
        connectedDate: Date().addingTimeInterval(-3720),
        updatedAt: Date()
    )
}

public enum WidgetStateStore {
    public static let appGroupId: String = {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "RBAppGroupIdentifier") as? String,
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        return "group.io.github.alioth1017.relaybox.ios"
    }()
    public static let stateKey = "widget_vpn_state_v1"
    public static let pendingActionKey = "widget_pending_action"

    private static var defaultSuite: UserDefaults? {
        UserDefaults(suiteName: appGroupId)
    }

    public static func save(_ state: WidgetVPNState, defaults: UserDefaults? = nil) {
        guard let target = defaults ?? defaultSuite,
              let data = try? JSONEncoder().encode(state) else {
            return
        }
        target.set(data, forKey: stateKey)
    }

    public static func load(defaults: UserDefaults? = nil) -> WidgetVPNState {
        guard let target = defaults ?? defaultSuite,
              let data = target.data(forKey: stateKey),
              let state = try? JSONDecoder().decode(WidgetVPNState.self, from: data) else {
            return WidgetVPNState()
        }
        return state
    }

    public static func setPendingAction(_ action: String, defaults: UserDefaults? = nil) {
        let target = defaults ?? defaultSuite
        target?.set(action, forKey: pendingActionKey)
    }

    public static func consumePendingAction(defaults: UserDefaults? = nil) -> String? {
        guard let target = defaults ?? defaultSuite,
              let action = target.string(forKey: pendingActionKey),
              !action.isEmpty else {
            return nil
        }
        target.removeObject(forKey: pendingActionKey)
        return action
    }
}

#if canImport(ActivityKit) && !targetEnvironment(macCatalyst)
public struct RelayBoxVPNActivityAttributes: ActivityAttributes, Sendable {
    public struct ContentState: Codable, Hashable, Sendable {
        public var isConnected: Bool
        public var statusKey: String
        public var nodeName: String
        public var modeName: String
        public var warpActive: Bool
        public var connectedDate: Date?

        public init(
            isConnected: Bool,
            statusKey: String,
            nodeName: String,
            modeName: String,
            warpActive: Bool,
            connectedDate: Date?
        ) {
            self.isConnected = isConnected
            self.statusKey = statusKey
            self.nodeName = nodeName
            self.modeName = modeName
            self.warpActive = warpActive
            self.connectedDate = connectedDate
        }
    }

    public var appName: String

    public init(appName: String = "RelayBox") {
        self.appName = appName
    }
}
#endif

#if os(iOS) && !targetEnvironment(macCatalyst)
@available(iOS 18.0, *)
public struct ToggleVPNControlIntent: SetValueIntent {
    public static let title: LocalizedStringResource = "Toggle VPN"
    public static let description = IntentDescription("Connects or disconnects the VPN.")
    public static let openAppWhenRun: Bool = true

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
        await MainActor.run {
            let vpn = VPNManager.shared
            let config = ConfigManager.shared
            if value {
                if let selectedId = config.selectedServerId,
                   let server = config.proxies.first(where: { $0.id == selectedId }) {
                    vpn.connect(with: server)
                } else if let first = config.proxies.first {
                    config.selectServer(id: first.id)
                    vpn.connect(with: first)
                }
            } else {
                vpn.disconnect()
            }
        }
        #endif
        return .result()
    }
}
#endif
