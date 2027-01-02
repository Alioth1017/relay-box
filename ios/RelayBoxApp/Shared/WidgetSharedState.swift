import Foundation
#if canImport(ActivityKit) && !targetEnvironment(macCatalyst)
import ActivityKit
#endif

/// Display-only VPN state shared with WidgetKit, Control Center, PacketTunnel, and Live Activity.
/// Security invariant: NEVER store hostnames, IPs, passwords, UUIDs, or keys here.
public struct WidgetVPNState: Codable, Equatable, Sendable {
    public var isConnected: Bool
    public var statusKey: String
    public var nodeName: String
    public var modeName: String
    public var warpActive: Bool
    public var connectedDate: Date?
    public var updatedAt: Date
    public var uplinkTotal: Int64
    public var downlinkTotal: Int64
    public var uplinkSpeed: Int64
    public var downlinkSpeed: Int64

    public var totalTraffic: Int64 {
        let up = max(0, uplinkTotal)
        let down = max(0, downlinkTotal)
        return up > Int64.max - down ? Int64.max : up + down
    }

    public init(
        isConnected: Bool = false,
        statusKey: String = "disconnected",
        nodeName: String = "",
        modeName: String = "Config",
        warpActive: Bool = false,
        connectedDate: Date? = nil,
        updatedAt: Date = Date(),
        uplinkTotal: Int64 = 0,
        downlinkTotal: Int64 = 0,
        uplinkSpeed: Int64 = 0,
        downlinkSpeed: Int64 = 0
    ) {
        self.isConnected = isConnected
        self.statusKey = statusKey
        self.nodeName = nodeName
        self.modeName = modeName
        self.warpActive = warpActive
        self.connectedDate = connectedDate
        self.updatedAt = updatedAt
        self.uplinkTotal = max(0, uplinkTotal)
        self.downlinkTotal = max(0, downlinkTotal)
        self.uplinkSpeed = max(0, uplinkSpeed)
        self.downlinkSpeed = max(0, downlinkSpeed)
    }

    private enum CodingKeys: String, CodingKey {
        case isConnected
        case statusKey
        case nodeName
        case modeName
        case warpActive
        case connectedDate
        case updatedAt
        case uplinkTotal
        case downlinkTotal
        case uplinkSpeed
        case downlinkSpeed
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.isConnected = try container.decode(Bool.self, forKey: .isConnected)
        self.statusKey = try container.decode(String.self, forKey: .statusKey)
        self.nodeName = try container.decode(String.self, forKey: .nodeName)
        self.modeName = try container.decode(String.self, forKey: .modeName)
        self.warpActive = try container.decode(Bool.self, forKey: .warpActive)
        self.connectedDate = try container.decodeIfPresent(Date.self, forKey: .connectedDate)
        self.updatedAt = try container.decode(Date.self, forKey: .updatedAt)
        self.uplinkTotal = max(0, try container.decodeIfPresent(Int64.self, forKey: .uplinkTotal) ?? 0)
        self.downlinkTotal = max(0, try container.decodeIfPresent(Int64.self, forKey: .downlinkTotal) ?? 0)
        self.uplinkSpeed = max(0, try container.decodeIfPresent(Int64.self, forKey: .uplinkSpeed) ?? 0)
        self.downlinkSpeed = max(0, try container.decodeIfPresent(Int64.self, forKey: .downlinkSpeed) ?? 0)
    }

    public func hasSameStructure(as other: WidgetVPNState?) -> Bool {
        guard let other else { return false }
        return isConnected == other.isConnected
            && statusKey == other.statusKey
            && nodeName == other.nodeName
            && modeName == other.modeName
            && warpActive == other.warpActive
            && connectedDate == other.connectedDate
    }

    public static let placeholder = WidgetVPNState(
        isConnected: true,
        statusKey: "connected",
        nodeName: "Auto Select",
        modeName: "Config",
        warpActive: false,
        connectedDate: Date().addingTimeInterval(-3720),
        updatedAt: Date(),
        uplinkTotal: 42_500_000,
        downlinkTotal: 328_400_000,
        uplinkSpeed: 120_000,
        downlinkSpeed: 1_850_000
    )
}

public enum WidgetTrafficFormatter {
    public static func formatBytes(_ bytes: Int64) -> String {
        let clamped = max(0, bytes)
        let value = Double(clamped)
        let kb: Double = 1024
        let mb: Double = kb * 1024
        let gb: Double = mb * 1024
        let tb: Double = gb * 1024

        if clamped < 1024 {
            return "\(clamped) B"
        } else if value < mb {
            let scaled = value / kb
            return String(format: scaled >= 100 ? "%.0f KB" : "%.1f KB", scaled)
        } else if value < gb {
            let scaled = value / mb
            return String(format: scaled >= 100 ? "%.0f MB" : "%.1f MB", scaled)
        } else if value < tb {
            return String(format: "%.2f GB", value / gb)
        } else {
            return String(format: "%.2f TB", value / tb)
        }
    }

    public static func formatCompactBytes(_ bytes: Int64) -> String {
        let clamped = max(0, bytes)
        let value = Double(clamped)
        let kb: Double = 1024
        let mb: Double = kb * 1024
        let gb: Double = mb * 1024
        let tb: Double = gb * 1024

        if clamped < 1000 {
            return "\(clamped)B"
        } else if value < 1000 * kb {
            let scaled = value / kb
            if scaled >= 999.5 {
                return "1.0M"
            }
            return String(format: "%.0fK", max(1.0, scaled))
        } else if value < 1000 * mb {
            let scaled = value / mb
            if scaled >= 999.5 {
                return "1.0G"
            }
            return String(format: scaled >= 10 ? "%.0fM" : "%.1fM", scaled)
        } else if value < 1000 * gb {
            let scaled = value / gb
            if scaled >= 999.5 {
                return "1.0T"
            }
            return String(format: scaled >= 10 ? "%.0fG" : "%.1fG", scaled)
        } else {
            let scaled = value / tb
            return String(format: "%.1fT", scaled)
        }
    }

    public static func formatUltraCompactBytes(_ bytes: Int64) -> String {
        let clamped = max(0, bytes)
        let value = Double(clamped)
        let kb: Double = 1024
        let mb: Double = kb * 1024
        let gb: Double = mb * 1024
        let tb: Double = gb * 1024

        if clamped < 1000 {
            return "\(clamped)B"
        } else if value < 1000 * kb {
            let scaled = value / kb
            if scaled >= 999.5 {
                return "1M"
            }
            return String(format: "%.0fK", max(1.0, scaled))
        } else if value < 1000 * mb {
            let scaled = value / mb
            if scaled >= 999.5 {
                return "1G"
            }
            return String(format: "%.0fM", max(1.0, scaled))
        } else if value < 1000 * gb {
            let scaled = value / gb
            if scaled >= 999.5 {
                return "1T"
            }
            return String(format: "%.0fG", max(1.0, scaled))
        } else {
            let scaled = value / tb
            return String(format: "%.0fT", max(1.0, scaled))
        }
    }

    public static func shouldPublishTrafficUpdate(
        previous: WidgetVPNState?,
        previousTimestamp: Date?,
        current: WidgetVPNState,
        now: Date = Date(),
        minInterval: TimeInterval = 3.0,
        minDeltaBytes: Int64 = 8 * 1024,
        maxQuietInterval: TimeInterval = 30.0
    ) -> Bool {
        guard let previous, let previousTimestamp else {
            return true
        }
        if !current.hasSameStructure(as: previous) {
            return true
        }
        let elapsed = now.timeIntervalSince(previousTimestamp)
        if elapsed < minInterval {
            return false
        }
        let downDelta = current.downlinkTotal >= previous.downlinkTotal
            ? current.downlinkTotal - previous.downlinkTotal
            : previous.downlinkTotal - current.downlinkTotal
        let upDelta = current.uplinkTotal >= previous.uplinkTotal
            ? current.uplinkTotal - previous.uplinkTotal
            : previous.uplinkTotal - current.uplinkTotal
        let totalDelta = downDelta > Int64.max - upDelta ? Int64.max : downDelta + upDelta

        if totalDelta >= minDeltaBytes {
            return true
        }
        if elapsed >= maxQuietInterval && totalDelta > 0 {
            return true
        }
        return false
    }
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
        public var uplinkTotal: Int64
        public var downlinkTotal: Int64
        public var uplinkSpeed: Int64
        public var downlinkSpeed: Int64

        public var totalTraffic: Int64 {
            let up = max(0, uplinkTotal)
            let down = max(0, downlinkTotal)
            return up > Int64.max - down ? Int64.max : up + down
        }

        public init(
            isConnected: Bool,
            statusKey: String,
            nodeName: String,
            modeName: String,
            warpActive: Bool,
            connectedDate: Date?,
            uplinkTotal: Int64 = 0,
            downlinkTotal: Int64 = 0,
            uplinkSpeed: Int64 = 0,
            downlinkSpeed: Int64 = 0
        ) {
            self.isConnected = isConnected
            self.statusKey = statusKey
            self.nodeName = nodeName
            self.modeName = modeName
            self.warpActive = warpActive
            self.connectedDate = connectedDate
            self.uplinkTotal = max(0, uplinkTotal)
            self.downlinkTotal = max(0, downlinkTotal)
            self.uplinkSpeed = max(0, uplinkSpeed)
            self.downlinkSpeed = max(0, downlinkSpeed)
        }

        private enum CodingKeys: String, CodingKey {
            case isConnected
            case statusKey
            case nodeName
            case modeName
            case warpActive
            case connectedDate
            case uplinkTotal
            case downlinkTotal
            case uplinkSpeed
            case downlinkSpeed
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            self.isConnected = try container.decode(Bool.self, forKey: .isConnected)
            self.statusKey = try container.decode(String.self, forKey: .statusKey)
            self.nodeName = try container.decode(String.self, forKey: .nodeName)
            self.modeName = try container.decode(String.self, forKey: .modeName)
            self.warpActive = try container.decode(Bool.self, forKey: .warpActive)
            self.connectedDate = try container.decodeIfPresent(Date.self, forKey: .connectedDate)
            self.uplinkTotal = max(0, try container.decodeIfPresent(Int64.self, forKey: .uplinkTotal) ?? 0)
            self.downlinkTotal = max(0, try container.decodeIfPresent(Int64.self, forKey: .downlinkTotal) ?? 0)
            self.uplinkSpeed = max(0, try container.decodeIfPresent(Int64.self, forKey: .uplinkSpeed) ?? 0)
            self.downlinkSpeed = max(0, try container.decodeIfPresent(Int64.self, forKey: .downlinkSpeed) ?? 0)
        }
    }

    public var appName: String

    public init(appName: String = "RelayBox") {
        self.appName = appName
    }
}
#endif
