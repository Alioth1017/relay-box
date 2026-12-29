import Foundation
import NetworkExtension
import os

public struct RBLogger {
    private static let subsystem = Bundle.main.bundleIdentifier ?? "io.github.alioth1017.relaybox.ios"

    public static let tunnel = os.Logger(subsystem: subsystem, category: "Tunnel")
    public static let vpn = os.Logger(subsystem: subsystem, category: "VPN")
    public static let config = os.Logger(subsystem: subsystem, category: "Config")
    public static let connection = os.Logger(subsystem: subsystem, category: "Connection")
    public static let general = os.Logger(subsystem: subsystem, category: "General")

    public static func log(_ message: String, to logger: os.Logger = RBLogger.general, type: OSLogType = .default) {
        logger.log(level: type, "\(message, privacy: .private)")
    }
}

public enum AppGroupStorage {
    public nonisolated(unsafe) static let groupDefaults: UserDefaults? = UserDefaults(suiteName: AppConfig.appGroupId)

    public static let serversFileName = "servers.json"
    public static let subscriptionsFileName = "subscriptions.json"
    public static let rulesFileName = "rules.json"
    public static let customRuleSetsFileName = "custom_rule_sets.json"
    public static let snapshotFileName = "current_tunnel_snapshot.json"
    public static let singBoxConfigFileName = "singbox_config.json"

    public static var containerDir: URL {
        if let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AppConfig.appGroupId) {
            return container
        }
        RBLogger.config.warning("WARNING: App Group container unavailable, using Documents")
        return FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }

    public static var serversFileURL: URL {
        containerDir.appendingPathComponent(serversFileName)
    }

    public static var subscriptionsFileURL: URL {
        containerDir.appendingPathComponent(subscriptionsFileName)
    }

    public static var rulesFileURL: URL {
        containerDir.appendingPathComponent(rulesFileName)
    }

    public static var customRuleSetsFileURL: URL {
        containerDir.appendingPathComponent(customRuleSetsFileName)
    }

    public static var snapshotFileURL: URL {
        containerDir.appendingPathComponent(snapshotFileName)
    }

    public static var singBoxConfigFileURL: URL {
        containerDir.appendingPathComponent(singBoxConfigFileName)
    }

    public static func coordinateRead(url: URL) -> Data? {
        let coordinator = NSFileCoordinator()
        var error: NSError?
        var fileData: Data?
        coordinator.coordinate(readingItemAt: url, options: [], error: &error) { newURL in
            fileData = try? Data(contentsOf: newURL)
        }
        if let error = error {
            RBLogger.config.error("Read coordination failed: \(error.localizedDescription)")
        }
        return fileData
    }

    @discardableResult
    public static func coordinateWrite(url: URL, data: Data) -> Bool {
        let coordinator = NSFileCoordinator()
        var coordinationError: NSError?
        var writeSucceeded = false
        coordinator.coordinate(writingItemAt: url, options: [], error: &coordinationError) { newURL in
            do {
                try data.write(to: newURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                writeSucceeded = true
            } catch {
                RBLogger.config.error("Write failed inside coordinator: \(error.localizedDescription)")
            }
        }
        if let coordinationError = coordinationError {
            RBLogger.config.error("Write coordination failed: \(coordinationError.localizedDescription)")
        }
        return writeSucceeded && coordinationError == nil
    }

    public static func coordinateWriteThrowing(url: URL, data: Data) throws {
        let coordinator = NSFileCoordinator()
        var coordinationError: NSError?
        var writeError: Error?
        coordinator.coordinate(writingItemAt: url, options: [], error: &coordinationError) { newURL in
            do {
                try data.write(to: newURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            } catch {
                writeError = error
            }
        }
        if let coordinationError = coordinationError {
            throw coordinationError
        }
        if let writeError = writeError {
            throw writeError
        }
    }

    /// Returns only the host component so logs never leak URL paths, tokens, or query strings.
    public static func redactedHost(for url: URL) -> String {
        guard let host = url.host, !host.isEmpty else {
            return "<redacted>"
        }
        return host
    }
}

public enum NetworkInterfaceAddressHelper {
    /// Counts contiguous leading 1-bits across IPv4 (4-byte) or IPv6 (16-byte) netmask bytes.
    public static func prefixLength(fromMaskBytes bytes: [UInt8]) -> Int {
        var count = 0
        for byte in bytes {
            if byte == 0xFF {
                count += 8
                continue
            }
            var mask: UInt8 = 0x80
            while mask != 0 && (byte & mask) != 0 {
                count += 1
                mask >>= 1
            }
            break
        }
        return count
    }

    /// Formats an interface IP address and netmask bytes into CIDR notation (e.g. `192.168.1.5/24`).
    public static func formatCIDR(address: String, maskBytes: [UInt8]) -> String? {
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return "\(trimmed)/\(prefixLength(fromMaskBytes: maskBytes))"
    }
}

public struct TunnelDiagnosticRecord: Equatable, Sendable {
    public let lastError: String?
    public let stopReasonRawValue: Int?
    public let stopMessage: String?
    public let stage: String?
    public let eventAt: Date

    public init(
        lastError: String?,
        stopReasonRawValue: Int?,
        stopMessage: String?,
        stage: String?,
        eventAt: Date
    ) {
        self.lastError = lastError
        self.stopReasonRawValue = stopReasonRawValue
        self.stopMessage = stopMessage
        self.stage = stage
        self.eventAt = eventAt
    }
}

public struct TunnelDiagnosticsStore {
    private enum Keys {
        static let lastError = "tunnel_last_error"
        static let lastStopReason = "tunnel_last_stop_reason"
        static let lastStopMessage = "tunnel_last_stop_message"
        static let lastStage = "tunnel_last_stage"
        static let lastEventAt = "tunnel_last_event_at"
    }

    private let defaults: UserDefaults?

    public init(defaults: UserDefaults? = AppGroupStorage.groupDefaults) {
        self.defaults = defaults
    }

    public func clear() {
        defaults?.removeObject(forKey: Keys.lastError)
        defaults?.removeObject(forKey: Keys.lastStopReason)
        defaults?.removeObject(forKey: Keys.lastStopMessage)
        defaults?.removeObject(forKey: Keys.lastStage)
        defaults?.set(Date().timeIntervalSince1970, forKey: Keys.lastEventAt)
    }

    public func recordStage(_ stage: String) {
        defaults?.set(stage, forKey: Keys.lastStage)
        defaults?.set(Date().timeIntervalSince1970, forKey: Keys.lastEventAt)
    }

    public func recordError(_ message: String) {
        defaults?.set(message, forKey: Keys.lastError)
        defaults?.set(Date().timeIntervalSince1970, forKey: Keys.lastEventAt)
    }

    public func recordStop(reason: NEProviderStopReason) {
        recordStop(reasonRawValue: reason.rawValue)
    }

    public func recordStop(reasonRawValue: Int) {
        defaults?.set(reasonRawValue, forKey: Keys.lastStopReason)
        defaults?.set(Self.stopReasonMessage(for: reasonRawValue), forKey: Keys.lastStopMessage)
        defaults?.set(Date().timeIntervalSince1970, forKey: Keys.lastEventAt)
    }

    public func recentRecord(within maxAge: TimeInterval, now: Date = Date()) -> TunnelDiagnosticRecord? {
        guard let defaults else { return nil }
        let eventAt = defaults.double(forKey: Keys.lastEventAt)
        guard eventAt > 0, now.timeIntervalSince1970 - eventAt <= maxAge else {
            return nil
        }

        let stopReason = defaults.object(forKey: Keys.lastStopReason) as? Int
        return TunnelDiagnosticRecord(
            lastError: defaults.string(forKey: Keys.lastError),
            stopReasonRawValue: stopReason,
            stopMessage: defaults.string(forKey: Keys.lastStopMessage),
            stage: defaults.string(forKey: Keys.lastStage),
            eventAt: Date(timeIntervalSince1970: eventAt)
        )
    }

    public static func stopReasonMessage(for rawValue: Int) -> String {
        switch rawValue {
        case 1: return "User initiated"
        case 2: return "Provider failed"
        case 3: return "No network available"
        case 4: return "Unrecoverable network change"
        case 5: return "Provider disabled"
        case 6: return "Authentication canceled"
        case 7: return "Configuration failed"
        case 8: return "Idle timeout"
        case 9: return "Configuration disabled"
        case 10: return "Configuration removed"
        case 11: return "Superseded"
        case 12: return "User logout"
        case 13: return "User switch"
        case 14: return "Connection failed"
        case 15: return "Sleep"
        case 16: return "App update"
        case 17: return "Internal error"
        default: return "Stop reason \(rawValue)"
        }
    }
}
