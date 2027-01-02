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
                excludeFromBackup(url: newURL)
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

    public static func excludeFromBackup(url: URL) {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }

    public static func coordinateWriteThrowing(url: URL, data: Data) throws {
        let coordinator = NSFileCoordinator()
        var coordinationError: NSError?
        var writeError: Error?
        coordinator.coordinate(writingItemAt: url, options: [], error: &coordinationError) { newURL in
            do {
                try data.write(to: newURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                excludeFromBackup(url: newURL)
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

    public static func coordinateWritePairThrowing(
        firstURL: URL,
        firstData: Data,
        secondURL: URL,
        secondData: Data
    ) throws {
        let coordinator = NSFileCoordinator()
        var coordinationError: NSError?
        var writeError: Error?
        coordinator.coordinate(
            writingItemAt: firstURL,
            options: [],
            writingItemAt: secondURL,
            options: [],
            error: &coordinationError
        ) { newFirstURL, newSecondURL in
            do {
                try firstData.write(to: newFirstURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                excludeFromBackup(url: newFirstURL)
                try secondData.write(to: newSecondURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                excludeFromBackup(url: newSecondURL)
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
        PersistentDiagnosticLogStore.shared.append(level: "INFO", category: "STAGE", message: stage)
    }

    public func recordError(_ message: String) {
        defaults?.set(message, forKey: Keys.lastError)
        defaults?.set(Date().timeIntervalSince1970, forKey: Keys.lastEventAt)
        PersistentDiagnosticLogStore.shared.append(level: "ERROR", category: "TUNNEL_ERR", message: message)
    }

    public func recordStop(reason: NEProviderStopReason) {
        recordStop(reasonRawValue: reason.rawValue)
    }

    public func recordStop(reasonRawValue: Int) {
        let stopMessage = Self.stopReasonMessage(for: reasonRawValue)
        defaults?.set(reasonRawValue, forKey: Keys.lastStopReason)
        defaults?.set(stopMessage, forKey: Keys.lastStopMessage)
        defaults?.set(Date().timeIntervalSince1970, forKey: Keys.lastEventAt)
        PersistentDiagnosticLogStore.shared.append(
            level: (reasonRawValue == 1 || reasonRawValue == 15) ? "INFO" : "WARN",
            category: "STOP",
            message: "reason=\(reasonRawValue) (\(stopMessage))"
        )
    }

    public func latestRecord() -> TunnelDiagnosticRecord? {
        guard let defaults else { return nil }
        let eventAt = defaults.double(forKey: Keys.lastEventAt)
        guard eventAt > 0 else { return nil }
        let stopReason = defaults.object(forKey: Keys.lastStopReason) as? Int
        return TunnelDiagnosticRecord(
            lastError: defaults.string(forKey: Keys.lastError),
            stopReasonRawValue: stopReason,
            stopMessage: defaults.string(forKey: Keys.lastStopMessage),
            stage: defaults.string(forKey: Keys.lastStage),
            eventAt: Date(timeIntervalSince1970: eventAt)
        )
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

public enum CoreLogLevel: String, Codable, CaseIterable, Sendable {
    case warn = "warn"
    case info = "info"
    case debug = "debug"

    public static func normalize(_ raw: String?) -> String {
        switch raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "warn", "warning":
            return CoreLogLevel.warn.rawValue
        case "debug", "trace":
            return CoreLogLevel.debug.rawValue
        default:
            return CoreLogLevel.info.rawValue
        }
    }
}

public enum URLTestProbePreset: String, Codable, CaseIterable, Identifiable, Sendable {
    case gstatic = "https://www.gstatic.com/generate_204"
    case cloudflare = "https://cp.cloudflare.com/generate_204"
    case apple = "https://captive.apple.com/hotspot-detect.html"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .gstatic: return "gstatic (204)"
        case .cloudflare: return "Cloudflare (204)"
        case .apple: return "Apple (Captive)"
        }
    }

    public static func normalize(_ raw: String?) -> String {
        let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if let preset = URLTestProbePreset(rawValue: trimmed) {
            return preset.rawValue
        }
        return URLTestProbePreset.gstatic.rawValue
    }
}

public enum DiagnosticRedactor {
    private static let patterns: [(NSRegularExpression, String)] = {
        let specs: [(String, String)] = [
            (#"/sub/[^/\s?#\"'&]+"#, "/sub/<redacted>"),
            (#"/portal/[^/\s?#\"'&]+"#, "/portal/<redacted>"),
            (#"(\b(?:token|key|secret|password|pass|auth|access_token|api_key)=)[^&\s\"'#]+"#, "$1<redacted>"),
            (#"((?:https?|socks5h?|trojan|vless|hysteria2|hy2|tuic|anytls|ss)://)[^\s/@\"']+@"#, "$1<redacted>@"),
            (#"(Authorization:\s*(?:Bearer|Basic)\s+)\S+"#, "$1<redacted>"),
            (#"(relay_session=)[^;\s\"']+"#, "$1<redacted>"),
            (#"(\"(?:password|uuid|private_key|pre_shared_key|short_id)\"\s*:\s*\")[^\"]*(\")"#, "$1<redacted>$2"),
            (#"(/bot)[0-9]+:[A-Za-z0-9_-]{20,}"#, "$1<redacted>")
        ]
        return specs.compactMap { pattern, template in
            guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
                return nil
            }
            return (regex, template)
        }
    }()

    public static func redactLine(_ raw: String) -> String {
        var line = raw
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespaces)
        for (regex, template) in patterns {
            let range = NSRange(line.startIndex..<line.endIndex, in: line)
            line = regex.stringByReplacingMatches(in: line, options: [], range: range, withTemplate: template)
        }
        return line
    }

    public static func classifySeverity(fromMessage message: String) -> String {
        let upper = message.prefix(64).uppercased()
        if upper.contains("FATAL") || upper.contains("PANIC") || upper.contains("ERROR") || upper.contains("ERR ") {
            return "ERROR"
        }
        if upper.contains("WARN") {
            return "WARN"
        }
        if upper.contains("DEBUG") || upper.contains("TRACE") {
            return "DEBUG"
        }
        return "INFO"
    }

    public static func numericLevel(for level: String) -> Int32 {
        switch level.uppercased() {
        case "ERROR", "FATAL", "PANIC": return 2
        case "WARN", "WARNING": return 3
        case "DEBUG", "TRACE": return 5
        default: return 4
        }
    }
}

public final class PersistentDiagnosticLogStore: @unchecked Sendable {
    public struct ParsedPersistentLogEntry: Sendable {
        public let timestamp: Date
        public let level: Int32
        public let message: String

        public init(timestamp: Date, level: Int32, message: String) {
            self.timestamp = timestamp
            self.level = level
            self.message = message
        }
    }

    public static let shared = PersistentDiagnosticLogStore()

    private let directoryURL: URL
    private let isExtensionProcess: Bool
    private let maxBytes: UInt64
    private let queue = DispatchQueue(label: "io.github.alioth1017.relaybox.ios.diaglog", qos: .utility)

    private var appLogURL: URL { directoryURL.appendingPathComponent("app.log") }
    private var appBackupURL: URL { directoryURL.appendingPathComponent("app.log.1") }
    private var tunnelLogURL: URL { directoryURL.appendingPathComponent("tunnel.log") }
    private var tunnelBackupURL: URL { directoryURL.appendingPathComponent("tunnel.log.1") }

    private var activeLogURL: URL { isExtensionProcess ? tunnelLogURL : appLogURL }
    private var activeBackupURL: URL { isExtensionProcess ? tunnelBackupURL : appBackupURL }
    private var sourceTag: String { isExtensionProcess ? "TUNNEL" : "APP" }

    private static let formatterLock = NSLock()
    private nonisolated(unsafe) static let isoFormatter: ISO8601DateFormatter = {
        let df = ISO8601DateFormatter()
        df.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return df
    }()
    private nonisolated(unsafe) static let isoFallbackFormatter: ISO8601DateFormatter = {
        let df = ISO8601DateFormatter()
        df.formatOptions = [.withInternetDateTime]
        return df
    }()

    public init(
        directoryURL: URL = AppGroupStorage.containerDir.appendingPathComponent("diagnostics", isDirectory: true),
        isExtensionProcess: Bool = Bundle.main.bundlePath.hasSuffix(".appex"),
        maxBytes: UInt64? = nil
    ) {
        self.directoryURL = directoryURL
        self.isExtensionProcess = isExtensionProcess
        self.maxBytes = maxBytes ?? (isExtensionProcess ? 384 * 1024 : 256 * 1024)
    }

    private static func formatISO(_ date: Date) -> String {
        formatterLock.lock()
        defer { formatterLock.unlock() }
        return isoFormatter.string(from: date)
    }

    private static func parseISO(_ raw: String) -> Date? {
        formatterLock.lock()
        defer { formatterLock.unlock() }
        return isoFormatter.date(from: raw) ?? isoFallbackFormatter.date(from: raw)
    }

    private func ensureDirectoryLocked() {
        let fm = FileManager.default
        if !fm.fileExists(atPath: directoryURL.path) {
            try? fm.createDirectory(at: directoryURL, withIntermediateDirectories: true)
        }
        AppGroupStorage.excludeFromBackup(url: directoryURL)
    }

    public func append(level: String = "INFO", category: String, message: String) {
        let normalizedLevel = level.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let safeLevel = normalizedLevel.isEmpty ? "INFO" : normalizedLevel
        let safeCategory = category.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let redacted = DiagnosticRedactor.redactLine(message)
        guard !redacted.isEmpty else { return }
        let stamp = Self.formatISO(Date())
        let tag = safeCategory.isEmpty ? sourceTag : "\(sourceTag)/\(safeCategory)"
        let line = "\(stamp) [\(tag)] [\(safeLevel)] \(redacted)\n"
        let lineData = Data(line.utf8)

        queue.async { [weak self] in
            guard let self else { return }
            self.appendDataLocked(lineData)
        }
    }

    private func appendDataLocked(_ data: Data) {
        ensureDirectoryLocked()
        let fm = FileManager.default
        let target = activeLogURL
        let backup = activeBackupURL

        if let attrs = try? fm.attributesOfItem(atPath: target.path),
           let size = attrs[.size] as? UInt64,
           size + UInt64(data.count) > maxBytes {
            try? fm.removeItem(at: backup)
            try? fm.moveItem(at: target, to: backup)
            AppGroupStorage.excludeFromBackup(url: backup)
        }

        if !fm.fileExists(atPath: target.path) {
            try? data.write(to: target, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            AppGroupStorage.excludeFromBackup(url: target)
            return
        }

        do {
            let handle = try FileHandle(forWritingTo: target)
            defer { try? handle.close() }
            try handle.seekToEnd()
            try handle.write(contentsOf: data)
        } catch {
            try? data.write(to: target, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            AppGroupStorage.excludeFromBackup(url: target)
        }
    }

    private static func readTailText(url: URL, maxBytes: Int) -> String {
        guard FileManager.default.fileExists(atPath: url.path),
              let handle = try? FileHandle(forReadingFrom: url) else {
            return ""
        }
        defer { try? handle.close() }
        let fileSize = (try? handle.seekToEnd()) ?? 0
        if fileSize == 0 { return "" }
        let limit = UInt64(max(1024, maxBytes))
        let startOffset: UInt64 = fileSize > limit ? fileSize - limit : 0
        try? handle.seek(toOffset: startOffset)
        let data = (try? handle.readToEnd()) ?? Data()
        var text = String(decoding: data, as: UTF8.self)
        if startOffset > 0, let nl = text.firstIndex(of: "\n") {
            text = String(text[text.index(after: nl)...])
        }
        return text
    }

    public func readCombinedTail(maxBytesPerFile: Int = 256 * 1024) -> (appLog: String, tunnelLog: String) {
        queue.sync {
            let half = max(4096, maxBytesPerFile / 2)
            let appText = [
                Self.readTailText(url: appBackupURL, maxBytes: half),
                Self.readTailText(url: appLogURL, maxBytes: half)
            ]
                .filter { !$0.isEmpty }
                .joined()
            let tunnelText = [
                Self.readTailText(url: tunnelBackupURL, maxBytes: half),
                Self.readTailText(url: tunnelLogURL, maxBytes: half)
            ]
                .filter { !$0.isEmpty }
                .joined()
            return (appText, tunnelText)
        }
    }

    public func readRecentEntries(limit: Int = 400) -> [ParsedPersistentLogEntry] {
        let (appText, tunnelText) = readCombinedTail(maxBytesPerFile: 256 * 1024)
        let combined = (tunnelText + "\n" + appText).split(whereSeparator: \.isNewline)
        var entries: [ParsedPersistentLogEntry] = []
        entries.reserveCapacity(min(combined.count, max(1, limit * 2)))

        for rawLine in combined {
            let line = String(rawLine)
            guard let firstSpace = line.firstIndex(of: " ") else { continue }
            let tsString = String(line[..<firstSpace])
            let ts = Self.parseISO(tsString) ?? Date(timeIntervalSince1970: 0)
            let rest = String(line[line.index(after: firstSpace)...])
            // Expected format: [SOURCE] [LEVEL] message
            var level: Int32 = 4
            var msg = rest
            if let lvlRange = rest.range(of: #"\[(ERROR|WARN|INFO|DEBUG|FATAL|PANIC)\]\s*"#, options: .regularExpression) {
                let rawTag = rest[lvlRange].trimmingCharacters(in: CharacterSet(charactersIn: "[] "))
                level = DiagnosticRedactor.numericLevel(for: rawTag)
                let prefix = rest[..<lvlRange.lowerBound].trimmingCharacters(in: .whitespaces)
                let body = rest[lvlRange.upperBound...].trimmingCharacters(in: .whitespaces)
                msg = prefix.isEmpty ? body : "\(prefix) \(body)"
            }
            entries.append(ParsedPersistentLogEntry(timestamp: ts, level: level, message: msg))
        }
        entries.sort { $0.timestamp < $1.timestamp }
        if entries.count > limit {
            return Array(entries.suffix(limit))
        }
        return entries
    }

    public func clearAll() {
        queue.sync {
            let fm = FileManager.default
            for url in [appLogURL, appBackupURL, tunnelLogURL, tunnelBackupURL] {
                try? fm.removeItem(at: url)
            }
        }
    }

    /// Blocks briefly until queued asynchronous appends finish (useful for deterministic unit tests and exports).
    public func flush() {
        queue.sync {}
    }
}
