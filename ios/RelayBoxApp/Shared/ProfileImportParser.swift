import Foundation

public enum ProfileImportFormat: String, Equatable {
    case singBoxJSON
    case clashYAML
    case shareLinks
    case surgeConfig
    case unknown
}

public struct ProfileImportResult: Equatable {
    public let format: ProfileImportFormat
    public let servers: [ProxyServer]
    public let rules: [Rule]
    public let customRuleSets: [CustomRuleSet]

    public init(
        format: ProfileImportFormat,
        servers: [ProxyServer],
        rules: [Rule],
        customRuleSets: [CustomRuleSet] = []
    ) {
        self.format = format
        self.servers = servers
        self.rules = rules
        self.customRuleSets = customRuleSets
    }
}

/// Zero-dependency parser for sing-box JSON, Clash/Mihomo YAML, Surge/RelayBox `.conf`,
/// and Base64 / share-link subscription payloads.
/// Security invariants:
/// - Reject inputs larger than `maxInputBytes` (5 MB) to guard against untrusted-payload DoS.
/// - Cap parsed servers at `maxServers` and rules at `maxRules`.
/// - Never log raw YAML/JSON payloads, passwords, UUIDs, or Reality keys.
public enum ProfileImportParser {
    public static let maxInputBytes = 5 * 1024 * 1024
    public static let maxServers = 2000
    public static let maxRules = 20_000

    public static func parse(_ rawContent: String) -> ProfileImportResult {
        guard !rawContent.isEmpty, rawContent.utf8.count <= maxInputBytes else {
            return ProfileImportResult(format: .unknown, servers: [], rules: [])
        }

        var trimmed = rawContent.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("\u{FEFF}") {
            trimmed.removeFirst()
            trimmed = trimmed.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !trimmed.isEmpty else {
            return ProfileImportResult(format: .unknown, servers: [], rules: [])
        }

        // 1. sing-box JSON
        if trimmed.hasPrefix("{"), let result = parseSingBoxJSON(trimmed) {
            return result
        }

        // 2. Clash / Mihomo YAML
        if looksLikeClashYAML(trimmed) {
            let result = parseClashYAML(trimmed)
            if !result.servers.isEmpty || !result.rules.isEmpty {
                return result
            }
        }

        // 3. Surge / RelayBox .conf
        if looksLikeSurgeConfig(trimmed) {
            let rules = parseSurgeRules(trimmed)
            if !rules.isEmpty {
                return ProfileImportResult(format: .surgeConfig, servers: [], rules: rules)
            }
        }

        // 4. Share links / Base64 batch
        let shareServers = Array(ShareLinkParser.parseBatch(trimmed).prefix(maxServers))
        if !shareServers.isEmpty {
            return ProfileImportResult(format: .shareLinks, servers: shareServers, rules: [])
        }

        return ProfileImportResult(format: .unknown, servers: [], rules: [])
    }

    // MARK: - Shared Utilities

    static func headerValue(_ headers: [String: Any], named targetKey: String) -> String? {
        let lower = targetKey.lowercased()
        for (key, value) in headers where key.lowercased() == lower {
            if let str = nonEmpty(stringValue(value)) { return str }
            if let arr = stringArray(value)?.first { return arr }
        }
        return nil
    }

    static func normalizeTransportType(_ raw: String) -> String {
        switch raw.lowercased() {
        case "ws", "websocket": return "ws"
        case "grpc": return "grpc"
        case "h2", "http": return "http"
        case "httpupgrade": return "httpupgrade"
        default: return raw.lowercased()
        }
    }

    static func nonEmpty(_ value: String?) -> String? {
        guard let value = value?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty else {
            return nil
        }
        return value
    }

    static func stringValue(_ raw: Any?) -> String? {
        if let str = raw as? String { return str }
        if let num = raw as? NSNumber {
            if CFGetTypeID(num) == CFBooleanGetTypeID() {
                return num.boolValue ? "true" : "false"
            }
            return num.stringValue
        }
        if let boolVal = raw as? Bool { return boolVal ? "true" : "false" }
        return nil
    }

    static func intValue(_ raw: Any?) -> Int? {
        if let num = raw as? Int { return num }
        if let num = raw as? NSNumber {
            if CFGetTypeID(num) == CFBooleanGetTypeID() { return nil }
            return num.intValue
        }
        if let str = raw as? String { return Int(str.trimmingCharacters(in: .whitespaces)) }
        return nil
    }

    static func boolValue(_ raw: Any?) -> Bool? {
        if let boolVal = raw as? Bool { return boolVal }
        if let num = raw as? NSNumber { return num.boolValue }
        if let str = raw as? String {
            switch str.trimmingCharacters(in: .whitespaces).lowercased() {
            case "true", "1", "yes": return true
            case "false", "0", "no": return false
            default: return nil
            }
        }
        return nil
    }

    static func stringArray(_ raw: Any?) -> [String]? {
        if let arr = raw as? [String] {
            let filtered = arr.compactMap { nonEmpty($0) }
            return filtered.isEmpty ? nil : filtered
        }
        if let arr = raw as? [Any] {
            let filtered = arr.compactMap { nonEmpty(stringValue($0)) }
            return filtered.isEmpty ? nil : filtered
        }
        if let str = nonEmpty(stringValue(raw)) {
            return [str]
        }
        return nil
    }

    static func intArray(_ raw: Any?) -> [Int]? {
        if let arr = raw as? [Int] {
            return arr
        }
        if let arr = raw as? [Any] {
            let ints = arr.compactMap { intValue($0) }
            return ints.count == arr.count && !ints.isEmpty ? ints : nil
        }
        return nil
    }
}
