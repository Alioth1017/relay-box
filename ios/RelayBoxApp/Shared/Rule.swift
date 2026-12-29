import Foundation

public enum RoutingMode: String, Codable, CaseIterable, Sendable {
    case config = "Configuration"
    case proxy = "Proxy"
    case direct = "Direct"
}

public enum RuleType: String, Codable, CaseIterable, Sendable {
    case domain = "DOMAIN"
    case domainSuffix = "DOMAIN-SUFFIX"
    case domainKeyword = "DOMAIN-KEYWORD"
    case geoIP = "GEOIP"
    case ipCIDR = "IP-CIDR"
    case ipCIDR6 = "IP-CIDR6"
    case userAgent = "USER-AGENT"
    case match = "MATCH" // Clash final fallback
    case final = "FINAL" // Legacy alias

    /// Rule types actively enforced by sing-box route compilation and offered in the UI.
    public static let editableCases: [RuleType] = [
        .domain,
        .domainSuffix,
        .domainKeyword,
        .ipCIDR,
        .ipCIDR6,
        .match
    ]
}

public enum RulePolicy: String, Codable, Sendable {
    case direct = "DIRECT"
    case proxy = "PROXY"
    case reject = "REJECT"
}

public struct Rule: Codable, Identifiable, Equatable, Sendable {
    public var id = UUID()
    public let type: RuleType
    public let value: String
    public var policy: RulePolicy
    public let noResolve: Bool

    enum CodingKeys: String, CodingKey {
        case id, type, value, policy, noResolve
    }

    public init(type: RuleType, value: String, policy: RulePolicy, noResolve: Bool = false) {
        self.type = type
        self.value = value
        self.policy = policy
        self.noResolve = noResolve
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        type = try container.decode(RuleType.self, forKey: .type)
        value = try container.decode(String.self, forKey: .value)
        policy = try container.decode(RulePolicy.self, forKey: .policy)
        noResolve = try container.decodeIfPresent(Bool.self, forKey: .noResolve) ?? false
    }
}

/// User-configurable HTTPS-only remote sing-box binary rule-set (`.srs`).
/// Security invariant: only `https://` URLs are allowed and total active sets are capped at `maxAllowedCount`.
public struct CustomRuleSet: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var tag: String
    public var url: String
    public var policy: RulePolicy
    public var enabled: Bool

    public static let maxAllowedCount = 16

    public init(
        id: UUID = UUID(),
        name: String,
        tag: String? = nil,
        url: String,
        policy: RulePolicy = .proxy,
        enabled: Bool = true
    ) {
        self.id = id
        self.name = name
        self.tag = tag ?? Self.makeSafeTag(id: id)
        self.url = url
        self.policy = policy
        self.enabled = enabled
    }

    public static func makeSafeTag(id: UUID) -> String {
        "custom-rs-\(String(id.uuidString.prefix(8)).lowercased())"
    }

    public static func isValidHTTPSURL(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parsed = URL(string: trimmed),
              parsed.scheme?.lowercased() == "https",
              let host = parsed.host, !host.isEmpty else {
            return false
        }
        return true
    }

    public static let curatedPresets: [(name: String, url: String, policy: RulePolicy)] = [
        ("OpenAI", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs", .proxy),
        ("Telegram", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-telegram.srs", .proxy),
        ("YouTube", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-youtube.srs", .proxy),
        ("Netflix", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-netflix.srs", .proxy),
        ("Ads Block", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs", .reject),
        ("Apple CN", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple-cn.srs", .direct)
    ]
}
