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
        .geoIP,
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

    public init(id: UUID = UUID(), type: RuleType, value: String, policy: RulePolicy, noResolve: Bool = false) {
        self.id = id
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

    public static let maxAllowedCount = 24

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

    private static let legacyBrokenSagerNetAppleCNURL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple-cn.srs"
    private static let canonicalSagerNetAppleCNURL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple@cn.srs"

    public static func normalizedURL(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.caseInsensitiveCompare(legacyBrokenSagerNetAppleCNURL) == .orderedSame {
            return canonicalSagerNetAppleCNURL
        }
        return trimmed
    }

    public static func migratedURL(_ raw: String, to source: RuleSetSource) -> String {
        let normalized = normalizedURL(raw)
        let lower = normalized.lowercased()
        let sagernetPrefix = "https://raw.githubusercontent.com/sagernet/sing-geosite/rule-set/geosite-"
        let metacubexPrefix = "https://raw.githubusercontent.com/metacubex/meta-rules-dat/sing/geo/geosite/"
        let suffix = ".srs"

        let slug: String?
        if lower.hasPrefix(sagernetPrefix), lower.hasSuffix(suffix) {
            let start = lower.index(lower.startIndex, offsetBy: sagernetPrefix.count)
            let end = lower.index(lower.endIndex, offsetBy: -suffix.count)
            slug = start < end ? String(lower[start..<end]) : nil
        } else if lower.hasPrefix(metacubexPrefix), lower.hasSuffix(suffix) {
            let start = lower.index(lower.startIndex, offsetBy: metacubexPrefix.count)
            let end = lower.index(lower.endIndex, offsetBy: -suffix.count)
            slug = start < end ? String(lower[start..<end]) : nil
        } else {
            slug = nil
        }

        if let slug, !slug.isEmpty {
            let canonicalSlug = slug == "apple-cn" ? "apple@cn" : slug
            return source.geositeURL(name: canonicalSlug)
        }
        return normalized
    }

    public static func curatedPresets(for source: RuleSetSource) -> [(name: String, url: String, policy: RulePolicy)] {
        [
            ("OpenAI", source.geositeURL(name: "openai"), .proxy),
            ("Telegram", source.geositeURL(name: "telegram"), .proxy),
            ("YouTube", source.geositeURL(name: "youtube"), .proxy),
            ("Netflix", source.geositeURL(name: "netflix"), .proxy),
            ("GitHub", source.geositeURL(name: "github"), .proxy),
            ("Apple CN", source.geositeURL(name: "apple@cn"), .direct)
        ]
    }

    public static let curatedPresets: [(name: String, url: String, policy: RulePolicy)] = curatedPresets(for: .sagernet)
}

// MARK: - Connection-to-Rule Candidate Extraction

public struct ConnectionRuleCandidate: Equatable, Sendable {
    public let primaryType: RuleType
    public let primaryValue: String
    public let exactDomainValue: String?

    public init(primaryType: RuleType, primaryValue: String, exactDomainValue: String? = nil) {
        self.primaryType = primaryType
        self.primaryValue = primaryValue
        self.exactDomainValue = exactDomainValue
    }
}

public extension Rule {
    private static let twoPartPublicSuffixes: Set<String> = [
        "co.uk", "org.uk", "ac.uk",
        "com.hk", "edu.hk",
        "com.tw", "org.tw",
        "com.cn", "net.cn", "org.cn", "gov.cn",
        "co.jp", "ne.jp", "or.jp", "ac.jp",
        "com.au", "net.au",
        "co.kr",
        "com.sg",
        "com.my",
        "com.br"
    ]

    static func extractRuleCandidate(domain: String, destination: String) -> ConnectionRuleCandidate? {
        func stripPort(_ raw: String) -> String {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return "" }
            var host = trimmed
            if host.hasPrefix("["), let closing = host.firstIndex(of: "]") {
                host = String(host[host.index(after: host.startIndex)..<closing])
            } else if let colon = host.firstIndex(of: ":"),
                      colon == host.lastIndex(of: ":") {
                let portPart = host[host.index(after: colon)...]
                if !portPart.isEmpty && portPart.allSatisfy({ $0.isASCII && $0.isNumber }) {
                    host = String(host[..<colon])
                }
            }
            while host.hasSuffix(".") {
                host.removeLast()
            }
            return host.lowercased()
        }

        func isIPv4Literal(_ value: String) -> Bool {
            let parts = value.split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 4 else { return false }
            return parts.allSatisfy { part in
                !part.isEmpty && part.allSatisfy { $0.isASCII && $0.isNumber } && UInt8(part) != nil
            }
        }

        func isIPv6Literal(_ value: String) -> Bool {
            guard value.contains(":") else { return false }
            return value.unicodeScalars.allSatisfy { scalar in
                (0x30...0x39).contains(scalar.value)
                    || (0x61...0x66).contains(scalar.value)
                    || scalar.value == 0x3A
                    || scalar.value == 0x2E
            }
        }

        func registrableRootDomain(_ host: String) -> String {
            let parts = host.split(separator: ".").map(String.init)
            guard parts.count > 2 else { return host }
            let tail2 = "\(parts[parts.count - 2]).\(parts[parts.count - 1])"
            if parts.count >= 3 && twoPartPublicSuffixes.contains(tail2) {
                return parts.suffix(3).joined(separator: ".")
            }
            return parts.suffix(2).joined(separator: ".")
        }

        let domainHost = stripPort(domain)
        let destHost = stripPort(destination)
        let host = !domainHost.isEmpty ? domainHost : destHost
        guard !host.isEmpty, host != "-", host != "unknown" else {
            return nil
        }

        if isIPv4Literal(host) {
            return ConnectionRuleCandidate(primaryType: .ipCIDR, primaryValue: "\(host)/32", exactDomainValue: nil)
        }
        if isIPv6Literal(host) {
            return ConnectionRuleCandidate(primaryType: .ipCIDR6, primaryValue: "\(host)/128", exactDomainValue: nil)
        }
        guard host.contains("."), !host.contains(where: { $0.isWhitespace }) else {
            return nil
        }
        let root = registrableRootDomain(host)
        return ConnectionRuleCandidate(
            primaryType: .domainSuffix,
            primaryValue: root,
            exactDomainValue: host != root ? host : nil
        )
    }
}

// MARK: - One-Tap Routing Scenario Packs

public enum RoutingScenarioPack: String, CaseIterable, Identifiable, Sendable {
    case ai
    case streaming
    case telegram
    case github
    case appleDirect

    public var id: String { rawValue }

    public var systemImage: String {
        switch self {
        case .ai: return "sparkles"
        case .streaming: return "play.tv.fill"
        case .telegram: return "paperplane.fill"
        case .github: return "chevron.left.forwardslash.chevron.right"
        case .appleDirect: return "apple.logo"
        }
    }

    public var defaultPolicy: RulePolicy {
        switch self {
        case .appleDirect: return .direct
        case .ai, .streaming, .telegram, .github: return .proxy
        }
    }

    public var entries: [(name: String, slug: String)] {
        switch self {
        case .ai:
            return [
                ("OpenAI", "openai"),
                ("Anthropic", "anthropic"),
                ("Google Gemini", "google-gemini")
            ]
        case .streaming:
            return [
                ("YouTube", "youtube"),
                ("Netflix", "netflix"),
                ("Disney+", "disney")
            ]
        case .telegram:
            return [("Telegram", "telegram")]
        case .github:
            return [("GitHub", "github")]
        case .appleDirect:
            return [("Apple CN", "apple@cn")]
        }
    }

    private static func equivalentSlugs(for slug: String) -> [String] {
        let key = slug.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if key == "apple@cn" || key == "apple-cn" {
            return ["apple@cn", "apple-cn"]
        }
        return [key]
    }

    public static func matchesSlug(_ slug: String, url: String) -> Bool {
        let lower = url.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return equivalentSlugs(for: slug).contains { key in
            lower.hasSuffix("/geosite-\(key).srs") || lower.hasSuffix("/geosite/\(key).srs")
        }
    }

    public func isEnabled(in ruleSets: [CustomRuleSet]) -> Bool {
        entries.allSatisfy { entry in
            ruleSets.contains { $0.enabled && Self.matchesSlug(entry.slug, url: $0.url) }
        }
    }
}
