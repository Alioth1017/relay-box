import Foundation

public enum SingBoxConfigValidator {
    public static func validate(server: ProxyServer) throws {
        let host = server.host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty else {
            throw SingBoxConfigError.invalidHost
        }

        if server.type == .hysteria2, let rawPorts = server.serverPorts, !rawPorts.isEmpty {
            guard ProxyServer.normalizePortRanges(rawPorts) != nil else {
                throw SingBoxConfigError.invalidPort
            }
        } else if server.port == 0 {
            throw SingBoxConfigError.invalidPort
        }

        switch server.type {
        case .shadowsocks:
            guard hasValue(server.method) else {
                throw SingBoxConfigError.missingCredentials(protocolName: server.type.rawValue, field: "method")
            }
            guard hasValue(server.password) else {
                throw SingBoxConfigError.missingCredentials(protocolName: server.type.rawValue, field: "password")
            }
        case .vless, .vmess:
            guard hasValue(server.uuid) else {
                throw SingBoxConfigError.missingCredentials(protocolName: server.type.rawValue, field: "uuid")
            }
        case .trojan, .hysteria2, .anytls:
            guard hasValue(server.password) else {
                throw SingBoxConfigError.missingCredentials(protocolName: server.type.rawValue, field: "password")
            }
        case .tuic:
            guard hasValue(server.uuid) else {
                throw SingBoxConfigError.missingCredentials(protocolName: server.type.rawValue, field: "uuid")
            }
            guard hasValue(server.password) else {
                throw SingBoxConfigError.missingCredentials(protocolName: server.type.rawValue, field: "password")
            }
        case .wireguard:
            guard hasValue(server.wgPrivateKey) else {
                throw SingBoxConfigError.missingCredentials(protocolName: server.type.rawValue, field: "private_key")
            }
            guard hasValue(server.wgPeerPublicKey) else {
                throw SingBoxConfigError.missingCredentials(protocolName: server.type.rawValue, field: "public_key")
            }
            let validAddresses = (server.wgLocalAddress ?? []).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
            guard !validAddresses.isEmpty else {
                throw SingBoxConfigError.missingCredentials(protocolName: server.type.rawValue, field: "address")
            }
        case .socks5, .http, .https:
            break
        }
    }

    public static func validate(input: SingBoxCompileInput) throws {
        try validate(server: input.selectedServer)
        guard input.options.mtu > 0 else {
            throw SingBoxConfigError.invalidMTU
        }
        if input.options.includeMixedInbound && input.options.localProxyPort == 0 {
            throw SingBoxConfigError.invalidPort
        }
    }

    private static func hasValue(_ value: String?) -> Bool {
        guard let value else { return false }
        return !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
}

// MARK: - Compiler

public enum SingBoxConfigBuilder {
    public static let proxyGroupTag = "proxy"
    public static let autoGroupTag = "auto"
    public static let directOutboundTag = "direct"
    public static let warpEndpointTag = "warp"
    public static let nodeTagPrefix = "node-"
    public static let directDNSTag = "dns-direct"
    public static let remoteDNSTag = "dns-remote"
    public static let fakeIPDNSTag = "dns-fakeip"
    public static let tunInboundTag = "tun-in"
    public static let mixedInboundTag = "mixed-in"

    public static func outboundTag(for serverID: UUID) -> String {
        "\(nodeTagPrefix)\(serverID.uuidString.lowercased())"
    }

    public static func serverID(fromOutboundTag tag: String) -> UUID? {
        guard tag.hasPrefix(nodeTagPrefix) else { return nil }
        let rawUUID = String(tag.dropFirst(nodeTagPrefix.count))
        return UUID(uuidString: rawUUID)
    }

    private static let geositeAdsTag = "geosite-category-ads-all"
    private static let geositeCNTag = "geosite-cn"
    private static let geoipCNTag = "geoip-cn"
    private static let geositeIRTag = "geosite-ir"
    private static let geoipIRTag = "geoip-ir"
    private static let geositeRUTag = "geosite-category-ru"
    private static let geoipRUTag = "geoip-ru"
    private static let fallbackAdSuffixes = [
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com"
    ]

    public static func build(input: SingBoxCompileInput) throws -> SingBoxConfiguration {
        try SingBoxConfigValidator.validate(input: input)

        let compiled = compileNodes(from: input)
        let selectedTag = outboundTag(for: input.selectedServer.id)
        let nodeTags = compiled.allTags

        var outbounds: [SingBoxOutbound] = []
        var selectorMembers: [String] = []
        var defaultSelectorTag = selectedTag

        if let warpTag = compiled.selectableWARPTag {
            selectorMembers.append(warpTag)
            defaultSelectorTag = warpTag
        }
        if nodeTags.count >= 2 {
            selectorMembers.append(autoGroupTag)
        }
        selectorMembers.append(contentsOf: nodeTags)

        outbounds.append(makeSelectorOutbound(members: selectorMembers, defaultTag: defaultSelectorTag))
        if nodeTags.count >= 2 {
            outbounds.append(makeURLTestOutbound(members: nodeTags))
        }
        outbounds.append(contentsOf: compiled.outbounds)
        outbounds.append(makeDirectOutbound())

        let inbounds = buildInbounds(input: input)
        let dns = buildDNS(input: input)
        let route = buildRoute(input: input)
        let experimental = SingBoxExperimental(
            cacheFile: SingBoxCacheFile(
                enabled: true,
                path: "cache.db",
                storeFakeIP: input.options.enableFakeIP && input.runningMode != .direct
            )
        )

        return SingBoxConfiguration(
            log: SingBoxLog(level: input.options.logLevel, timestamp: true),
            dns: dns,
            inbounds: inbounds,
            endpoints: compiled.endpoints.isEmpty ? nil : compiled.endpoints,
            outbounds: outbounds,
            route: route,
            experimental: experimental
        )
    }

    public static func buildJSON(input: SingBoxCompileInput, prettyPrinted: Bool = false) throws -> String {
        let config = try build(input: input)
        let encoder = JSONEncoder()
        var formatting: JSONEncoder.OutputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        if prettyPrinted {
            formatting.insert(.prettyPrinted)
        }
        encoder.outputFormatting = formatting

        let data = try encoder.encode(config)
        guard let json = String(data: data, encoding: .utf8) else {
            throw SingBoxConfigError.encodingFailed
        }
        return json
    }

    private static let redactedKeys: Set<String> = [
        "password",
        "uuid",
        "private_key",
        "pre_shared_key",
        "public_key",
        "short_id",
        "username"
    ]

    /// Redacts sensitive credential values recursively before displaying or copying compiled JSON.
    /// Returns `"{}"` if parsing fails so raw input is never leaked.
    public static func redactSecrets(in json: String) -> String {
        guard let data = json.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data, options: []) else {
            return "{}"
        }
        let redacted = redactJSONValue(object)
        guard JSONSerialization.isValidJSONObject(redacted),
              let encoded = try? JSONSerialization.data(withJSONObject: redacted, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]),
              let output = String(data: encoded, encoding: .utf8) else {
            return "{}"
        }
        return output
    }

    private static func redactJSONValue(_ value: Any) -> Any {
        if let dict = value as? [String: Any] {
            var copy: [String: Any] = [:]
            for (key, entry) in dict {
                if redactedKeys.contains(key.lowercased()) {
                    copy[key] = "<redacted>"
                } else {
                    copy[key] = redactJSONValue(entry)
                }
            }
            return copy
        }
        if let array = value as? [Any] {
            return array.map { redactJSONValue($0) }
        }
        return value
    }

    private static func activeCustomRuleSets(from input: SingBoxCompileInput) -> [CustomRuleSet] {
        var seenTags = Set<String>()
        var result: [CustomRuleSet] = []
        for ruleSet in input.customRuleSets {
            guard result.count < CustomRuleSet.maxAllowedCount else { break }
            guard ruleSet.enabled, CustomRuleSet.isValidHTTPSURL(ruleSet.url) else { continue }
            let trimmedTag = ruleSet.tag.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedTag.isEmpty, seenTags.insert(trimmedTag).inserted else { continue }
            result.append(ruleSet)
        }
        return result
    }

    // MARK: - Inbounds

    private static func buildInbounds(input: SingBoxCompileInput) -> [SingBoxInbound] {
        var addresses = [AppConfig.singBoxTunIPv4CIDR]
        if input.ipv6Support {
            addresses.append(AppConfig.singBoxTunIPv6CIDR)
        }

        let validStacks: Set<String> = ["gvisor", "system", "mixed"]
        let rawStack = input.options.tunStack.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let resolvedStack = validStacks.contains(rawStack) ? rawStack : "gvisor"
        let clampedMTU = max(1280, min(9000, input.options.mtu))

        var inbounds: [SingBoxInbound] = [
            SingBoxInbound(
                type: "tun",
                tag: tunInboundTag,
                address: addresses,
                mtu: clampedMTU,
                autoRoute: true,
                strictRoute: input.options.strictRoute,
                stack: resolvedStack,
                listen: nil,
                listenPort: nil
            )
        ]

        if input.options.includeMixedInbound {
            inbounds.append(
                SingBoxInbound(
                    type: "mixed",
                    tag: mixedInboundTag,
                    address: nil,
                    mtu: nil,
                    autoRoute: nil,
                    strictRoute: nil,
                    stack: nil,
                    listen: input.options.allowLAN ? "0.0.0.0" : "127.0.0.1",
                    listenPort: Int(input.options.localProxyPort)
                )
            )
        }

        return inbounds
    }

    // MARK: - DNS (sing-box 1.12+)

    private static func buildDNS(input: SingBoxCompileInput) -> SingBoxDNS {
        let trimmedUpstream = input.upstreamDNS.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let directDNS: SingBoxDNSServer
        if trimmedUpstream == "local" || trimmedUpstream == "system" {
            directDNS = SingBoxDNSServer(
                type: "local",
                tag: directDNSTag,
                server: nil,
                serverPort: nil,
                path: nil,
                detour: nil,
                inet4Range: nil,
                inet6Range: nil
            )
        } else {
            let directServer = resolveDirectDNSIP(options: input.options, upstreamDNS: input.upstreamDNS)
            directDNS = SingBoxDNSServer(
                type: "udp",
                tag: directDNSTag,
                server: directServer,
                serverPort: 53,
                path: nil,
                detour: nil,
                inet4Range: nil,
                inet6Range: nil
            )
        }

        let remoteType: String
        let remotePort: Int
        let remotePath: String?
        switch input.options.remoteDNSType.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "tls":
            remoteType = "tls"
            remotePort = 853
            remotePath = nil
        case "quic":
            remoteType = "quic"
            remotePort = 853
            remotePath = nil
        case "udp":
            remoteType = "udp"
            remotePort = 53
            remotePath = nil
        default:
            remoteType = "https"
            remotePort = 443
            remotePath = "/dns-query"
        }

        let remoteServerHost = nonEmpty(input.options.remoteDNSServer) ?? AppConfig.defaultRemoteDNSServer

        var servers: [SingBoxDNSServer] = [
            directDNS,
            SingBoxDNSServer(
                type: remoteType,
                tag: remoteDNSTag,
                server: remoteServerHost,
                serverPort: remotePort,
                path: remotePath,
                detour: input.runningMode == .direct ? nil : proxyGroupTag,
                inet4Range: nil,
                inet6Range: nil
            )
        ]

        let useFakeIP = input.options.enableFakeIP && input.runningMode != .direct
        if useFakeIP {
            servers.append(
                SingBoxDNSServer(
                    type: "fakeip",
                    tag: fakeIPDNSTag,
                    server: nil,
                    serverPort: nil,
                    path: nil,
                    detour: nil,
                    inet4Range: AppConfig.singBoxFakeIPv4Range,
                    inet6Range: input.ipv6Support ? AppConfig.singBoxFakeIPv6Range : nil
                )
            )
        }

        var dnsRules: [SingBoxDNSRule] = []
        if input.runningMode == .config {
            if input.options.enableBuiltinRuleSets, let regionSiteTag = regionGeositeTag(for: input.options.regionPreset) {
                dnsRules.append(
                    SingBoxDNSRule(
                        queryType: nil,
                        ruleSet: [regionSiteTag],
                        domain: nil,
                        domainSuffix: nil,
                        domainKeyword: nil,
                        server: directDNSTag
                    )
                )
            }

            let directDomains = collectDomainValues(from: input.rules, type: .domain, policy: .direct)
            if !directDomains.isEmpty {
                dnsRules.append(SingBoxDNSRule(queryType: nil, ruleSet: nil, domain: directDomains, domainSuffix: nil, domainKeyword: nil, server: directDNSTag))
            }
            let directSuffixes = collectDomainValues(from: input.rules, type: .domainSuffix, policy: .direct)
            if !directSuffixes.isEmpty {
                dnsRules.append(SingBoxDNSRule(queryType: nil, ruleSet: nil, domain: nil, domainSuffix: directSuffixes, domainKeyword: nil, server: directDNSTag))
            }
            let directKeywords = collectDomainValues(from: input.rules, type: .domainKeyword, policy: .direct)
            if !directKeywords.isEmpty {
                dnsRules.append(SingBoxDNSRule(queryType: nil, ruleSet: nil, domain: nil, domainSuffix: nil, domainKeyword: directKeywords, server: directDNSTag))
            }

            let directCustomRuleSetTags = activeCustomRuleSets(from: input)
                .filter { $0.policy == .direct }
                .map(\.tag)
            if !directCustomRuleSetTags.isEmpty {
                dnsRules.append(SingBoxDNSRule(queryType: nil, ruleSet: directCustomRuleSetTags, domain: nil, domainSuffix: nil, domainKeyword: nil, server: directDNSTag))
            }
        }

        if useFakeIP {
            dnsRules.append(
                SingBoxDNSRule(
                    queryType: ["A", "AAAA"],
                    ruleSet: nil,
                    domain: nil,
                    domainSuffix: nil,
                    domainKeyword: nil,
                    server: fakeIPDNSTag
                )
            )
        }

        let validStrategies: Set<String> = ["prefer_ipv4", "ipv4_only", "prefer_ipv6"]
        let requestedStrategy = input.options.dnsStrategy.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let resolvedStrategy = validStrategies.contains(requestedStrategy)
            ? requestedStrategy
            : (input.ipv6Support ? "prefer_ipv4" : "ipv4_only")

        return SingBoxDNS(
            servers: servers,
            rules: dnsRules,
            final: input.runningMode == .direct ? directDNSTag : remoteDNSTag,
            strategy: resolvedStrategy,
            independentCache: input.options.independentDNSCache
        )
    }

    public static func isIPAddress(_ value: String) -> Bool {
        var addr4 = in_addr()
        var addr6 = in6_addr()
        return inet_pton(AF_INET, value, &addr4) == 1 || inet_pton(AF_INET6, value, &addr6) == 1
    }

    private static func resolveDirectDNSIP(options: SingBoxCompileOptions, upstreamDNS: String) -> String {
        let trimmed = upstreamDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        if Self.isIPAddress(trimmed) {
            return trimmed
        }
        return options.directDNSServer
    }

    // MARK: - Route (sing-box 1.12+ Rule Actions)

    private static func buildRoute(input: SingBoxCompileInput) -> SingBoxRoute {
        var routeRules: [SingBoxRouteRule] = [
            makeActionRule(action: "sniff"),
            makeProtocolActionRule(protocolName: "dns", action: "hijack-dns")
        ]
        if input.options.resolveDestination {
            routeRules.append(makeActionRule(action: "resolve"))
        }

        var ruleSets: [SingBoxRuleSet]? = nil
        var routeFinal = proxyGroupTag

        switch input.runningMode {
        case .direct:
            routeFinal = directOutboundTag
        case .proxy:
            if input.options.bypassLAN {
                routeRules.append(makePrivateDirectRule())
            }
            routeFinal = proxyGroupTag
        case .config:
            if input.options.bypassLAN {
                routeRules.append(makePrivateDirectRule())
            }

            if input.options.enableBuiltinRuleSets {
                let built = builtinRuleSets(region: input.options.regionPreset, includeAds: input.options.blockAds)
                if !built.isEmpty {
                    ruleSets = built
                }
                if input.options.blockAds {
                    routeRules.append(makeRuleSetRule(tags: [geositeAdsTag], policy: .reject))
                }
            } else if input.options.blockAds {
                routeRules.append(makeRouteRule(domainSuffix: fallbackAdSuffixes, policy: .reject))
            }

            let customSets = activeCustomRuleSets(from: input)
            if !customSets.isEmpty {
                var mergedSets = ruleSets ?? []
                for custom in customSets {
                    mergedSets.append(SingBoxRuleSet(
                        tag: custom.tag,
                        type: "remote",
                        format: "binary",
                        url: custom.url.trimmingCharacters(in: .whitespacesAndNewlines),
                        downloadDetour: proxyGroupTag
                    ))
                    routeRules.append(makeRuleSetRule(tags: [custom.tag], policy: custom.policy))
                }
                ruleSets = mergedSets
            }

            let activeRegionGeoIPTag = regionGeoIPTag(for: input.options.regionPreset)
            let activeRegionGeositeTag = regionGeositeTag(for: input.options.regionPreset)

            var sawFinalRule = false
            for rule in input.rules {
                if sawFinalRule { break }

                switch rule.type {
                case .match, .final:
                    switch rule.policy {
                    case .direct:
                        routeFinal = directOutboundTag
                    case .proxy:
                        routeFinal = proxyGroupTag
                    case .reject:
                        routeRules.append(makeActionRule(action: "reject"))
                        routeFinal = directOutboundTag
                    }
                    sawFinalRule = true
                case .domain:
                    let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard !value.isEmpty else { continue }
                    routeRules.append(makeRouteRule(domain: [value], policy: rule.policy))
                case .domainSuffix:
                    let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard !value.isEmpty else { continue }
                    routeRules.append(makeRouteRule(domainSuffix: [value], policy: rule.policy))
                case .domainKeyword:
                    let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard !value.isEmpty else { continue }
                    routeRules.append(makeRouteRule(domainKeyword: [value], policy: rule.policy))
                case .ipCIDR, .ipCIDR6:
                    let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !value.isEmpty else { continue }
                    routeRules.append(makeRouteRule(ipCIDR: [value], policy: rule.policy))
                case .geoIP:
                    if input.options.enableBuiltinRuleSets,
                       let geoTag = activeRegionGeoIPTag,
                       rule.value.uppercased() == input.options.regionPreset.rawValue.uppercased() {
                        routeRules.append(makeRuleSetRule(tags: [geoTag], policy: rule.policy))
                    }
                case .userAgent:
                    // sing-box route rules do not match HTTP User-Agent directly.
                    continue
                }
            }

            if input.options.enableBuiltinRuleSets {
                var regionTags: [String] = []
                if let site = activeRegionGeositeTag { regionTags.append(site) }
                if let ip = activeRegionGeoIPTag { regionTags.append(ip) }
                if !regionTags.isEmpty {
                    routeRules.append(makeRuleSetRule(tags: regionTags, policy: .direct))
                }
            }
        }

        return SingBoxRoute(
            defaultDomainResolver: directDNSTag,
            autoDetectInterface: true,
            ruleSet: ruleSets,
            rules: routeRules,
            final: routeFinal
        )
    }

    private static func regionGeositeTag(for region: RegionPreset) -> String? {
        switch region {
        case .cn: return geositeCNTag
        case .ir: return geositeIRTag
        case .ru: return geositeRUTag
        case .other: return nil
        }
    }

    private static func regionGeoIPTag(for region: RegionPreset) -> String? {
        switch region {
        case .cn: return geoipCNTag
        case .ir: return geoipIRTag
        case .ru: return geoipRUTag
        case .other: return nil
        }
    }

    private static func builtinRuleSets(region: RegionPreset, includeAds: Bool) -> [SingBoxRuleSet] {
        var sets: [SingBoxRuleSet] = []
        if includeAds {
            sets.append(SingBoxRuleSet(
                tag: geositeAdsTag,
                type: "remote",
                format: "binary",
                url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
                downloadDetour: proxyGroupTag
            ))
        }
        switch region {
        case .cn:
            sets.append(SingBoxRuleSet(
                tag: geositeCNTag,
                type: "remote",
                format: "binary",
                url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
                downloadDetour: proxyGroupTag
            ))
            sets.append(SingBoxRuleSet(
                tag: geoipCNTag,
                type: "remote",
                format: "binary",
                url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
                downloadDetour: proxyGroupTag
            ))
        case .ir:
            sets.append(SingBoxRuleSet(
                tag: geositeIRTag,
                type: "remote",
                format: "binary",
                url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-ir.srs",
                downloadDetour: proxyGroupTag
            ))
            sets.append(SingBoxRuleSet(
                tag: geoipIRTag,
                type: "remote",
                format: "binary",
                url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ir.srs",
                downloadDetour: proxyGroupTag
            ))
        case .ru:
            sets.append(SingBoxRuleSet(
                tag: geositeRUTag,
                type: "remote",
                format: "binary",
                url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs",
                downloadDetour: proxyGroupTag
            ))
            sets.append(SingBoxRuleSet(
                tag: geoipRUTag,
                type: "remote",
                format: "binary",
                url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs",
                downloadDetour: proxyGroupTag
            ))
        case .other:
            break
        }
        return sets
    }

    private static func makeActionRule(action: String) -> SingBoxRouteRule {
        SingBoxRouteRule(
            action: action,
            protocol: nil,
            ipIsPrivate: nil,
            domain: nil,
            domainSuffix: nil,
            domainKeyword: nil,
            ipCIDR: nil,
            ruleSet: nil,
            outbound: nil
        )
    }

    private static func makeProtocolActionRule(protocolName: String, action: String) -> SingBoxRouteRule {
        SingBoxRouteRule(
            action: action,
            protocol: protocolName,
            ipIsPrivate: nil,
            domain: nil,
            domainSuffix: nil,
            domainKeyword: nil,
            ipCIDR: nil,
            ruleSet: nil,
            outbound: nil
        )
    }

    private static func makePrivateDirectRule() -> SingBoxRouteRule {
        SingBoxRouteRule(
            action: nil,
            protocol: nil,
            ipIsPrivate: true,
            domain: nil,
            domainSuffix: nil,
            domainKeyword: nil,
            ipCIDR: nil,
            ruleSet: nil,
            outbound: directOutboundTag
        )
    }

    private static func makeRuleSetRule(tags: [String], policy: RulePolicy) -> SingBoxRouteRule {
        let isReject = policy == .reject
        return SingBoxRouteRule(
            action: isReject ? "reject" : nil,
            protocol: nil,
            ipIsPrivate: nil,
            domain: nil,
            domainSuffix: nil,
            domainKeyword: nil,
            ipCIDR: nil,
            ruleSet: tags,
            outbound: isReject ? nil : outboundTag(for: policy)
        )
    }

    private static func makeRouteRule(
        domain: [String]? = nil,
        domainSuffix: [String]? = nil,
        domainKeyword: [String]? = nil,
        ipCIDR: [String]? = nil,
        policy: RulePolicy
    ) -> SingBoxRouteRule {
        let isReject = policy == .reject
        return SingBoxRouteRule(
            action: isReject ? "reject" : nil,
            protocol: nil,
            ipIsPrivate: nil,
            domain: domain,
            domainSuffix: domainSuffix,
            domainKeyword: domainKeyword,
            ipCIDR: ipCIDR,
            ruleSet: nil,
            outbound: isReject ? nil : outboundTag(for: policy)
        )
    }

    private static func outboundTag(for policy: RulePolicy) -> String {
        switch policy {
        case .direct: return directOutboundTag
        case .proxy: return proxyGroupTag
        case .reject: return directOutboundTag
        }
    }

    private static func collectDomainValues(from rules: [Rule], type: RuleType, policy: RulePolicy) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for rule in rules where rule.type == type && rule.policy == policy {
            let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !value.isEmpty && seen.insert(value).inserted {
                result.append(value)
            }
        }
        return result
    }
}
