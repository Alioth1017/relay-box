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

    public static func extractDefaultProxySelection(from configJSON: String) -> (groupTag: String, defaultTag: String)? {
        guard let data = configJSON.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let outbounds = root["outbounds"] as? [[String: Any]] else {
            return nil
        }
        for outbound in outbounds {
            guard (outbound["type"] as? String) == "selector",
                  let tag = outbound["tag"] as? String,
                  tag == proxyGroupTag,
                  let defaultTag = outbound["default"] as? String,
                  !defaultTag.isEmpty,
                  let members = outbound["outbounds"] as? [String],
                  members.contains(defaultTag) else {
                continue
            }
            return (tag, defaultTag)
        }
        return nil
    }

    private static let geositeAdsTag = "geosite-category-ads-all"
    private static let geositeNonCNTag = "geosite-geolocation-not-cn"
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
        let autoTags = compiled.autoTags

        var outbounds: [SingBoxOutbound] = []
        var selectorMembers: [String] = []
        var defaultSelectorTag = selectedTag

        if let warpTag = compiled.selectableWARPTag {
            selectorMembers.append(warpTag)
            defaultSelectorTag = warpTag
        }
        if autoTags.count >= 2 {
            selectorMembers.append(autoGroupTag)
            if compiled.selectableWARPTag == nil && input.options.preferAutoOutbound {
                defaultSelectorTag = autoGroupTag
            }
        } else if autoTags.count == 1,
                  compiled.selectableWARPTag == nil && input.options.preferAutoOutbound {
            defaultSelectorTag = autoTags[0]
        }
        selectorMembers.append(contentsOf: nodeTags)

        outbounds.append(makeSelectorOutbound(members: selectorMembers, defaultTag: defaultSelectorTag))
        if autoTags.count >= 2 {
            outbounds.append(makeURLTestOutbound(members: autoTags, url: input.options.urlTestURL))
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
            let normalizedURL = CustomRuleSet.normalizedURL(ruleSet.url)
            guard ruleSet.enabled, CustomRuleSet.isValidHTTPSURL(normalizedURL) else { continue }
            if input.options.blockAds && input.options.enableBuiltinRuleSets && ruleSet.policy == .reject {
                let lowerURL = normalizedURL.lowercased()
                if lowerURL.hasSuffix("/geosite-category-ads-all.srs") || lowerURL.hasSuffix("/category-ads-all.srs") {
                    continue
                }
            }
            let trimmedTag = ruleSet.tag.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedTag.isEmpty, seenTags.insert(trimmedTag).inserted else { continue }
            var normalizedRuleSet = ruleSet
            normalizedRuleSet.url = normalizedURL
            result.append(normalizedRuleSet)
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
            // Emit user domain rules BEFORE geosite-cn so user PROXY/REJECT rules never leak to domestic DNS.
            var sawDNSFinal = false
            for rule in input.rules {
                if sawDNSFinal { break }
                switch rule.type {
                case .match, .final:
                    sawDNSFinal = true
                case .domain, .domainSuffix, .domainKeyword:
                    let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard !value.isEmpty else { continue }
                    let dom = rule.type == .domain ? [value] : nil
                    let suf = rule.type == .domainSuffix ? [value] : nil
                    let kw = rule.type == .domainKeyword ? [value] : nil
                    switch rule.policy {
                    case .reject:
                        dnsRules.append(SingBoxDNSRule(queryType: nil, ruleSet: nil, domain: dom, domainSuffix: suf, domainKeyword: kw, server: nil, action: "reject"))
                    case .direct:
                        dnsRules.append(SingBoxDNSRule(queryType: nil, ruleSet: nil, domain: dom, domainSuffix: suf, domainKeyword: kw, server: directDNSTag))
                    case .proxy:
                        if useFakeIP {
                            dnsRules.append(SingBoxDNSRule(queryType: ["A", "AAAA"], ruleSet: nil, domain: dom, domainSuffix: suf, domainKeyword: kw, server: fakeIPDNSTag))
                        }
                        dnsRules.append(SingBoxDNSRule(queryType: nil, ruleSet: nil, domain: dom, domainSuffix: suf, domainKeyword: kw, server: remoteDNSTag))
                    }
                default:
                    continue
                }
            }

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

            var mergedRuleSets: [SingBoxRuleSet] = []
            var seenRuleSetTags = Set<String>()
            func appendRuleSetIfNeeded(_ ruleSet: SingBoxRuleSet) {
                guard seenRuleSetTags.insert(ruleSet.tag).inserted else { return }
                mergedRuleSets.append(ruleSet)
            }

            // Split user rules at the first IP/GeoIP rule so leading user domain rules override
            // built-in ad-block/customSets without triggering premature DNS resolution for IP rules.
            enum PendingPredicateBatch {
                case domain(policy: RulePolicy, domains: [String], suffixes: [String], keywords: [String])
                case ipCIDR(policy: RulePolicy, cidrs: [String])
                case ruleSet(policy: RulePolicy, tags: [String])
            }
            var leadingUserDomainRules: [SingBoxRouteRule] = []
            var remainingUserRules: [SingBoxRouteRule] = []
            var seenIPOrGeoIPRule = false
            var pendingBatch: PendingPredicateBatch? = nil
            func appendUserRule(_ rule: SingBoxRouteRule) {
                if seenIPOrGeoIPRule {
                    remainingUserRules.append(rule)
                } else {
                    leadingUserDomainRules.append(rule)
                }
            }
            func flushPendingBatch() {
                guard let batch = pendingBatch else { return }
                pendingBatch = nil
                switch batch {
                case .domain(let policy, let domains, let suffixes, let keywords):
                    appendUserRule(makeRouteRule(
                        domain: domains.isEmpty ? nil : domains,
                        domainSuffix: suffixes.isEmpty ? nil : suffixes,
                        domainKeyword: keywords.isEmpty ? nil : keywords,
                        policy: policy
                    ))
                case .ipCIDR(let policy, let cidrs):
                    appendUserRule(makeRouteRule(ipCIDR: cidrs, policy: policy))
                case .ruleSet(let policy, let tags):
                    appendUserRule(makeRuleSetRule(tags: tags, policy: policy))
                }
            }

            var sawFinalRule = false
            var pendingFinalReject = false
            for rule in input.rules {
                if sawFinalRule { break }

                switch rule.type {
                case .match, .final:
                    flushPendingBatch()
                    switch rule.policy {
                    case .direct:
                        routeFinal = directOutboundTag
                    case .proxy:
                        routeFinal = proxyGroupTag
                    case .reject:
                        pendingFinalReject = true
                        routeFinal = directOutboundTag
                    }
                    sawFinalRule = true
                case .domain:
                    let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard !value.isEmpty else { continue }
                    if case .domain(let p, var d, let s, let k) = pendingBatch, p == rule.policy {
                        d.append(value)
                        pendingBatch = .domain(policy: p, domains: d, suffixes: s, keywords: k)
                    } else {
                        flushPendingBatch()
                        pendingBatch = .domain(policy: rule.policy, domains: [value], suffixes: [], keywords: [])
                    }
                case .domainSuffix:
                    let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard !value.isEmpty else { continue }
                    if case .domain(let p, let d, var s, let k) = pendingBatch, p == rule.policy {
                        s.append(value)
                        pendingBatch = .domain(policy: p, domains: d, suffixes: s, keywords: k)
                    } else {
                        flushPendingBatch()
                        pendingBatch = .domain(policy: rule.policy, domains: [], suffixes: [value], keywords: [])
                    }
                case .domainKeyword:
                    let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard !value.isEmpty else { continue }
                    if case .domain(let p, let d, let s, var k) = pendingBatch, p == rule.policy {
                        k.append(value)
                        pendingBatch = .domain(policy: p, domains: d, suffixes: s, keywords: k)
                    } else {
                        flushPendingBatch()
                        pendingBatch = .domain(policy: rule.policy, domains: [], suffixes: [], keywords: [value])
                    }
                case .ipCIDR, .ipCIDR6:
                    let value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !value.isEmpty else { continue }
                    if !seenIPOrGeoIPRule {
                        flushPendingBatch()
                        seenIPOrGeoIPRule = true
                    }
                    if case .ipCIDR(let p, var cidrs) = pendingBatch, p == rule.policy {
                        cidrs.append(value)
                        pendingBatch = .ipCIDR(policy: p, cidrs: cidrs)
                    } else {
                        flushPendingBatch()
                        pendingBatch = .ipCIDR(policy: rule.policy, cidrs: [value])
                    }
                case .geoIP:
                    guard input.options.enableBuiltinRuleSets else { continue }
                    let cc = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard Self.isValidISO2CountryCode(cc) else { continue }
                    if !seenIPOrGeoIPRule {
                        flushPendingBatch()
                        seenIPOrGeoIPRule = true
                    }
                    let geoTag = "geoip-\(cc)"
                    appendRuleSetIfNeeded(makeBuiltinOrDynamicRuleSet(
                        tag: geoTag,
                        remoteURL: input.options.ruleSetSource.geoipURL(code: cc),
                        options: input.options
                    ))
                    if case .ruleSet(let p, var tags) = pendingBatch, p == rule.policy {
                        if !tags.contains(geoTag) { tags.append(geoTag) }
                        pendingBatch = .ruleSet(policy: p, tags: tags)
                    } else {
                        flushPendingBatch()
                        pendingBatch = .ruleSet(policy: rule.policy, tags: [geoTag])
                    }
                case .userAgent:
                    // sing-box route rules do not match HTTP User-Agent directly.
                    continue
                }
            }
            flushPendingBatch()
            routeRules.append(contentsOf: leadingUserDomainRules)

            if input.options.enableBuiltinRuleSets {
                let built = builtinRuleSets(
                    region: input.options.regionPreset,
                    includeAds: input.options.blockAds,
                    options: input.options
                )
                for rs in built {
                    appendRuleSetIfNeeded(rs)
                }
                if input.options.blockAds {
                    routeRules.append(makeRuleSetRule(tags: [geositeAdsTag], policy: .reject))
                }
            } else if input.options.blockAds {
                routeRules.append(makeRouteRule(domainSuffix: fallbackAdSuffixes, policy: .reject))
            }

            let customSets = activeCustomRuleSets(from: input)
            if !customSets.isEmpty {
                for custom in customSets {
                    appendRuleSetIfNeeded(.remote(
                        tag: custom.tag,
                        url: custom.url.trimmingCharacters(in: .whitespacesAndNewlines),
                        downloadDetour: proxyGroupTag
                    ))
                    routeRules.append(makeRuleSetRule(tags: [custom.tag], policy: custom.policy))
                }
            }

            routeRules.append(contentsOf: remainingUserRules)

            let activeRegionGeoIPTag = regionGeoIPTag(for: input.options.regionPreset)
            let activeRegionGeositeTag = regionGeositeTag(for: input.options.regionPreset)

            if input.options.enableBuiltinRuleSets {
                if input.options.regionPreset == .cn {
                    routeRules.append(makeRuleSetRule(tags: [geositeNonCNTag], policy: .proxy))
                }
                var regionTags: [String] = []
                if let site = activeRegionGeositeTag { regionTags.append(site) }
                if let ip = activeRegionGeoIPTag { regionTags.append(ip) }
                if !regionTags.isEmpty {
                    routeRules.append(makeRuleSetRule(tags: regionTags, policy: .direct))
                }
            }

            if pendingFinalReject {
                routeRules.append(makeActionRule(action: "reject"))
            }

            if !mergedRuleSets.isEmpty {
                ruleSets = mergedRuleSets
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

    private static func isValidISO2CountryCode(_ code: String) -> Bool {
        code.count == 2 && code.unicodeScalars.allSatisfy { $0.isASCII && $0.value >= 97 && $0.value <= 122 }
    }

    private static func makeBuiltinOrDynamicRuleSet(
        tag: String,
        remoteURL: String,
        options: SingBoxCompileOptions
    ) -> SingBoxRuleSet {
        if let localPath = GeoAssetManager.localSRSPathIfAvailable(tag: tag, directoryPath: options.localGeoAssetsDir) {
            return .local(tag: tag, path: localPath)
        }
        return .remote(tag: tag, url: remoteURL, downloadDetour: proxyGroupTag)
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

    private static func builtinRuleSets(
        region: RegionPreset,
        includeAds: Bool,
        options: SingBoxCompileOptions
    ) -> [SingBoxRuleSet] {
        let source = options.ruleSetSource
        var sets: [SingBoxRuleSet] = []
        if includeAds {
            sets.append(makeBuiltinOrDynamicRuleSet(
                tag: geositeAdsTag,
                remoteURL: source.geositeURL(name: "category-ads-all"),
                options: options
            ))
        }
        switch region {
        case .cn:
            sets.append(makeBuiltinOrDynamicRuleSet(
                tag: geositeNonCNTag,
                remoteURL: source.geositeURL(name: "geolocation-!cn"),
                options: options
            ))
            sets.append(makeBuiltinOrDynamicRuleSet(
                tag: geositeCNTag,
                remoteURL: source.geositeURL(name: "cn"),
                options: options
            ))
            sets.append(makeBuiltinOrDynamicRuleSet(
                tag: geoipCNTag,
                remoteURL: source.geoipURL(code: "cn"),
                options: options
            ))
        case .ir:
            sets.append(makeBuiltinOrDynamicRuleSet(
                tag: geositeIRTag,
                remoteURL: source.geositeURL(name: "ir"),
                options: options
            ))
            sets.append(makeBuiltinOrDynamicRuleSet(
                tag: geoipIRTag,
                remoteURL: source.geoipURL(code: "ir"),
                options: options
            ))
        case .ru:
            sets.append(makeBuiltinOrDynamicRuleSet(
                tag: geositeRUTag,
                remoteURL: source.geositeURL(name: "category-ru"),
                options: options
            ))
            sets.append(makeBuiltinOrDynamicRuleSet(
                tag: geoipRUTag,
                remoteURL: source.geoipURL(code: "ru"),
                options: options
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
}
