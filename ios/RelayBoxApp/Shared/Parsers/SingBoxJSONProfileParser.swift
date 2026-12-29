import Foundation

extension ProfileImportParser {

    // MARK: - sing-box JSON

    static func parseSingBoxJSON(_ jsonString: String) -> ProfileImportResult? {
        guard let data = jsonString.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              root["outbounds"] != nil || root["endpoints"] != nil || root["route"] != nil else {
            return nil
        }

        var servers: [ProxyServer] = []
        if let endpoints = root["endpoints"] as? [[String: Any]] {
            for endpoint in endpoints {
                guard servers.count < maxServers else { break }
                if let server = parseSingBoxEndpoint(endpoint),
                   (try? SingBoxConfigValidator.validate(server: server)) != nil {
                    servers.append(server)
                }
            }
        }
        if let outbounds = root["outbounds"] as? [[String: Any]] {
            for outbound in outbounds {
                guard servers.count < maxServers else { break }
                if let server = parseSingBoxOutbound(outbound),
                   (try? SingBoxConfigValidator.validate(server: server)) != nil {
                    servers.append(server)
                }
            }
        }

        var rules: [Rule] = []
        var ruleSetPolicies: [String: RulePolicy] = [:]
        if let route = root["route"] as? [String: Any],
           let routeRules = route["rules"] as? [[String: Any]] {
            for ruleObj in routeRules {
                let policy = parseRouteRulePolicy(ruleObj)
                if let policy, let rsTags = stringArray(ruleObj["rule_set"]) {
                    for tag in rsTags where ruleSetPolicies[tag] == nil {
                        ruleSetPolicies[tag] = policy
                    }
                }
                guard rules.count < maxRules else { continue }
                let parsed = parseSingBoxRouteRule(ruleObj)
                for rule in parsed {
                    guard rules.count < maxRules else { break }
                    rules.append(rule)
                }
            }
        }

        var customRuleSets: [CustomRuleSet] = []
        if let route = root["route"] as? [String: Any],
           let rawRuleSets = route["rule_set"] as? [[String: Any]] {
            var seenTags = Set<String>()
            for entry in rawRuleSets {
                guard customRuleSets.count < CustomRuleSet.maxAllowedCount else { break }
                guard let tag = nonEmpty(stringValue(entry["tag"])),
                      let url = nonEmpty(stringValue(entry["url"])),
                      CustomRuleSet.isValidHTTPSURL(url),
                      seenTags.insert(tag).inserted else {
                    continue
                }
                let type = stringValue(entry["type"])?.lowercased() ?? "remote"
                let format = stringValue(entry["format"])?.lowercased() ?? "binary"
                guard type == "remote", format == "binary" else { continue }
                let policy = ruleSetPolicies[tag] ?? .proxy
                customRuleSets.append(CustomRuleSet(name: tag, tag: tag, url: url, policy: policy, enabled: true))
            }
        }

        return ProfileImportResult(format: .singBoxJSON, servers: servers, rules: rules, customRuleSets: customRuleSets)
    }

    private static func parseSingBoxEndpoint(_ dict: [String: Any]) -> ProxyServer? {
        guard stringValue(dict["type"])?.lowercased() == "wireguard",
              let privateKey = nonEmpty(stringValue(dict["private_key"])),
              let addresses = stringArray(dict["address"]),
              let peers = dict["peers"] as? [[String: Any]],
              let peer = peers.first,
              let host = nonEmpty(stringValue(peer["address"])),
              let portInt = intValue(peer["port"]),
              let port = UInt16(exactly: portInt),
              let peerPublicKey = nonEmpty(stringValue(peer["public_key"])) else {
            return nil
        }

        let name = nonEmpty(stringValue(dict["tag"])) ?? "WireGuard-\(host)"
        var server = ProxyServer(name: name, type: .wireguard, host: host, port: port)
        server.wgPrivateKey = privateKey
        server.wgPeerPublicKey = peerPublicKey
        server.wgPreSharedKey = nonEmpty(stringValue(peer["pre_shared_key"]))
        server.wgLocalAddress = addresses
        server.wgMTU = intValue(dict["mtu"])
        if let reserved = intArray(peer["reserved"]), reserved.count == 3 {
            server.wgReserved = reserved
        }
        return server
    }

    private static func parseSingBoxOutbound(_ dict: [String: Any]) -> ProxyServer? {
        guard let rawType = stringValue(dict["type"])?.lowercased() else { return nil }
        let skipTypes: Set<String> = ["selector", "urltest", "direct", "block", "dns"]
        guard !skipTypes.contains(rawType) else { return nil }

        let tlsDict = dict["tls"] as? [String: Any]
        let tlsEnabled = boolValue(tlsDict?["enabled"]) ?? false

        let proxyType: ProxyType
        switch rawType {
        case "shadowsocks": proxyType = .shadowsocks
        case "vless": proxyType = .vless
        case "vmess": proxyType = .vmess
        case "trojan": proxyType = .trojan
        case "hysteria2": proxyType = .hysteria2
        case "anytls": proxyType = .anytls
        case "tuic": proxyType = .tuic
        case "socks": proxyType = .socks5
        case "http": proxyType = tlsEnabled ? .https : .http
        default: return nil
        }

        guard let host = nonEmpty(stringValue(dict["server"])) else {
            return nil
        }

        var normalizedServerPorts: [String]?
        var hopInterval: String?
        let port: UInt16
        if proxyType == .hysteria2,
           let rawPorts = stringArray(dict["server_ports"]),
           !rawPorts.isEmpty,
           let parsedPorts = ProxyServer.normalizePortRanges(rawPorts) {
            normalizedServerPorts = parsedPorts.ranges
            hopInterval = ProxyServer.normalizeHopInterval(stringValue(dict["hop_interval"]))
            if let portInt = intValue(dict["server_port"]), let explicitPort = UInt16(exactly: portInt), explicitPort > 0 {
                port = explicitPort
            } else {
                port = parsedPorts.firstPort
            }
        } else {
            guard let portInt = intValue(dict["server_port"]),
                  let parsedPort = UInt16(exactly: portInt),
                  parsedPort > 0 else {
                return nil
            }
            port = parsedPort
        }

        let name = nonEmpty(stringValue(dict["tag"])) ?? "\(proxyType.rawValue)-\(host)"
        var server = ProxyServer(name: name, type: proxyType, host: host, port: port)
        server.serverPorts = normalizedServerPorts
        server.hopInterval = hopInterval
        if proxyType == .anytls {
            server.enableTLS = true
            server.anytlsIdleSessionCheckInterval = nonEmpty(stringValue(dict["idle_session_check_interval"]))
            server.anytlsIdleSessionTimeout = nonEmpty(stringValue(dict["idle_session_timeout"]))
            server.anytlsMinIdleSession = intValue(dict["min_idle_session"])
        }

        server.method = nonEmpty(stringValue(dict["method"]))
        server.password = nonEmpty(stringValue(dict["password"]))
        server.userName = nonEmpty(stringValue(dict["username"]))
        server.uuid = nonEmpty(stringValue(dict["uuid"]))
        server.flow = nonEmpty(stringValue(dict["flow"]))
        server.security = nonEmpty(stringValue(dict["security"]))
        server.alterId = intValue(dict["alter_id"])
        server.plugin = nonEmpty(stringValue(dict["plugin"]))
        server.pluginOpts = nonEmpty(stringValue(dict["plugin_opts"]))
        server.upMbps = intValue(dict["up_mbps"])
        server.downMbps = intValue(dict["down_mbps"])

        if let obfsDict = dict["obfs"] as? [String: Any] {
            server.obfsType = nonEmpty(stringValue(obfsDict["type"]))?.lowercased()
            server.obfsPassword = nonEmpty(stringValue(obfsDict["password"]))
        }

        if let tlsDict {
            server.enableTLS = tlsEnabled || proxyType == .anytls || proxyType == .hysteria2 || proxyType == .tuic || proxyType == .trojan
            server.serverName = nonEmpty(stringValue(tlsDict["server_name"]))
            server.allowInsecure = boolValue(tlsDict["insecure"]) ?? false
            server.alpn = stringArray(tlsDict["alpn"])

            if let utlsDict = tlsDict["utls"] as? [String: Any],
               boolValue(utlsDict["enabled"]) ?? false {
                server.tlsFingerprint = nonEmpty(stringValue(utlsDict["fingerprint"]))
            }
            if let realityDict = tlsDict["reality"] as? [String: Any],
               boolValue(realityDict["enabled"]) ?? false {
                server.realityPublicKey = nonEmpty(stringValue(realityDict["public_key"]))
                server.realityShortId = nonEmpty(stringValue(realityDict["short_id"]))
                server.enableTLS = true
            }
            server.tlsFragment = boolValue(tlsDict["fragment"]) ?? false
            server.tlsRecordFragment = boolValue(tlsDict["record_fragment"]) ?? false
        }

        if let muxDict = dict["multiplex"] as? [String: Any],
           boolValue(muxDict["enabled"]) ?? false {
            server.enableMultiplex = true
            server.multiplexProtocol = nonEmpty(stringValue(muxDict["protocol"]))?.lowercased()
            server.multiplexPadding = boolValue(muxDict["padding"]) ?? false
        }

        if let transport = dict["transport"] as? [String: Any],
           let transportType = nonEmpty(stringValue(transport["type"]))?.lowercased() {
            server.transportType = normalizeTransportType(transportType)
            if server.transportType == "grpc" {
                server.grpcServiceName = nonEmpty(stringValue(transport["service_name"]))
            } else {
                server.transportPath = nonEmpty(stringValue(transport["path"]))
                if let headers = transport["headers"] as? [String: Any] {
                    server.transportHost = headerValue(headers, named: "host")
                }
                if server.transportHost == nil {
                    server.transportHost = stringArray(transport["host"])?.first
                }
            }
        }

        return server
    }

    private static func parseRouteRulePolicy(_ dict: [String: Any]) -> RulePolicy? {
        let action = stringValue(dict["action"])?.lowercased()
        if action == "reject" {
            return .reject
        }
        if let outbound = nonEmpty(stringValue(dict["outbound"])) {
            return outbound.lowercased() == SingBoxConfigBuilder.directOutboundTag ? .direct : .proxy
        }
        return nil
    }

    private static func parseSingBoxRouteRule(_ dict: [String: Any]) -> [Rule] {
        guard let policy = parseRouteRulePolicy(dict) else {
            // Skip action-only rules like sniff or hijack-dns
            return []
        }

        var result: [Rule] = []
        if let domains = stringArray(dict["domain"]) {
            result.append(contentsOf: domains.map { Rule(type: .domain, value: $0, policy: policy) })
        }
        if let suffixes = stringArray(dict["domain_suffix"]) {
            result.append(contentsOf: suffixes.map { Rule(type: .domainSuffix, value: $0, policy: policy) })
        }
        if let keywords = stringArray(dict["domain_keyword"]) {
            result.append(contentsOf: keywords.map { Rule(type: .domainKeyword, value: $0, policy: policy) })
        }
        if let cidrs = stringArray(dict["ip_cidr"]) {
            for cidr in cidrs {
                let type: RuleType = cidr.contains(":") ? .ipCIDR6 : .ipCIDR
                result.append(Rule(type: type, value: cidr, policy: policy))
            }
        }
        return result
    }
}
