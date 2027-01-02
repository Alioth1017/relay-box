#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation
import Libbox

struct Phase7Tests {
    private func makeSSServer() -> ProxyServer {
        var server = ProxyServer(name: "SS-Secret", type: .shadowsocks, host: "198.51.100.1", port: 8388)
        server.method = "aes-256-gcm"
        server.password = "super-secret-ss-password"
        return server
    }

    @Test func customRuleSetValidatesHTTPSOnly() {
        #expect(CustomRuleSet.isValidHTTPSURL("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs"))
        #expect(!CustomRuleSet.isValidHTTPSURL("http://example.com/ruleset.srs"))
        #expect(!CustomRuleSet.isValidHTTPSURL("file:///etc/passwd"))
        #expect(!CustomRuleSet.isValidHTTPSURL(""))
        #expect(!CustomRuleSet.isValidHTTPSURL("https://"))
    }

    @Test func customRuleSetsCompileAndPassLibboxCheck() throws {
        let openai = CustomRuleSet(
            name: "OpenAI",
            url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs",
            policy: .proxy,
            enabled: true
        )
        let appleCN = CustomRuleSet(
            name: "Apple CN",
            url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple@cn.srs",
            policy: .direct,
            enabled: true
        )
        let disabledSet = CustomRuleSet(
            name: "Disabled",
            url: "https://example.com/disabled.srs",
            policy: .reject,
            enabled: false
        )
        let insecureHTTP = CustomRuleSet(
            name: "HTTP-Rejected",
            url: "http://example.com/insecure.srs",
            policy: .reject,
            enabled: true
        )

        let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: makeSSServer(),
            runningMode: .config,
            rules: [],
            customRuleSets: [openai, appleCN, disabledSet, insecureHTTP],
            udpForwarding: true,
            ipv6Support: false
        ))

        let root = try #require(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        let route = try #require(root["route"] as? [String: Any])
        let ruleSets = try #require(route["rule_set"] as? [[String: Any]])
        let tags = Set(ruleSets.compactMap { $0["tag"] as? String })
        #expect(tags.contains(openai.tag))
        #expect(tags.contains(appleCN.tag))
        #expect(!tags.contains(disabledSet.tag))
        #expect(!tags.contains(insecureHTTP.tag))

        // Direct custom rule-set must also generate a direct DNS rule.
        let dns = try #require(root["dns"] as? [String: Any])
        let dnsRules = try #require(dns["rules"] as? [[String: Any]])
        let hasDirectCustomDNS = dnsRules.contains { rule in
            (rule["rule_set"] as? [String])?.contains(appleCN.tag) == true && rule["server"] as? String == "dns-direct"
        }
        #expect(hasDirectCustomDNS)

        var error: NSError?
        #expect(LibboxCheckConfig(json, &error), "LibboxCheckConfig failed: \(error?.localizedDescription ?? "unknown")")
    }

    @Test func legacyBrokenSagerNetAppleCNURLIsNormalizedDuringBuild() throws {
        let legacyAppleCN = CustomRuleSet(
            name: "Apple CN",
            url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple-cn.srs",
            policy: .direct,
            enabled: true
        )

        let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: makeSSServer(),
            runningMode: .config,
            rules: [],
            customRuleSets: [legacyAppleCN],
            udpForwarding: true,
            ipv6Support: false
        ))

        let root = try #require(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        let route = try #require(root["route"] as? [String: Any])
        let ruleSets = try #require(route["rule_set"] as? [[String: Any]])
        let compiled = try #require(ruleSets.first { $0["tag"] as? String == legacyAppleCN.tag })
        #expect(
            compiled["url"] as? String
                == "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple@cn.srs"
        )
        #expect(!json.contains("geosite-apple-cn.srs"))

        var error: NSError?
        #expect(LibboxCheckConfig(json, &error), "LibboxCheckConfig failed: \(error?.localizedDescription ?? "unknown")")
    }

    @Test func redactSecretsMasksAllSensitiveKeysRecursively() throws {
        var wg = ProxyServer(name: "WG", type: .wireguard, host: "198.51.100.10", port: 51820)
        wg.wgPrivateKey = "private-wg-key-value"
        wg.wgPeerPublicKey = "peer-wg-public-key"
        wg.wgPreSharedKey = "psk-secret-value"
        wg.wgLocalAddress = ["172.16.0.2/32"]

        var vless = ProxyServer(name: "VLESS", type: .vless, host: "example.com", port: 443)
        vless.uuid = "11111111-2222-4333-8444-555555555555"
        vless.realityPublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        vless.realityShortId = "01234567"

        let ss = makeSSServer()
        let rawJSON = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: ss,
            candidateServers: [ss, wg, vless],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false
        ))

        let redacted = SingBoxConfigBuilder.redactSecrets(in: rawJSON)
        #expect(!redacted.contains("super-secret-ss-password"))
        #expect(!redacted.contains("private-wg-key-value"))
        #expect(!redacted.contains("peer-wg-public-key"))
        #expect(!redacted.contains("psk-secret-value"))
        #expect(!redacted.contains("11111111-2222-4333-8444-555555555555"))
        #expect(!redacted.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
        #expect(!redacted.contains("01234567"))
        #expect(redacted.contains("<redacted>"))

        // Redacted output remains valid JSON.
        let parsed = try JSONSerialization.jsonObject(with: Data(redacted.utf8))
        #expect(parsed is [String: Any])

        // Invalid JSON never leaks raw input.
        #expect(SingBoxConfigBuilder.redactSecrets(in: "secret-raw-text") == "{}")
    }

    @Test func formatCapacityMbpsAndFilterConnectionsWork() {
        #expect(TunnelCommandService.formatCapacityMbps(85_400_000) == "85.4 Mbps")
        #expect(TunnelCommandService.formatCapacityMbps(-100) == "0.0 Mbps")

        let node = makeSSServer()
        let active = TunnelConnectionItem(
            id: "1",
            inbound: "tun-in",
            network: "tcp",
            source: "172.19.0.1:50000",
            destination: "1.1.1.1:443",
            domain: "api.openai.com",
            displayDestination: "api.openai.com:443",
            protocolName: "tls",
            createdAt: Date(),
            closedAt: nil,
            uplink: 0,
            downlink: 0,
            uplinkTotal: 100,
            downlinkTotal: 200,
            rule: "domain_suffix=openai.com",
            outbound: SingBoxConfigBuilder.outboundTag(for: node.id),
            outboundType: "shadowsocks",
            chain: []
        )
        let closed = TunnelConnectionItem(
            id: "2",
            inbound: "tun-in",
            network: "udp",
            source: "172.19.0.1:50001",
            destination: "8.8.8.8:53",
            domain: "example.org",
            displayDestination: "example.org:53",
            protocolName: "dns",
            createdAt: Date(),
            closedAt: Date(),
            uplink: 0,
            downlink: 0,
            uplinkTotal: 50,
            downlinkTotal: 50,
            rule: "direct",
            outbound: "direct",
            outboundType: "direct",
            chain: []
        )

        #expect(TunnelCommandService.filterConnections([active, closed], activeOnly: true, query: "", proxies: [node]).count == 1)
        #expect(TunnelCommandService.filterConnections([active, closed], activeOnly: false, query: "SS-Secret", proxies: [node]).map(\.id) == ["1"])
        #expect(TunnelCommandService.filterConnections([active, closed], activeOnly: false, query: "example.org", proxies: [node]).map(\.id) == ["2"])
    }
}
#endif
