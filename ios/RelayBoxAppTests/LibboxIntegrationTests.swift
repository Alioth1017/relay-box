#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation
import Libbox

struct LibboxIntegrationTests {
    private func makeSSServer(
        name: String = "SS-Test",
        host: String = "198.51.100.1",
        port: UInt16 = 8388
    ) -> ProxyServer {
        var server = ProxyServer(name: name, type: .shadowsocks, host: host, port: port)
        server.method = "aes-256-gcm"
        server.password = "test-password"
        return server
    }

    private func assertValidSingBoxJSON(_ json: String) throws {
        var error: NSError?
        let ok = LibboxCheckConfig(json, &error)
        #expect(ok, "LibboxCheckConfig failed: \(error?.localizedDescription ?? "unknown error")")
    }

    @Test func reportsUpstreamSingBoxVersion() {
        let version = LibboxVersion()
        #expect(version == "1.14.11")
    }

    @Test func configModeWithCustomRulesAndFakeIPPassesLibboxCheck() throws {
        let rules = [
            Rule(type: .domain, value: "exact.example.com", policy: .direct),
            Rule(type: .domainSuffix, value: "ads.example.com", policy: .reject),
            Rule(type: .domainKeyword, value: "tracker", policy: .reject),
            Rule(type: .ipCIDR, value: "203.0.113.0/24", policy: .direct),
            Rule(type: .ipCIDR6, value: "2001:db8::/32", policy: .proxy),
            Rule(type: .match, value: "", policy: .proxy)
        ]

        let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: makeSSServer(),
            runningMode: .config,
            rules: rules,
            udpForwarding: true,
            ipv6Support: false,
            upstreamDNS: "223.5.5.5",
            options: SingBoxCompileOptions(enableFakeIP: true, enableBuiltinRuleSets: false)
        ))
        try assertValidSingBoxJSON(json)
    }

    @Test func configModeWithRuleSetsAndIPv6PassesLibboxCheck() throws {
        let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: makeSSServer(),
            runningMode: .config,
            rules: [
                Rule(type: .geoIP, value: "CN", policy: .direct),
                Rule(type: .match, value: "", policy: .proxy)
            ],
            udpForwarding: true,
            ipv6Support: true,
            upstreamDNS: "223.5.5.5",
            options: SingBoxCompileOptions(enableFakeIP: true, enableBuiltinRuleSets: true)
        ))
        try assertValidSingBoxJSON(json)
    }

    @Test func proxyAndDirectModesPassLibboxCheck() throws {
        let proxyJSON = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: makeSSServer(),
            runningMode: .proxy,
            rules: [],
            udpForwarding: true,
            ipv6Support: true,
            options: SingBoxCompileOptions(enableFakeIP: true)
        ))
        try assertValidSingBoxJSON(proxyJSON)

        let directJSON = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: makeSSServer(),
            runningMode: .direct,
            rules: [],
            udpForwarding: false,
            ipv6Support: false,
            options: SingBoxCompileOptions(enableFakeIP: true)
        ))
        try assertValidSingBoxJSON(directJSON)
    }

    @Test func mixedInboundVariantsPassLibboxCheck() throws {
        for allowLAN in [true, false] {
            let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
                selectedServer: makeSSServer(),
                runningMode: .config,
                rules: [],
                udpForwarding: true,
                ipv6Support: false,
                options: SingBoxCompileOptions(includeMixedInbound: true, allowLAN: allowLAN, localProxyPort: 7890)
            ))
            try assertValidSingBoxJSON(json)
        }
    }

    @Test func localDirectDNSAcrossAllModesPassesLibboxCheck() throws {
        for mode in [RoutingMode.config, .proxy, .direct] {
            let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
                selectedServer: makeSSServer(),
                runningMode: mode,
                rules: [],
                udpForwarding: true,
                ipv6Support: false,
                upstreamDNS: "local",
                options: SingBoxCompileOptions(enableFakeIP: mode != .direct)
            ))
            try assertValidSingBoxJSON(json)
        }
    }

    @Test func allSupportedProtocolsAndMultiNodeSelectorPassLibboxCheck() throws {
        var vless = ProxyServer(name: "VLESS", type: .vless, host: "example.com", port: 443)
        vless.uuid = "00000000-0000-4000-8000-000000000001"
        vless.enableTLS = true
        vless.serverName = "sni.example.com"
        vless.tlsFingerprint = "chrome"
        // Valid 32-byte base64url dummy X25519 public key for Reality schema validation
        vless.realityPublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        vless.realityShortId = "01234567"
        vless.transportType = "ws"
        vless.transportPath = "/vless"
        vless.transportHost = "ws.example.com"

        var vmess = ProxyServer(name: "VMess", type: .vmess, host: "198.51.100.2", port: 443)
        vmess.uuid = "00000000-0000-4000-8000-000000000002"
        vmess.security = "auto"

        var trojan = ProxyServer(name: "Trojan", type: .trojan, host: "198.51.100.3", port: 443)
        trojan.password = "test-password"
        trojan.serverName = "trojan.example.com"

        var hy2 = ProxyServer(name: "Hy2", type: .hysteria2, host: "198.51.100.4", port: 8443)
        hy2.password = "test-password"
        hy2.serverName = "hy2.example.com"
        hy2.obfsType = "salamander"
        hy2.obfsPassword = "test-obfs-password"

        var socks = ProxyServer(name: "SOCKS5", type: .socks5, host: "198.51.100.5", port: 1080)
        socks.userName = "user"
        socks.password = "pass"

        let httpProxy = ProxyServer(name: "HTTP", type: .http, host: "198.51.100.6", port: 8080)
        let httpsProxy = ProxyServer(name: "HTTPS", type: .https, host: "198.51.100.7", port: 8443)

        let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: makeSSServer(),
            candidateServers: [makeSSServer(), vless, vmess, trojan, hy2, socks, httpProxy, httpsProxy],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            options: SingBoxCompileOptions(maxCompiledOutbounds: 16)
        ))
        try assertValidSingBoxJSON(json)
    }

    @Test func localBundledGeoAssetsCompileAsLocalRuleSetsAndPassLibboxCheck() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("rb-geo-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        // Copy real bundled .srs assets from source tree into temp dir (or fallback minimal check)
        let sourceRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("RelayBoxApp/Resources/GeoAssets", isDirectory: true)
        for name in GeoAssetManager.coreAssetFileNames {
            let src = sourceRoot.appendingPathComponent(name)
            let dst = tmpDir.appendingPathComponent(name)
            let data = try Data(contentsOf: src)
            #expect(GeoAssetManager.isValidSRSData(data))
            try data.write(to: dst)
            #expect(GeoAssetManager.isValidSRSFile(at: dst))
        }

        let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: makeSSServer(),
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            upstreamDNS: "local",
            options: SingBoxCompileOptions(
                enableFakeIP: true,
                enableBuiltinRuleSets: true,
                ruleSetSource: .sagernet,
                localGeoAssetsDir: tmpDir.path
            )
        ))
        try assertValidSingBoxJSON(json)

        let root = try #require(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        let route = try #require(root["route"] as? [String: Any])
        let ruleSets = try #require(route["rule_set"] as? [[String: Any]])
        #expect(ruleSets.count == 4)
        let tags = Set(ruleSets.compactMap { $0["tag"] as? String })
        #expect(tags.contains("geosite-geolocation-not-cn"))
        #expect(tags.contains("geosite-cn"))
        #expect(tags.contains("geoip-cn"))
        #expect(tags.contains("geosite-category-ads-all"))
        for rs in ruleSets {
            #expect(rs["type"] as? String == "local")
            #expect(rs["path"] as? String != nil)
        }

        // Verify lastUpdatedDate round-trip on isolated defaults
        let suiteName = "test.geo.updated.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        #expect(GeoAssetManager.lastUpdatedDate(defaults: defaults) == nil)
        let stamp = Date(timeIntervalSince1970: 1_767_000_000)
        defaults.set(stamp.timeIntervalSince1970, forKey: GeoAssetManager.lastUpdatedAtDefaultsKey)
        #expect(GeoAssetManager.lastUpdatedDate(defaults: defaults) == stamp)
    }

    @Test func metaCubeXSourceDynamicGeoIPAndMatchRejectOrderingPassLibboxCheck() throws {
        // MetaCubeX geosite-ir falls back to SagerNet
        #expect(
            RuleSetSource.metacubex.geositeURL(name: "ir")
                == "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-ir.srs"
        )
        #expect(
            RuleSetSource.metacubex.geositeURL(name: "cn")
                == "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs"
        )

        let rules = [
            Rule(type: .geoIP, value: "JP", policy: .proxy),
            Rule(type: .geoIP, value: "US", policy: .direct),
            Rule(type: .geoIP, value: "invalid!", policy: .direct),
            Rule(type: .match, value: "", policy: .reject)
        ]
        let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: makeSSServer(),
            runningMode: .config,
            rules: rules,
            udpForwarding: true,
            ipv6Support: false,
            upstreamDNS: "local",
            options: SingBoxCompileOptions(
                enableFakeIP: true,
                enableBuiltinRuleSets: true,
                ruleSetSource: .metacubex,
                regionPreset: .cn
            )
        ))
        try assertValidSingBoxJSON(json)

        let root = try #require(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        let route = try #require(root["route"] as? [String: Any])
        let ruleSets = try #require(route["rule_set"] as? [[String: Any]])
        let tags = Set(ruleSets.compactMap { $0["tag"] as? String })
        #expect(tags.contains("geoip-jp"))
        #expect(tags.contains("geoip-us"))
        #expect(tags.contains("geosite-cn"))
        #expect(tags.contains("geoip-cn"))
        #expect(!tags.contains("geoip-invalid!"))

        // Non-CN (!CN) proxy rule MUST precede regional CN direct, which MUST precede final MATCH,REJECT
        let routeRules = try #require(route["rules"] as? [[String: Any]])
        let nonCNProxyIndex = try #require(routeRules.firstIndex {
            ($0["rule_set"] as? [String])?.contains("geosite-geolocation-not-cn") == true && $0["outbound"] as? String == "proxy"
        })
        let cnDirectIndex = try #require(routeRules.firstIndex {
            ($0["rule_set"] as? [String])?.contains("geosite-cn") == true && $0["outbound"] as? String == "direct"
        })
        let finalRejectIndex = try #require(routeRules.lastIndex {
            $0["action"] as? String == "reject" && $0["rule_set"] == nil && $0["domain_suffix"] == nil
        })
        #expect(nonCNProxyIndex < cnDirectIndex)
        #expect(cnDirectIndex < finalRejectIndex)
    }
}
#endif
