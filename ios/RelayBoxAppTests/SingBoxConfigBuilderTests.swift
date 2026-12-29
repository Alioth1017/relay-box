#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation

struct SingBoxConfigBuilderTests {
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

    @Test func buildsModernSingBox112ConfigWithoutDeprecatedFields() throws {
        let server = makeSSServer()
        let rules = [
            Rule(type: .domainSuffix, value: "ads.example.com", policy: .reject),
            Rule(type: .domainSuffix, value: "cn.example.com", policy: .direct),
            Rule(type: .ipCIDR, value: "203.0.113.0/24", policy: .proxy),
            Rule(type: .match, value: "", policy: .proxy)
        ]

        let input = SingBoxCompileInput(
            selectedServer: server,
            runningMode: .config,
            rules: rules,
            udpForwarding: true,
            ipv6Support: false,
            upstreamDNS: "223.5.5.5",
            options: SingBoxCompileOptions(enableFakeIP: true, includeMixedInbound: false)
        )

        let json = try SingBoxConfigBuilder.buildJSON(input: input)
        let data = Data(json.utf8)
        let root = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])

        // Verify top-level route actions & default_domain_resolver
        let route = try #require(root["route"] as? [String: Any])
        #expect(route["default_domain_resolver"] as? String == "dns-direct")
        #expect(route["final"] as? String == "proxy")
        let routeRules = try #require(route["rules"] as? [[String: Any]])
        #expect(routeRules[0]["action"] as? String == "sniff")
        #expect(routeRules[1]["protocol"] as? String == "dns")
        #expect(routeRules[1]["action"] as? String == "hijack-dns")

        // Verify reject rule uses action: "reject" (not deprecated block outbound)
        let rejectRule = try #require(routeRules.first(where: { ($0["domain_suffix"] as? [String])?.contains("ads.example.com") == true }))
        #expect(rejectRule["action"] as? String == "reject")
        #expect(rejectRule["outbound"] == nil)

        // Verify NO deprecated outbounds ("block", "dns")
        let outbounds = try #require(root["outbounds"] as? [[String: Any]])
        let outboundTypes = Set(outbounds.compactMap { $0["type"] as? String })
        #expect(!outboundTypes.contains("block"))
        #expect(!outboundTypes.contains("dns"))

        // Verify DNS 1.12+ explicit server types (no legacy "address" key)
        let dns = try #require(root["dns"] as? [String: Any])
        let dnsServers = try #require(dns["servers"] as? [[String: Any]])
        #expect(dnsServers.allSatisfy { $0["type"] != nil && $0["address"] == nil })
        #expect(dnsServers.contains(where: { $0["type"] as? String == "udp" && $0["server"] as? String == "223.5.5.5" }))
        #expect(dnsServers.contains(where: { $0["type"] as? String == "https" && $0["server"] as? String == "1.1.1.1" }))
        #expect(dnsServers.contains(where: { $0["type"] as? String == "fakeip" && $0["inet4_range"] as? String == "198.18.0.0/15" }))

        // Verify experimental.cache_file.store_fakeip matches enableFakeIP
        let experimental = try #require(root["experimental"] as? [String: Any])
        let cacheFile = try #require(experimental["cache_file"] as? [String: Any])
        #expect(cacheFile["store_fakeip"] as? Bool == true)

        // Verify TUN inbound does NOT carry legacy sniff property
        let inbounds = try #require(root["inbounds"] as? [[String: Any]])
        let tun = try #require(inbounds.first(where: { $0["type"] as? String == "tun" }))
        #expect(tun["sniff"] == nil)
        #expect(tun["address"] as? [String] == [AppConfig.singBoxTunIPv4CIDR])
    }

    @Test func respectsRunningModesDirectAndProxy() throws {
        let server = makeSSServer()

        let directConfig = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: server,
            runningMode: .direct,
            rules: [],
            udpForwarding: false,
            ipv6Support: false,
            options: SingBoxCompileOptions(enableFakeIP: true)
        ))
        #expect(directConfig.route.final == "direct")
        #expect(directConfig.dns.final == "dns-direct")
        #expect(directConfig.experimental.cacheFile.storeFakeIP == false)
        #expect(!directConfig.dns.servers.contains(where: { $0.type == "fakeip" }))

        let proxyConfig = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: server,
            runningMode: .proxy,
            rules: [Rule(type: .domainSuffix, value: "direct.example.com", policy: .direct)],
            udpForwarding: true,
            ipv6Support: true,
            options: SingBoxCompileOptions(enableFakeIP: true)
        ))
        #expect(proxyConfig.route.final == "proxy")
        #expect(proxyConfig.dns.final == "dns-remote")
        #expect(proxyConfig.inbounds[0].address == [AppConfig.singBoxTunIPv4CIDR, AppConfig.singBoxTunIPv6CIDR])
        let fakeIP = try #require(proxyConfig.dns.servers.first(where: { $0.type == "fakeip" }))
        #expect(fakeIP.inet6Range == AppConfig.singBoxFakeIPv6Range)
    }

    @Test func configuresMixedInboundListenAddressByAllowLAN() throws {
        let server = makeSSServer()

        let lanConfig = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: server,
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            options: SingBoxCompileOptions(includeMixedInbound: true, allowLAN: true, localProxyPort: 7891)
        ))
        let lanMixed = try #require(lanConfig.inbounds.first(where: { $0.type == "mixed" }))
        #expect(lanMixed.listen == "0.0.0.0")
        #expect(lanMixed.listenPort == 7891)

        let localConfig = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: server,
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            options: SingBoxCompileOptions(includeMixedInbound: true, allowLAN: false, localProxyPort: 7892)
        ))
        let localMixed = try #require(localConfig.inbounds.first(where: { $0.type == "mixed" }))
        #expect(localMixed.listen == "127.0.0.1")
        #expect(localMixed.listenPort == 7892)
    }

    @Test func compilesAllSupportedProtocolsAndEnforcesOutboundCap() throws {
        var vless = ProxyServer(name: "VLESS", type: .vless, host: "example.com", port: 443)
        vless.uuid = "00000000-0000-4000-8000-000000000001"
        vless.enableTLS = true
        vless.serverName = "sni.example.com"
        vless.tlsFingerprint = "chrome"
        vless.realityPublicKey = "dummy-pbk"
        vless.realityShortId = "1234"
        vless.transportType = "ws"
        vless.transportPath = "/vless"
        vless.transportHost = "ws.example.com"

        var vmess = ProxyServer(name: "VMess", type: .vmess, host: "198.51.100.2", port: 443)
        vmess.uuid = "00000000-0000-4000-8000-000000000002"
        vmess.security = "auto"

        var trojan = ProxyServer(name: "Trojan", type: .trojan, host: "198.51.100.3", port: 443)
        trojan.password = "test-password"

        var hy2 = ProxyServer(name: "Hy2", type: .hysteria2, host: "198.51.100.4", port: 8443)
        hy2.password = "test-password"
        hy2.obfsType = "salamander"
        hy2.obfsPassword = "test-obfs-password"

        var socks = ProxyServer(name: "SOCKS", type: .socks5, host: "198.51.100.5", port: 1080)
        socks.userName = "user"
        socks.password = "pass"

        let httpsProxy = ProxyServer(name: "HTTPS", type: .https, host: "198.51.100.6", port: 8443)

        let config = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: vless,
            candidateServers: [vless, vmess, trojan, hy2, socks, httpsProxy],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            options: SingBoxCompileOptions(maxCompiledOutbounds: 4)
        ))

        let vlessOutbound = try #require(config.outbounds.first(where: { $0.type == "vless" }))
        #expect(vlessOutbound.tls?.reality?.enabled == true)
        #expect(vlessOutbound.tls?.reality?.publicKey == "dummy-pbk")
        #expect(vlessOutbound.tls?.utls?.fingerprint == "chrome")
        #expect(vlessOutbound.transport?.type == "ws")
        #expect(vlessOutbound.transport?.headers == ["Host": "ws.example.com"])

        // auto urltest group generated when >= 2 valid nodes exist
        #expect(config.outbounds.contains(where: { $0.type == "urltest" && $0.tag == "auto" }))

        // selector + urltest + capped(4) nodes + direct = 7 outbounds
        #expect(config.outbounds.count == 7)
    }

    @Test func localUpstreamDNSCompilesLocalDirectResolver() throws {
        let config = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: makeSSServer(),
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            upstreamDNS: "local"
        ))

        let directDNS = try #require(config.dns.servers.first(where: { $0.tag == SingBoxConfigBuilder.directDNSTag }))
        #expect(directDNS.type == "local")
        #expect(directDNS.server == nil)
        #expect(directDNS.serverPort == nil)
        #expect(config.route.defaultDomainResolver == SingBoxConfigBuilder.directDNSTag)
    }

    @Test func validatorRejectsInvalidServers() {
        #expect(throws: SingBoxConfigError.invalidHost) {
            try SingBoxConfigValidator.validate(server: ProxyServer(name: "Bad", type: .shadowsocks, host: "", port: 8388))
        }
        #expect(throws: SingBoxConfigError.invalidPort) {
            try SingBoxConfigValidator.validate(server: ProxyServer(name: "Bad", type: .shadowsocks, host: "example.com", port: 0))
        }
        #expect(throws: SingBoxConfigError.missingCredentials(protocolName: "Shadowsocks", field: "method")) {
            try SingBoxConfigValidator.validate(server: ProxyServer(name: "BadSS", type: .shadowsocks, host: "example.com", port: 8388))
        }
        #expect(throws: SingBoxConfigError.missingCredentials(protocolName: "VLESS", field: "uuid")) {
            try SingBoxConfigValidator.validate(server: ProxyServer(name: "BadVLESS", type: .vless, host: "example.com", port: 443))
        }
        #expect(throws: SingBoxConfigError.missingCredentials(protocolName: "Trojan", field: "password")) {
            try SingBoxConfigValidator.validate(server: ProxyServer(name: "BadTrojan", type: .trojan, host: "example.com", port: 443))
        }
        #expect(throws: SingBoxConfigError.missingCredentials(protocolName: "Hysteria2", field: "password")) {
            try SingBoxConfigValidator.validate(server: ProxyServer(name: "BadHy2", type: .hysteria2, host: "example.com", port: 443))
        }
        #expect(throws: SingBoxConfigError.missingCredentials(protocolName: "TUIC", field: "uuid")) {
            try SingBoxConfigValidator.validate(server: ProxyServer(name: "BadTUIC1", type: .tuic, host: "example.com", port: 443))
        }
        var tuicNoPassword = ProxyServer(name: "BadTUIC2", type: .tuic, host: "example.com", port: 443)
        tuicNoPassword.uuid = "00000000-0000-4000-8000-000000000001"
        #expect(throws: SingBoxConfigError.missingCredentials(protocolName: "TUIC", field: "password")) {
            try SingBoxConfigValidator.validate(server: tuicNoPassword)
        }
        #expect(ProxyType.allCases.count == 11)
    }
}
#endif
