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
}
#endif
