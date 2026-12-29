#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation
import Libbox

struct ProfileImportParserTests {
    private func assertValidSingBoxJSON(_ json: String) throws {
        var error: NSError?
        #expect(LibboxCheckConfig(json, &error), "LibboxCheckConfig failed: \(error?.localizedDescription ?? "unknown")")
    }

    @Test func parsesTUICShareLinkAndPassesLibboxCheck() throws {
        let link = "tuic://00000000-0000-4000-8000-000000000099:test-pass@example.com:8443?sni=tuic.example.com&alpn=h3&allow_insecure=1#TUIC-Node"
        let server = try #require(ShareLinkParser.parse(link))
        #expect(server.type == .tuic)
        #expect(server.name == "TUIC-Node")
        #expect(server.uuid == "00000000-0000-4000-8000-000000000099")
        #expect(server.password == "test-pass")
        #expect(server.enableTLS)
        #expect(server.allowInsecure)
        #expect(server.serverName == "tuic.example.com")
        #expect(server.alpn == ["h3"])

        let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: server,
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false
        ))
        try assertValidSingBoxJSON(json)
    }

    @Test func parsesSingBoxJSONOutboundsAndRules() throws {
        let rawJSON = """
        {
          "outbounds": [
            { "type": "selector", "tag": "proxy", "outbounds": ["SS-1"] },
            { "type": "direct", "tag": "direct" },
            { "type": "shadowsocks", "tag": "SS-1", "server": "198.51.100.1", "server_port": 8388, "method": "aes-256-gcm", "password": "pw1" },
            { "type": "vless", "tag": "VLESS-1", "server": "example.com", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001", "tls": { "enabled": true, "server_name": "sni.example.com", "utls": { "enabled": true, "fingerprint": "chrome" }, "reality": { "enabled": true, "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short_id": "01234567" } } },
            { "type": "tuic", "tag": "TUIC-1", "server": "198.51.100.2", "server_port": 8443, "uuid": "00000000-0000-4000-8000-000000000002", "password": "pw2", "tls": { "enabled": true, "server_name": "tuic.example.com", "alpn": ["h3"] } }
          ],
          "route": {
            "rules": [
              { "action": "sniff" },
              { "domain_suffix": ["ads.example.com"], "action": "reject" },
              { "domain_suffix": ["cn.example.com"], "outbound": "direct" },
              { "ip_cidr": ["203.0.113.0/24", "2001:db8::/32"], "outbound": "proxy" }
            ]
          }
        }
        """

        let parsed = ProfileImportParser.parse(rawJSON)
        #expect(parsed.format == .singBoxJSON)
        #expect(parsed.servers.count == 3)
        #expect(parsed.rules.count == 4)
        #expect(parsed.servers[1].realityPublicKey == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        #expect(parsed.servers[2].type == .tuic)
        let hasIPv6ProxyRule = parsed.rules.contains { rule in
            rule.type == .ipCIDR6 && rule.value == "2001:db8::/32" && rule.policy == .proxy
        }
        #expect(hasIPv6ProxyRule)

        let recompiled = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: parsed.servers[0],
            candidateServers: parsed.servers,
            runningMode: .config,
            rules: parsed.rules,
            udpForwarding: true,
            ipv6Support: false
        ))
        try assertValidSingBoxJSON(recompiled)
    }

    @Test func parsesClashYAMLBlockAndFlowStyles() throws {
        let blockYAML = """
        proxies:
          - name: "SS-Block"
            type: ss
            server: 198.51.100.1
            port: 8388
            cipher: aes-256-gcm
            password: pw1
          - name: "VLESS-Reality"
            type: vless
            server: example.com
            port: 443
            uuid: 00000000-0000-4000-8000-000000000010
            tls: true
            servername: sni.example.com
            client-fingerprint: chrome
            reality-opts:
              public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
              short-id: 01234567
          - name: "VMess-WS"
            type: vmess
            server: 198.51.100.2
            port: 443
            uuid: 00000000-0000-4000-8000-000000000011
            alterId: 0
            cipher: auto
            tls: true
            network: ws
            ws-opts:
              path: /ws
              headers:
                Host: ws.example.com
          - name: "Hy2-Node"
            type: hysteria2
            server: 198.51.100.3
            port: 8443
            password: pw2
            sni: hy2.example.com
            obfs: salamander
            obfs-password: obfs-pw
            up: "50 Mbps"
            down: "100 Mbps"
          - name: "Trojan-gRPC"
            type: trojan
            server: 198.51.100.4
            port: 443
            password: pw3
            sni: tr.example.com
            network: grpc
            grpc-opts:
              grpc-service-name: gun
          - name: "TUIC-Node"
            type: tuic
            server: 198.51.100.5
            port: 8443
            uuid: 00000000-0000-4000-8000-000000000012
            password: pw4
            sni: tuic.example.com
            alpn:
              - h3
        rules:
          - DOMAIN-SUFFIX,ads.example.com,REJECT
          - DOMAIN-SUFFIX,cn.example.com,DIRECT
          - IP-CIDR,203.0.113.0/24,DIRECT,no-resolve
          - MATCH,PROXY
        """

        let blockResult = ProfileImportParser.parse(blockYAML)
        #expect(blockResult.format == .clashYAML)
        #expect(blockResult.servers.count == 6)
        #expect(blockResult.rules.count == 4)
        #expect(blockResult.servers[2].transportType == "ws")
        #expect(blockResult.servers[2].transportHost == "ws.example.com")
        #expect(blockResult.servers[3].upMbps == 50)
        #expect(blockResult.servers[3].downMbps == 100)
        #expect(blockResult.servers[4].grpcServiceName == "gun")
        #expect(blockResult.servers[5].alpn == ["h3"])

        let recompiled = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: blockResult.servers[0],
            candidateServers: blockResult.servers,
            runningMode: .config,
            rules: blockResult.rules,
            udpForwarding: true,
            ipv6Support: false
        ))
        try assertValidSingBoxJSON(recompiled)

        let flowYAML = """
        proxies:
          - { name: "Flow-VMess", type: vmess, server: 198.51.100.9, port: 443, uuid: "00000000-0000-4000-8000-000000000020", alterId: 0, cipher: auto, tls: true, network: ws, ws-opts: { path: "/edge", headers: { Host: "cdn.example.com" } } }
        """
        let flowResult = ProfileImportParser.parse(flowYAML)
        #expect(flowResult.format == .clashYAML)
        #expect(flowResult.servers.count == 1)
        #expect(flowResult.servers[0].name == "Flow-VMess")
        #expect(flowResult.servers[0].transportPath == "/edge")
        #expect(flowResult.servers[0].transportHost == "cdn.example.com")
    }

    @Test func parsesSurgeConfigAndRejectsOversizedPayload() throws {
        let surge = """
        [General]
        skip-proxy = 127.0.0.1

        [Rule]
        DOMAIN-SUFFIX,direct.example.com,DIRECT
        MATCH,PROXY
        """
        let surgeResult = ProfileImportParser.parse(surge)
        #expect(surgeResult.format == .surgeConfig)
        #expect(surgeResult.rules.count == 2)
        #expect(surgeResult.servers.isEmpty)

        let oversized = String(repeating: "a", count: ProfileImportParser.maxInputBytes + 1)
        let rejected = ProfileImportParser.parse(oversized)
        #expect(rejected.format == .unknown)
        #expect(rejected.servers.isEmpty)
        #expect(rejected.rules.isEmpty)
    }

    @Test func snapshotCompilerHonorsEnableBuiltinRuleSetsAndPassesLibboxCheck() throws {
        var server = ProxyServer(name: "SS", type: .shadowsocks, host: "198.51.100.1", port: 8388)
        server.method = "aes-256-gcm"
        server.password = "pw"

        let (snapshot, json) = try SnapshotCompiler.compile(input: TunnelSnapshotInput(
            selectedServer: server,
            runningMode: .config,
            rules: [Rule(type: .geoIP, value: "CN", policy: .direct), Rule(type: .match, value: "", policy: .proxy)],
            udpForwarding: true,
            ipv6Support: false,
            enableFakeIP: true,
            enableBuiltinRuleSets: true
        ))

        #expect(snapshot.runtime.enableBuiltinRuleSets == true)
        let singBoxJSON = try #require(json)
        #expect(singBoxJSON.contains("geosite-category-ads-all"))
        #expect(singBoxJSON.contains("geoip-cn"))
        try assertValidSingBoxJSON(singBoxJSON)
    }
}
#endif
