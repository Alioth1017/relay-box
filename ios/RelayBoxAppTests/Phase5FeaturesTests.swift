#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation
import NetworkExtension
import Libbox

struct Phase5FeaturesTests {
    private func assertValidSingBoxJSON(_ json: String) throws {
        var error: NSError?
        #expect(LibboxCheckConfig(json, &error), "LibboxCheckConfig failed: \(error?.localizedDescription ?? "unknown")")
    }

    private func makeWireGuardServer(
        id: UUID = UUID(),
        name: String = "WG-Node"
    ) -> ProxyServer {
        var server = ProxyServer(id: id, name: name, type: .wireguard, host: "198.51.100.10", port: 51820)
        // Valid base64 32-byte dummy keys for WireGuard schema checks
        server.wgPrivateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        server.wgPeerPublicKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
        server.wgLocalAddress = ["172.16.0.2/32"]
        server.wgMTU = 1280
        server.wgReserved = [0, 0, 0]
        return server
    }

    private func makeSSServer(
        id: UUID = UUID(),
        name: String = "SS-Relay",
        host: String = "198.51.100.1"
    ) -> ProxyServer {
        var server = ProxyServer(id: id, name: name, type: .shadowsocks, host: host, port: 8388)
        server.method = "aes-256-gcm"
        server.password = "test-password"
        return server
    }

    @Test func wireGuardCompilesUnderEndpointsAndPassesLibboxCheck() throws {
        let wg = makeWireGuardServer()
        let ss = makeSSServer()

        let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: wg,
            candidateServers: [wg, ss],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false
        ))

        let root = try #require(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        let endpoints = try #require(root["endpoints"] as? [[String: Any]])
        #expect(endpoints.count == 1)
        #expect(endpoints[0]["type"] as? String == "wireguard")

        let outbounds = try #require(root["outbounds"] as? [[String: Any]])
        let selector = try #require(outbounds.first(where: { $0["tag"] as? String == "proxy" }))
        let members = try #require(selector["outbounds"] as? [String])
        #expect(members.contains(SingBoxConfigBuilder.outboundTag(for: wg.id)))
        #expect(members.contains(SingBoxConfigBuilder.outboundTag(for: ss.id)))

        try assertValidSingBoxJSON(json)
    }

    @Test func importsWireGuardFromSingBoxJSONAndClashYAML() throws {
        let singBoxJSON = """
        {
          "endpoints": [
            {
              "type": "wireguard",
              "tag": "WG-JSON",
              "address": ["172.16.0.2/32"],
              "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
              "mtu": 1280,
              "peers": [
                {
                  "address": "198.51.100.10",
                  "port": 51820,
                  "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                  "allowed_ips": ["0.0.0.0/0"],
                  "reserved": [1, 2, 3]
                }
              ]
            }
          ]
        }
        """
        let jsonResult = ProfileImportParser.parse(singBoxJSON)
        #expect(jsonResult.format == .singBoxJSON)
        #expect(jsonResult.servers.count == 1)
        #expect(jsonResult.servers[0].type == .wireguard)
        #expect(jsonResult.servers[0].wgReserved == [1, 2, 3])

        let clashYAML = """
        proxies:
          - name: "WG-Clash"
            type: wireguard
            server: 198.51.100.20
            port: 51820
            ip: 172.16.0.3
            private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            mtu: 1408
            reserved: [0, 0, 0]
        """
        let yamlResult = ProfileImportParser.parse(clashYAML)
        #expect(yamlResult.format == .clashYAML)
        #expect(yamlResult.servers.count == 1)
        #expect(yamlResult.servers[0].wgLocalAddress == ["172.16.0.3/32"])

        let recompiled = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: yamlResult.servers[0],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false
        ))
        try assertValidSingBoxJSON(recompiled)
    }

    @Test func fragmentMultiplexAndDetourCompileAndPassLibboxCheck() throws {
        var relay = makeSSServer(name: "Relay-SS")
        relay.enableMultiplex = true
        relay.multiplexProtocol = "h2mux"
        relay.multiplexPadding = true

        var landing = ProxyServer(name: "Landing-Trojan", type: .trojan, host: "example.com", port: 443)
        landing.password = "pw"
        landing.serverName = "example.com"
        landing.enableTLS = true
        landing.tlsFragment = true
        landing.tlsRecordFragment = true
        landing.detourServerId = relay.id

        let config = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: landing,
            candidateServers: [landing, relay],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false
        ))

        let landingOut = try #require(config.outbounds.first(where: { $0.tag == SingBoxConfigBuilder.outboundTag(for: landing.id) }))
        #expect(landingOut.detour == SingBoxConfigBuilder.outboundTag(for: relay.id))
        #expect(landingOut.tls?.fragment == true)
        #expect(landingOut.tls?.recordFragment == true)

        let relayOut = try #require(config.outbounds.first(where: { $0.tag == SingBoxConfigBuilder.outboundTag(for: relay.id) }))
        #expect(relayOut.multiplex?.enabled == true)
        #expect(relayOut.multiplex?.protocol == "h2mux")
        #expect(relayOut.multiplex?.padding == true)

        let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: landing,
            candidateServers: [landing, relay],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false
        ))
        try assertValidSingBoxJSON(json)

        // Direct 2-node cycle A -> B -> A must break detour safely.
        relay.detourServerId = landing.id
        let cycleConfig = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: landing,
            candidateServers: [landing, relay],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false
        ))
        let cycleLanding = try #require(cycleConfig.outbounds.first(where: { $0.tag == SingBoxConfigBuilder.outboundTag(for: landing.id) }))
        #expect(cycleLanding.detour == nil)
    }

    @Test func multiplexIsSkippedForVLESSVisionFlow() throws {
        var vless = ProxyServer(name: "VLESS-Vision", type: .vless, host: "example.com", port: 443)
        vless.uuid = "00000000-0000-4000-8000-000000000001"
        vless.flow = "xtls-rprx-vision"
        vless.enableTLS = true
        vless.serverName = "example.com"
        vless.enableMultiplex = true

        let config = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: vless,
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false
        ))
        let out = try #require(config.outbounds.first(where: { $0.type == "vless" }))
        #expect(out.multiplex == nil)
    }

    @Test func remoteDNSTypesPassLibboxCheck() throws {
        let ss = makeSSServer()
        for dnsType in ["https", "tls", "quic", "udp"] {
            let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
                selectedServer: ss,
                runningMode: .config,
                rules: [],
                udpForwarding: true,
                ipv6Support: false,
                options: SingBoxCompileOptions(remoteDNSType: dnsType, remoteDNSServer: "1.1.1.1")
            ))
            try assertValidSingBoxJSON(json)
        }
    }

    @Test func shareLinkExportRoundTripsAllSupportedProtocols() throws {
        var ss = makeSSServer(name: "SS-Export")
        ss.plugin = "v2ray-plugin"
        ss.pluginOpts = "mode=websocket"

        var vless = ProxyServer(name: "VLESS-Export", type: .vless, host: "example.com", port: 443)
        vless.uuid = "00000000-0000-4000-8000-000000000001"
        vless.enableTLS = true
        vless.serverName = "sni.example.com"
        vless.tlsFingerprint = "chrome"
        vless.realityPublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        vless.realityShortId = "0123"

        var vmess = ProxyServer(name: "VMess-Export", type: .vmess, host: "198.51.100.2", port: 443)
        vmess.uuid = "00000000-0000-4000-8000-000000000002"
        vmess.enableTLS = true
        vmess.transportType = "ws"
        vmess.transportPath = "/vmess"
        vmess.transportHost = "cdn.example.com"

        var trojan = ProxyServer(name: "Trojan-Export", type: .trojan, host: "198.51.100.3", port: 443)
        trojan.password = "tr-pass"
        trojan.serverName = "tr.example.com"

        var hy2 = ProxyServer(name: "Hy2-Export", type: .hysteria2, host: "198.51.100.4", port: 8443)
        hy2.password = "hy2-pass"
        hy2.obfsType = "salamander"
        hy2.obfsPassword = "obfs"

        var tuic = ProxyServer(name: "TUIC-Export", type: .tuic, host: "198.51.100.5", port: 8443)
        tuic.uuid = "00000000-0000-4000-8000-000000000003"
        tuic.password = "tuic-pass"
        tuic.alpn = ["h3"]

        for original in [ss, vless, vmess, trojan, hy2, tuic] {
            let exported = try #require(ShareLinkParser.export(original))
            let reparsed = try #require(ShareLinkParser.parse(exported))
            #expect(reparsed.type == original.type)
            #expect(reparsed.host == original.host)
            #expect(reparsed.port == original.port)
            #expect(reparsed.name == original.name)
        }

        // WireGuard export is not a universal single-line URI scheme.
        #expect(ShareLinkParser.export(makeWireGuardServer()) == nil)
    }

    @Test func deepLinkParserHandlesValidAndRejectsUnsafeInputs() throws {
        let direct = try #require(URL(string: "vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls#DL-Node"))
        if case .importServer(let server) = DeepLinkParser.parse(direct) {
            #expect(server.name == "DL-Node")
        } else {
            Issue.record("Expected importServer for direct vless://")
        }

        let installSub = try #require(URL(string: "relaybox://install-config?url=https%3A%2F%2Fexample.com%2Fsub.yaml"))
        if case .importSubscription(let subURL) = DeepLinkParser.parse(installSub) {
            #expect(subURL.host == "example.com")
        } else {
            Issue.record("Expected importSubscription for relaybox://install-config")
        }

        let unsafeScheme = try #require(URL(string: "relaybox://install-config?url=file%3A%2F%2F%2Fetc%2Fpasswd"))
        #expect(DeepLinkParser.parse(unsafeScheme) == nil)

        let oversized = try #require(URL(string: "relaybox://add/" + String(repeating: "a", count: DeepLinkParser.maxURLLength + 1)))
        #expect(DeepLinkParser.parse(oversized) == nil)
    }

    @Test func onDemandRulesAndSubscriptionDueRefreshWork() {
        #expect(VPNManager.buildOnDemandRules(enabled: false, excludedSSIDs: ["Home"]).isEmpty)

        let rules = VPNManager.buildOnDemandRules(enabled: true, excludedSSIDs: [" Home ", "Home", "Office", ""])
        #expect(rules.count == 2)
        let disconnect = rules[0] as? NEOnDemandRuleDisconnect
        #expect(disconnect?.ssidMatch == ["Home", "Office"])
        #expect(rules[1] is NEOnDemandRuleConnect)

        let now = Date()
        let subDue = ServerSubscription(
            url: URL(string: "https://example.com/1")!,
            name: "Due",
            lastUpdated: now.addingTimeInterval(-7201),
            updateIntervalHours: 2
        )
        let subFresh = ServerSubscription(
            url: URL(string: "https://example.com/2")!,
            name: "Fresh",
            lastUpdated: now.addingTimeInterval(-600),
            updateIntervalHours: 2
        )
        let subManual = ServerSubscription(
            url: URL(string: "https://example.com/3")!,
            name: "Manual",
            lastUpdated: nil,
            updateIntervalHours: nil
        )
        let due = ConfigManager.subscriptionsDueForRefresh([subDue, subFresh, subManual], now: now)
        #expect(due.map(\.name) == ["Due"])
    }
}
#endif
