import Foundation
import Testing
@preconcurrency import Libbox
@testable import RelayBoxApp

@Suite struct RelayBoxContractTests {
    private struct ContractBundle: Decodable {
        let singbox_json: String
        let clash_yaml: String
        let v2rayn_b64: String
    }

    private func loadBundle() throws -> ContractBundle {
        let sourceURL = URL(fileURLWithPath: #filePath)
        let fixtureURL = sourceURL
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures")
            .appendingPathComponent("generated_contract_bundle.json")
        let data = try Data(contentsOf: fixtureURL)
        return try JSONDecoder().decode(ContractBundle.self, from: data)
    }

    private func hasRule(_ rules: [Rule], type: RuleType, value: String, policy: RulePolicy) -> Bool {
        rules.contains { rule in
            rule.type == type && rule.value == value && rule.policy == policy
        }
    }

    @Test func singBoxContractParsesAllProtocolsMportAnyTLSAndPassesLibboxCheck() throws {
        let bundle = try loadBundle()
        let parsed = ProfileImportParser.parse(bundle.singbox_json)
        #expect(parsed.format == .singBoxJSON)
        #expect(parsed.servers.count == 5)

        let hy2 = try #require(parsed.servers.first(where: { $0.name == "Contract-Hy2-Hop" }))
        #expect(hy2.type == .hysteria2)
        #expect(hy2.serverPorts == ["30000:30050"])
        #expect(hy2.hopInterval == "30s")

        let anytls = try #require(parsed.servers.first(where: { $0.name == "Contract-AnyTLS" }))
        #expect(anytls.type == .anytls)
        #expect(anytls.password == "contract:anytls:password")
        #expect(anytls.enableTLS == true)

        #expect(hasRule(parsed.rules, type: .domain, value: "exact.example.test", policy: .proxy))
        #expect(hasRule(parsed.rules, type: .domainSuffix, value: "cn.example.test", policy: .direct))
        #expect(hasRule(parsed.rules, type: .domainKeyword, value: "blockedkw", policy: .reject))
        #expect(hasRule(parsed.rules, type: .ipCIDR, value: "198.51.100.0/24", policy: .direct))

        for server in parsed.servers {
            let input = SingBoxCompileInput(
                selectedServer: server,
                candidateServers: parsed.servers,
                runningMode: .config,
                rules: parsed.rules,
                udpForwarding: true,
                ipv6Support: true,
                options: SingBoxCompileOptions(enableBuiltinRuleSets: false)
            )
            let json = try SingBoxConfigBuilder.buildJSON(input: input)
            var checkError: NSError?
            let ok = LibboxCheckConfig(json, &checkError)
            #expect(ok, "LibboxCheckConfig failed for \(server.name): \(checkError?.localizedDescription ?? "unknown")")

            if server.name == "Contract-Hy2-Hop" {
                #expect(json.contains("\"server_ports\":[\"30000:30050\"]"))
                #expect(json.contains("\"hop_interval\":\"30s\""))
                let obj = try #require(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
                let outbounds = try #require(obj["outbounds"] as? [[String: Any]])
                let hy2Out = try #require(outbounds.first(where: { ($0["type"] as? String) == "hysteria2" }))
                #expect(hy2Out["server_port"] == nil)
            }
            if server.name == "Contract-AnyTLS" {
                #expect(json.contains("\"type\":\"anytls\""))
            }
        }
    }

    @Test func clashAndV2RayNContractsParseMportAndAnyTLS() throws {
        let bundle = try loadBundle()

        let clash = ProfileImportParser.parse(bundle.clash_yaml)
        #expect(clash.format == .clashYAML)
        #expect(clash.servers.count == 5)
        let clashHy2 = try #require(clash.servers.first(where: { $0.type == .hysteria2 }))
        #expect(clashHy2.alpn == ["h3"])
        #expect(clashHy2.serverPorts == ["30000:30050"])
        #expect(clashHy2.hopInterval == "30s")
        let clashAnyTLS = try #require(clash.servers.first(where: { $0.type == .anytls }))
        #expect(clashAnyTLS.password == "contract:anytls:password")

        let v2rayn = ProfileImportParser.parse(bundle.v2rayn_b64)
        #expect(v2rayn.format == .shareLinks)
        #expect(v2rayn.servers.count == 5)
        let uriHy2 = try #require(v2rayn.servers.first(where: { $0.type == .hysteria2 }))
        #expect(uriHy2.serverPorts == ["30000:30050"])
        let uriAnyTLS = try #require(v2rayn.servers.first(where: { $0.type == .anytls }))
        #expect(uriAnyTLS.password == "contract:anytls:password")

        // Round-trip AnyTLS & Hy2 mport URI export
        let exportedAnyTLS = try #require(ShareLinkParser.export(uriAnyTLS))
        let reparsedAnyTLS = try #require(ShareLinkParser.parse(exportedAnyTLS))
        #expect(reparsedAnyTLS.type == .anytls)
        #expect(reparsedAnyTLS.password == "contract:anytls:password")

        let exportedHy2 = try #require(ShareLinkParser.export(uriHy2))
        #expect(exportedHy2.contains("mport=30000-30050"))
        let reparsedHy2 = try #require(ShareLinkParser.parse(exportedHy2))
        #expect(reparsedHy2.serverPorts == ["30000:30050"])
    }

    @Test func singBoxParserExtractsHTTPSCustomRuleSets() throws {
        let json = """
        {
          "outbounds": [
            {
              "type": "anytls",
              "tag": "AT-1",
              "server": "at.example.test",
              "server_port": 443,
              "password": "secret",
              "tls": { "enabled": true, "server_name": "at.example.test" }
            }
          ],
          "route": {
            "rule_set": [
              {
                "tag": "rs-cn",
                "type": "remote",
                "format": "binary",
                "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"
              },
              {
                "tag": "rs-insecure",
                "type": "remote",
                "format": "binary",
                "url": "http://example.test/insecure.srs"
              }
            ],
            "rules": [
              { "rule_set": ["rs-cn"], "outbound": "direct" }
            ]
          }
        }
        """
        let result = ProfileImportParser.parse(json)
        #expect(result.customRuleSets.count == 1)
        #expect(result.customRuleSets[0].tag == "rs-cn")
        #expect(result.customRuleSets[0].policy == .direct)
    }

    @Test func wireGuardEndpointPassesLibboxCheckAlongsideContractNodes() throws {
        var wg = ProxyServer(name: "Contract-WG", type: .wireguard, host: "wg.example.test", port: 51820)
        wg.wgPrivateKey = "gP1e3K4m7N8q2R5t9V0w1X2y3Z4a5B6c7D8e9F0g1H2="
        wg.wgPeerPublicKey = "hQ2f4L5n8O9r3S6u0W1x2Y3z4A5b6C7d8E9f0G1h2I3="
        wg.wgLocalAddress = ["10.7.0.2/32"]
        let input = SingBoxCompileInput(
            selectedServer: wg,
            candidateServers: [wg],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            options: SingBoxCompileOptions(enableBuiltinRuleSets: false)
        )
        let json = try SingBoxConfigBuilder.buildJSON(input: input)
        var checkError: NSError?
        #expect(LibboxCheckConfig(json, &checkError), "WireGuard check failed: \(checkError?.localizedDescription ?? "unknown")")
    }
}
