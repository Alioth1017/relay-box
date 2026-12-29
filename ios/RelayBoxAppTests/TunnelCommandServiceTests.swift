#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation
import NetworkExtension
import Libbox

struct TunnelCommandServiceTests {
    private func makeSSServer(
        id: UUID = UUID(),
        name: String = "SS-Node",
        host: String = "198.51.100.1",
        port: UInt16 = 8388
    ) -> ProxyServer {
        var server = ProxyServer(id: id, name: name, type: .shadowsocks, host: host, port: port)
        server.method = "aes-256-gcm"
        server.password = "test-password"
        return server
    }

    @Test func outboundTagRoundTripsDeterministicUUID() {
        let id = UUID(uuidString: "11111111-2222-4333-8444-555555555555")!
        let tag = SingBoxConfigBuilder.outboundTag(for: id)
        #expect(tag == "node-11111111-2222-4333-8444-555555555555")
        #expect(SingBoxConfigBuilder.serverID(fromOutboundTag: tag) == id)
        #expect(SingBoxConfigBuilder.serverID(fromOutboundTag: "direct") == nil)
        #expect(SingBoxConfigBuilder.serverID(fromOutboundTag: "node-not-a-uuid") == nil)
        #expect(SingBoxConfigBuilder.serverID(fromOutboundTag: "proxy") == nil)
    }

    @Test func builtConfigUsesDeterministicNodeTagsAndPassesLibboxCheck() throws {
        let id1 = UUID(uuidString: "AAAAAAAA-0000-4000-8000-000000000001")!
        let id2 = UUID(uuidString: "BBBBBBBB-0000-4000-8000-000000000002")!
        let server1 = makeSSServer(id: id1, name: "Node-1", host: "198.51.100.1")
        let server2 = makeSSServer(id: id2, name: "Node-2", host: "198.51.100.2")

        let input = SingBoxCompileInput(
            selectedServer: server1,
            candidateServers: [server1, server2],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false
        )

        let config = try SingBoxConfigBuilder.build(input: input)
        let selector = try #require(config.outbounds.first(where: { $0.tag == SingBoxConfigBuilder.proxyGroupTag }))
        #expect(selector.default == SingBoxConfigBuilder.outboundTag(for: id1))
        #expect(selector.outbounds?.contains(SingBoxConfigBuilder.outboundTag(for: id1)) == true)
        #expect(selector.outbounds?.contains(SingBoxConfigBuilder.outboundTag(for: id2)) == true)
        #expect(selector.outbounds?.contains(SingBoxConfigBuilder.autoGroupTag) == true)

        let json = try SingBoxConfigBuilder.buildJSON(input: input)
        var error: NSError?
        #expect(LibboxCheckConfig(json, &error), "LibboxCheckConfig failed: \(error?.localizedDescription ?? "unknown")")
    }

    @Test func seamlessSwitchRequiresConnectionAndMembership() {
        let id1 = UUID()
        let id2 = UUID()
        let groups = [
            TunnelOutboundGroup(
                tag: SingBoxConfigBuilder.proxyGroupTag,
                type: "selector",
                selectable: true,
                selected: SingBoxConfigBuilder.outboundTag(for: id1),
                items: [
                    TunnelOutboundItem(tag: SingBoxConfigBuilder.autoGroupTag, type: "urltest"),
                    TunnelOutboundItem(tag: SingBoxConfigBuilder.outboundTag(for: id1), type: "shadowsocks")
                ]
            )
        ]

        #expect(TunnelCommandService.shouldUseSeamlessSwitch(isCommandConnected: true, groups: groups, targetServerID: id1))
        #expect(!TunnelCommandService.shouldUseSeamlessSwitch(isCommandConnected: true, groups: groups, targetServerID: id2))
        #expect(!TunnelCommandService.shouldUseSeamlessSwitch(isCommandConnected: false, groups: groups, targetServerID: id1))
    }

    @Test func mapsGroupLatenciesOnlyForPositiveNodeDelays() {
        let id1 = UUID()
        let id2 = UUID()
        let id3 = UUID()
        let groups = [
            TunnelOutboundGroup(
                tag: SingBoxConfigBuilder.autoGroupTag,
                type: "urltest",
                selectable: false,
                selected: SingBoxConfigBuilder.outboundTag(for: id1),
                items: [
                    TunnelOutboundItem(tag: SingBoxConfigBuilder.outboundTag(for: id1), type: "shadowsocks", urlTestDelayMs: 42),
                    TunnelOutboundItem(tag: SingBoxConfigBuilder.outboundTag(for: id2), type: "vless", urlTestDelayMs: 0),
                    TunnelOutboundItem(tag: SingBoxConfigBuilder.outboundTag(for: id3), type: "trojan", urlTestDelayMs: -1),
                    TunnelOutboundItem(tag: "direct", type: "direct", urlTestDelayMs: 12),
                    TunnelOutboundItem(tag: "auto", type: "urltest", urlTestDelayMs: 42)
                ]
            )
        ]

        let mapped = TunnelCommandService.mapGroupLatencies(groups)
        #expect(mapped.count == 1)
        #expect(mapped[id1] == 42)
        #expect(mapped[id2] == nil)
        #expect(mapped[id3] == nil)
    }

    @Test func resolvesDisplayOutboundNames() {
        let id1 = UUID()
        let unknownID = UUID(uuidString: "12345678-0000-4000-8000-000000000000")!
        let proxies = [makeSSServer(id: id1, name: "HK-Edge-01")]

        #expect(TunnelCommandService.resolveDisplayOutboundName(outboundTag: "direct", proxies: proxies) == "DIRECT")
        #expect(TunnelCommandService.resolveDisplayOutboundName(outboundTag: "proxy", proxies: proxies) == "PROXY")
        #expect(TunnelCommandService.resolveDisplayOutboundName(outboundTag: "auto", proxies: proxies) == "AUTO")
        #expect(TunnelCommandService.resolveDisplayOutboundName(
            outboundTag: SingBoxConfigBuilder.outboundTag(for: id1),
            proxies: proxies
        ) == "HK-Edge-01")
        #expect(TunnelCommandService.resolveDisplayOutboundName(
            outboundTag: SingBoxConfigBuilder.outboundTag(for: unknownID),
            proxies: proxies
        ) == "node-12345678")
        #expect(TunnelCommandService.resolveDisplayOutboundName(outboundTag: "custom-tag", proxies: proxies) == "custom-tag")
    }

    @Test func sanitizesANSIAndSensitiveTokensInLogs() {
        let raw = "\u{001B}[32mINFO\u{001B}[0m dial password=supersecret token:abcd1234 pbk=keyval"
        let cleaned = TunnelCommandService.sanitizeLogMessage(raw)
        #expect(!cleaned.contains("\u{001B}"))
        #expect(!cleaned.contains("supersecret"))
        #expect(!cleaned.contains("abcd1234"))
        #expect(!cleaned.contains("keyval"))
        #expect(cleaned.contains("password=***"))
        #expect(cleaned.contains("token:***"))
        #expect(cleaned.contains("pbk=***"))
    }

    @Test func computesLANProxyModeAcrossVPNStates() {
        #expect(RuntimeCoordinator.computeLANProxyMode(
            vpnStatus: .disconnected,
            allowLAN: true,
            localProxyPort: 7890
        ) == .stopped)

        #expect(RuntimeCoordinator.computeLANProxyMode(
            vpnStatus: .disconnected,
            allowLAN: false,
            localProxyPort: 7890
        ) == .stopped)

        #expect(RuntimeCoordinator.computeLANProxyMode(
            vpnStatus: .connected,
            allowLAN: true,
            localProxyPort: 7891
        ) == .vpnMixedInbound(port: 7891))

        #expect(RuntimeCoordinator.computeLANProxyMode(
            vpnStatus: .connected,
            allowLAN: false,
            localProxyPort: 7891
        ) == .stopped)

        #expect(RuntimeCoordinator.computeLANProxyMode(
            vpnStatus: .connecting,
            allowLAN: true,
            localProxyPort: 7892
        ) == .vpnMixedInbound(port: 7892))
    }
}
#endif
