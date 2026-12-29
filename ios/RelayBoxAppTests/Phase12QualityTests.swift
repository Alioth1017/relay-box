#if canImport(Testing)
import Foundation
import Libbox
import Testing
@testable import RelayBoxApp

struct Phase12QualityTests {
    private func requireSendable<T: Sendable>(_ type: T.Type) {}

    @Test func allServiceAndStorageDTOsConformToSendable() {
        requireSendable(AppSettingsSnapshot.self)
        requireSendable(SubscriptionFetchResult.self)
        requireSendable(ExitIPInfo.self)
        requireSendable(WARPRegistrationResult.self)
        requireSendable(WARPRegistrationError.self)
        requireSendable(TunnelDiagnosticRecord.self)
        requireSendable(SingBoxConfiguration.self)
        requireSendable(SingBoxOutbound.self)
        requireSendable(SingBoxEndpoint.self)
        requireSendable(SingBoxRoute.self)
        requireSendable(SingBoxDNS.self)
        requireSendable(SingBoxInbound.self)
        requireSendable(SingBoxCompileInput.self)
        requireSendable(SingBoxCompileOptions.self)
        requireSendable(SingBoxConfigError.self)
    }

    @Test func singBoxOutboundBuilderSplitPreservesAllProtocolsAndWARPChains() throws {
        let ssKey = Data(repeating: 0x11, count: 16).base64EncodedString()
        let privateKey32 = Data(repeating: 0x22, count: 32).base64EncodedString()
        let peerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
        let realityPublicKey = peerPublicKey
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")

        var ss = ProxyServer(name: "SS Node", type: .shadowsocks, host: "ss.example.com", port: 8388)
        ss.method = "2022-blake3-aes-128-gcm"
        ss.password = ssKey

        var vless = ProxyServer(name: "VLESS Reality Node", type: .vless, host: "vless.example.com", port: 443)
        vless.uuid = "12345678-1234-1234-1234-123456789abc"
        vless.flow = "xtls-rprx-vision"
        vless.enableTLS = true
        vless.serverName = "www.microsoft.com"
        vless.tlsFingerprint = "chrome"
        vless.realityPublicKey = realityPublicKey
        vless.realityShortId = "0123456789abcdef"

        var hy2 = ProxyServer(name: "Hysteria2 Node", type: .hysteria2, host: "hy2.example.com", port: 443)
        hy2.password = "hy2-test-password"
        hy2.enableTLS = true
        hy2.serverName = "hy2.example.com"
        hy2.upMbps = 50
        hy2.downMbps = 100
        hy2.obfsType = "salamander"
        hy2.obfsPassword = "obfs-test-password"

        var tuic = ProxyServer(name: "TUIC Node", type: .tuic, host: "tuic.example.com", port: 443)
        tuic.uuid = "87654321-4321-4321-4321-cba987654321"
        tuic.password = "tuic-test-password"
        tuic.enableTLS = true
        tuic.serverName = "tuic.example.com"
        tuic.alpn = ["h3"]

        var wg = ProxyServer(name: "WireGuard Node", type: .wireguard, host: "wg.example.com", port: 51820)
        wg.wgPrivateKey = privateKey32
        wg.wgPeerPublicKey = peerPublicKey
        wg.wgLocalAddress = ["172.16.0.3/32"]
        wg.wgMTU = 1280

        let candidates = [ss, vless, hy2, tuic, wg]
        let selectedTag = SingBoxConfigBuilder.outboundTag(for: ss.id)

        for mode in [WARPChainMode.proxyOverWarp, WARPChainMode.warpOverProxy] {
            let warp = WARPConfig(
                enabled: true,
                mode: mode,
                privateKey: privateKey32,
                peerPublicKey: peerPublicKey,
                endpointHost: "engage.cloudflareclient.com",
                endpointPort: 2408,
                localAddresses: ["172.16.0.2/32"],
                reserved: [1, 2, 3]
            )
            let options = SingBoxCompileOptions(warp: warp)
            let input = SingBoxCompileInput(
                selectedServer: ss,
                candidateServers: candidates,
                runningMode: .config,
                rules: [],
                udpForwarding: true,
                ipv6Support: false,
                options: options
            )

            let config = try SingBoxConfigBuilder.build(input: input)
            let json = try SingBoxConfigBuilder.buildJSON(input: input)

            var libboxError: NSError?
            let valid = LibboxCheckConfig(json, &libboxError)
            #expect(valid, "LibboxCheckConfig failed for \(mode.rawValue): \(libboxError?.localizedDescription ?? "unknown")")
            #expect(libboxError == nil)

            let outboundTypes = Set(config.outbounds.map(\.type))
            #expect(outboundTypes.contains("shadowsocks"))
            #expect(outboundTypes.contains("vless"))
            #expect(outboundTypes.contains("hysteria2"))
            #expect(outboundTypes.contains("tuic"))
            #expect(outboundTypes.contains("selector"))
            #expect(outboundTypes.contains("urltest"))
            #expect(outboundTypes.contains("direct"))

            let endpoints = config.endpoints ?? []
            let wgTag = SingBoxConfigBuilder.outboundTag(for: wg.id)
            let wgEndpoint = endpoints.first(where: { $0.tag == wgTag })
            let warpEndpoint = endpoints.first(where: { $0.tag == SingBoxConfigBuilder.warpEndpointTag })
            let selector = config.outbounds.first(where: { $0.tag == SingBoxConfigBuilder.proxyGroupTag })

            #expect(wgEndpoint != nil)
            #expect(warpEndpoint != nil)

            let nodeOutbounds = config.outbounds.filter { $0.tag.hasPrefix(SingBoxConfigBuilder.nodeTagPrefix) }
            #expect(nodeOutbounds.count == 4)

            switch mode {
            case .proxyOverWarp:
                #expect(warpEndpoint?.detour == selectedTag)
                #expect(selector?.default == SingBoxConfigBuilder.warpEndpointTag)
                #expect(nodeOutbounds.allSatisfy { $0.detour == nil })
                #expect(wgEndpoint?.detour == nil)
            case .warpOverProxy:
                #expect(warpEndpoint?.detour == nil)
                #expect(selector?.default == selectedTag)
                #expect(nodeOutbounds.allSatisfy { $0.detour == SingBoxConfigBuilder.warpEndpointTag })
                #expect(wgEndpoint?.detour == SingBoxConfigBuilder.warpEndpointTag)
            case .standalone:
                Issue.record("Unexpected mode in test loop")
            }
        }
    }

    @Test func connectionMonitorFormatsConcurrentlyWithoutCrashing() async {
        let values: [Double] = [0, 1024, 1_048_576, -50, .nan, .infinity]
        let expected = values.map { ConnectionMonitor.formatBytes($0) }
        #expect(expected.allSatisfy { !$0.isEmpty })

        let iterationsPerValue = 16
        let results = await withTaskGroup(of: (Int, String).self) { group in
            for _ in 0..<iterationsPerValue {
                for (index, value) in values.enumerated() {
                    group.addTask {
                        (index, ConnectionMonitor.formatBytes(value))
                    }
                }
            }

            var collected: [(Int, String)] = []
            collected.reserveCapacity(values.count * iterationsPerValue)
            for await item in group {
                collected.append(item)
            }
            return collected
        }

        #expect(results.count == values.count * iterationsPerValue)
        for (index, formatted) in results {
            #expect(!formatted.isEmpty)
            #expect(formatted == expected[index])
        }
    }
}
#endif
