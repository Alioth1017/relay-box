#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation
import SwiftUI
import Libbox

struct Phase8HiddifyUITests {
    private func makeVLESSServer(flow: String? = nil) -> ProxyServer {
        var server = ProxyServer(name: "🇭🇰 HK-01", type: .vless, host: "example.com", port: 443)
        server.uuid = "00000000-0000-4000-8000-000000000001"
        server.enableTLS = true
        server.serverName = "example.com"
        server.flow = flow
        return server
    }

    private func makeDummyWARP(enabled: Bool = true, mode: WARPChainMode = .proxyOverWarp) -> WARPConfig {
        WARPConfig(
            enabled: enabled,
            mode: mode,
            privateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            peerPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            endpointHost: "engage.cloudflareclient.com",
            endpointPort: 2408,
            localAddresses: ["172.16.0.2/32"],
            reserved: [0, 0, 0]
        )
    }

    private func assertValidSingBoxJSON(_ json: String) throws {
        var error: NSError?
        let ok = LibboxCheckConfig(json, &error)
        #expect(ok, "LibboxCheckConfig failed: \(error?.localizedDescription ?? "unknown error")")
    }

    @Test func appThemeModeColorSchemesAndTrueBlackFlags() {
        #expect(AppThemeMode.system.preferredColorScheme == nil)
        #expect(!AppThemeMode.system.isTrueBlack)
        #expect(AppThemeMode.light.preferredColorScheme == .light)
        #expect(!AppThemeMode.light.isTrueBlack)
        #expect(AppThemeMode.dark.preferredColorScheme == .dark)
        #expect(!AppThemeMode.dark.isTrueBlack)
        #expect(AppThemeMode.trueBlack.preferredColorScheme == .dark)
        #expect(AppThemeMode.trueBlack.isTrueBlack)
    }

    @Test func themeManagerPersistsModeInIsolatedDefaults() {
        let suiteName = "test.hiddify.theme.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let initial = ThemeManager(defaults: defaults)
        #expect(initial.mode == .system)

        initial.mode = .trueBlack
        let reloaded = ThemeManager(defaults: defaults)
        #expect(reloaded.mode == .trueBlack)
        #expect(reloaded.isTrueBlack)

        reloaded.mode = .light
        let reloadedAgain = ThemeManager(defaults: defaults)
        #expect(reloadedAgain.mode == .light)
        #expect(reloadedAgain.preferredColorScheme == .light)
    }

    @Test func protocolTagHelperBuildsConciseSummaries() {
        var vlessReality = ProxyServer(name: "N1", type: .vless, host: "example.com", port: 443)
        vlessReality.realityPublicKey = "dummy-key"
        vlessReality.transportType = "grpc"
        #expect(ProtocolTagHelper.summary(for: vlessReality) == "VLESS · REALITY · gRPC")

        var vlessTLS = ProxyServer(name: "N2", type: .vless, host: "example.com", port: 443)
        vlessTLS.enableTLS = true
        vlessTLS.transportType = "ws"
        vlessTLS.tlsFragment = true
        #expect(ProtocolTagHelper.summary(for: vlessTLS) == "VLESS · TLS · WS · FRAG")

        #expect(ProtocolTagHelper.summary(for: ProxyServer(name: "N3", type: .hysteria2, host: "example.com", port: 443)) == "Hysteria2")
        #expect(ProtocolTagHelper.summary(for: ProxyServer(name: "N4", type: .tuic, host: "example.com", port: 443)) == "TUIC")
        #expect(ProtocolTagHelper.summary(for: ProxyServer(name: "N5", type: .wireguard, host: "example.com", port: 51820)) == "WireGuard")
        #expect(ProtocolTagHelper.summary(for: ProxyServer(name: "N6", type: .shadowsocks, host: "example.com", port: 8388)) == "SS")
    }

    @Test func flagHelperInfersFlagsFromCommonRegionCodes() {
        #expect(HiddifyFlagHelper.flag(for: "香港 HK-01") == "🇭🇰")
        #expect(HiddifyFlagHelper.flag(for: "Tokyo JP-02") == "🇯🇵")
        #expect(HiddifyFlagHelper.flag(for: "SG Streaming") == "🇸🇬")
        #expect(HiddifyFlagHelper.flag(for: "US West") == "🇺🇸")
        #expect(HiddifyFlagHelper.flag(for: "Custom Server") == "🌐")
    }

    @Test func regionPresetsAndRouteOptionsPassLibboxCheck() throws {
        for region in RegionPreset.allCases {
            let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
                selectedServer: makeVLESSServer(),
                runningMode: .config,
                rules: [Rule(type: .match, value: "", policy: .proxy)],
                udpForwarding: true,
                ipv6Support: false,
                upstreamDNS: "local",
                options: SingBoxCompileOptions(
                    enableBuiltinRuleSets: true,
                    regionPreset: region,
                    blockAds: true,
                    bypassLAN: true,
                    resolveDestination: region == .ir
                )
            ))
            try assertValidSingBoxJSON(json)
        }
    }

    @Test func warpChainModesPassLibboxCheckAndRedactPrivateKey() throws {
        for mode in WARPChainMode.allCases {
            let json = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
                selectedServer: makeVLESSServer(),
                runningMode: .config,
                rules: [],
                udpForwarding: true,
                ipv6Support: false,
                upstreamDNS: "local",
                options: SingBoxCompileOptions(warp: makeDummyWARP(enabled: true, mode: mode))
            ))
            try assertValidSingBoxJSON(json)
            let redacted = SingBoxConfigBuilder.redactSecrets(in: json)
            #expect(!redacted.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="))
            #expect(!redacted.contains("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="))
        }

        // Unconfigured WARP enabled must gracefully skip endpoint and remain valid
        let unconfiguredJSON = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: makeVLESSServer(),
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            upstreamDNS: "local",
            options: SingBoxCompileOptions(warp: WARPConfig(enabled: true, mode: .proxyOverWarp))
        ))
        try assertValidSingBoxJSON(unconfiguredJSON)
        #expect(!unconfiguredJSON.contains("\"tag\":\"warp\""))
    }

    @Test func globalTLSFragmentMuxAndTunOptionsPassLibboxCheck() throws {
        let regularConfig = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: makeVLESSServer(flow: nil),
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: true,
            upstreamDNS: "local",
            options: SingBoxCompileOptions(
                tunStack: "mixed",
                mtu: 4064,
                strictRoute: true,
                dnsStrategy: "prefer_ipv4",
                independentDNSCache: false,
                globalTLSFragment: true,
                globalTLSRecordFragment: true,
                globalMuxEnabled: true,
                globalMuxProtocol: "h2mux",
                globalMuxPadding: true
            )
        ))
        #expect(regularConfig.inbounds[0].stack == "mixed")
        #expect(regularConfig.inbounds[0].mtu == 4064)
        #expect(regularConfig.dns.independentCache == false)
        let node = try #require(regularConfig.outbounds.first(where: { $0.type == "vless" }))
        #expect(node.tls?.fragment == true)
        #expect(node.tls?.recordFragment == true)
        #expect(node.multiplex?.enabled == true)

        let regularJSON = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: makeVLESSServer(flow: nil),
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: true,
            upstreamDNS: "local",
            options: SingBoxCompileOptions(
                tunStack: "system",
                mtu: 1500,
                globalTLSFragment: true,
                globalMuxEnabled: true
            )
        ))
        try assertValidSingBoxJSON(regularJSON)

        // Vision flow must still skip global Mux
        let visionConfig = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: makeVLESSServer(flow: "xtls-rprx-vision"),
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            upstreamDNS: "local",
            options: SingBoxCompileOptions(globalMuxEnabled: true)
        ))
        let visionNode = try #require(visionConfig.outbounds.first(where: { $0.type == "vless" }))
        #expect(visionNode.multiplex == nil)
    }

    @Test func profileRepositoryPersistsHiddifySettingsRoundTrip() {
        let suiteName = "test.hiddify.profile.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let secretStore = InMemorySecretStore()
        let repo = ProfileRepository(defaults: defaults, secretStore: secretStore)
        let profileId = UUID()
        let pinnedId = UUID()

        var snapshot = AppSettingsSnapshot()
        snapshot.activeProfileId = profileId
        snapshot.regionPreset = .ru
        snapshot.blockAds = false
        snapshot.bypassLAN = false
        snapshot.resolveDestination = true
        snapshot.warpEnabled = true
        snapshot.warpChainMode = .warpOverProxy
        snapshot.globalTLSFragment = true
        snapshot.globalMuxEnabled = true
        snapshot.globalMuxProtocol = "yamux"
        snapshot.tunStack = "mixed"
        snapshot.tunMTU = 4064
        snapshot.strictRoute = false
        snapshot.pinnedServerIds = [pinnedId]
        snapshot.proxyGridMode = false
        repo.saveSettings(snapshot)

        let loaded = repo.loadSettings()
        #expect(loaded.activeProfileId == profileId)
        #expect(loaded.regionPreset == .ru)
        #expect(loaded.blockAds == false)
        #expect(loaded.bypassLAN == false)
        #expect(loaded.resolveDestination == true)
        #expect(loaded.warpEnabled == true)
        #expect(loaded.warpChainMode == .warpOverProxy)
        #expect(loaded.globalTLSFragment == true)
        #expect(loaded.globalMuxEnabled == true)
        #expect(loaded.globalMuxProtocol == "yamux")
        #expect(loaded.tunStack == "mixed")
        #expect(loaded.tunMTU == 4064)
        #expect(loaded.strictRoute == false)
        #expect(loaded.pinnedServerIds == [pinnedId])
        #expect(loaded.proxyGridMode == false)
    }
}
#endif
