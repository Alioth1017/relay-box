#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation
import SwiftUI
import UIKit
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

    @MainActor
    @Test func navigationControllerProxyPopsMultiLevelStackAndIgnoresStaleNonTopTap() {
        let root = UIViewController()
        let level2 = UIViewController()
        let level3 = UIViewController()
        let nav = UINavigationController(rootViewController: root)
        nav.setViewControllers([root, level2, level3], animated: false)

        func makeProxy(for host: UIViewController) -> HiddifyNavigationControllerProxy {
            let bridge = UIViewController()
            host.addChild(bridge)
            host.view.addSubview(bridge.view)
            bridge.didMove(toParent: host)
            let proxy = HiddifyNavigationControllerProxy()
            proxy.attach(bridge)
            return proxy
        }

        let proxyRoot = makeProxy(for: root)
        let proxyLevel2 = makeProxy(for: level2)
        let proxyLevel3 = makeProxy(for: level3)

        #expect(nav.viewControllers.count == 3)
        // Stale tap from non-top level2 must be swallowed without popping level3.
        #expect(proxyLevel2.pop(animated: false) == true)
        #expect(nav.viewControllers.count == 3)
        #expect(nav.topViewController === level3)

        // Popping top level3 drops count 3 -> 2.
        #expect(proxyLevel3.pop(animated: false) == true)
        #expect(nav.viewControllers.count == 2)
        #expect(nav.topViewController === level2)

        // Popping top level2 drops count 2 -> 1.
        #expect(proxyLevel2.pop(animated: false) == true)
        #expect(nav.viewControllers.count == 1)
        #expect(nav.topViewController === root)

        // At root, pop returns false and keeps count 1.
        #expect(proxyRoot.pop(animated: false) == false)
        #expect(nav.viewControllers.count == 1)
    }

    @MainActor
    @Test func swipeBackDelegatePersistsAcrossMultiLevelPops() throws {
        let root = UIViewController()
        let level2 = UIViewController()
        let level3 = UIViewController()
        let nav = UINavigationController(rootViewController: root)
        nav.setViewControllers([root, level2, level3], animated: false)

        HiddifySwipeBackDelegate.install(on: nav)
        let gesture = try #require(nav.interactivePopGestureRecognizer)
        #expect(gesture.isEnabled == true)
        let delegate = try #require(gesture.delegate)
        #expect(delegate.gestureRecognizerShouldBegin?(gesture) == true)

        nav.popViewController(animated: false)
        #expect(nav.viewControllers.count == 2)
        #expect(gesture.delegate != nil)
        #expect(gesture.delegate?.gestureRecognizerShouldBegin?(gesture) == true)

        nav.popViewController(animated: false)
        #expect(nav.viewControllers.count == 1)
        #expect(gesture.delegate?.gestureRecognizerShouldBegin?(gesture) == false)
    }

    @Test func pageHeaderLeadingFlags() {
        #expect(!HiddifyPageHeaderLeading.none.isBack)
        #expect(!HiddifyPageHeaderLeading.none.isClose)
        #expect(!HiddifyPageHeaderLeading.none.hasLeadingButton)

        #expect(HiddifyPageHeaderLeading.back.isBack)
        #expect(!HiddifyPageHeaderLeading.back.isClose)
        #expect(HiddifyPageHeaderLeading.back.hasLeadingButton)

        #expect(!HiddifyPageHeaderLeading.close.isBack)
        #expect(HiddifyPageHeaderLeading.close.isClose)
        #expect(HiddifyPageHeaderLeading.close.hasLeadingButton)

        let custom = HiddifyPageHeaderLeading.custom(systemName: "arrow.left") {}
        #expect(!custom.isBack)
        #expect(!custom.isClose)
        #expect(custom.hasLeadingButton)
    }

    @Test func proxiesFilterStripVisibilityAndResolution() throws {
        let url1 = try #require(URL(string: "https://sub1.example.com/feed"))
        let url2 = try #require(URL(string: "https://sub2.example.com/feed"))
        let sub1 = ServerSubscription(url: url1, name: "Sub 1")
        let sub2 = ServerSubscription(url: url2, name: "Sub 2")
        let manual = makeVLESSServer()
        let missingId = UUID()

        // 0 subscriptions + 0 manual nodes
        #expect(!HiddifyProxiesView.shouldShowFilterStrip(subscriptions: [], manualProxies: []))
        #expect(HiddifyProxiesView.resolvedFilter(selected: .all, subscriptions: [], manualProxies: []) == .all)

        // 1 subscription + 0 manual nodes
        #expect(!HiddifyProxiesView.shouldShowFilterStrip(subscriptions: [sub1], manualProxies: []))
        #expect(HiddifyProxiesView.initialFilter(activeProfileId: sub1.id, subscriptions: [sub1], manualProxies: []) == .all)
        #expect(HiddifyProxiesView.resolvedFilter(selected: .subscription(sub1.id), subscriptions: [sub1], manualProxies: []) == .all)

        // 0 subscriptions + 1 manual node
        #expect(!HiddifyProxiesView.shouldShowFilterStrip(subscriptions: [], manualProxies: [manual]))
        #expect(HiddifyProxiesView.resolvedFilter(selected: .local, subscriptions: [], manualProxies: [manual]) == .all)

        // 1 subscription + 1 manual node
        #expect(HiddifyProxiesView.shouldShowFilterStrip(subscriptions: [sub1], manualProxies: [manual]))
        #expect(HiddifyProxiesView.resolvedFilter(selected: .subscription(sub1.id), subscriptions: [sub1], manualProxies: [manual]) == .subscription(sub1.id))
        #expect(HiddifyProxiesView.resolvedFilter(selected: .local, subscriptions: [sub1], manualProxies: [manual]) == .local)
        #expect(HiddifyProxiesView.resolvedFilter(selected: .subscription(missingId), subscriptions: [sub1], manualProxies: [manual]) == .all)

        // 2 subscriptions + 0 manual nodes
        #expect(HiddifyProxiesView.shouldShowFilterStrip(subscriptions: [sub1, sub2], manualProxies: []))
        #expect(HiddifyProxiesView.initialFilter(activeProfileId: sub2.id, subscriptions: [sub1, sub2], manualProxies: []) == .subscription(sub2.id))
        #expect(HiddifyProxiesView.resolvedFilter(selected: .local, subscriptions: [sub1, sub2], manualProxies: []) == .all)
        // Deleting sub2 falls back to .all
        #expect(HiddifyProxiesView.resolvedFilter(selected: .subscription(sub2.id), subscriptions: [sub1], manualProxies: []) == .all)
    }

    @MainActor
    @Test func sheetBackgroundModifierProvidesEnvironmentObjectsBeforeParentPropagation() {
        let backupHost = UIHostingController(rootView: BackupRestoreSheetView().hiddifySheetBackground())
        backupHost.loadViewIfNeeded()
        backupHost.view.frame = CGRect(x: 0, y: 0, width: 390, height: 600)
        backupHost.view.setNeedsLayout()
        backupHost.view.layoutIfNeeded()
        #expect(backupHost.view.bounds.width == 390)

        let switcherHost = UIHostingController(
            rootView: HiddifyQuickNodeSwitcherSheet(onOpenAllNodes: {}).hiddifySheetBackground()
        )
        switcherHost.loadViewIfNeeded()
        switcherHost.view.frame = CGRect(x: 0, y: 0, width: 390, height: 600)
        switcherHost.view.setNeedsLayout()
        switcherHost.view.layoutIfNeeded()
        #expect(switcherHost.view.bounds.width == 390)
    }
}
#endif
