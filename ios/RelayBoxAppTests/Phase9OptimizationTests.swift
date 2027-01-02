#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation
import CoreImage
import CoreImage.CIFilterBuiltins
import UIKit
import Libbox

struct Phase9OptimizationTests {
    @Test func profileRepositoryMigratesAndIsolatesWARPPrivateKeyInSecretStore() {
        let suiteName = "test.phase9.keychain.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let secretStore = InMemorySecretStore()
        // Seed legacy plaintext key in UserDefaults
        defaults.set("LEGACY_KEY_MATERIAL_PLACEHOLDER=", forKey: "warp_private_key")

        let repo = ProfileRepository(defaults: defaults, secretStore: secretStore)
        let loaded = repo.loadSettings()
        #expect(loaded.warpPrivateKey == "LEGACY_KEY_MATERIAL_PLACEHOLDER=")
        // Must have been scrubbed from plaintext UserDefaults and written to secret store
        #expect(defaults.string(forKey: "warp_private_key") == nil)
        #expect(secretStore.readSecret(account: "warp_private_key") == "LEGACY_KEY_MATERIAL_PLACEHOLDER=")

        // Updating via saveSettings stores in secretStore only
        var updated = loaded
        updated.warpPrivateKey = "NEW_KEY_MATERIAL_PLACEHOLDER="
        updated.autoPingAfterImport = false
        updated.enableLiveActivity = false
        repo.saveSettings(updated)

        #expect(defaults.string(forKey: "warp_private_key") == nil)
        #expect(secretStore.readSecret(account: "warp_private_key") == "NEW_KEY_MATERIAL_PLACEHOLDER=")

        let reloaded = repo.loadSettings()
        #expect(reloaded.warpPrivateKey == "NEW_KEY_MATERIAL_PLACEHOLDER=")
        #expect(reloaded.autoPingAfterImport == false)
        #expect(reloaded.enableLiveActivity == false)

        // Clearing key removes from both stores
        updated.warpPrivateKey = ""
        repo.saveSettings(updated)
        #expect(secretStore.readSecret(account: "warp_private_key") == nil)
        #expect(defaults.string(forKey: "warp_private_key") == nil)
    }

    @Test func warpRegistrationParserExtractsKeysEndpointsAddressesAndReserved() throws {
        // 3 bytes [12, 34, 56] base64 = "DCI4"
        let clientID = Data([12, 34, 56]).base64EncodedString()
        let json = """
        {
          "config": {
            "client_id": "\(clientID)",
            "peers": [
              {
                "public_key": "PEER_PUBLIC_KEY_DUMMY=",
                "endpoint": { "host": "162.159.192.1:2408" }
              }
            ],
            "interface": {
              "addresses": {
                "v4": "172.16.0.2",
                "v6": "2606:4700:110:8a00::1"
              }
            }
          }
        }
        """

        let result = try WARPRegistrationService.parseRegistrationResponse(
            data: Data(json.utf8),
            privateKeyBase64: "PRIV_DUMMY="
        )
        #expect(result.privateKey == "PRIV_DUMMY=")
        #expect(result.peerPublicKey == "PEER_PUBLIC_KEY_DUMMY=")
        #expect(result.endpointHost == "162.159.192.1")
        #expect(result.endpointPort == 2408)
        #expect(result.localAddress == "172.16.0.2/32, 2606:4700:110:8a00::1/128")
        #expect(result.reserved == "12,34,56")

        #expect(throws: WARPRegistrationError.self) {
            _ = try WARPRegistrationService.parseRegistrationResponse(
                data: Data("{\"invalid\":true}".utf8),
                privateKeyBase64: "PRIV_DUMMY="
            )
        }
    }

    @Test func exitIPTraceParserHandlesIPv4IPv6MaskingAndFlags() throws {
        let traceV4 = """
        fl=12f34
        ip=198.51.100.42
        loc=jp
        warp=on
        """
        let infoV4 = try #require(ExitIPCheckService.parseCloudflareTrace(traceV4, locale: Locale(identifier: "en_US")))
        #expect(infoV4.ip == "198.51.100.42")
        #expect(infoV4.maskedIP == "198.51.100.***")
        #expect(infoV4.countryCode == "JP")
        #expect(infoV4.flagEmoji == "🇯🇵")
        #expect(infoV4.isWARPActive)

        let traceV6 = """
        ip=2001:db8:85a3:0:0:8a2e:370:7334
        loc=us
        warp=off
        """
        let infoV6 = try #require(ExitIPCheckService.parseCloudflareTrace(traceV6, locale: Locale(identifier: "en_US")))
        #expect(infoV6.maskedIP == "2001:db8::****")
        #expect(infoV6.flagEmoji == "🇺🇸")
        #expect(!infoV6.isWARPActive)

        let tracePlus = """
        ip=203.0.113.7
        loc=sg
        warp=plus
        """
        let infoPlus = try #require(ExitIPCheckService.parseCloudflareTrace(tracePlus, locale: Locale(identifier: "en_US")))
        #expect(infoPlus.isWARPActive)
        #expect(infoPlus.flagEmoji == "🇸🇬")

        #expect(ExitIPCheckService.parseCloudflareTrace("loc=us\nwarp=off") == nil)
    }

    @Test func subscriptionServiceValidatesSafeHTTPURLs() {
        #expect(SubscriptionService.parseSafeHTTPURL("https://example.com/panel")?.absoluteString == "https://example.com/panel")
        #expect(SubscriptionService.parseSafeHTTPURL(" http://example.org/support ")?.absoluteString == "http://example.org/support")
        #expect(SubscriptionService.parseSafeHTTPURL("javascript:alert(1)") == nil)
        #expect(SubscriptionService.parseSafeHTTPURL("file:///etc/passwd") == nil)
        #expect(SubscriptionService.parseSafeHTTPURL("   ") == nil)
        #expect(SubscriptionService.parseSafeHTTPURL(nil) == nil)
    }

    @Test func widgetStateStoreRoundTripsAndConsumesPendingActionOnce() {
        let suiteName = "test.phase9.widget.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let state = WidgetVPNState(
            isConnected: true,
            statusKey: "connected",
            nodeName: "HK-01",
            modeName: "Config",
            warpActive: true,
            connectedDate: now,
            updatedAt: now,
            uplinkTotal: 1_024_000,
            downlinkTotal: 8_192_000,
            uplinkSpeed: 64_000,
            downlinkSpeed: 512_000
        )
        WidgetStateStore.save(state, defaults: defaults)
        #expect(WidgetStateStore.load(defaults: defaults) == state)
        #expect(state.totalTraffic == 9_216_000)

        WidgetStateStore.setPendingAction("connect", defaults: defaults)
        #expect(WidgetStateStore.consumePendingAction(defaults: defaults) == "connect")
        #expect(WidgetStateStore.consumePendingAction(defaults: defaults) == nil)
    }

    @Test func widgetVPNStateDecodesLegacyJSONAndChecksStructure() throws {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let legacy: [String: Any] = [
            "isConnected": true,
            "statusKey": "connected",
            "nodeName": "JP-01",
            "modeName": "Config",
            "warpActive": false,
            "connectedDate": now.timeIntervalSinceReferenceDate,
            "updatedAt": now.timeIntervalSinceReferenceDate
        ]
        let legacyData = try JSONSerialization.data(withJSONObject: legacy)
        let decoded = try decoder.decode(WidgetVPNState.self, from: legacyData)
        #expect(decoded.uplinkTotal == 0)
        #expect(decoded.downlinkTotal == 0)
        #expect(decoded.uplinkSpeed == 0)
        #expect(decoded.downlinkSpeed == 0)
        #expect(decoded.totalTraffic == 0)

        var trafficOnly = decoded
        trafficOnly.downlinkTotal = 50_000
        trafficOnly.uplinkTotal = 12_000
        trafficOnly.updatedAt = now.addingTimeInterval(5)
        #expect(trafficOnly.hasSameStructure(as: decoded))

        var differentNode = decoded
        differentNode.nodeName = "SG-01"
        #expect(!differentNode.hasSameStructure(as: decoded))

        var differentMode = decoded
        differentMode.modeName = "Global"
        #expect(!differentMode.hasSameStructure(as: decoded))

        var differentWarp = decoded
        differentWarp.warpActive = true
        #expect(!differentWarp.hasSameStructure(as: decoded))

        let encoded = try encoder.encode(trafficOnly)
        let roundTripped = try decoder.decode(WidgetVPNState.self, from: encoded)
        #expect(roundTripped == trafficOnly)
    }

    @Test func widgetTrafficFormatterFormatsAndThrottlesCorrectly() {
        #expect(WidgetTrafficFormatter.formatBytes(-10) == "0 B")
        #expect(WidgetTrafficFormatter.formatBytes(0) == "0 B")
        #expect(WidgetTrafficFormatter.formatBytes(512) == "512 B")
        #expect(WidgetTrafficFormatter.formatBytes(1024) == "1.0 KB")
        #expect(WidgetTrafficFormatter.formatBytes(150 * 1024) == "150 KB")
        #expect(WidgetTrafficFormatter.formatBytes(1_048_576) == "1.0 MB")
        #expect(WidgetTrafficFormatter.formatBytes(328 * 1_048_576) == "328 MB")
        #expect(WidgetTrafficFormatter.formatBytes(1_073_741_824) == "1.00 GB")

        #expect(WidgetTrafficFormatter.formatCompactBytes(-5) == "0B")
        #expect(WidgetTrafficFormatter.formatCompactBytes(512) == "512B")
        #expect(WidgetTrafficFormatter.formatCompactBytes(1000) == "1K")
        #expect(WidgetTrafficFormatter.formatCompactBytes(12 * 1024) == "12K")
        #expect(WidgetTrafficFormatter.formatCompactBytes(1000 * 1024) == "1.0M")
        #expect(WidgetTrafficFormatter.formatCompactBytes(Int64(1.5 * 1_048_576)) == "1.5M")
        #expect(WidgetTrafficFormatter.formatCompactBytes(42 * 1_048_576) == "42M")
        #expect(WidgetTrafficFormatter.formatCompactBytes(1000 * 1_048_576) == "1.0G")
        #expect(WidgetTrafficFormatter.formatCompactBytes(Int64(1.2 * 1_073_741_824)) == "1.2G")

        #expect(WidgetTrafficFormatter.formatUltraCompactBytes(-1) == "0B")
        #expect(WidgetTrafficFormatter.formatUltraCompactBytes(512) == "512B")
        #expect(WidgetTrafficFormatter.formatUltraCompactBytes(1000) == "1K")
        #expect(WidgetTrafficFormatter.formatUltraCompactBytes(1000 * 1024) == "1M")
        #expect(WidgetTrafficFormatter.formatUltraCompactBytes(Int64(3.4 * 1_048_576)) == "3M")
        #expect(WidgetTrafficFormatter.formatUltraCompactBytes(42 * 1_048_576) == "42M")
        #expect(WidgetTrafficFormatter.formatUltraCompactBytes(1000 * 1_048_576) == "1G")
        #expect(WidgetTrafficFormatter.formatUltraCompactBytes(Int64(1.2 * 1_073_741_824)) == "1G")

        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let base = WidgetVPNState(
            isConnected: true,
            statusKey: "connected",
            nodeName: "US-01",
            modeName: "Config",
            warpActive: false,
            connectedDate: t0,
            updatedAt: t0,
            uplinkTotal: 1000,
            downlinkTotal: 2000
        )

        #expect(WidgetTrafficFormatter.shouldPublishTrafficUpdate(
            previous: nil,
            previousTimestamp: nil,
            current: base,
            now: t0
        ))

        var bigDelta = base
        bigDelta.downlinkTotal += 20_000
        #expect(!WidgetTrafficFormatter.shouldPublishTrafficUpdate(
            previous: base,
            previousTimestamp: t0,
            current: bigDelta,
            now: t0.addingTimeInterval(1.0)
        ))
        #expect(WidgetTrafficFormatter.shouldPublishTrafficUpdate(
            previous: base,
            previousTimestamp: t0,
            current: bigDelta,
            now: t0.addingTimeInterval(3.5)
        ))

        var smallDelta = base
        smallDelta.uplinkTotal += 512
        #expect(!WidgetTrafficFormatter.shouldPublishTrafficUpdate(
            previous: base,
            previousTimestamp: t0,
            current: smallDelta,
            now: t0.addingTimeInterval(5.0)
        ))
        #expect(WidgetTrafficFormatter.shouldPublishTrafficUpdate(
            previous: base,
            previousTimestamp: t0,
            current: smallDelta,
            now: t0.addingTimeInterval(31.0)
        ))
        #expect(!WidgetTrafficFormatter.shouldPublishTrafficUpdate(
            previous: base,
            previousTimestamp: t0,
            current: base,
            now: t0.addingTimeInterval(45.0)
        ))

        var nodeChanged = base
        nodeChanged.nodeName = "HK-02"
        #expect(WidgetTrafficFormatter.shouldPublishTrafficUpdate(
            previous: base,
            previousTimestamp: t0,
            current: nodeChanged,
            now: t0.addingTimeInterval(0.2)
        ))
    }

    @Test func profileImportCoordinatorAndToastTokensAreConsistent() {
        #expect(!ProfileImportCoordinator.allowedImportContentTypes.isEmpty)
        let alert = AppAlertMessage(title: "Title", message: "Body")
        #expect(alert.title == "Title")
        #expect(alert.message == "Body")
        #expect(ToastView.ToastType.success.icon == "checkmark.circle.fill")
        #expect(ToastView.ToastType.info.icon == "info.circle.fill")
        #expect(ToastView.ToastType.error.icon == "xmark.circle.fill")
    }

    @Test func connectionMonitorFormatsBytesSafely() {
        #expect(!ConnectionMonitor.formatBytes(0).isEmpty)
        #expect(ConnectionMonitor.formatBytes(1024).contains("1"))
        #expect(ConnectionMonitor.formatBytes(1_048_576).contains("1"))
        #expect(ConnectionMonitor.formatBytes(-100) == ConnectionMonitor.formatBytes(0))
        #expect(ConnectionMonitor.formatBytes(.nan) == ConnectionMonitor.formatBytes(0))
        #expect(!ConnectionMonitor.formatBytes(.infinity).isEmpty)
    }

    @Test func autoSelectOutboundPersistsAndCompilesAsDefaultSelectorTag() throws {
        let suiteName = "test.batch1.autoselect.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let repo = ProfileRepository(defaults: defaults, secretStore: InMemorySecretStore())
        var settings = AppSettingsSnapshot()
        settings.autoSelectOutbound = true
        repo.saveSettings(settings)
        #expect(repo.loadSettings().autoSelectOutbound == true)

        var node1 = ProxyServer(name: "HK-1", type: .vless, host: "hk1.example.com", port: 443)
        node1.uuid = "00000000-0000-4000-8000-000000000001"
        node1.enableTLS = true
        var node2 = ProxyServer(name: "JP-1", type: .vless, host: "jp1.example.com", port: 443)
        node2.uuid = "00000000-0000-4000-8000-000000000002"
        node2.enableTLS = true

        let twoNodeConfig = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: node1,
            candidateServers: [node1, node2],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            upstreamDNS: "local",
            options: SingBoxCompileOptions(preferAutoOutbound: true)
        ))
        let twoNodeProxy = try #require(twoNodeConfig.outbounds.first(where: { $0.tag == SingBoxConfigBuilder.proxyGroupTag }))
        #expect(twoNodeProxy.default == SingBoxConfigBuilder.autoGroupTag)

        let twoNodeJSON = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: node1,
            candidateServers: [node1, node2],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            upstreamDNS: "local",
            options: SingBoxCompileOptions(preferAutoOutbound: true)
        ))
        var err1: NSError?
        #expect(LibboxCheckConfig(twoNodeJSON, &err1), "LibboxCheckConfig failed: \(err1?.localizedDescription ?? "")")

        let oneNodeConfig = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: node1,
            candidateServers: [node1],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            upstreamDNS: "local",
            options: SingBoxCompileOptions(preferAutoOutbound: true)
        ))
        let oneNodeProxy = try #require(oneNodeConfig.outbounds.first(where: { $0.tag == SingBoxConfigBuilder.proxyGroupTag }))
        #expect(oneNodeProxy.default == SingBoxConfigBuilder.outboundTag(for: node1.id))

        let oneNodeJSON = try SingBoxConfigBuilder.buildJSON(input: SingBoxCompileInput(
            selectedServer: node1,
            candidateServers: [node1],
            runningMode: .config,
            rules: [],
            udpForwarding: true,
            ipv6Support: false,
            upstreamDNS: "local",
            options: SingBoxCompileOptions(preferAutoOutbound: true)
        ))
        var err2: NSError?
        #expect(LibboxCheckConfig(oneNodeJSON, &err2), "LibboxCheckConfig failed: \(err2?.localizedDescription ?? "")")
    }

    @Test func latencyServiceFiresOnCompleteOnceForEmptyAndInvalidBatches() async {
        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            var completes = 0
            var results: [Int] = []
            func addComplete() { lock.lock(); completes += 1; lock.unlock() }
            func addResult(_ v: Int) { lock.lock(); results.append(v); lock.unlock() }
        }

        let service = LatencyService()
        let emptyCounter = Counter()
        await withCheckedContinuation { continuation in
            service.testLatencies(
                for: [],
                maxConcurrent: 4,
                timeout: 0.5,
                onResult: { _, v in emptyCounter.addResult(v) },
                onComplete: {
                    emptyCounter.addComplete()
                    continuation.resume()
                }
            )
        }
        #expect(emptyCounter.completes == 1)
        #expect(emptyCounter.results.isEmpty)

        let invalidCounter = Counter()
        let invalidServer = ProxyServer(name: "Bad", type: .shadowsocks, host: "example.com", port: 0)
        await withCheckedContinuation { continuation in
            service.testLatencies(
                for: [invalidServer],
                maxConcurrent: 4,
                timeout: 0.5,
                onResult: { _, v in invalidCounter.addResult(v) },
                onComplete: {
                    invalidCounter.addComplete()
                    continuation.resume()
                }
            )
        }
        #expect(invalidCounter.results == [-1])
        #expect(invalidCounter.completes == 1)
    }

    @Test func qrScannerDetectsGeneratedQRCodeAndRejectsBlankImage() throws {
        let expected = "vless://00000000-0000-4000-8000-000000000001@example.com:443#HK"
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(expected.utf8)
        filter.correctionLevel = "M"
        let output = try #require(filter.outputImage).transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        let context = CIContext()
        let cgImage = try #require(context.createCGImage(output, from: output.extent))
        let qrData = try #require(UIImage(cgImage: cgImage).pngData())
        #expect(QRScannerView.detectQRCode(in: qrData) == expected)

        let renderer = UIGraphicsImageRenderer(size: CGSize(width: 64, height: 64))
        let blankImage = renderer.image { ctx in
            UIColor.white.setFill()
            ctx.fill(CGRect(x: 0, y: 0, width: 64, height: 64))
        }
        let blankData = try #require(blankImage.pngData())
        #expect(QRScannerView.detectQRCode(in: blankData) == nil)
    }

    @Test func deleteAndRestoreServerHelpersPreserveOrderSelectionAndPin() {
        let s1 = ProxyServer(name: "A", type: .shadowsocks, host: "a.example.com", port: 443)
        let s2 = ProxyServer(name: "B", type: .shadowsocks, host: "b.example.com", port: 443)
        let s3 = ProxyServer(name: "C", type: .shadowsocks, host: "c.example.com", port: 443)

        let deleted = ConfigManager.applyDeleteServer(
            id: s2.id,
            proxies: [s1, s2, s3],
            selectedServerId: s2.id,
            pinnedServerIds: [s2.id, s3.id]
        )
        #expect(deleted.proxies.map(\.id) == [s1.id, s3.id])
        #expect(deleted.selectedServerId == s1.id)
        #expect(deleted.pinnedServerIds == [s3.id])

        let restored = ConfigManager.applyRestoreServer(
            s2,
            at: 1,
            wasSelected: true,
            wasPinned: true,
            proxies: deleted.proxies,
            selectedServerId: deleted.selectedServerId,
            pinnedServerIds: deleted.pinnedServerIds
        )
        #expect(restored.proxies.map(\.id) == [s1.id, s2.id, s3.id])
        #expect(restored.selectedServerId == s2.id)
        #expect(restored.pinnedServerIds == [s2.id, s3.id])
    }

    @Test func ruleFilteringAndPriorityReorderingPreserveIdentityAndBounds() {
        let fixedID = UUID()
        let r1 = Rule(id: fixedID, type: .domainSuffix, value: "apple.com", policy: .direct)
        let r2 = Rule(type: .geoIP, value: "CN", policy: .direct)
        let r3 = Rule(type: .domainKeyword, value: "openai", policy: .proxy)
        let rules = [r1, r2, r3]

        #expect(r1.id == fixedID)
        #expect(ConfigManager.filterRules(rules, query: "  ").count == 3)
        #expect(ConfigManager.filterRules(rules, query: "APPLE").map(\.id) == [r1.id])
        #expect(ConfigManager.filterRules(rules, query: "geoip").map(\.id) == [r2.id])
        #expect(ConfigManager.filterRules(rules, query: "proxy").map(\.id) == [r3.id])
        #expect(ConfigManager.filterRules(rules, query: "not-found").isEmpty)

        // Move to top
        let movedTop = ConfigManager.moveRule(in: rules, id: r3.id, to: 0)
        #expect(movedTop.map(\.id) == [r3.id, r1.id, r2.id])

        // Move down by 1
        let movedDown = ConfigManager.moveRule(in: rules, id: r1.id, to: 1)
        #expect(movedDown.map(\.id) == [r2.id, r1.id, r3.id])

        // Out-of-bounds clamping & unknown ID safety
        #expect(ConfigManager.moveRule(in: rules, id: r1.id, to: 99).map(\.id) == [r2.id, r3.id, r1.id])
        #expect(ConfigManager.moveRule(in: rules, id: r3.id, to: -5).map(\.id) == [r3.id, r1.id, r2.id])
        #expect(ConfigManager.moveRule(in: rules, id: UUID(), to: 0).map(\.id) == [r1.id, r2.id, r3.id])
    }

    @Test func applyingRecommendedNetworkDefaultsResetsNetworkOnlyAndPreservesUserAssets() {
        let profileID = UUID()
        let pinnedID = UUID()
        let baseline = AppSettingsSnapshot()

        var modified = baseline
        modified.runningMode = .direct
        modified.regionPreset = .ir
        modified.allowLAN = true
        modified.localProxyPort = 9999
        modified.tunStack = "system"
        modified.tunMTU = 9000
        modified.strictRoute = false
        modified.remoteDNSType = "udp"
        modified.enableFakeIP = false
        modified.globalMuxEnabled = true
        modified.globalTLSFragment = true
        modified.ruleSetSource = .metacubex

        // Personal assets that must remain untouched
        modified.activeProfileId = profileID
        modified.warpEnabled = true
        modified.warpPrivateKey = "USER_WARP_KEY_PLACEHOLDER="
        modified.pinnedServerIds = [pinnedID]
        modified.autoSelectOutbound = true
        modified.onDemandExcludedSSIDs = ["Home"]
        modified.enableOnDemand = true

        let reset = AppSettingsSnapshot.applyingRecommendedNetworkDefaults(to: modified)
        #expect(reset.runningMode == baseline.runningMode)
        #expect(reset.regionPreset == baseline.regionPreset)
        #expect(reset.allowLAN == baseline.allowLAN)
        #expect(reset.localProxyPort == baseline.localProxyPort)
        #expect(reset.tunStack == baseline.tunStack)
        #expect(reset.tunMTU == baseline.tunMTU)
        #expect(reset.strictRoute == baseline.strictRoute)
        #expect(reset.remoteDNSType == baseline.remoteDNSType)
        #expect(reset.enableFakeIP == baseline.enableFakeIP)
        #expect(reset.globalMuxEnabled == baseline.globalMuxEnabled)
        #expect(reset.globalTLSFragment == baseline.globalTLSFragment)
        #expect(reset.ruleSetSource == baseline.ruleSetSource)

        #expect(reset.activeProfileId == profileID)
        #expect(reset.warpEnabled == true)
        #expect(reset.warpPrivateKey == "USER_WARP_KEY_PLACEHOLDER=")
        #expect(reset.pinnedServerIds == [pinnedID])
        #expect(reset.autoSelectOutbound == true)
        #expect(reset.onDemandExcludedSSIDs == ["Home"])
        #expect(reset.enableOnDemand == true)
    }

    @Test func singBoxBuilderSkipsDuplicateCustomAdRuleSetWhenBuiltinBlockAdsEnabled() throws {
        #expect(CustomRuleSet.curatedPresets.contains(where: { $0.name == "GitHub" }))
        #expect(!CustomRuleSet.curatedPresets.contains(where: { $0.url.contains("geosite-category-ads-all.srs") }))
        #expect(CustomRuleSet.curatedPresets.allSatisfy { CustomRuleSet.isValidHTTPSURL($0.url) })

        var server = ProxyServer(name: "VL", type: .vless, host: "example.com", port: 443)
        server.uuid = "00000000-0000-4000-8000-000000000001"
        server.enableTLS = true

        let dupAds = CustomRuleSet(
            name: "Duplicate Ads",
            url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
            policy: .reject,
            enabled: true
        )

        let builtWithBuiltinAds = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: server,
            runningMode: .config,
            rules: [],
            customRuleSets: [dupAds],
            udpForwarding: true,
            ipv6Support: false,
            options: SingBoxCompileOptions(enableBuiltinRuleSets: true, blockAds: true)
        ))
        let builtinTags = Set((builtWithBuiltinAds.route.ruleSet ?? []).map(\.tag))
        #expect(builtinTags.contains("geosite-category-ads-all"))
        #expect(!builtinTags.contains(dupAds.tag))

        let builtWithoutBuiltinAds = try SingBoxConfigBuilder.build(input: SingBoxCompileInput(
            selectedServer: server,
            runningMode: .config,
            rules: [],
            customRuleSets: [dupAds],
            udpForwarding: true,
            ipv6Support: false,
            options: SingBoxCompileOptions(enableBuiltinRuleSets: true, blockAds: false)
        ))
        let customTags = Set((builtWithoutBuiltinAds.route.ruleSet ?? []).map(\.tag))
        #expect(customTags.contains(dupAds.tag))
    }

    @Test func ruleExtractCandidateHandlesDomainsMultiPartTLDsAndIPs() {
        let sub = Rule.extractRuleCandidate(domain: "api.chat.openai.com:443", destination: "1.2.3.4:443")
        #expect(sub?.primaryType == .domainSuffix)
        #expect(sub?.primaryValue == "openai.com")
        #expect(sub?.exactDomainValue == "api.chat.openai.com")

        let uk = Rule.extractRuleCandidate(domain: "news.bbc.co.uk.", destination: "")
        #expect(uk?.primaryValue == "bbc.co.uk")
        #expect(uk?.exactDomainValue == "news.bbc.co.uk")

        let hk = Rule.extractRuleCandidate(domain: "portal.abc.com.hk", destination: "")
        #expect(hk?.primaryValue == "abc.com.hk")

        let ipv4 = Rule.extractRuleCandidate(domain: "", destination: "203.0.113.9:8443")
        #expect(ipv4?.primaryType == .ipCIDR)
        #expect(ipv4?.primaryValue == "203.0.113.9/32")
        #expect(ipv4?.exactDomainValue == nil)

        let ipv6 = Rule.extractRuleCandidate(domain: "", destination: "[2001:db8::1]:443")
        #expect(ipv6?.primaryType == .ipCIDR6)
        #expect(ipv6?.primaryValue == "2001:db8::1/128")

        #expect(Rule.extractRuleCandidate(domain: "", destination: "-") == nil)
        #expect(Rule.extractRuleCandidate(domain: "localhost", destination: "") == nil)
    }

    @Test func regionChipsGroupsAndOrdersFlagsWithGlobeLast() {
        #expect(HiddifyProxiesView.regionChips(for: []).isEmpty)
        let jp1 = ProxyServer(name: "JP Tokyo 1", type: .vless, host: "jp1.example.com", port: 443)
        let jp2 = ProxyServer(name: "JP Osaka 2", type: .vless, host: "jp2.example.com", port: 443)
        #expect(HiddifyProxiesView.regionChips(for: [jp1, jp2]).isEmpty)

        let us1 = ProxyServer(name: "US LA", type: .vless, host: "us1.example.com", port: 443)
        let unknown = ProxyServer(name: "Custom Node", type: .vless, host: "x.example.com", port: 443)
        let chips = HiddifyProxiesView.regionChips(for: [unknown, us1, jp1, jp2])
        #expect(chips.count == 3)
        #expect(chips[0].flag == "🇯🇵" && chips[0].count == 2)
        #expect(chips[1].flag == "🇺🇸" && chips[1].count == 1)
        #expect(chips[2].flag == "🌐" && chips[2].count == 1)
    }

    @Test func scenarioPacksToggleCleanlyAcrossRuleSetSources() {
        var sets: [CustomRuleSet] = []
        #expect(!RoutingScenarioPack.ai.isEnabled(in: sets))
        for entry in RoutingScenarioPack.ai.entries {
            sets.append(
                CustomRuleSet(
                    name: entry.name,
                    url: RuleSetSource.metacubex.geositeURL(name: entry.slug),
                    policy: .proxy,
                    enabled: true
                )
            )
        }
        #expect(RoutingScenarioPack.ai.isEnabled(in: sets))
        #expect(!RoutingScenarioPack.streaming.isEnabled(in: sets))
        #expect(RoutingScenarioPack.matchesSlug("openai", url: RuleSetSource.sagernet.geositeURL(name: "openai")))
        #expect(RoutingScenarioPack.matchesSlug("openai", url: RuleSetSource.metacubex.geositeURL(name: "openai")))
        #expect(RoutingScenarioPack.appleDirect.entries.map(\.slug) == ["apple@cn"])
        #expect(CustomRuleSet.curatedPresets.allSatisfy { !$0.url.contains("geosite-apple-cn.srs") })
        #expect(
            CustomRuleSet.curatedPresets(for: .sagernet).first(where: { $0.name == "Apple CN" })?.url
                == "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple@cn.srs"
        )
        #expect(
            CustomRuleSet.curatedPresets(for: .metacubex).first(where: { $0.name == "Apple CN" })?.url
                == "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/apple@cn.srs"
        )
        #expect(RoutingScenarioPack.matchesSlug("apple@cn", url: RuleSetSource.sagernet.geositeURL(name: "apple@cn")))
        #expect(RoutingScenarioPack.matchesSlug("apple@cn", url: RuleSetSource.metacubex.geositeURL(name: "apple@cn")))
        #expect(RoutingScenarioPack.matchesSlug("apple@cn", url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/apple-cn.srs"))
        #expect(RoutingScenarioPack.matchesSlug("apple@cn", url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple-cn.srs"))
        #expect(
            CustomRuleSet.migratedURL("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple-cn.srs", to: .sagernet)
                == "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple@cn.srs"
        )
        #expect(
            CustomRuleSet.migratedURL("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple-cn.srs", to: .metacubex)
                == "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/apple@cn.srs"
        )
        #expect(
            CustomRuleSet.migratedURL("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/openai.srs", to: .sagernet)
                == "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs"
        )
        #expect(
            CustomRuleSet.migratedURL("https://example.com/custom/my-rules.srs", to: .metacubex)
                == "https://example.com/custom/my-rules.srs"
        )
        #expect(CustomRuleSet.maxAllowedCount == 24)
    }

    @Test func encryptedBackupServiceRoundTripsAndRejectsWrongOrWeakPassphrase() throws {
        var server = ProxyServer(name: "HK-Edge", type: .shadowsocks, host: "hk.example.com", port: 8388)
        server.password = "BACKUP_SECRET_TEST_VALUE"
        let settings = AppSettingsSnapshot(
            runningMode: .config,
            enableOnDemand: true,
            onDemandMode: .cellularOnly,
            onDemandExcludedSSIDs: ["HomeWiFi"],
            autoCheckExitIP: false
        )
        let payload = EncryptedBackupPayload(
            subscriptions: [ServerSubscription(url: try #require(URL(string: "https://sub.example.com/feed")), name: "Main")],
            servers: [server],
            rules: [Rule(type: .domainSuffix, value: "example.org", policy: .direct)],
            customRuleSets: [],
            selectedServerId: server.id,
            settings: BackupSettingsRecord(snapshot: settings)
        )

        #expect(throws: EncryptedBackupError.weakPassphrase) {
            _ = try EncryptedBackupService.exportEncryptedData(payload: payload, passphrase: "short", iterations: 10_000)
        }

        let encrypted = try EncryptedBackupService.exportEncryptedData(
            payload: payload,
            passphrase: "correct-horse-battery",
            iterations: 10_000
        )
        let rawText = String(decoding: encrypted, as: UTF8.self)
        #expect(!rawText.contains("BACKUP_SECRET_TEST_VALUE"))
        #expect(!rawText.contains("hk.example.com"))

        #expect(throws: EncryptedBackupError.decryptionFailed) {
            _ = try EncryptedBackupService.decryptBackupData(encrypted, passphrase: "wrong-passphrase-123")
        }

        let decrypted = try EncryptedBackupService.decryptBackupData(encrypted, passphrase: "correct-horse-battery")
        #expect(decrypted.servers.first?.password == "BACKUP_SECRET_TEST_VALUE")
        #expect(decrypted.rules.first?.value == "example.org")
        #expect(decrypted.settings.onDemandMode == .cellularOnly)
        #expect(decrypted.settings.autoCheckExitIP == false)
    }

    @Test func deepLinkParserSupportsNamedImportAndMultiSubSync() throws {
        let namedURL = try #require(URL(string: "relaybox://import?url=https%3A%2F%2Fsub.example.com%2Ffeed&name=MainSub"))
        let parsedNamed = DeepLinkParser.parse(namedURL)
        if case .syncSubscriptions(let seeds) = parsedNamed {
            #expect(seeds.count == 1)
            #expect(seeds[0].name == "MainSub")
            #expect(seeds[0].url.host == "sub.example.com")
        } else {
            Issue.record("Expected syncSubscriptions for named import")
        }

        let rawJSON = #"[{"url":"https://a.example.com/1","name":"A"},{"url":"https://b.example.com/2","name":"B"}]"#
        let b64 = Data(rawJSON.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        let syncURL = try #require(URL(string: "relaybox://sync?subs=\(b64)"))
        if case .syncSubscriptions(let seeds) = DeepLinkParser.parse(syncURL) {
            #expect(seeds.count == 2)
            #expect(seeds.map(\.name) == ["A", "B"])
        } else {
            Issue.record("Expected syncSubscriptions for multi-sub sync")
        }

        let unsafeJSON = #"[{"url":"file:///etc/passwd","name":"Bad"}]"#
        let badB64 = Data(unsafeJSON.utf8).base64EncodedString()
        let badURL = try #require(URL(string: "relaybox://sync?subs=\(badB64)"))
        #expect(DeepLinkParser.parse(badURL) == nil)
    }

    @Test func onDemandRulesAndErrorAdvisorBehaveAsExpected() {
        let always = VPNManager.buildOnDemandRules(enabled: true, mode: .always, excludedSSIDs: ["Home"])
        #expect(always.count == 1)

        let cellular = VPNManager.buildOnDemandRules(enabled: true, mode: .cellularOnly, excludedSSIDs: [])
        #expect(cellular.count == 3)
        #expect(cellular[0].interfaceTypeMatch == .wiFi)
        #expect(cellular[1].interfaceTypeMatch == .cellular)

        let untrusted = VPNManager.buildOnDemandRules(enabled: true, mode: .untrustedWiFi, excludedSSIDs: ["Home", "Home", "Office"])
        #expect(untrusted.count == 2)
        #expect(untrusted[0].ssidMatch == ["Home", "Office"])

        #expect(VPNErrorAdvisor.advise(errorMessage: "any", serverCount: 0, subscriptionCount: 0).primaryAction == .addProfile)
        #expect(VPNErrorAdvisor.advise(errorMessage: "Subscription expired", serverCount: 3, subscriptionCount: 1).primaryAction == .refreshSubscriptions)
        #expect(VPNErrorAdvisor.advise(errorMessage: "TLS handshake timeout", serverCount: 3, subscriptionCount: 1).primaryAction == .testAndSwitchNode)
        #expect(VPNErrorAdvisor.advise(errorMessage: "invalid config syntax", serverCount: 3, subscriptionCount: 1).primaryAction == .openLogs)
        #expect(VPNErrorAdvisor.advise(errorMessage: "Tunnel stopped unexpectedly: Invalid sing-box configuration", serverCount: 3, subscriptionCount: 1).hintKind == .coreConfigIssue)
    }

    @Test func mergeImportedRulesPreservesUserRulesAheadOfMatch() {
        let existing = [
            Rule(type: .domainSuffix, value: "custom.local", policy: .direct),
            Rule(type: .match, value: "", policy: .proxy)
        ]
        let incoming = [
            Rule(type: .domainSuffix, value: "CUSTOM.LOCAL", policy: .proxy),
            Rule(type: .domainSuffix, value: "newsite.example", policy: .proxy),
            Rule(type: .match, value: "", policy: .reject)
        ]
        let merged = ConfigManager.mergeImportedRules(existing: existing, incoming: incoming)
        #expect(merged.count == 3)
        #expect(merged[0].value == "custom.local" && merged[0].policy == .direct)
        #expect(merged[1].value == "newsite.example" && merged[1].policy == .proxy)
        #expect(merged[2].type == .match && merged[2].policy == .proxy)
    }

    @Test func shareLinkParserHandlesUserPassPercentAndIPv6Export() throws {
        let hy2 = try #require(ShareLinkParser.parse("hysteria2://alice:secret%2541@[2001:db8::1]:443?sni=example.com#HY2"))
        #expect(hy2.password == "alice:secret%41")
        #expect(hy2.host == "2001:db8::1")
        let hy2Export = try #require(ShareLinkParser.export(hy2))
        #expect(hy2Export.contains("[2001:db8::1]"))
        let hy2RoundTrip = try #require(ShareLinkParser.parse(hy2Export))
        #expect(hy2RoundTrip.password == "alice:secret%41")
        #expect(hy2RoundTrip.host == "2001:db8::1")

        let trojan = try #require(ShareLinkParser.parse("trojan://user:pass@[2001:db8::2]:443?sni=example.com#TJ"))
        #expect(trojan.password == "user:pass")
        let trojanExport = try #require(ShareLinkParser.export(trojan))
        #expect(trojanExport.contains("[2001:db8::2]"))
    }

    @Test func configBuilderOrdersLeadingUserDomainRulesBeforeAdsAndDNSRegion() throws {
        var server = ProxyServer(name: "Test", type: .trojan, host: "node.example.com", port: 443)
        server.password = "pw"
        server.enableTLS = true
        let rules = [
            Rule(type: .domainSuffix, value: "allow.ads.example", policy: .direct),
            Rule(type: .domainSuffix, value: "force-proxy.cn", policy: .proxy),
            Rule(type: .domainSuffix, value: "block-me.example", policy: .reject),
            Rule(type: .ipCIDR, value: "1.2.3.4/32", policy: .direct)
        ]
        let input = SingBoxCompileInput(
            selectedServer: server,
            runningMode: .config,
            rules: rules,
            customRuleSets: [CustomRuleSet(name: "Custom", url: "https://example.com/custom.srs", policy: .proxy)],
            udpForwarding: false,
            ipv6Support: false,
            options: SingBoxCompileOptions(enableFakeIP: true, enableBuiltinRuleSets: true, blockAds: true)
        )
        let json = try SingBoxConfigBuilder.buildJSON(input: input)
        var checkError: NSError?
        #expect(LibboxCheckConfig(json, &checkError), "LibboxCheckConfig failed: \(checkError?.localizedDescription ?? "")")

        let obj = try #require(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        let routeRules = try #require((obj["route"] as? [String: Any])?["rules"] as? [[String: Any]])
        let allowIdx = try #require(routeRules.firstIndex { ($0["domain_suffix"] as? [String])?.contains("allow.ads.example") == true })
        let adsIdx = try #require(routeRules.firstIndex { ($0["rule_set"] as? [String])?.contains("geosite-category-ads-all") == true })
        let customIdx = try #require(routeRules.firstIndex { ($0["rule_set"] as? [String])?.count == 1 && (($0["rule_set"] as? [String])?.first?.hasPrefix("custom-") == true) })
        let ipIdx = try #require(routeRules.firstIndex { ($0["ip_cidr"] as? [String])?.contains("1.2.3.4/32") == true })
        #expect(allowIdx < adsIdx)
        #expect(customIdx < ipIdx)

        let dnsRules = try #require((obj["dns"] as? [String: Any])?["rules"] as? [[String: Any]])
        let proxyDNSIdx = try #require(dnsRules.firstIndex { ($0["domain_suffix"] as? [String])?.contains("force-proxy.cn") == true })
        let rejectDNSIdx = try #require(dnsRules.firstIndex { ($0["domain_suffix"] as? [String])?.contains("block-me.example") == true && ($0["action"] as? String) == "reject" })
        let cnDNSIdx = try #require(dnsRules.firstIndex { ($0["rule_set"] as? [String])?.contains("geosite-cn") == true })
        #expect(proxyDNSIdx < cnDNSIdx)
        #expect(rejectDNSIdx < cnDNSIdx)
    }

    @Test func remoteNodeStoreUpsertByBaseURLDeduplicatesAndDetectsPinChange() throws {
        let tmpURL = FileManager.default.temporaryDirectory.appendingPathComponent("rb-remote-test-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tmpURL) }
        let store = RelayBoxRemoteNodeStore(fileURL: tmpURL)
        let url1 = try #require(URL(string: "https://gw.example.com:8443/"))
        let url2 = try #require(URL(string: "https://GW.EXAMPLE.COM:8443"))
        let pinA = String(repeating: "a", count: 64)
        let pinB = String(repeating: "b", count: 64)

        let first = store.upsertByBaseURL(RelayBoxPairPayload(url: url1, name: "GW", spkiSHA256: pinA))
        #expect(store.nodes.count == 1)
        #expect(!first.pinChanged)

        let second = store.upsertByBaseURL(RelayBoxPairPayload(url: url2, name: "GW Renamed", spkiSHA256: pinB))
        #expect(store.nodes.count == 1)
        #expect(second.node.id == first.node.id)
        #expect(second.node.name == "GW Renamed")
        #expect(second.pinChanged)
    }

    @Test func selectorInterruptsConnectionsAndScopesAutoPoolToSubscription() throws {
        let subA = UUID()
        let subB = UUID()
        var a1 = ProxyServer(name: "A1", type: .trojan, host: "a1.example.com", port: 443)
        a1.password = "pw-a1"
        a1.enableTLS = true
        a1.subscriptionId = subA
        var a2 = ProxyServer(name: "A2", type: .trojan, host: "a2.example.com", port: 443)
        a2.password = "pw-a2"
        a2.enableTLS = true
        a2.subscriptionId = subA
        var b1 = ProxyServer(name: "B1", type: .trojan, host: "b1.example.com", port: 443)
        b1.password = "pw-b1"
        b1.enableTLS = true
        b1.subscriptionId = subB
        var b2 = ProxyServer(name: "B2", type: .trojan, host: "b2.example.com", port: 443)
        b2.password = "pw-b2"
        b2.enableTLS = true
        b2.subscriptionId = subB

        let multiInput = SingBoxCompileInput(
            selectedServer: b1,
            candidateServers: [b1, b2, a1, a2],
            runningMode: .config,
            rules: [],
            udpForwarding: false,
            ipv6Support: false,
            options: SingBoxCompileOptions(preferAutoOutbound: true, autoScopeSubscriptionId: subB)
        )
        let multiJSON = try SingBoxConfigBuilder.buildJSON(input: multiInput)
        var checkError: NSError?
        #expect(LibboxCheckConfig(multiJSON, &checkError), "LibboxCheckConfig failed: \(checkError?.localizedDescription ?? "")")
        let multiObj = try #require(try JSONSerialization.jsonObject(with: Data(multiJSON.utf8)) as? [String: Any])
        let multiOutbounds = try #require(multiObj["outbounds"] as? [[String: Any]])
        let proxySel = try #require(multiOutbounds.first { ($0["tag"] as? String) == "proxy" })
        #expect((proxySel["interrupt_exist_connections"] as? Bool) == true)
        #expect((proxySel["default"] as? String) == "auto")
        let proxyMembers = try #require(proxySel["outbounds"] as? [String])
        #expect(proxyMembers.contains(SingBoxConfigBuilder.outboundTag(for: a1.id)))
        #expect(proxyMembers.contains(SingBoxConfigBuilder.outboundTag(for: b1.id)))

        let autoGroup = try #require(multiOutbounds.first { ($0["tag"] as? String) == "auto" })
        let autoMembers = Set(try #require(autoGroup["outbounds"] as? [String]))
        #expect(autoMembers == Set([SingBoxConfigBuilder.outboundTag(for: b1.id), SingBoxConfigBuilder.outboundTag(for: b2.id)]))

        // Single-node subscription with preferAutoOutbound must NOT leak other subscriptions into auto.
        let singleInput = SingBoxCompileInput(
            selectedServer: b1,
            candidateServers: [b1, a1, a2],
            runningMode: .config,
            rules: [],
            udpForwarding: false,
            ipv6Support: false,
            options: SingBoxCompileOptions(preferAutoOutbound: true, autoScopeSubscriptionId: subB)
        )
        let singleJSON = try SingBoxConfigBuilder.buildJSON(input: singleInput)
        let singleObj = try #require(try JSONSerialization.jsonObject(with: Data(singleJSON.utf8)) as? [String: Any])
        let singleOutbounds = try #require(singleObj["outbounds"] as? [[String: Any]])
        #expect(!singleOutbounds.contains { ($0["tag"] as? String) == "auto" })
        let singleProxy = try #require(singleOutbounds.first { ($0["tag"] as? String) == "proxy" })
        #expect((singleProxy["default"] as? String) == SingBoxConfigBuilder.outboundTag(for: b1.id))

        let extracted = SingBoxConfigBuilder.extractDefaultProxySelection(from: singleJSON)
        #expect(extracted?.groupTag == "proxy")
        #expect(extracted?.defaultTag == SingBoxConfigBuilder.outboundTag(for: b1.id))
    }

    @Test func diagnosticRedactorPersistentStoreAndCoreLogLevel() throws {
        let dirty = #"GET https://alice:pass@sub.example.com/sub/secretTok?token=abc&foo=bar {"password":"pw","uuid":"u1","private_key":"pk"} outbound=node-1"#
        let clean = DiagnosticRedactor.redactLine(dirty)
        #expect(!clean.contains("pass@"))
        #expect(!clean.contains("secretTok"))
        #expect(!clean.contains("token=abc"))
        #expect(!clean.contains("\"pw\""))
        #expect(!clean.contains("\"u1\""))
        #expect(!clean.contains("\"pk\""))
        #expect(clean.contains("outbound=node-1"))

        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("rb-diag-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let store = PersistentDiagnosticLogStore(directoryURL: tmpDir, isExtensionProcess: true, maxBytes: 512)
        for i in 0..<25 {
            store.append(level: i % 3 == 0 ? "DEBUG" : "INFO", category: "CORE", message: "entry-\(i) password=hidden-\(i) \(String(repeating: "x", count: 24))")
        }
        store.flush()
        let tail = store.readCombinedTail(maxBytesPerFile: 4096)
        #expect(tail.tunnelLog.contains("entry-24"))
        #expect(!tail.tunnelLog.contains("hidden-24"))
        let entries = store.readRecentEntries(limit: 10)
        #expect(entries.count == 10)
        #expect(entries.last?.message.contains("entry-24") == true)
        store.clearAll()
        #expect(store.readCombinedTail().tunnelLog.isEmpty)

        #expect(AppSettingsSnapshot().coreLogLevel == "info")
        let repoDefaults = UserDefaults(suiteName: "rb-loglevel-test-\(UUID().uuidString)")
        let repo = ProfileRepository(defaults: repoDefaults, secretStore: InMemorySecretStore())
        var settings = AppSettingsSnapshot()
        settings.coreLogLevel = "debug"
        repo.saveSettings(settings)
        #expect(repo.loadSettings().coreLogLevel == "debug")

        var server = ProxyServer(name: "LogTest", type: .trojan, host: "log.example.com", port: 443)
        server.password = "pw"
        server.enableTLS = true
        let debugJSON = try SingBoxConfigBuilder.buildJSON(
            input: SingBoxCompileInput(
                selectedServer: server,
                runningMode: .config,
                rules: [],
                udpForwarding: false,
                ipv6Support: false,
                options: SingBoxCompileOptions(logLevel: "debug")
            )
        )
        let obj = try #require(try JSONSerialization.jsonObject(with: Data(debugJSON.utf8)) as? [String: Any])
        #expect(((obj["log"] as? [String: Any])?["level"] as? String) == "debug")
    }

    @Test func latencyPrioritizedCandidatePoolIdleTimeoutAndURLTestPreset() throws {
        let subID = UUID()
        var servers: [ProxyServer] = []
        var latencies: [UUID: Int] = [:]
        for i in 0..<40 {
            var s = ProxyServer(name: "N\(i)", type: .trojan, host: "n\(i).example.com", port: 443)
            s.password = "pw"
            s.enableTLS = true
            s.subscriptionId = subID
            servers.append(s)
        }
        let selected = servers[0]
        let pinned = servers[39]
        let fastLate = servers[37]
        let fasterLate = servers[38]
        let timedOutEarly = servers[2]
        latencies[timedOutEarly.id] = -1
        latencies[fastLate.id] = 55
        latencies[fasterLate.id] = 28
        latencies[servers[5].id] = 120

        let ordered = ConfigManager.orderedCandidateServers(
            proxies: servers,
            selectedServer: selected,
            activeProfileId: subID,
            pinnedServerIds: [pinned.id],
            serverLatencies: latencies
        )
        let top32 = Array(ordered.prefix(SingBoxCompileOptions().maxCompiledOutbounds))
        #expect(top32[0].id == selected.id)
        #expect(top32[1].id == pinned.id)
        #expect(top32[2].id == fasterLate.id)
        #expect(top32[3].id == fastLate.id)
        #expect(top32[4].id == servers[5].id)
        #expect(!top32.contains { $0.id == timedOutEarly.id })

        // Compiled candidates hash must stay stable regardless of latency refreshes.
        let hashA = ConfigManager.computeCompiledCandidatesHash(
            proxies: servers,
            selectedServerId: selected.id,
            activeProfileId: subID,
            pinnedServerIds: [pinned.id],
            autoSelectOutbound: true
        )
        let hashB = ConfigManager.computeCompiledCandidatesHash(
            proxies: servers,
            selectedServerId: selected.id,
            activeProfileId: subID,
            pinnedServerIds: [pinned.id],
            autoSelectOutbound: true
        )
        #expect(hashA == hashB)

        // Verify urltest outbound emits idle_timeout="30m" and custom urlTestURL.
        let customJSON = try SingBoxConfigBuilder.buildJSON(
            input: SingBoxCompileInput(
                selectedServer: selected,
                candidateServers: [selected, fastLate, fasterLate],
                runningMode: .config,
                rules: [],
                udpForwarding: false,
                ipv6Support: false,
                options: SingBoxCompileOptions(
                    preferAutoOutbound: true,
                    autoScopeSubscriptionId: subID,
                    urlTestURL: URLTestProbePreset.cloudflare.rawValue
                )
            )
        )
        let obj = try #require(try JSONSerialization.jsonObject(with: Data(customJSON.utf8)) as? [String: Any])
        let outbounds = try #require(obj["outbounds"] as? [[String: Any]])
        let autoOb = try #require(outbounds.first { ($0["tag"] as? String) == "auto" })
        #expect((autoOb["type"] as? String) == "urltest")
        #expect((autoOb["idle_timeout"] as? String) == "30m")
        #expect((autoOb["url"] as? String) == URLTestProbePreset.cloudflare.rawValue)
        #expect(URLTestProbePreset.normalize("https://evil.example") == URLTestProbePreset.gstatic.rawValue)
    }
}
#endif
