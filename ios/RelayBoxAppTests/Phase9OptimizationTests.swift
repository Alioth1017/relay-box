#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation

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
            updatedAt: now
        )
        WidgetStateStore.save(state, defaults: defaults)
        #expect(WidgetStateStore.load(defaults: defaults) == state)

        WidgetStateStore.setPendingAction("connect", defaults: defaults)
        #expect(WidgetStateStore.consumePendingAction(defaults: defaults) == "connect")
        #expect(WidgetStateStore.consumePendingAction(defaults: defaults) == nil)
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
}
#endif
