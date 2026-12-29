#if canImport(Testing)
import Foundation
import Testing
@testable import RelayBoxApp

struct Phase10HardeningTests {
    private struct TestFixture {
        let directory: URL
        let serversURL: URL
        let subscriptionsURL: URL
        let defaultsSuiteName: String
        let defaults: UserDefaults
        let secretStore: InMemorySecretStore
        let repository: ProfileRepository

        init() throws {
            let suiteName = "io.github.alioth1017.relaybox.ios.tests.phase10.\(UUID().uuidString)"
            let isolatedDefaults = try #require(UserDefaults(suiteName: suiteName))
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("sr-phase10-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

            let serversURL = tempDir.appendingPathComponent("servers.json")
            let subscriptionsURL = tempDir.appendingPathComponent("subscriptions.json")
            let secretStore = InMemorySecretStore()
            let repository = ProfileRepository(
                defaults: isolatedDefaults,
                secretStore: secretStore,
                serversFileURL: serversURL,
                subscriptionsFileURL: subscriptionsURL
            )

            self.directory = tempDir
            self.serversURL = serversURL
            self.subscriptionsURL = subscriptionsURL
            self.defaultsSuiteName = suiteName
            self.defaults = isolatedDefaults
            self.secretStore = secretStore
            self.repository = repository
        }

        func cleanup() {
            defaults.removePersistentDomain(forName: defaultsSuiteName)
            try? FileManager.default.removeItem(at: directory)
        }
    }

    @Test func profileRepositoryIsolatesServerSecretsInSecretStoreAndRoundTripsLocally() throws {
        let fixture = try TestFixture()
        defer { fixture.cleanup() }

        let ssPassword = "ss-test-password-placeholder-9f3a"
        let vlessUUID = "11111111-2222-3333-4444-555555555555"
        let trojanPassword = "trojan-password-placeholder-7c21"
        let hy2ObfsPassword = "hy2-obfs-password-placeholder-4d8e"
        let wgPrivate = "wg-private-key-placeholder-aaaa1111"
        let wgPreShared = "wg-preshared-key-placeholder-bbbb2222"

        var ss = ProxyServer(name: "SS Node", type: .shadowsocks, host: "ss.example.com", port: 8388)
        ss.method = "aes-256-gcm"
        ss.password = ssPassword

        var vless = ProxyServer(name: "VLESS Node", type: .vless, host: "vless.example.com", port: 443)
        vless.uuid = vlessUUID
        vless.enableTLS = true

        var trojan = ProxyServer(name: "Trojan Node", type: .trojan, host: "trojan.example.com", port: 443)
        trojan.password = trojanPassword

        var hy2 = ProxyServer(name: "HY2 Node", type: .hysteria2, host: "hy2.example.com", port: 8443)
        hy2.obfsType = "salamander"
        hy2.obfsPassword = hy2ObfsPassword

        var wg = ProxyServer(name: "WG Node", type: .wireguard, host: "wg.example.com", port: 51820)
        wg.wgPrivateKey = wgPrivate
        wg.wgPreSharedKey = wgPreShared
        wg.wgPeerPublicKey = "wg-peer-public-placeholder"

        let originalServers = [ss, vless, trojan, hy2, wg]
        fixture.repository.saveServers(originalServers)

        let rawDiskData = try Data(contentsOf: fixture.serversURL)
        let rawDiskText = try #require(String(data: rawDiskData, encoding: .utf8))

        let forbiddenOnDisk = [
            ssPassword,
            vlessUUID,
            trojanPassword,
            hy2ObfsPassword,
            wgPrivate,
            wgPreShared
        ]
        for secret in forbiddenOnDisk {
            #expect(!rawDiskText.contains(secret))
        }

        let loadedServers = fixture.repository.loadServers()
        #expect(loadedServers == originalServers)

        // Delete the WireGuard server and verify its credential record is purged from secretStore.
        let remaining = originalServers.filter { $0.id != wg.id }
        fixture.repository.saveServers(remaining)

        #expect(fixture.secretStore.readSecret(account: "server_creds.\(wg.id.uuidString)") == nil)
        #expect(fixture.secretStore.readSecret(account: "server_creds.\(ss.id.uuidString)") != nil)
        #expect(fixture.repository.loadServers() == remaining)
    }

    @Test func profileRepositoryMigratesLegacyInlineServerSecretsToSecretStore() throws {
        let fixture = try TestFixture()
        defer { fixture.cleanup() }

        let legacyPassword = "legacy-ss-password-placeholder-x1y2"
        let legacyUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        let legacyWGPrivate = "legacy-wg-private-placeholder-z9w8"

        var ss = ProxyServer(name: "Legacy SS", type: .shadowsocks, host: "legacy-ss.example.com", port: 8388)
        ss.password = legacyPassword

        var vless = ProxyServer(name: "Legacy VLESS", type: .vless, host: "legacy-vless.example.com", port: 443)
        vless.uuid = legacyUUID

        var wg = ProxyServer(name: "Legacy WG", type: .wireguard, host: "legacy-wg.example.com", port: 51820)
        wg.wgPrivateKey = legacyWGPrivate

        let legacyServers = [ss, vless, wg]
        let legacyData = try JSONEncoder().encode(legacyServers)
        try legacyData.write(to: fixture.serversURL, options: [.atomic])

        let migratedServers = fixture.repository.loadServers()
        #expect(migratedServers == legacyServers)

        let ssStored = try #require(fixture.secretStore.readSecret(account: "server_creds.\(ss.id.uuidString)"))
        #expect(ssStored.contains(legacyPassword))

        let vlessStored = try #require(fixture.secretStore.readSecret(account: "server_creds.\(vless.id.uuidString)"))
        #expect(vlessStored.contains(legacyUUID))

        let wgStored = try #require(fixture.secretStore.readSecret(account: "server_creds.\(wg.id.uuidString)"))
        #expect(wgStored.contains(legacyWGPrivate))

        let scrubbedDiskData = try Data(contentsOf: fixture.serversURL)
        let scrubbedDiskText = try #require(String(data: scrubbedDiskData, encoding: .utf8))
        #expect(!scrubbedDiskText.contains(legacyPassword))
        #expect(!scrubbedDiskText.contains(legacyUUID))
        #expect(!scrubbedDiskText.contains(legacyWGPrivate))
    }

    @Test func profileRepositorySkipsUnsupportedLegacyL2TPServersOnLoad() throws {
        let fixture = try TestFixture()
        defer { fixture.cleanup() }

        let legacyJSON = """
        [
          {
            "id": "11111111-1111-1111-1111-111111111111",
            "name": "Valid SS",
            "type": "Shadowsocks",
            "host": "198.51.100.1",
            "port": 8388,
            "method": "aes-256-gcm"
          },
          {
            "id": "22222222-2222-2222-2222-222222222222",
            "name": "Legacy L2TP",
            "type": "L2TP",
            "host": "198.51.100.2",
            "port": 1701,
            "userName": "demo-user",
            "secret": "legacy-l2tp-secret"
          }
        ]
        """
        try Data(legacyJSON.utf8).write(to: fixture.serversURL, options: [.atomic])

        let loaded = fixture.repository.loadServers()
        #expect(loaded.count == 1)
        #expect(loaded[0].name == "Valid SS")
        #expect(loaded[0].type == .shadowsocks)

        let cleanedDiskText = try #require(String(data: Data(contentsOf: fixture.serversURL), encoding: .utf8))
        #expect(!cleanedDiskText.contains("L2TP"))
        #expect(!cleanedDiskText.contains("legacy-l2tp-secret"))
    }

    @Test func profileRepositoryRoundTripsSubscriptionsLocally() throws {
        let fixture = try TestFixture()
        defer { fixture.cleanup() }

        let subURL = try #require(URL(string: "https://example.com/sub/placeholder"))
        let webURL = try #require(URL(string: "https://example.com/portal"))
        let supportURL = try #require(URL(string: "https://example.com/support"))
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let expire = Date(timeIntervalSince1970: 1_730_000_000)

        let subscriptions = [
            ServerSubscription(
                url: subURL,
                name: "Primary Subscription",
                lastUpdated: now,
                uploadBytes: 1_024,
                downloadBytes: 2_048,
                totalBytes: 102_400,
                expireAt: expire,
                updateIntervalHours: 12,
                webPageURL: webURL,
                supportURL: supportURL
            )
        ]

        fixture.repository.saveSubscriptions(subscriptions)
        let loaded = fixture.repository.loadSubscriptions()
        #expect(loaded == subscriptions)
    }

    private final class LatencyRecorder: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        private var lastValue: Int?

        func record(_ value: Int) -> Bool {
            lock.withLock {
                count += 1
                lastValue = value
                return count == 1
            }
        }

        func snapshot() -> (Int, Int?) {
            lock.withLock { (count, lastValue) }
        }
    }

    @Test func latencyServiceCallsCompletionOnceOnInvalidPort() async {
        let service = LatencyService()
        let invalidServer = ProxyServer(name: "Invalid Port", type: .shadowsocks, host: "127.0.0.1", port: 0)
        let recorder = LatencyRecorder()

        await withCheckedContinuation { continuation in
            service.testLatency(for: invalidServer, timeout: 0.5) { latency in
                if recorder.record(latency) {
                    continuation.resume()
                }
            }
        }

        // Wait briefly to confirm timeout does not trigger a second completion callback.
        try? await Task.sleep(nanoseconds: 100_000_000)

        let (finalCount, finalLatency) = recorder.snapshot()

        #expect(finalCount == 1)
        #expect(finalLatency == -1)
    }

    @Test func latencyServiceHandlesEmptyBatchCleanly() {
        let service = LatencyService()
        let recorder = LatencyRecorder()
        service.testLatencies(for: [], maxConcurrent: 4, timeout: 0.5) { _, value in
            _ = recorder.record(value)
        }
        #expect(recorder.snapshot().0 == 0)
    }
}
#endif
