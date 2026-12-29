#if canImport(Testing)
import Foundation
import Testing
@testable import RelayBoxApp

private final class CountingSecretStore: SecretStoring {
    private var storage: [String: String] = [:]
    private(set) var writeCount = 0
    private(set) var deleteCount = 0

    func readSecret(account: String) -> String? {
        storage[account]
    }

    @discardableResult
    func writeSecret(_ value: String, account: String) -> Bool {
        writeCount += 1
        storage[account] = value
        return true
    }

    func deleteSecret(account: String) {
        deleteCount += 1
        storage.removeValue(forKey: account)
    }
}

struct Phase17DeepStabilityTests {
    @Test func interfaceAddressHelperFormatsIPv4AndIPv6CIDRs() {
        #expect(NetworkInterfaceAddressHelper.prefixLength(fromMaskBytes: [255, 255, 255, 0]) == 24)
        #expect(NetworkInterfaceAddressHelper.prefixLength(fromMaskBytes: [255, 255, 0, 0]) == 16)
        #expect(NetworkInterfaceAddressHelper.prefixLength(fromMaskBytes: [255, 255, 255, 255]) == 32)
        #expect(NetworkInterfaceAddressHelper.prefixLength(fromMaskBytes: [0, 0, 0, 0]) == 0)

        let v6Mask64: [UInt8] = Array(repeating: 0xFF, count: 8) + Array(repeating: 0x00, count: 8)
        let v6Mask48: [UInt8] = Array(repeating: 0xFF, count: 6) + Array(repeating: 0x00, count: 10)
        #expect(NetworkInterfaceAddressHelper.prefixLength(fromMaskBytes: v6Mask64) == 64)
        #expect(NetworkInterfaceAddressHelper.prefixLength(fromMaskBytes: v6Mask48) == 48)
        #expect(NetworkInterfaceAddressHelper.prefixLength(fromMaskBytes: Array(repeating: 0xFF, count: 16)) == 128)
        #expect(NetworkInterfaceAddressHelper.prefixLength(fromMaskBytes: Array(repeating: 0x00, count: 16)) == 0)

        #expect(NetworkInterfaceAddressHelper.formatCIDR(address: "198.51.100.10", maskBytes: [255, 255, 255, 0]) == "198.51.100.10/24")
        #expect(NetworkInterfaceAddressHelper.formatCIDR(address: "   ", maskBytes: [255, 255, 255, 0]) == nil)
    }

    @Test func profileRepositoryDeduplicatesRedundantKeychainWrites() throws {
        let suiteName = "Phase17DeepStabilityTests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(suiteName, isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let mockStore = CountingSecretStore()
        let repo = ProfileRepository(
            defaults: defaults,
            secretStore: mockStore,
            serversFileURL: tempDir.appendingPathComponent("servers.json"),
            subscriptionsFileURL: tempDir.appendingPathComponent("subscriptions.json")
        )

        var s1 = ProxyServer(name: "S1", type: .shadowsocks, host: "example.com", port: 8388)
        s1.method = "aes-256-gcm"
        s1.password = "pass-1"
        var s2 = ProxyServer(name: "S2", type: .shadowsocks, host: "example.com", port: 8389)
        s2.method = "aes-256-gcm"
        s2.password = "pass-2"

        repo.saveServers([s1, s2])
        #expect(mockStore.writeCount == 2)

        // Saving identical servers skips redundant Keychain writes.
        repo.saveServers([s1, s2])
        #expect(mockStore.writeCount == 2)

        // Changing only one server writes only that server's credential.
        s2.password = "pass-2-updated"
        repo.saveServers([s1, s2])
        #expect(mockStore.writeCount == 3)

        // Removing a server deletes its stale Keychain entry.
        let deletesBefore = mockStore.deleteCount
        repo.saveServers([s1])
        #expect(mockStore.writeCount == 3)
        #expect(mockStore.deleteCount == deletesBefore + 1)

        // WARP private key write deduplication.
        var settings = AppSettingsSnapshot(warpPrivateKey: "key-1")
        repo.saveSettings(settings)
        #expect(mockStore.writeCount == 4)
        repo.saveSettings(settings)
        #expect(mockStore.writeCount == 4)
        settings.warpPrivateKey = "key-2"
        repo.saveSettings(settings)
        #expect(mockStore.writeCount == 5)
    }

    @Test func reconcileSubscriptionServersPreservesUUIDsAndSelection() {
        let subA = UUID()
        let subB = UUID()

        let manual = ProxyServer(name: "Manual", type: .shadowsocks, host: "manual.example.com", port: 1000)
        var oldA1 = ProxyServer(name: "Node-1", type: .vless, host: "a1.example.com", port: 443)
        oldA1.subscriptionId = subA
        var oldA2 = ProxyServer(name: "Node-2", type: .vless, host: "a2.example.com", port: 443)
        oldA2.subscriptionId = subA
        var oldB1 = ProxyServer(name: "Other", type: .trojan, host: "b1.example.com", port: 443)
        oldB1.subscriptionId = subB

        // Incoming servers carry brand-new random UUIDs.
        let newA1 = ProxyServer(name: "Node-1", type: .vless, host: "a1.example.com", port: 443)
        let newA2Renamed = ProxyServer(name: "Node-2 Renamed", type: .vless, host: "a2.example.com", port: 443)
        let newA3 = ProxyServer(name: "Node-3", type: .vless, host: "a3.example.com", port: 443)

        let result = ConfigManager.reconcileSubscriptionServers(
            existing: [manual, oldA1, oldA2, oldB1],
            incoming: [newA1, newA2Renamed, newA3],
            subscriptionId: subA,
            selectedServerId: oldA1.id
        )

        #expect(result.merged.count == 5)
        #expect(result.merged.contains(where: { $0.id == manual.id }))
        #expect(result.merged.contains(where: { $0.id == oldB1.id }))
        #expect(result.merged.contains(where: { $0.id == oldA1.id && $0.name == "Node-1" }))
        #expect(result.merged.contains(where: { $0.id == oldA2.id && $0.name == "Node-2 Renamed" }))
        #expect(result.resolvedSelectedId == oldA1.id)

        // When the previously selected server disappears from this subscription, fall back to the first refreshed server.
        let removedResult = ConfigManager.reconcileSubscriptionServers(
            existing: [manual, oldA1, oldA2, oldB1],
            incoming: [newA3],
            subscriptionId: subA,
            selectedServerId: oldA1.id
        )
        #expect(removedResult.resolvedSelectedId == newA3.id)
    }

    @Test func configManagerFlushPendingPersistenceReturnsCleanly() {
        let manager = ConfigManager.shared
        manager.flushPendingPersistence()
        #expect(manager.tunnelReloadFingerprint.tunMTU > 0)
    }
}
#endif
