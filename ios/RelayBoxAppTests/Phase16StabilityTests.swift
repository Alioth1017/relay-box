#if canImport(Testing)
import Foundation
import Testing
@testable import RelayBoxApp

struct Phase16StabilityTests {
    @Test func vpnManagerAutoReconnectSkipsNonRetriableStopReasonsAndDiagnostics() {
        let nonRetriableReasons = [1, 3, 5, 6, 7, 9, 10, 11, 12, 13, 15, 16]
        for reason in nonRetriableReasons {
            #expect(!VPNManager.shouldAutoReconnect(stopReasonRawValue: reason, diagnostic: ""))
        }

        let retriableReasons: [Int?] = [nil, 2, 14, 17]
        for reason in retriableReasons {
            #expect(VPNManager.shouldAutoReconnect(stopReasonRawValue: reason, diagnostic: ""))
        }

        let nonRetriableDiagnostics = [
            "No server selected",
            "Failed to set tunnel settings: invalid",
            "snapshot mismatch detected",
            "Snapshot load failed",
            "VPN profile not ready",
            "Failed to load preferences",
            "Failed to start VPN",
            "initial rule-set: unexpected status: 404 Not Found"
        ]
        for diag in nonRetriableDiagnostics {
            #expect(!VPNManager.shouldAutoReconnect(stopReasonRawValue: 2, diagnostic: diag))
        }
    }

    @Test func vpnManagerFormatsHotReloadFailureMessages() {
        #expect(VPNManager.formatHotReloadFailureMessage(from: "ok") == nil)
        #expect(
            VPNManager.formatHotReloadFailureMessage(
                from: "rolled_back:initial rule-set: unexpected status: 404 Not Found"
            ) == "Hot reload failed (reverted to previous config): initial rule-set: unexpected status: 404 Not Found"
        )
        #expect(
            VPNManager.formatHotReloadFailureMessage(from: "initial rule-set: timeout")
                == "Hot reload failed: initial rule-set: timeout"
        )
    }

    @Test func tunnelCommandServiceUsesBoundedExponentialReconnectBackoff() {
        #expect(TunnelCommandService.nextReconnectDelay(attempt: 0) == 1.0)
        #expect(TunnelCommandService.nextReconnectDelay(attempt: 1) == 2.0)
        #expect(TunnelCommandService.nextReconnectDelay(attempt: 2) == 4.0)
        #expect(TunnelCommandService.nextReconnectDelay(attempt: 3) == nil)
        #expect(TunnelCommandService.nextReconnectDelay(attempt: 99) == nil)
    }

    @Test func latencyServiceCancelPendingBatchIsNonPermanent() async {
        let service = LatencyService()
        var invalidServer = ProxyServer(name: "Bad", type: .shadowsocks, host: "example.com", port: 0)
        invalidServer.method = "aes-256-gcm"
        invalidServer.password = "test"

        service.cancelPendingBatch()

        let result = await withCheckedContinuation { continuation in
            service.testLatencies(for: [invalidServer], timeout: 0.5) { _, latency in
                continuation.resume(returning: latency)
            }
        }
        #expect(result == -1)
    }

    @Test func configManagerFlushPendingPersistenceDoesNotCrash() {
        let manager = ConfigManager.shared
        manager.flushPendingPersistence()
        #expect(manager.tunnelReloadFingerprint.tunMTU > 0)
    }
}
#endif
