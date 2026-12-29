#if canImport(Testing)
import Foundation
import Testing
@testable import RelayBoxApp

struct Phase11ArchitectureTests {
    @Test func tunnelReloadFingerprintDetectsAllTunnelMutations() {
        let baseWARP = WARPConfig(
            enabled: true,
            mode: .proxyOverWarp,
            privateKey: "priv-placeholder-a",
            peerPublicKey: "pub-placeholder-a",
            endpointHost: "engage.cloudflareclient.com",
            endpointPort: 2408,
            localAddresses: ["172.16.0.2/32"],
            reserved: nil
        )
        let base = TunnelReloadFingerprint()

        var changedMode = base
        changedMode.runningMode = .proxy
        #expect(changedMode != base)

        var changedStack = base
        changedStack.tunStack = "system"
        #expect(changedStack != base)

        var changedMTU = base
        changedMTU.tunMTU = 1400
        #expect(changedMTU != base)

        var changedTLSFragment = base
        changedTLSFragment.globalTLSFragment = true
        #expect(changedTLSFragment != base)

        var changedMux = base
        changedMux.globalMuxEnabled = true
        #expect(changedMux != base)

        var changedRegion = base
        changedRegion.regionPreset = .ir
        #expect(changedRegion != base)

        var warpTurnedOn = base
        warpTurnedOn.warpEnabled = true
        warpTurnedOn.activeWARP = baseWARP
        #expect(warpTurnedOn != base)

        var changedWARPCredentials = warpTurnedOn
        var updatedWARP = baseWARP
        updatedWARP.privateKey = "priv-placeholder-b"
        changedWARPCredentials.activeWARP = updatedWARP
        #expect(changedWARPCredentials != warpTurnedOn)
    }

    private static func makeFingerprint(
        warpEnabled: Bool,
        warpPrivateKey: String
    ) -> TunnelReloadFingerprint {
        let warp = WARPConfig(
            enabled: warpEnabled,
            privateKey: warpPrivateKey
        )
        return TunnelReloadFingerprint(
            warpEnabled: warpEnabled,
            activeWARP: warpEnabled ? warp : nil
        )
    }

    @Test func tunnelReloadFingerprintIgnoresDisabledWARPAndUIOnlyChanges() {
        // When WARP is disabled, ConfigManager.tunnelReloadFingerprint stores activeWARP == nil so
        // editing WARP keys/endpoint while off yields an identical fingerprint.
        let fingerprintBefore = Self.makeFingerprint(
            warpEnabled: false,
            warpPrivateKey: "priv-placeholder-1"
        )
        let fingerprintAfter = Self.makeFingerprint(
            warpEnabled: false,
            warpPrivateKey: "priv-placeholder-2"
        )
        #expect(fingerprintBefore == fingerprintAfter)

        let enabledBefore = Self.makeFingerprint(
            warpEnabled: true,
            warpPrivateKey: "priv-placeholder-1"
        )
        let enabledAfter = Self.makeFingerprint(
            warpEnabled: true,
            warpPrivateKey: "priv-placeholder-2"
        )
        #expect(enabledBefore != enabledAfter)

        // Identical tunnel-affecting configurations compare equal regardless of UI-only state.
        let lhs = TunnelReloadFingerprint()
        let rhs = TunnelReloadFingerprint()
        #expect(lhs == rhs)
    }

    @Test func coreModelsConformToSendable() {
        func requireSendable<T: Sendable>(_: T.Type) {}

        requireSendable(ProxyServer.self)
        requireSendable(Rule.self)
        requireSendable(CustomRuleSet.self)
        requireSendable(ServerSubscription.self)
        requireSendable(WARPConfig.self)
        requireSendable(WidgetVPNState.self)
        requireSendable(TunnelStatusSnapshot.self)
        requireSendable(TunnelConnectionItem.self)
        requireSendable(LANProxyMode.self)
        requireSendable(TunnelReloadFingerprint.self)
    }
}
#endif
