#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation
import NetworkExtension

struct RuleEngineAndRuntimeTests {
    @Test func proxyServerDecodesLegacyV1Payload() throws {
        let legacyJSON = """
        {
          "id": "11111111-1111-1111-1111-111111111111",
          "name": "Legacy SS",
          "type": "Shadowsocks",
          "host": "198.51.100.1",
          "port": 8388,
          "method": "aes-256-gcm",
          "password": "test-password"
        }
        """
        let server = try JSONDecoder().decode(ProxyServer.self, from: Data(legacyJSON.utf8))
        #expect(server.name == "Legacy SS")
        #expect(server.type == .shadowsocks)
        #expect(!server.enableTLS)
        #expect(!server.allowInsecure)
        #expect(server.realityPublicKey == nil)
        #expect(server.transportType == nil)
    }

    @Test func snapshotV2RoundTripsAndDecodesV1() throws {
        var server = ProxyServer(name: "TestSS", type: .shadowsocks, host: "198.51.100.1", port: 8388)
        server.method = "aes-256-gcm"
        server.password = "test-password"

        let input = TunnelSnapshotInput(
            selectedServer: server,
            runningMode: .config,
            rules: [Rule(type: .ipCIDR, value: "203.0.113.0/24", policy: .direct)],
            udpForwarding: true,
            ipv6Support: false,
            upstreamDNS: "223.5.5.5",
            enableFakeIP: true,
            allowLAN: false,
            localProxyPort: 7890
        )

        let (snapshot, singBoxJSON) = try SnapshotCompiler.compile(input: input)
        #expect(snapshot.schemaVersion == 2)
        #expect(snapshot.singBoxConfigFileName == AppGroupStorage.singBoxConfigFileName)
        #expect(singBoxJSON != nil)

        let encoded = try JSONEncoder().encode(snapshot)
        let decoded = try TunnelSnapshotStore.decode(data: encoded, expectedID: snapshot.snapshotID)
        #expect(decoded.selectedServer.host == "198.51.100.1")
        #expect(decoded.rules.count == 1)
        #expect(decoded.runtime.upstreamDNS == "223.5.5.5")

        // Mismatch check
        #expect(throws: (any Error).self) {
            _ = try TunnelSnapshotStore.decode(data: encoded, expectedID: UUID())
        }

        // Legacy v1 snapshot JSON compatibility
        let v1JSON = """
        {
          "schemaVersion": 1,
          "snapshotID": "22222222-2222-2222-2222-222222222222",
          "generatedAt": 0,
          "selectedServer": {
            "id": "33333333-3333-3333-3333-333333333333",
            "name": "OldNode",
            "type": "Shadowsocks",
            "host": "198.51.100.9",
            "port": 443,
            "method": "aes-256-gcm",
            "password": "test-password",
            "enableTLS": false,
            "allowInsecure": false
          },
          "runtime": {
            "runningMode": "Configuration",
            "udpForwarding": false,
            "ipv6Support": false
          }
        }
        """
        let decodedV1 = try TunnelSnapshotStore.decode(data: Data(v1JSON.utf8))
        #expect(decodedV1.schemaVersion == 1)
        #expect(decodedV1.rules.isEmpty)
        #expect(decodedV1.singBoxConfigFileName == nil)
    }

    @Test func runtimeCoordinatorStateTransitionsAreDeterministic() {
        let disconnectedOn = RuntimeCoordinator.computeLANProxyMode(
            vpnStatus: .disconnected,
            allowLAN: true,
            localProxyPort: 7890
        )
        #expect(disconnectedOn == .stopped)

        let disconnectedOff = RuntimeCoordinator.computeLANProxyMode(
            vpnStatus: .disconnected,
            allowLAN: false,
            localProxyPort: 7890
        )
        #expect(disconnectedOff == .stopped)

        for status: NEVPNStatus in [.connecting, .connected, .reasserting, .disconnecting] {
            let activeVPN = RuntimeCoordinator.computeLANProxyMode(
                vpnStatus: status,
                allowLAN: true,
                localProxyPort: 7890
            )
            #expect(activeVPN == .vpnMixedInbound(port: 7890))

            let activeVPNDisabled = RuntimeCoordinator.computeLANProxyMode(
                vpnStatus: status,
                allowLAN: false,
                localProxyPort: 7890
            )
            #expect(activeVPNDisabled == .stopped)
        }
    }
}
#endif
