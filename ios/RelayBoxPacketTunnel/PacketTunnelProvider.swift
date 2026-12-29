//
//  PacketTunnelProvider.swift
//  PacketTunnel
//
//  Thin NEPacketTunnelProvider shell delegating packet forwarding, routing,
//  and DNS to upstream sing-box via Libbox.xcframework.
//

import Foundation
@preconcurrency import NetworkExtension

private final class SendableBox<Value>: @unchecked Sendable {
    let value: Value
    init(_ value: Value) {
        self.value = value
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let tunnelDiagnostics = TunnelDiagnosticsStore()
    private let engine = SingBoxTunnelEngine()
    private let lifecycleQueue = DispatchQueue(label: "io.github.alioth1017.relaybox.ios.packettunnel.lifecycle", qos: .userInitiated)
    private let lifecycleLock = NSLock()
    private var isStopping = false

    private func setStopping(_ value: Bool) {
        lifecycleLock.lock()
        isStopping = value
        lifecycleLock.unlock()
    }

    private var stopping: Bool {
        lifecycleLock.lock()
        defer { lifecycleLock.unlock() }
        return isStopping
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        RBLogger.tunnel.info("=== startTunnel (sing-box) ===")
        setStopping(false)
        tunnelDiagnostics.clear()
        tunnelDiagnostics.recordStage("startTunnel entered")

        let requestedSnapshotID: UUID? = (options?["snapshot_id"] as? String).flatMap(UUID.init(uuidString:))
        let completionBox = SendableBox(completionHandler)

        lifecycleQueue.async { [weak self] in
            guard let self else {
                completionBox.value(NSError(domain: "PacketTunnelProvider", code: -1, userInfo: [NSLocalizedDescriptionKey: "Tunnel provider released"]))
                return
            }

            do {
                let snapshot = try self.loadSnapshot(snapshotID: requestedSnapshotID)
                self.tunnelDiagnostics.recordStage("snapshot loaded \(snapshot.snapshotID.uuidString)")

                let configJSON = try self.loadSingBoxConfig(for: snapshot)
                self.tunnelDiagnostics.recordStage("sing-box config ready")

                try self.engine.start(
                    configJSON: configJSON,
                    provider: self,
                    reloadConfigProvider: { [weak self] in
                        guard let self else {
                            throw NSError(domain: "PacketTunnelProvider", code: -1, userInfo: [NSLocalizedDescriptionKey: "Tunnel provider released"])
                        }
                        return try self.loadCurrentSingBoxConfig()
                    },
                    onStage: { [weak self] stage in
                        self?.tunnelDiagnostics.recordStage(stage)
                    }
                )
                self.tunnelDiagnostics.recordStage("sing-box tunnel started")
                completionBox.value(nil)
            } catch {
                // Security invariant: never log raw config JSON or credentials.
                let message = error.localizedDescription
                RBLogger.tunnel.error("Failed to start sing-box tunnel: \(message)")
                self.tunnelDiagnostics.recordError("Failed to start tunnel: \(message)")
                self.engine.stop()
                completionBox.value(error)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        RBLogger.tunnel.info("=== stopTunnel (reason: \(reason.rawValue)) ===")
        setStopping(true)
        tunnelDiagnostics.recordStop(reason: reason)
        let completionBox = SendableBox(completionHandler)
        lifecycleQueue.async { [weak self] in
            self?.engine.stop()
            completionBox.value()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let message = String(data: messageData, encoding: .utf8) else {
            completionHandler?(Data("invalid-message".utf8))
            return
        }

        if message == "app_became_active" {
            guard !stopping else {
                completionHandler?(Data("tunnel-stopping".utf8))
                return
            }
            engine.wake()
            completionHandler?(Data("ok".utf8))
            return
        }

        guard message.hasPrefix("reload_snapshot:") else {
            completionHandler?(Data("unsupported-message".utf8))
            return
        }

        let snapshotString = String(message.dropFirst("reload_snapshot:".count))
        guard let snapshotID = UUID(uuidString: snapshotString) else {
            completionHandler?(Data("invalid-snapshot-id".utf8))
            return
        }

        let completionBox = SendableBox(completionHandler)
        lifecycleQueue.async { [weak self] in
            guard let self else {
                completionBox.value?(Data("tunnel-provider-released".utf8))
                return
            }
            guard !self.stopping else {
                completionBox.value?(Data("tunnel-stopping".utf8))
                return
            }

            do {
                let snapshot = try TunnelSnapshotStore.load(expectedID: snapshotID)
                let configJSON = try self.loadSingBoxConfig(for: snapshot)
                self.tunnelDiagnostics.recordStage("hot reload requested \(snapshot.snapshotID.uuidString)")

                self.reasserting = true
                defer { self.reasserting = false }

                try self.engine.reload(configJSON: configJSON)
                self.tunnelDiagnostics.recordStage("hot reload applied \(snapshot.snapshotID.uuidString)")
                completionBox.value?(Data("ok".utf8))
            } catch {
                let message = error.localizedDescription
                RBLogger.tunnel.error("Hot reload failed: \(message)")
                self.tunnelDiagnostics.recordError("hot reload failed: \(message)")
                completionBox.value?(Data(message.utf8))
            }
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        let completionBox = SendableBox(completionHandler)
        engine.pause {
            completionBox.value()
        }
    }

    override func wake() {
        engine.wake()
    }

    // MARK: - Read-only Snapshot & Config Loading

    private func loadCurrentSingBoxConfig() throws -> String {
        let snapshot = try loadSnapshot(snapshotID: nil)
        return try loadSingBoxConfig(for: snapshot)
    }

    private func loadSnapshot(snapshotID: UUID?) throws -> TunnelConfigurationSnapshot {
        if let snapshotID {
            return try TunnelSnapshotStore.load(expectedID: snapshotID)
        }
        return try TunnelSnapshotStore.load()
    }

    private func loadSingBoxConfig(for snapshot: TunnelConfigurationSnapshot) throws -> String {
        if snapshot.singBoxConfigFileName != nil,
           let persisted = try? TunnelSnapshotStore.loadSingBoxConfig(),
           !persisted.isEmpty {
            return persisted
        }

        // Fallback: compile in-memory read-only from snapshot (never writes back).
        let mode = RoutingMode(rawValue: snapshot.runtime.runningMode) ?? .config
        let rules = snapshot.rules.isEmpty ? loadReadOnlyRulesFallback() : snapshot.rules
        let compileInput = SingBoxCompileInput(
            selectedServer: snapshot.selectedServer.toProxyServer(),
            runningMode: mode,
            rules: rules,
            customRuleSets: snapshot.customRuleSets,
            udpForwarding: snapshot.runtime.udpForwarding,
            ipv6Support: snapshot.runtime.ipv6Support,
            upstreamDNS: snapshot.runtime.upstreamDNS ?? "local",
            options: SingBoxCompileOptions(
                enableFakeIP: snapshot.runtime.enableFakeIP ?? true,
                enableBuiltinRuleSets: snapshot.runtime.enableBuiltinRuleSets ?? false,
                includeMixedInbound: snapshot.runtime.allowLAN ?? false,
                allowLAN: snapshot.runtime.allowLAN ?? false,
                localProxyPort: snapshot.runtime.localProxyPort ?? 7890,
                tunStack: snapshot.runtime.tunStack ?? "gvisor",
                mtu: snapshot.runtime.tunMTU ?? AppConfig.vpnMtu,
                remoteDNSType: snapshot.runtime.remoteDNSType ?? "https",
                remoteDNSServer: snapshot.runtime.remoteDNSServer ?? AppConfig.defaultRemoteDNSServer,
                regionPreset: snapshot.runtime.regionPreset.flatMap(RegionPreset.init(rawValue:)) ?? .cn,
                blockAds: snapshot.runtime.blockAds ?? true,
                bypassLAN: snapshot.runtime.bypassLAN ?? true,
                resolveDestination: snapshot.runtime.resolveDestination ?? false,
                strictRoute: snapshot.runtime.strictRoute ?? true,
                dnsStrategy: snapshot.runtime.dnsStrategy ?? "",
                independentDNSCache: snapshot.runtime.independentDNSCache ?? true,
                globalTLSFragment: snapshot.runtime.globalTLSFragment ?? false,
                globalTLSRecordFragment: snapshot.runtime.globalTLSRecordFragment ?? false,
                globalMuxEnabled: snapshot.runtime.globalMuxEnabled ?? false,
                globalMuxProtocol: snapshot.runtime.globalMuxProtocol ?? "h2mux",
                globalMuxPadding: snapshot.runtime.globalMuxPadding ?? true,
                warp: snapshot.runtime.warp
            )
        )
        return try SingBoxConfigBuilder.buildJSON(input: compileInput, prettyPrinted: false)
    }

    private func loadReadOnlyRulesFallback() -> [Rule] {
        guard let data = AppGroupStorage.coordinateRead(url: AppGroupStorage.rulesFileURL),
              let rules = try? JSONDecoder().decode([Rule].self, from: data) else {
            return []
        }
        return rules
    }
}
