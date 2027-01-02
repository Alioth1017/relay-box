//
//  PacketTunnelProvider.swift
//  PacketTunnel
//
//  Thin NEPacketTunnelProvider shell delegating packet forwarding, routing,
//  and DNS to upstream sing-box via Libbox.xcframework.
//

import Foundation
@preconcurrency import NetworkExtension
#if canImport(WidgetKit)
import WidgetKit
#endif

private final class SendableBox<Value>: @unchecked Sendable {
    let value: Value
    init(_ value: Value) {
        self.value = value
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let tunnelDiagnostics = TunnelDiagnosticsStore()
    private let engine = SingBoxTunnelEngine()
    private let liveActivityBridge = TunnelLiveActivityBridge()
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
                GeoAssetManager.seedBundledAssetsIfNeeded()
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
                    },
                    onUnexpectedStop: { [weak self] in
                        guard let self else { return }
                        self.setStopping(true)
                        self.tunnelDiagnostics.recordError("Tunnel stopped by sing-box serviceStop (low memory or fatal error)")
                        self.liveActivityBridge.stopAndEndLiveActivity()
                        self.reloadWidgetAndControlTimelines()
                    }
                )
                self.tunnelDiagnostics.recordStage("sing-box tunnel started")
                self.publishTunnelWidgetState(connected: true, snapshot: snapshot, preserveConnectedDate: false)
                self.liveActivityBridge.start()
                completionBox.value(nil)
            } catch {
                // Security invariant: never log raw config JSON or credentials.
                let message = error.localizedDescription
                RBLogger.tunnel.error("Failed to start sing-box tunnel: \(message)")
                self.tunnelDiagnostics.recordError("Failed to start tunnel: \(message)")
                self.engine.stop()
                self.liveActivityBridge.stopAndEndLiveActivity()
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
            self?.liveActivityBridge.stopAndEndLiveActivity()
            self?.reloadWidgetAndControlTimelines()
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
            liveActivityBridge.resume()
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

                try self.engine.reload(configJSON: configJSON)
                self.publishTunnelWidgetState(connected: true, snapshot: snapshot, preserveConnectedDate: true)
                self.tunnelDiagnostics.recordStage("hot reload applied \(snapshot.snapshotID.uuidString)")
                completionBox.value?(Data("ok".utf8))
            } catch let reloadError as SingBoxTunnelEngine.ReloadError {
                switch reloadError {
                case .rolledBack(let underlying):
                    let message = underlying.localizedDescription
                    RBLogger.tunnel.error("Hot reload failed and rolled back: \(message)")
                    self.tunnelDiagnostics.recordError("hot reload rolled back: \(message)")
                    completionBox.value?(Data("rolled_back:\(message)".utf8))
                case .serviceStopped:
                    let message = reloadError.localizedDescription
                    RBLogger.tunnel.error("Hot reload failed and stopped tunnel: \(message)")
                    self.tunnelDiagnostics.recordError("hot reload failed: \(message)")
                    completionBox.value?(Data(message.utf8))
                    self.setStopping(true)
                    self.liveActivityBridge.stopAndEndLiveActivity()
                    self.engine.stop()
                    self.cancelTunnelWithError(reloadError)
                }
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
        liveActivityBridge.pauseAndFlush()
        engine.pause {
            completionBox.value()
        }
    }

    override func wake() {
        engine.wake()
        liveActivityBridge.resume()
    }

    // MARK: - Read-only Snapshot & Config Loading

    private func publishTunnelWidgetState(
        connected: Bool,
        snapshot: TunnelConfigurationSnapshot?,
        preserveConnectedDate: Bool
    ) {
        let existing = WidgetStateStore.load()
        let now = Date()
        let nodeName = snapshot?.selectedServer.name ?? existing.nodeName
        let modeName = snapshot?.runtime.runningMode ?? existing.modeName
        let warpActive = snapshot?.runtime.warp.map { $0.enabled && $0.isConfigured } ?? existing.warpActive
        let state = WidgetVPNState(
            isConnected: connected,
            statusKey: connected ? "connected" : "disconnected",
            nodeName: nodeName,
            modeName: modeName,
            warpActive: warpActive,
            connectedDate: connected ? ((preserveConnectedDate ? existing.connectedDate : nil) ?? now) : nil,
            updatedAt: now,
            uplinkTotal: preserveConnectedDate ? existing.uplinkTotal : 0,
            downlinkTotal: preserveConnectedDate ? existing.downlinkTotal : 0,
            uplinkSpeed: preserveConnectedDate ? existing.uplinkSpeed : 0,
            downlinkSpeed: preserveConnectedDate ? existing.downlinkSpeed : 0
        )
        WidgetStateStore.save(state)
        reloadWidgetAndControlTimelines()
    }

    private func reloadWidgetAndControlTimelines() {
        #if canImport(WidgetKit)
        WidgetCenter.shared.reloadAllTimelines()
        #endif
        #if os(iOS) && !targetEnvironment(macCatalyst)
        if #available(iOS 18.0, *) {
            ControlCenter.shared.reloadAllControls()
        }
        #endif
    }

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
                enableBuiltinRuleSets: snapshot.runtime.enableBuiltinRuleSets ?? true,
                ruleSetSource: snapshot.runtime.ruleSetSource.flatMap(RuleSetSource.init(rawValue:)) ?? .sagernet,
                localGeoAssetsDir: GeoAssetManager.geoAssetsDirectoryURL.path,
                includeMixedInbound: snapshot.runtime.allowLAN ?? false,
                allowLAN: snapshot.runtime.allowLAN ?? false,
                localProxyPort: snapshot.runtime.localProxyPort ?? 7890,
                tunStack: snapshot.runtime.tunStack ?? "gvisor",
                mtu: snapshot.runtime.tunMTU ?? AppConfig.vpnMtu,
                logLevel: CoreLogLevel.normalize(snapshot.runtime.coreLogLevel),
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
                warp: snapshot.runtime.warp,
                preferAutoOutbound: snapshot.runtime.autoSelectOutbound ?? false,
                autoScopeSubscriptionId: (snapshot.runtime.autoSelectOutbound ?? false) ? snapshot.runtime.autoScopeSubscriptionId : nil,
                urlTestURL: URLTestProbePreset.normalize(snapshot.runtime.urlTestURL)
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
