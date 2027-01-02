import Foundation
import Combine
@preconcurrency import NetworkExtension

public enum LANProxyMode: Equatable, Sendable {
    case stopped
    case vpnMixedInbound(port: UInt16)
}

/// Central Main-App orchestrator for VPN status, TunnelCommandService IPC,
/// LAN proxy mode, Widgets/LiveActivity sync, and tunnel hot-reload triggers.
/// Keeps lifecycle side effects out of SwiftUI views.
public final class RuntimeCoordinator: ObservableObject, @unchecked Sendable {
    public static let shared = RuntimeCoordinator()

    @Published public private(set) var lanProxyMode: LANProxyMode = .stopped
    @Published public var pendingDeepLinkAction: DeepLinkAction?

    private let configManager: ConfigManager
    private let vpnManager: VPNManager
    private let tunnelCommandService: TunnelCommandService

    private var cancellables = Set<AnyCancellable>()
    private var isStarted = false
    private var lastReconciledProxyTag: String?

    init(
        configManager: ConfigManager = .shared,
        vpnManager: VPNManager = .shared,
        tunnelCommandService: TunnelCommandService = .shared
    ) {
        self.configManager = configManager
        self.vpnManager = vpnManager
        self.tunnelCommandService = tunnelCommandService
    }

    public static func computeLANProxyMode(
        vpnStatus: NEVPNStatus,
        allowLAN: Bool,
        localProxyPort: UInt16
    ) -> LANProxyMode {
        (isVPNLifecycleActive(vpnStatus) && allowLAN) ? .vpnMixedInbound(port: localProxyPort) : .stopped
    }

    private static func isVPNLifecycleActive(_ vpnStatus: NEVPNStatus) -> Bool {
        switch vpnStatus {
        case .connecting, .connected, .reasserting, .disconnecting:
            return true
        default:
            return false
        }
    }

    public func start() {
        guard !isStarted else { return }
        isStarted = true

        tunnelCommandService.onURLTestLatenciesUpdated = { [weak self] delays in
            self?.configManager.updateServerLatenciesFromURLTest(delays)
        }

        configManager.vpnURLTestProvider = { [weak self] completion in
            guard let self, self.tunnelCommandService.isConnectedToCore else {
                completion(false)
                return
            }
            self.tunnelCommandService.runURLTest { error in
                completion(error == nil)
            }
        }

        configManager.tunnelSettingsDidChange
            .removeDuplicates()
            .debounce(for: .milliseconds(250), scheduler: DispatchQueue.main)
            .sink { [weak self] _ in
                guard let self else { return }
                self.updateLANProxyMode()
                if self.isVPNReloadable {
                    self.vpnManager.requestTunnelHotReload(reason: "tunnel settings changed")
                }
                self.syncWidgetsAndLiveActivity()
            }
            .store(in: &cancellables)

        Publishers.CombineLatest(configManager.$selectedServerId, configManager.$autoSelectOutbound)
            .dropFirst()
            .removeDuplicates { $0.0 == $1.0 && $0.1 == $1.1 }
            .sink { [weak self] newId, useAuto in
                guard let self else { return }
                self.lastReconciledProxyTag = nil
                self.updateLANProxyMode()
                if self.vpnManager.status == .connected {
                    if useAuto {
                        if self.tunnelCommandService.isConnectedToCore && self.tunnelCommandService.isAutoGroupAvailable {
                            self.tunnelCommandService.selectAutoOutbound { error in
                                if error != nil {
                                    self.vpnManager.requestTunnelHotReload(reason: "auto select fallback")
                                }
                            }
                        } else {
                            self.vpnManager.requestTunnelHotReload(reason: "auto select enabled")
                        }
                    } else if let newId, self.tunnelCommandService.canSwitchOutboundSeamlessly(to: newId) {
                        self.tunnelCommandService.selectOutbound(serverID: newId) { error in
                            if error != nil {
                                self.vpnManager.requestTunnelHotReload(reason: "selected server changed (fallback)")
                            }
                        }
                    } else {
                        self.vpnManager.requestTunnelHotReload(reason: "selected server changed")
                    }
                } else if self.isVPNReloadable {
                    self.vpnManager.requestTunnelHotReload(reason: useAuto ? "auto select enabled" : "selected server changed")
                }
                self.syncWidgetsAndLiveActivity()
            }
            .store(in: &cancellables)

        configManager.$enableLiveActivity
            .dropFirst()
            .sink { [weak self] _ in
                self?.syncWidgetsAndLiveActivity()
            }
            .store(in: &cancellables)

        configManager.$enableOnDemand
            .dropFirst()
            .sink { [weak self] _ in
                self?.vpnManager.applyOnDemandSettings()
            }
            .store(in: &cancellables)

        configManager.$onDemandMode
            .dropFirst()
            .sink { [weak self] _ in
                self?.vpnManager.applyOnDemandSettings()
            }
            .store(in: &cancellables)

        configManager.$onDemandExcludedSSIDs
            .dropFirst()
            .sink { [weak self] _ in
                self?.vpnManager.applyOnDemandSettings()
            }
            .store(in: &cancellables)

        NotificationCenter.default.publisher(for: .configRulesDidChange)
            .sink { [weak self] _ in
                self?.vpnManager.requestTunnelHotReload(reason: "rules changed")
            }
            .store(in: &cancellables)

        NotificationCenter.default.publisher(for: .selectedServerConfigDidChange)
            .sink { [weak self] _ in
                guard let self else { return }
                self.vpnManager.requestTunnelHotReload(reason: "selected server updated")
                self.syncWidgetsAndLiveActivity()
            }
            .store(in: &cancellables)

        vpnManager.$status
            .dropFirst()
            .sink { [weak self] newStatus in
                if newStatus != .connected {
                    self?.lastReconciledProxyTag = nil
                }
                self?.updateLANProxyMode(vpnStatus: newStatus)
                self?.syncCommandClient(for: newStatus)
                self?.syncWidgetsAndLiveActivity(vpnStatus: newStatus)
                if newStatus == .connected {
                    self?.scheduleGeoAssetRefreshIfConnected()
                }
            }
            .store(in: &cancellables)

        tunnelCommandService.$status
            .throttle(for: .seconds(3), scheduler: DispatchQueue.main, latest: true)
            .sink { [weak self] statusSnapshot in
                guard let self,
                      self.vpnManager.status == .connected,
                      statusSnapshot.trafficAvailable else {
                    return
                }
                self.syncWidgetsAndLiveActivity(vpnStatus: .connected, statusSnapshot: statusSnapshot)
            }
            .store(in: &cancellables)

        tunnelCommandService.$groups
            .receive(on: DispatchQueue.main)
            .sink { [weak self] groups in
                guard let self,
                      self.vpnManager.status == .connected,
                      let proxyGroup = groups.first(where: { $0.tag == SingBoxConfigBuilder.proxyGroupTag }),
                      let desired = self.desiredProxySelectorTag(in: proxyGroup) else {
                    return
                }
                if proxyGroup.selected == desired {
                    self.lastReconciledProxyTag = nil
                } else if self.lastReconciledProxyTag != desired {
                    self.lastReconciledProxyTag = desired
                    PersistentDiagnosticLogStore.shared.append(
                        level: "INFO",
                        category: "ALIGN",
                        message: "reconciling proxy selector '\(proxyGroup.selected)' -> '\(desired)'"
                    )
                    self.tunnelCommandService.selectOutbound(
                        groupTag: SingBoxConfigBuilder.proxyGroupTag,
                        outboundTag: desired
                    ) { [weak self] error in
                        if let error {
                            PersistentDiagnosticLogStore.shared.append(level: "WARN", category: "ALIGN", message: "reconcile failed: \(error.localizedDescription)")
                            self?.lastReconciledProxyTag = nil
                        }
                    }
                }
            }
            .store(in: &cancellables)

        tunnelCommandService.$groups
            .map { groups -> UUID? in
                guard let proxyGroup = groups.first(where: { $0.tag == SingBoxConfigBuilder.proxyGroupTag }) else {
                    return nil
                }
                let selectedTag: String
                if proxyGroup.selected == SingBoxConfigBuilder.autoGroupTag {
                    selectedTag = groups.first(where: { $0.tag == SingBoxConfigBuilder.autoGroupTag })?.selected ?? ""
                } else {
                    selectedTag = proxyGroup.selected
                }
                return SingBoxConfigBuilder.serverID(fromOutboundTag: selectedTag)
            }
            .removeDuplicates()
            .dropFirst()
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                guard let self, self.vpnManager.status == .connected else { return }
                self.syncWidgetsAndLiveActivity(vpnStatus: .connected)
            }
            .store(in: &cancellables)

        updateLANProxyMode()
        syncCommandClient(for: vpnManager.status)
        syncWidgetsAndLiveActivity()
    }

    public func handleSceneDidBecomeInactive() {
        configManager.flushPendingPersistence()
    }

    public func handleSceneDidEnterBackground() {
        configManager.flushPendingPersistence()
        #if os(iOS) && !targetEnvironment(macCatalyst)
        tunnelCommandService.setForegroundActive(false)
        tunnelCommandService.disconnect()
        configManager.pauseBackgroundTimers()
        #endif
    }

    public func handleSceneDidBecomeActive() {
        tunnelCommandService.setForegroundActive(true)
        configManager.resumeForegroundTimers()
        vpnManager.notifyTunnelAppBecameActive()
        updateLANProxyMode()
        syncCommandClient(for: vpnManager.status)
        syncWidgetsAndLiveActivity()
        consumePendingWidgetActionIfNeeded()
        configManager.refreshDueSubscriptionsIfNeeded()
    }

    public func handleIncomingURL(_ url: URL) {
        if url.scheme?.lowercased() == "relaybox",
           url.host?.lowercased() == "open" {
            // Focus-only URL from widgets/Live Activity; never triggers VPN toggle.
            return
        }
        if let action = DeepLinkParser.parse(url) {
            DispatchQueue.main.async {
                self.pendingDeepLinkAction = action
            }
        } else {
            RBLogger.general.warning("[Coordinator] Ignored unsupported deep link")
        }
    }

    private func consumePendingWidgetActionIfNeeded() {
        guard let action = WidgetStateStore.consumePendingAction() else { return }
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            switch action {
            case "connect":
                if !self.vpnManager.isConnected,
                   let server = self.currentSelectedServer() {
                    self.vpnManager.connect(with: server)
                }
            case "disconnect":
                if self.vpnManager.isConnected || self.vpnManager.status == .connecting {
                    self.vpnManager.disconnect()
                }
            case "toggle":
                if self.vpnManager.isConnected {
                    self.vpnManager.disconnect()
                } else if let server = self.currentSelectedServer() {
                    self.vpnManager.connect(with: server)
                }
            default:
                break
            }
        }
    }

    private func desiredProxySelectorTag(in proxyGroup: TunnelOutboundGroup) -> String? {
        let memberTags = Set(proxyGroup.items.map(\.tag))
        if configManager.warpEnabled,
           configManager.activeWARPConfig.isConfigured,
           (configManager.warpChainMode == .proxyOverWarp || configManager.warpChainMode == .standalone),
           memberTags.contains(SingBoxConfigBuilder.warpEndpointTag) {
            return SingBoxConfigBuilder.warpEndpointTag
        }
        if configManager.autoSelectOutbound {
            if memberTags.contains(SingBoxConfigBuilder.autoGroupTag) {
                return SingBoxConfigBuilder.autoGroupTag
            }
            if let sid = configManager.selectedServerId {
                let tag = SingBoxConfigBuilder.outboundTag(for: sid)
                if memberTags.contains(tag) {
                    return tag
                }
            }
            return nil
        }
        if let sid = configManager.selectedServerId {
            let tag = SingBoxConfigBuilder.outboundTag(for: sid)
            if memberTags.contains(tag) {
                return tag
            }
        }
        return nil
    }

    private func currentSelectedServer() -> ProxyServer? {
        if let selectedId = configManager.selectedServerId,
           let server = configManager.proxies.first(where: { $0.id == selectedId }) {
            return server
        }
        return configManager.proxies.first
    }

    private func syncWidgetsAndLiveActivity(
        vpnStatus: NEVPNStatus? = nil,
        statusSnapshot: TunnelStatusSnapshot? = nil
    ) {
        let effectiveStatus = vpnStatus ?? vpnManager.status
        let stored = WidgetStateStore.load()
        let preserveOnReassert = (effectiveStatus == .reasserting) && (stored.isConnected || stored.statusKey == "connected")
        let isEffectivelyConnected = (effectiveStatus == .connected) || preserveOnReassert
        let statusKey: String
        switch effectiveStatus {
        case .connected:
            statusKey = "connected"
        case .reasserting:
            statusKey = preserveOnReassert ? "connected" : "connecting"
        case .connecting:
            statusKey = "connecting"
        default:
            statusKey = "disconnected"
        }

        let uplinkTotal: Int64
        let downlinkTotal: Int64
        let uplinkSpeed: Int64
        let downlinkSpeed: Int64

        if isEffectivelyConnected {
            if effectiveStatus == .connected,
               let snapshot = statusSnapshot ?? (tunnelCommandService.status.trafficAvailable ? tunnelCommandService.status : nil) {
                uplinkTotal = max(0, snapshot.uplinkTotal)
                downlinkTotal = max(0, snapshot.downlinkTotal)
                uplinkSpeed = max(0, snapshot.uplinkSpeed)
                downlinkSpeed = max(0, snapshot.downlinkSpeed)
            } else if stored.isConnected || stored.statusKey == "connected" {
                // Preserve last traffic snapshot written by PacketTunnel while command.sock reconnects or reasserts.
                uplinkTotal = stored.uplinkTotal
                downlinkTotal = stored.downlinkTotal
                uplinkSpeed = stored.uplinkSpeed
                downlinkSpeed = stored.downlinkSpeed
            } else {
                uplinkTotal = 0
                downlinkTotal = 0
                uplinkSpeed = 0
                downlinkSpeed = 0
            }
        } else {
            uplinkTotal = 0
            downlinkTotal = 0
            uplinkSpeed = 0
            downlinkSpeed = 0
        }

        let resolvedNodeName: String
        if configManager.autoSelectOutbound,
           let resolvedID = tunnelCommandService.activeResolvedServerID,
           let resolvedServer = configManager.proxies.first(where: { $0.id == resolvedID }) {
            resolvedNodeName = resolvedServer.name
        } else {
            resolvedNodeName = currentSelectedServer()?.name ?? ""
        }
        let state = WidgetVPNState(
            isConnected: isEffectivelyConnected,
            statusKey: statusKey,
            nodeName: resolvedNodeName,
            modeName: configManager.runningMode.rawValue,
            warpActive: configManager.warpEnabled && configManager.activeWARPConfig.isConfigured,
            connectedDate: isEffectivelyConnected ? (vpnManager.connectedDate ?? stored.connectedDate) : nil,
            updatedAt: Date(),
            uplinkTotal: uplinkTotal,
            downlinkTotal: downlinkTotal,
            uplinkSpeed: uplinkSpeed,
            downlinkSpeed: downlinkSpeed
        )
        LiveActivityManager.shared.sync(
            state: state,
            enableLiveActivity: configManager.enableLiveActivity
        )
    }

    private var isVPNReloadable: Bool {
        switch vpnManager.status {
        case .connected, .connecting, .reasserting:
            return true
        default:
            return false
        }
    }

    private func syncCommandClient(for vpnStatus: NEVPNStatus) {
        switch vpnStatus {
        case .connected:
            if !tunnelCommandService.isConnectedToCore {
                tunnelCommandService.connect()
            }
        case .disconnected, .invalid:
            tunnelCommandService.disconnect()
        default:
            break
        }
    }

    private func scheduleGeoAssetRefreshIfConnected() {
        let source = configManager.ruleSetSource
        DispatchQueue.main.asyncAfter(deadline: .now() + 5.0) { [weak self] in
            guard let self, self.vpnManager.status == .connected else { return }
            GeoAssetManager.refreshStaleAssetsInBackground(source: source)
        }
    }

    private func updateLANProxyMode(vpnStatus: NEVPNStatus? = nil) {
        let mode = Self.computeLANProxyMode(
            vpnStatus: vpnStatus ?? vpnManager.status,
            allowLAN: configManager.allowLAN,
            localProxyPort: configManager.localProxyPort
        )
        if lanProxyMode != mode {
            lanProxyMode = mode
        }
    }
}
