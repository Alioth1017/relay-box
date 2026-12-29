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

        configManager.$selectedServerId
            .dropFirst()
            .sink { [weak self] newId in
                guard let self else { return }
                self.updateLANProxyMode()
                if self.vpnManager.status == .connected,
                   let newId,
                   self.tunnelCommandService.canSwitchOutboundSeamlessly(to: newId) {
                    self.tunnelCommandService.selectOutbound(serverID: newId) { error in
                        if error != nil {
                            self.vpnManager.requestTunnelHotReload(reason: "selected server changed (fallback)")
                        }
                    }
                } else if self.isVPNReloadable {
                    self.vpnManager.requestTunnelHotReload(reason: "selected server changed")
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
                self?.updateLANProxyMode(vpnStatus: newStatus)
                self?.syncCommandClient(for: newStatus)
                self?.syncWidgetsAndLiveActivity(vpnStatus: newStatus)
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

    private func currentSelectedServer() -> ProxyServer? {
        if let selectedId = configManager.selectedServerId,
           let server = configManager.proxies.first(where: { $0.id == selectedId }) {
            return server
        }
        return configManager.proxies.first
    }

    private func syncWidgetsAndLiveActivity(vpnStatus: NEVPNStatus? = nil) {
        let effectiveStatus = vpnStatus ?? vpnManager.status
        let statusKey: String
        switch effectiveStatus {
        case .connected:
            statusKey = "connected"
        case .connecting, .reasserting:
            statusKey = "connecting"
        default:
            statusKey = "disconnected"
        }

        let nodeName = currentSelectedServer()?.name ?? ""
        let state = WidgetVPNState(
            isConnected: effectiveStatus == .connected,
            statusKey: statusKey,
            nodeName: nodeName,
            modeName: configManager.runningMode.rawValue,
            warpActive: configManager.warpEnabled && configManager.activeWARPConfig.isConfigured,
            connectedDate: effectiveStatus == .connected ? vpnManager.connectedDate : nil,
            updatedAt: Date()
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
