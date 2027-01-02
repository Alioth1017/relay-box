import Foundation
@preconcurrency import NetworkExtension
#if canImport(Libbox)
@preconcurrency import Libbox
#endif
import Combine

class VPNManager: ObservableObject, @unchecked Sendable {
    static let shared = VPNManager()
    
    @Published var isConnected = false
    @Published var status: NEVPNStatus = .disconnected
    @Published var connectedDate: Date? = nil
    @Published var connectionError: String?
    @Published var isReady = false  // True when initialization is complete
    
    private var manager: NETunnelProviderManager?
    private let diagnosticsStore = TunnelDiagnosticsStore()
    private let expectedLocalizedDescription = "RelayBox"
    private static let onDemandPausedKey = "on_demand_paused_by_disconnect"
    private var userInitiatedDisconnect = false
    private var unexpectedDisconnectRetryCount = 0
    private var reconnectWorkItem: DispatchWorkItem?
    private var hotReloadWorkItem: DispatchWorkItem?
    private var pendingHotReloadReason: String?
    private var readyWaiters: [@Sendable (Bool) -> Void] = []
    private let lifecycleLock = NSLock()
    private var connectGeneration: UInt64 = 0
    #if DEBUG
    private let connectivityProbe = VPNConnectivityProbe()
    #endif

    private var isOnDemandPausedByDisconnect: Bool {
        get { AppGroupStorage.groupDefaults?.bool(forKey: Self.onDemandPausedKey) ?? false }
        set { AppGroupStorage.groupDefaults?.set(newValue, forKey: Self.onDemandPausedKey) }
    }

    private var effectiveOnDemandEnabled: Bool {
        ConfigManager.shared.enableOnDemand && !isOnDemandPausedByDisconnect
    }

    private func bumpConnectGeneration() -> UInt64 {
        lifecycleLock.lock()
        defer { lifecycleLock.unlock() }
        connectGeneration &+= 1
        return connectGeneration
    }

    private func isCurrentConnectGeneration(_ generation: UInt64) -> Bool {
        lifecycleLock.lock()
        defer { lifecycleLock.unlock() }
        return connectGeneration == generation
    }
    
    private var connectRetryCount = 0
    private static let maxConnectRetries = 3
    private static let maxUnexpectedDisconnectRetries = 2

    init() {
        RBLogger.vpn.info("init")
        loadVPNPreference()
        
        NotificationCenter.default.addObserver(self, selector: #selector(vpnStatusDidChange), name: .NEVPNStatusDidChange, object: nil)
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
    }

    private func markReadyOnMain() {
        isReady = true
        guard !readyWaiters.isEmpty else { return }
        let waiters = readyWaiters
        readyWaiters.removeAll()
        for waiter in waiters {
            waiter(true)
        }
    }

    private final class OnceFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var didFire = false

        func trigger() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            guard !didFire else { return false }
            didFire = true
            return true
        }
    }

    @MainActor
    func waitUntilReady(timeoutSeconds: TimeInterval = 4.0) async -> Bool {
        if isReady {
            return true
        }

        return await withCheckedContinuation { continuation in
            let once = OnceFlag()
            let resolve: @Sendable (Bool) -> Void = { ready in
                guard once.trigger() else { return }
                continuation.resume(returning: ready)
            }

            readyWaiters.append(resolve)
            DispatchQueue.main.asyncAfter(deadline: .now() + max(0, timeoutSeconds)) { [weak self] in
                resolve(self?.isReady ?? false)
            }
        }
    }
    
    private func loadVPNPreference() {
        RBLogger.vpn.info("Loading VPN preferences...")
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            guard let self else { return }
            
            if let error = error {
                RBLogger.vpn.error("Failed to load VPN preferences: \(error.localizedDescription)")
                DispatchQueue.main.async {
                    self.markReadyOnMain()
                    self.connectionError = "Failed to load VPN configuration: \(error.localizedDescription)"
                }
                return
            }
            
            if let managers = managers, let existingManager = self.selectManagedTunnel(from: managers) {
                RBLogger.vpn.info("Found existing VPN manager")
                self.prepareManager(existingManager)
            } else {
                RBLogger.vpn.info("No existing manager, creating new one...")
                self.createVPNPreference()
            }
        }
    }
    
    private func createVPNPreference() {
        let newManager = NETunnelProviderManager()
        configure(manager: newManager)
        
        newManager.saveToPreferences { [weak self] error in
            guard let self else { return }
            if let error = error {
                DispatchQueue.main.async {
                    RBLogger.vpn.error("Failed to save VPN preference: \(error.localizedDescription)")
                    self.markReadyOnMain()
                    self.connectionError = "Failed to create VPN profile: \(error.localizedDescription)"
                }
                return
            }

            RBLogger.vpn.info("VPN preference saved successfully")
            newManager.loadFromPreferences { loadError in
                if let loadError = loadError {
                    DispatchQueue.main.async {
                        RBLogger.vpn.error("Failed to load newly created VPN preference: \(loadError.localizedDescription)")
                        self.markReadyOnMain()
                        self.connectionError = "Failed to reload VPN profile: \(loadError.localizedDescription)"
                    }
                    return
                }

                self.prepareManager(newManager, needsSave: false)
            }
        }
    }

    private func selectManagedTunnel(from managers: [NETunnelProviderManager]) -> NETunnelProviderManager? {
        let expectedProvider = expectedProviderBundleIdentifier

        if let exactMatch = managers.first(where: { manager in
            guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else { return false }
            return proto.providerBundleIdentifier == expectedProvider
        }) {
            return exactMatch
        }

        if let descriptionMatch = managers.first(where: { $0.localizedDescription == expectedLocalizedDescription }) {
            return descriptionMatch
        }

        return nil
    }

    private var expectedProviderBundleIdentifier: String {
        (Bundle.main.bundleIdentifier ?? "") + ".PacketTunnel"
    }

    static func buildOnDemandRules(
        enabled: Bool,
        mode: OnDemandMode = .untrustedWiFi,
        excludedSSIDs: [String]
    ) -> [NEOnDemandRule] {
        guard enabled else { return [] }

        switch mode {
        case .always:
            let connectRule = NEOnDemandRuleConnect()
            connectRule.interfaceTypeMatch = .any
            return [connectRule]
        case .cellularOnly:
            let wifiDisconnect = NEOnDemandRuleDisconnect()
            wifiDisconnect.interfaceTypeMatch = .wiFi
            let cellularConnect = NEOnDemandRuleConnect()
            cellularConnect.interfaceTypeMatch = .cellular
            let fallbackDisconnect = NEOnDemandRuleDisconnect()
            fallbackDisconnect.interfaceTypeMatch = .any
            return [wifiDisconnect, cellularConnect, fallbackDisconnect]
        case .untrustedWiFi:
            var rules: [NEOnDemandRule] = []
            var seen = Set<String>()
            let cleanedSSIDs = excludedSSIDs
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty && seen.insert($0).inserted }

            if !cleanedSSIDs.isEmpty {
                let wifiDisconnect = NEOnDemandRuleDisconnect()
                wifiDisconnect.interfaceTypeMatch = .wiFi
                wifiDisconnect.ssidMatch = cleanedSSIDs
                rules.append(wifiDisconnect)
            }

            let connectRule = NEOnDemandRuleConnect()
            connectRule.interfaceTypeMatch = .any
            rules.append(connectRule)
            return rules
        }
    }

    private func configure(manager: NETunnelProviderManager) {
        let protocolConfig = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        protocolConfig.providerBundleIdentifier = expectedProviderBundleIdentifier
        protocolConfig.serverAddress = expectedLocalizedDescription
        protocolConfig.disconnectOnSleep = false
        manager.protocolConfiguration = protocolConfig
        manager.localizedDescription = expectedLocalizedDescription
        manager.isEnabled = true
        let onDemandEnabled = effectiveOnDemandEnabled
        manager.isOnDemandEnabled = onDemandEnabled
        manager.onDemandRules = Self.buildOnDemandRules(
            enabled: onDemandEnabled,
            mode: ConfigManager.shared.onDemandMode,
            excludedSSIDs: ConfigManager.shared.onDemandExcludedSSIDs
        )
    }

    func applyOnDemandSettings() {
        isOnDemandPausedByDisconnect = false
        guard let manager else { return }
        configure(manager: manager)
        manager.saveToPreferences { error in
            if let error {
                RBLogger.vpn.error("Failed to save On-Demand settings: \(error.localizedDescription)")
            } else {
                RBLogger.vpn.info("On-Demand settings saved (enabled=\(manager.isOnDemandEnabled))")
            }
        }
    }

    private func needsConfigurationUpdate(_ manager: NETunnelProviderManager) -> Bool {
        guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else {
            return true
        }

        return proto.providerBundleIdentifier != expectedProviderBundleIdentifier
            || proto.serverAddress != expectedLocalizedDescription
            || proto.disconnectOnSleep != false
            || manager.localizedDescription != expectedLocalizedDescription
            || !manager.isEnabled
            || manager.isOnDemandEnabled != effectiveOnDemandEnabled
    }

    private func prepareManager(_ manager: NETunnelProviderManager, needsSave: Bool? = nil) {
        let shouldSave = needsSave ?? needsConfigurationUpdate(manager)
        configure(manager: manager)

        let finish: @Sendable () -> Void = { [weak self] in
            guard let self else { return }
            DispatchQueue.main.async {
                self.manager = manager
                // Populate status/isConnected synchronously BEFORE resuming waitUntilReady() waiters.
                self.applyStatusNowOnMain()
                self.markReadyOnMain()
            }
        }

        guard shouldSave else {
            finish()
            return
        }

        RBLogger.vpn.info("Updating VPN manager configuration for current PacketTunnel extension")
        manager.saveToPreferences { [weak self] error in
            guard let self else { return }
            if let error = error {
                RBLogger.vpn.error("Failed to refresh VPN manager configuration: \(error.localizedDescription)")
                DispatchQueue.main.async {
                    self.manager = manager
                    self.applyStatusNowOnMain()
                    self.connectionError = "Failed to refresh VPN configuration: \(error.localizedDescription)"
                    self.markReadyOnMain()
                }
                return
            }

            manager.loadFromPreferences { error in
                if let error = error {
                    RBLogger.vpn.error("Failed to reload refreshed VPN manager: \(error.localizedDescription)")
                    DispatchQueue.main.async {
                        self.manager = manager
                        self.applyStatusNowOnMain()
                        self.connectionError = "Failed to reload VPN configuration: \(error.localizedDescription)"
                        self.markReadyOnMain()
                    }
                    return
                }

                finish()
            }
        }
    }
    
    @objc private func vpnStatusDidChange(_ notification: Notification) {
        updateStatus()
    }
    
    private func updateStatus() {
        guard manager != nil else { return }
        DispatchQueue.main.async {
            self.applyStatusNowOnMain()
        }
    }

    private func applyStatusNowOnMain() {
        guard let manager = manager else { return }
        let previousStatus = self.status
        let newStatus = manager.connection.status
        // Deduplicate: only log & update when status actually changes
        guard newStatus != self.status else { return }
        RBLogger.vpn.info("Status: \(newStatus.rawValue) (0=invalid,1=disconnected,2=connecting,3=connected,4=reasserting,5=disconnecting)")
        self.status = newStatus
        self.isConnected = (newStatus == .connected || newStatus == .connecting || newStatus == .reasserting)

        if newStatus == .connecting {
            self.userInitiatedDisconnect = false
        } else if newStatus == .connected {
            self.userInitiatedDisconnect = false
            self.connectedDate = manager.connection.connectedDate ?? self.connectedDate ?? Date()
            self.unexpectedDisconnectRetryCount = 0
            self.reconnectWorkItem?.cancel()
            self.reconnectWorkItem = nil
            if let pendingReason = self.pendingHotReloadReason {
                self.pendingHotReloadReason = nil
                self.requestTunnelHotReload(reason: pendingReason, immediate: false)
            }
        } else if newStatus == .disconnected || newStatus == .invalid {
            self.connectedDate = nil
            self.pendingHotReloadReason = nil
        }

        #if DEBUG
        if newStatus == .connected {
            self.connectivityProbe.schedule()
        } else if newStatus == .disconnected || newStatus == .disconnecting || newStatus == .invalid {
            self.connectivityProbe.cancel()
        }
        #endif

        if newStatus == .disconnected {
            if self.userInitiatedDisconnect {
                self.userInitiatedDisconnect = false
                self.unexpectedDisconnectRetryCount = 0
                self.reconnectWorkItem?.cancel()
                self.reconnectWorkItem = nil
                return
            }
            if !self.scheduleAutoReconnectIfNeeded(previousStatus: previousStatus) {
                self.maybeExposeTunnelDiagnostic(previousStatus: previousStatus)
            }
        }
    }
    
    func connect(with server: ProxyServer) {
        let generation = bumpConnectGeneration()
        RBLogger.vpn.info("connect() called — server: \(server.name, privacy: .private) (\(server.host, privacy: .private):\(server.port))")
        RBLogger.vpn.info("Running mode: \(ConfigManager.shared.runningMode.rawValue)")
        RBLogger.vpn.info("Selected server id: \(ConfigManager.shared.selectedServerId?.uuidString ?? "nil")")
        RBLogger.vpn.info("isReady=\(self.isReady), manager=\(self.manager != nil ? "exists" : "nil")")
        
        // Clear previous error and resume On-Demand on explicit user connect.
        isOnDemandPausedByDisconnect = false
        hotReloadWorkItem?.cancel()
        hotReloadWorkItem = nil
        pendingHotReloadReason = nil
        DispatchQueue.main.async {
            self.userInitiatedDisconnect = false
            self.connectionError = nil
            self.reconnectWorkItem?.cancel()
            self.reconnectWorkItem = nil
        }
        
        guard let manager = manager else {
            RBLogger.vpn.error("ERROR: manager is nil, not ready yet")
            
            guard connectRetryCount < VPNManager.maxConnectRetries else {
                RBLogger.vpn.error("Max retries (\(VPNManager.maxConnectRetries)) reached. Giving up.")
                DispatchQueue.main.async {
                    self.connectionError = "VPN Profile not ready after \(VPNManager.maxConnectRetries) retries. Please try again."
                    self.connectRetryCount = 0
                }
                return
            }
            
            connectRetryCount += 1
            DispatchQueue.main.async {
                self.connectionError = "VPN Profile not ready. Retrying (\(self.connectRetryCount)/\(VPNManager.maxConnectRetries))..."
            }
            loadVPNPreference()
            // Retry after a brief delay
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
                guard let self else { return }
                if self.manager != nil {
                    RBLogger.vpn.info("Retrying connect after reload...")
                    self.connect(with: server)
                } else {
                    RBLogger.vpn.error("Still not ready after retry \(self.connectRetryCount)")
                    self.connectionError = "VPN Profile not ready. Please try again."
                    self.connectRetryCount = 0
                }
            }
            return
        }
        
        // Reset retry count on successful manager access
        connectRetryCount = 0
        
        // Ensure manager is enabled and points to the current PacketTunnel extension
        configure(manager: manager)
        manager.saveToPreferences { [weak self] saveError in
            guard let self else { return }
            guard self.isCurrentConnectGeneration(generation), !self.userInitiatedDisconnect else {
                RBLogger.vpn.debug("Skipping stale connect save callback")
                return
            }
            if let saveError = saveError {
                RBLogger.vpn.error("Failed to enable manager: \(saveError.localizedDescription)")
            }
            
            // Reload after save to get latest state
            manager.loadFromPreferences { error in
                guard self.isCurrentConnectGeneration(generation), !self.userInitiatedDisconnect else {
                    RBLogger.vpn.debug("Skipping stale connect load callback")
                    return
                }
                if let error = error {
                    RBLogger.vpn.error("Failed to load preferences: \(error.localizedDescription)")
                    DispatchQueue.main.async {
                        self.connectionError = "Failed to load preferences: \(error.localizedDescription)"
                    }
                    return
                }
                
                do {
                    let snapshot = try SnapshotCompiler.compileAndPersist(config: ConfigManager.shared, server: server)

                    // SECURITY: Pass only the snapshot ID over XPC — never send plaintext passwords.
                    let options: [String: NSObject] = [
                        "snapshot_id": snapshot.snapshotID.uuidString as NSObject,
                        "mode": ConfigManager.shared.runningMode.rawValue as NSObject
                    ]
                    
                    RBLogger.vpn.info("Compiled tunnel snapshot: id=\(snapshot.snapshotID.uuidString), schema=\(snapshot.schemaVersion)")
                    RBLogger.vpn.info("Starting VPN tunnel with snapshot_id=\(snapshot.snapshotID.uuidString), mode=\(ConfigManager.shared.runningMode.rawValue)")
                    PersistentDiagnosticLogStore.shared.append(
                        level: "INFO",
                        category: "VPN",
                        message: "startVPNTunnel snapshot=\(snapshot.snapshotID.uuidString) mode=\(ConfigManager.shared.runningMode.rawValue) server=\(server.id.uuidString) log_level=\(CoreLogLevel.normalize(ConfigManager.shared.coreLogLevel))"
                    )
                    try manager.connection.startVPNTunnel(options: options)
                    RBLogger.vpn.info("startVPNTunnel() called successfully")
                } catch {
                    PersistentDiagnosticLogStore.shared.append(level: "ERROR", category: "VPN", message: "startVPNTunnel failed: \(error.localizedDescription)")
                    RBLogger.vpn.error("Failed to start VPN: \(error.localizedDescription)")
                    DispatchQueue.main.async {
                        self.connectionError = "Failed to start VPN: \(error.localizedDescription)"
                    }
                }
            }
        }
    }
    
    func disconnect() {
        RBLogger.vpn.info("disconnect() called")
        PersistentDiagnosticLogStore.shared.append(level: "INFO", category: "VPN", message: "disconnect() requested by user")
        _ = bumpConnectGeneration()
        userInitiatedDisconnect = true
        if ConfigManager.shared.enableOnDemand {
            isOnDemandPausedByDisconnect = true
        }
        unexpectedDisconnectRetryCount = 0
        reconnectWorkItem?.cancel()
        reconnectWorkItem = nil
        hotReloadWorkItem?.cancel()
        hotReloadWorkItem = nil
        pendingHotReloadReason = nil
        connectionError = nil
        #if DEBUG
        connectivityProbe.cancel()
        #endif
        guard let manager else { return }
        manager.connection.stopVPNTunnel()
        if manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            manager.saveToPreferences { error in
                if let error {
                    RBLogger.vpn.error("Failed to pause On-Demand during disconnect: \(error.localizedDescription)")
                    return
                }
                manager.loadFromPreferences { _ in
                    manager.connection.stopVPNTunnel()
                }
            }
        }
    }

    @MainActor
    func disconnectFromIntent() async {
        _ = await waitUntilReady(timeoutSeconds: 4.0)
        _ = bumpConnectGeneration()
        userInitiatedDisconnect = true
        if ConfigManager.shared.enableOnDemand {
            isOnDemandPausedByDisconnect = true
        }
        unexpectedDisconnectRetryCount = 0
        reconnectWorkItem?.cancel()
        reconnectWorkItem = nil
        hotReloadWorkItem?.cancel()
        hotReloadWorkItem = nil
        pendingHotReloadReason = nil
        connectionError = nil
        guard let manager else { return }
        manager.connection.stopVPNTunnel()
        if manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            let saveError: Error? = await withCheckedContinuation { continuation in
                manager.saveToPreferences { error in
                    continuation.resume(returning: error)
                }
            }
            if let saveError {
                RBLogger.vpn.error("Intent failed to pause On-Demand during disconnect: \(saveError.localizedDescription)")
            } else {
                let _: Error? = await withCheckedContinuation { continuation in
                    manager.loadFromPreferences { error in
                        continuation.resume(returning: error)
                    }
                }
                manager.connection.stopVPNTunnel()
            }
        }
    }

    @MainActor
    func setTunnelConnectedFromIntent(_ shouldConnect: Bool, server: ProxyServer?) async {
        _ = await waitUntilReady(timeoutSeconds: 4.0)
        if !shouldConnect {
            await disconnectFromIntent()
            return
        }
        guard let server else { return }
        guard let manager else {
            connect(with: server)
            return
        }

        let generation = bumpConnectGeneration()
        isOnDemandPausedByDisconnect = false
        hotReloadWorkItem?.cancel()
        hotReloadWorkItem = nil
        pendingHotReloadReason = nil
        userInitiatedDisconnect = false
        connectionError = nil
        reconnectWorkItem?.cancel()
        reconnectWorkItem = nil
        configure(manager: manager)

        let saveError: Error? = await withCheckedContinuation { continuation in
            manager.saveToPreferences { error in
                continuation.resume(returning: error)
            }
        }
        if let saveError {
            RBLogger.vpn.error("Intent saveToPreferences failed: \(saveError.localizedDescription)")
        }
        guard isCurrentConnectGeneration(generation), !userInitiatedDisconnect else { return }

        let loadError: Error? = await withCheckedContinuation { continuation in
            manager.loadFromPreferences { error in
                continuation.resume(returning: error)
            }
        }
        if let loadError {
            connectionError = "Failed to load preferences: \(loadError.localizedDescription)"
            return
        }
        guard isCurrentConnectGeneration(generation), !userInitiatedDisconnect else { return }

        do {
            let snapshot = try SnapshotCompiler.compileAndPersist(config: ConfigManager.shared, server: server)
            let options: [String: NSObject] = [
                "snapshot_id": snapshot.snapshotID.uuidString as NSObject,
                "mode": ConfigManager.shared.runningMode.rawValue as NSObject
            ]
            try manager.connection.startVPNTunnel(options: options)
        } catch {
            connectionError = "Failed to start VPN: \(error.localizedDescription)"
            RBLogger.vpn.error("Intent startVPNTunnel failed: \(error.localizedDescription)")
        }
    }

    public static func formatHotReloadFailureMessage(from reply: String) -> String? {
        if reply == "ok" {
            return nil
        }
        if reply.hasPrefix("rolled_back:") {
            let detail = String(reply.dropFirst("rolled_back:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            return "Hot reload failed (reverted to previous config): \(detail)"
        }
        return "Hot reload failed: \(reply)"
    }

    func requestTunnelHotReload(reason: String, immediate: Bool = false) {
        if status == .connecting {
            // Queue until .connected so we never overwrite the snapshot UUID that startTunnel is booting.
            pendingHotReloadReason = reason
            return
        }
        guard status == .connected || status == .reasserting else {
            return
        }

        guard let selectedId = ConfigManager.shared.selectedServerId,
              let server = ConfigManager.shared.proxies.first(where: { $0.id == selectedId }) else {
            return
        }

        hotReloadWorkItem?.cancel()
        let workItem = DispatchWorkItem { [weak self] in
            guard let self else { return }
            guard let session = self.manager?.connection as? NETunnelProviderSession else { return }

            do {
                let (snapshot, singBoxJSON) = try SnapshotCompiler.compile(config: ConfigManager.shared, server: server)
                #if canImport(Libbox)
                if let singBoxJSON {
                    var checkError: NSError?
                    guard LibboxCheckConfig(singBoxJSON, &checkError) else {
                        let msg = checkError?.localizedDescription ?? "Invalid sing-box configuration"
                        DispatchQueue.main.async {
                            RBLogger.vpn.error("Hot reload pre-check failed: \(msg)")
                            self.connectionError = "Hot reload failed: \(msg)"
                        }
                        return
                    }
                }
                #endif
                try SnapshotCompiler.persistCompiled(snapshot: snapshot, singBoxJSON: singBoxJSON)
                let payload = "reload_snapshot:\(snapshot.snapshotID.uuidString)"
                let messageData = Data(payload.utf8)
                try session.sendProviderMessage(messageData) { response in
                    DispatchQueue.main.async {
                        if let response,
                           let reply = String(data: response, encoding: .utf8) {
                            if let failure = Self.formatHotReloadFailureMessage(from: reply) {
                                PersistentDiagnosticLogStore.shared.append(level: "ERROR", category: "RELOAD", message: "hot reload failed (\(reason)): \(reply)")
                                RBLogger.vpn.error("Tunnel hot reload failed: \(reply)")
                                self.connectionError = failure
                            } else {
                                PersistentDiagnosticLogStore.shared.append(level: "INFO", category: "RELOAD", message: "hot reload applied: \(reason)")
                                RBLogger.vpn.info("Tunnel hot reload applied: \(reason)")
                                if self.connectionError?.hasPrefix("Hot reload failed") == true {
                                    self.connectionError = nil
                                }
                            }
                        } else {
                            RBLogger.vpn.info("Tunnel hot reload applied: \(reason)")
                        }
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    RBLogger.vpn.error("Failed to send tunnel hot reload: \(error.localizedDescription)")
                    self.connectionError = "Hot reload failed: \(error.localizedDescription)"
                }
            }
        }
        hotReloadWorkItem = workItem
        if immediate {
            workItem.perform()
            hotReloadWorkItem = nil
        } else {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.25, execute: workItem)
        }
    }

    func notifyTunnelAppBecameActive() {
        guard status == .connected,
              let session = manager?.connection as? NETunnelProviderSession else {
            return
        }
        do {
            try session.sendProviderMessage(Data("app_became_active".utf8)) { _ in }
        } catch {
            RBLogger.vpn.debug("notifyTunnelAppBecameActive skipped: \(error.localizedDescription)")
        }
    }

    public static func shouldAutoReconnect(stopReasonRawValue: Int?, diagnostic: String) -> Bool {
        if let reason = stopReasonRawValue {
            // Non-retriable NEProviderStopReason raw values:
            // 1=userInitiated, 3=noNetworkAvailable, 5=providerDisabled, 6=authenticationCanceled,
            // 7=configurationFailed, 9=configurationDisabled, 10=configurationRemoved,
            // 11=superseded, 12=userLogout, 13=userSwitch, 15=sleep, 16=appUpdate
            let nonRetriableReasons: Set<Int> = [1, 3, 5, 6, 7, 9, 10, 11, 12, 13, 15, 16]
            if nonRetriableReasons.contains(reason) {
                return false
            }
        }
        if !diagnostic.isEmpty {
            let lowercased = diagnostic.lowercased()
            let nonRetriableMarkers = [
                "no server selected",
                "failed to set tunnel settings",
                "snapshot mismatch",
                "snapshot load failed",
                "vpn profile not ready",
                "failed to load preferences",
                "failed to start vpn",
                "unexpected status: 404"
            ]
            if nonRetriableMarkers.contains(where: { lowercased.contains($0) }) {
                return false
            }
        }
        return true
    }

    private func scheduleAutoReconnectIfNeeded(previousStatus: NEVPNStatus) -> Bool {
        guard previousStatus == .connected || previousStatus == .reasserting || previousStatus == .connecting else {
            return false
        }

        guard unexpectedDisconnectRetryCount < VPNManager.maxUnexpectedDisconnectRetries else {
            RBLogger.vpn.error("Unexpected disconnect retry limit reached")
            return false
        }

        let record = diagnosticsStore.recentRecord(within: 20)
        let diagnostic = [record?.lastError, record?.stopMessage, record?.stage]
            .compactMap { $0 }
            .filter { !$0.isEmpty && $0 != "User initiated" }
            .joined(separator: " | ")

        if !Self.shouldAutoReconnect(stopReasonRawValue: record?.stopReasonRawValue, diagnostic: diagnostic) {
            RBLogger.vpn.info("Skip auto reconnect due to non-retriable stop reason/diagnostic (reason=\(record?.stopReasonRawValue ?? -1))")
            return false
        }

        guard let selectedId = ConfigManager.shared.selectedServerId,
              let server = ConfigManager.shared.proxies.first(where: { $0.id == selectedId }) else {
            RBLogger.vpn.error("Skip auto reconnect because selected server is unavailable")
            return false
        }

        unexpectedDisconnectRetryCount += 1
        let currentAttempt = unexpectedDisconnectRetryCount
        let delay = TimeInterval(currentAttempt)

        reconnectWorkItem?.cancel()
        let workItem = DispatchWorkItem { [weak self] in
            guard let self else { return }
            guard !self.userInitiatedDisconnect else { return }
            RBLogger.vpn.info("Auto reconnecting VPN after unexpected disconnect (attempt \(currentAttempt)/\(VPNManager.maxUnexpectedDisconnectRetries))")
            self.connect(with: server)
        }
        reconnectWorkItem = workItem

        let retryMessage: String
        if diagnostic.isEmpty {
            retryMessage = "Tunnel stopped unexpectedly. Retrying (\(currentAttempt)/\(VPNManager.maxUnexpectedDisconnectRetries))..."
        } else {
            retryMessage = "Tunnel stopped unexpectedly. Retrying (\(currentAttempt)/\(VPNManager.maxUnexpectedDisconnectRetries))... | \(diagnostic)"
        }
        connectionError = retryMessage
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: workItem)
        return true
    }

    private func maybeExposeTunnelDiagnostic(previousStatus: NEVPNStatus) {
        guard previousStatus == .connecting || previousStatus == .connected || previousStatus == .reasserting || previousStatus == .disconnecting else {
            return
        }

        guard connectionError == nil || connectionError?.isEmpty == true else {
            return
        }

        guard let record = diagnosticsStore.recentRecord(within: 15) else {
            return
        }

        let stage = record.stage
        let baseDiagnostic = [record.lastError, record.stopMessage]
            .compactMap { $0 }
            .filter { !$0.isEmpty && $0 != "User initiated" }

        let publishDiagnostic: @Sendable ([String]) -> Void = { [weak self] parts in
            guard let self else { return }
            let diagnosticParts: [String]
            if let stage, !stage.isEmpty, !parts.isEmpty {
                diagnosticParts = parts + [stage]
            } else {
                diagnosticParts = parts
            }
            let diagnostic = diagnosticParts.joined(separator: " | ")
            guard !diagnostic.isEmpty else {
                return
            }

            let message = "Tunnel stopped unexpectedly: \(diagnostic)"
            RBLogger.vpn.error("\(message, privacy: .private)")
            self.connectionError = message
        }

        if #available(iOS 16.0, *) {
            manager?.connection.fetchLastDisconnectError { [weak self] error in
                guard let self else { return }
                DispatchQueue.main.async {
                    guard self.connectionError == nil || self.connectionError?.isEmpty == true else { return }

                    var parts = baseDiagnostic
                    if let errorDescription = error?.localizedDescription, !errorDescription.isEmpty {
                        parts.insert(errorDescription, at: 0)
                    }
                    publishDiagnostic(parts)
                }
            }
            return
        }

        publishDiagnostic(baseDiagnostic)
    }
}

#if DEBUG
private final class VPNConnectivityProbe: @unchecked Sendable {
    private struct ProbeTarget: Sendable {
        let label: String
        let url: URL
    }

    private final class TaskBox: @unchecked Sendable {
        private let lock = NSLock()
        private var taskID: Int = -1

        var id: Int {
            get {
                lock.lock()
                defer { lock.unlock() }
                return taskID
            }
            set {
                lock.lock()
                taskID = newValue
                lock.unlock()
            }
        }
    }

    private let queue = DispatchQueue(label: "vpn.connectivity.probe")
    private var scheduledWorkItem: DispatchWorkItem?
    private var activeTasks: [Int: URLSessionTask] = [:]

    private let targets: [ProbeTarget] = [
        ("direct-baidu", "https://www.baidu.com"),
        ("proxy-google", "https://www.google.com/generate_204"),
        ("proxy-github", "https://github.com")
    ].compactMap { label, urlString in
        guard let url = URL(string: urlString) else { return nil }
        return ProbeTarget(label: label, url: url)
    }

    func schedule(delay: TimeInterval = 2.0) {
        queue.async { [weak self] in
            guard let self else { return }
            self.cancelLocked()

            let workItem = DispatchWorkItem { [weak self] in
                guard let self else { return }
                self.runLocked()
            }
            self.scheduledWorkItem = workItem
            self.queue.asyncAfter(deadline: .now() + delay, execute: workItem)
        }
    }

    func cancel() {
        queue.async {
            self.cancelLocked()
        }
    }

    private func cancelLocked() {
        scheduledWorkItem?.cancel()
        scheduledWorkItem = nil
        activeTasks.values.forEach { $0.cancel() }
        activeTasks.removeAll()
    }

    private func runLocked() {
        RBLogger.vpn.info("[Probe] Starting post-connect connectivity probe")

        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 8
        configuration.timeoutIntervalForResource = 12
        configuration.waitsForConnectivity = false
        let session = URLSession(configuration: configuration)

        activeTasks.values.forEach { $0.cancel() }
        activeTasks.removeAll()

        for target in targets {
            var request = URLRequest(url: target.url)
            request.cachePolicy = .reloadIgnoringLocalCacheData
            request.timeoutInterval = 8

            let box = TaskBox()
            let task = session.dataTask(with: request) { [weak self] data, response, error in
                let statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
                let responseBytes = data?.count ?? 0
                let taskID = box.id
                if let self {
                    self.queue.async {
                        self.activeTasks.removeValue(forKey: taskID)
                    }
                }

                if let error {
                    RBLogger.vpn.error("[Probe] \(target.label): FAILED - \(error.localizedDescription)")
                    return
                }

                RBLogger.vpn.info("[Probe] \(target.label): OK status=\(statusCode) bytes=\(responseBytes)")
            }

            box.id = task.taskIdentifier
            activeTasks[box.id] = task
            task.resume()
        }
        session.finishTasksAndInvalidate()
    }
}
#endif
