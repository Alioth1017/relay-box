import Foundation
@preconcurrency import Libbox
import Combine

// MARK: - CommandClient Service (Main App Only)

/// Main-App wrapper over upstream sing-box `LibboxCommandClient` communicating exclusively
/// through the sandboxed App Group Unix Domain Socket (`command.sock`).
/// Security invariants:
/// - Never expose a Clash HTTP API port.
/// - Call `LibboxSetup` lazily only right before connecting (never in `init()`),
///   so unit tests never have stderr redirected to crash logs.
/// - Sanitize log lines to avoid leaking secrets or ANSI control sequences.
public final class TunnelCommandService: ObservableObject, @unchecked Sendable {
    public static let shared = TunnelCommandService()

    public static let maxHistoryPoints = 40
    public static let maxConnectionsCount = 200
    public static let maxLogsCount = 600
    private static let maxConnectRetries = 3
    private static let retryDelay: TimeInterval = 0.8
    private static let urlTestSafetyTimeout: TimeInterval = 12.0

    @Published public private(set) var isConnectedToCore: Bool = false
    @Published public private(set) var status: TunnelStatusSnapshot = .empty
    @Published public private(set) var downloadHistory: [Double] = []
    @Published public private(set) var uploadHistory: [Double] = []
    @Published public private(set) var connections: [TunnelConnectionItem] = []
    @Published public private(set) var groups: [TunnelOutboundGroup] = []
    @Published public private(set) var logs: [TunnelLogItem] = []
    @Published public private(set) var isRunningURLTest: Bool = false
    @Published public private(set) var isRunningSTUNTest: Bool = false
    @Published public private(set) var stunResult: TunnelSTUNResult?
    @Published public private(set) var stunError: String?
    @Published public private(set) var isRunningNetworkQuality: Bool = false
    @Published public private(set) var networkQualityResult: TunnelNetworkQualityResult?
    @Published public private(set) var networkQualityError: String?

    public var onURLTestLatenciesUpdated: (@Sendable ([UUID: Int]) -> Void)?

    private let queue = DispatchQueue(label: "io.github.alioth1017.relaybox.ios.commandclient", qos: .utility)
    private let stateLock = NSLock()
    private var client: LibboxCommandClient?
    private var handler: ClientHandler?
    private var activeSTUNSession: LibboxSTUNTestSession?
    private var activeSTUNHandler: STUNTestHandler?
    private var activeNQSession: LibboxNetworkQualityTestSession?
    private var activeNQHandler: NetworkQualityHandler?
    private var isLibboxInitialized = false
    private var activeGeneration: UInt64 = 0
    private var isForegroundActive = true
    private var unexpectedReconnectAttempt = 0
    private var retryWorkItem: DispatchWorkItem?
    private var urlTestTimeoutWorkItem: DispatchWorkItem?
    private var lastPersistedLogSignature: String = ""

    private init() {}

    // MARK: - Computed Group Helpers

    public var proxyGroup: TunnelOutboundGroup? {
        groups.first(where: { $0.tag == SingBoxConfigBuilder.proxyGroupTag })
    }

    public var autoGroup: TunnelOutboundGroup? {
        groups.first(where: { $0.tag == SingBoxConfigBuilder.autoGroupTag })
    }

    public var isAutoGroupAvailable: Bool {
        proxyGroup?.items.contains(where: { $0.tag == SingBoxConfigBuilder.autoGroupTag }) == true
    }

    public var isAutoGroupSelected: Bool {
        proxyGroup?.selected == SingBoxConfigBuilder.autoGroupTag
    }

    public var activeResolvedServerID: UUID? {
        guard let proxyGroup else { return nil }
        let selectedTag = proxyGroup.selected == SingBoxConfigBuilder.autoGroupTag
            ? (autoGroup?.selected ?? "")
            : proxyGroup.selected
        return SingBoxConfigBuilder.serverID(fromOutboundTag: selectedTag)
    }

    public func canSwitchOutboundSeamlessly(to serverID: UUID) -> Bool {
        Self.shouldUseSeamlessSwitch(
            isCommandConnected: isConnectedToCore,
            groups: groups,
            targetServerID: serverID
        )
    }

    // MARK: - Pure Static Helpers (Testable)

    public static func shouldUseSeamlessSwitch(
        isCommandConnected: Bool,
        groups: [TunnelOutboundGroup],
        targetServerID: UUID
    ) -> Bool {
        guard isCommandConnected,
              let proxyGroup = groups.first(where: { $0.tag == SingBoxConfigBuilder.proxyGroupTag }) else {
            return false
        }
        let targetTag = SingBoxConfigBuilder.outboundTag(for: targetServerID)
        return proxyGroup.selectable && proxyGroup.items.contains(where: { $0.tag == targetTag })
    }

    public static func mapGroupLatencies(_ groups: [TunnelOutboundGroup]) -> [UUID: Int] {
        var result: [UUID: Int] = [:]
        for group in groups {
            for item in group.items {
                guard let serverID = SingBoxConfigBuilder.serverID(fromOutboundTag: item.tag) else {
                    continue
                }
                if item.urlTestDelayMs > 0 {
                    result[serverID] = item.urlTestDelayMs
                } else if item.urlTestTime != nil {
                    // Tested and failed/timed out (keep untested items where urlTestTime == nil as nil).
                    result[serverID] = -2
                }
            }
        }
        return result
    }

    public static func resolveDisplayOutboundName(outboundTag: String, proxies: [ProxyServer]) -> String {
        switch outboundTag {
        case SingBoxConfigBuilder.directOutboundTag:
            return "DIRECT"
        case SingBoxConfigBuilder.proxyGroupTag:
            return "PROXY"
        case SingBoxConfigBuilder.autoGroupTag:
            return "AUTO"
        default:
            if let serverID = SingBoxConfigBuilder.serverID(fromOutboundTag: outboundTag) {
                if let server = proxies.first(where: { $0.id == serverID }) {
                    return server.name
                }
                return "node-\(String(serverID.uuidString.prefix(8)).lowercased())"
            }
            return outboundTag
        }
    }

    private static let ansiEscapeRegex = try? NSRegularExpression(
        pattern: "\u{001B}\\[[0-9;]*[A-Za-z]",
        options: []
    )
    private static let sensitiveKVRegex = try? NSRegularExpression(
        pattern: #"(?i)\b(password|passwd|secret|token|pbk|private_key|authorization)([=:]\s*)([^\s,;\]\"']+)"#,
        options: []
    )

    public static func sanitizeLogMessage(_ message: String) -> String {
        var sanitized = message
        if let ansiEscapeRegex {
            let range = NSRange(sanitized.startIndex..., in: sanitized)
            sanitized = ansiEscapeRegex.stringByReplacingMatches(in: sanitized, options: [], range: range, withTemplate: "")
        }
        if let sensitiveKVRegex {
            let range = NSRange(sanitized.startIndex..., in: sanitized)
            sanitized = sensitiveKVRegex.stringByReplacingMatches(in: sanitized, options: [], range: range, withTemplate: "$1$2***")
        }
        return sanitized
    }

    public static func formatCapacityMbps(_ bitsPerSecond: Int64) -> String {
        let mbps = max(0, Double(bitsPerSecond)) / 1_000_000.0
        return String(format: "%.1f Mbps", mbps)
    }

    public static func filterConnections(
        _ connections: [TunnelConnectionItem],
        activeOnly: Bool,
        query: String,
        proxies: [ProxyServer]
    ) -> [TunnelConnectionItem] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return connections.filter { conn in
            if activeOnly && conn.isClosed { return false }
            guard !trimmed.isEmpty else { return true }
            let outboundName = resolveDisplayOutboundName(outboundTag: conn.outbound, proxies: proxies).lowercased()
            return conn.displayDestination.lowercased().contains(trimmed)
                || conn.domain.lowercased().contains(trimmed)
                || conn.destination.lowercased().contains(trimmed)
                || conn.rule.lowercased().contains(trimmed)
                || conn.protocolName.lowercased().contains(trimmed)
                || conn.network.lowercased().contains(trimmed)
                || outboundName.contains(trimmed)
        }
    }

    public static func natMappingLocalizationKey(for code: Int32) -> String {
        switch code {
        case LibboxNATMappingEndpointIndependent:
            return "nat_endpoint_independent"
        case LibboxNATMappingAddressDependent:
            return "nat_address_dependent"
        case LibboxNATMappingAddressAndPortDependent:
            return "nat_address_port_dependent"
        default:
            return "nat_unknown"
        }
    }

    public static func natFilteringLocalizationKey(for code: Int32) -> String {
        switch code {
        case LibboxNATFilteringEndpointIndependent:
            return "nat_endpoint_independent"
        case LibboxNATFilteringAddressDependent:
            return "nat_address_dependent"
        case LibboxNATFilteringAddressAndPortDependent:
            return "nat_address_port_dependent"
        default:
            return "nat_unknown"
        }
    }

    // MARK: - Lifecycle

    public static func nextReconnectDelay(attempt: Int) -> TimeInterval? {
        switch attempt {
        case 0: return 1.0
        case 1: return 2.0
        case 2: return 4.0
        default: return nil
        }
    }

    public func setForegroundActive(_ active: Bool) {
        stateLock.lock()
        isForegroundActive = active
        if active {
            unexpectedReconnectAttempt = 0
        }
        stateLock.unlock()
    }

    private func isForegroundActiveSnapshot() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isForegroundActive
    }

    public func connect() {
        let generation = nextGeneration()
        stateLock.lock()
        unexpectedReconnectAttempt = 0
        stateLock.unlock()
        queue.async { [weak self] in
            self?.cancelPendingRetryLocked()
            self?.teardownClientLocked()
            self?.connectAttemptLocked(generation: generation, attempt: 0)
        }
    }

    public func disconnect() {
        _ = nextGeneration()
        queue.async { [weak self] in
            self?.cancelPendingRetryLocked()
            self?.teardownClientLocked()
            self?.resetLiveStateOnMain(preserveLogs: true)
        }
    }

    private func nextGeneration() -> UInt64 {
        stateLock.lock()
        defer { stateLock.unlock() }
        activeGeneration &+= 1
        return activeGeneration
    }

    fileprivate func isActiveGeneration(_ generation: UInt64) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return activeGeneration == generation
    }

    private func cancelPendingRetryLocked() {
        retryWorkItem?.cancel()
        retryWorkItem = nil
    }

    private func teardownClientLocked() {
        cancelSTUNSessionLocked()
        cancelNetworkQualitySessionLocked()
        if let existing = client {
            try? existing.disconnect()
        }
        client = nil
        handler = nil
    }

    private func cancelNetworkQualitySessionLocked() {
        if let session = activeNQSession {
            try? session.close()
        }
        activeNQSession = nil
        activeNQHandler = nil
    }

    private func cancelSTUNSessionLocked() {
        if let session = activeSTUNSession {
            try? session.close()
        }
        activeSTUNSession = nil
        activeSTUNHandler = nil
    }

    private func ensureMainAppLibboxSetupLocked() throws {
        guard !isLibboxInitialized else { return }

        let baseDir = AppGroupStorage.containerDir
        let workingDir = baseDir.appendingPathComponent("singbox-app-working", isDirectory: true)
        let tempDir = baseDir.appendingPathComponent("singbox-app-temp", isDirectory: true)

        let fm = FileManager.default
        try fm.createDirectory(at: workingDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let setupOptions = LibboxSetupOptions()
        setupOptions.basePath = baseDir.path
        setupOptions.workingPath = workingDir.path
        setupOptions.tempPath = tempDir.path
        setupOptions.crashReportSource = "MainApp"
        setupOptions.logMaxLines = Self.maxLogsCount
        setupOptions.debug = false
        setupOptions.oomKillerEnabled = false
        setupOptions.oomKillerDisabled = true
        setupOptions.oomMemoryLimit = 0

        var setupError: NSError?
        guard LibboxSetup(setupOptions, &setupError) else {
            throw setupError ?? makeError("LibboxSetup failed for MainApp")
        }
        isLibboxInitialized = true
    }

    private func connectAttemptLocked(generation: UInt64, attempt: Int) {
        guard isActiveGeneration(generation) else { return }

        do {
            try ensureMainAppLibboxSetupLocked()
        } catch {
            RBLogger.vpn.error("[CommandClient] MainApp LibboxSetup failed: \(error.localizedDescription)")
            return
        }

        let options = LibboxCommandClientOptions()
        // sing-box StartedService treats StatusInterval as time.Duration (nanoseconds).
        options.statusInterval = Int64(NSEC_PER_SEC)
        options.addCommand(LibboxCommandStatus)
        options.addCommand(LibboxCommandConnections)
        options.addCommand(LibboxCommandGroup)
        options.addCommand(LibboxCommandLog)

        let newHandler = ClientHandler(service: self, generation: generation)
        guard let newClient = LibboxNewCommandClient(newHandler, options) else {
            RBLogger.vpn.error("[CommandClient] LibboxNewCommandClient returned nil")
            return
        }

        self.handler = newHandler
        self.client = newClient

        do {
            try newClient.connect()
            RBLogger.vpn.info("[CommandClient] Connected to PacketTunnel command.sock (attempt \(attempt + 1))")
        } catch {
            RBLogger.vpn.warning("[CommandClient] Connect failed (attempt \(attempt + 1)/\(Self.maxConnectRetries + 1)): \(error.localizedDescription)")
            teardownClientLocked()

            guard attempt < Self.maxConnectRetries, isActiveGeneration(generation) else {
                resetLiveStateOnMain(preserveLogs: true)
                return
            }

            let workItem = DispatchWorkItem { [weak self] in
                guard let self else { return }
                self.connectAttemptLocked(generation: generation, attempt: attempt + 1)
            }
            self.retryWorkItem = workItem
            queue.asyncAfter(deadline: .now() + Self.retryDelay, execute: workItem)
        }
    }

    private func resetLiveStateOnMain(preserveLogs: Bool) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.urlTestTimeoutWorkItem?.cancel()
            self.urlTestTimeoutWorkItem = nil
            self.isConnectedToCore = false
            self.status = .empty
            self.downloadHistory = []
            self.uploadHistory = []
            self.connections = []
            self.groups = []
            self.isRunningURLTest = false
            self.isRunningSTUNTest = false
            self.isRunningNetworkQuality = false
            if !preserveLogs {
                self.logs = []
            }
        }
    }

    // MARK: - Control Plane

    public func selectOutbound(
        groupTag: String = SingBoxConfigBuilder.proxyGroupTag,
        outboundTag: String,
        completion: (@Sendable (Error?) -> Void)? = nil
    ) {
        queue.async { [weak self] in
            guard let self else { return }
            guard let client = self.client else {
                let error = self.makeError("CommandClient is not connected")
                DispatchQueue.main.async { completion?(error) }
                return
            }
            do {
                try client.selectOutbound(groupTag, outboundTag: outboundTag)
                RBLogger.vpn.info("[CommandClient] Selected outbound '\(outboundTag)' in group '\(groupTag)'")
                DispatchQueue.main.async { completion?(nil) }
            } catch {
                RBLogger.vpn.warning("[CommandClient] selectOutbound failed: \(error.localizedDescription)")
                DispatchQueue.main.async { completion?(error) }
            }
        }
    }

    public func selectOutbound(serverID: UUID, completion: (@Sendable (Error?) -> Void)? = nil) {
        selectOutbound(
            groupTag: SingBoxConfigBuilder.proxyGroupTag,
            outboundTag: SingBoxConfigBuilder.outboundTag(for: serverID),
            completion: completion
        )
    }

    public func selectAutoOutbound(completion: (@Sendable (Error?) -> Void)? = nil) {
        selectOutbound(
            groupTag: SingBoxConfigBuilder.proxyGroupTag,
            outboundTag: SingBoxConfigBuilder.autoGroupTag,
            completion: completion
        )
    }

    public func runURLTest(
        groupTag: String = SingBoxConfigBuilder.proxyGroupTag,
        completion: (@Sendable (Error?) -> Void)? = nil
    ) {
        DispatchQueue.main.async { [weak self] in
            guard let strongSelf = self else { return }
            strongSelf.isRunningURLTest = true
            strongSelf.urlTestTimeoutWorkItem?.cancel()
            let timeoutItem = DispatchWorkItem { [weak strongSelf] in
                guard let strongSelf else { return }
                strongSelf.isRunningURLTest = false
                strongSelf.onURLTestLatenciesUpdated?([:])
            }
            strongSelf.urlTestTimeoutWorkItem = timeoutItem
            DispatchQueue.main.asyncAfter(deadline: .now() + Self.urlTestSafetyTimeout, execute: timeoutItem)
        }

        queue.async { [weak self] in
            guard let strongSelf = self else { return }
            guard let client = strongSelf.client else {
                let error = strongSelf.makeError("CommandClient is not connected")
                DispatchQueue.main.async {
                    strongSelf.urlTestTimeoutWorkItem?.cancel()
                    strongSelf.urlTestTimeoutWorkItem = nil
                    strongSelf.isRunningURLTest = false
                    strongSelf.onURLTestLatenciesUpdated?([:])
                    completion?(error)
                }
                return
            }
            do {
                try client.urlTest(groupTag)
                DispatchQueue.main.async { completion?(nil) }
            } catch {
                RBLogger.vpn.warning("[CommandClient] urlTest failed: \(error.localizedDescription)")
                DispatchQueue.main.async {
                    strongSelf.urlTestTimeoutWorkItem?.cancel()
                    strongSelf.urlTestTimeoutWorkItem = nil
                    strongSelf.isRunningURLTest = false
                    completion?(error)
                }
            }
        }
    }

    public func closeConnection(id: String) {
        queue.async { [weak self] in
            guard let client = self?.client else { return }
            do {
                try client.closeConnection(id)
            } catch {
                RBLogger.vpn.warning("[CommandClient] closeConnection failed: \(error.localizedDescription)")
            }
        }
    }

    public func closeAllConnections() {
        queue.async { [weak self] in
            guard let client = self?.client else { return }
            do {
                try client.closeConnections()
            } catch {
                RBLogger.vpn.warning("[CommandClient] closeConnections failed: \(error.localizedDescription)")
            }
        }
    }

    public func clearLogs() {
        queue.async { [weak self] in
            try? self?.client?.clearLogs()
        }
        PersistentDiagnosticLogStore.shared.clearAll()
        DispatchQueue.main.async { [weak self] in
            self?.logs = []
        }
    }

    // MARK: - Opt-in STUN NAT & External-IP Diagnostics

    public func startSTUNTest(
        server: String = LibboxSTUNDefaultServer,
        outboundTag: String = SingBoxConfigBuilder.proxyGroupTag
    ) {
        let trimmedServer = server.trimmingCharacters(in: .whitespacesAndNewlines)
        let targetServer = trimmedServer.isEmpty ? LibboxSTUNDefaultServer : trimmedServer

        DispatchQueue.main.async { [weak self] in
            self?.isRunningSTUNTest = true
            self?.stunError = nil
        }

        queue.async { [weak self] in
            guard let strongSelf = self else { return }
            strongSelf.cancelSTUNSessionLocked()
            guard let client = strongSelf.client else {
                DispatchQueue.main.async {
                    strongSelf.isRunningSTUNTest = false
                    strongSelf.stunError = "VPN core is not connected."
                }
                return
            }

            let stunHandler = STUNTestHandler(service: strongSelf)
            do {
                let session = try client.startSTUNTest(targetServer, outboundTag: outboundTag, handler: stunHandler)
                strongSelf.activeSTUNHandler = stunHandler
                strongSelf.activeSTUNSession = session
            } catch {
                let message = Self.sanitizeLogMessage(error.localizedDescription)
                RBLogger.vpn.warning("[CommandClient] startSTUNTest failed: \(message)")
                DispatchQueue.main.async {
                    strongSelf.isRunningSTUNTest = false
                    strongSelf.stunError = message
                }
            }
        }
    }

    public func cancelSTUNTest() {
        queue.async { [weak self] in
            self?.cancelSTUNSessionLocked()
        }
        DispatchQueue.main.async { [weak self] in
            self?.isRunningSTUNTest = false
        }
    }

    internal func handleSTUNProgress(_ result: TunnelSTUNResult) {
        DispatchQueue.main.async { [weak self] in
            self?.stunResult = result
        }
    }

    internal func handleSTUNResult(_ result: TunnelSTUNResult) {
        queue.async { [weak self] in
            self?.activeSTUNSession = nil
            self?.activeSTUNHandler = nil
        }
        DispatchQueue.main.async { [weak self] in
            self?.isRunningSTUNTest = false
            self?.stunError = nil
            self?.stunResult = result
        }
    }

    internal func handleSTUNError(_ message: String) {
        let sanitized = Self.sanitizeLogMessage(message)
        queue.async { [weak self] in
            self?.activeSTUNSession = nil
            self?.activeSTUNHandler = nil
        }
        DispatchQueue.main.async { [weak self] in
            self?.isRunningSTUNTest = false
            self?.stunError = sanitized
        }
    }

    // MARK: - Opt-in Network Quality Diagnostics

    public func startNetworkQualityTest(outboundTag: String = SingBoxConfigBuilder.proxyGroupTag) {
        DispatchQueue.main.async { [weak self] in
            self?.isRunningNetworkQuality = true
            self?.networkQualityError = nil
        }

        queue.async { [weak self] in
            guard let strongSelf = self else { return }
            strongSelf.cancelNetworkQualitySessionLocked()
            guard let client = strongSelf.client else {
                DispatchQueue.main.async {
                    strongSelf.isRunningNetworkQuality = false
                    strongSelf.networkQualityError = "VPN core is not connected."
                }
                return
            }

            let nqHandler = NetworkQualityHandler(service: strongSelf)
            do {
                let session = try client.startNetworkQualityTest(
                    LibboxNetworkQualityDefaultConfigURL,
                    outboundTag: outboundTag,
                    serial: false,
                    maxRuntimeSeconds: LibboxNetworkQualityDefaultMaxRuntimeSeconds,
                    http3: false,
                    handler: nqHandler
                )
                strongSelf.activeNQHandler = nqHandler
                strongSelf.activeNQSession = session
            } catch {
                let message = Self.sanitizeLogMessage(error.localizedDescription)
                RBLogger.vpn.warning("[CommandClient] startNetworkQualityTest failed: \(message)")
                DispatchQueue.main.async {
                    strongSelf.isRunningNetworkQuality = false
                    strongSelf.networkQualityError = message
                }
            }
        }
    }

    public func cancelNetworkQualityTest() {
        queue.async { [weak self] in
            self?.cancelNetworkQualitySessionLocked()
        }
        DispatchQueue.main.async { [weak self] in
            self?.isRunningNetworkQuality = false
        }
    }

    internal func handleNetworkQualityProgress(_ result: TunnelNetworkQualityResult) {
        DispatchQueue.main.async { [weak self] in
            self?.networkQualityResult = result
        }
    }

    internal func handleNetworkQualityResult(_ result: TunnelNetworkQualityResult) {
        queue.async { [weak self] in
            self?.activeNQSession = nil
            self?.activeNQHandler = nil
        }
        DispatchQueue.main.async { [weak self] in
            self?.isRunningNetworkQuality = false
            self?.networkQualityError = nil
            self?.networkQualityResult = result
        }
    }

    internal func handleNetworkQualityError(_ message: String) {
        let sanitized = Self.sanitizeLogMessage(message)
        queue.async { [weak self] in
            self?.activeNQSession = nil
            self?.activeNQHandler = nil
        }
        DispatchQueue.main.async { [weak self] in
            self?.isRunningNetworkQuality = false
            self?.networkQualityError = sanitized
        }
    }

    // MARK: - Internal Handler Dispatch

    internal func handleConnected(generation: UInt64) {
        guard isActiveGeneration(generation) else { return }
        stateLock.lock()
        unexpectedReconnectAttempt = 0
        stateLock.unlock()
        DispatchQueue.main.async { [weak self] in
            guard let self, self.isActiveGeneration(generation) else { return }
            self.isConnectedToCore = true
        }
    }

    internal func handleDisconnected(generation: UInt64, message: String?) {
        guard isActiveGeneration(generation) else { return }
        if let message, !message.isEmpty {
            RBLogger.vpn.debug("[CommandClient] Disconnected: \(Self.sanitizeLogMessage(message))")
        }
        DispatchQueue.main.async { [weak self] in
            guard let self, self.isActiveGeneration(generation) else { return }
            self.urlTestTimeoutWorkItem?.cancel()
            self.urlTestTimeoutWorkItem = nil
            self.isConnectedToCore = false
            self.status = .empty
            self.downloadHistory = []
            self.uploadHistory = []
            self.connections = []
            self.groups = []
            self.isRunningURLTest = false
        }

        let delay: TimeInterval? = stateLock.withLock {
            guard isForegroundActive, activeGeneration == generation else { return nil }
            let nextDelay = Self.nextReconnectDelay(attempt: unexpectedReconnectAttempt)
            if nextDelay != nil {
                unexpectedReconnectAttempt += 1
            }
            return nextDelay
        }

        if let delay {
            RBLogger.vpn.info("[CommandClient] Scheduling foreground reconnect in \(delay)s")
            queue.asyncAfter(deadline: .now() + delay) { [weak self] in
                guard let self,
                      self.isActiveGeneration(generation),
                      self.isForegroundActiveSnapshot() else {
                    return
                }
                self.cancelPendingRetryLocked()
                self.teardownClientLocked()
                self.connectAttemptLocked(generation: generation, attempt: 0)
            }
        }
    }

    internal func handleClearLogs(generation: UInt64) {
        guard isActiveGeneration(generation) else { return }
        stateLock.withLock {
            lastPersistedLogSignature = ""
        }
        DispatchQueue.main.async { [weak self] in
            guard let self, self.isActiveGeneration(generation) else { return }
            self.logs = []
        }
    }

    private static func diagnosticLevelLabel(for level: Int32) -> String {
        if level <= 2 { return "ERROR" }
        if level == 3 { return "WARN" }
        if level == 4 { return "INFO" }
        return "DEBUG"
    }

    internal func handleLogs(generation: UInt64, entries: [TunnelLogItem]) {
        guard isActiveGeneration(generation), !entries.isEmpty else { return }
        let batchToPersist = Array(entries.suffix(120))
        let newlyReceived: [TunnelLogItem] = stateLock.withLock {
            if !lastPersistedLogSignature.isEmpty,
               let matchIdx = batchToPersist.lastIndex(where: { "\($0.level)|\($0.message)" == lastPersistedLogSignature }) {
                let nextIdx = batchToPersist.index(after: matchIdx)
                let slice = Array(batchToPersist[nextIdx...])
                if let tail = slice.last {
                    lastPersistedLogSignature = "\(tail.level)|\(tail.message)"
                }
                return slice
            }
            if let tail = batchToPersist.last {
                lastPersistedLogSignature = "\(tail.level)|\(tail.message)"
            }
            return batchToPersist
        }
        for item in newlyReceived {
            PersistentDiagnosticLogStore.shared.append(
                level: Self.diagnosticLevelLabel(for: item.level),
                category: "CORE_IPC",
                message: item.message
            )
        }
        DispatchQueue.main.async { [weak self] in
            guard let self, self.isActiveGeneration(generation) else { return }
            self.logs.append(contentsOf: entries)
            if self.logs.count > Self.maxLogsCount {
                self.logs.removeFirst(self.logs.count - Self.maxLogsCount)
            }
        }
    }

    internal func handleStatus(generation: UInt64, snapshot: TunnelStatusSnapshot) {
        guard isActiveGeneration(generation) else { return }
        DispatchQueue.main.async { [weak self] in
            guard let self, self.isActiveGeneration(generation) else { return }
            self.status = snapshot
            if snapshot.trafficAvailable {
                self.downloadHistory.append(Double(max(0, snapshot.downlinkSpeed)))
                if self.downloadHistory.count > Self.maxHistoryPoints {
                    self.downloadHistory.removeFirst(self.downloadHistory.count - Self.maxHistoryPoints)
                }
                self.uploadHistory.append(Double(max(0, snapshot.uplinkSpeed)))
                if self.uploadHistory.count > Self.maxHistoryPoints {
                    self.uploadHistory.removeFirst(self.uploadHistory.count - Self.maxHistoryPoints)
                }
            }
        }
    }

    internal func handleGroups(generation: UInt64, groups: [TunnelOutboundGroup]) {
        guard isActiveGeneration(generation) else { return }
        let latencies = Self.mapGroupLatencies(groups)
        DispatchQueue.main.async { [weak self] in
            guard let self, self.isActiveGeneration(generation) else { return }
            self.groups = groups
            let wasRunningTest = self.isRunningURLTest
            if wasRunningTest {
                self.urlTestTimeoutWorkItem?.cancel()
                self.urlTestTimeoutWorkItem = nil
                self.isRunningURLTest = false
            }
            if !latencies.isEmpty || wasRunningTest {
                self.onURLTestLatenciesUpdated?(latencies)
            }
        }
    }

    internal func handleConnections(generation: UInt64, items: [TunnelConnectionItem]) {
        guard isActiveGeneration(generation) else { return }
        DispatchQueue.main.async { [weak self] in
            guard let self, self.isActiveGeneration(generation) else { return }
            self.connections = items
        }
    }

    private func makeError(_ message: String) -> NSError {
        NSError(domain: "TunnelCommandService", code: -1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}

// MARK: - 6-Layer Redacted Diagnostic Bundle Exporter

enum DiagnosticBundleExporter {
    private static func isoNow(_ date: Date = Date()) -> String {
        let df = ISO8601DateFormatter()
        df.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return df.string(from: date)
    }

    private static func redactIPv4(_ raw: String) -> String {
        let parts = raw.split(separator: ".")
        guard parts.count == 4,
              let a = Int(parts[0]),
              let b = Int(parts[1]) else {
            return raw
        }
        let isPrivate = a == 10 || a == 127 || (a == 172 && (16...31).contains(b)) || (a == 192 && b == 168) || (a == 169 && b == 254)
        return isPrivate ? raw : "\(a).\(b).*.*"
    }

    private static func formatServerLabel(
        forTag tag: String,
        proxiesByID: [UUID: ProxyServer],
        subsByID: [UUID: ServerSubscription]
    ) -> String {
        guard let sid = SingBoxConfigBuilder.serverID(fromOutboundTag: tag),
              let server = proxiesByID[sid] else {
            return tag
        }
        let subName = server.subscriptionId.flatMap { subsByID[$0]?.name } ?? "Local"
        return "[\(subName)] \(server.name) (\(tag))"
    }

    @MainActor
    static func buildReport(
        config: ConfigManager,
        vpn: VPNManager,
        command: TunnelCommandService
    ) -> String {
        PersistentDiagnosticLogStore.shared.flush()
        var lines: [String] = []
        lines.reserveCapacity(512)

        let info = Bundle.main.infoDictionary
        let appVersion = (info?["CFBundleShortVersionString"] as? String) ?? "unknown"
        let appBuild = (info?["CFBundleVersion"] as? String) ?? "unknown"
        let bundleID = Bundle.main.bundleIdentifier ?? "unknown"
        #if targetEnvironment(macCatalyst)
        let platformName = "Mac Catalyst"
        #else
        let platformName = "iOS"
        #endif

        let proxiesByID = Dictionary(uniqueKeysWithValues: config.proxies.map { ($0.id, $0) })
        let subsByID = Dictionary(uniqueKeysWithValues: config.subscriptions.map { ($0.id, $0) })

        lines.append("RelayBox iOS Diagnostic Bundle (Redacted)")
        lines.append("generated_at: \(isoNow())")
        lines.append("")

        // [1/6] Environment & Runtime Summary
        lines.append("=== [1/6] ENVIRONMENT & RUNTIME SUMMARY ===")
        lines.append("bundle_id: \(bundleID)")
        lines.append("app_version: \(appVersion) (\(appBuild))")
        lines.append("sing_box_libbox_version: \(LibboxVersion())")
        lines.append("platform: \(platformName)")
        lines.append("os_version: \(ProcessInfo.processInfo.operatingSystemVersionString)")
        lines.append("vpn_status: \(vpn.status.rawValue) (connected=\(vpn.isConnected))")
        if let connectedDate = vpn.connectedDate {
            lines.append("connected_at: \(isoNow(connectedDate))")
        }
        if let lastErr = vpn.connectionError, !lastErr.isEmpty {
            lines.append("vpn_connection_error: \(DiagnosticRedactor.redactLine(lastErr))")
        }
        lines.append("core_log_level: \(CoreLogLevel.normalize(config.coreLogLevel))")
        lines.append("command_ipc_connected: \(command.isConnectedToCore)")
        lines.append("on_demand_enabled: \(config.enableOnDemand) mode=\(config.onDemandMode.rawValue)")
        lines.append("memory_bytes: \(command.status.memoryBytes) goroutines: \(command.status.goroutines)")
        lines.append("connections_in: \(command.status.connectionsIn) connections_out: \(command.status.connectionsOut)")
        lines.append("traffic_total_up: \(command.status.uplinkTotal) traffic_total_down: \(command.status.downlinkTotal)")
        let localIPs = NetworkUtils.getAllIPv4Addresses().map { redactIPv4($0) }
        lines.append("local_ipv4_interfaces: \(localIPs.isEmpty ? "none" : localIPs.joined(separator: ", "))")
        lines.append("")

        // [2/6] UI Selection vs Kernel Outbound Alignment
        lines.append("=== [2/6] UI SELECTION VS KERNEL OUTBOUND ALIGNMENT ===")
        let activeSubName = config.activeProfileId.flatMap { subsByID[$0]?.name } ?? "all"
        let selectedServer = config.selectedServerId.flatMap { proxiesByID[$0] }
        let compiledCap = SingBoxCompileOptions().maxCompiledOutbounds
        lines.append("ui_active_profile: \(activeSubName) (\(config.activeProfileId?.uuidString ?? "nil"))")
        lines.append("ui_auto_select_outbound: \(config.autoSelectOutbound)")
        lines.append("ui_selected_server_id: \(config.selectedServerId?.uuidString ?? "nil")")
        if let server = selectedServer {
            let subName = server.subscriptionId.flatMap { subsByID[$0]?.name } ?? "Local"
            lines.append("ui_selected_node: [\(subName)] \(server.name) type=\(server.type.rawValue) port=\(server.port) transport=\(server.transportType ?? "tcp") tls=\(server.enableTLS) reality=\(server.realityPublicKey != nil) mux=\(server.enableMultiplex)")
        } else {
            lines.append("ui_selected_node: none")
        }
        lines.append("total_subscriptions: \(config.subscriptions.count) total_nodes: \(config.proxies.count) compiled_cap: \(min(config.proxies.count, compiledCap))/\(config.proxies.count)")

        var alignmentStatus = "DISCONNECTED"
        if vpn.status == .connected, let proxyGroup = command.proxyGroup {
            let expectedTag: String
            if config.warpEnabled && config.activeWARPConfig.isConfigured && (config.warpChainMode == .proxyOverWarp || config.warpChainMode == .standalone) {
                expectedTag = SingBoxConfigBuilder.warpEndpointTag
            } else if config.autoSelectOutbound && proxyGroup.items.contains(where: { $0.tag == SingBoxConfigBuilder.autoGroupTag }) {
                expectedTag = SingBoxConfigBuilder.autoGroupTag
            } else if let sid = config.selectedServerId {
                expectedTag = SingBoxConfigBuilder.outboundTag(for: sid)
            } else {
                expectedTag = ""
            }
            alignmentStatus = (!expectedTag.isEmpty && proxyGroup.selected == expectedTag)
                ? "CONNECTED_ALIGNED (\(proxyGroup.selected))"
                : "MISMATCH_DETECTED (expected=\(expectedTag), kernel=\(proxyGroup.selected))"
        } else if vpn.status == .connected {
            alignmentStatus = "CONNECTED_AWAITING_GROUPS"
        }
        lines.append("alignment_check: \(alignmentStatus)")

        for group in command.groups {
            let selectedDesc = formatServerLabel(forTag: group.selected, proxiesByID: proxiesByID, subsByID: subsByID)
            lines.append("group[\(group.tag)] type=\(group.type) selectable=\(group.selectable) selected=\(selectedDesc) items=\(group.items.count)")
            for item in group.items.prefix(40) {
                let itemDesc = formatServerLabel(forTag: item.tag, proxiesByID: proxiesByID, subsByID: subsByID)
                lines.append("  - \(itemDesc) type=\(item.type) delay_ms=\(item.urlTestDelayMs)")
            }
        }
        lines.append("")

        // [3/6] Active & Recent Connections
        lines.append("=== [3/6] ACTIVE & RECENT CONNECTIONS (UP TO 50) ===")
        let conns = Array(command.connections.prefix(50))
        if conns.isEmpty {
            lines.append("(none)")
        } else {
            for item in conns {
                let state = item.isClosed ? "CLOSED" : "ACTIVE"
                let mappedChain = item.chain.map { formatServerLabel(forTag: $0, proxiesByID: proxiesByID, subsByID: subsByID) }.joined(separator: " -> ")
                let dest = DiagnosticRedactor.redactLine(item.displayDestination)
                lines.append("[\(state)] \(item.network) in=\(item.inbound) proto=\(item.protocolName) dest=\(dest) rule=\(item.rule) up=\(item.uplinkTotal) down=\(item.downlinkTotal) chain=[\(mappedChain)]")
            }
        }
        lines.append("")

        // [4/6] Routing, DNS, WARP & Geo Assets
        lines.append("=== [4/6] ROUTING, DNS, WARP & GEO ASSETS ===")
        lines.append("running_mode: \(config.runningMode.rawValue) region_preset: \(config.regionPreset.rawValue)")
        lines.append("block_ads: \(config.blockAds) bypass_lan: \(config.bypassLAN) resolve_destination: \(config.resolveDestination) strict_route: \(config.strictRoute)")
        lines.append("tun_stack: \(config.tunStack) tun_mtu: \(config.tunMTU) udp_forwarding: \(config.udpForwarding) ipv6_support: \(config.ipv6Support)")
        lines.append("allow_lan: \(config.allowLAN) local_proxy_port: \(config.localProxyPort)")
        lines.append("dns_direct: \(config.upstreamDNS) remote_type: \(config.remoteDNSType) remote_server: \(DiagnosticRedactor.redactLine(config.remoteDNSServer))")
        lines.append("url_test_url: \(URLTestProbePreset.normalize(config.urlTestURL))")
        lines.append("dns_strategy: \(config.dnsStrategy.isEmpty ? "default" : config.dnsStrategy) fake_ip: \(config.enableFakeIP) independent_cache: \(config.independentDNSCache)")
        lines.append("warp_enabled: \(config.warpEnabled) mode: \(config.warpChainMode.rawValue) configured: \(config.activeWARPConfig.isConfigured)")
        lines.append("builtin_rule_sets: \(config.enableBuiltinRuleSets) source: \(config.ruleSetSource.rawValue)")
        lines.append("user_rules_count: \(config.rules.count)")
        for rule in config.rules.prefix(80) {
            lines.append("  rule: \(rule.type.rawValue) \(DiagnosticRedactor.redactLine(rule.value)) -> \(rule.policy.rawValue)")
        }
        lines.append("custom_rule_sets_count: \(config.customRuleSets.count)")
        for rs in config.customRuleSets.prefix(32) {
            let host = URL(string: rs.url).map { AppGroupStorage.redactedHost(for: $0) } ?? "<invalid>"
            lines.append("  ruleset: \(rs.name) enabled=\(rs.enabled) policy=\(rs.policy.rawValue) host=\(host)")
        }
        let fm = FileManager.default
        let geoDir = GeoAssetManager.geoAssetsDirectoryURL
        if let files = try? fm.contentsOfDirectory(at: geoDir, includingPropertiesForKeys: [.fileSizeKey, .contentModificationDateKey], options: [.skipsHiddenFiles]) {
            let srsFiles = files.filter { $0.pathExtension.lowercased() == "srs" }.sorted { $0.lastPathComponent < $1.lastPathComponent }
            lines.append("local_geo_assets (\(srsFiles.count)):")
            for file in srsFiles {
                let values = try? file.resourceValues(forKeys: [.fileSizeKey, .contentModificationDateKey])
                let size = values?.fileSize ?? 0
                let mtime = values?.contentModificationDate.map { isoNow($0) } ?? "unknown"
                lines.append("  - \(file.lastPathComponent) size=\(size) mtime=\(mtime)")
            }
        } else {
            lines.append("local_geo_assets: unavailable")
        }
        lines.append("")

        // [5/6] PacketTunnel Lifecycle & Crash/OOM Markers
        lines.append("=== [5/6] PACKETTUNNEL LIFECYCLE & CRASH/OOM MARKERS ===")
        if let record = TunnelDiagnosticsStore().latestRecord() {
            lines.append("last_event_at: \(isoNow(record.eventAt))")
            lines.append("last_stage: \(record.stage ?? "none")")
            lines.append("last_stop_reason: \(record.stopReasonRawValue.map(String.init) ?? "none") (\(record.stopMessage ?? "none"))")
            lines.append("last_error: \(record.lastError.map { DiagnosticRedactor.redactLine($0) } ?? "none")")
        } else {
            lines.append("(no persisted lifecycle marker)")
        }
        for folderName in ["singbox-working", "singbox-app-working"] {
            let dir = AppGroupStorage.containerDir.appendingPathComponent(folderName, isDirectory: true)
            guard let items = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.fileSizeKey, .contentModificationDateKey], options: [.skipsHiddenFiles]) else {
                continue
            }
            for item in items {
                let lower = item.lastPathComponent.lowercased()
                if lower.contains("cache.db") { continue }
                if lower.hasSuffix(".log") || lower.contains("crash") || lower.contains("oom") || lower.contains("panic") {
                    let values = try? item.resourceValues(forKeys: [.fileSizeKey, .contentModificationDateKey])
                    let size = values?.fileSize ?? 0
                    let mtime = values?.contentModificationDate.map { isoNow($0) } ?? "unknown"
                    lines.append("marker_file: \(folderName)/\(item.lastPathComponent) size=\(size) mtime=\(mtime)")
                    if let handle = try? FileHandle(forReadingFrom: item) {
                        defer { try? handle.close() }
                        let fsize = (try? handle.seekToEnd()) ?? 0
                        let start: UInt64 = fsize > 4096 ? fsize - 4096 : 0
                        try? handle.seek(toOffset: start)
                        let tail = (try? handle.readToEnd()) ?? Data()
                        for raw in String(decoding: tail, as: UTF8.self).split(whereSeparator: \.isNewline) {
                            lines.append("  | \(DiagnosticRedactor.redactLine(String(raw)))")
                        }
                    }
                }
            }
        }
        lines.append("")

        // [6/6] Redacted Effective Config & Dual-Process Persistent Logs
        lines.append("=== [6/6] REDACTED EFFECTIVE CONFIG & PERSISTENT LOGS ===")
        let rawConfigJSON: String?
        if let onDisk = try? TunnelSnapshotStore.loadSingBoxConfig(), !onDisk.isEmpty {
            rawConfigJSON = onDisk
        } else if let server = selectedServer,
                  let (_, compiled) = try? SnapshotCompiler.compile(config: config, server: server) {
            rawConfigJSON = compiled
        } else {
            rawConfigJSON = nil
        }
        if let rawConfigJSON {
            lines.append("--- effective singbox_config.json (redacted) ---")
            lines.append(SingBoxConfigBuilder.redactSecrets(in: rawConfigJSON))
        } else {
            lines.append("--- effective singbox_config.json (unavailable) ---")
        }
        lines.append("")

        let persistent = PersistentDiagnosticLogStore.shared.readCombinedTail(maxBytesPerFile: 256 * 1024)
        lines.append("--- app persistent log (app.log.1 + app.log) ---")
        lines.append(persistent.appLog.isEmpty ? "(empty)" : persistent.appLog.trimmingCharacters(in: .newlines))
        lines.append("")
        lines.append("--- packet tunnel persistent log (tunnel.log.1 + tunnel.log) ---")
        lines.append(persistent.tunnelLog.isEmpty ? "(empty)" : persistent.tunnelLog.trimmingCharacters(in: .newlines))
        lines.append("")
        lines.append("--- live IPC core log buffer (\(command.logs.count) lines) ---")
        if command.logs.isEmpty {
            lines.append("(empty)")
        } else {
            for entry in command.logs.suffix(300) {
                lines.append("\(isoNow(entry.timestamp)) [L\(entry.level)] \(DiagnosticRedactor.redactLine(entry.message))")
            }
        }

        return lines.joined(separator: "\n") + "\n"
    }

    @MainActor
    static func writeTemporaryExportFile(
        config: ConfigManager,
        vpn: VPNManager,
        command: TunnelCommandService
    ) throws -> URL {
        let report = buildReport(config: config, vpn: vpn, command: command)
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyyMMdd-HHmmss"
        let filename = "relaybox-ios-diagnostics-\(df.string(from: Date())).log"
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(filename)
        try Data(report.utf8).write(to: url, options: [.atomic])
        return url
    }
}
