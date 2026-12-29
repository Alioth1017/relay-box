import Foundation

private final class LockedCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    func increment() {
        lock.lock()
        count += 1
        lock.unlock()
    }

    var value: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }
}

extension ConfigManager {
    // MARK: - Rules

    public func saveRules() {
        repository.saveRules(rules)
        NotificationCenter.default.post(name: .configRulesDidChange, object: nil)
    }

    @discardableResult
    public func addCustomRuleSet(_ ruleSet: CustomRuleSet) -> Bool {
        guard customRuleSets.count < CustomRuleSet.maxAllowedCount,
              CustomRuleSet.isValidHTTPSURL(ruleSet.url) else {
            return false
        }
        customRuleSets.append(ruleSet)
        saveCustomRuleSets()
        return true
    }

    public func deleteCustomRuleSet(id: UUID) {
        customRuleSets.removeAll { $0.id == id }
        saveCustomRuleSets()
    }

    public func toggleCustomRuleSet(id: UUID) {
        guard let idx = customRuleSets.firstIndex(where: { $0.id == id }) else { return }
        customRuleSets[idx].enabled.toggle()
        saveCustomRuleSets()
    }

    public func saveCustomRuleSets() {
        repository.saveCustomRuleSets(customRuleSets)
        NotificationCenter.default.post(name: .configRulesDidChange, object: nil)
    }

    public func loadConfigContent(_ content: String) {
        let parsedRules = ProfileImportParser.parseSurgeRules(content)
        self.rules = parsedRules
        saveRules()
    }

    @discardableResult
    public func importProfileContent(_ content: String) -> ProfileImportSummary {
        let parsed = ProfileImportParser.parse(content)
        if !parsed.servers.isEmpty {
            proxies.append(contentsOf: parsed.servers)
            if selectedServerId == nil {
                selectedServerId = proxies.first?.id
            }
            schedulePersist()
            if autoPingAfterImport {
                DispatchQueue.main.async { [weak self] in
                    self?.testAllLatencies()
                }
            }
        }
        if !parsed.rules.isEmpty {
            rules = parsed.rules
            saveRules()
        }
        if !parsed.customRuleSets.isEmpty {
            mergeImportedRuleSets(parsed.customRuleSets)
        }
        RBLogger.config.info("Imported profile format=\(parsed.format.rawValue), servers=\(parsed.servers.count), rules=\(parsed.rules.count)")
        return ProfileImportSummary(
            format: parsed.format,
            addedServersCount: parsed.servers.count,
            importedRulesCount: parsed.rules.count
        )
    }

    // MARK: - Servers

    public func selectServer(id: UUID) {
        selectedServerId = id
        schedulePersist()
    }

    public func deleteServer(id: UUID) {
        proxies.removeAll { $0.id == id }
        if selectedServerId == id {
            selectedServerId = nil
        }
        schedulePersist()
    }

    public func updateServer(_ server: ProxyServer) {
        if let index = proxies.firstIndex(where: { $0.id == server.id }) {
            proxies[index] = server
            schedulePersist()
            if server.id == selectedServerId {
                NotificationCenter.default.post(name: .selectedServerConfigDidChange, object: nil)
            }
        }
    }

    public func setRunningMode(_ mode: RunningMode) {
        runningMode = mode
        RBLogger.config.info("Running mode set to: \(mode.rawValue)")
        schedulePersist()
    }

    public func addServer(fromURL urlString: String) -> Bool {
        guard let server = ShareLinkParser.parse(urlString) else { return false }
        addServer(server)
        return true
    }

    public func addServer(_ server: ProxyServer) {
        DispatchQueue.main.async {
            self.proxies.append(server)
            if self.proxies.count == 1 {
                self.selectedServerId = server.id
            }
            self.schedulePersist()
        }
    }

    // MARK: - Subscriptions

    public func addSubscription(url: URL, name: String, completion: (@Sendable (Result<Int, Error>) -> Void)? = nil) {
        let sub = ServerSubscription(url: url, name: name)
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.subscriptions.append(sub)
            self.schedulePersist()
            self.refreshSubscription(sub.id) { result in
                if case .success(let count) = result, count > 0, self.autoPingAfterImport {
                    DispatchQueue.main.async {
                        self.testAllLatencies()
                    }
                }
                completion?(result)
            }
        }
    }

    public func updateSubscription(
        _ id: UUID,
        name: String,
        url: URL,
        updateIntervalHours: Int? = nil,
        updateIntervalProvided: Bool = false
    ) {
        guard let index = subscriptions.firstIndex(where: { $0.id == id }) else { return }
        var sub = subscriptions[index]
        let oldUrl = sub.url

        sub.name = name
        sub.url = url
        if updateIntervalProvided {
            sub.updateIntervalHours = updateIntervalHours
        }
        subscriptions[index] = sub
        schedulePersist()

        if oldUrl != url {
            refreshSubscription(id)
        }
    }

    public func deleteSubscription(_ id: UUID) {
        subscriptions.removeAll { $0.id == id }
        proxies.removeAll { $0.subscriptionId == id }
        clearActiveProfileIfDeleted(id)
        if let selected = selectedServerId, !proxies.contains(where: { $0.id == selected }) {
            selectedServerId = nil
        }
        schedulePersist()
    }

    public func addSubscription(fromURL urlString: String, completion: @escaping @Sendable (Result<Int, Error>) -> Void) {
        guard let url = URL(string: urlString) else {
            completion(.failure(SubscriptionError.invalidURL))
            return
        }

        if let existingSub = subscriptions.first(where: { $0.url.absoluteString == url.absoluteString }) {
            RBLogger.config.info("Subscription already exists, refreshing: \(existingSub.name)")
            refreshSubscription(existingSub.id, completion: completion)
            return
        }

        let dateFormatter = DateFormatter()
        dateFormatter.dateFormat = "MM-dd HH:mm"
        let name = "Sub \(dateFormatter.string(from: Date()))"
        addSubscription(url: url, name: name, completion: completion)
    }

    public static func reconcileSubscriptionServers(
        existing: [ProxyServer],
        incoming: [ProxyServer],
        subscriptionId: UUID,
        selectedServerId: UUID?
    ) -> (merged: [ProxyServer], resolvedSelectedId: UUID?) {
        struct ExactKey: Hashable {
            let name: String
            let host: String
            let port: UInt16
            let type: ProxyType
        }
        struct EndpointKey: Hashable {
            let host: String
            let port: UInt16
            let type: ProxyType
        }

        let oldSubServers = existing.filter { $0.subscriptionId == subscriptionId }
        var exactPool: [ExactKey: [UUID]] = [:]
        var endpointPool: [EndpointKey: [UUID]] = [:]
        for old in oldSubServers {
            let eKey = ExactKey(name: old.name, host: old.host, port: old.port, type: old.type)
            exactPool[eKey, default: []].append(old.id)
            let pKey = EndpointKey(host: old.host, port: old.port, type: old.type)
            endpointPool[pKey, default: []].append(old.id)
        }

        var usedIDs = Set<UUID>()
        let reconciledIncoming: [ProxyServer] = incoming.map { raw in
            var server = raw
            server.subscriptionId = subscriptionId
            let eKey = ExactKey(name: raw.name, host: raw.host, port: raw.port, type: raw.type)
            if var list = exactPool[eKey], let matched = list.first(where: { !usedIDs.contains($0) }) {
                list.removeAll { $0 == matched }
                exactPool[eKey] = list
                usedIDs.insert(matched)
                server.id = matched
                return server
            }
            let pKey = EndpointKey(host: raw.host, port: raw.port, type: raw.type)
            if var list = endpointPool[pKey], let matched = list.first(where: { !usedIDs.contains($0) }) {
                list.removeAll { $0 == matched }
                endpointPool[pKey] = list
                usedIDs.insert(matched)
                server.id = matched
                return server
            }
            return server
        }

        var merged = existing.filter { $0.subscriptionId != subscriptionId }
        merged.append(contentsOf: reconciledIncoming)

        let resolvedSelectedId: UUID?
        if let selectedServerId, merged.contains(where: { $0.id == selectedServerId }) {
            resolvedSelectedId = selectedServerId
        } else if let selectedServerId, oldSubServers.contains(where: { $0.id == selectedServerId }) {
            resolvedSelectedId = reconciledIncoming.first?.id ?? merged.first?.id
        } else if selectedServerId == nil {
            resolvedSelectedId = merged.first?.id
        } else {
            resolvedSelectedId = nil
        }

        return (merged, resolvedSelectedId)
    }

    private func mergeImportedRuleSets(_ incoming: [CustomRuleSet]) {
        guard !incoming.isEmpty else { return }
        var existingURLs = Set(customRuleSets.map { $0.url })
        var didChange = false
        for rs in incoming {
            guard customRuleSets.count < CustomRuleSet.maxAllowedCount else { break }
            guard CustomRuleSet.isValidHTTPSURL(rs.url), existingURLs.insert(rs.url).inserted else { continue }
            customRuleSets.append(rs)
            didChange = true
        }
        if didChange {
            saveCustomRuleSets()
        }
    }

    public func refreshSubscription(_ id: UUID, completion: (@Sendable (Result<Int, Error>) -> Void)? = nil) {
        guard !refreshingSubscriptionIDs.contains(id) else {
            RBLogger.config.debug("Skipping duplicate in-flight refresh for subscription \(id.uuidString)")
            completion?(.success(0))
            return
        }
        guard let index = subscriptions.firstIndex(where: { $0.id == id }) else {
            completion?(.failure(SubscriptionError.noValidServers))
            return
        }
        let sub = subscriptions[index]
        refreshingSubscriptionIDs.insert(id)
        RBLogger.config.info("Refreshing subscription: \(sub.name)")

        subscriptionService.fetchSubscription(url: sub.url, subscriptionId: sub.id) { [weak self] result in
            guard let self else { return }
            DispatchQueue.main.async {
                self.refreshingSubscriptionIDs.remove(id)
                switch result {
                case .success(let fetchResult):
                    let reconciled = Self.reconcileSubscriptionServers(
                        existing: self.proxies,
                        incoming: fetchResult.servers,
                        subscriptionId: id,
                        selectedServerId: self.selectedServerId
                    )
                    self.proxies = reconciled.merged
                    if self.selectedServerId != reconciled.resolvedSelectedId {
                        self.selectedServerId = reconciled.resolvedSelectedId
                    }
                    if let idx = self.subscriptions.firstIndex(where: { $0.id == id }) {
                        self.subscriptions[idx].lastUpdated = Date()
                        if let info = fetchResult.userInfo {
                            self.subscriptions[idx].uploadBytes = info.upload
                            self.subscriptions[idx].downloadBytes = info.download
                            self.subscriptions[idx].totalBytes = info.total
                            self.subscriptions[idx].expireAt = info.expireAt
                        }
                        if let hours = fetchResult.updateIntervalHours, hours > 0 {
                            self.subscriptions[idx].updateIntervalHours = hours
                        }
                        if let webPageURL = fetchResult.webPageURL {
                            self.subscriptions[idx].webPageURL = webPageURL
                        }
                        if let supportURL = fetchResult.supportURL {
                            self.subscriptions[idx].supportURL = supportURL
                        }
                    }
                    if !fetchResult.customRuleSets.isEmpty {
                        self.mergeImportedRuleSets(fetchResult.customRuleSets)
                    }
                    self.schedulePersist(scope: [.servers, .subscriptions, .selectedServer])
                    RBLogger.config.info("Subscription refreshed: added \(fetchResult.servers.count) server(s)")
                    completion?(.success(fetchResult.servers.count))
                case .failure(let error):
                    RBLogger.config.error("Subscription refresh failed: \(error.localizedDescription)")
                    completion?(.failure(error))
                }
            }
        }
    }

    public static func subscriptionsDueForRefresh(_ subscriptions: [ServerSubscription], now: Date = Date()) -> [ServerSubscription] {
        subscriptions.filter { sub in
            guard let hours = sub.updateIntervalHours, hours > 0 else { return false }
            guard let lastUpdated = sub.lastUpdated else { return true }
            return now.timeIntervalSince(lastUpdated) >= TimeInterval(hours * 3600)
        }
    }

    public func refreshDueSubscriptionsIfNeeded(now: Date = Date(), completion: (@Sendable (Int) -> Void)? = nil) {
        guard !isRefreshingDueSubscriptions else {
            completion?(0)
            return
        }
        let due = Self.subscriptionsDueForRefresh(subscriptions, now: now)
        guard !due.isEmpty else {
            completion?(0)
            return
        }
        isRefreshingDueSubscriptions = true
        let group = DispatchGroup()
        let refreshedCounter = LockedCounter()

        for sub in due {
            group.enter()
            refreshSubscription(sub.id) { result in
                if case .success = result {
                    refreshedCounter.increment()
                }
                group.leave()
            }
        }

        group.notify(queue: .main) { [weak self] in
            self?.isRefreshingDueSubscriptions = false
            let refreshedCount = refreshedCounter.value
            RBLogger.config.info("Auto-refreshed \(refreshedCount)/\(due.count) due subscription(s)")
            completion?(refreshedCount)
        }
    }

    // MARK: - Profile Selection Helpers

    public var activeSubscription: ServerSubscription? {
        guard let activeProfileId else { return nil }
        return subscriptions.first { $0.id == activeProfileId }
    }

    public var manualProxies: [ProxyServer] {
        proxies.filter { $0.subscriptionId == nil }
    }

    public func proxies(for subscriptionId: UUID?) -> [ProxyServer] {
        guard let subscriptionId else { return proxies }
        return proxies.filter { $0.subscriptionId == subscriptionId }
    }

    public func selectProfile(_ subscriptionId: UUID?) {
        activeProfileId = subscriptionId
        if let subscriptionId {
            let groupServers = proxies(for: subscriptionId)
            if let selectedServerId,
               groupServers.contains(where: { $0.id == selectedServerId }) {
                // Keep existing selection within the active profile
            } else if let firstServer = groupServers.first {
                selectedServerId = firstServer.id
            }
        }
        schedulePersist()
    }

    public func clearActiveProfileIfDeleted(_ subscriptionId: UUID) {
        if activeProfileId == subscriptionId {
            activeProfileId = nil
        }
    }

    public func isServerPinned(_ id: UUID) -> Bool {
        pinnedServerIds.contains(id)
    }

    public func togglePinServer(id: UUID) {
        if pinnedServerIds.contains(id) {
            pinnedServerIds.remove(id)
        } else {
            pinnedServerIds.insert(id)
        }
        schedulePersist()
    }

    // MARK: - Latency Test

    public func testAllLatencies() {
        if let vpnURLTestProvider {
            vpnURLTestProvider { [weak self] handled in
                if !handled {
                    self?.runDirectLatencyTests()
                }
            }
            return
        }
        runDirectLatencyTests()
    }

    public func updateServerLatenciesFromURLTest(_ delays: [UUID: Int]) {
        guard !delays.isEmpty else { return }
        DispatchQueue.main.async {
            for (serverID, delayMs) in delays where delayMs > 0 {
                self.serverLatencies[serverID] = delayMs
            }
        }
    }

    private func runDirectLatencyTests() {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            let servers = self.proxies
            for server in servers {
                self.serverLatencies[server.id] = nil
            }
            self.latencyService.testLatencies(for: servers, maxConcurrent: 16) { serverID, result in
                if result == -2, self.serverLatencies[serverID] != nil {
                    return
                }
                self.serverLatencies[serverID] = result
            }
        }
    }

    public func testLatency(for server: ProxyServer) {
        let uniqueID = server.id
        DispatchQueue.main.async {
            self.serverLatencies[uniqueID] = nil
        }

        latencyService.testLatency(for: server) { [weak self] result in
            guard let self else { return }
            if result == -2, self.serverLatencies[uniqueID] != nil {
                return
            }
            self.serverLatencies[uniqueID] = result
        }
    }

    func updateLatencyTimer() {
        latencyService.updateTimer(enabled: autoRefreshLatency, interval: autoRefreshInterval) { [weak self] in
            self?.testAllLatencies()
        }
    }

    public func pauseBackgroundTimers() {
        latencyService.pauseTimer()
        latencyService.cancelPendingBatch()
    }

    public func resumeForegroundTimers() {
        latencyService.resumeTimer()
    }

    public func cancelPendingLatencyTests() {
        latencyService.cancelPendingBatch()
    }
}

// MARK: - SnapshotCompiler Main-App Convenience

public extension SnapshotCompiler {
    static func makeInput(config: ConfigManager, server: ProxyServer) -> TunnelSnapshotInput {
        TunnelSnapshotInput(
            selectedServer: server,
            candidateServers: config.proxies,
            runningMode: config.runningMode,
            rules: config.rules,
            customRuleSets: config.customRuleSets,
            udpForwarding: config.udpForwarding,
            ipv6Support: config.ipv6Support,
            upstreamDNS: {
                let trimmed = config.upstreamDNS.trimmingCharacters(in: .whitespacesAndNewlines)
                return (trimmed.isEmpty || trimmed == AppConfig.defaultDirectDNSServer) ? "local" : trimmed
            }(),
            remoteDNSType: config.remoteDNSType,
            remoteDNSServer: config.remoteDNSServer,
            enableFakeIP: config.enableFakeIP,
            enableBuiltinRuleSets: config.enableBuiltinRuleSets,
            allowLAN: config.allowLAN,
            localProxyPort: config.localProxyPort,
            regionPreset: config.regionPreset,
            blockAds: config.blockAds,
            bypassLAN: config.bypassLAN,
            resolveDestination: config.resolveDestination,
            tunStack: config.tunStack,
            tunMTU: config.tunMTU,
            strictRoute: config.strictRoute,
            dnsStrategy: config.dnsStrategy,
            independentDNSCache: config.independentDNSCache,
            globalTLSFragment: config.globalTLSFragment,
            globalTLSRecordFragment: config.globalTLSRecordFragment,
            globalMuxEnabled: config.globalMuxEnabled,
            globalMuxProtocol: config.globalMuxProtocol,
            globalMuxPadding: config.globalMuxPadding,
            warp: config.activeWARPConfig
        )
    }

    static func compile(config: ConfigManager, server: ProxyServer) throws -> (snapshot: TunnelConfigurationSnapshot, singBoxJSON: String?) {
        try compile(input: makeInput(config: config, server: server))
    }

    @discardableResult
    static func compileAndPersist(config: ConfigManager, server: ProxyServer) throws -> TunnelConfigurationSnapshot {
        try compileAndPersist(input: makeInput(config: config, server: server))
    }
}
