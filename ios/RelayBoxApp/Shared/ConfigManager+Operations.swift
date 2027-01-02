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

    public static func filterRules(_ rules: [Rule], query: String) -> [Rule] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return rules }
        return rules.filter { rule in
            rule.value.lowercased().contains(trimmed)
                || rule.type.rawValue.lowercased().contains(trimmed)
                || rule.policy.rawValue.lowercased().contains(trimmed)
        }
    }

    public static func moveRule(in rules: [Rule], id: UUID, to destinationIndex: Int) -> [Rule] {
        guard !rules.isEmpty,
              let fromIndex = rules.firstIndex(where: { $0.id == id }) else {
            return rules
        }
        let clamped = max(0, min(rules.count - 1, destinationIndex))
        guard fromIndex != clamped else { return rules }
        var copy = rules
        let item = copy.remove(at: fromIndex)
        copy.insert(item, at: clamped)
        return copy
    }

    public func saveRules() {
        repository.saveRules(rules)
        NotificationCenter.default.post(name: .configRulesDidChange, object: nil)
    }

    public func updateRule(_ updated: Rule) {
        guard let idx = rules.firstIndex(where: { $0.id == updated.id }) else { return }
        rules[idx] = updated
        saveRules()
    }

    public func deleteRule(id: UUID) {
        let before = rules.count
        rules.removeAll { $0.id == id }
        if rules.count != before {
            saveRules()
        }
    }

    public func moveRule(id: UUID, to destinationIndex: Int) {
        let reordered = Self.moveRule(in: rules, id: id, to: destinationIndex)
        guard reordered != rules else { return }
        rules = reordered
        saveRules()
    }

    public func cycleRulePolicy(id: UUID) {
        guard let idx = rules.firstIndex(where: { $0.id == id }) else { return }
        switch rules[idx].policy {
        case .proxy: rules[idx].policy = .direct
        case .direct: rules[idx].policy = .reject
        case .reject: rules[idx].policy = .proxy
        }
        saveRules()
    }

    public func setRulePolicy(id: UUID, policy: RulePolicy) {
        guard let idx = rules.firstIndex(where: { $0.id == id }),
              rules[idx].policy != policy else { return }
        rules[idx].policy = policy
        saveRules()
    }

    @discardableResult
    public func upsertPriorityRule(type: RuleType, value: String, policy: RulePolicy) -> Rule {
        let normalizedValue = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if let existingIdx = rules.firstIndex(where: {
            $0.type == type && $0.value.caseInsensitiveCompare(normalizedValue) == .orderedSame
        }) {
            var existing = rules.remove(at: existingIdx)
            existing.policy = policy
            rules.insert(existing, at: 0)
            saveRules()
            return existing
        }
        let newRule = Rule(type: type, value: normalizedValue, policy: policy)
        rules.insert(newRule, at: 0)
        saveRules()
        return newRule
    }

    func migrateManagedCustomRuleSets(to source: RuleSetSource) {
        var changed = false
        for idx in customRuleSets.indices {
            let updatedURL = CustomRuleSet.migratedURL(customRuleSets[idx].url, to: source)
            if updatedURL != customRuleSets[idx].url {
                customRuleSets[idx].url = updatedURL
                changed = true
            }
        }
        if changed {
            repository.saveCustomRuleSets(customRuleSets)
        }
    }

    public func isScenarioPackEnabled(_ pack: RoutingScenarioPack) -> Bool {
        pack.isEnabled(in: customRuleSets)
    }

    public func setScenarioPack(_ pack: RoutingScenarioPack, enabled: Bool) {
        if enabled {
            var changed = false
            for entry in pack.entries {
                let targetURL = ruleSetSource.geositeURL(name: entry.slug)
                if let idx = customRuleSets.firstIndex(where: { RoutingScenarioPack.matchesSlug(entry.slug, url: $0.url) }) {
                    if !customRuleSets[idx].enabled || customRuleSets[idx].policy != pack.defaultPolicy || customRuleSets[idx].url != targetURL {
                        customRuleSets[idx].enabled = true
                        customRuleSets[idx].policy = pack.defaultPolicy
                        customRuleSets[idx].url = targetURL
                        changed = true
                    }
                } else if customRuleSets.count < CustomRuleSet.maxAllowedCount {
                    customRuleSets.append(
                        CustomRuleSet(
                            name: entry.name,
                            url: targetURL,
                            policy: pack.defaultPolicy,
                            enabled: true
                        )
                    )
                    changed = true
                }
            }
            if changed {
                saveCustomRuleSets()
            }
        } else {
            let before = customRuleSets.count
            customRuleSets.removeAll { set in
                pack.entries.contains { RoutingScenarioPack.matchesSlug($0.slug, url: set.url) }
            }
            if customRuleSets.count != before {
                saveCustomRuleSets()
            }
        }
    }

    public func makeBackupPayload() -> EncryptedBackupPayload {
        let settings = AppSettingsSnapshot(
            runningMode: runningMode,
            autoRefreshLatency: autoRefreshLatency,
            autoRefreshInterval: autoRefreshInterval,
            udpForwarding: udpForwarding,
            ipv6Support: ipv6Support,
            enableBackgroundRefresh: enableBackgroundRefresh,
            localProxyPort: localProxyPort,
            allowLAN: allowLAN,
            upstreamDNS: upstreamDNS,
            enableFakeIP: enableFakeIP,
            enableBuiltinRuleSets: enableBuiltinRuleSets,
            ruleSetSource: ruleSetSource,
            enableOnDemand: enableOnDemand,
            onDemandMode: onDemandMode,
            onDemandExcludedSSIDs: onDemandExcludedSSIDs,
            remoteDNSType: remoteDNSType,
            remoteDNSServer: remoteDNSServer,
            activeProfileId: activeProfileId,
            regionPreset: regionPreset,
            blockAds: blockAds,
            bypassLAN: bypassLAN,
            resolveDestination: resolveDestination,
            warpEnabled: warpEnabled,
            warpChainMode: warpChainMode,
            warpPrivateKey: warpPrivateKey,
            warpPeerPublicKey: warpPeerPublicKey,
            warpEndpointHost: warpEndpointHost,
            warpEndpointPort: warpEndpointPort,
            warpLocalAddress: warpLocalAddress,
            warpReserved: warpReserved,
            globalTLSFragment: globalTLSFragment,
            globalTLSRecordFragment: globalTLSRecordFragment,
            globalMuxEnabled: globalMuxEnabled,
            globalMuxProtocol: globalMuxProtocol,
            globalMuxPadding: globalMuxPadding,
            dnsStrategy: dnsStrategy,
            independentDNSCache: independentDNSCache,
            tunStack: tunStack,
            tunMTU: tunMTU,
            strictRoute: strictRoute,
            pinnedServerIds: Array(pinnedServerIds),
            proxyGridMode: proxyGridMode,
            autoPingAfterImport: autoPingAfterImport,
            enableLiveActivity: enableLiveActivity,
            autoSelectOutbound: autoSelectOutbound,
            autoCheckExitIP: autoCheckExitIP,
            coreLogLevel: CoreLogLevel.normalize(coreLogLevel),
            urlTestURL: URLTestProbePreset.normalize(urlTestURL)
        )
        return EncryptedBackupPayload(
            subscriptions: subscriptions,
            servers: proxies,
            rules: rules,
            customRuleSets: customRuleSets,
            selectedServerId: selectedServerId,
            settings: BackupSettingsRecord(snapshot: settings)
        )
    }

    public func applyBackupPayload(_ payload: EncryptedBackupPayload) {
        let settings = payload.settings.toSnapshot()
        subscriptions = payload.subscriptions.compactMap { rawSub in
            guard SubscriptionService.parseSafeHTTPURL(rawSub.url.absoluteString) != nil else { return nil }
            var sanitized = rawSub
            sanitized.webPageURL = rawSub.webPageURL.flatMap { SubscriptionService.parseSafeHTTPURL($0.absoluteString) }
            sanitized.supportURL = rawSub.supportURL.flatMap { SubscriptionService.parseSafeHTTPURL($0.absoluteString) }
            return sanitized
        }
        proxies = payload.servers
        if let selected = payload.selectedServerId, proxies.contains(where: { $0.id == selected }) {
            selectedServerId = selected
        } else {
            selectedServerId = proxies.first?.id
        }
        rules = payload.rules
        customRuleSets = Array(
            payload.customRuleSets.compactMap { ruleSet -> CustomRuleSet? in
                let normalized = CustomRuleSet.normalizedURL(ruleSet.url)
                guard CustomRuleSet.isValidHTTPSURL(normalized) else { return nil }
                var copy = ruleSet
                copy.url = normalized
                return copy
            }.prefix(CustomRuleSet.maxAllowedCount)
        )

        runningMode = settings.runningMode
        autoRefreshLatency = settings.autoRefreshLatency
        autoRefreshInterval = settings.autoRefreshInterval
        udpForwarding = settings.udpForwarding
        ipv6Support = settings.ipv6Support
        enableBackgroundRefresh = settings.enableBackgroundRefresh
        localProxyPort = settings.localProxyPort
        allowLAN = settings.allowLAN
        upstreamDNS = settings.upstreamDNS
        enableFakeIP = settings.enableFakeIP
        enableBuiltinRuleSets = settings.enableBuiltinRuleSets
        suppressRuleSetSourceMigration = true
        ruleSetSource = settings.ruleSetSource
        suppressRuleSetSourceMigration = false
        enableOnDemand = settings.enableOnDemand
        onDemandMode = settings.onDemandMode
        onDemandExcludedSSIDs = settings.onDemandExcludedSSIDs
        remoteDNSType = settings.remoteDNSType
        remoteDNSServer = settings.remoteDNSServer
        if let storedProfileId = settings.activeProfileId,
           subscriptions.contains(where: { $0.id == storedProfileId }) {
            activeProfileId = storedProfileId
        } else {
            activeProfileId = nil
        }
        regionPreset = settings.regionPreset
        blockAds = settings.blockAds
        bypassLAN = settings.bypassLAN
        resolveDestination = settings.resolveDestination
        warpEnabled = settings.warpEnabled
        warpChainMode = settings.warpChainMode
        warpPrivateKey = settings.warpPrivateKey
        warpPeerPublicKey = settings.warpPeerPublicKey
        warpEndpointHost = settings.warpEndpointHost
        warpEndpointPort = settings.warpEndpointPort
        warpLocalAddress = settings.warpLocalAddress
        warpReserved = settings.warpReserved
        globalTLSFragment = settings.globalTLSFragment
        globalTLSRecordFragment = settings.globalTLSRecordFragment
        globalMuxEnabled = settings.globalMuxEnabled
        globalMuxProtocol = settings.globalMuxProtocol
        globalMuxPadding = settings.globalMuxPadding
        dnsStrategy = settings.dnsStrategy
        independentDNSCache = settings.independentDNSCache
        tunStack = settings.tunStack
        tunMTU = min(max(settings.tunMTU, 1280), 9000)
        strictRoute = settings.strictRoute
        pinnedServerIds = Set(settings.pinnedServerIds.filter { id in proxies.contains(where: { $0.id == id }) })
        proxyGridMode = settings.proxyGridMode
        autoPingAfterImport = settings.autoPingAfterImport
        enableLiveActivity = settings.enableLiveActivity
        autoSelectOutbound = settings.autoSelectOutbound
        autoCheckExitIP = settings.autoCheckExitIP
        coreLogLevel = CoreLogLevel.normalize(settings.coreLogLevel)
        urlTestURL = URLTestProbePreset.normalize(settings.urlTestURL)

        saveRules()
        saveCustomRuleSets()
        schedulePersist(scope: .all)
        flushPendingPersistence()
        NotificationCenter.default.post(name: .configRulesDidChange, object: nil)
    }

    @discardableResult
    public func addCustomRuleSet(_ ruleSet: CustomRuleSet) -> Bool {
        let normalizedURL = CustomRuleSet.normalizedURL(ruleSet.url)
        guard customRuleSets.count < CustomRuleSet.maxAllowedCount,
              CustomRuleSet.isValidHTTPSURL(normalizedURL) else {
            return false
        }
        var copy = ruleSet
        copy.url = normalizedURL
        customRuleSets.append(copy)
        saveCustomRuleSets()
        return true
    }

    @discardableResult
    public func updateCustomRuleSet(_ updated: CustomRuleSet) -> Bool {
        let trimmedName = updated.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedURL = CustomRuleSet.normalizedURL(updated.url)
        guard !trimmedName.isEmpty,
              CustomRuleSet.isValidHTTPSURL(normalizedURL),
              let idx = customRuleSets.firstIndex(where: { $0.id == updated.id }) else {
            return false
        }
        var copy = customRuleSets[idx]
        copy.name = trimmedName
        copy.url = normalizedURL
        copy.policy = updated.policy
        customRuleSets[idx] = copy
        saveCustomRuleSets()
        return true
    }

    public func cycleCustomRuleSetPolicy(id: UUID) {
        guard let idx = customRuleSets.firstIndex(where: { $0.id == id }) else { return }
        switch customRuleSets[idx].policy {
        case .proxy: customRuleSets[idx].policy = .direct
        case .direct: customRuleSets[idx].policy = .reject
        case .reject: customRuleSets[idx].policy = .proxy
        }
        saveCustomRuleSets()
    }

    public func resetNetworkSettingsToDefaults() {
        let base = AppSettingsSnapshot.applyingRecommendedNetworkDefaults(to: AppSettingsSnapshot())
        runningMode = base.runningMode
        udpForwarding = base.udpForwarding
        ipv6Support = base.ipv6Support
        localProxyPort = base.localProxyPort
        allowLAN = base.allowLAN
        upstreamDNS = base.upstreamDNS
        enableFakeIP = base.enableFakeIP
        enableBuiltinRuleSets = base.enableBuiltinRuleSets
        ruleSetSource = base.ruleSetSource
        remoteDNSType = base.remoteDNSType
        remoteDNSServer = base.remoteDNSServer
        regionPreset = base.regionPreset
        blockAds = base.blockAds
        bypassLAN = base.bypassLAN
        resolveDestination = base.resolveDestination
        globalTLSFragment = base.globalTLSFragment
        globalTLSRecordFragment = base.globalTLSRecordFragment
        globalMuxEnabled = base.globalMuxEnabled
        globalMuxProtocol = base.globalMuxProtocol
        globalMuxPadding = base.globalMuxPadding
        dnsStrategy = base.dnsStrategy
        independentDNSCache = base.independentDNSCache
        tunStack = base.tunStack
        tunMTU = base.tunMTU
        strictRoute = base.strictRoute
        schedulePersist(scope: .settings)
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
            rules = Self.mergeImportedRules(existing: rules, incoming: parsed.rules)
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

    /// Preserve user rules and insert deduplicated imported non-final rules ahead of any trailing MATCH/FINAL rule.
    public static func mergeImportedRules(existing: [Rule], incoming: [Rule]) -> [Rule] {
        func isFinalRule(_ rule: Rule) -> Bool {
            rule.type == .match || rule.type == .final
        }
        func ruleKey(_ rule: Rule) -> String {
            "\(rule.type.rawValue.lowercased()):\(rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())"
        }

        let existingNonFinal = existing.filter { !isFinalRule($0) }
        let existingFinal = existing.first(where: isFinalRule)
        var seen = Set(existingNonFinal.map(ruleKey))
        var merged = existingNonFinal
        for rule in incoming where !isFinalRule(rule) {
            let key = ruleKey(rule)
            if seen.insert(key).inserted {
                merged.append(rule)
            }
        }
        if let trailingFinal = existingFinal ?? incoming.first(where: isFinalRule) {
            merged.append(trailingFinal)
        }
        return merged
    }

    // MARK: - Servers

    public func selectServer(id: UUID) {
        if autoSelectOutbound {
            autoSelectOutbound = false
        }
        selectedServerId = id
        schedulePersist()
    }

    public func enableAutoSelect(preferredPool: [ProxyServer]? = nil) {
        let pool = (preferredPool?.isEmpty == false) ? (preferredPool ?? proxies) : proxies
        if selectedServerId == nil || !proxies.contains(where: { $0.id == selectedServerId }) {
            let best = pool
                .compactMap { s -> (ProxyServer, Int)? in
                    guard let ms = serverLatencies[s.id], ms > 0 else { return nil }
                    return (s, ms)
                }
                .min(by: { $0.1 < $1.1 })?.0
                ?? pool.first
            selectedServerId = best?.id
        }
        autoSelectOutbound = true
        schedulePersist()
    }

    public static func applyDeleteServer(
        id: UUID,
        proxies: [ProxyServer],
        selectedServerId: UUID?,
        pinnedServerIds: Set<UUID>
    ) -> (proxies: [ProxyServer], selectedServerId: UUID?, pinnedServerIds: Set<UUID>) {
        let remaining = proxies.filter { $0.id != id }
        var pins = pinnedServerIds
        pins.remove(id)
        let resolvedSelected: UUID? = (selectedServerId == id) ? remaining.first?.id : selectedServerId
        return (remaining, resolvedSelected, pins)
    }

    public static func applyRestoreServer(
        _ server: ProxyServer,
        at index: Int?,
        wasSelected: Bool,
        wasPinned: Bool,
        proxies: [ProxyServer],
        selectedServerId: UUID?,
        pinnedServerIds: Set<UUID>
    ) -> (proxies: [ProxyServer], selectedServerId: UUID?, pinnedServerIds: Set<UUID>) {
        guard !proxies.contains(where: { $0.id == server.id }) else {
            return (proxies, selectedServerId, pinnedServerIds)
        }
        var updated = proxies
        if let index, index >= 0, index <= updated.count {
            updated.insert(server, at: index)
        } else {
            updated.append(server)
        }
        var pins = pinnedServerIds
        if wasPinned {
            pins.insert(server.id)
        }
        let resolvedSelected: UUID? = (wasSelected || selectedServerId == nil) ? server.id : selectedServerId
        return (updated, resolvedSelected, pins)
    }

    public func deleteServer(id: UUID) {
        let result = Self.applyDeleteServer(
            id: id,
            proxies: proxies,
            selectedServerId: selectedServerId,
            pinnedServerIds: pinnedServerIds
        )
        proxies = result.proxies
        selectedServerId = result.selectedServerId
        pinnedServerIds = result.pinnedServerIds
        serverLatencies.removeValue(forKey: id)
        if proxies.isEmpty {
            try? FileManager.default.removeItem(at: AppGroupStorage.singBoxConfigFileURL)
            try? FileManager.default.removeItem(at: AppGroupStorage.snapshotFileURL)
            if VPNManager.shared.isConnected {
                VPNManager.shared.disconnect()
            }
        }
        schedulePersist()
    }

    public func restoreServer(_ server: ProxyServer, at index: Int? = nil, wasSelected: Bool = false, wasPinned: Bool = false) {
        let result = Self.applyRestoreServer(
            server,
            at: index,
            wasSelected: wasSelected,
            wasPinned: wasPinned,
            proxies: proxies,
            selectedServerId: selectedServerId,
            pinnedServerIds: pinnedServerIds
        )
        proxies = result.proxies
        selectedServerId = result.selectedServerId
        pinnedServerIds = result.pinnedServerIds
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

    public func addSubscription(
        url: URL,
        name: String,
        updateIntervalHours: Int? = nil,
        suppressAutoPing: Bool = false,
        completion: (@Sendable (Result<Int, Error>) -> Void)? = nil
    ) {
        guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = url.host, !host.isEmpty else {
            completion?(.failure(SubscriptionError.invalidURL))
            return
        }
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)

        let start: @MainActor () -> Void = { [weak self] in
            guard let self else { return }
            if let existingIdx = self.subscriptions.firstIndex(where: { $0.url.absoluteString == url.absoluteString }) {
                var didChange = false
                if !trimmedName.isEmpty && self.subscriptions[existingIdx].name != trimmedName {
                    self.subscriptions[existingIdx].name = trimmedName
                    didChange = true
                }
                if let updateIntervalHours, updateIntervalHours > 0,
                   self.subscriptions[existingIdx].updateIntervalHours != updateIntervalHours {
                    self.subscriptions[existingIdx].updateIntervalHours = updateIntervalHours
                    didChange = true
                }
                if didChange {
                    self.schedulePersist(scope: .subscriptions)
                }
                let existingID = self.subscriptions[existingIdx].id
                RBLogger.config.info("Subscription already exists, refreshing: \(self.subscriptions[existingIdx].name)")
                self.refreshSubscription(existingID) { result in
                    if !suppressAutoPing, case .success(let count) = result, count > 0, self.autoPingAfterImport {
                        DispatchQueue.main.async {
                            self.testAllLatencies()
                        }
                    }
                    completion?(result)
                }
                return
            }

            var draft = ServerSubscription(url: url, name: trimmedName.isEmpty ? "Sub" : trimmedName)
            if let updateIntervalHours, updateIntervalHours > 0 {
                draft.updateIntervalHours = updateIntervalHours
            }
            let sub = draft
            guard !self.refreshingSubscriptionIDs.contains(sub.id) else {
                completion?(.success(0))
                return
            }
            self.refreshingSubscriptionIDs.insert(sub.id)
            RBLogger.config.info("Fetching new subscription: \(sub.name)")
            self.subscriptionService.fetchSubscription(url: sub.url, subscriptionId: sub.id) { [weak self] result in
                guard let self else { return }
                DispatchQueue.main.async {
                    self.refreshingSubscriptionIDs.remove(sub.id)
                    switch result {
                    case .success(let fetchResult):
                        if let existingIdx = self.subscriptions.firstIndex(where: { $0.url.absoluteString == sub.url.absoluteString }) {
                            let existingID = self.subscriptions[existingIdx].id
                            self.applySubscriptionFetchResult(fetchResult, toSubscriptionID: existingID)
                        } else {
                            self.subscriptions.append(sub)
                            self.applySubscriptionFetchResult(fetchResult, toSubscriptionID: sub.id)
                        }
                        if !suppressAutoPing, fetchResult.servers.count > 0, self.autoPingAfterImport {
                            self.testAllLatencies()
                        }
                        completion?(.success(fetchResult.servers.count))
                    case .failure(let error):
                        // Never persist a 0-node ghost subscription when initial fetch fails.
                        RBLogger.config.error("Initial subscription fetch failed: \(error.localizedDescription)")
                        completion?(.failure(error))
                    }
                }
            }
        }

        if Thread.isMainThread {
            MainActor.assumeIsolated(start)
        } else {
            DispatchQueue.main.async {
                MainActor.assumeIsolated(start)
            }
        }
    }

    @MainActor
    public func upsertAndRefreshSubscription(
        url: URL,
        name: String,
        updateIntervalHours: Int? = nil,
        suppressAutoPing: Bool = false
    ) async throws -> (subscriptionID: UUID, serverCount: Int) {
        let count: Int = try await withCheckedThrowingContinuation { continuation in
            self.addSubscription(
                url: url,
                name: name,
                updateIntervalHours: updateIntervalHours,
                suppressAutoPing: suppressAutoPing
            ) { result in
                continuation.resume(with: result)
            }
        }
        guard let subID = subscriptions.first(where: { $0.url.absoluteString == url.absoluteString })?.id else {
            throw SubscriptionError.noValidServers
        }
        return (subID, count)
    }

    private func applySubscriptionFetchResult(_ fetchResult: SubscriptionFetchResult, toSubscriptionID id: UUID) {
        let reconciled = Self.reconcileSubscriptionServers(
            existing: proxies,
            incoming: fetchResult.servers,
            subscriptionId: id,
            selectedServerId: selectedServerId
        )
        proxies = reconciled.merged
        if selectedServerId != reconciled.resolvedSelectedId {
            selectedServerId = reconciled.resolvedSelectedId
        }
        if let idx = subscriptions.firstIndex(where: { $0.id == id }) {
            subscriptions[idx].lastUpdated = Date()
            if let info = fetchResult.userInfo {
                subscriptions[idx].uploadBytes = info.upload
                subscriptions[idx].downloadBytes = info.download
                subscriptions[idx].totalBytes = info.total
                subscriptions[idx].expireAt = info.expireAt
            }
            if subscriptions[idx].updateIntervalHours == nil,
               let hours = fetchResult.updateIntervalHours, hours > 0 {
                subscriptions[idx].updateIntervalHours = hours
            }
            if let webPageURL = fetchResult.webPageURL {
                subscriptions[idx].webPageURL = webPageURL
            }
            if let supportURL = fetchResult.supportURL {
                subscriptions[idx].supportURL = supportURL
            }
        }
        if !fetchResult.customRuleSets.isEmpty {
            mergeImportedRuleSets(fetchResult.customRuleSets)
        }
        schedulePersist(scope: [.servers, .subscriptions, .selectedServer])
        RBLogger.config.info("Subscription refreshed: added \(fetchResult.servers.count) server(s)")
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
        let removedIDs = Set(proxies.filter { $0.subscriptionId == id }.map(\.id))
        subscriptions.removeAll { $0.id == id }
        proxies.removeAll { $0.subscriptionId == id }
        pinnedServerIds.subtract(removedIDs)
        for removedID in removedIDs {
            serverLatencies.removeValue(forKey: removedID)
        }
        clearActiveProfileIfDeleted(id)
        if let selected = selectedServerId, !proxies.contains(where: { $0.id == selected }) {
            selectedServerId = proxies.first?.id
        } else if selectedServerId == nil {
            selectedServerId = proxies.first?.id
        }
        if proxies.isEmpty {
            try? FileManager.default.removeItem(at: AppGroupStorage.singBoxConfigFileURL)
            try? FileManager.default.removeItem(at: AppGroupStorage.snapshotFileURL)
            if VPNManager.shared.isConnected {
                VPNManager.shared.disconnect()
            }
        }
        schedulePersist()
    }

    public func addSubscription(
        fromURL urlString: String,
        updateIntervalHours: Int? = nil,
        suppressAutoPing: Bool = false,
        completion: @escaping @Sendable (Result<Int, Error>) -> Void
    ) {
        guard let url = URL(string: urlString),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host, !host.isEmpty else {
            completion(.failure(SubscriptionError.invalidURL))
            return
        }

        if let existingSub = subscriptions.first(where: { $0.url.absoluteString == url.absoluteString }) {
            if let updateIntervalHours, updateIntervalHours > 0,
               let idx = subscriptions.firstIndex(where: { $0.id == existingSub.id }) {
                subscriptions[idx].updateIntervalHours = updateIntervalHours
                schedulePersist(scope: .subscriptions)
            }
            RBLogger.config.info("Subscription already exists, refreshing: \(existingSub.name)")
            refreshSubscription(existingSub.id) { result in
                if !suppressAutoPing, case .success(let count) = result, count > 0, self.autoPingAfterImport {
                    DispatchQueue.main.async {
                        self.testAllLatencies()
                    }
                }
                completion(result)
            }
            return
        }

        let dateFormatter = DateFormatter()
        dateFormatter.dateFormat = "MM-dd HH:mm"
        let name = "Sub \(dateFormatter.string(from: Date()))"
        addSubscription(url: url, name: name, updateIntervalHours: updateIntervalHours, suppressAutoPing: suppressAutoPing, completion: completion)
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
        var existingURLs = Set(customRuleSets.map { CustomRuleSet.normalizedURL($0.url) })
        var didChange = false
        for rs in incoming {
            guard customRuleSets.count < CustomRuleSet.maxAllowedCount else { break }
            let normalizedURL = CustomRuleSet.normalizedURL(rs.url)
            guard CustomRuleSet.isValidHTTPSURL(normalizedURL), existingURLs.insert(normalizedURL).inserted else { continue }
            var copy = rs
            copy.url = normalizedURL
            customRuleSets.append(copy)
            didChange = true
        }
        if didChange {
            saveCustomRuleSets()
        }
    }

    public func refreshSubscription(_ id: UUID, completion: (@Sendable (Result<Int, Error>) -> Void)? = nil) {
        if !Thread.isMainThread {
            DispatchQueue.main.async {
                self.refreshSubscription(id, completion: completion)
            }
            return
        }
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
                    self.applySubscriptionFetchResult(fetchResult, toSubscriptionID: id)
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
        if !Thread.isMainThread {
            DispatchQueue.main.async {
                self.refreshDueSubscriptionsIfNeeded(now: now, completion: completion)
            }
            return
        }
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
            // Ensure debounced writes hit disk/Keychain BEFORE BGAppRefreshTask marks complete.
            self?.flushPendingPersistence()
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
                guard let self else { return }
                if !handled {
                    self.runDirectLatencyTests(servers: self.proxies)
                } else {
                    // Also test any uncompiled servers beyond the 32-node tunnel cap via physical interfaces.
                    let compiledIDs = Set(
                        ConfigManager.orderedCandidateServers(
                            proxies: self.proxies,
                            selectedServer: self.selectedServerId.flatMap { id in self.proxies.first(where: { $0.id == id }) } ?? self.proxies.first,
                            activeProfileId: self.activeProfileId,
                            pinnedServerIds: self.pinnedServerIds,
                            serverLatencies: self.serverLatencies
                        ).prefix(SingBoxCompileOptions().maxCompiledOutbounds).map(\.id)
                    )
                    let uncompiled = self.proxies.filter { !compiledIDs.contains($0.id) }
                    if !uncompiled.isEmpty {
                        self.runDirectLatencyTests(servers: uncompiled, markTestingFlag: false)
                    }
                }
            }
            return
        }
        runDirectLatencyTests(servers: proxies)
    }

    public func updateServerLatenciesFromURLTest(_ delays: [UUID: Int]) {
        DispatchQueue.main.async {
            for (serverID, delayMs) in delays where delayMs > 0 || delayMs < 0 {
                self.serverLatencies[serverID] = delayMs
            }
            self.testingServerIDs.removeAll()
        }
    }

    private func runDirectLatencyTests(servers: [ProxyServer], markTestingFlag: Bool = true) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            guard !servers.isEmpty else {
                if markTestingFlag { self.isTestingLatencies = false }
                return
            }
            if markTestingFlag { self.isTestingLatencies = true }
            for server in servers {
                self.serverLatencies[server.id] = nil
            }
            self.latencyService.testLatencies(
                for: servers,
                maxConcurrent: 16,
                onResult: { serverID, result in
                    if result == -2, self.serverLatencies[serverID] != nil {
                        return
                    }
                    self.serverLatencies[serverID] = result
                },
                onComplete: { [weak self] in
                    if markTestingFlag { self?.isTestingLatencies = false }
                }
            )
        }
    }

    public func testLatency(for server: ProxyServer) {
        let uniqueID = server.id
        DispatchQueue.main.async {
            self.serverLatencies[uniqueID] = nil
            self.testingServerIDs.insert(uniqueID)
        }

        latencyService.testLatency(for: server) { [weak self] result in
            guard let self else { return }
            self.testingServerIDs.remove(uniqueID)
            if result == -2, self.serverLatencies[uniqueID] != nil {
                return
            }
            self.serverLatencies[uniqueID] = result
        }
    }

    public func clearTestingLatencyStates() {
        DispatchQueue.main.async { [weak self] in
            self?.isTestingLatencies = false
            self?.testingServerIDs.removeAll()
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
        clearTestingLatencyStates()
    }

    public func resumeForegroundTimers() {
        latencyService.resumeTimer()
    }

    public func cancelPendingLatencyTests() {
        latencyService.cancelPendingBatch()
        clearTestingLatencyStates()
    }
}

// MARK: - SnapshotCompiler Main-App Convenience

public extension SnapshotCompiler {
    static func makeInput(config: ConfigManager, server: ProxyServer) -> TunnelSnapshotInput {
        GeoAssetManager.seedBundledAssetsIfNeeded()
        let orderedCandidates = ConfigManager.orderedCandidateServers(
            proxies: config.proxies,
            selectedServer: server,
            activeProfileId: config.activeProfileId,
            pinnedServerIds: config.pinnedServerIds,
            serverLatencies: config.serverLatencies
        )
        return TunnelSnapshotInput(
            selectedServer: server,
            candidateServers: orderedCandidates,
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
            ruleSetSource: config.ruleSetSource,
            localGeoAssetsDir: GeoAssetManager.geoAssetsDirectoryURL.path,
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
            warp: config.activeWARPConfig,
            autoSelectOutbound: config.autoSelectOutbound,
            autoScopeSubscriptionId: config.activeProfileId,
            coreLogLevel: CoreLogLevel.normalize(config.coreLogLevel),
            urlTestURL: URLTestProbePreset.normalize(config.urlTestURL)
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
