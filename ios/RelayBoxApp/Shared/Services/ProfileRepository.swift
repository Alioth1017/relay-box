import Foundation

public enum OnDemandMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case always = "always"
    case cellularOnly = "cellular_only"
    case untrustedWiFi = "untrusted_wifi"

    public var id: String { rawValue }
}

public struct AppSettingsSnapshot: Equatable, Sendable {
    public var runningMode: RoutingMode
    public var autoRefreshLatency: Bool
    public var autoRefreshInterval: Int
    public var udpForwarding: Bool
    public var ipv6Support: Bool
    public var enableBackgroundRefresh: Bool
    public var localProxyPort: UInt16
    public var allowLAN: Bool
    public var upstreamDNS: String
    public var enableFakeIP: Bool
    public var enableBuiltinRuleSets: Bool
    public var ruleSetSource: RuleSetSource
    public var enableOnDemand: Bool
    public var onDemandMode: OnDemandMode
    public var onDemandExcludedSSIDs: [String]
    public var remoteDNSType: String
    public var remoteDNSServer: String
    public var activeProfileId: UUID?
    // Hiddify-aligned settings
    public var regionPreset: RegionPreset
    public var blockAds: Bool
    public var bypassLAN: Bool
    public var resolveDestination: Bool
    public var warpEnabled: Bool
    public var warpChainMode: WARPChainMode
    public var warpPrivateKey: String
    public var warpPeerPublicKey: String
    public var warpEndpointHost: String
    public var warpEndpointPort: UInt16
    public var warpLocalAddress: String
    public var warpReserved: String
    public var globalTLSFragment: Bool
    public var globalTLSRecordFragment: Bool
    public var globalMuxEnabled: Bool
    public var globalMuxProtocol: String
    public var globalMuxPadding: Bool
    public var dnsStrategy: String
    public var independentDNSCache: Bool
    public var tunStack: String
    public var tunMTU: Int
    public var strictRoute: Bool
    public var pinnedServerIds: [UUID]
    public var proxyGridMode: Bool
    public var autoPingAfterImport: Bool
    public var enableLiveActivity: Bool
    public var autoSelectOutbound: Bool
    public var autoCheckExitIP: Bool
    public var coreLogLevel: String
    public var urlTestURL: String

    public init(
        runningMode: RoutingMode = .config,
        autoRefreshLatency: Bool = false,
        autoRefreshInterval: Int = 600,
        udpForwarding: Bool = true,
        ipv6Support: Bool = false,
        enableBackgroundRefresh: Bool = false,
        localProxyPort: UInt16 = 7890,
        allowLAN: Bool = false,
        upstreamDNS: String = AppConfig.defaultDirectDNSServer,
        enableFakeIP: Bool = true,
        enableBuiltinRuleSets: Bool = true,
        ruleSetSource: RuleSetSource = .sagernet,
        enableOnDemand: Bool = false,
        onDemandMode: OnDemandMode = .always,
        onDemandExcludedSSIDs: [String] = [],
        remoteDNSType: String = "https",
        remoteDNSServer: String = AppConfig.defaultRemoteDNSServer,
        activeProfileId: UUID? = nil,
        regionPreset: RegionPreset = .cn,
        blockAds: Bool = true,
        bypassLAN: Bool = true,
        resolveDestination: Bool = false,
        warpEnabled: Bool = false,
        warpChainMode: WARPChainMode = .proxyOverWarp,
        warpPrivateKey: String = "",
        warpPeerPublicKey: String = "",
        warpEndpointHost: String = "engage.cloudflareclient.com",
        warpEndpointPort: UInt16 = 2408,
        warpLocalAddress: String = "172.16.0.2/32",
        warpReserved: String = "",
        globalTLSFragment: Bool = false,
        globalTLSRecordFragment: Bool = false,
        globalMuxEnabled: Bool = false,
        globalMuxProtocol: String = "h2mux",
        globalMuxPadding: Bool = true,
        dnsStrategy: String = "",
        independentDNSCache: Bool = true,
        tunStack: String = "gvisor",
        tunMTU: Int = 1500,
        strictRoute: Bool = true,
        pinnedServerIds: [UUID] = [],
        proxyGridMode: Bool = true,
        autoPingAfterImport: Bool = true,
        enableLiveActivity: Bool = true,
        autoSelectOutbound: Bool = false,
        autoCheckExitIP: Bool = true,
        coreLogLevel: String = "info",
        urlTestURL: String = URLTestProbePreset.gstatic.rawValue
    ) {
        self.runningMode = runningMode
        self.autoRefreshLatency = autoRefreshLatency
        self.autoRefreshInterval = autoRefreshInterval
        self.udpForwarding = udpForwarding
        self.ipv6Support = ipv6Support
        self.enableBackgroundRefresh = enableBackgroundRefresh
        self.localProxyPort = localProxyPort
        self.allowLAN = allowLAN
        self.upstreamDNS = upstreamDNS
        self.enableFakeIP = enableFakeIP
        self.enableBuiltinRuleSets = enableBuiltinRuleSets
        self.ruleSetSource = ruleSetSource
        self.enableOnDemand = enableOnDemand
        self.onDemandMode = onDemandMode
        self.onDemandExcludedSSIDs = onDemandExcludedSSIDs
        self.remoteDNSType = remoteDNSType
        self.remoteDNSServer = remoteDNSServer
        self.activeProfileId = activeProfileId
        self.regionPreset = regionPreset
        self.blockAds = blockAds
        self.bypassLAN = bypassLAN
        self.resolveDestination = resolveDestination
        self.warpEnabled = warpEnabled
        self.warpChainMode = warpChainMode
        self.warpPrivateKey = warpPrivateKey
        self.warpPeerPublicKey = warpPeerPublicKey
        self.warpEndpointHost = warpEndpointHost
        self.warpEndpointPort = warpEndpointPort
        self.warpLocalAddress = warpLocalAddress
        self.warpReserved = warpReserved
        self.globalTLSFragment = globalTLSFragment
        self.globalTLSRecordFragment = globalTLSRecordFragment
        self.globalMuxEnabled = globalMuxEnabled
        self.globalMuxProtocol = globalMuxProtocol
        self.globalMuxPadding = globalMuxPadding
        self.dnsStrategy = dnsStrategy
        self.independentDNSCache = independentDNSCache
        self.tunStack = tunStack
        self.tunMTU = tunMTU
        self.strictRoute = strictRoute
        self.pinnedServerIds = pinnedServerIds
        self.proxyGridMode = proxyGridMode
        self.autoPingAfterImport = autoPingAfterImport
        self.enableLiveActivity = enableLiveActivity
        self.autoSelectOutbound = autoSelectOutbound
        self.autoCheckExitIP = autoCheckExitIP
        self.coreLogLevel = CoreLogLevel.normalize(coreLogLevel)
        self.urlTestURL = URLTestProbePreset.normalize(urlTestURL)
    }

    public static func applyingRecommendedNetworkDefaults(to current: AppSettingsSnapshot) -> AppSettingsSnapshot {
        let defaults = AppSettingsSnapshot()
        var updated = current
        updated.runningMode = defaults.runningMode
        updated.udpForwarding = defaults.udpForwarding
        updated.ipv6Support = defaults.ipv6Support
        updated.localProxyPort = defaults.localProxyPort
        updated.allowLAN = defaults.allowLAN
        updated.upstreamDNS = defaults.upstreamDNS
        updated.enableFakeIP = defaults.enableFakeIP
        updated.enableBuiltinRuleSets = defaults.enableBuiltinRuleSets
        updated.ruleSetSource = defaults.ruleSetSource
        updated.remoteDNSType = defaults.remoteDNSType
        updated.remoteDNSServer = defaults.remoteDNSServer
        updated.regionPreset = defaults.regionPreset
        updated.blockAds = defaults.blockAds
        updated.bypassLAN = defaults.bypassLAN
        updated.resolveDestination = defaults.resolveDestination
        updated.globalTLSFragment = defaults.globalTLSFragment
        updated.globalTLSRecordFragment = defaults.globalTLSRecordFragment
        updated.globalMuxEnabled = defaults.globalMuxEnabled
        updated.globalMuxProtocol = defaults.globalMuxProtocol
        updated.globalMuxPadding = defaults.globalMuxPadding
        updated.dnsStrategy = defaults.dnsStrategy
        updated.independentDNSCache = defaults.independentDNSCache
        updated.tunStack = defaults.tunStack
        updated.tunMTU = defaults.tunMTU
        updated.strictRoute = defaults.strictRoute
        updated.coreLogLevel = defaults.coreLogLevel
        updated.urlTestURL = defaults.urlTestURL
        return updated
    }
}

/// Main-App-only persistence repository for servers, subscriptions, rules, and settings.
/// Security invariant: 100% device-local storage — server credentials and WARP keys are isolated
/// in Keychain (`SecretStoring`) and never written to disk JSON or cloud services; Release
/// (`#if !DEBUG`) builds never run legacy Documents migration.
public final class ProfileRepository: @unchecked Sendable {
    private enum Constants {
        static let selectedServerIdKey = "selected_server_id"
        static let warpPrivateKeyAccount = "warp_private_key"
        static let serverCredentialAccountPrefix = "server_creds."
        static let storedServerCredIDsKey = "stored_server_cred_ids"
    }

    private struct LosslessDecodable<T: Decodable>: Decodable {
        let value: T?

        init(from decoder: Decoder) throws {
            value = try? T(from: decoder)
        }
    }

    private let cacheLock = NSLock()
    private var lastWrittenServerCredentials: [String: String] = [:]
    private var lastWrittenWarpKey: String?
    private var hasCachedWarpKey = false

    private struct ServerCredentials: Codable {
        var password: String?
        var uuid: String?
        var obfsPassword: String?
        var wgPrivateKey: String?
        var wgPreSharedKey: String?

        var isEmpty: Bool {
            let fields = [password, uuid, obfsPassword, wgPrivateKey, wgPreSharedKey]
            return fields.allSatisfy { field in
                guard let field else { return true }
                return field.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            }
        }
    }

    private let defaults: UserDefaults?
    private let secretStore: SecretStoring
    private let serversFileURL: URL
    private let subscriptionsFileURL: URL

    public init(
        defaults: UserDefaults? = AppGroupStorage.groupDefaults,
        secretStore: SecretStoring = KeychainSecretStore(),
        serversFileURL: URL = AppGroupStorage.serversFileURL,
        subscriptionsFileURL: URL = AppGroupStorage.subscriptionsFileURL
    ) {
        self.defaults = defaults
        self.secretStore = secretStore
        self.serversFileURL = serversFileURL
        self.subscriptionsFileURL = subscriptionsFileURL
    }

    public func migrateLegacyDocumentsIfNeeded() {
        #if !DEBUG
        RBLogger.config.info("[SECURITY] Migration skipped in Release build to prevent data leakage")
        #else
        let documentsDir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let oldServersURL = documentsDir.appendingPathComponent(AppGroupStorage.serversFileName)
        let oldSubsURL = documentsDir.appendingPathComponent(AppGroupStorage.subscriptionsFileName)

        if FileManager.default.fileExists(atPath: oldServersURL.path),
           !FileManager.default.fileExists(atPath: AppGroupStorage.serversFileURL.path) {
            RBLogger.config.info("Migrating servers.json to App Group")
            try? FileManager.default.copyItem(at: oldServersURL, to: AppGroupStorage.serversFileURL)
        }

        if FileManager.default.fileExists(atPath: oldSubsURL.path),
           !FileManager.default.fileExists(atPath: AppGroupStorage.subscriptionsFileURL.path) {
            RBLogger.config.info("Migrating subscriptions.json to App Group")
            try? FileManager.default.copyItem(at: oldSubsURL, to: AppGroupStorage.subscriptionsFileURL)
        }
        #endif
    }

    // MARK: - Load

    public func loadServers() -> [ProxyServer] {
        if let localData = AppGroupStorage.coordinateRead(url: serversFileURL),
           let decodedEntries = try? JSONDecoder().decode([LosslessDecodable<ProxyServer>].self, from: localData) {
            let localServers = decodedEntries.compactMap(\.value)
            let droppedCount = decodedEntries.count - localServers.count
            var needsMigration = droppedCount > 0
            if droppedCount > 0 {
                RBLogger.config.warning("Skipped \(droppedCount) unsupported legacy server entry(s) during load")
            }
            let hydratedServers = localServers.map { server -> ProxyServer in
                let result = hydrateSecrets(into: server)
                if result.hadInlineLegacySecrets {
                    needsMigration = true
                }
                return result.hydrated
            }
            if needsMigration {
                let (sanitized, allWritesSucceeded) = saveServerCredentials(hydratedServers)
                if allWritesSucceeded {
                    RBLogger.config.info("Migrated legacy server entries or inline credentials to Keychain")
                    if let data = try? JSONEncoder().encode(sanitized) {
                        AppGroupStorage.coordinateWrite(url: serversFileURL, data: data)
                    }
                } else {
                    RBLogger.config.warning("Skipped legacy servers.json scrub because one or more Keychain writes failed")
                }
            } else {
                RBLogger.config.info("Loaded servers from local file")
            }
            return hydratedServers
        }

        return []
    }

    public func loadSubscriptions() -> [ServerSubscription] {
        if let localSubData = AppGroupStorage.coordinateRead(url: subscriptionsFileURL),
           let localSubs = try? JSONDecoder().decode([ServerSubscription].self, from: localSubData) {
            RBLogger.config.info("Loaded subscriptions from local file")
            return localSubs
        }
        return []
    }

    public func loadSelectedServerId(validServers: [ProxyServer]) -> UUID? {
        guard let raw = defaults?.string(forKey: Constants.selectedServerIdKey),
              let uuid = UUID(uuidString: raw),
              validServers.contains(where: { $0.id == uuid }) else {
            return nil
        }
        RBLogger.config.info("Restored selected server from UserDefaults")
        return uuid
    }

    public func loadSettings() -> AppSettingsSnapshot {
        var settings = AppSettingsSnapshot()

        if let modeString = defaults?.string(forKey: "running_mode"),
           let mode = RoutingMode(rawValue: modeString) {
            settings.runningMode = mode
        }

        settings.autoRefreshLatency = defaults?.bool(forKey: "auto_refresh_latency") ?? false
        let interval = defaults?.integer(forKey: "auto_refresh_interval") ?? 0
        if interval > 0 {
            settings.autoRefreshInterval = interval
        }

        if defaults?.object(forKey: "udp_forwarding") != nil {
            settings.udpForwarding = defaults?.bool(forKey: "udp_forwarding") ?? true
        }
        settings.ipv6Support = defaults?.bool(forKey: "ipv6_support") ?? false
        settings.enableBackgroundRefresh = defaults?.bool(forKey: "enable_background_refresh") ?? false

        let proxyPort = UInt16(defaults?.integer(forKey: "local_proxy_port") ?? 7890)
        settings.localProxyPort = proxyPort == 0 ? 7890 : proxyPort
        if defaults?.object(forKey: "allow_lan") != nil {
            settings.allowLAN = defaults?.bool(forKey: "allow_lan") ?? false
        }
        settings.upstreamDNS = defaults?.string(forKey: "upstream_dns") ?? AppConfig.defaultDirectDNSServer
        if defaults?.object(forKey: "enable_fake_ip") != nil {
            settings.enableFakeIP = defaults?.bool(forKey: "enable_fake_ip") ?? true
        }
        if defaults?.object(forKey: "enable_builtin_rule_sets") != nil {
            settings.enableBuiltinRuleSets = defaults?.bool(forKey: "enable_builtin_rule_sets") ?? true
        }
        if let rawSource = defaults?.string(forKey: "rule_set_source"),
           let parsedSource = RuleSetSource(rawValue: rawSource) {
            settings.ruleSetSource = parsedSource
        }
        settings.enableOnDemand = defaults?.bool(forKey: "enable_on_demand") ?? false
        settings.onDemandExcludedSSIDs = defaults?.stringArray(forKey: "on_demand_excluded_ssids") ?? []
        if let rawOnDemandMode = defaults?.string(forKey: "on_demand_mode"),
           let parsedMode = OnDemandMode(rawValue: rawOnDemandMode) {
            settings.onDemandMode = parsedMode
        } else if !settings.onDemandExcludedSSIDs.isEmpty {
            settings.onDemandMode = .untrustedWiFi
        } else {
            settings.onDemandMode = .always
        }
        if let dnsType = defaults?.string(forKey: "remote_dns_type"), !dnsType.isEmpty {
            settings.remoteDNSType = dnsType
        }
        if let remoteDNS = defaults?.string(forKey: "remote_dns_server"), !remoteDNS.isEmpty {
            settings.remoteDNSServer = remoteDNS
        }
        if let rawProfileId = defaults?.string(forKey: "active_profile_id"),
           let uuid = UUID(uuidString: rawProfileId) {
            settings.activeProfileId = uuid
        }

        if let rawRegion = defaults?.string(forKey: "region_preset"),
           let region = RegionPreset(rawValue: rawRegion) {
            settings.regionPreset = region
        }
        if defaults?.object(forKey: "block_ads") != nil {
            settings.blockAds = defaults?.bool(forKey: "block_ads") ?? true
        }
        if defaults?.object(forKey: "bypass_lan") != nil {
            settings.bypassLAN = defaults?.bool(forKey: "bypass_lan") ?? true
        }
        settings.resolveDestination = defaults?.bool(forKey: "resolve_destination") ?? false
        settings.warpEnabled = defaults?.bool(forKey: "warp_enabled") ?? false
        if let rawMode = defaults?.string(forKey: "warp_chain_mode"),
           let mode = WARPChainMode(rawValue: rawMode) {
            settings.warpChainMode = mode
        }
        if let storedWarpKey = secretStore.readSecret(account: Constants.warpPrivateKeyAccount),
           !storedWarpKey.isEmpty {
            settings.warpPrivateKey = storedWarpKey
        } else if let legacyWarpKey = defaults?.string(forKey: Constants.warpPrivateKeyAccount),
                  !legacyWarpKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            // One-time migration from plaintext App Group UserDefaults to Keychain.
            let migrated = secretStore.writeSecret(legacyWarpKey, account: Constants.warpPrivateKeyAccount)
            if migrated {
                defaults?.removeObject(forKey: Constants.warpPrivateKeyAccount)
            }
            settings.warpPrivateKey = legacyWarpKey
        } else {
            settings.warpPrivateKey = ""
        }
        settings.warpPeerPublicKey = defaults?.string(forKey: "warp_peer_public_key") ?? ""
        if let host = defaults?.string(forKey: "warp_endpoint_host"), !host.isEmpty {
            settings.warpEndpointHost = host
        }
        let warpPort = UInt16(defaults?.integer(forKey: "warp_endpoint_port") ?? 0)
        if warpPort > 0 {
            settings.warpEndpointPort = warpPort
        }
        if let addr = defaults?.string(forKey: "warp_local_address"), !addr.isEmpty {
            settings.warpLocalAddress = addr
        }
        settings.warpReserved = defaults?.string(forKey: "warp_reserved") ?? ""
        settings.globalTLSFragment = defaults?.bool(forKey: "global_tls_fragment") ?? false
        settings.globalTLSRecordFragment = defaults?.bool(forKey: "global_tls_record_fragment") ?? false
        settings.globalMuxEnabled = defaults?.bool(forKey: "global_mux_enabled") ?? false
        if let muxProto = defaults?.string(forKey: "global_mux_protocol"), !muxProto.isEmpty {
            settings.globalMuxProtocol = muxProto
        }
        if defaults?.object(forKey: "global_mux_padding") != nil {
            settings.globalMuxPadding = defaults?.bool(forKey: "global_mux_padding") ?? true
        }
        settings.dnsStrategy = defaults?.string(forKey: "dns_strategy") ?? ""
        if defaults?.object(forKey: "independent_dns_cache") != nil {
            settings.independentDNSCache = defaults?.bool(forKey: "independent_dns_cache") ?? true
        }
        if let stack = defaults?.string(forKey: "tun_stack"), !stack.isEmpty {
            settings.tunStack = stack
        }
        let mtu = defaults?.integer(forKey: "tun_mtu") ?? 0
        if mtu >= 1280 && mtu <= 9000 {
            settings.tunMTU = mtu
        }
        if defaults?.object(forKey: "strict_route") != nil {
            settings.strictRoute = defaults?.bool(forKey: "strict_route") ?? true
        }
        if let pinnedStrings = defaults?.stringArray(forKey: "pinned_server_ids") {
            settings.pinnedServerIds = pinnedStrings.compactMap(UUID.init(uuidString:))
        }
        if defaults?.object(forKey: "proxy_grid_mode") != nil {
            settings.proxyGridMode = defaults?.bool(forKey: "proxy_grid_mode") ?? true
        }
        if defaults?.object(forKey: "auto_ping_after_import") != nil {
            settings.autoPingAfterImport = defaults?.bool(forKey: "auto_ping_after_import") ?? true
        }
        if defaults?.object(forKey: "enable_live_activity") != nil {
            settings.enableLiveActivity = defaults?.bool(forKey: "enable_live_activity") ?? true
        }
        settings.autoSelectOutbound = defaults?.bool(forKey: "auto_select_outbound") ?? false
        if defaults?.object(forKey: "auto_check_exit_ip") != nil {
            settings.autoCheckExitIP = defaults?.bool(forKey: "auto_check_exit_ip") ?? true
        }
        settings.coreLogLevel = CoreLogLevel.normalize(defaults?.string(forKey: "core_log_level"))
        settings.urlTestURL = URLTestProbePreset.normalize(defaults?.string(forKey: "url_test_url"))

        return settings
    }

    public func loadRules() -> [Rule] {
        guard let localData = AppGroupStorage.coordinateRead(url: AppGroupStorage.rulesFileURL),
              let localRules = try? JSONDecoder().decode([Rule].self, from: localData) else {
            return []
        }
        RBLogger.config.info("Loaded rules from local file")
        return localRules
    }

    public func loadCustomRuleSets() -> [CustomRuleSet] {
        guard let data = AppGroupStorage.coordinateRead(url: AppGroupStorage.customRuleSetsFileURL),
              let sets = try? JSONDecoder().decode([CustomRuleSet].self, from: data) else {
            return []
        }
        var changed = false
        let migrated = sets.map { ruleSet -> CustomRuleSet in
            let normalized = CustomRuleSet.normalizedURL(ruleSet.url)
            if normalized != ruleSet.url {
                changed = true
                var copy = ruleSet
                copy.url = normalized
                return copy
            }
            return ruleSet
        }
        if changed {
            saveCustomRuleSets(migrated)
        }
        return migrated
    }

    public func saveCustomRuleSets(_ sets: [CustomRuleSet]) {
        do {
            let data = try JSONEncoder().encode(sets)
            AppGroupStorage.coordinateWrite(url: AppGroupStorage.customRuleSetsFileURL, data: data)
            RBLogger.config.info("Custom rule-sets saved: \(sets.count) item(s)")
        } catch {
            RBLogger.config.error("Failed to save custom rule-sets: \(error.localizedDescription)")
        }
    }

    // MARK: - Server Credential Isolation

    private func credentialAccount(for serverID: UUID) -> String {
        Constants.serverCredentialAccountPrefix + serverID.uuidString
    }

    private func normalizedNonEmpty(_ value: String?) -> String? {
        guard let value else { return nil }
        return value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : value
    }

    private func stripSecrets(from server: ProxyServer) -> (sanitized: ProxyServer, credentials: ServerCredentials?) {
        let credentials = ServerCredentials(
            password: normalizedNonEmpty(server.password),
            uuid: normalizedNonEmpty(server.uuid),
            obfsPassword: normalizedNonEmpty(server.obfsPassword),
            wgPrivateKey: normalizedNonEmpty(server.wgPrivateKey),
            wgPreSharedKey: normalizedNonEmpty(server.wgPreSharedKey)
        )

        var sanitized = server
        sanitized.password = nil
        sanitized.uuid = nil
        sanitized.obfsPassword = nil
        sanitized.wgPrivateKey = nil
        sanitized.wgPreSharedKey = nil

        return (sanitized, credentials.isEmpty ? nil : credentials)
    }

    private func hydrateSecrets(into server: ProxyServer) -> (hydrated: ProxyServer, hadInlineLegacySecrets: Bool) {
        let inlinePassword = normalizedNonEmpty(server.password)
        let inlineUUID = normalizedNonEmpty(server.uuid)
        let inlineObfsPassword = normalizedNonEmpty(server.obfsPassword)
        let inlineWGPrivateKey = normalizedNonEmpty(server.wgPrivateKey)
        let inlineWGPreSharedKey = normalizedNonEmpty(server.wgPreSharedKey)

        let hadInlineLegacySecrets = inlinePassword != nil
            || inlineUUID != nil
            || inlineObfsPassword != nil
            || inlineWGPrivateKey != nil
            || inlineWGPreSharedKey != nil

        var stored: ServerCredentials?
        if let raw = secretStore.readSecret(account: credentialAccount(for: server.id)),
           let data = raw.data(using: .utf8) {
            stored = try? JSONDecoder().decode(ServerCredentials.self, from: data)
        }

        var hydrated = server
        hydrated.password = inlinePassword ?? normalizedNonEmpty(stored?.password)
        hydrated.uuid = inlineUUID ?? normalizedNonEmpty(stored?.uuid)
        hydrated.obfsPassword = inlineObfsPassword ?? normalizedNonEmpty(stored?.obfsPassword)
        hydrated.wgPrivateKey = inlineWGPrivateKey ?? normalizedNonEmpty(stored?.wgPrivateKey)
        hydrated.wgPreSharedKey = inlineWGPreSharedKey ?? normalizedNonEmpty(stored?.wgPreSharedKey)

        return (hydrated, hadInlineLegacySecrets)
    }

    private func saveServerCredentials(_ proxies: [ProxyServer]) -> (sanitized: [ProxyServer], allWritesSucceeded: Bool) {
        let previousIDs = Set(defaults?.stringArray(forKey: Constants.storedServerCredIDsKey) ?? [])
        var trackedIDs = Set<String>()
        var sanitizedProxies: [ProxyServer] = []
        sanitizedProxies.reserveCapacity(proxies.count)
        var allWritesSucceeded = true

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        for server in proxies {
            let (sanitized, credentials) = stripSecrets(from: server)
            sanitizedProxies.append(sanitized)
            let account = credentialAccount(for: server.id)

            if let credentials {
                do {
                    let data = try encoder.encode(credentials)
                    if let jsonString = String(data: data, encoding: .utf8) {
                        let isUnchanged = cacheLock.withLock {
                            previousIDs.contains(server.id.uuidString) && lastWrittenServerCredentials[account] == jsonString
                        }
                        if isUnchanged {
                            trackedIDs.insert(server.id.uuidString)
                        } else if secretStore.writeSecret(jsonString, account: account) {
                            cacheLock.withLock {
                                lastWrittenServerCredentials[account] = jsonString
                            }
                            trackedIDs.insert(server.id.uuidString)
                        } else {
                            allWritesSucceeded = false
                            if previousIDs.contains(server.id.uuidString) {
                                trackedIDs.insert(server.id.uuidString)
                            }
                            RBLogger.config.error("Failed to write server credentials to Keychain")
                        }
                    } else {
                        allWritesSucceeded = false
                        if previousIDs.contains(server.id.uuidString) {
                            trackedIDs.insert(server.id.uuidString)
                        }
                    }
                } catch {
                    allWritesSucceeded = false
                    if previousIDs.contains(server.id.uuidString) {
                        trackedIDs.insert(server.id.uuidString)
                    }
                    RBLogger.config.error("Failed to encode server credentials: \(error.localizedDescription)")
                }
            } else {
                secretStore.deleteSecret(account: account)
                _ = cacheLock.withLock {
                    lastWrittenServerCredentials.removeValue(forKey: account)
                }
            }
        }

        for staleID in previousIDs where !trackedIDs.contains(staleID) {
            let staleAccount = Constants.serverCredentialAccountPrefix + staleID
            secretStore.deleteSecret(account: staleAccount)
            _ = cacheLock.withLock {
                lastWrittenServerCredentials.removeValue(forKey: staleAccount)
            }
        }

        defaults?.set(Array(trackedIDs).sorted(), forKey: Constants.storedServerCredIDsKey)
        return (sanitizedProxies, allWritesSucceeded)
    }

    // MARK: - Save

    public func saveServers(_ proxies: [ProxyServer]) {
        do {
            let (sanitized, _) = saveServerCredentials(proxies)
            let data = try JSONEncoder().encode(sanitized)
            AppGroupStorage.coordinateWrite(url: serversFileURL, data: data)
        } catch {
            RBLogger.config.error("Failed to save servers: \(error.localizedDescription)")
        }
    }

    public func saveSubscriptions(_ subscriptions: [ServerSubscription]) {
        do {
            let data = try JSONEncoder().encode(subscriptions)
            AppGroupStorage.coordinateWrite(url: subscriptionsFileURL, data: data)
        } catch {
            RBLogger.config.error("Failed to save subscriptions: \(error.localizedDescription)")
        }
    }

    public func saveSelectedServerId(_ selectedServerId: UUID?) {
        if let selectedServerId {
            defaults?.set(selectedServerId.uuidString, forKey: Constants.selectedServerIdKey)
        } else {
            defaults?.removeObject(forKey: Constants.selectedServerIdKey)
        }
    }

    public func saveSettings(_ settings: AppSettingsSnapshot) {
        guard let defaults else { return }
        defaults.set(settings.runningMode.rawValue, forKey: "running_mode")
        defaults.set(settings.autoRefreshLatency, forKey: "auto_refresh_latency")
        defaults.set(settings.autoRefreshInterval, forKey: "auto_refresh_interval")
        defaults.set(settings.udpForwarding, forKey: "udp_forwarding")
        defaults.set(settings.ipv6Support, forKey: "ipv6_support")
        defaults.set(settings.enableBackgroundRefresh, forKey: "enable_background_refresh")
        defaults.set(Int(settings.localProxyPort), forKey: "local_proxy_port")
        defaults.set(settings.allowLAN, forKey: "allow_lan")
        defaults.set(settings.upstreamDNS, forKey: "upstream_dns")
        defaults.set(settings.enableFakeIP, forKey: "enable_fake_ip")
        defaults.set(settings.enableBuiltinRuleSets, forKey: "enable_builtin_rule_sets")
        defaults.set(settings.ruleSetSource.rawValue, forKey: "rule_set_source")
        defaults.set(settings.enableOnDemand, forKey: "enable_on_demand")
        defaults.set(settings.onDemandMode.rawValue, forKey: "on_demand_mode")
        defaults.set(settings.onDemandExcludedSSIDs, forKey: "on_demand_excluded_ssids")
        defaults.set(settings.remoteDNSType, forKey: "remote_dns_type")
        defaults.set(settings.remoteDNSServer, forKey: "remote_dns_server")
        if let activeProfileId = settings.activeProfileId {
            defaults.set(activeProfileId.uuidString, forKey: "active_profile_id")
        } else {
            defaults.removeObject(forKey: "active_profile_id")
        }
        defaults.set(settings.regionPreset.rawValue, forKey: "region_preset")
        defaults.set(settings.blockAds, forKey: "block_ads")
        defaults.set(settings.bypassLAN, forKey: "bypass_lan")
        defaults.set(settings.resolveDestination, forKey: "resolve_destination")
        defaults.set(settings.warpEnabled, forKey: "warp_enabled")
        defaults.set(settings.warpChainMode.rawValue, forKey: "warp_chain_mode")
        // Security invariant: never persist WARP private key in plaintext UserDefaults plist.
        defaults.removeObject(forKey: Constants.warpPrivateKeyAccount)
        let trimmedWarpKey = settings.warpPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let warpKeyChanged = cacheLock.withLock {
            !hasCachedWarpKey || lastWrittenWarpKey != trimmedWarpKey
        }
        if warpKeyChanged {
            if trimmedWarpKey.isEmpty {
                secretStore.deleteSecret(account: Constants.warpPrivateKeyAccount)
                cacheLock.withLock {
                    lastWrittenWarpKey = ""
                    hasCachedWarpKey = true
                }
            } else if secretStore.writeSecret(trimmedWarpKey, account: Constants.warpPrivateKeyAccount) {
                cacheLock.withLock {
                    lastWrittenWarpKey = trimmedWarpKey
                    hasCachedWarpKey = true
                }
            }
        }
        defaults.set(settings.warpPeerPublicKey, forKey: "warp_peer_public_key")
        defaults.set(settings.warpEndpointHost, forKey: "warp_endpoint_host")
        defaults.set(Int(settings.warpEndpointPort), forKey: "warp_endpoint_port")
        defaults.set(settings.warpLocalAddress, forKey: "warp_local_address")
        defaults.set(settings.warpReserved, forKey: "warp_reserved")
        defaults.set(settings.globalTLSFragment, forKey: "global_tls_fragment")
        defaults.set(settings.globalTLSRecordFragment, forKey: "global_tls_record_fragment")
        defaults.set(settings.globalMuxEnabled, forKey: "global_mux_enabled")
        defaults.set(settings.globalMuxProtocol, forKey: "global_mux_protocol")
        defaults.set(settings.globalMuxPadding, forKey: "global_mux_padding")
        defaults.set(settings.dnsStrategy, forKey: "dns_strategy")
        defaults.set(settings.independentDNSCache, forKey: "independent_dns_cache")
        defaults.set(settings.tunStack, forKey: "tun_stack")
        defaults.set(settings.tunMTU, forKey: "tun_mtu")
        defaults.set(settings.strictRoute, forKey: "strict_route")
        defaults.set(settings.pinnedServerIds.map(\.uuidString), forKey: "pinned_server_ids")
        defaults.set(settings.proxyGridMode, forKey: "proxy_grid_mode")
        defaults.set(settings.autoPingAfterImport, forKey: "auto_ping_after_import")
        defaults.set(settings.enableLiveActivity, forKey: "enable_live_activity")
        defaults.set(settings.autoSelectOutbound, forKey: "auto_select_outbound")
        defaults.set(settings.autoCheckExitIP, forKey: "auto_check_exit_ip")
        defaults.set(CoreLogLevel.normalize(settings.coreLogLevel), forKey: "core_log_level")
        defaults.set(URLTestProbePreset.normalize(settings.urlTestURL), forKey: "url_test_url")
    }

    public func saveRules(_ rules: [Rule]) {
        do {
            let data = try JSONEncoder().encode(rules)
            AppGroupStorage.coordinateWrite(url: AppGroupStorage.rulesFileURL, data: data)
            RBLogger.config.info("Rules saved: \(rules.count) rules (\(data.count) bytes, local-only)")
        } catch {
            RBLogger.config.error("Failed to save rules: \(error.localizedDescription)")
        }
    }
}
