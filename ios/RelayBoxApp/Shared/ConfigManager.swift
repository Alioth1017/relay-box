import Foundation
import Combine
#if canImport(UIKit)
import UIKit
#endif

extension Notification.Name {
    static let configRulesDidChange = Notification.Name("configRulesDidChange")
    static let selectedServerConfigDidChange = Notification.Name("selectedServerConfigDidChange")
}

/// Equatable value snapshot of every Main-App setting that affects the compiled tunnel configuration.
/// Editing non-tunnel UI preferences or WARP credentials while WARP is disabled produces an identical fingerprint.
public struct TunnelReloadFingerprint: Equatable, Sendable {
    public var runningMode: RoutingMode
    public var udpForwarding: Bool
    public var ipv6Support: Bool
    public var upstreamDNS: String
    public var enableFakeIP: Bool
    public var enableBuiltinRuleSets: Bool
    public var ruleSetSource: RuleSetSource
    public var allowLAN: Bool
    public var localProxyPort: UInt16
    public var remoteDNSType: String
    public var remoteDNSServer: String
    public var regionPreset: RegionPreset
    public var blockAds: Bool
    public var bypassLAN: Bool
    public var resolveDestination: Bool
    public var warpEnabled: Bool
    public var activeWARP: WARPConfig?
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
    public var coreLogLevel: String
    public var urlTestURL: String
    public var compiledCandidatesHash: Int

    public init(
        runningMode: RoutingMode = .config,
        udpForwarding: Bool = false,
        ipv6Support: Bool = false,
        upstreamDNS: String = AppConfig.defaultDirectDNSServer,
        enableFakeIP: Bool = true,
        enableBuiltinRuleSets: Bool = true,
        ruleSetSource: RuleSetSource = .sagernet,
        allowLAN: Bool = true,
        localProxyPort: UInt16 = 7890,
        remoteDNSType: String = "https",
        remoteDNSServer: String = AppConfig.defaultRemoteDNSServer,
        regionPreset: RegionPreset = .cn,
        blockAds: Bool = true,
        bypassLAN: Bool = true,
        resolveDestination: Bool = false,
        warpEnabled: Bool = false,
        activeWARP: WARPConfig? = nil,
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
        coreLogLevel: String = "info",
        urlTestURL: String = URLTestProbePreset.gstatic.rawValue,
        compiledCandidatesHash: Int = 0
    ) {
        self.runningMode = runningMode
        self.udpForwarding = udpForwarding
        self.ipv6Support = ipv6Support
        self.upstreamDNS = upstreamDNS
        self.enableFakeIP = enableFakeIP
        self.enableBuiltinRuleSets = enableBuiltinRuleSets
        self.ruleSetSource = ruleSetSource
        self.allowLAN = allowLAN
        self.localProxyPort = localProxyPort
        self.remoteDNSType = remoteDNSType
        self.remoteDNSServer = remoteDNSServer
        self.regionPreset = regionPreset
        self.blockAds = blockAds
        self.bypassLAN = bypassLAN
        self.resolveDestination = resolveDestination
        self.warpEnabled = warpEnabled
        self.activeWARP = activeWARP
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
        self.coreLogLevel = coreLogLevel
        self.urlTestURL = urlTestURL
        self.compiledCandidatesHash = compiledCandidatesHash
    }
}

/// Main-App configuration facade delegating persistence, sync, subscriptions,
/// latency testing, URI parsing, and rule matching to focused services.
/// Not compiled into the PacketTunnel extension target.
public class ConfigManager: NSObject, ObservableObject, @unchecked Sendable {
    public static let shared = ConfigManager()

    public typealias RunningMode = RoutingMode

    public struct ProfileImportSummary: Equatable {
        public let format: ProfileImportFormat
        public let addedServersCount: Int
        public let importedRulesCount: Int
    }

    public enum SubscriptionError: Error, LocalizedError {
        case invalidURL
        case networkError(Error)
        case emptyData
        case decodingFailed
        case noValidServers

        public var errorDescription: String? {
            switch self {
            case .invalidURL: return L("sub_err_invalid_url")
            case .networkError(let error): return String(format: L("sub_err_network_format"), error.localizedDescription)
            case .emptyData: return L("sub_err_empty_data")
            case .decodingFailed: return L("sub_err_decoding_failed")
            case .noValidServers: return L("sub_err_no_valid_servers")
            }
        }
    }

    struct PersistScope: OptionSet, Sendable {
        let rawValue: Int
        static let servers = PersistScope(rawValue: 1 << 0)
        static let subscriptions = PersistScope(rawValue: 1 << 1)
        static let selectedServer = PersistScope(rawValue: 1 << 2)
        static let settings = PersistScope(rawValue: 1 << 3)
        static let all: PersistScope = [.servers, .subscriptions, .selectedServer, .settings]
    }

    let repository = ProfileRepository()
    let subscriptionService = SubscriptionService()
    let latencyService = LatencyService()
    private let persistQueue = DispatchQueue(label: "io.github.alioth1017.relaybox.ios.config.persist", qos: .utility)
    private var isLoading = false
    var suppressRuleSetSourceMigration = false
    private var persistWorkItem: DispatchWorkItem?
    private var pendingPersistScope: PersistScope = []
    private var lastNotifiedTunnelFingerprint: TunnelReloadFingerprint?
    @Published public internal(set) var refreshingSubscriptionIDs: Set<UUID> = []
    @Published public internal(set) var isTestingLatencies: Bool = false
    @Published public internal(set) var testingServerIDs: Set<UUID> = []
    @Published public var pendingProxySubscriptionId: UUID? = nil
    @Published public var pendingOpenAddProfile: Bool = false

    /// Unified stream emitting only when a tunnel-affecting setting fingerprint actually changes.
    public let tunnelSettingsDidChange = PassthroughSubject<TunnelReloadFingerprint, Never>()

    /// Optional hook wired by RuntimeCoordinator to execute end-to-end URLTest over CommandClient when VPN is active.
    public var vpnURLTestProvider: ((@escaping @Sendable (Bool) -> Void) -> Void)?

    @Published public var rules: [Rule] = []
    @Published public var customRuleSets: [CustomRuleSet] = []
    @Published public var proxies: [ProxyServer] = []
    @Published public var subscriptions: [ServerSubscription] = []
    @Published public var selectedServerId: UUID?
    @Published public var runningMode: RunningMode = .config {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var serverLatencies: [UUID: Int] = [:] // -1: Error, -2: Timeout

    @Published public var autoRefreshLatency: Bool = false {
        didSet {
            updateLatencyTimer()
            if !isLoading { schedulePersist(scope: .settings) }
        }
    }

    @Published public var autoRefreshInterval: Int = 600 {
        didSet {
            updateLatencyTimer()
            if !isLoading { schedulePersist(scope: .settings) }
        }
    }

    @Published public var udpForwarding: Bool = true {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var ipv6Support: Bool = false {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var enableBackgroundRefresh: Bool = false {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var localProxyPort: UInt16 = 7890 {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var allowLAN: Bool = false {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var upstreamDNS: String = AppConfig.defaultDirectDNSServer {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var enableFakeIP: Bool = true {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var enableBuiltinRuleSets: Bool = true {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var ruleSetSource: RuleSetSource = .sagernet {
        didSet {
            guard !isLoading else { return }
            if oldValue != ruleSetSource && !suppressRuleSetSourceMigration {
                migrateManagedCustomRuleSets(to: ruleSetSource)
            }
            schedulePersist(scope: .settings)
        }
    }

    @Published public var enableOnDemand: Bool = false {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var onDemandMode: OnDemandMode = .always {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var onDemandExcludedSSIDs: [String] = [] {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var remoteDNSType: String = "https" {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var remoteDNSServer: String = AppConfig.defaultRemoteDNSServer {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    @Published public var activeProfileId: UUID? = nil {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }

    // Hiddify-aligned configuration options
    @Published public var regionPreset: RegionPreset = .cn {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var blockAds: Bool = true {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var bypassLAN: Bool = true {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var resolveDestination: Bool = false {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var warpEnabled: Bool = false {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var warpChainMode: WARPChainMode = .proxyOverWarp {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var warpPrivateKey: String = "" {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var warpPeerPublicKey: String = "" {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var warpEndpointHost: String = "engage.cloudflareclient.com" {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var warpEndpointPort: UInt16 = 2408 {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var warpLocalAddress: String = "172.16.0.2/32" {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var warpReserved: String = "" {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var globalTLSFragment: Bool = false {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var globalTLSRecordFragment: Bool = false {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var globalMuxEnabled: Bool = false {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var globalMuxProtocol: String = "h2mux" {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var globalMuxPadding: Bool = true {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var dnsStrategy: String = "" {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var independentDNSCache: Bool = true {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var tunStack: String = "gvisor" {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var tunMTU: Int = 1500 {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var strictRoute: Bool = true {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var pinnedServerIds: Set<UUID> = [] {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var proxyGridMode: Bool = true {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var autoPingAfterImport: Bool = true {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var enableLiveActivity: Bool = true {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var autoSelectOutbound: Bool = false {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var autoCheckExitIP: Bool = true {
        didSet { if !isLoading { schedulePersist(scope: .settings) } }
    }
    @Published public var coreLogLevel: String = "info" {
        didSet {
            let normalized = CoreLogLevel.normalize(coreLogLevel)
            if coreLogLevel != normalized {
                coreLogLevel = normalized
                return
            }
            if !isLoading { schedulePersist(scope: .settings) }
        }
    }
    @Published public var urlTestURL: String = URLTestProbePreset.gstatic.rawValue {
        didSet {
            let normalized = URLTestProbePreset.normalize(urlTestURL)
            if urlTestURL != normalized {
                urlTestURL = normalized
                return
            }
            if !isLoading { schedulePersist(scope: .settings) }
        }
    }

    var isRefreshingDueSubscriptions = false

    public override init() {
        super.init()
        repository.migrateLegacyDocumentsIfNeeded()
        reloadFromRepository()
    }

    private func reloadFromRepository() {
        isLoading = true
        defer { isLoading = false }

        proxies = repository.loadServers()
        subscriptions = repository.loadSubscriptions()
        selectedServerId = repository.loadSelectedServerId(validServers: proxies)

        let settings = repository.loadSettings()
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
        ruleSetSource = settings.ruleSetSource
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
        tunMTU = settings.tunMTU
        strictRoute = settings.strictRoute
        pinnedServerIds = Set(settings.pinnedServerIds)
        proxyGridMode = settings.proxyGridMode
        autoPingAfterImport = settings.autoPingAfterImport
        enableLiveActivity = settings.enableLiveActivity
        autoSelectOutbound = settings.autoSelectOutbound
        autoCheckExitIP = settings.autoCheckExitIP
        coreLogLevel = CoreLogLevel.normalize(settings.coreLogLevel)
        urlTestURL = URLTestProbePreset.normalize(settings.urlTestURL)

        rules = repository.loadRules()
        customRuleSets = repository.loadCustomRuleSets()
        updateLatencyTimer()

        if selectedServerId == nil && proxies.count == 1 {
            selectedServerId = proxies.first?.id
            DispatchQueue.main.async { [weak self] in
                self?.schedulePersist()
            }
        }

        lastNotifiedTunnelFingerprint = tunnelReloadFingerprint
    }

    private func currentSettingsSnapshot() -> AppSettingsSnapshot {
        AppSettingsSnapshot(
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
    }

    private struct PersistPayload: Sendable {
        let scope: PersistScope
        let proxies: [ProxyServer]
        let subscriptions: [ServerSubscription]
        let selectedServerId: UUID?
        let settings: AppSettingsSnapshot
    }

    private func capturePersistPayload(scope: PersistScope) -> PersistPayload {
        PersistPayload(
            scope: scope,
            proxies: proxies,
            subscriptions: subscriptions,
            selectedServerId: selectedServerId,
            settings: currentSettingsSnapshot()
        )
    }

    private func writePersistPayload(_ payload: PersistPayload) {
        if payload.scope.contains(.servers) {
            repository.saveServers(payload.proxies)
        }
        if payload.scope.contains(.subscriptions) {
            repository.saveSubscriptions(payload.subscriptions)
        }
        if payload.scope.contains(.selectedServer) {
            repository.saveSelectedServerId(payload.selectedServerId)
        }
        if payload.scope.contains(.settings) {
            repository.saveSettings(payload.settings)
        }
    }

    func schedulePersist(scope: PersistScope = .all) {
        persistWorkItem?.cancel()
        pendingPersistScope.formUnion(scope)
        let fingerprint = tunnelReloadFingerprint
        if fingerprint != lastNotifiedTunnelFingerprint {
            lastNotifiedTunnelFingerprint = fingerprint
            tunnelSettingsDidChange.send(fingerprint)
        }
        let item = DispatchWorkItem { [weak self] in
            guard let self, !self.isLoading else { return }
            let scopeToSave = self.pendingPersistScope
            self.pendingPersistScope = []
            self.persistWorkItem = nil
            guard !scopeToSave.isEmpty else { return }
            let payload = self.capturePersistPayload(scope: scopeToSave)
            #if canImport(UIKit)
            var bgTask: UIBackgroundTaskIdentifier = .invalid
            bgTask = UIApplication.shared.beginBackgroundTask(withName: "RelayBoxPersist") {
                if bgTask != .invalid {
                    UIApplication.shared.endBackgroundTask(bgTask)
                    bgTask = .invalid
                }
            }
            #endif
            self.persistQueue.async { [weak self] in
                self?.writePersistPayload(payload)
                #if canImport(UIKit)
                DispatchQueue.main.async {
                    if bgTask != .invalid {
                        UIApplication.shared.endBackgroundTask(bgTask)
                        bgTask = .invalid
                    }
                }
                #endif
            }
        }
        persistWorkItem = item
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5, execute: item)
    }

    public func flushPendingPersistence() {
        guard let pending = persistWorkItem else {
            persistQueue.sync {}
            return
        }
        pending.cancel()
        persistWorkItem = nil
        let scopeToSave = pendingPersistScope
        pendingPersistScope = []
        guard !isLoading, !scopeToSave.isEmpty else {
            persistQueue.sync {}
            return
        }
        let payload = capturePersistPayload(scope: scopeToSave)
        persistQueue.sync {
            writePersistPayload(payload)
        }
    }

    public var tunnelReloadFingerprint: TunnelReloadFingerprint {
        TunnelReloadFingerprint(
            runningMode: runningMode,
            udpForwarding: udpForwarding,
            ipv6Support: ipv6Support,
            upstreamDNS: upstreamDNS,
            enableFakeIP: enableFakeIP,
            enableBuiltinRuleSets: enableBuiltinRuleSets,
            ruleSetSource: ruleSetSource,
            allowLAN: allowLAN,
            localProxyPort: localProxyPort,
            remoteDNSType: remoteDNSType,
            remoteDNSServer: remoteDNSServer,
            regionPreset: regionPreset,
            blockAds: blockAds,
            bypassLAN: bypassLAN,
            resolveDestination: resolveDestination,
            warpEnabled: warpEnabled,
            activeWARP: warpEnabled ? activeWARPConfig : nil,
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
            coreLogLevel: CoreLogLevel.normalize(coreLogLevel),
            urlTestURL: URLTestProbePreset.normalize(urlTestURL),
            compiledCandidatesHash: Self.computeCompiledCandidatesHash(
                proxies: proxies,
                selectedServerId: selectedServerId,
                activeProfileId: activeProfileId,
                pinnedServerIds: pinnedServerIds,
                autoSelectOutbound: autoSelectOutbound
            )
        )
    }

    static func orderedCandidateServers(
        proxies: [ProxyServer],
        selectedServer: ProxyServer?,
        activeProfileId: UUID?,
        pinnedServerIds: Set<UUID>,
        serverLatencies: [UUID: Int] = [:]
    ) -> [ProxyServer] {
        var result: [ProxyServer] = []
        var seen = Set<UUID>()
        func appendIfNeeded(_ server: ProxyServer?) {
            guard let server, seen.insert(server.id).inserted else { return }
            result.append(server)
        }
        func sortedByLatency(_ servers: [ProxyServer]) -> [ProxyServer] {
            servers.enumerated().sorted { lhs, rhs in
                func rank(_ server: ProxyServer) -> (Int, Int) {
                    guard let ms = serverLatencies[server.id] else {
                        return (1, Int.max)
                    }
                    if ms > 0 {
                        return (0, ms)
                    }
                    return (2, Int.max)
                }
                let lr = rank(lhs.element)
                let rr = rank(rhs.element)
                if lr.0 != rr.0 { return lr.0 < rr.0 }
                if lr.1 != rr.1 { return lr.1 < rr.1 }
                return lhs.offset < rhs.offset
            }.map(\.element)
        }
        if let selectedServer {
            appendIfNeeded(selectedServer)
            if let detourID = selectedServer.detourServerId {
                appendIfNeeded(proxies.first(where: { $0.id == detourID }))
            }
        }
        if let activeProfileId {
            let active = proxies.filter { $0.subscriptionId == activeProfileId }
            active.filter { pinnedServerIds.contains($0.id) }.forEach(appendIfNeeded)
            sortedByLatency(active.filter { !pinnedServerIds.contains($0.id) }).forEach(appendIfNeeded)
        }
        proxies.filter { pinnedServerIds.contains($0.id) }.forEach(appendIfNeeded)
        sortedByLatency(proxies.filter { !pinnedServerIds.contains($0.id) }).forEach(appendIfNeeded)
        return result
    }

    static func computeCompiledCandidatesHash(
        proxies: [ProxyServer],
        selectedServerId: UUID?,
        activeProfileId: UUID?,
        pinnedServerIds: Set<UUID>,
        autoSelectOutbound: Bool = false
    ) -> Int {
        let selected = selectedServerId.flatMap { id in proxies.first(where: { $0.id == id }) } ?? proxies.first
        let ordered = orderedCandidateServers(
            proxies: proxies,
            selectedServer: selected,
            activeProfileId: activeProfileId,
            pinnedServerIds: pinnedServerIds
        ).prefix(SingBoxCompileOptions().maxCompiledOutbounds)
        var hasher = Hasher()
        hasher.combine(autoSelectOutbound ? activeProfileId : nil)
        for server in ordered {
            hasher.combine(server.id)
            hasher.combine(server.type)
            hasher.combine(server.host)
            hasher.combine(server.port)
            hasher.combine(server.password)
            hasher.combine(server.uuid)
            hasher.combine(server.method)
            hasher.combine(server.serverName)
            hasher.combine(server.transportType)
            hasher.combine(server.transportPath)
            hasher.combine(server.realityPublicKey)
            hasher.combine(server.realityShortId)
            hasher.combine(server.detourServerId)
            hasher.combine(server.serverPorts)
            hasher.combine(server.hopInterval)
        }
        return hasher.finalize()
    }

    public var activeWARPConfig: WARPConfig {
        let addresses = warpLocalAddress
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let reservedParts = warpReserved
            .split(separator: ",")
            .compactMap { Int($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
            .filter { (0...255).contains($0) }
        return WARPConfig(
            enabled: warpEnabled,
            mode: warpChainMode,
            privateKey: warpPrivateKey,
            peerPublicKey: warpPeerPublicKey,
            endpointHost: warpEndpointHost,
            endpointPort: warpEndpointPort,
            localAddresses: addresses,
            reserved: reservedParts.count == 3 ? reservedParts : nil
        )
    }
}
