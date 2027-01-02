import Foundation

public struct TunnelConfigurationSnapshot: Codable {
    public static let currentSchemaVersion = 2

    public let schemaVersion: Int
    public let snapshotID: UUID
    public let generatedAt: Date
    public let selectedServer: SelectedServerSnapshot
    public let runtime: RuntimeSnapshot
    public let rules: [Rule]
    public let customRuleSets: [CustomRuleSet]
    public let singBoxConfigFileName: String?

    enum CodingKeys: String, CodingKey {
        case schemaVersion, snapshotID, generatedAt, selectedServer, runtime, rules, customRuleSets, singBoxConfigFileName
    }

    public init(
        schemaVersion: Int = TunnelConfigurationSnapshot.currentSchemaVersion,
        snapshotID: UUID = UUID(),
        generatedAt: Date = Date(),
        selectedServer: SelectedServerSnapshot,
        runtime: RuntimeSnapshot,
        rules: [Rule] = [],
        customRuleSets: [CustomRuleSet] = [],
        singBoxConfigFileName: String? = nil
    ) {
        self.schemaVersion = schemaVersion
        self.snapshotID = snapshotID
        self.generatedAt = generatedAt
        self.selectedServer = selectedServer
        self.runtime = runtime
        self.rules = rules
        self.customRuleSets = customRuleSets
        self.singBoxConfigFileName = singBoxConfigFileName
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try container.decode(Int.self, forKey: .schemaVersion)
        snapshotID = try container.decode(UUID.self, forKey: .snapshotID)
        generatedAt = try container.decode(Date.self, forKey: .generatedAt)
        selectedServer = try container.decode(SelectedServerSnapshot.self, forKey: .selectedServer)
        runtime = try container.decode(RuntimeSnapshot.self, forKey: .runtime)
        rules = try container.decodeIfPresent([Rule].self, forKey: .rules) ?? []
        customRuleSets = try container.decodeIfPresent([CustomRuleSet].self, forKey: .customRuleSets) ?? []
        singBoxConfigFileName = try container.decodeIfPresent(String.self, forKey: .singBoxConfigFileName)
    }

    public struct SelectedServerSnapshot: Codable {
        public let id: UUID
        public let name: String
        public let type: String
        public let host: String
        public let port: UInt16
        public let password: String?
        public let userName: String?
        public let method: String?
        public let uuid: String?
        public let flow: String?
        public let security: String?
        public let alterId: Int?
        public let obfsType: String?
        public let obfsPassword: String?
        public let upMbps: Int?
        public let downMbps: Int?
        public let plugin: String?
        public let pluginOpts: String?
        public let enableTLS: Bool
        public let allowInsecure: Bool
        public let serverName: String?
        public let alpn: [String]?
        public let tlsFingerprint: String?
        public let realityPublicKey: String?
        public let realityShortId: String?
        public let transportType: String?
        public let transportPath: String?
        public let transportHost: String?
        public let grpcServiceName: String?
        public let wgPrivateKey: String?
        public let wgPeerPublicKey: String?
        public let wgPreSharedKey: String?
        public let wgLocalAddress: [String]?
        public let wgReserved: [Int]?
        public let wgMTU: Int?
        public let tlsFragment: Bool
        public let tlsRecordFragment: Bool
        public let enableMultiplex: Bool
        public let multiplexProtocol: String?
        public let multiplexPadding: Bool
        public let detourServerId: UUID?
        public let serverPorts: [String]?
        public let hopInterval: String?
        public let anytlsIdleSessionCheckInterval: String?
        public let anytlsIdleSessionTimeout: String?
        public let anytlsMinIdleSession: Int?

        public init(server: ProxyServer) {
            self.id = server.id
            self.name = server.name
            self.type = server.type.rawValue
            self.host = server.host
            self.port = server.port
            self.password = server.password
            self.userName = server.userName
            self.method = server.method
            self.uuid = server.uuid
            self.flow = server.flow
            self.security = server.security
            self.alterId = server.alterId
            self.obfsType = server.obfsType
            self.obfsPassword = server.obfsPassword
            self.upMbps = server.upMbps
            self.downMbps = server.downMbps
            self.plugin = server.plugin
            self.pluginOpts = server.pluginOpts
            self.enableTLS = server.enableTLS
            self.allowInsecure = server.allowInsecure
            self.serverName = server.serverName
            self.alpn = server.alpn
            self.tlsFingerprint = server.tlsFingerprint
            self.realityPublicKey = server.realityPublicKey
            self.realityShortId = server.realityShortId
            self.transportType = server.transportType
            self.transportPath = server.transportPath
            self.transportHost = server.transportHost
            self.grpcServiceName = server.grpcServiceName
            self.wgPrivateKey = server.wgPrivateKey
            self.wgPeerPublicKey = server.wgPeerPublicKey
            self.wgPreSharedKey = server.wgPreSharedKey
            self.wgLocalAddress = server.wgLocalAddress
            self.wgReserved = server.wgReserved
            self.wgMTU = server.wgMTU
            self.tlsFragment = server.tlsFragment
            self.tlsRecordFragment = server.tlsRecordFragment
            self.enableMultiplex = server.enableMultiplex
            self.multiplexProtocol = server.multiplexProtocol
            self.multiplexPadding = server.multiplexPadding
            self.detourServerId = server.detourServerId
            self.serverPorts = server.serverPorts
            self.hopInterval = server.hopInterval
            self.anytlsIdleSessionCheckInterval = server.anytlsIdleSessionCheckInterval
            self.anytlsIdleSessionTimeout = server.anytlsIdleSessionTimeout
            self.anytlsMinIdleSession = server.anytlsMinIdleSession
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            id = try container.decode(UUID.self, forKey: .id)
            name = try container.decode(String.self, forKey: .name)
            type = try container.decode(String.self, forKey: .type)
            host = try container.decode(String.self, forKey: .host)
            port = try container.decode(UInt16.self, forKey: .port)
            password = try container.decodeIfPresent(String.self, forKey: .password)
            userName = try container.decodeIfPresent(String.self, forKey: .userName)
            method = try container.decodeIfPresent(String.self, forKey: .method)
            uuid = try container.decodeIfPresent(String.self, forKey: .uuid)
            flow = try container.decodeIfPresent(String.self, forKey: .flow)
            security = try container.decodeIfPresent(String.self, forKey: .security)
            alterId = try container.decodeIfPresent(Int.self, forKey: .alterId)
            obfsType = try container.decodeIfPresent(String.self, forKey: .obfsType)
            obfsPassword = try container.decodeIfPresent(String.self, forKey: .obfsPassword)
            upMbps = try container.decodeIfPresent(Int.self, forKey: .upMbps)
            downMbps = try container.decodeIfPresent(Int.self, forKey: .downMbps)
            plugin = try container.decodeIfPresent(String.self, forKey: .plugin)
            pluginOpts = try container.decodeIfPresent(String.self, forKey: .pluginOpts)
            enableTLS = try container.decodeIfPresent(Bool.self, forKey: .enableTLS) ?? false
            allowInsecure = try container.decodeIfPresent(Bool.self, forKey: .allowInsecure) ?? false
            serverName = try container.decodeIfPresent(String.self, forKey: .serverName)
            alpn = try container.decodeIfPresent([String].self, forKey: .alpn)
            tlsFingerprint = try container.decodeIfPresent(String.self, forKey: .tlsFingerprint)
            realityPublicKey = try container.decodeIfPresent(String.self, forKey: .realityPublicKey)
            realityShortId = try container.decodeIfPresent(String.self, forKey: .realityShortId)
            transportType = try container.decodeIfPresent(String.self, forKey: .transportType)
            transportPath = try container.decodeIfPresent(String.self, forKey: .transportPath)
            transportHost = try container.decodeIfPresent(String.self, forKey: .transportHost)
            grpcServiceName = try container.decodeIfPresent(String.self, forKey: .grpcServiceName)
            wgPrivateKey = try container.decodeIfPresent(String.self, forKey: .wgPrivateKey)
            wgPeerPublicKey = try container.decodeIfPresent(String.self, forKey: .wgPeerPublicKey)
            wgPreSharedKey = try container.decodeIfPresent(String.self, forKey: .wgPreSharedKey)
            wgLocalAddress = try container.decodeIfPresent([String].self, forKey: .wgLocalAddress)
            wgReserved = try container.decodeIfPresent([Int].self, forKey: .wgReserved)
            wgMTU = try container.decodeIfPresent(Int.self, forKey: .wgMTU)
            tlsFragment = try container.decodeIfPresent(Bool.self, forKey: .tlsFragment) ?? false
            tlsRecordFragment = try container.decodeIfPresent(Bool.self, forKey: .tlsRecordFragment) ?? false
            enableMultiplex = try container.decodeIfPresent(Bool.self, forKey: .enableMultiplex) ?? false
            multiplexProtocol = try container.decodeIfPresent(String.self, forKey: .multiplexProtocol)
            multiplexPadding = try container.decodeIfPresent(Bool.self, forKey: .multiplexPadding) ?? false
            detourServerId = try container.decodeIfPresent(UUID.self, forKey: .detourServerId)
            serverPorts = try container.decodeIfPresent([String].self, forKey: .serverPorts)
            hopInterval = try container.decodeIfPresent(String.self, forKey: .hopInterval)
            anytlsIdleSessionCheckInterval = try container.decodeIfPresent(String.self, forKey: .anytlsIdleSessionCheckInterval)
            anytlsIdleSessionTimeout = try container.decodeIfPresent(String.self, forKey: .anytlsIdleSessionTimeout)
            anytlsMinIdleSession = try container.decodeIfPresent(Int.self, forKey: .anytlsMinIdleSession)
        }

        public func toProxyServer() -> ProxyServer {
            var server = ProxyServer(
                id: id,
                name: name,
                type: ProxyType(rawValue: type) ?? .shadowsocks,
                host: host,
                port: port
            )
            server.password = password
            server.userName = userName
            server.method = method
            server.uuid = uuid
            server.flow = flow
            server.security = security
            server.alterId = alterId
            server.obfsType = obfsType
            server.obfsPassword = obfsPassword
            server.upMbps = upMbps
            server.downMbps = downMbps
            server.plugin = plugin
            server.pluginOpts = pluginOpts
            server.enableTLS = enableTLS
            server.allowInsecure = allowInsecure
            server.serverName = serverName
            server.alpn = alpn
            server.tlsFingerprint = tlsFingerprint
            server.realityPublicKey = realityPublicKey
            server.realityShortId = realityShortId
            server.transportType = transportType
            server.transportPath = transportPath
            server.transportHost = transportHost
            server.grpcServiceName = grpcServiceName
            server.wgPrivateKey = wgPrivateKey
            server.wgPeerPublicKey = wgPeerPublicKey
            server.wgPreSharedKey = wgPreSharedKey
            server.wgLocalAddress = wgLocalAddress
            server.wgReserved = wgReserved
            server.wgMTU = wgMTU
            server.tlsFragment = tlsFragment
            server.tlsRecordFragment = tlsRecordFragment
            server.enableMultiplex = enableMultiplex
            server.multiplexProtocol = multiplexProtocol
            server.multiplexPadding = multiplexPadding
            server.detourServerId = detourServerId
            server.serverPorts = serverPorts
            server.hopInterval = hopInterval
            server.anytlsIdleSessionCheckInterval = anytlsIdleSessionCheckInterval
            server.anytlsIdleSessionTimeout = anytlsIdleSessionTimeout
            server.anytlsMinIdleSession = anytlsMinIdleSession
            return server
        }
    }

    public struct RuntimeSnapshot: Codable {
        public let runningMode: String
        public let udpForwarding: Bool
        public let ipv6Support: Bool
        public let upstreamDNS: String?
        public let remoteDNSType: String?
        public let remoteDNSServer: String?
        public let enableFakeIP: Bool?
        public let enableBuiltinRuleSets: Bool?
        public let ruleSetSource: String?
        public let allowLAN: Bool?
        public let localProxyPort: UInt16?
        // Hiddify-aligned options (backward compatible optional fields)
        public let regionPreset: String?
        public let blockAds: Bool?
        public let bypassLAN: Bool?
        public let resolveDestination: Bool?
        public let tunStack: String?
        public let tunMTU: Int?
        public let strictRoute: Bool?
        public let dnsStrategy: String?
        public let independentDNSCache: Bool?
        public let globalTLSFragment: Bool?
        public let globalTLSRecordFragment: Bool?
        public let globalMuxEnabled: Bool?
        public let globalMuxProtocol: String?
        public let globalMuxPadding: Bool?
        public let warp: WARPConfig?
        public let autoSelectOutbound: Bool?
        public let autoScopeSubscriptionId: UUID?
        public let coreLogLevel: String?
        public let urlTestURL: String?

        public init(
            runningMode: String,
            udpForwarding: Bool,
            ipv6Support: Bool,
            upstreamDNS: String? = nil,
            remoteDNSType: String? = nil,
            remoteDNSServer: String? = nil,
            enableFakeIP: Bool? = nil,
            enableBuiltinRuleSets: Bool? = nil,
            ruleSetSource: String? = nil,
            allowLAN: Bool? = nil,
            localProxyPort: UInt16? = nil,
            regionPreset: String? = nil,
            blockAds: Bool? = nil,
            bypassLAN: Bool? = nil,
            resolveDestination: Bool? = nil,
            tunStack: String? = nil,
            tunMTU: Int? = nil,
            strictRoute: Bool? = nil,
            dnsStrategy: String? = nil,
            independentDNSCache: Bool? = nil,
            globalTLSFragment: Bool? = nil,
            globalTLSRecordFragment: Bool? = nil,
            globalMuxEnabled: Bool? = nil,
            globalMuxProtocol: String? = nil,
            globalMuxPadding: Bool? = nil,
            warp: WARPConfig? = nil,
            autoSelectOutbound: Bool? = nil,
            autoScopeSubscriptionId: UUID? = nil,
            coreLogLevel: String? = nil,
            urlTestURL: String? = nil
        ) {
            self.runningMode = runningMode
            self.udpForwarding = udpForwarding
            self.ipv6Support = ipv6Support
            self.upstreamDNS = upstreamDNS
            self.remoteDNSType = remoteDNSType
            self.remoteDNSServer = remoteDNSServer
            self.enableFakeIP = enableFakeIP
            self.enableBuiltinRuleSets = enableBuiltinRuleSets
            self.ruleSetSource = ruleSetSource
            self.allowLAN = allowLAN
            self.localProxyPort = localProxyPort
            self.regionPreset = regionPreset
            self.blockAds = blockAds
            self.bypassLAN = bypassLAN
            self.resolveDestination = resolveDestination
            self.tunStack = tunStack
            self.tunMTU = tunMTU
            self.strictRoute = strictRoute
            self.dnsStrategy = dnsStrategy
            self.independentDNSCache = independentDNSCache
            self.globalTLSFragment = globalTLSFragment
            self.globalTLSRecordFragment = globalTLSRecordFragment
            self.globalMuxEnabled = globalMuxEnabled
            self.globalMuxProtocol = globalMuxProtocol
            self.globalMuxPadding = globalMuxPadding
            self.warp = warp
            self.autoSelectOutbound = autoSelectOutbound
            self.autoScopeSubscriptionId = autoScopeSubscriptionId
            self.coreLogLevel = coreLogLevel
            self.urlTestURL = urlTestURL
        }
    }
}

public struct TunnelSnapshotInput {
    public let selectedServer: ProxyServer
    public let candidateServers: [ProxyServer]
    public let runningMode: RoutingMode
    public let rules: [Rule]
    public let customRuleSets: [CustomRuleSet]
    public let udpForwarding: Bool
    public let ipv6Support: Bool
    public let upstreamDNS: String
    public let remoteDNSType: String
    public let remoteDNSServer: String
    public let enableFakeIP: Bool
    public let enableBuiltinRuleSets: Bool
    public let ruleSetSource: RuleSetSource
    public let localGeoAssetsDir: String?
    public let allowLAN: Bool
    public let localProxyPort: UInt16
    public let regionPreset: RegionPreset
    public let blockAds: Bool
    public let bypassLAN: Bool
    public let resolveDestination: Bool
    public let tunStack: String
    public let tunMTU: Int
    public let strictRoute: Bool
    public let dnsStrategy: String
    public let independentDNSCache: Bool
    public let globalTLSFragment: Bool
    public let globalTLSRecordFragment: Bool
    public let globalMuxEnabled: Bool
    public let globalMuxProtocol: String
    public let globalMuxPadding: Bool
    public let warp: WARPConfig?
    public let autoSelectOutbound: Bool
    public let autoScopeSubscriptionId: UUID?
    public let coreLogLevel: String
    public let urlTestURL: String

    public init(
        selectedServer: ProxyServer,
        candidateServers: [ProxyServer]? = nil,
        runningMode: RoutingMode,
        rules: [Rule],
        customRuleSets: [CustomRuleSet] = [],
        udpForwarding: Bool,
        ipv6Support: Bool,
        upstreamDNS: String = AppConfig.defaultDirectDNSServer,
        remoteDNSType: String = "https",
        remoteDNSServer: String = AppConfig.defaultRemoteDNSServer,
        enableFakeIP: Bool = true,
        enableBuiltinRuleSets: Bool = true,
        ruleSetSource: RuleSetSource = .sagernet,
        localGeoAssetsDir: String? = nil,
        allowLAN: Bool = false,
        localProxyPort: UInt16 = 7890,
        regionPreset: RegionPreset = .cn,
        blockAds: Bool = true,
        bypassLAN: Bool = true,
        resolveDestination: Bool = false,
        tunStack: String = "gvisor",
        tunMTU: Int = AppConfig.vpnMtu,
        strictRoute: Bool = true,
        dnsStrategy: String = "",
        independentDNSCache: Bool = true,
        globalTLSFragment: Bool = false,
        globalTLSRecordFragment: Bool = false,
        globalMuxEnabled: Bool = false,
        globalMuxProtocol: String = "h2mux",
        globalMuxPadding: Bool = true,
        warp: WARPConfig? = nil,
        autoSelectOutbound: Bool = false,
        autoScopeSubscriptionId: UUID? = nil,
        coreLogLevel: String = "info",
        urlTestURL: String = URLTestProbePreset.gstatic.rawValue
    ) {
        self.selectedServer = selectedServer
        self.candidateServers = candidateServers ?? [selectedServer]
        self.runningMode = runningMode
        self.rules = rules
        self.customRuleSets = customRuleSets
        self.udpForwarding = udpForwarding
        self.ipv6Support = ipv6Support
        self.upstreamDNS = upstreamDNS
        self.remoteDNSType = remoteDNSType
        self.remoteDNSServer = remoteDNSServer
        self.enableFakeIP = enableFakeIP
        self.enableBuiltinRuleSets = enableBuiltinRuleSets
        self.ruleSetSource = ruleSetSource
        self.localGeoAssetsDir = localGeoAssetsDir
        self.allowLAN = allowLAN
        self.localProxyPort = localProxyPort
        self.regionPreset = regionPreset
        self.blockAds = blockAds
        self.bypassLAN = bypassLAN
        self.resolveDestination = resolveDestination
        self.tunStack = tunStack
        self.tunMTU = tunMTU
        self.strictRoute = strictRoute
        self.dnsStrategy = dnsStrategy
        self.independentDNSCache = independentDNSCache
        self.globalTLSFragment = globalTLSFragment
        self.globalTLSRecordFragment = globalTLSRecordFragment
        self.globalMuxEnabled = globalMuxEnabled
        self.globalMuxProtocol = globalMuxProtocol
        self.globalMuxPadding = globalMuxPadding
        self.warp = warp
        self.autoSelectOutbound = autoSelectOutbound
        self.autoScopeSubscriptionId = autoScopeSubscriptionId
        self.coreLogLevel = CoreLogLevel.normalize(coreLogLevel)
        self.urlTestURL = URLTestProbePreset.normalize(urlTestURL)
    }
}

public enum TunnelSnapshotStore {
    public static var fileURL: URL {
        AppGroupStorage.snapshotFileURL
    }

    public static var singBoxFileURL: URL {
        AppGroupStorage.singBoxConfigFileURL
    }

    public static func save(_ snapshot: TunnelConfigurationSnapshot) throws {
        let data = try JSONEncoder().encode(snapshot)
        try AppGroupStorage.coordinateWriteThrowing(url: fileURL, data: data)
    }

    public static func load(expectedID: UUID? = nil) throws -> TunnelConfigurationSnapshot {
        guard let data = AppGroupStorage.coordinateRead(url: fileURL) else {
            throw SnapshotStoreError.fileNotFound
        }
        return try decode(data: data, expectedID: expectedID)
    }

    public static func decode(data: Data, expectedID: UUID? = nil) throws -> TunnelConfigurationSnapshot {
        let snapshot = try JSONDecoder().decode(TunnelConfigurationSnapshot.self, from: data)
        if let expectedID, snapshot.snapshotID != expectedID {
            throw SnapshotStoreError.snapshotMismatch(expected: expectedID, actual: snapshot.snapshotID)
        }
        return snapshot
    }

    public static func saveSingBoxConfig(_ json: String) throws {
        let data = Data(json.utf8)
        try AppGroupStorage.coordinateWriteThrowing(url: singBoxFileURL, data: data)
    }

    public static func loadSingBoxConfig() throws -> String {
        guard let data = AppGroupStorage.coordinateRead(url: singBoxFileURL),
              let json = String(data: data, encoding: .utf8) else {
            throw SnapshotStoreError.fileNotFound
        }
        return json
    }

    public enum SnapshotStoreError: LocalizedError {
        case fileNotFound
        case snapshotMismatch(expected: UUID, actual: UUID)

        public var errorDescription: String? {
            switch self {
            case .fileNotFound:
                return "Tunnel snapshot file not found"
            case let .snapshotMismatch(expected, actual):
                return "Tunnel snapshot mismatch. expected=\(expected.uuidString) actual=\(actual.uuidString)"
            }
        }
    }
}

public enum SnapshotCompiler {
    public enum SnapshotCompilerError: LocalizedError {
        case invalidServer

        public var errorDescription: String? {
            switch self {
            case .invalidServer:
                return "Selected server is invalid"
            }
        }
    }

    public static func compile(input: TunnelSnapshotInput) throws -> (snapshot: TunnelConfigurationSnapshot, singBoxJSON: String?) {
        guard input.selectedServer.isValid else {
            throw SnapshotCompilerError.invalidServer
        }

        let singBoxOptions = SingBoxCompileOptions(
            enableFakeIP: input.enableFakeIP,
            enableBuiltinRuleSets: input.enableBuiltinRuleSets,
            ruleSetSource: input.ruleSetSource,
            localGeoAssetsDir: input.localGeoAssetsDir,
            includeMixedInbound: input.allowLAN,
            allowLAN: input.allowLAN,
            localProxyPort: input.localProxyPort,
            tunStack: input.tunStack,
            mtu: input.tunMTU,
            logLevel: CoreLogLevel.normalize(input.coreLogLevel),
            remoteDNSType: input.remoteDNSType,
            remoteDNSServer: input.remoteDNSServer,
            regionPreset: input.regionPreset,
            blockAds: input.blockAds,
            bypassLAN: input.bypassLAN,
            resolveDestination: input.resolveDestination,
            strictRoute: input.strictRoute,
            dnsStrategy: input.dnsStrategy,
            independentDNSCache: input.independentDNSCache,
            globalTLSFragment: input.globalTLSFragment,
            globalTLSRecordFragment: input.globalTLSRecordFragment,
            globalMuxEnabled: input.globalMuxEnabled,
            globalMuxProtocol: input.globalMuxProtocol,
            globalMuxPadding: input.globalMuxPadding,
            warp: input.warp,
            preferAutoOutbound: input.autoSelectOutbound,
            autoScopeSubscriptionId: input.autoSelectOutbound ? input.autoScopeSubscriptionId : nil,
            urlTestURL: URLTestProbePreset.normalize(input.urlTestURL)
        )
        let singBoxInput = SingBoxCompileInput(
            selectedServer: input.selectedServer,
            candidateServers: input.candidateServers,
            runningMode: input.runningMode,
            rules: input.rules,
            customRuleSets: input.customRuleSets,
            udpForwarding: input.udpForwarding,
            ipv6Support: input.ipv6Support,
            upstreamDNS: input.upstreamDNS,
            options: singBoxOptions
        )

        let singBoxJSON: String?
        do {
            singBoxJSON = try SingBoxConfigBuilder.buildJSON(input: singBoxInput, prettyPrinted: false)
        } catch SingBoxConfigError.unsupportedProtocol {
            singBoxJSON = nil
        }

        let snapshot = TunnelConfigurationSnapshot(
            selectedServer: .init(server: input.selectedServer),
            runtime: .init(
                runningMode: input.runningMode.rawValue,
                udpForwarding: input.udpForwarding,
                ipv6Support: input.ipv6Support,
                upstreamDNS: input.upstreamDNS,
                remoteDNSType: input.remoteDNSType,
                remoteDNSServer: input.remoteDNSServer,
                enableFakeIP: input.enableFakeIP,
                enableBuiltinRuleSets: input.enableBuiltinRuleSets,
                ruleSetSource: input.ruleSetSource.rawValue,
                allowLAN: input.allowLAN,
                localProxyPort: input.localProxyPort,
                regionPreset: input.regionPreset.rawValue,
                blockAds: input.blockAds,
                bypassLAN: input.bypassLAN,
                resolveDestination: input.resolveDestination,
                tunStack: input.tunStack,
                tunMTU: input.tunMTU,
                strictRoute: input.strictRoute,
                dnsStrategy: input.dnsStrategy,
                independentDNSCache: input.independentDNSCache,
                globalTLSFragment: input.globalTLSFragment,
                globalTLSRecordFragment: input.globalTLSRecordFragment,
                globalMuxEnabled: input.globalMuxEnabled,
                globalMuxProtocol: input.globalMuxProtocol,
                globalMuxPadding: input.globalMuxPadding,
                warp: input.warp,
                autoSelectOutbound: input.autoSelectOutbound,
                autoScopeSubscriptionId: input.autoScopeSubscriptionId,
                coreLogLevel: CoreLogLevel.normalize(input.coreLogLevel),
                urlTestURL: URLTestProbePreset.normalize(input.urlTestURL)
            ),
            rules: input.rules,
            customRuleSets: input.customRuleSets,
            singBoxConfigFileName: singBoxJSON != nil ? AppGroupStorage.singBoxConfigFileName : nil
        )
        return (snapshot, singBoxJSON)
    }

    @discardableResult
    public static func compileAndPersist(input: TunnelSnapshotInput) throws -> TunnelConfigurationSnapshot {
        let (snapshot, singBoxJSON) = try compile(input: input)
        try persistCompiled(snapshot: snapshot, singBoxJSON: singBoxJSON)
        return snapshot
    }

    public static func persistCompiled(snapshot: TunnelConfigurationSnapshot, singBoxJSON: String?) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let snapshotData = try encoder.encode(snapshot)
        if let singBoxJSON {
            let configData = Data(singBoxJSON.utf8)
            try AppGroupStorage.coordinateWritePairThrowing(
                firstURL: AppGroupStorage.singBoxConfigFileURL,
                firstData: configData,
                secondURL: AppGroupStorage.snapshotFileURL,
                secondData: snapshotData
            )
        } else {
            try AppGroupStorage.coordinateWriteThrowing(url: AppGroupStorage.snapshotFileURL, data: snapshotData)
        }
    }
}
