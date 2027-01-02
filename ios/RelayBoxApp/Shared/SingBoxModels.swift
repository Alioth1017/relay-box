import Foundation

public enum RuleSetSource: String, Codable, CaseIterable, Identifiable, Sendable {
    case sagernet
    case metacubex

    public var id: String { rawValue }

    public func geositeURL(name: String) -> String {
        let clean = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch self {
        case .sagernet:
            return "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-\(clean).srs"
        case .metacubex:
            // MetaCubeX does not publish geosite/ir.srs — fall back to SagerNet.
            if clean == "ir" {
                return "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-ir.srs"
            }
            return "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/\(clean).srs"
        }
    }

    public func geoipURL(code: String) -> String {
        let clean = code.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch self {
        case .sagernet:
            return "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-\(clean).srs"
        case .metacubex:
            return "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/\(clean).srs"
        }
    }
}

public enum RegionPreset: String, Codable, CaseIterable, Identifiable, Sendable {
    case cn
    case ir
    case ru
    case other

    public var id: String { rawValue }
}

public enum WARPChainMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case proxyOverWarp
    case warpOverProxy
    case standalone

    public var id: String { rawValue }
}

public struct WARPConfig: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var mode: WARPChainMode
    public var privateKey: String
    public var peerPublicKey: String
    public var endpointHost: String
    public var endpointPort: UInt16
    public var localAddresses: [String]
    public var reserved: [Int]?

    public init(
        enabled: Bool = false,
        mode: WARPChainMode = .proxyOverWarp,
        privateKey: String = "",
        peerPublicKey: String = "",
        endpointHost: String = "engage.cloudflareclient.com",
        endpointPort: UInt16 = 2408,
        localAddresses: [String] = ["172.16.0.2/32"],
        reserved: [Int]? = nil
    ) {
        self.enabled = enabled
        self.mode = mode
        self.privateKey = privateKey
        self.peerPublicKey = peerPublicKey
        self.endpointHost = endpointHost
        self.endpointPort = endpointPort
        self.localAddresses = localAddresses
        self.reserved = reserved
    }

    public var isConfigured: Bool {
        let priv = privateKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let pub = peerPublicKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let host = endpointHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let validAddrs = localAddresses.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        return !priv.isEmpty && !pub.isEmpty && !host.isEmpty && endpointPort > 0 && !validAddrs.isEmpty
    }
}

public struct SingBoxCompileOptions: Codable, Equatable, Sendable {
    public var enableFakeIP: Bool
    public var enableBuiltinRuleSets: Bool
    public var ruleSetSource: RuleSetSource
    public var localGeoAssetsDir: String?
    public var includeMixedInbound: Bool
    public var allowLAN: Bool
    public var localProxyPort: UInt16
    public var tunStack: String
    public var mtu: Int
    /// iOS Network Extension Jetsam 50MB guard: cap how many outbounds are compiled into tunnel config.
    public var maxCompiledOutbounds: Int
    public var logLevel: String
    public var directDNSServer: String
    public var remoteDNSType: String
    public var remoteDNSServer: String
    // Hiddify-aligned options
    public var regionPreset: RegionPreset
    public var blockAds: Bool
    public var bypassLAN: Bool
    public var resolveDestination: Bool
    public var strictRoute: Bool
    public var dnsStrategy: String
    public var independentDNSCache: Bool
    public var globalTLSFragment: Bool
    public var globalTLSRecordFragment: Bool
    public var globalMuxEnabled: Bool
    public var globalMuxProtocol: String
    public var globalMuxPadding: Bool
    public var warp: WARPConfig?
    public var preferAutoOutbound: Bool
    public var autoScopeSubscriptionId: UUID?
    public var urlTestURL: String

    public init(
        enableFakeIP: Bool = true,
        enableBuiltinRuleSets: Bool = true,
        ruleSetSource: RuleSetSource = .sagernet,
        localGeoAssetsDir: String? = nil,
        includeMixedInbound: Bool = false,
        allowLAN: Bool = false,
        localProxyPort: UInt16 = 7890,
        tunStack: String = "gvisor",
        mtu: Int = AppConfig.vpnMtu,
        maxCompiledOutbounds: Int = 32,
        logLevel: String = "info",
        directDNSServer: String = AppConfig.defaultDirectDNSServer,
        remoteDNSType: String = "https",
        remoteDNSServer: String = AppConfig.defaultRemoteDNSServer,
        regionPreset: RegionPreset = .cn,
        blockAds: Bool = true,
        bypassLAN: Bool = true,
        resolveDestination: Bool = false,
        strictRoute: Bool = true,
        dnsStrategy: String = "",
        independentDNSCache: Bool = true,
        globalTLSFragment: Bool = false,
        globalTLSRecordFragment: Bool = false,
        globalMuxEnabled: Bool = false,
        globalMuxProtocol: String = "h2mux",
        globalMuxPadding: Bool = true,
        warp: WARPConfig? = nil,
        preferAutoOutbound: Bool = false,
        autoScopeSubscriptionId: UUID? = nil,
        urlTestURL: String = URLTestProbePreset.gstatic.rawValue
    ) {
        self.enableFakeIP = enableFakeIP
        self.enableBuiltinRuleSets = enableBuiltinRuleSets
        self.ruleSetSource = ruleSetSource
        self.localGeoAssetsDir = localGeoAssetsDir
        self.includeMixedInbound = includeMixedInbound
        self.allowLAN = allowLAN
        self.localProxyPort = localProxyPort
        self.tunStack = tunStack
        self.mtu = mtu
        self.maxCompiledOutbounds = maxCompiledOutbounds
        self.logLevel = logLevel
        self.directDNSServer = directDNSServer
        self.remoteDNSType = remoteDNSType
        self.remoteDNSServer = remoteDNSServer
        self.regionPreset = regionPreset
        self.blockAds = blockAds
        self.bypassLAN = bypassLAN
        self.resolveDestination = resolveDestination
        self.strictRoute = strictRoute
        self.dnsStrategy = dnsStrategy
        self.independentDNSCache = independentDNSCache
        self.globalTLSFragment = globalTLSFragment
        self.globalTLSRecordFragment = globalTLSRecordFragment
        self.globalMuxEnabled = globalMuxEnabled
        self.globalMuxProtocol = globalMuxProtocol
        self.globalMuxPadding = globalMuxPadding
        self.warp = warp
        self.preferAutoOutbound = preferAutoOutbound
        self.autoScopeSubscriptionId = autoScopeSubscriptionId
        self.urlTestURL = URLTestProbePreset.normalize(urlTestURL)
    }
}

public struct SingBoxCompileInput: Sendable {
    public let selectedServer: ProxyServer
    public let candidateServers: [ProxyServer]
    public let runningMode: RoutingMode
    public let rules: [Rule]
    public let customRuleSets: [CustomRuleSet]
    public let udpForwarding: Bool
    public let ipv6Support: Bool
    public let upstreamDNS: String
    public let options: SingBoxCompileOptions

    public init(
        selectedServer: ProxyServer,
        candidateServers: [ProxyServer]? = nil,
        runningMode: RoutingMode,
        rules: [Rule],
        customRuleSets: [CustomRuleSet] = [],
        udpForwarding: Bool,
        ipv6Support: Bool,
        upstreamDNS: String = AppConfig.defaultDirectDNSServer,
        options: SingBoxCompileOptions = SingBoxCompileOptions()
    ) {
        self.selectedServer = selectedServer
        self.candidateServers = candidateServers ?? [selectedServer]
        self.runningMode = runningMode
        self.rules = rules
        self.customRuleSets = customRuleSets
        self.udpForwarding = udpForwarding
        self.ipv6Support = ipv6Support
        self.upstreamDNS = upstreamDNS
        self.options = options
    }
}

public enum SingBoxConfigError: Error, LocalizedError, Equatable, Sendable {
    case invalidHost
    case invalidPort
    case invalidMTU
    case missingCredentials(protocolName: String, field: String)
    case unsupportedProtocol(String)
    case encodingFailed

    public var errorDescription: String? {
        switch self {
        case .invalidHost:
            return "Server host is empty"
        case .invalidPort:
            return "Port must be greater than 0"
        case .invalidMTU:
            return "MTU must be greater than 0"
        case let .missingCredentials(protocolName, field):
            return "\(protocolName) server is missing required field: \(field)"
        case let .unsupportedProtocol(protocolName):
            return "Unsupported protocol for sing-box: \(protocolName)"
        case .encodingFailed:
            return "Failed to encode sing-box configuration JSON"
        }
    }
}

// MARK: - sing-box 1.12+ Codable Schema

public struct SingBoxConfiguration: Codable, Equatable, Sendable {
    public let log: SingBoxLog
    public let dns: SingBoxDNS
    public let inbounds: [SingBoxInbound]
    public let endpoints: [SingBoxEndpoint]?
    public let outbounds: [SingBoxOutbound]
    public let route: SingBoxRoute
    public let experimental: SingBoxExperimental
}

public struct SingBoxWireGuardPeer: Codable, Equatable, Sendable {
    public let address: String
    public let port: Int
    public let publicKey: String
    public let preSharedKey: String?
    public let allowedIPs: [String]
    public let reserved: [Int]?

    enum CodingKeys: String, CodingKey {
        case address, port, reserved
        case publicKey = "public_key"
        case preSharedKey = "pre_shared_key"
        case allowedIPs = "allowed_ips"
    }
}

public struct SingBoxEndpoint: Codable, Equatable, Sendable {
    public let type: String
    public let tag: String
    public let address: [String]
    public let privateKey: String
    public let mtu: Int?
    public let peers: [SingBoxWireGuardPeer]
    public let detour: String?

    enum CodingKeys: String, CodingKey {
        case type, tag, address, mtu, peers, detour
        case privateKey = "private_key"
    }
}

public struct SingBoxMultiplex: Codable, Equatable, Sendable {
    public let enabled: Bool
    public let `protocol`: String?
    public let maxConnections: Int?
    public let minStreams: Int?
    public let padding: Bool?

    enum CodingKeys: String, CodingKey {
        case enabled, `protocol`, padding
        case maxConnections = "max_connections"
        case minStreams = "min_streams"
    }
}

public struct SingBoxLog: Codable, Equatable, Sendable {
    public let level: String
    public let timestamp: Bool
}

public struct SingBoxDNS: Codable, Equatable, Sendable {
    public let servers: [SingBoxDNSServer]
    public let rules: [SingBoxDNSRule]
    public let final: String
    public let strategy: String
    public let independentCache: Bool

    enum CodingKeys: String, CodingKey {
        case servers, rules, final, strategy
        case independentCache = "independent_cache"
    }
}

public struct SingBoxDNSServer: Codable, Equatable, Sendable {
    public let type: String
    public let tag: String
    public let server: String?
    public let serverPort: Int?
    public let path: String?
    public let detour: String?
    public let inet4Range: String?
    public let inet6Range: String?

    enum CodingKeys: String, CodingKey {
        case type, tag, server, path, detour
        case serverPort = "server_port"
        case inet4Range = "inet4_range"
        case inet6Range = "inet6_range"
    }
}

public struct SingBoxDNSRule: Codable, Equatable, Sendable {
    public let queryType: [String]?
    public let ruleSet: [String]?
    public let domain: [String]?
    public let domainSuffix: [String]?
    public let domainKeyword: [String]?
    public let action: String?
    public let server: String?

    public init(
        queryType: [String]?,
        ruleSet: [String]?,
        domain: [String]?,
        domainSuffix: [String]?,
        domainKeyword: [String]?,
        server: String?,
        action: String? = nil
    ) {
        self.queryType = queryType
        self.ruleSet = ruleSet
        self.domain = domain
        self.domainSuffix = domainSuffix
        self.domainKeyword = domainKeyword
        self.action = action
        self.server = server
    }

    enum CodingKeys: String, CodingKey {
        case domain, action, server
        case queryType = "query_type"
        case ruleSet = "rule_set"
        case domainSuffix = "domain_suffix"
        case domainKeyword = "domain_keyword"
    }
}

public struct SingBoxInbound: Codable, Equatable, Sendable {
    public let type: String
    public let tag: String
    // TUN fields
    public let address: [String]?
    public let mtu: Int?
    public let autoRoute: Bool?
    public let strictRoute: Bool?
    public let stack: String?
    // Mixed fields
    public let listen: String?
    public let listenPort: Int?

    enum CodingKeys: String, CodingKey {
        case type, tag, address, mtu, stack, listen
        case autoRoute = "auto_route"
        case strictRoute = "strict_route"
        case listenPort = "listen_port"
    }
}

public struct SingBoxTLS: Codable, Equatable, Sendable {
    public let enabled: Bool
    public let serverName: String?
    public let insecure: Bool?
    public let alpn: [String]?
    public let fragment: Bool?
    public let fragmentFallbackDelay: String?
    public let recordFragment: Bool?
    public let utls: SingBoxUTLS?
    public let reality: SingBoxReality?

    enum CodingKeys: String, CodingKey {
        case enabled, insecure, alpn, fragment, utls, reality
        case serverName = "server_name"
        case fragmentFallbackDelay = "fragment_fallback_delay"
        case recordFragment = "record_fragment"
    }
}

public struct SingBoxUTLS: Codable, Equatable, Sendable {
    public let enabled: Bool
    public let fingerprint: String
}

public struct SingBoxReality: Codable, Equatable, Sendable {
    public let enabled: Bool
    public let publicKey: String
    public let shortId: String?

    enum CodingKeys: String, CodingKey {
        case enabled
        case publicKey = "public_key"
        case shortId = "short_id"
    }
}

public struct SingBoxTransport: Codable, Equatable, Sendable {
    public let type: String
    public let path: String?
    public let headers: [String: String]?
    public let host: [String]?
    public let serviceName: String?

    enum CodingKeys: String, CodingKey {
        case type, path, headers, host
        case serviceName = "service_name"
    }
}

public struct SingBoxObfs: Codable, Equatable, Sendable {
    public let type: String
    public let password: String?
}

public struct SingBoxOutbound: Codable, Equatable, Sendable {
    public let type: String
    public let tag: String

    // Selector / URLTest
    public let outbounds: [String]?
    public let `default`: String?
    public let url: String?
    public let interval: String?
    public let tolerance: Int?
    public let idleTimeout: String?
    public let interruptExistConnections: Bool?

    // Server common
    public let server: String?
    public let serverPort: Int?
    public let serverPorts: [String]?
    public let hopInterval: String?
    public let network: String?

    // Auth / protocol fields
    public let method: String?
    public let password: String?
    public let username: String?
    public let uuid: String?
    public let flow: String?
    public let security: String?
    public let alterId: Int?
    public let plugin: String?
    public let pluginOpts: String?
    public let upMbps: Int?
    public let downMbps: Int?
    public let obfs: SingBoxObfs?
    public let idleSessionCheckInterval: String?
    public let idleSessionTimeout: String?
    public let minIdleSession: Int?

    // TLS / Transport / Multiplex / Detour
    public let tls: SingBoxTLS?
    public let transport: SingBoxTransport?
    public let multiplex: SingBoxMultiplex?
    public let detour: String?

    public init(
        type: String,
        tag: String,
        outbounds: [String]? = nil,
        default: String? = nil,
        url: String? = nil,
        interval: String? = nil,
        tolerance: Int? = nil,
        idleTimeout: String? = nil,
        interruptExistConnections: Bool? = nil,
        server: String? = nil,
        serverPort: Int? = nil,
        serverPorts: [String]? = nil,
        hopInterval: String? = nil,
        network: String? = nil,
        method: String? = nil,
        password: String? = nil,
        username: String? = nil,
        uuid: String? = nil,
        flow: String? = nil,
        security: String? = nil,
        alterId: Int? = nil,
        plugin: String? = nil,
        pluginOpts: String? = nil,
        upMbps: Int? = nil,
        downMbps: Int? = nil,
        obfs: SingBoxObfs? = nil,
        idleSessionCheckInterval: String? = nil,
        idleSessionTimeout: String? = nil,
        minIdleSession: Int? = nil,
        tls: SingBoxTLS? = nil,
        transport: SingBoxTransport? = nil,
        multiplex: SingBoxMultiplex? = nil,
        detour: String? = nil
    ) {
        self.type = type
        self.tag = tag
        self.outbounds = outbounds
        self.default = `default`
        self.url = url
        self.interval = interval
        self.tolerance = tolerance
        self.idleTimeout = idleTimeout
        self.interruptExistConnections = interruptExistConnections
        self.server = server
        self.serverPort = serverPort
        self.serverPorts = serverPorts
        self.hopInterval = hopInterval
        self.network = network
        self.method = method
        self.password = password
        self.username = username
        self.uuid = uuid
        self.flow = flow
        self.security = security
        self.alterId = alterId
        self.plugin = plugin
        self.pluginOpts = pluginOpts
        self.upMbps = upMbps
        self.downMbps = downMbps
        self.obfs = obfs
        self.idleSessionCheckInterval = idleSessionCheckInterval
        self.idleSessionTimeout = idleSessionTimeout
        self.minIdleSession = minIdleSession
        self.tls = tls
        self.transport = transport
        self.multiplex = multiplex
        self.detour = detour
    }

    enum CodingKeys: String, CodingKey {
        case type, tag, outbounds, `default`, url, interval, tolerance
        case idleTimeout = "idle_timeout"
        case interruptExistConnections = "interrupt_exist_connections"
        case server, network, method, password, username, uuid, flow, security
        case plugin, obfs, tls, transport, multiplex, detour
        case serverPort = "server_port"
        case serverPorts = "server_ports"
        case hopInterval = "hop_interval"
        case alterId = "alter_id"
        case pluginOpts = "plugin_opts"
        case upMbps = "up_mbps"
        case downMbps = "down_mbps"
        case idleSessionCheckInterval = "idle_session_check_interval"
        case idleSessionTimeout = "idle_session_timeout"
        case minIdleSession = "min_idle_session"
    }
}

public struct SingBoxRoute: Codable, Equatable, Sendable {
    public let defaultDomainResolver: String
    public let autoDetectInterface: Bool
    public let ruleSet: [SingBoxRuleSet]?
    public let rules: [SingBoxRouteRule]
    public let final: String

    enum CodingKeys: String, CodingKey {
        case rules, final
        case defaultDomainResolver = "default_domain_resolver"
        case autoDetectInterface = "auto_detect_interface"
        case ruleSet = "rule_set"
    }
}

public struct SingBoxRuleSet: Codable, Equatable, Sendable {
    public let tag: String
    public let type: String
    public let format: String
    public let url: String?
    public let path: String?
    public let downloadDetour: String?
    public let updateInterval: String?

    public init(
        tag: String,
        type: String,
        format: String,
        url: String? = nil,
        path: String? = nil,
        downloadDetour: String? = nil,
        updateInterval: String? = nil
    ) {
        self.tag = tag
        self.type = type
        self.format = format
        self.url = url
        self.path = path
        self.downloadDetour = downloadDetour
        self.updateInterval = updateInterval
    }

    public static func local(tag: String, path: String) -> SingBoxRuleSet {
        SingBoxRuleSet(tag: tag, type: "local", format: "binary", url: nil, path: path, downloadDetour: nil, updateInterval: nil)
    }

    public static func remote(tag: String, url: String, downloadDetour: String, updateInterval: String = "24h") -> SingBoxRuleSet {
        SingBoxRuleSet(tag: tag, type: "remote", format: "binary", url: url, path: nil, downloadDetour: downloadDetour, updateInterval: updateInterval)
    }

    enum CodingKeys: String, CodingKey {
        case tag, type, format, url, path
        case downloadDetour = "download_detour"
        case updateInterval = "update_interval"
    }
}

public struct SingBoxRouteRule: Codable, Equatable, Sendable {
    public let action: String?
    public let `protocol`: String?
    public let ipIsPrivate: Bool?
    public let domain: [String]?
    public let domainSuffix: [String]?
    public let domainKeyword: [String]?
    public let ipCIDR: [String]?
    public let ruleSet: [String]?
    public let outbound: String?

    enum CodingKeys: String, CodingKey {
        case action, `protocol`, domain, outbound
        case ipIsPrivate = "ip_is_private"
        case domainSuffix = "domain_suffix"
        case domainKeyword = "domain_keyword"
        case ipCIDR = "ip_cidr"
        case ruleSet = "rule_set"
    }
}

public struct SingBoxExperimental: Codable, Equatable, Sendable {
    public let cacheFile: SingBoxCacheFile

    enum CodingKeys: String, CodingKey {
        case cacheFile = "cache_file"
    }
}

public struct SingBoxCacheFile: Codable, Equatable, Sendable {
    public let enabled: Bool
    public let path: String
    public let storeFakeIP: Bool

    enum CodingKeys: String, CodingKey {
        case enabled, path
        case storeFakeIP = "store_fakeip"
    }
}
