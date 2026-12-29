import Foundation

public enum ProxyType: String, Codable, CaseIterable, Sendable {
    case shadowsocks = "Shadowsocks"
    case vmess = "VMess"
    case vless = "VLESS"
    case trojan = "Trojan"
    case hysteria2 = "Hysteria2"
    case anytls = "AnyTLS"
    case tuic = "TUIC"
    case wireguard = "WireGuard"
    case socks5 = "SOCKS5"
    case http = "HTTP"
    case https = "HTTPS"
}

public struct ProxyServer: Codable, Identifiable, Equatable, Sendable {
    public var id = UUID()
    public var subscriptionId: UUID? // Created by subscription
    public var name: String
    public var type: ProxyType
    public var host: String
    public var port: UInt16

    // Auth
    public var password: String?
    public var userName: String? // For SOCKS5 / HTTP / HTTPS User
    public var method: String? // For Shadowsocks encryption
    public var uuid: String? // For VMess/VLESS/TUIC

    // Protocol extensions (VMess / VLESS / Hysteria2 / SIP003)
    public var flow: String? // VLESS flow, e.g. "xtls-rprx-vision"
    public var security: String? // VMess security, e.g. "auto"
    public var alterId: Int? // VMess alterId
    public var obfsType: String? // Hysteria2 obfs, e.g. "salamander"
    public var obfsPassword: String?
    public var upMbps: Int?
    public var downMbps: Int?
    public var serverPorts: [String]? // Hysteria2 port hopping ranges, e.g. ["20000:30000"]
    public var hopInterval: String? // Hysteria2 hop interval, e.g. "30s"
    public var anytlsIdleSessionCheckInterval: String?
    public var anytlsIdleSessionTimeout: String?
    public var anytlsMinIdleSession: Int?
    public var plugin: String? // Shadowsocks SIP003 plugin
    public var pluginOpts: String?

    // TLS / Reality
    public var enableTLS: Bool = false
    public var allowInsecure: Bool = false
    public var serverName: String?
    public var alpn: [String]?
    public var tlsFingerprint: String? // uTLS fingerprint, e.g. "chrome"
    public var realityPublicKey: String?
    public var realityShortId: String?

    // Transport (ws / grpc / http / httpupgrade)
    public var transportType: String?
    public var transportPath: String?
    public var transportHost: String?
    public var grpcServiceName: String?

    // WireGuard endpoint fields
    public var wgPrivateKey: String?
    public var wgPeerPublicKey: String?
    public var wgPreSharedKey: String?
    public var wgLocalAddress: [String]?
    public var wgReserved: [Int]?
    public var wgMTU: Int?

    // Anti-censorship & outbound chaining (sing-box 1.14)
    public var tlsFragment: Bool = false
    public var tlsRecordFragment: Bool = false
    public var enableMultiplex: Bool = false
    public var multiplexProtocol: String?
    public var multiplexPadding: Bool = false
    public var detourServerId: UUID?

    // Simple verification
    public var isValid: Bool {
        guard !host.isEmpty else { return false }
        if type == .hysteria2, let serverPorts, !serverPorts.isEmpty {
            return Self.normalizePortRanges(serverPorts) != nil
        }
        return port > 0
    }

    /// Validates and normalizes Hysteria2 port-hopping ranges (accepts `"start:end"` or `"start-end"`).
    /// Returns normalized `"start:end"` strings and the first start port for UI display.
    public static func normalizePortRanges(_ raw: [String]) -> (ranges: [String], firstPort: UInt16)? {
        var normalized: [String] = []
        var firstPort: UInt16?
        for entry in raw {
            let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let sep: Character? = trimmed.contains(":") ? ":" : (trimmed.contains("-") ? "-" : nil)
            if let sep {
                let parts = trimmed.split(separator: sep, omittingEmptySubsequences: false)
                guard parts.count == 2,
                      let startInt = Int(parts[0].trimmingCharacters(in: .whitespaces)),
                      let endInt = Int(parts[1].trimmingCharacters(in: .whitespaces)),
                      (1...65535).contains(startInt),
                      (1...65535).contains(endInt),
                      startInt <= endInt,
                      let startPort = UInt16(exactly: startInt) else {
                    return nil
                }
                if firstPort == nil { firstPort = startPort }
                normalized.append("\(startInt):\(endInt)")
            } else {
                guard let singleInt = Int(trimmed),
                      (1...65535).contains(singleInt),
                      let singlePort = UInt16(exactly: singleInt) else {
                    return nil
                }
                if firstPort == nil { firstPort = singlePort }
                normalized.append("\(singleInt):\(singleInt)")
            }
        }
        guard !normalized.isEmpty, let firstPort else { return nil }
        return (normalized, firstPort)
    }

    /// Normalizes a Hysteria2 hop interval string (e.g. `"30"` or `"30s"` -> `"30s"`).
    public static func normalizeHopInterval(_ raw: String?) -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        if let seconds = Int(trimmed), seconds > 0 {
            return "\(seconds)s"
        }
        let lower = trimmed.lowercased()
        if lower.hasSuffix("s"), let seconds = Int(lower.dropLast()), seconds > 0 {
            return "\(seconds)s"
        }
        return nil
    }

    enum CodingKeys: String, CodingKey {
        case id, subscriptionId, name, type, host, port
        case password, userName, method, uuid
        case flow, security, alterId, obfsType, obfsPassword, upMbps, downMbps, plugin, pluginOpts
        case serverPorts, hopInterval, anytlsIdleSessionCheckInterval, anytlsIdleSessionTimeout, anytlsMinIdleSession
        case enableTLS, allowInsecure, serverName, alpn, tlsFingerprint, realityPublicKey, realityShortId
        case transportType, transportPath, transportHost, grpcServiceName
        case wgPrivateKey, wgPeerPublicKey, wgPreSharedKey, wgLocalAddress, wgReserved, wgMTU
        case tlsFragment, tlsRecordFragment, enableMultiplex, multiplexProtocol, multiplexPadding, detourServerId
    }

    public init(id: UUID = UUID(), name: String, type: ProxyType, host: String, port: UInt16) {
        self.id = id
        self.name = name
        self.type = type
        self.host = host
        self.port = port
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        subscriptionId = try container.decodeIfPresent(UUID.self, forKey: .subscriptionId)
        name = try container.decode(String.self, forKey: .name)
        type = try container.decode(ProxyType.self, forKey: .type)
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
        serverPorts = try container.decodeIfPresent([String].self, forKey: .serverPorts)
        hopInterval = try container.decodeIfPresent(String.self, forKey: .hopInterval)
        anytlsIdleSessionCheckInterval = try container.decodeIfPresent(String.self, forKey: .anytlsIdleSessionCheckInterval)
        anytlsIdleSessionTimeout = try container.decodeIfPresent(String.self, forKey: .anytlsIdleSessionTimeout)
        anytlsMinIdleSession = try container.decodeIfPresent(Int.self, forKey: .anytlsMinIdleSession)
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
    }
}
