import Foundation

/// Pure Swift parser for proxy share links and subscription payloads.
/// Security invariant: never log passwords, UUIDs, secrets, or decoded Base64 auth payloads.
public enum ShareLinkParser {
    private static let supportedSchemes = [
        "ss://",
        "vless://",
        "vmess://",
        "trojan://",
        "hysteria2://",
        "hy2://",
        "anytls://",
        "tuic://"
    ]

    public struct SubscriptionUserInfo: Equatable, Sendable {
        public let upload: Int64?
        public let download: Int64?
        public let total: Int64?
        public let expireAt: Date?

        public init(upload: Int64?, download: Int64?, total: Int64?, expireAt: Date?) {
            self.upload = upload
            self.download = download
            self.total = total
            self.expireAt = expireAt
        }
    }

    public static func parse(_ rawInput: String) -> ProxyServer? {
        var trimmed = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if !hasSupportedScheme(trimmed) {
            if let decoded = decodeBase64(trimmed)?.trimmingCharacters(in: .whitespacesAndNewlines),
               hasSupportedScheme(decoded) {
                trimmed = decoded
            } else {
                return nil
            }
        }

        let lower = trimmed.lowercased()
        if lower.hasPrefix("ss://") {
            return parseShadowsocks(trimmed)
        } else if lower.hasPrefix("vless://") {
            return parseVLESS(trimmed)
        } else if lower.hasPrefix("vmess://") {
            return parseVMess(trimmed)
        } else if lower.hasPrefix("trojan://") {
            return parseTrojan(trimmed)
        } else if lower.hasPrefix("hysteria2://") || lower.hasPrefix("hy2://") {
            return parseHysteria2(trimmed)
        } else if lower.hasPrefix("anytls://") {
            return parseAnyTLS(trimmed)
        } else if lower.hasPrefix("tuic://") {
            return parseTUIC(trimmed)
        }

        return nil
    }

    public static func parseBatch(_ content: String) -> [ProxyServer] {
        var working = content.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !working.isEmpty else { return [] }

        let initialLines = working.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        if !initialLines.contains(where: { hasSupportedScheme($0) }),
           let decoded = decodeBase64(working) {
            working = decoded
        }

        return working.components(separatedBy: .newlines)
            .compactMap { line in
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                guard hasSupportedScheme(trimmed) else { return nil }
                return parse(trimmed)
            }
    }

    /// Parses standard `Subscription-Userinfo` header, e.g. `upload=123; download=456; total=789; expire=1735689600`.
    public static func parseSubscriptionUserInfo(_ headerValue: String) -> SubscriptionUserInfo {
        var upload: Int64?
        var download: Int64?
        var total: Int64?
        var expireAt: Date?

        for component in headerValue.split(separator: ";") {
            let pair = component.split(separator: "=", maxSplits: 1)
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            guard pair.count == 2 else { continue }
            let key = pair[0].lowercased()
            let value = pair[1]

            switch key {
            case "upload":
                upload = Int64(value)
            case "download":
                download = Int64(value)
            case "total":
                total = Int64(value)
            case "expire":
                if let timestamp = TimeInterval(value), timestamp > 0 {
                    expireAt = Date(timeIntervalSince1970: timestamp)
                }
            default:
                continue
            }
        }

        return SubscriptionUserInfo(upload: upload, download: download, total: total, expireAt: expireAt)
    }

    // MARK: - Shadowsocks

    private static func parseShadowsocks(_ urlString: String) -> ProxyServer? {
        guard urlString.lowercased().hasPrefix("ss://") else { return nil }

        var mainPart = String(urlString.dropFirst(5))
        var remarks = "Imported Server"

        if let hashIndex = mainPart.firstIndex(of: "#") {
            let rawRemarks = String(mainPart[mainPart.index(after: hashIndex)...])
            remarks = rawRemarks.removingPercentEncoding ?? rawRemarks
            mainPart = String(mainPart[..<hashIndex])
        }

        var queryItems: [String: String] = [:]
        if let qIndex = mainPart.firstIndex(of: "?") {
            let queryString = String(mainPart[mainPart.index(after: qIndex)...])
            mainPart = String(mainPart[..<qIndex])
            queryItems = parseQueryString(queryString)
        }

        let method: String
        let password: String
        let host: String
        let port: UInt16

        if let atIndex = mainPart.lastIndex(of: "@") {
            let userInfoPart = String(mainPart[..<atIndex])
            let addressPart = String(mainPart[mainPart.index(after: atIndex)...])

            let authInfo = decodeBase64(userInfoPart) ?? userInfoPart
            guard let (m, p) = splitMethodPassword(authInfo) else { return nil }
            guard let hp = parseHostPort(addressPart) else { return nil }

            method = m
            password = p
            host = hp.host
            port = hp.port
        } else {
            guard let decoded = decodeBase64(mainPart),
                  let atIndex = decoded.lastIndex(of: "@") else {
                return nil
            }
            let authPart = String(decoded[..<atIndex])
            let addressPart = String(decoded[decoded.index(after: atIndex)...])
            guard let (m, p) = splitMethodPassword(authPart),
                  let hp = parseHostPort(addressPart) else {
                return nil
            }
            method = m
            password = p
            host = hp.host
            port = hp.port
        }

        var server = ProxyServer(name: remarks, type: .shadowsocks, host: host, port: port)
        server.method = method
        server.password = password

        if let pluginParam = queryItems["plugin"], !pluginParam.isEmpty {
            let decodedPlugin = pluginParam.removingPercentEncoding ?? pluginParam
            let parts = decodedPlugin.split(separator: ";", maxSplits: 1).map(String.init)
            server.plugin = parts[0]
            if parts.count > 1 {
                server.pluginOpts = parts[1]
            }
        }

        return server
    }

    // MARK: - VLESS

    private static func parseVLESS(_ urlString: String) -> ProxyServer? {
        guard let components = URLComponents(string: urlString),
              let host = components.host, !host.isEmpty,
              let rawPort = components.port, let port = UInt16(exactly: rawPort),
              let user = components.user, !user.isEmpty else {
            return nil
        }

        let remarks = decodedFragment(from: components) ?? "Imported VLESS"
        let query = queryDictionary(from: components)

        var server = ProxyServer(name: remarks, type: .vless, host: stripIPv6Brackets(host), port: port)
        server.uuid = user

        let security = query["security"]?.lowercased() ?? ""
        server.enableTLS = (security == "tls" || security == "reality")
        server.allowInsecure = isTruthy(query["allowinsecure"]) || isTruthy(query["insecure"])
        server.serverName = nonEmpty(query["sni"]) ?? nonEmpty(query["peer"])
        server.tlsFingerprint = nonEmpty(query["fp"])
        server.flow = nonEmpty(query["flow"])

        if security == "reality" {
            server.realityPublicKey = nonEmpty(query["pbk"])
            server.realityShortId = nonEmpty(query["sid"])
        }

        server.alpn = parseALPN(query["alpn"])
        applyTransport(to: &server, query: query)
        return server
    }

    // MARK: - VMess (V2RayN Base64 JSON)

    private static func parseVMess(_ urlString: String) -> ProxyServer? {
        guard urlString.lowercased().hasPrefix("vmess://") else { return nil }
        let encoded = String(urlString.dropFirst(8))
        guard let decoded = decodeBase64(encoded),
              let data = decoded.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }

        guard let host = stringValue(json["add"]), !host.isEmpty,
              let portInt = intValue(json["port"]), let port = UInt16(exactly: portInt),
              let uuid = stringValue(json["id"]), !uuid.isEmpty else {
            return nil
        }

        let remarks = nonEmpty(stringValue(json["ps"])) ?? "Imported VMess"
        var server = ProxyServer(name: remarks, type: .vmess, host: host, port: port)
        server.uuid = uuid
        server.alterId = intValue(json["aid"]) ?? 0
        server.security = nonEmpty(stringValue(json["scy"])) ?? nonEmpty(stringValue(json["security"])) ?? "auto"

        let tlsValue = stringValue(json["tls"])?.lowercased() ?? ""
        server.enableTLS = (tlsValue == "tls" || tlsValue == "true" || tlsValue == "1")
        server.serverName = nonEmpty(stringValue(json["sni"]))
        server.tlsFingerprint = nonEmpty(stringValue(json["fp"]))
        server.alpn = parseALPN(stringValue(json["alpn"]))

        let net = nonEmpty(stringValue(json["net"])?.lowercased())
        let path = nonEmpty(stringValue(json["path"]))
        let transportHost = nonEmpty(stringValue(json["host"]))

        if let net, net != "tcp" {
            server.transportType = normalizeTransportType(net)
            if server.transportType == "grpc" {
                server.grpcServiceName = path
            } else {
                server.transportPath = path
                server.transportHost = transportHost
            }
        }

        return server
    }

    // MARK: - Trojan

    private static func parseTrojan(_ urlString: String) -> ProxyServer? {
        guard let components = URLComponents(string: urlString),
              let host = components.host, !host.isEmpty,
              let rawPort = components.port, let port = UInt16(exactly: rawPort),
              let password = extractUserInfoSecret(from: components), !password.isEmpty else {
            return nil
        }

        let remarks = decodedFragment(from: components) ?? "Imported Trojan"
        let query = queryDictionary(from: components)

        var server = ProxyServer(name: remarks, type: .trojan, host: stripIPv6Brackets(host), port: port)
        server.password = password
        server.enableTLS = true
        server.allowInsecure = isTruthy(query["allowinsecure"]) || isTruthy(query["insecure"])
        server.serverName = nonEmpty(query["sni"]) ?? nonEmpty(query["peer"])
        server.tlsFingerprint = nonEmpty(query["fp"])
        server.alpn = parseALPN(query["alpn"])
        applyTransport(to: &server, query: query)
        return server
    }

    // MARK: - Hysteria2

    private static func parseHysteria2(_ urlString: String) -> ProxyServer? {
        guard let components = URLComponents(string: urlString),
              let host = components.host, !host.isEmpty,
              let password = extractUserInfoSecret(from: components), !password.isEmpty else {
            return nil
        }

        let remarks = decodedFragment(from: components) ?? "Imported Hysteria2"
        let query = queryDictionary(from: components)

        var normalizedServerPorts: [String]?
        var hopInterval: String?
        if let rawMport = nonEmpty(query["mport"]) {
            let parts = rawMport.split(separator: ",").map { String($0) }
            if let parsed = ProxyServer.normalizePortRanges(parts) {
                normalizedServerPorts = parsed.ranges
                hopInterval = ProxyServer.normalizeHopInterval(query["hop-interval"] ?? query["hop_interval"])
            }
        }

        let port: UInt16
        if let rawPort = components.port, let explicit = UInt16(exactly: rawPort), explicit > 0 {
            port = explicit
        } else if let ranges = normalizedServerPorts, let first = ProxyServer.normalizePortRanges(ranges)?.firstPort {
            port = first
        } else {
            return nil
        }

        var server = ProxyServer(name: remarks, type: .hysteria2, host: stripIPv6Brackets(host), port: port)
        server.password = password
        server.enableTLS = true
        server.allowInsecure = isTruthy(query["insecure"]) || isTruthy(query["allowinsecure"])
        server.serverName = nonEmpty(query["sni"])
        server.alpn = parseALPN(query["alpn"])
        server.serverPorts = normalizedServerPorts
        server.hopInterval = hopInterval

        if let obfs = nonEmpty(query["obfs"]) {
            server.obfsType = obfs.lowercased()
            server.obfsPassword = nonEmpty(query["obfs-password"])
        }

        return server
    }

    // MARK: - AnyTLS

    private static func parseAnyTLS(_ urlString: String) -> ProxyServer? {
        guard let components = URLComponents(string: urlString),
              let host = components.host, !host.isEmpty,
              let rawPort = components.port, let port = UInt16(exactly: rawPort), port > 0 else {
            return nil
        }
        // URLComponents.user and .password are already percent-decoded once by Foundation.
        guard let password = extractUserInfoSecret(from: components), !password.isEmpty else {
            return nil
        }

        let remarks = decodedFragment(from: components) ?? "Imported AnyTLS"
        let query = queryDictionary(from: components)

        var server = ProxyServer(name: remarks, type: .anytls, host: stripIPv6Brackets(host), port: port)
        server.password = password
        server.enableTLS = true
        server.allowInsecure = isTruthy(query["insecure"]) || isTruthy(query["allowinsecure"])
        server.serverName = nonEmpty(query["sni"]) ?? nonEmpty(query["peer"]) ?? nonEmpty(query["servername"])
        server.tlsFingerprint = nonEmpty(query["fp"])
        server.alpn = parseALPN(query["alpn"])
        return server
    }

    // MARK: - TUIC

    private static func parseTUIC(_ urlString: String) -> ProxyServer? {
        guard let components = URLComponents(string: urlString),
              let host = components.host, !host.isEmpty,
              let rawPort = components.port, let port = UInt16(exactly: rawPort),
              let rawUser = components.user, !rawUser.isEmpty,
              let rawPassword = components.password, !rawPassword.isEmpty else {
            return nil
        }

        let uuid = rawUser
        let password = rawPassword
        guard !uuid.isEmpty, !password.isEmpty else { return nil }

        let remarks = decodedFragment(from: components) ?? "Imported TUIC"
        let query = queryDictionary(from: components)

        var server = ProxyServer(name: remarks, type: .tuic, host: stripIPv6Brackets(host), port: port)
        server.uuid = uuid
        server.password = password
        server.enableTLS = true
        server.allowInsecure = isTruthy(query["allow_insecure"]) || isTruthy(query["allowinsecure"]) || isTruthy(query["insecure"])
        server.serverName = nonEmpty(query["sni"])
        server.alpn = parseALPN(query["alpn"])
        return server
    }

    // MARK: - Helpers

    private static func hasSupportedScheme(_ string: String) -> Bool {
        let lower = string.lowercased()
        return supportedSchemes.contains(where: { lower.hasPrefix($0) })
    }

    private static func splitMethodPassword(_ auth: String) -> (String, String)? {
        guard let colonIndex = auth.firstIndex(of: ":") else { return nil }
        let method = String(auth[..<colonIndex])
        let password = String(auth[auth.index(after: colonIndex)...])
        guard !method.isEmpty, !password.isEmpty else { return nil }
        return (method, password)
    }

    private static func parseHostPort(_ addressString: String) -> (host: String, port: UInt16)? {
        if addressString.hasPrefix("[") {
            guard let closingBracket = addressString.firstIndex(of: "]") else { return nil }
            let host = String(addressString[addressString.index(after: addressString.startIndex)..<closingBracket])
            let remainder = addressString[addressString.index(after: closingBracket)...]
            guard remainder.hasPrefix(":"),
                  let port = UInt16(remainder.dropFirst()),
                  !host.isEmpty else {
                return nil
            }
            return (host, port)
        }

        guard let lastColonIndex = addressString.lastIndex(of: ":"),
              let port = UInt16(addressString[addressString.index(after: lastColonIndex)...]) else {
            return nil
        }
        let host = String(addressString[..<lastColonIndex])
        guard !host.isEmpty else { return nil }
        return (host, port)
    }

    private static func stripIPv6Brackets(_ host: String) -> String {
        if host.hasPrefix("[") && host.hasSuffix("]") {
            return String(host.dropFirst().dropLast())
        }
        return host
    }

    private static func decodeBase64(_ string: String) -> String? {
        var base64 = string
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder > 0 {
            base64 = base64.padding(toLength: base64.count + 4 - remainder, withPad: "=", startingAt: 0)
        }
        guard let data = Data(base64Encoded: base64, options: .ignoreUnknownCharacters) else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    private static func queryDictionary(from components: URLComponents) -> [String: String] {
        var result: [String: String] = [:]
        for item in components.queryItems ?? [] {
            result[item.name.lowercased()] = item.value ?? ""
        }
        return result
    }

    private static func parseQueryString(_ queryString: String) -> [String: String] {
        var result: [String: String] = [:]
        for pair in queryString.split(separator: "&") {
            let parts = pair.split(separator: "=", maxSplits: 1).map(String.init)
            guard parts.count == 2 else { continue }
            result[parts[0].lowercased()] = parts[1].removingPercentEncoding ?? parts[1]
        }
        return result
    }

    private static func decodedFragment(from components: URLComponents) -> String? {
        // URLComponents.fragment is already percent-decoded once by Foundation.
        guard let fragment = components.fragment, !fragment.isEmpty else { return nil }
        return fragment
    }

    private static func extractUserInfoSecret(from components: URLComponents) -> String? {
        guard let rawUser = components.user, !rawUser.isEmpty else { return nil }
        if let rawPass = components.password {
            return "\(rawUser):\(rawPass)"
        }
        return rawUser
    }

    private static func urlComponentsHost(_ host: String) -> String {
        let stripped = stripIPv6Brackets(host)
        if stripped.contains(":") {
            return "[\(stripped)]"
        }
        return stripped
    }

    private static func applyTransport(to server: inout ProxyServer, query: [String: String]) {
        guard let rawType = nonEmpty(query["type"]?.lowercased()), rawType != "tcp" else { return }
        let normalized = normalizeTransportType(rawType)
        server.transportType = normalized
        if normalized == "grpc" {
            server.grpcServiceName = nonEmpty(query["servicename"]) ?? nonEmpty(query["path"])
        } else {
            server.transportPath = nonEmpty(query["path"])
            server.transportHost = nonEmpty(query["host"])
        }
    }

    private static func normalizeTransportType(_ raw: String) -> String {
        switch raw.lowercased() {
        case "ws", "websocket": return "ws"
        case "grpc": return "grpc"
        case "h2", "http": return "http"
        case "httpupgrade": return "httpupgrade"
        default: return raw.lowercased()
        }
    }

    private static func parseALPN(_ raw: String?) -> [String]? {
        guard let raw = nonEmpty(raw) else { return nil }
        let values = raw.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        return values.isEmpty ? nil : values
    }

    private static func isTruthy(_ value: String?) -> Bool {
        guard let v = value?.lowercased() else { return false }
        return v == "1" || v == "true" || v == "yes"
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let value = value?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty else {
            return nil
        }
        return value
    }

    private static func stringValue(_ raw: Any?) -> String? {
        if let str = raw as? String { return str }
        if let num = raw as? NSNumber { return num.stringValue }
        return nil
    }

    private static func intValue(_ raw: Any?) -> Int? {
        if let num = raw as? Int { return num }
        if let num = raw as? NSNumber { return num.intValue }
        if let str = raw as? String { return Int(str) }
        return nil
    }

    // MARK: - Share-Link Export (Zero Logging)

    public static func export(_ server: ProxyServer) -> String? {
        guard server.isValid else { return nil }
        switch server.type {
        case .shadowsocks:
            return exportShadowsocks(server)
        case .vless:
            return exportVLESS(server)
        case .vmess:
            return exportVMess(server)
        case .trojan:
            return exportTrojan(server)
        case .hysteria2:
            return exportHysteria2(server)
        case .anytls:
            return exportAnyTLS(server)
        case .tuic:
            return exportTUIC(server)
        case .wireguard, .socks5, .http, .https:
            return nil
        }
    }

    private static func exportShadowsocks(_ server: ProxyServer) -> String? {
        guard let method = nonEmpty(server.method),
              let password = nonEmpty(server.password) else {
            return nil
        }
        let userInfo = Data("\(method):\(password)".utf8)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        var components = URLComponents()
        components.scheme = "ss"
        components.user = userInfo
        components.host = urlComponentsHost(server.host)
        components.port = Int(server.port)
        if let plugin = nonEmpty(server.plugin) {
            let pluginValue = nonEmpty(server.pluginOpts).map { "\(plugin);\($0)" } ?? plugin
            components.queryItems = [URLQueryItem(name: "plugin", value: pluginValue)]
        }
        components.fragment = server.name
        return components.string
    }

    private static func exportVLESS(_ server: ProxyServer) -> String? {
        guard let uuid = nonEmpty(server.uuid) else { return nil }
        var components = URLComponents()
        components.scheme = "vless"
        components.user = uuid
        components.host = urlComponentsHost(server.host)
        components.port = Int(server.port)

        var items: [URLQueryItem] = []
        if let pbk = nonEmpty(server.realityPublicKey) {
            items.append(URLQueryItem(name: "security", value: "reality"))
            items.append(URLQueryItem(name: "pbk", value: pbk))
            if let sid = nonEmpty(server.realityShortId) {
                items.append(URLQueryItem(name: "sid", value: sid))
            }
        } else if server.enableTLS {
            items.append(URLQueryItem(name: "security", value: "tls"))
        } else {
            items.append(URLQueryItem(name: "security", value: "none"))
        }
        if let flow = nonEmpty(server.flow) {
            items.append(URLQueryItem(name: "flow", value: flow))
        }
        if let sni = nonEmpty(server.serverName) {
            items.append(URLQueryItem(name: "sni", value: sni))
        }
        if let fp = nonEmpty(server.tlsFingerprint) {
            items.append(URLQueryItem(name: "fp", value: fp))
        }
        if let alpn = server.alpn, !alpn.isEmpty {
            items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
        }
        if server.allowInsecure {
            items.append(URLQueryItem(name: "allowInsecure", value: "1"))
        }
        appendTransportQueryItems(from: server, to: &items)
        components.queryItems = items.isEmpty ? nil : items
        components.fragment = server.name
        return components.string
    }

    private static func exportVMess(_ server: ProxyServer) -> String? {
        guard let uuid = nonEmpty(server.uuid) else { return nil }
        var dict: [String: Any] = [
            "v": "2",
            "ps": server.name,
            "add": server.host,
            "port": String(server.port),
            "id": uuid,
            "aid": String(server.alterId ?? 0),
            "scy": nonEmpty(server.security) ?? "auto",
            "net": nonEmpty(server.transportType) ?? "tcp",
            "type": "none",
            "tls": server.enableTLS ? "tls" : ""
        ]
        if let sni = nonEmpty(server.serverName) { dict["sni"] = sni }
        if let fp = nonEmpty(server.tlsFingerprint) { dict["fp"] = fp }
        if let alpn = server.alpn, !alpn.isEmpty { dict["alpn"] = alpn.joined(separator: ",") }
        if server.transportType == "grpc" {
            if let service = nonEmpty(server.grpcServiceName) { dict["path"] = service }
        } else {
            if let path = nonEmpty(server.transportPath) { dict["path"] = path }
            if let host = nonEmpty(server.transportHost) { dict["host"] = host }
        }
        guard let data = try? JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys]) else {
            return nil
        }
        return "vmess://\(data.base64EncodedString())"
    }

    private static func exportTrojan(_ server: ProxyServer) -> String? {
        guard let password = nonEmpty(server.password) else { return nil }
        var components = URLComponents()
        components.scheme = "trojan"
        components.user = password
        components.host = urlComponentsHost(server.host)
        components.port = Int(server.port)
        var items: [URLQueryItem] = []
        if let sni = nonEmpty(server.serverName) {
            items.append(URLQueryItem(name: "sni", value: sni))
        }
        if let fp = nonEmpty(server.tlsFingerprint) {
            items.append(URLQueryItem(name: "fp", value: fp))
        }
        if let alpn = server.alpn, !alpn.isEmpty {
            items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
        }
        if server.allowInsecure {
            items.append(URLQueryItem(name: "allowInsecure", value: "1"))
        }
        appendTransportQueryItems(from: server, to: &items)
        components.queryItems = items.isEmpty ? nil : items
        components.fragment = server.name
        return components.string
    }

    private static func exportHysteria2(_ server: ProxyServer) -> String? {
        guard let password = nonEmpty(server.password) else { return nil }
        var components = URLComponents()
        components.scheme = "hysteria2"
        components.user = password
        components.host = urlComponentsHost(server.host)
        components.port = Int(server.port)
        var items: [URLQueryItem] = []
        if let sni = nonEmpty(server.serverName) {
            items.append(URLQueryItem(name: "sni", value: sni))
        }
        if let alpn = server.alpn, !alpn.isEmpty {
            items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
        }
        if server.allowInsecure {
            items.append(URLQueryItem(name: "insecure", value: "1"))
        }
        if let obfs = nonEmpty(server.obfsType) {
            items.append(URLQueryItem(name: "obfs", value: obfs))
            if let obfsPassword = nonEmpty(server.obfsPassword) {
                items.append(URLQueryItem(name: "obfs-password", value: obfsPassword))
            }
        }
        if let rawPorts = server.serverPorts, let normalized = ProxyServer.normalizePortRanges(rawPorts) {
            let mportValue = normalized.ranges.map { $0.replacingOccurrences(of: ":", with: "-") }.joined(separator: ",")
            items.append(URLQueryItem(name: "mport", value: mportValue))
            if let interval = ProxyServer.normalizeHopInterval(server.hopInterval) {
                items.append(URLQueryItem(name: "hop-interval", value: interval))
            }
        }
        components.queryItems = items.isEmpty ? nil : items
        components.fragment = server.name
        return components.string
    }

    private static func exportAnyTLS(_ server: ProxyServer) -> String? {
        guard let password = nonEmpty(server.password) else { return nil }
        var components = URLComponents()
        components.scheme = "anytls"
        components.user = password
        components.host = urlComponentsHost(server.host)
        components.port = Int(server.port)
        var items: [URLQueryItem] = []
        if let sni = nonEmpty(server.serverName) {
            items.append(URLQueryItem(name: "sni", value: sni))
        }
        if let fp = nonEmpty(server.tlsFingerprint) {
            items.append(URLQueryItem(name: "fp", value: fp))
        }
        if let alpn = server.alpn, !alpn.isEmpty {
            items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
        }
        if server.allowInsecure {
            items.append(URLQueryItem(name: "insecure", value: "1"))
        }
        components.queryItems = items.isEmpty ? nil : items
        components.fragment = server.name
        return components.string
    }

    private static func exportTUIC(_ server: ProxyServer) -> String? {
        guard let uuid = nonEmpty(server.uuid),
              let password = nonEmpty(server.password) else {
            return nil
        }
        var components = URLComponents()
        components.scheme = "tuic"
        components.user = uuid
        components.password = password
        components.host = urlComponentsHost(server.host)
        components.port = Int(server.port)
        var items: [URLQueryItem] = []
        if let sni = nonEmpty(server.serverName) {
            items.append(URLQueryItem(name: "sni", value: sni))
        }
        if let alpn = server.alpn, !alpn.isEmpty {
            items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
        }
        if server.allowInsecure {
            items.append(URLQueryItem(name: "allow_insecure", value: "1"))
        }
        components.queryItems = items.isEmpty ? nil : items
        components.fragment = server.name
        return components.string
    }

    private static func appendTransportQueryItems(from server: ProxyServer, to items: inout [URLQueryItem]) {
        guard let type = nonEmpty(server.transportType)?.lowercased(), type != "tcp" else { return }
        items.append(URLQueryItem(name: "type", value: type))
        if type == "grpc" {
            if let service = nonEmpty(server.grpcServiceName) {
                items.append(URLQueryItem(name: "serviceName", value: service))
            }
        } else {
            if let path = nonEmpty(server.transportPath) {
                items.append(URLQueryItem(name: "path", value: path))
            }
            if let host = nonEmpty(server.transportHost) {
                items.append(URLQueryItem(name: "host", value: host))
            }
        }
    }

    fileprivate static func decodeBase64Public(_ string: String) -> String? {
        decodeBase64(string)
    }
}

// MARK: - Safe Deep-Link Parser

public struct RelayBoxPairPayload: Equatable, Sendable {
    public let url: URL
    public let name: String?
    public let spkiSHA256: String?

    public init(url: URL, name: String? = nil, spkiSHA256: String? = nil) {
        self.url = url
        self.name = name
        self.spkiSHA256 = spkiSHA256
    }
}

public struct RelayBoxSubscriptionSeed: Equatable, Sendable {
    public let url: URL
    public let name: String?

    public init(url: URL, name: String? = nil) {
        self.url = url
        self.name = name
    }
}

public enum DeepLinkAction: Equatable, Identifiable, Sendable {
    case importServer(ProxyServer)
    case importSubscription(URL)
    case syncSubscriptions([RelayBoxSubscriptionSeed])
    case pairRemoteNode(RelayBoxPairPayload)

    public var id: String {
        switch self {
        case .importServer(let server):
            return "server-\(server.id.uuidString)"
        case .importSubscription(let url):
            return "sub-\(AppGroupStorage.redactedHost(for: url))-\(url.absoluteString.hashValue)"
        case .syncSubscriptions(let seeds):
            return "sync-\(seeds.count)-\(seeds.map { $0.url.absoluteString }.joined(separator: ",").hashValue)"
        case .pairRemoteNode(let payload):
            return "pair-\(AppGroupStorage.redactedHost(for: payload.url))-\(payload.url.absoluteString.hashValue)"
        }
    }
}

/// Parses incoming URL schemes into pending import actions requiring explicit user confirmation.
/// Security invariant: reject oversized URLs (>64KB), reject non-HTTP(S) subscription URLs,
/// reject `relaybox://pair` payloads containing secrets/credentials, and never log raw incoming URLs.
public enum DeepLinkParser {
    public static let maxURLLength = 65_536
    private static let forbiddenPairQueryKeys: Set<String> = ["password", "pass", "pwd", "token", "cookie", "secret", "session", "csrf"]

    public static func parse(_ url: URL) -> DeepLinkAction? {
        let raw = url.absoluteString
        guard !raw.isEmpty, raw.utf8.count <= maxURLLength else { return nil }

        let scheme = url.scheme?.lowercased() ?? ""
        let directSchemes: Set<String> = ["ss", "vless", "vmess", "trojan", "hysteria2", "hy2", "anytls", "tuic"]
        if directSchemes.contains(scheme) {
            return ShareLinkParser.parse(raw).map { .importServer($0) }
        }

        if scheme == "sub" {
            let encoded = String(raw.dropFirst("sub://".count))
            guard let decoded = ShareLinkParser.decodeBase64Public(encoded)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  let subURL = validatedHTTPSubscriptionURL(decoded) else {
                return nil
            }
            return .importSubscription(subURL)
        }

        guard scheme == "relaybox" else { return nil }
        let host = url.host?.lowercased() ?? ""
        let components = URLComponents(url: url, resolvingAgainstBaseURL: false)

        if host == "open" {
            return nil
        }

        if host == "import" || host == "install-config" || host == "sub" {
            let items = components?.queryItems ?? []
            let urlParam = items.first(where: { $0.name.lowercased() == "url" })?.value
            guard let urlParam, let subURL = validatedHTTPSubscriptionURL(urlParam) else {
                return nil
            }
            if let rawName = items.first(where: { $0.name.lowercased() == "name" })?.value?
                .trimmingCharacters(in: .whitespacesAndNewlines),
               !rawName.isEmpty {
                return .syncSubscriptions([
                    RelayBoxSubscriptionSeed(url: subURL, name: String(rawName.prefix(60)))
                ])
            }
            return .importSubscription(subURL)
        }

        if host == "sync" {
            let items = components?.queryItems ?? []
            guard let encoded = items.first(where: { $0.name.lowercased() == "subs" })?.value?
                .trimmingCharacters(in: .whitespacesAndNewlines),
                  !encoded.isEmpty,
                  let decoded = ShareLinkParser.decodeBase64Public(encoded) else {
                return nil
            }
            struct RawSeed: Decodable {
                let url: String
                let name: String?
            }
            guard let rawSeeds = try? JSONDecoder().decode([RawSeed].self, from: Data(decoded.utf8)),
                  !rawSeeds.isEmpty,
                  rawSeeds.count <= 12 else {
                return nil
            }
            var validated: [RelayBoxSubscriptionSeed] = []
            for item in rawSeeds {
                guard let subURL = validatedHTTPSubscriptionURL(item.url) else {
                    return nil
                }
                let trimmedName = item.name?.trimmingCharacters(in: .whitespacesAndNewlines)
                let name = (trimmedName?.isEmpty == false) ? trimmedName.map { String($0.prefix(60)) } : nil
                validated.append(RelayBoxSubscriptionSeed(url: subURL, name: name))
            }
            return .syncSubscriptions(validated)
        }

        if host == "pair" {
            let items = components?.queryItems ?? []
            for item in items where forbiddenPairQueryKeys.contains(item.name.lowercased()) {
                return nil
            }
            guard let rawTarget = items.first(where: { $0.name.lowercased() == "url" })?.value,
                  let targetURL = validatedHTTPSPairURL(rawTarget) else {
                return nil
            }
            var validatedSPKI: String?
            if let rawSPKI = items.first(where: { $0.name.lowercased() == "spki" })?.value?
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased(),
               !rawSPKI.isEmpty {
                let hexSet = CharacterSet(charactersIn: "0123456789abcdef")
                guard rawSPKI.count == 64, rawSPKI.unicodeScalars.allSatisfy({ hexSet.contains($0) }) else {
                    return nil
                }
                validatedSPKI = rawSPKI
            }
            let rawName = items.first(where: { $0.name.lowercased() == "name" })?.value?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let name = (rawName?.isEmpty == false) ? rawName.map { String($0.prefix(60)) } : nil
            return .pairRemoteNode(RelayBoxPairPayload(url: targetURL, name: name, spkiSHA256: validatedSPKI))
        }

        if host == "add" {
            let prefix = "relaybox://add/"
            guard raw.lowercased().hasPrefix(prefix) else { return nil }
            let remainder = String(raw.dropFirst(prefix.count))
            guard !remainder.isEmpty else { return nil }
            let candidates = [
                remainder,
                remainder.removingPercentEncoding ?? remainder,
                ShareLinkParser.decodeBase64Public(remainder) ?? ""
            ]
            for candidate in candidates {
                let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { continue }
                if let server = ShareLinkParser.parse(trimmed) {
                    return .importServer(server)
                }
                if let subURL = validatedHTTPSubscriptionURL(trimmed) {
                    return .importSubscription(subURL)
                }
            }
        }

        return nil
    }

    private static func validatedHTTPSPairURL(_ raw: String) -> URL? {
        guard let components = URLComponents(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              components.scheme?.lowercased() == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil,
              components.password == nil,
              let url = components.url else {
            return nil
        }
        return url
    }

    private static func validatedHTTPSubscriptionURL(_ raw: String) -> URL? {
        guard let url = URL(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host, !host.isEmpty else {
            return nil
        }
        return url
    }
}
