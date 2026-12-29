import Foundation

extension ProfileImportParser {

    // MARK: - Clash / Mihomo YAML

    static func looksLikeClashYAML(_ content: String) -> Bool {
        for rawLine in content.components(separatedBy: .newlines) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            if rawLine.hasPrefix("proxies:") || rawLine.hasPrefix("Proxy:") || rawLine.hasPrefix("rules:") {
                return true
            }
        }
        return false
    }

    static func parseClashYAML(_ content: String) -> ProfileImportResult {
        let lines = content.components(separatedBy: .newlines)
        var section = ""
        var proxyLines: [String] = []
        var ruleLines: [String] = []

        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") {
                continue
            }
            let indent = leadingSpaces(in: line)
            if indent == 0 && !trimmed.hasPrefix("-") {
                if let colonIndex = trimmed.firstIndex(of: ":") {
                    let key = String(trimmed[..<colonIndex]).trimmingCharacters(in: .whitespaces)
                    section = key
                    continue
                }
            }

            if section == "proxies" || section == "Proxy" {
                proxyLines.append(line)
            } else if section == "rules" {
                ruleLines.append(line)
            }
        }

        let proxyMaps = parseYAMLSequenceOfMaps(lines: proxyLines, maxItems: maxServers)
        var servers: [ProxyServer] = []
        for map in proxyMaps {
            guard servers.count < maxServers else { break }
            if let server = parseClashProxy(map),
               (try? SingBoxConfigValidator.validate(server: server)) != nil {
                servers.append(server)
            }
        }

        let rules = parseClashRules(lines: ruleLines, maxItems: maxRules)
        return ProfileImportResult(format: .clashYAML, servers: servers, rules: rules)
    }

    private static func parseClashRules(lines: [String], maxItems: Int) -> [Rule] {
        var result: [Rule] = []
        for rawLine in lines {
            guard result.count < maxItems else { break }
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("-") else { continue }
            var body = String(trimmed.dropFirst()).trimmingCharacters(in: .whitespaces)
            body = stripQuotes(body)
            let parts = body.split(separator: ",", omittingEmptySubsequences: false)
                .map { String($0).trimmingCharacters(in: .whitespaces) }
            guard parts.count >= 2 else { continue }

            let rawType = parts[0].uppercased()
            guard let type = RuleType(rawValue: rawType) else { continue }

            let value: String
            let target: String
            if type == .match || type == .final {
                value = ""
                target = parts[1]
            } else {
                guard parts.count >= 3 else { continue }
                value = parts[1]
                target = parts[2]
            }

            let targetUpper = target.uppercased()
            let policy: RulePolicy
            if targetUpper == "DIRECT" {
                policy = .direct
            } else if targetUpper == "REJECT" || targetUpper == "REJECT-DROP" {
                policy = .reject
            } else {
                policy = .proxy
            }

            result.append(Rule(type: type, value: value, policy: policy))
        }
        return result
    }

    private static func parseClashProxy(_ dict: [String: Any]) -> ProxyServer? {
        guard let rawType = stringValue(dict["type"])?.lowercased() else { return nil }
        let tlsEnabled = boolValue(dict["tls"]) ?? false

        let proxyType: ProxyType
        switch rawType {
        case "ss", "shadowsocks": proxyType = .shadowsocks
        case "vless": proxyType = .vless
        case "vmess": proxyType = .vmess
        case "trojan": proxyType = .trojan
        case "hysteria2", "hy2": proxyType = .hysteria2
        case "anytls": proxyType = .anytls
        case "tuic": proxyType = .tuic
        case "wireguard": proxyType = .wireguard
        case "socks5": proxyType = .socks5
        case "http": proxyType = tlsEnabled ? .https : .http
        default: return nil
        }

        guard let host = nonEmpty(stringValue(dict["server"])) else {
            return nil
        }

        var normalizedServerPorts: [String]?
        var hopInterval: String?
        let port: UInt16
        if proxyType == .hysteria2,
           let rawPortsStr = nonEmpty(stringValue(dict["ports"])) {
            let parts = rawPortsStr.split(separator: ",").map { String($0) }
            if let parsedPorts = ProxyServer.normalizePortRanges(parts) {
                normalizedServerPorts = parsedPorts.ranges
                hopInterval = ProxyServer.normalizeHopInterval(stringValue(dict["hop-interval"]))
                if let portInt = intValue(dict["port"]), let explicit = UInt16(exactly: portInt), explicit > 0 {
                    port = explicit
                } else {
                    port = parsedPorts.firstPort
                }
            } else {
                guard let portInt = intValue(dict["port"]), let parsedPort = UInt16(exactly: portInt), parsedPort > 0 else {
                    return nil
                }
                port = parsedPort
            }
        } else {
            guard let portInt = intValue(dict["port"]),
                  let parsedPort = UInt16(exactly: portInt),
                  parsedPort > 0 else {
                return nil
            }
            port = parsedPort
        }

        let name = nonEmpty(stringValue(dict["name"])) ?? "\(proxyType.rawValue)-\(host)"
        var server = ProxyServer(name: name, type: proxyType, host: host, port: port)
        server.serverPorts = normalizedServerPorts
        server.hopInterval = hopInterval
        if proxyType == .anytls {
            server.anytlsIdleSessionCheckInterval = nonEmpty(stringValue(dict["idle-session-check-interval"]))
            server.anytlsIdleSessionTimeout = nonEmpty(stringValue(dict["idle-session-timeout"]))
            server.anytlsMinIdleSession = intValue(dict["min-idle-session"])
        }

        server.method = nonEmpty(stringValue(dict["cipher"])) ?? nonEmpty(stringValue(dict["method"]))
        server.password = nonEmpty(stringValue(dict["password"]))
        server.userName = nonEmpty(stringValue(dict["username"]))
        server.uuid = nonEmpty(stringValue(dict["uuid"]))
        server.flow = nonEmpty(stringValue(dict["flow"]))
        server.security = nonEmpty(stringValue(dict["cipher"])) ?? nonEmpty(stringValue(dict["security"]))
        server.alterId = intValue(dict["alterId"]) ?? intValue(dict["alter-id"])

        server.enableTLS = tlsEnabled || proxyType == .trojan || proxyType == .hysteria2 || proxyType == .anytls || proxyType == .tuic || proxyType == .https
        server.allowInsecure = boolValue(dict["skip-cert-verify"]) ?? false
        server.serverName = nonEmpty(stringValue(dict["servername"])) ?? nonEmpty(stringValue(dict["sni"]))
        server.tlsFingerprint = nonEmpty(stringValue(dict["client-fingerprint"]))
        server.alpn = stringArray(dict["alpn"])

        if let realityOpts = dict["reality-opts"] as? [String: Any] {
            server.realityPublicKey = nonEmpty(stringValue(realityOpts["public-key"]))
            server.realityShortId = nonEmpty(stringValue(realityOpts["short-id"]))
            if server.realityPublicKey != nil {
                server.enableTLS = true
            }
        }

        if let obfs = nonEmpty(stringValue(dict["obfs"])) {
            server.obfsType = obfs.lowercased()
            server.obfsPassword = nonEmpty(stringValue(dict["obfs-password"]))
        }

        server.upMbps = parseMbps(dict["up"])
        server.downMbps = parseMbps(dict["down"])

        if proxyType == .wireguard {
            server.wgPrivateKey = nonEmpty(stringValue(dict["private-key"]))
            server.wgPeerPublicKey = nonEmpty(stringValue(dict["public-key"]))
            server.wgPreSharedKey = nonEmpty(stringValue(dict["pre-shared-key"]))
            server.wgMTU = intValue(dict["mtu"])
            var wgAddresses: [String] = []
            if let ip = nonEmpty(stringValue(dict["ip"])) {
                wgAddresses.append(ip.contains("/") ? ip : "\(ip)/32")
            }
            if let ipv6 = nonEmpty(stringValue(dict["ipv6"])) {
                wgAddresses.append(ipv6.contains("/") ? ipv6 : "\(ipv6)/128")
            }
            server.wgLocalAddress = wgAddresses.isEmpty ? nil : wgAddresses
            if let reserved = intArray(dict["reserved"]), reserved.count == 3 {
                server.wgReserved = reserved
            }
        }

        if let plugin = nonEmpty(stringValue(dict["plugin"])) {
            server.plugin = plugin
            if let optsDict = dict["plugin-opts"] as? [String: Any] {
                server.pluginOpts = serializePluginOpts(optsDict)
            } else if let optsStr = nonEmpty(stringValue(dict["plugin-opts"])) {
                server.pluginOpts = optsStr
            }
        }

        if let network = nonEmpty(stringValue(dict["network"]))?.lowercased(), network != "tcp" {
            server.transportType = normalizeTransportType(network)
            switch server.transportType {
            case "ws", "httpupgrade":
                if let wsOpts = dict["ws-opts"] as? [String: Any] {
                    server.transportPath = nonEmpty(stringValue(wsOpts["path"]))
                    if let headers = wsOpts["headers"] as? [String: Any] {
                        server.transportHost = headerValue(headers, named: "host")
                    }
                }
            case "grpc":
                if let grpcOpts = dict["grpc-opts"] as? [String: Any] {
                    server.grpcServiceName = nonEmpty(stringValue(grpcOpts["grpc-service-name"]))
                }
            case "http":
                if let h2Opts = dict["h2-opts"] as? [String: Any] {
                    server.transportPath = nonEmpty(stringValue(h2Opts["path"]))
                    server.transportHost = stringArray(h2Opts["host"])?.first
                } else if let httpOpts = dict["http-opts"] as? [String: Any] {
                    server.transportPath = stringArray(httpOpts["path"])?.first
                    if let headers = httpOpts["headers"] as? [String: Any] {
                        server.transportHost = headerValue(headers, named: "host")
                    }
                }
            default:
                break
            }
        }

        return server
    }

    // MARK: - Minimal Quote-Aware YAML Parser (Block + Inline Flow)

    private static func parseYAMLSequenceOfMaps(lines: [String], maxItems: Int) -> [[String: Any]] {
        var items: [[String: Any]] = []
        var index = 0

        while index < lines.count && items.count < maxItems {
            let line = lines[index]
            let stripped = stripInlineComment(line).trimmingCharacters(in: .whitespaces)
            guard !stripped.isEmpty else {
                index += 1
                continue
            }

            guard stripped.hasPrefix("-") else {
                index += 1
                continue
            }

            let dashIndent = leadingSpaces(in: line)
            let afterDash = String(stripped.dropFirst()).trimmingCharacters(in: .whitespaces)

            if afterDash.hasPrefix("{") {
                var flowParser = YAMLFlowParser(afterDash)
                if let dict = flowParser.parseValue() as? [String: Any] {
                    items.append(dict)
                }
                index += 1
                continue
            }

            var blockLines: [(indent: Int, content: String)] = []
            if !afterDash.isEmpty {
                blockLines.append((dashIndent + 2, afterDash))
            }

            index += 1
            while index < lines.count {
                let nextLine = lines[index]
                let nextStripped = stripInlineComment(nextLine).trimmingCharacters(in: .whitespaces)
                if nextStripped.isEmpty {
                    index += 1
                    continue
                }
                let nextIndent = leadingSpaces(in: nextLine)
                if nextIndent <= dashIndent && nextStripped.hasPrefix("-") {
                    break
                }
                if nextIndent <= dashIndent && !nextStripped.hasPrefix("-") {
                    break
                }
                blockLines.append((nextIndent, nextStripped))
                index += 1
            }

            if !blockLines.isEmpty {
                let baseIndent = blockLines.map(\.indent).min() ?? (dashIndent + 2)
                var blockIdx = 0
                let dict = parseYAMLBlockMap(lines: blockLines, index: &blockIdx, minIndent: baseIndent, depth: 0)
                if !dict.isEmpty {
                    items.append(dict)
                }
            }
        }

        return items
    }

    private static func parseYAMLBlockMap(
        lines: [(indent: Int, content: String)],
        index: inout Int,
        minIndent: Int,
        depth: Int
    ) -> [String: Any] {
        guard depth <= 4 else { return [:] }
        var map: [String: Any] = [:]

        while index < lines.count {
            let current = lines[index]
            if current.indent < minIndent {
                break
            }
            if current.content.hasPrefix("-") {
                break
            }
            guard let (key, rawValue) = splitYAMLKeyValue(current.content) else {
                index += 1
                continue
            }

            index += 1
            if rawValue.isEmpty {
                if index < lines.count {
                    let childIndent = lines[index].indent
                    if childIndent > current.indent {
                        if lines[index].content.hasPrefix("-") {
                            map[key] = parseYAMLBlockList(lines: lines, index: &index, minIndent: childIndent)
                        } else {
                            map[key] = parseYAMLBlockMap(lines: lines, index: &index, minIndent: childIndent, depth: depth + 1)
                        }
                    } else if childIndent == current.indent && lines[index].content.hasPrefix("-") {
                        // PyYAML emits block sequence items at the same indentation as the mapping key (indentless sequences).
                        map[key] = parseYAMLBlockList(lines: lines, index: &index, minIndent: childIndent)
                    }
                }
            } else {
                map[key] = parseYAMLScalarOrFlow(rawValue)
            }
        }

        return map
    }

    private static func parseYAMLBlockList(
        lines: [(indent: Int, content: String)],
        index: inout Int,
        minIndent: Int
    ) -> [Any] {
        var list: [Any] = []
        while index < lines.count {
            let current = lines[index]
            if current.indent < minIndent || !current.content.hasPrefix("-") {
                break
            }
            let itemText = String(current.content.dropFirst()).trimmingCharacters(in: .whitespaces)
            list.append(parseYAMLScalarOrFlow(itemText))
            index += 1
        }
        return list
    }

    private static func splitYAMLKeyValue(_ line: String) -> (String, String)? {
        var inSingle = false
        var inDouble = false
        var escaped = false

        for idx in line.indices {
            let ch = line[idx]
            if escaped {
                escaped = false
                continue
            }
            if inDouble && ch == "\\" {
                escaped = true
                continue
            }
            if ch == "'" && !inDouble {
                inSingle.toggle()
                continue
            }
            if ch == "\"" && !inSingle {
                inDouble.toggle()
                continue
            }
            if ch == ":" && !inSingle && !inDouble {
                let nextIdx = line.index(after: idx)
                if nextIdx == line.endIndex || line[nextIdx].isWhitespace {
                    let key = stripQuotes(String(line[..<idx]).trimmingCharacters(in: .whitespaces))
                    let value = String(line[nextIdx...]).trimmingCharacters(in: .whitespaces)
                    return key.isEmpty ? nil : (key, value)
                }
            }
        }
        return nil
    }

    private static func parseYAMLScalarOrFlow(_ raw: String) -> Any {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("{") || trimmed.hasPrefix("[") {
            var parser = YAMLFlowParser(trimmed)
            if let value = parser.parseValue() {
                return value
            }
        }
        return parseScalar(trimmed)
    }

    private static func parseScalar(_ raw: String) -> Any {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        if (trimmed.hasPrefix("\"") && trimmed.hasSuffix("\"") && trimmed.count >= 2) ||
            (trimmed.hasPrefix("'") && trimmed.hasSuffix("'") && trimmed.count >= 2) {
            return unquote(trimmed)
        }
        switch trimmed.lowercased() {
        case "true", "yes": return true
        case "false", "no": return false
        case "null", "~": return NSNull()
        default: break
        }
        if let intVal = Int(trimmed) {
            // Preserve leading-zero numeric tokens (e.g. Reality short-id "01234567") as strings.
            if trimmed.count > 1 && (trimmed.hasPrefix("0") || trimmed.hasPrefix("-0")) {
                return trimmed
            }
            return intVal
        }
        return trimmed
    }

    private static func stripInlineComment(_ line: String) -> String {
        var inSingle = false
        var inDouble = false
        var escaped = false

        var prevWasWhitespace = true
        for idx in line.indices {
            let ch = line[idx]
            if escaped {
                escaped = false
                prevWasWhitespace = false
                continue
            }
            if inDouble && ch == "\\" {
                escaped = true
                prevWasWhitespace = false
                continue
            }
            if ch == "'" && !inDouble {
                inSingle.toggle()
            } else if ch == "\"" && !inSingle {
                inDouble.toggle()
            } else if ch == "#" && !inSingle && !inDouble && prevWasWhitespace {
                return String(line[..<idx])
            }
            prevWasWhitespace = ch.isWhitespace
        }
        return line
    }

    private struct YAMLFlowParser {
        private let scalars: [Character]
        private var pos = 0

        init(_ input: String) {
            self.scalars = Array(input)
        }

        mutating func parseValue(depth: Int = 0) -> Any? {
            guard depth <= 8 else { return nil }
            skipWhitespace()
            guard pos < scalars.count else { return nil }
            switch scalars[pos] {
            case "{":
                return parseObject(depth: depth + 1)
            case "[":
                return parseArray(depth: depth + 1)
            case "\"", "'":
                return parseQuotedString()
            default:
                return parseBareValue()
            }
        }

        private mutating func parseObject(depth: Int) -> [String: Any] {
            var dict: [String: Any] = [:]
            pos += 1 // skip '{'
            skipWhitespace()
            if pos < scalars.count && scalars[pos] == "}" {
                pos += 1
                return dict
            }

            while pos < scalars.count {
                skipWhitespace()
                guard let key = parseKey() else { break }
                skipWhitespace()
                guard pos < scalars.count && scalars[pos] == ":" else { break }
                pos += 1 // skip ':'
                skipWhitespace()
                if let value = parseValue(depth: depth) {
                    dict[key] = value
                }
                skipWhitespace()
                if pos < scalars.count && scalars[pos] == "," {
                    pos += 1
                    continue
                }
                if pos < scalars.count && scalars[pos] == "}" {
                    pos += 1
                    break
                }
                break
            }
            return dict
        }

        private mutating func parseArray(depth: Int) -> [Any] {
            var array: [Any] = []
            pos += 1 // skip '['
            skipWhitespace()
            if pos < scalars.count && scalars[pos] == "]" {
                pos += 1
                return array
            }

            while pos < scalars.count {
                skipWhitespace()
                if let value = parseValue(depth: depth) {
                    array.append(value)
                }
                skipWhitespace()
                if pos < scalars.count && scalars[pos] == "," {
                    pos += 1
                    continue
                }
                if pos < scalars.count && scalars[pos] == "]" {
                    pos += 1
                    break
                }
                break
            }
            return array
        }

        private mutating func parseKey() -> String? {
            if pos < scalars.count && (scalars[pos] == "\"" || scalars[pos] == "'") {
                return parseQuotedString()
            }
            let start = pos
            while pos < scalars.count {
                let ch = scalars[pos]
                if ch == ":" || ch == "}" || ch == "," {
                    break
                }
                pos += 1
            }
            let key = String(scalars[start..<pos]).trimmingCharacters(in: .whitespaces)
            return key.isEmpty ? nil : key
        }

        private mutating func parseQuotedString() -> String {
            let quote = scalars[pos]
            pos += 1
            var result = ""
            while pos < scalars.count {
                let ch = scalars[pos]
                if quote == "\"" && ch == "\\" && pos + 1 < scalars.count {
                    pos += 1
                    result.append(scalars[pos])
                    pos += 1
                    continue
                }
                if quote == "'" && ch == "'" && pos + 1 < scalars.count && scalars[pos + 1] == "'" {
                    result.append("'")
                    pos += 2
                    continue
                }
                if ch == quote {
                    pos += 1
                    break
                }
                result.append(ch)
                pos += 1
            }
            return result
        }

        private mutating func parseBareValue() -> Any {
            let start = pos
            while pos < scalars.count {
                let ch = scalars[pos]
                if ch == "," || ch == "}" || ch == "]" {
                    break
                }
                pos += 1
            }
            let token = String(scalars[start..<pos]).trimmingCharacters(in: .whitespaces)
            return ProfileImportParser.parseScalar(token)
        }

        private mutating func skipWhitespace() {
            while pos < scalars.count && scalars[pos].isWhitespace {
                pos += 1
            }
        }
    }

    // MARK: - Clash YAML Utilities

    private static func leadingSpaces(in line: String) -> Int {
        var count = 0
        for ch in line {
            if ch == " " { count += 1 }
            else if ch == "\t" { count += 2 }
            else { break }
        }
        return count
    }

    private static func stripQuotes(_ value: String) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespaces)
        if (trimmed.hasPrefix("\"") && trimmed.hasSuffix("\"") && trimmed.count >= 2) ||
            (trimmed.hasPrefix("'") && trimmed.hasSuffix("'") && trimmed.count >= 2) {
            return unquote(trimmed)
        }
        return trimmed
    }

    private static func unquote(_ value: String) -> String {
        let quote = value.first
        let inner = String(value.dropFirst().dropLast())
        if quote == "\"" {
            return inner
                .replacingOccurrences(of: "\\\"", with: "\"")
                .replacingOccurrences(of: "\\\\", with: "\\")
        }
        return inner.replacingOccurrences(of: "''", with: "'")
    }

    private static func serializePluginOpts(_ dict: [String: Any]) -> String? {
        let pairs = dict.keys.sorted().compactMap { key -> String? in
            guard let val = stringValue(dict[key]) else { return nil }
            return "\(key)=\(val)"
        }
        return pairs.isEmpty ? nil : pairs.joined(separator: ";")
    }

    private static func parseMbps(_ raw: Any?) -> Int? {
        if let num = intValue(raw) { return num > 0 ? num : nil }
        guard let str = nonEmpty(stringValue(raw)) else { return nil }
        let digits = str.prefix(while: { $0.isNumber })
        guard let val = Int(digits), val > 0 else { return nil }
        return val
    }
}
