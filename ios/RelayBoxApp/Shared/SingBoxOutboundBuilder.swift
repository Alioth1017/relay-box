import Foundation

extension SingBoxConfigBuilder {

    // MARK: - Outbounds & Endpoints

    struct CompiledNodes {
        let allTags: [String]
        let autoTags: [String]
        let outbounds: [SingBoxOutbound]
        let endpoints: [SingBoxEndpoint]
        let selectableWARPTag: String?
    }

    static func compileNodes(from input: SingBoxCompileInput) -> CompiledNodes {
        let maxCount = max(1, input.options.maxCompiledOutbounds)
        var seenIds = Set<UUID>()
        var ordered: [ProxyServer] = []

        func appendIfValid(_ server: ProxyServer) {
            guard ordered.count < maxCount else { return }
            guard seenIds.insert(server.id).inserted else { return }
            guard (try? SingBoxConfigValidator.validate(server: server)) != nil else { return }
            ordered.append(server)
        }

        appendIfValid(input.selectedServer)

        // Prioritize selected server's detour target so chaining works even with large candidate lists.
        if let detourID = input.selectedServer.detourServerId,
           let detourServer = input.candidateServers.first(where: { $0.id == detourID }) {
            appendIfValid(detourServer)
        }

        for candidate in input.candidateServers {
            guard ordered.count < maxCount else { break }
            appendIfValid(candidate)
        }

        let serverByID = Dictionary(uniqueKeysWithValues: ordered.map { ($0.id, $0) })
        let activeWARP: WARPConfig? = (input.options.warp?.enabled == true && input.options.warp?.isConfigured == true)
            ? input.options.warp
            : nil
        let selectedTag = outboundTag(for: input.selectedServer.id)

        func resolvedDetourTag(for server: ProxyServer) -> String? {
            if let targetID = server.detourServerId,
               targetID != server.id,
               let target = serverByID[targetID],
               target.detourServerId != server.id {
                return outboundTag(for: targetID)
            }
            if activeWARP?.mode == .warpOverProxy {
                return warpEndpointTag
            }
            return nil
        }

        var allTags: [String] = []
        var scopedTags: [String] = []
        var outbounds: [SingBoxOutbound] = []
        var endpoints: [SingBoxEndpoint] = []
        let autoScopeSubId = input.options.autoScopeSubscriptionId

        for server in ordered {
            let tag = outboundTag(for: server.id)
            let detourTag = resolvedDetourTag(for: server)
            if server.type == .wireguard {
                if let endpoint = makeWireGuardEndpoint(server: server, tag: tag, detour: detourTag) {
                    endpoints.append(endpoint)
                    allTags.append(tag)
                    if let autoScopeSubId, server.subscriptionId == autoScopeSubId {
                        scopedTags.append(tag)
                    }
                }
            } else if let outbound = makeNodeOutbound(
                server: server,
                tag: tag,
                // WireGuard outer transport uses UDP; keep UDP enabled on the selected carrier outbound.
                udpForwarding: input.udpForwarding || (activeWARP?.mode == .proxyOverWarp && server.id == input.selectedServer.id),
                detour: detourTag,
                options: input.options
            ) {
                outbounds.append(outbound)
                allTags.append(tag)
                if let autoScopeSubId, server.subscriptionId == autoScopeSubId {
                    scopedTags.append(tag)
                }
            }
        }

        var selectableWARPTag: String? = nil
        if let warp = activeWARP {
            let warpDetour: String? = (warp.mode == .proxyOverWarp) ? selectedTag : nil
            let validAddresses = warp.localAddresses
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            let peer = SingBoxWireGuardPeer(
                address: warp.endpointHost.trimmingCharacters(in: .whitespacesAndNewlines),
                port: Int(warp.endpointPort),
                publicKey: warp.peerPublicKey.trimmingCharacters(in: .whitespacesAndNewlines),
                preSharedKey: nil,
                allowedIPs: ["0.0.0.0/0", "::/0"],
                reserved: warp.reserved.flatMap { $0.count == 3 ? $0 : nil }
            )
            endpoints.append(SingBoxEndpoint(
                type: "wireguard",
                tag: warpEndpointTag,
                address: validAddresses,
                privateKey: warp.privateKey.trimmingCharacters(in: .whitespacesAndNewlines),
                mtu: 1280,
                peers: [peer],
                detour: warpDetour
            ))
            if warp.mode == .proxyOverWarp || warp.mode == .standalone {
                selectableWARPTag = warpEndpointTag
            }
        }

        let autoTags = (autoScopeSubId != nil && !scopedTags.isEmpty) ? scopedTags : allTags
        return CompiledNodes(
            allTags: allTags,
            autoTags: autoTags,
            outbounds: outbounds,
            endpoints: endpoints,
            selectableWARPTag: selectableWARPTag
        )
    }

    private static func makeWireGuardEndpoint(server: ProxyServer, tag: String, detour: String?) -> SingBoxEndpoint? {
        guard let privateKey = nonEmpty(server.wgPrivateKey),
              let peerPublicKey = nonEmpty(server.wgPeerPublicKey) else {
            return nil
        }
        let addresses = (server.wgLocalAddress ?? [])
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !addresses.isEmpty else { return nil }

        let reserved = server.wgReserved.flatMap { $0.count == 3 ? $0 : nil }
        let peer = SingBoxWireGuardPeer(
            address: server.host,
            port: Int(server.port),
            publicKey: peerPublicKey,
            preSharedKey: nonEmpty(server.wgPreSharedKey),
            allowedIPs: ["0.0.0.0/0", "::/0"],
            reserved: reserved
        )
        return SingBoxEndpoint(
            type: "wireguard",
            tag: tag,
            address: addresses,
            privateKey: privateKey,
            mtu: server.wgMTU.flatMap { $0 > 0 ? $0 : nil },
            peers: [peer],
            detour: detour
        )
    }

    static func makeSelectorOutbound(members: [String], defaultTag: String) -> SingBoxOutbound {
        SingBoxOutbound(
            type: "selector",
            tag: proxyGroupTag,
            outbounds: members,
            default: defaultTag,
            url: nil,
            interval: nil,
            tolerance: nil,
            interruptExistConnections: true,
            server: nil,
            serverPort: nil,
            network: nil,
            method: nil,
            password: nil,
            username: nil,
            uuid: nil,
            flow: nil,
            security: nil,
            alterId: nil,
            plugin: nil,
            pluginOpts: nil,
            upMbps: nil,
            downMbps: nil,
            obfs: nil,
            tls: nil,
            transport: nil,
            multiplex: nil,
            detour: nil
        )
    }

    static func makeURLTestOutbound(members: [String], url: String = URLTestProbePreset.gstatic.rawValue) -> SingBoxOutbound {
        SingBoxOutbound(
            type: "urltest",
            tag: autoGroupTag,
            outbounds: members,
            default: nil,
            url: URLTestProbePreset.normalize(url),
            interval: "5m",
            tolerance: 50,
            idleTimeout: "30m",
            server: nil,
            serverPort: nil,
            network: nil,
            method: nil,
            password: nil,
            username: nil,
            uuid: nil,
            flow: nil,
            security: nil,
            alterId: nil,
            plugin: nil,
            pluginOpts: nil,
            upMbps: nil,
            downMbps: nil,
            obfs: nil,
            tls: nil,
            transport: nil,
            multiplex: nil,
            detour: nil
        )
    }

    static func makeDirectOutbound() -> SingBoxOutbound {
        SingBoxOutbound(
            type: "direct",
            tag: directOutboundTag,
            outbounds: nil,
            default: nil,
            url: nil,
            interval: nil,
            tolerance: nil,
            server: nil,
            serverPort: nil,
            network: nil,
            method: nil,
            password: nil,
            username: nil,
            uuid: nil,
            flow: nil,
            security: nil,
            alterId: nil,
            plugin: nil,
            pluginOpts: nil,
            upMbps: nil,
            downMbps: nil,
            obfs: nil,
            tls: nil,
            transport: nil,
            multiplex: nil,
            detour: nil
        )
    }

    private static func makeMultiplex(for server: ProxyServer, options: SingBoxCompileOptions) -> SingBoxMultiplex? {
        let enabled = server.enableMultiplex || options.globalMuxEnabled
        guard enabled else { return nil }
        switch server.type {
        case .shadowsocks, .vmess, .trojan:
            break
        case .vless:
            // sing-box forbids multiplex together with xtls-rprx-vision / flow.
            guard nonEmpty(server.flow) == nil else { return nil }
        default:
            return nil
        }
        let proto = (server.enableMultiplex ? nonEmpty(server.multiplexProtocol) : nonEmpty(options.globalMuxProtocol))?.lowercased() ?? "h2mux"
        let validProto = ["h2mux", "smux", "yamux"].contains(proto) ? proto : "h2mux"
        let padding = server.enableMultiplex ? server.multiplexPadding : options.globalMuxPadding
        return SingBoxMultiplex(
            enabled: true,
            protocol: validProto,
            maxConnections: 4,
            minStreams: 4,
            padding: padding ? true : nil
        )
    }

    private static func makeNodeOutbound(
        server: ProxyServer,
        tag: String,
        udpForwarding: Bool,
        detour: String? = nil,
        options: SingBoxCompileOptions
    ) -> SingBoxOutbound? {
        let network: String? = udpForwarding ? nil : "tcp"
        let tls = makeTLS(for: server, allowFragment: true, options: options)
        let transport = makeTransport(for: server)
        let multiplex = makeMultiplex(for: server, options: options)

        switch server.type {
        case .shadowsocks:
            return SingBoxOutbound(
                type: "shadowsocks",
                tag: tag,
                outbounds: nil,
                default: nil,
                url: nil,
                interval: nil,
                tolerance: nil,
                server: server.host,
                serverPort: Int(server.port),
                network: network,
                method: server.method,
                password: server.password,
                username: nil,
                uuid: nil,
                flow: nil,
                security: nil,
                alterId: nil,
                plugin: nonEmpty(server.plugin),
                pluginOpts: nonEmpty(server.pluginOpts),
                upMbps: nil,
                downMbps: nil,
                obfs: nil,
                tls: nil,
                transport: nil,
                multiplex: multiplex,
                detour: detour
            )
        case .vless:
            return SingBoxOutbound(
                type: "vless",
                tag: tag,
                outbounds: nil,
                default: nil,
                url: nil,
                interval: nil,
                tolerance: nil,
                server: server.host,
                serverPort: Int(server.port),
                network: network,
                method: nil,
                password: nil,
                username: nil,
                uuid: server.uuid,
                flow: nonEmpty(server.flow),
                security: nil,
                alterId: nil,
                plugin: nil,
                pluginOpts: nil,
                upMbps: nil,
                downMbps: nil,
                obfs: nil,
                tls: tls,
                transport: transport,
                multiplex: multiplex,
                detour: detour
            )
        case .vmess:
            return SingBoxOutbound(
                type: "vmess",
                tag: tag,
                outbounds: nil,
                default: nil,
                url: nil,
                interval: nil,
                tolerance: nil,
                server: server.host,
                serverPort: Int(server.port),
                network: network,
                method: nil,
                password: nil,
                username: nil,
                uuid: server.uuid,
                flow: nil,
                security: nonEmpty(server.security) ?? "auto",
                alterId: server.alterId ?? 0,
                plugin: nil,
                pluginOpts: nil,
                upMbps: nil,
                downMbps: nil,
                obfs: nil,
                tls: tls,
                transport: transport,
                multiplex: multiplex,
                detour: detour
            )
        case .trojan:
            return SingBoxOutbound(
                type: "trojan",
                tag: tag,
                outbounds: nil,
                default: nil,
                url: nil,
                interval: nil,
                tolerance: nil,
                server: server.host,
                serverPort: Int(server.port),
                network: network,
                method: nil,
                password: server.password,
                username: nil,
                uuid: nil,
                flow: nil,
                security: nil,
                alterId: nil,
                plugin: nil,
                pluginOpts: nil,
                upMbps: nil,
                downMbps: nil,
                obfs: nil,
                tls: makeTLS(for: server, forceEnabled: true, allowFragment: true, options: options),
                transport: transport,
                multiplex: multiplex,
                detour: detour
            )
        case .hysteria2:
            let obfs: SingBoxObfs?
            if let obfsType = nonEmpty(server.obfsType) {
                obfs = SingBoxObfs(type: obfsType, password: nonEmpty(server.obfsPassword))
            } else {
                obfs = nil
            }
            let hopping = server.serverPorts.flatMap { ProxyServer.normalizePortRanges($0) }
            let resolvedServerPort: Int? = (hopping != nil) ? nil : Int(server.port)
            let resolvedServerPorts: [String]? = hopping?.ranges
            let resolvedHopInterval: String? = (hopping != nil) ? ProxyServer.normalizeHopInterval(server.hopInterval) : nil
            return SingBoxOutbound(
                type: "hysteria2",
                tag: tag,
                server: server.host,
                serverPort: resolvedServerPort,
                serverPorts: resolvedServerPorts,
                hopInterval: resolvedHopInterval,
                password: server.password,
                upMbps: server.upMbps,
                downMbps: server.downMbps,
                obfs: obfs,
                tls: makeTLS(for: server, forceEnabled: true, allowFragment: false, options: options),
                detour: detour
            )
        case .anytls:
            return SingBoxOutbound(
                type: "anytls",
                tag: tag,
                server: server.host,
                serverPort: Int(server.port),
                password: server.password,
                idleSessionCheckInterval: nonEmpty(server.anytlsIdleSessionCheckInterval),
                idleSessionTimeout: nonEmpty(server.anytlsIdleSessionTimeout),
                minIdleSession: server.anytlsMinIdleSession.flatMap { $0 >= 0 ? $0 : nil },
                tls: makeTLS(for: server, forceEnabled: true, allowFragment: true, options: options),
                detour: detour
            )
        case .tuic:
            return SingBoxOutbound(
                type: "tuic",
                tag: tag,
                outbounds: nil,
                default: nil,
                url: nil,
                interval: nil,
                tolerance: nil,
                server: server.host,
                serverPort: Int(server.port),
                network: nil,
                method: nil,
                password: server.password,
                username: nil,
                uuid: nonEmpty(server.uuid),
                flow: nil,
                security: nil,
                alterId: nil,
                plugin: nil,
                pluginOpts: nil,
                upMbps: nil,
                downMbps: nil,
                obfs: nil,
                tls: makeTLS(for: server, forceEnabled: true, allowFragment: false, options: options),
                transport: nil,
                multiplex: nil,
                detour: detour
            )
        case .socks5:
            return SingBoxOutbound(
                type: "socks",
                tag: tag,
                outbounds: nil,
                default: nil,
                url: nil,
                interval: nil,
                tolerance: nil,
                server: server.host,
                serverPort: Int(server.port),
                network: network,
                method: nil,
                password: nonEmpty(server.password),
                username: nonEmpty(server.userName),
                uuid: nil,
                flow: nil,
                security: nil,
                alterId: nil,
                plugin: nil,
                pluginOpts: nil,
                upMbps: nil,
                downMbps: nil,
                obfs: nil,
                tls: nil,
                transport: nil,
                multiplex: nil,
                detour: detour
            )
        case .http, .https:
            let useTLS = server.type == .https || server.enableTLS
            return SingBoxOutbound(
                type: "http",
                tag: tag,
                outbounds: nil,
                default: nil,
                url: nil,
                interval: nil,
                tolerance: nil,
                server: server.host,
                serverPort: Int(server.port),
                network: nil,
                method: nil,
                password: nonEmpty(server.password),
                username: nonEmpty(server.userName),
                uuid: nil,
                flow: nil,
                security: nil,
                alterId: nil,
                plugin: nil,
                pluginOpts: nil,
                upMbps: nil,
                downMbps: nil,
                obfs: nil,
                tls: useTLS ? makeTLS(for: server, forceEnabled: true, allowFragment: true, options: options) : nil,
                transport: nil,
                multiplex: nil,
                detour: detour
            )
        case .wireguard:
            return nil
        }
    }

    private static func makeTLS(
        for server: ProxyServer,
        forceEnabled: Bool = false,
        allowFragment: Bool = false,
        options: SingBoxCompileOptions
    ) -> SingBoxTLS? {
        let shouldEnable = forceEnabled || server.enableTLS || nonEmpty(server.realityPublicKey) != nil
        guard shouldEnable else { return nil }

        let utls: SingBoxUTLS?
        if let fp = nonEmpty(server.tlsFingerprint) {
            utls = SingBoxUTLS(enabled: true, fingerprint: fp)
        } else {
            utls = nil
        }

        let reality: SingBoxReality?
        if let pbk = nonEmpty(server.realityPublicKey) {
            reality = SingBoxReality(
                enabled: true,
                publicKey: pbk,
                shortId: nonEmpty(server.realityShortId)
            )
        } else {
            reality = nil
        }

        let canFragment = allowFragment && reality == nil
        let wantFragment = server.tlsFragment || options.globalTLSFragment
        let wantRecordFragment = server.tlsRecordFragment || options.globalTLSRecordFragment
        let fragment = (canFragment && wantFragment) ? true : nil
        let fragmentFallbackDelay = (canFragment && wantFragment) ? "500ms" : nil
        let recordFragment = (canFragment && wantRecordFragment) ? true : nil

        return SingBoxTLS(
            enabled: true,
            serverName: nonEmpty(server.serverName),
            insecure: server.allowInsecure ? true : nil,
            alpn: server.alpn?.isEmpty == false ? server.alpn : nil,
            fragment: fragment,
            fragmentFallbackDelay: fragmentFallbackDelay,
            recordFragment: recordFragment,
            utls: utls,
            reality: reality
        )
    }

    private static func makeTransport(for server: ProxyServer) -> SingBoxTransport? {
        guard let type = nonEmpty(server.transportType)?.lowercased() else { return nil }
        switch type {
        case "ws":
            let headers = nonEmpty(server.transportHost).map { ["Host": $0] }
            return SingBoxTransport(type: "ws", path: nonEmpty(server.transportPath), headers: headers, host: nil, serviceName: nil)
        case "grpc":
            return SingBoxTransport(type: "grpc", path: nil, headers: nil, host: nil, serviceName: nonEmpty(server.grpcServiceName))
        case "http":
            let hosts = nonEmpty(server.transportHost).map { [$0] }
            return SingBoxTransport(type: "http", path: nonEmpty(server.transportPath), headers: nil, host: hosts, serviceName: nil)
        case "httpupgrade":
            return SingBoxTransport(type: "httpupgrade", path: nonEmpty(server.transportPath), headers: nil, host: nonEmpty(server.transportHost).map { [$0] }, serviceName: nil)
        default:
            return nil
        }
    }

    static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}
