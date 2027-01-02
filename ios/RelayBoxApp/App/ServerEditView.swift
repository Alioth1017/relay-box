import SwiftUI

struct ServerEditView: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var configManager: ConfigManager

    @State private var name: String = ""
    @State private var type: ProxyType = .shadowsocks
    @State private var host: String = ""
    @State private var port: String = ""
    @State private var password: String = ""
    @State private var method: String = "aes-256-gcm"
    @State private var userName: String = ""
    @State private var uuid: String = ""
    @State private var flow: String = ""
    @State private var security: String = "auto"
    @State private var alterId: String = "0"
    @State private var obfsType: String = ""
    @State private var obfsPassword: String = ""
    @State private var upMbps: String = ""
    @State private var downMbps: String = ""
    @State private var serverPortsText: String = ""
    @State private var hopIntervalText: String = ""
    @State private var plugin: String = ""
    @State private var pluginOpts: String = ""

    // TLS / Reality
    @State private var enableTLS: Bool = false
    @State private var allowInsecure: Bool = false
    @State private var serverName: String = ""
    @State private var alpnText: String = ""
    @State private var tlsFingerprint: String = ""
    @State private var realityPublicKey: String = ""
    @State private var realityShortId: String = ""

    // Transport
    @State private var transportType: String = ""
    @State private var transportPath: String = ""
    @State private var transportHost: String = ""
    @State private var grpcServiceName: String = ""

    // WireGuard
    @State private var wgPrivateKey: String = ""
    @State private var wgPeerPublicKey: String = ""
    @State private var wgPreSharedKey: String = ""
    @State private var wgLocalAddressText: String = "172.16.0.2/32"
    @State private var wgMTU: String = ""
    @State private var wgReservedText: String = ""

    // Anti-censorship & Chaining
    @State private var tlsFragment: Bool = false
    @State private var tlsRecordFragment: Bool = false
    @State private var enableMultiplex: Bool = false
    @State private var multiplexProtocol: String = "h2mux"
    @State private var multiplexPadding: Bool = false
    @State private var detourServerId: UUID?

    var serverId: UUID?
    var subscriptionId: UUID?

    init(server: ProxyServer? = nil, onSave: @escaping (ProxyServer) -> Void) {
        self.onSave = onSave
        if let server = server {
            self.serverId = server.id
            self.subscriptionId = server.subscriptionId
            _name = State(initialValue: server.name)
            _type = State(initialValue: server.type)
            _host = State(initialValue: server.host)
            _port = State(initialValue: String(server.port))
            _password = State(initialValue: server.password ?? "")
            _method = State(initialValue: server.method ?? "aes-256-gcm")
            _userName = State(initialValue: server.userName ?? "")
            _uuid = State(initialValue: server.uuid ?? "")
            _flow = State(initialValue: server.flow ?? "")
            _security = State(initialValue: server.security ?? "auto")
            _alterId = State(initialValue: String(server.alterId ?? 0))
            _obfsType = State(initialValue: server.obfsType ?? "")
            _obfsPassword = State(initialValue: server.obfsPassword ?? "")
            _upMbps = State(initialValue: server.upMbps.map(String.init) ?? "")
            _downMbps = State(initialValue: server.downMbps.map(String.init) ?? "")
            _serverPortsText = State(initialValue: (server.serverPorts ?? []).joined(separator: ","))
            _hopIntervalText = State(initialValue: server.hopInterval ?? "")
            _plugin = State(initialValue: server.plugin ?? "")
            _pluginOpts = State(initialValue: server.pluginOpts ?? "")
            _enableTLS = State(initialValue: server.enableTLS)
            _allowInsecure = State(initialValue: server.allowInsecure)
            _serverName = State(initialValue: server.serverName ?? "")
            _alpnText = State(initialValue: (server.alpn ?? []).joined(separator: ","))
            _tlsFingerprint = State(initialValue: server.tlsFingerprint ?? "")
            _realityPublicKey = State(initialValue: server.realityPublicKey ?? "")
            _realityShortId = State(initialValue: server.realityShortId ?? "")
            _transportType = State(initialValue: server.transportType ?? "")
            _transportPath = State(initialValue: server.transportPath ?? "")
            _transportHost = State(initialValue: server.transportHost ?? "")
            _grpcServiceName = State(initialValue: server.grpcServiceName ?? "")
            _wgPrivateKey = State(initialValue: server.wgPrivateKey ?? "")
            _wgPeerPublicKey = State(initialValue: server.wgPeerPublicKey ?? "")
            _wgPreSharedKey = State(initialValue: server.wgPreSharedKey ?? "")
            _wgLocalAddressText = State(initialValue: (server.wgLocalAddress ?? ["172.16.0.2/32"]).joined(separator: ", "))
            _wgMTU = State(initialValue: server.wgMTU.map(String.init) ?? "")
            _wgReservedText = State(initialValue: (server.wgReserved ?? []).map(String.init).joined(separator: ","))
            _tlsFragment = State(initialValue: server.tlsFragment)
            _tlsRecordFragment = State(initialValue: server.tlsRecordFragment)
            _enableMultiplex = State(initialValue: server.enableMultiplex)
            _multiplexProtocol = State(initialValue: server.multiplexProtocol ?? "h2mux")
            _multiplexPadding = State(initialValue: server.multiplexPadding)
            _detourServerId = State(initialValue: server.detourServerId)
        }
    }

    @State private var showAlert = false
    @State private var alertMessage = ""

    let onSave: (ProxyServer) -> Void

    private let encryptionMethods = [
        "aes-128-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-cfb",
        "chacha20",
        "rc4-md5"
    ]

    private let vmessSecurities = ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"]
    private let vlessFlows = ["", "xtls-rprx-vision"]
    private let hy2ObfsTypes = ["", "salamander"]
    private let transportTypes = ["", "ws", "grpc", "http", "httpupgrade"]
    private let tlsFingerprints = ["", "chrome", "firefox", "safari", "ios", "edge", "random"]
    private let multiplexProtocols = ["h2mux", "smux", "yamux"]

    private var supportsMultiplex: Bool {
        switch type {
        case .shadowsocks, .vmess, .trojan:
            return true
        case .vless:
            return flow.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        default:
            return false
        }
    }

    private var supportsTLSFragment: Bool {
        let isTCPTLS = (type == .vless && realityPublicKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            || type == .vmess || type == .trojan || type == .https || type == .http
        return isTCPTLS && effectiveTLSEnabled
    }

    private var detourCandidates: [ProxyServer] {
        ConfigManager.shared.proxies.filter { candidate in
            candidate.id != serverId
        }
    }

    private var forcesTLS: Bool { type == .trojan || type == .hysteria2 || type == .anytls || type == .tuic || type == .https }

    private var supportsTLS: Bool {
        switch type {
        case .vless, .vmess, .trojan, .hysteria2, .anytls, .tuic, .https, .http:
            return true
        case .shadowsocks, .socks5, .wireguard:
            return false
        }
    }

    private var supportsTransport: Bool {
        type == .vless || type == .vmess || type == .trojan
    }

    private var effectiveTLSEnabled: Bool {
        forcesTLS || enableTLS || !realityPublicKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var selectedDetourName: String {
        guard let detourServerId,
              let match = detourCandidates.first(where: { $0.id == detourServerId }) else {
            return L("none")
        }
        return "\(match.name) (\(match.type.rawValue))"
    }

    var body: some View {
        HiddifyPageScaffold(
            title: serverId == nil ? L("add_server") : L("edit_server"),
            leading: .close
        ) {
            HiddifyPillButton(
                title: L("save"),
                isDisabled: !isBasicInputValid
            ) {
                saveServer()
            }
        } content: {
            basicSection
            protocolSpecificSection

            if supportsTLS {
                tlsSection
            }

            if supportsTransport {
                transportSection
            }

            antiCensorshipAndChainingSection
        }
        .alert(L("invalid_input"), isPresented: $showAlert) {
            Button(L("ok"), role: .cancel) {}
        } message: {
            Text(alertMessage)
        }
    }

    // MARK: - Section Cards

    private var basicSection: some View {
        HiddifySectionCard(title: L("server"), badge: type.rawValue.uppercased()) {
            HiddifyMenuRow(label: L("type"), valueText: type.rawValue) {
                ForEach(ProxyType.allCases, id: \.self) { proxyType in
                    Button(proxyType.rawValue) {
                        type = proxyType
                    }
                }
            }

            HiddifyTextFieldRow(
                label: L("remarks"),
                placeholder: L("remarks"),
                text: $name,
                disableAutocapitalization: false
            )

            HiddifyTextFieldRow(
                label: L("host"),
                placeholder: "example.com",
                text: $host,
                monospaced: true
            )

            HiddifyTextFieldRow(
                label: L("port"),
                placeholder: "443",
                text: $port,
                monospaced: true,
                keyboardType: .numberPad
            )
        }
    }

    @ViewBuilder
    private var protocolSpecificSection: some View {
        switch type {
        case .shadowsocks:
            HiddifySectionCard(title: L("shadowsocks")) {
                HiddifyMenuRow(label: L("method"), valueText: method, monospaced: true) {
                    ForEach(encryptionMethods, id: \.self) { m in
                        Button(m) { method = m }
                    }
                }
                HiddifySecureFieldRow(label: L("password"), placeholder: L("password"), text: $password)
                HiddifyTextFieldRow(label: L("plugin_optional"), placeholder: "obfs-local", text: $plugin, monospaced: true)
                HiddifyTextFieldRow(label: L("plugin_opts_optional"), placeholder: "obfs=http", text: $pluginOpts, monospaced: true)
            }

        case .vless:
            HiddifySectionCard(title: L("authentication")) {
                HiddifyTextFieldRow(label: L("uuid_field"), placeholder: "00000000-0000-0000-0000-000000000000", text: $uuid, monospaced: true)
                HiddifyMenuRow(label: L("flow"), valueText: flow.isEmpty ? L("none") : flow, monospaced: !flow.isEmpty) {
                    ForEach(vlessFlows, id: \.self) { option in
                        Button(option.isEmpty ? L("none") : option) { flow = option }
                    }
                }
            }

        case .vmess:
            HiddifySectionCard(title: L("authentication")) {
                HiddifyTextFieldRow(label: L("uuid_field"), placeholder: "00000000-0000-0000-0000-000000000000", text: $uuid, monospaced: true)
                HiddifyMenuRow(label: L("security"), valueText: security, monospaced: true) {
                    ForEach(vmessSecurities, id: \.self) { option in
                        Button(option) { security = option }
                    }
                }
                HiddifyTextFieldRow(label: L("alter_id"), placeholder: "0", text: $alterId, monospaced: true, keyboardType: .numberPad)
            }

        case .trojan:
            HiddifySectionCard(title: L("authentication")) {
                HiddifySecureFieldRow(label: L("password"), placeholder: L("password"), text: $password)
            }

        case .hysteria2:
            HiddifySectionCard(title: L("authentication")) {
                HiddifySecureFieldRow(label: L("password"), placeholder: L("password"), text: $password)
                HiddifyMenuRow(label: L("obfs"), valueText: obfsType.isEmpty ? L("none") : obfsType, monospaced: !obfsType.isEmpty) {
                    ForEach(hy2ObfsTypes, id: \.self) { option in
                        Button(option.isEmpty ? L("none") : option) { obfsType = option }
                    }
                }
                if !obfsType.isEmpty {
                    HiddifySecureFieldRow(label: L("obfs_password"), placeholder: L("obfs_password"), text: $obfsPassword)
                }
                HiddifyTextFieldRow(label: L("up_mbps_optional"), placeholder: "100", text: $upMbps, monospaced: true, keyboardType: .numberPad)
                HiddifyTextFieldRow(label: L("down_mbps_optional"), placeholder: "200", text: $downMbps, monospaced: true, keyboardType: .numberPad)
                HiddifyTextFieldRow(label: L("hy2_server_ports_optional"), placeholder: "20000:30000", text: $serverPortsText, monospaced: true)
                HiddifyTextFieldRow(label: L("hy2_hop_interval_optional"), placeholder: "30s", text: $hopIntervalText, monospaced: true)
            }

        case .anytls:
            HiddifySectionCard(title: L("authentication")) {
                HiddifySecureFieldRow(label: L("password"), placeholder: L("password"), text: $password)
            }

        case .tuic:
            HiddifySectionCard(title: L("authentication")) {
                HiddifyTextFieldRow(label: L("uuid_field"), placeholder: "00000000-0000-0000-0000-000000000000", text: $uuid, monospaced: true)
                HiddifySecureFieldRow(label: L("password"), placeholder: L("password"), text: $password)
            }

        case .wireguard:
            HiddifySectionCard(title: L("wireguard")) {
                HiddifySecureFieldRow(label: L("wg_private_key"), placeholder: L("wg_private_key"), text: $wgPrivateKey)
                HiddifyTextFieldRow(label: L("wg_peer_public_key"), placeholder: L("wg_peer_public_key"), text: $wgPeerPublicKey, monospaced: true)
                HiddifySecureFieldRow(label: L("wg_preshared_key_optional"), placeholder: L("wg_preshared_key_optional"), text: $wgPreSharedKey)
                HiddifyTextFieldRow(label: L("wg_local_address"), placeholder: "172.16.0.2/32", text: $wgLocalAddressText, monospaced: true)
                HiddifyTextFieldRow(label: L("wg_mtu_optional"), placeholder: "1280", text: $wgMTU, monospaced: true, keyboardType: .numberPad)
                HiddifyTextFieldRow(label: L("wg_reserved_optional"), placeholder: "0,0,0", text: $wgReservedText, monospaced: true)
            }

        case .socks5, .http, .https:
            HiddifySectionCard(title: L("authentication")) {
                HiddifyTextFieldRow(label: L("account"), placeholder: L("account"), text: $userName, monospaced: true)
                HiddifySecureFieldRow(label: L("password"), placeholder: L("password"), text: $password)
            }
        }
    }

    private var tlsSection: some View {
        HiddifySectionCard(title: L("tls_settings")) {
            HiddifyToggleRow(
                L("enable_tls"),
                isOn: Binding(
                    get: { forcesTLS ? true : enableTLS },
                    set: { if !forcesTLS { enableTLS = $0 } }
                )
            )
            .disabled(forcesTLS)

            if effectiveTLSEnabled {
                HiddifyTextFieldRow(label: L("sni_server_name"), placeholder: "example.com", text: $serverName, monospaced: true)
                HiddifyToggleRow(L("allow_insecure"), isOn: $allowInsecure)
                HiddifyTextFieldRow(label: L("alpn_placeholder"), placeholder: "h2,http/1.1", text: $alpnText, monospaced: true)
                HiddifyMenuRow(
                    label: L("utls_fingerprint"),
                    valueText: tlsFingerprint.isEmpty ? L("none") : tlsFingerprint,
                    monospaced: !tlsFingerprint.isEmpty
                ) {
                    ForEach(tlsFingerprints, id: \.self) { fp in
                        Button(fp.isEmpty ? L("none") : fp) { tlsFingerprint = fp }
                    }
                }

                if type == .vless {
                    HiddifyTextFieldRow(label: L("reality_public_key"), placeholder: L("reality_public_key"), text: $realityPublicKey, monospaced: true)
                    HiddifyTextFieldRow(label: L("reality_short_id"), placeholder: L("reality_short_id"), text: $realityShortId, monospaced: true)
                }
            }
        }
    }

    private var transportSection: some View {
        HiddifySectionCard(title: L("transport")) {
            HiddifyMenuRow(
                label: L("transport_type"),
                valueText: transportType.isEmpty ? "TCP" : transportType.uppercased(),
                monospaced: true
            ) {
                ForEach(transportTypes, id: \.self) { option in
                    Button(option.isEmpty ? "TCP" : option.uppercased()) {
                        transportType = option
                    }
                }
            }

            if transportType == "grpc" {
                HiddifyTextFieldRow(label: L("grpc_service_name"), placeholder: "grpc", text: $grpcServiceName, monospaced: true)
            } else if !transportType.isEmpty {
                HiddifyTextFieldRow(label: L("transport_path"), placeholder: "/ws", text: $transportPath, monospaced: true)
                HiddifyTextFieldRow(label: L("transport_host"), placeholder: "example.com", text: $transportHost, monospaced: true)
            }
        }
    }

    private var antiCensorshipAndChainingSection: some View {
        HiddifySectionCard(title: L("advanced_transport")) {
            if supportsTLSFragment {
                HiddifyToggleRow(
                    L("tls_fragment"),
                    subtitle: configManager.globalTLSFragment ? L("enabled_by_global_setting") : nil,
                    isOn: $tlsFragment
                )
                HiddifyToggleRow(
                    L("tls_record_fragment"),
                    subtitle: configManager.globalTLSRecordFragment ? L("enabled_by_global_setting") : nil,
                    isOn: $tlsRecordFragment
                )
            }

            if supportsMultiplex {
                HiddifyToggleRow(
                    L("enable_multiplex"),
                    subtitle: configManager.globalMuxEnabled ? L("enabled_by_global_setting") : nil,
                    isOn: $enableMultiplex
                )
                if enableMultiplex {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(L("multiplex_protocol"))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        HiddifySegmentedBar(
                            options: multiplexProtocols.map { ($0, $0) },
                            selection: $multiplexProtocol
                        )
                        Text(L("mux_protocol_desc"))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    HiddifyToggleRow(
                        L("multiplex_padding"),
                        subtitle: L("multiplex_padding_desc"),
                        isOn: $multiplexPadding
                    )
                }
            }

            if !detourCandidates.isEmpty {
                HiddifyMenuRow(label: L("detour_proxy"), valueText: selectedDetourName) {
                    Button(L("none")) { detourServerId = nil }
                    ForEach(detourCandidates, id: \.id) { candidate in
                        Button("\(candidate.name) (\(candidate.type.rawValue))") {
                            detourServerId = candidate.id
                        }
                    }
                }
            }
        }
    }

    // MARK: - Validation & Save

    private var isBasicInputValid: Bool {
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedHost.isEmpty else { return false }
        guard let parsedPort = UInt16(port.trimmingCharacters(in: .whitespacesAndNewlines)), parsedPort > 0 else {
            return false
        }
        return true
    }

    private func trimmedOptional(_ value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func saveServer() {
        guard isBasicInputValid,
              let portInt = UInt16(port.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            return
        }

        var server = ProxyServer(
            id: serverId ?? UUID(),
            name: trimmedOptional(name) ?? L("default_server_name"),
            type: type,
            host: host.trimmingCharacters(in: .whitespacesAndNewlines),
            port: portInt
        )
        server.subscriptionId = subscriptionId

        switch type {
        case .shadowsocks:
            server.method = method
            server.password = trimmedOptional(password)
            server.plugin = trimmedOptional(plugin)
            server.pluginOpts = trimmedOptional(pluginOpts)
        case .vless:
            server.uuid = trimmedOptional(uuid)
            server.flow = trimmedOptional(flow)
        case .vmess:
            server.uuid = trimmedOptional(uuid)
            server.security = trimmedOptional(security) ?? "auto"
            server.alterId = Int(alterId.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        case .trojan:
            server.password = trimmedOptional(password)
        case .hysteria2:
            server.password = trimmedOptional(password)
            server.obfsType = trimmedOptional(obfsType)
            server.obfsPassword = trimmedOptional(obfsPassword)
            server.upMbps = Int(upMbps.trimmingCharacters(in: .whitespacesAndNewlines))
            server.downMbps = Int(downMbps.trimmingCharacters(in: .whitespacesAndNewlines))
            let rawRanges = serverPortsText
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            if !rawRanges.isEmpty {
                server.serverPorts = ProxyServer.normalizePortRanges(rawRanges)?.ranges ?? rawRanges
                server.hopInterval = ProxyServer.normalizeHopInterval(hopIntervalText)
            }
        case .anytls:
            server.password = trimmedOptional(password)
        case .tuic:
            server.uuid = trimmedOptional(uuid)
            server.password = trimmedOptional(password)
        case .wireguard:
            server.wgPrivateKey = trimmedOptional(wgPrivateKey)
            server.wgPeerPublicKey = trimmedOptional(wgPeerPublicKey)
            server.wgPreSharedKey = trimmedOptional(wgPreSharedKey)
            let addresses = wgLocalAddressText
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            server.wgLocalAddress = addresses.isEmpty ? nil : addresses
            server.wgMTU = Int(wgMTU.trimmingCharacters(in: .whitespacesAndNewlines))
            let reserved = wgReservedText
                .split(separator: ",")
                .compactMap { Int($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
            server.wgReserved = reserved.count == 3 ? reserved : nil
        case .socks5, .http, .https:
            server.userName = trimmedOptional(userName)
            server.password = trimmedOptional(password)
        }

        if supportsTLS {
            server.enableTLS = effectiveTLSEnabled
            if effectiveTLSEnabled {
                server.serverName = trimmedOptional(serverName)
                server.allowInsecure = allowInsecure
                let alpnValues = alpnText
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                server.alpn = alpnValues.isEmpty ? nil : alpnValues
                server.tlsFingerprint = trimmedOptional(tlsFingerprint)
                if type == .vless {
                    server.realityPublicKey = trimmedOptional(realityPublicKey)
                    server.realityShortId = trimmedOptional(realityShortId)
                }
            }
        }

        if supportsTransport, let normalizedTransport = trimmedOptional(transportType) {
            server.transportType = normalizedTransport
            if normalizedTransport == "grpc" {
                server.grpcServiceName = trimmedOptional(grpcServiceName)
            } else {
                server.transportPath = trimmedOptional(transportPath)
                server.transportHost = trimmedOptional(transportHost)
            }
        }

        if supportsTLSFragment {
            server.tlsFragment = tlsFragment
            server.tlsRecordFragment = tlsRecordFragment
        }
        if supportsMultiplex {
            server.enableMultiplex = enableMultiplex
            server.multiplexProtocol = enableMultiplex ? multiplexProtocol : nil
            server.multiplexPadding = enableMultiplex ? multiplexPadding : false
        }
        server.detourServerId = (detourServerId != server.id) ? detourServerId : nil

        do {
            try SingBoxConfigValidator.validate(server: server)
        } catch {
            alertMessage = error.localizedDescription
            showAlert = true
            return
        }

        onSave(server)
        dismiss()
    }
}
