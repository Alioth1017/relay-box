import SwiftUI

struct RelayBoxNodesView: View {
    var embedded = false

    @EnvironmentObject private var remoteStore: RelayBoxRemoteNodeStore
    @EnvironmentObject private var configManager: ConfigManager

    @State private var unlockedNodeIDs: Set<UUID> = []
    @State private var busyNodeIDs: Set<UUID> = []
    @State private var editorNode: RelayBoxRemoteNode?
    @State private var showingAddEditor = false
    @State private var signInNode: RelayBoxRemoteNode?
    @State private var signInNeedsTOTP = false
    @State private var doctorReport: DoctorSheetPayload?
    @State private var safariTarget: SafariURLItem?
    @State private var alertMessage: AppAlertMessage?
    @State private var showToast = false
    @State private var toastMessage = ""
    @State private var toastType: ToastView.ToastType = .success

    private struct DoctorSheetPayload: Identifiable {
        let id = UUID()
        let nodeName: String
        let report: RelayBoxDoctorReport
    }

    private struct SafariURLItem: Identifiable {
        let id = UUID()
        let url: URL
    }

    var body: some View {
        HiddifyPageScaffold(
            title: L("remote_nodes_tab"),
            leading: embedded ? .none : .back,
            hidesTabBar: !embedded
        ) {
            HiddifyCircleIconButton(
                systemName: "plus",
                isPrimaryGradient: true,
                accessibilityLabel: L("remote_add_node")
            ) {
                showingAddEditor = true
            }
        } content: {
            if remoteStore.nodes.isEmpty {
                emptyStateCard
            } else {
                ForEach(remoteStore.nodes) { node in
                    nodeCard(node)
                }
            }
        }
        .sheet(isPresented: $showingAddEditor) {
            RelayBoxRemoteNodeEditorSheet(existing: nil) { saved, password in
                remoteStore.upsert(saved)
                if let password, !password.isEmpty {
                    remoteStore.savePassword(password, for: saved.id)
                }
                presentToast(L("remote_node_saved"), type: .success)
            }
            .hiddifySheetBackground()
        }
        .sheet(item: $editorNode) { node in
            RelayBoxRemoteNodeEditorSheet(existing: node) { saved, password in
                let endpointOrPinChanged = saved.baseURL != node.baseURL
                    || saved.pinnedSPKISHA256?.lowercased() != node.pinnedSPKISHA256?.lowercased()
                remoteStore.upsert(saved)
                if endpointOrPinChanged {
                    unlockedNodeIDs.remove(saved.id)
                    Task { await RelayBoxRemoteClient.shared.lock(nodeID: saved.id) }
                }
                if let password, !password.isEmpty {
                    remoteStore.savePassword(password, for: saved.id)
                }
                presentToast(L("remote_node_saved"), type: .success)
            }
            .hiddifySheetBackground()
        }
        .sheet(item: $signInNode) { node in
            RelayBoxRemoteSignInSheet(
                node: node,
                savedPassword: remoteStore.readPassword(for: node.id) ?? "",
                requiresTOTP: signInNeedsTOTP
            ) { status, updatedPassword, remember in
                if remember, !updatedPassword.isEmpty {
                    remoteStore.savePassword(updatedPassword, for: node.id)
                } else if !remember {
                    remoteStore.deletePassword(for: node.id)
                }
                unlockedNodeIDs.insert(node.id)
                remoteStore.updateStatus(status, for: node.id)
                presentToast(L("remote_unlocked"), type: .success)
            }
            .hiddifySheetBackground()
        }
        .sheet(item: $doctorReport) { payload in
            RelayBoxDoctorSheet(nodeName: payload.nodeName, report: payload.report)
                .hiddifySheetBackground()
        }
        .sheet(item: $safariTarget) { item in
            RelayBoxSafariView(url: item.url)
        }
        .alert(
            alertMessage?.title ?? L("error"),
            isPresented: Binding(
                get: { alertMessage != nil },
                set: { if !$0 { alertMessage = nil } }
            ),
            presenting: alertMessage
        ) { _ in
            Button(L("ok"), role: .cancel) { alertMessage = nil }
        } message: { item in
            Text(item.message)
        }
        .toast(isPresented: $showToast, message: toastMessage, type: toastType)
        .task {
            await syncUnlockedFlags()
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
            Task { await syncUnlockedFlags() }
        }
    }

    private var emptyStateCard: some View {
        HiddifySectionCard(title: L("remote_nodes_empty_title")) {
            VStack(alignment: .leading, spacing: 12) {
                Text(L("remote_nodes_empty_desc"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HiddifyPrimaryButton(
                    title: L("remote_add_node"),
                    systemImage: "plus.circle.fill"
                ) {
                    showingAddEditor = true
                }
            }
        }
    }

    private func nodeCard(_ node: RelayBoxRemoteNode) -> some View {
        let isUnlocked = unlockedNodeIDs.contains(node.id)
        let isBusy = busyNodeIDs.contains(node.id)
        let isOnline = node.lastStatus?.running == true
        let linkedSub = node.linkedSubscriptionId.flatMap { id in
            configManager.subscriptions.first(where: { $0.id == id })
        }

        return HiddifyCard(cornerRadius: 18, padding: 14) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    Circle()
                        .fill(isOnline ? HiddifyPalette.connectedEmerald : HiddifyPalette.idleSlate)
                        .frame(width: 9, height: 9)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(node.name)
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(.primary)
                        Text(AppGroupStorage.redactedHost(for: node.baseURL))
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if let pin = node.pinnedSPKISHA256, !pin.isEmpty {
                        HiddifyBadge(text: "SPKI", tint: HiddifyPalette.connectedTeal)
                    }
                    HiddifyBadge(
                        text: isUnlocked ? L("remote_status_unlocked") : L("remote_status_locked"),
                        tint: isUnlocked ? HiddifyPalette.connectedEmerald : HiddifyPalette.connectingAmber
                    )
                }

                if let status = node.lastStatus {
                    HStack(spacing: 12) {
                        statPill(label: L("remote_regions"), value: "\(status.regionsCount)")
                        if !status.version.isEmpty {
                            statPill(label: L("version"), value: status.version)
                        }
                        if !status.certExpires.isEmpty {
                            statPill(label: L("remote_cert_expires"), value: String(status.certExpires.prefix(16)))
                        }
                    }
                }

                if let sub = linkedSub, let total = sub.totalBytes, total > 0 {
                    let used = (sub.uploadBytes ?? 0) + (sub.downloadBytes ?? 0)
                    let fraction = min(1.0, max(0.0, Double(used) / Double(total)))
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(L("remote_quota_used"))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text("\(formatBytes(used)) / \(formatBytes(total))")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.primary)
                        }
                        ProgressView(value: fraction)
                            .tint(HiddifyPalette.brandIndigo)
                    }
                }

                HStack(spacing: 8) {
                    if isUnlocked {
                        HiddifyPillButton(
                            title: L("remote_action_sync"),
                            systemImage: "arrow.triangle.2.circlepath",
                            tint: HiddifyPalette.brandIndigo,
                            isDisabled: isBusy
                        ) {
                            runAction(for: node) {
                                try await RelayBoxRemoteClient.shared.triggerSync(node: node)
                                let status = try await RelayBoxRemoteClient.shared.refreshStatus(node: node)
                                remoteStore.updateStatus(status, for: node.id)
                                presentToast(L("remote_sync_done"), type: .success)
                            }
                        }

                        HiddifyPillButton(
                            title: L("remote_action_doctor"),
                            systemImage: "stethoscope",
                            tint: HiddifyPalette.connectedTeal,
                            isDisabled: isBusy
                        ) {
                            runAction(for: node) {
                                let report = try await RelayBoxRemoteClient.shared.runDoctor(node: node)
                                doctorReport = DoctorSheetPayload(nodeName: node.name, report: report)
                            }
                        }

                        HiddifyPillButton(
                            title: L("remote_action_pull_sub"),
                            systemImage: "tray.and.arrow.down",
                            tint: HiddifyPalette.brandViolet,
                            isDisabled: isBusy
                        ) {
                            pullSubscription(from: node)
                        }
                    } else {
                        HiddifyPillButton(
                            title: L("remote_action_unlock"),
                            systemImage: "lock.open.fill",
                            tint: HiddifyPalette.brandIndigo,
                            isDisabled: isBusy
                        ) {
                            unlockNode(node)
                        }
                    }

                    Spacer()

                    Menu {
                        if let portalURL = node.portalURL {
                            Button(L("remote_open_portal")) {
                                safariTarget = SafariURLItem(url: portalURL)
                            }
                        }
                        Button(L("remote_open_console")) {
                            safariTarget = SafariURLItem(url: node.baseURL)
                        }
                        Button(L("edit")) {
                            editorNode = node
                        }
                        if isUnlocked {
                            Button(L("remote_action_refresh")) {
                                runAction(for: node) {
                                    let status = try await RelayBoxRemoteClient.shared.refreshStatus(node: node)
                                    remoteStore.updateStatus(status, for: node.id)
                                }
                            }
                            Button(L("remote_action_lock")) {
                                Task {
                                    await RelayBoxRemoteClient.shared.lock(nodeID: node.id)
                                    unlockedNodeIDs.remove(node.id)
                                }
                            }
                        }
                        Button(L("delete"), role: .destructive) {
                            Task {
                                await RelayBoxRemoteClient.shared.lock(nodeID: node.id)
                                unlockedNodeIDs.remove(node.id)
                                remoteStore.remove(id: node.id)
                            }
                        }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                            .font(.title3)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private func statPill(label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.weight(.semibold).monospacedDigit())
                .foregroundStyle(.primary)
                .lineLimit(1)
        }
    }

    private func formatBytes(_ bytes: Int64) -> String {
        let formatter = ByteCountFormatter()
        formatter.countStyle = .binary
        return formatter.string(fromByteCount: max(0, bytes))
    }

    private func presentToast(_ message: String, type: ToastView.ToastType) {
        toastMessage = message
        toastType = type
        showToast = true
    }

    private func syncUnlockedFlags() async {
        var active: Set<UUID> = []
        for node in remoteStore.nodes {
            if await RelayBoxRemoteClient.shared.isUnlocked(nodeID: node.id) {
                active.insert(node.id)
            }
        }
        unlockedNodeIDs = active
    }

    private func unlockNode(_ node: RelayBoxRemoteNode) {
        guard let savedPwd = remoteStore.readPassword(for: node.id), !savedPwd.isEmpty else {
            signInNeedsTOTP = false
            signInNode = node
            return
        }
        runAction(for: node) {
            do {
                let status = try await RelayBoxRemoteClient.shared.login(node: node, password: savedPwd)
                unlockedNodeIDs.insert(node.id)
                remoteStore.updateStatus(status, for: node.id)
                presentToast(L("remote_unlocked"), type: .success)
            } catch RelayBoxRemoteError.totpRequired {
                signInNeedsTOTP = true
                signInNode = node
            }
        }
    }

    private func pullSubscription(from node: RelayBoxRemoteNode) {
        runAction(for: node) {
            let bundle = try await RelayBoxRemoteClient.shared.fetchExportBundle(node: node)
            let subURL = bundle.singBoxSubURL
            let subName = "\(node.name) (sing-box)"

            let targetSubID: UUID
            if let existingID = node.linkedSubscriptionId,
               configManager.subscriptions.contains(where: { $0.id == existingID }) {
                let oldUrl = configManager.subscriptions.first(where: { $0.id == existingID })?.url
                configManager.updateSubscription(existingID, name: subName, url: subURL)
                if oldUrl == subURL {
                    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                        configManager.refreshSubscription(existingID) { result in
                            continuation.resume(with: result.map { _ in () })
                        }
                    }
                }
                targetSubID = existingID
            } else {
                let synced = try await configManager.upsertAndRefreshSubscription(url: subURL, name: subName)
                targetSubID = synced.subscriptionID
            }
            remoteStore.markSynced(for: node.id, linkedSubscriptionId: targetSubID, portalURL: bundle.portalURL)
            presentToast(L("remote_sub_synced"), type: .success)
        }
    }

    private func runAction(for node: RelayBoxRemoteNode, _ work: @escaping @MainActor () async throws -> Void) {
        busyNodeIDs.insert(node.id)
        Task {
            defer { busyNodeIDs.remove(node.id) }
            do {
                try await work()
            } catch RelayBoxRemoteError.sessionExpired {
                unlockedNodeIDs.remove(node.id)
                signInNeedsTOTP = false
                signInNode = node
            } catch {
                alertMessage = AppAlertMessage(title: L("error"), message: error.localizedDescription)
            }
        }
    }
}

// MARK: - Add / Edit Remote Node Sheet

private struct RelayBoxRemoteNodeEditorSheet: View {
    @Environment(\.dismiss) private var dismiss

    let existing: RelayBoxRemoteNode?
    let onSave: (RelayBoxRemoteNode, String?) -> Void

    @State private var name: String
    @State private var urlText: String
    @State private var password: String = ""
    @State private var pinnedSPKI: String
    @State private var probeResult: RelayBoxCertProbe?
    @State private var isProbing = false
    @State private var errorText: String?

    init(existing: RelayBoxRemoteNode?, onSave: @escaping (RelayBoxRemoteNode, String?) -> Void) {
        self.existing = existing
        self.onSave = onSave
        _name = State(initialValue: existing?.name ?? "")
        _urlText = State(initialValue: existing?.baseURL.absoluteString ?? "")
        _pinnedSPKI = State(initialValue: existing?.pinnedSPKISHA256 ?? "")
    }

    var body: some View {
        HiddifyPageScaffold(
            title: existing == nil ? L("remote_add_node") : L("remote_edit_node"),
            leading: .close,
            dismissKeyboardInteractively: true
        ) {
            HiddifyPillButton(title: L("save")) {
                saveNode()
            }
        } content: {
            HiddifySectionCard(title: L("remote_server_details")) {
                HiddifyTextFieldRow(
                    label: L("remarks"),
                    placeholder: "My VPS",
                    text: $name,
                    disableAutocapitalization: false
                )
                HiddifyTextFieldRow(
                    label: L("remote_base_url"),
                    placeholder: "https://relay.example.com:20890",
                    text: $urlText,
                    monospaced: true,
                    keyboardType: .URL
                )
                HiddifySecureFieldRow(
                    label: L("password"),
                    placeholder: L("remote_password_optional"),
                    text: $password
                )
            }

            HiddifySectionCard(title: L("remote_tls_pin_title")) {
                HiddifyTextFieldRow(
                    label: "SPKI SHA-256",
                    placeholder: L("remote_spki_placeholder"),
                    text: $pinnedSPKI,
                    monospaced: true
                )
                HiddifyPrimaryButton(
                    title: isProbing ? L("remote_probing") : L("remote_probe_cert"),
                    systemImage: "lock.shield",
                    isDisabled: isProbing || urlText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                ) {
                    probeCertificate()
                }
                if let probe = probeResult {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(probe.subject)
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.primary)
                        Text(probe.spkiSHA256)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        HiddifyBadge(
                            text: probe.trustedByWebPKI ? L("remote_cert_trusted") : L("remote_cert_self_signed"),
                            tint: probe.trustedByWebPKI ? HiddifyPalette.connectedEmerald : HiddifyPalette.connectingAmber
                        )
                        Button {
                            pinnedSPKI = probe.spkiSHA256
                        } label: {
                            Text(L("remote_confirm_pin"))
                                .font(.caption.weight(.bold))
                                .foregroundStyle(HiddifyPalette.brandIndigo)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.top, 4)
                }
            }

            if let errorText {
                HiddifyCard(cornerRadius: 14, padding: 12, borderColor: HiddifyPalette.errorRose.opacity(0.45)) {
                    Text(errorText)
                        .font(.caption)
                        .foregroundStyle(HiddifyPalette.errorRose)
                }
            }
        }
    }

    private func probeCertificate() {
        errorText = nil
        do {
            let url = try RelayBoxRemoteURLValidator.validateHTTPSBaseURL(urlText)
            isProbing = true
            Task {
                defer { isProbing = false }
                do {
                    probeResult = try await RelayBoxRemoteClient.shared.probeCertificate(baseURL: url)
                } catch {
                    errorText = error.localizedDescription
                }
            }
        } catch {
            errorText = error.localizedDescription
        }
    }

    private func saveNode() {
        errorText = nil
        do {
            let url = try RelayBoxRemoteURLValidator.validateHTTPSBaseURL(urlText)
            let cleanedPin = pinnedSPKI.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let finalPin: String?
            if cleanedPin.isEmpty {
                finalPin = nil
            } else {
                guard RelayBoxASN1SPKI.isValidSPKIHex(cleanedPin) else {
                    throw RelayBoxRemoteError.invalidSPKIPin
                }
                finalPin = cleanedPin
            }
            let displayName = name.trimmingCharacters(in: .whitespacesAndNewlines)
            let node = RelayBoxRemoteNode(
                id: existing?.id ?? UUID(),
                name: displayName.isEmpty ? (url.host ?? "relay-box") : displayName,
                baseURL: url,
                pinnedSPKISHA256: finalPin,
                portalURL: existing?.portalURL,
                linkedSubscriptionId: existing?.linkedSubscriptionId,
                lastStatus: existing?.lastStatus,
                lastSyncedAt: existing?.lastSyncedAt
            )
            let pwd = password.trimmingCharacters(in: .whitespacesAndNewlines)
            onSave(node, pwd.isEmpty ? nil : pwd)
            dismiss()
        } catch {
            errorText = error.localizedDescription
        }
    }
}

// MARK: - Sign-In / 2FA TOTP Sheet

private struct RelayBoxRemoteSignInSheet: View {
    @Environment(\.dismiss) private var dismiss

    let node: RelayBoxRemoteNode
    let requiresTOTP: Bool
    let onAuthenticated: (RelayBoxRemoteNodeStatus, String, Bool) -> Void

    @State private var password: String
    @State private var totpCode: String = ""
    @State private var rememberPassword: Bool = true
    @State private var needsTOTP: Bool
    @State private var isLoading = false
    @State private var errorText: String?

    init(
        node: RelayBoxRemoteNode,
        savedPassword: String,
        requiresTOTP: Bool,
        onAuthenticated: @escaping (RelayBoxRemoteNodeStatus, String, Bool) -> Void
    ) {
        self.node = node
        self.requiresTOTP = requiresTOTP
        self.onAuthenticated = onAuthenticated
        _password = State(initialValue: savedPassword)
        _needsTOTP = State(initialValue: requiresTOTP)
    }

    var body: some View {
        HiddifyPageScaffold(
            title: L("remote_unlock_title"),
            leading: .close,
            dismissKeyboardInteractively: true
        ) {
            HiddifySectionCard(title: node.name) {
                HiddifySecureFieldRow(label: L("password"), placeholder: L("password"), text: $password)
                if needsTOTP {
                    HiddifyTextFieldRow(
                        label: L("remote_totp_code"),
                        placeholder: "123456",
                        text: $totpCode,
                        monospaced: true,
                        keyboardType: .numberPad
                    )
                }
                HiddifyToggleRow(L("remote_remember_keychain"), isOn: $rememberPassword)
            }

            if let errorText {
                HiddifyCard(cornerRadius: 14, padding: 12, borderColor: HiddifyPalette.errorRose.opacity(0.45)) {
                    Text(errorText)
                        .font(.caption)
                        .foregroundStyle(HiddifyPalette.errorRose)
                }
            }

            HiddifyPrimaryButton(
                title: isLoading ? L("connecting_status") : L("remote_action_unlock"),
                systemImage: "lock.open.fill",
                isDisabled: isLoading || password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ) {
                submitLogin()
            }
        }
    }

    private func submitLogin() {
        errorText = nil
        isLoading = true
        let pwd = password
        let code = totpCode.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            defer { isLoading = false }
            do {
                let status = try await RelayBoxRemoteClient.shared.login(
                    node: node,
                    password: pwd,
                    totpCode: code.isEmpty ? nil : code
                )
                onAuthenticated(status, pwd, rememberPassword)
                dismiss()
            } catch RelayBoxRemoteError.totpRequired {
                needsTOTP = true
                errorText = L("remote_totp_required_hint")
            } catch {
                errorText = error.localizedDescription
            }
        }
    }
}

// MARK: - 7-Step Doctor Report Sheet

private struct RelayBoxDoctorSheet: View {
    let nodeName: String
    let report: RelayBoxDoctorReport

    var body: some View {
        HiddifyPageScaffold(
            title: L("remote_doctor_title"),
            leading: .close
        ) {
            HiddifySectionCard(
                title: nodeName,
                badge: report.passed ? "PASS" : "FAIL",
                badgeTint: report.passed ? HiddifyPalette.connectedEmerald : HiddifyPalette.errorRose
            ) {
                ForEach(report.checks) { check in
                    HStack(alignment: .top, spacing: 10) {
                        Circle()
                            .fill(colorForStatus(check.status))
                            .frame(width: 8, height: 8)
                            .padding(.top, 5)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(check.step). \(check.name)")
                                .font(.caption.weight(.bold))
                                .foregroundStyle(.primary)
                            if !check.detail.isEmpty {
                                Text(check.detail)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        Spacer()
                    }
                    if check.id != report.checks.last?.id {
                        Divider()
                    }
                }
            }
        }
    }

    private func colorForStatus(_ status: String) -> Color {
        switch status.lowercased() {
        case "ok", "pass": return HiddifyPalette.connectedEmerald
        case "warn", "warning": return HiddifyPalette.connectingAmber
        default: return HiddifyPalette.errorRose
        }
    }
}
