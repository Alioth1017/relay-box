import SwiftUI

struct HiddifyProfilesSheetView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var themeManager: ThemeManager

    var onSelectSubscription: ((UUID) -> Void)? = nil
    var onSelectLocalNodes: (() -> Void)? = nil

    @State private var showingAddSubscriptionSheet = false
    @State private var pendingDeleteSubscription: ServerSubscription?
    @State private var alertMessage: AppAlertMessage?
    @State private var showToast = false
    @State private var toastMessage = ""
    @State private var toastType: ToastView.ToastType = .success

    var body: some View {
        NavigationStack {
            pageContent
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        .sheet(isPresented: $showingAddSubscriptionSheet) {
            SubscriptionEditView(
                mode: .add,
                onImportedToast: { message, type in
                    toastMessage = message
                    toastType = type
                    showToast = true
                },
                onImportedAlert: { alert in
                    alertMessage = alert
                }
            )
            .hiddifySheetBackground()
        }
        .confirmationDialog(
            L("delete"),
            isPresented: Binding(
                get: { pendingDeleteSubscription != nil },
                set: { if !$0 { pendingDeleteSubscription = nil } }
            ),
            titleVisibility: .visible,
            presenting: pendingDeleteSubscription
        ) { sub in
            Button(L("delete"), role: .destructive) {
                configManager.deleteSubscription(sub.id)
                pendingDeleteSubscription = nil
            }
            Button(L("cancel"), role: .cancel) {
                pendingDeleteSubscription = nil
            }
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
    }

    private var pageContent: some View {
        HiddifyPageScaffold(
            title: L("subscriptions"),
            leading: .close
        ) {
            HiddifyCircleIconButton(systemName: "plus", isPrimaryGradient: true) {
                showingAddSubscriptionSheet = true
            }
        } content: {
            if configManager.subscriptions.isEmpty {
                HiddifyEmptyStateView(
                    icon: "link.badge.plus",
                    title: L("subscriptions"),
                    subtitle: L("no_profiles_subtitle"),
                    tint: HiddifyPalette.brandIndigo,
                    actionTitle: L("add_subscription")
                ) {
                    showingAddSubscriptionSheet = true
                }
            } else {
                ForEach(configManager.subscriptions) { sub in
                    let count = configManager.proxies(for: sub.id).count
                    let isSelected = configManager.activeProfileId == sub.id
                    profileTile(
                        subscription: sub,
                        nodeCount: count,
                        isSelected: isSelected,
                        onTap: {
                            configManager.selectProfile(sub.id)
                            onSelectSubscription?(sub.id)
                            HiddifyHaptics.impact(.light)
                            dismiss()
                        },
                        onDeleteRequest: {
                            pendingDeleteSubscription = sub
                        }
                    )
                }
            }

            if !configManager.manualProxies.isEmpty {
                Button {
                    onSelectLocalNodes?()
                    HiddifyHaptics.impact(.light)
                    dismiss()
                } label: {
                    HiddifyCard(padding: 14) {
                        HStack(spacing: 12) {
                            Image(systemName: "server.rack")
                                .font(.title3)
                                .foregroundStyle(HiddifyPalette.brandViolet)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(L("local_nodes"))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                Text(String(format: L("nodes_count_format"), configManager.manualProxies.count))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func profileTile(
        subscription: ServerSubscription,
        nodeCount: Int,
        isSelected: Bool,
        onTap: @escaping () -> Void,
        onDeleteRequest: @escaping () -> Void
    ) -> some View {
        let isRefreshing = configManager.refreshingSubscriptionIDs.contains(subscription.id)
        return HiddifyCard(
            padding: 14,
            borderColor: isSelected ? HiddifyPalette.brandIndigo : nil
        ) {
            VStack(spacing: 10) {
                HStack(spacing: 12) {
                    Button(action: onTap) {
                        HStack(spacing: 12) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .fill((isSelected ? HiddifyPalette.brandIndigo : Color.secondary).opacity(0.14))
                                    .frame(width: 40, height: 40)
                                Image(systemName: "link.circle.fill")
                                    .font(.system(size: 18, weight: .semibold))
                                    .foregroundStyle(isSelected ? HiddifyPalette.brandIndigo : Color.secondary)
                            }
                            VStack(alignment: .leading, spacing: 3) {
                                Text(subscription.name)
                                    .font(.headline)
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                HStack(spacing: 6) {
                                    Text(String(format: L("nodes_count_format"), nodeCount))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    if let expireAt = subscription.expireAt {
                                        let days = Calendar.current.dateComponents([.day], from: Date(), to: expireAt).day ?? 0
                                        HiddifyBadge(
                                            text: days < 0 ? L("expired") : String(format: L("days_remaining_format"), days),
                                            tint: days < 0 ? HiddifyPalette.errorRose : (days <= 7 ? HiddifyPalette.connectingAmber : HiddifyPalette.connectedEmerald)
                                        )
                                    }
                                }
                                Text("\(L("updated_prefix"))\(subscription.lastUpdated?.formatted(date: .numeric, time: .shortened) ?? L("never"))")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                        }
                    }
                    .buttonStyle(.plain)

                    HStack(spacing: 6) {
                        Button {
                            guard !isRefreshing else { return }
                            HiddifyHaptics.impact(.light)
                            configManager.refreshSubscription(subscription.id) { result in
                                DispatchQueue.main.async {
                                    switch result {
                                    case .success(let count):
                                        toastMessage = String(format: L("subscription_updated_nodes_format"), count)
                                        toastType = .success
                                        showToast = true
                                        HiddifyHaptics.notify(.success)
                                    case .failure(let error):
                                        toastMessage = error.localizedDescription
                                        toastType = .error
                                        showToast = true
                                        HiddifyHaptics.notify(.error)
                                    }
                                }
                            }
                        } label: {
                            Group {
                                if isRefreshing {
                                    ProgressView()
                                        .scaleEffect(0.7)
                                } else {
                                    Image(systemName: "arrow.clockwise")
                                        .font(.subheadline)
                                        .foregroundStyle(HiddifyPalette.brandIndigo)
                                }
                            }
                            .frame(width: 30, height: 30)
                            .background(
                                Circle().fill(
                                    HiddifyPalette.pillBackground(
                                        HiddifyPalette.brandIndigo,
                                        scheme: colorScheme,
                                        trueBlack: themeManager.isTrueBlack
                                    )
                                )
                            )
                            .overlay(
                                Circle().stroke(
                                    HiddifyPalette.pillBorder(
                                        HiddifyPalette.brandIndigo,
                                        scheme: colorScheme,
                                        trueBlack: themeManager.isTrueBlack
                                    ),
                                    lineWidth: 1
                                )
                            )
                        }
                        .buttonStyle(.plain)
                        .disabled(isRefreshing)
                        .accessibilityLabel(L("update_now"))

                        NavigationLink(destination: SubscriptionEditView(mode: .edit(subscription))) {
                            Image(systemName: "pencil")
                                .font(.subheadline)
                                .foregroundStyle(HiddifyPalette.unselectedLabel(colorScheme))
                                .padding(7)
                                .background(
                                    Circle().fill(
                                        HiddifyPalette.controlSurface(colorScheme, trueBlack: themeManager.isTrueBlack)
                                    )
                                )
                                .overlay(
                                    Circle().stroke(
                                        HiddifyPalette.controlBorder(colorScheme, trueBlack: themeManager.isTrueBlack),
                                        lineWidth: 1
                                    )
                                )
                        }
                    }
                }

                if subscription.webPageURL != nil || subscription.supportURL != nil {
                    HStack(spacing: 8) {
                        if let webURL = subscription.webPageURL {
                            Link(destination: webURL) {
                                Label(L("subscription_website"), systemImage: "safari")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(HiddifyPalette.brandIndigo)
                                    .padding(.horizontal, 9)
                                    .padding(.vertical, 5)
                                    .background(
                                        Capsule().fill(
                                            HiddifyPalette.pillBackground(
                                                HiddifyPalette.brandIndigo,
                                                scheme: colorScheme,
                                                trueBlack: themeManager.isTrueBlack
                                            )
                                        )
                                    )
                                    .overlay(
                                        Capsule().stroke(
                                            HiddifyPalette.pillBorder(
                                                HiddifyPalette.brandIndigo,
                                                scheme: colorScheme,
                                                trueBlack: themeManager.isTrueBlack
                                            ),
                                            lineWidth: 1
                                        )
                                    )
                            }
                        }
                        if let supportURL = subscription.supportURL {
                            Link(destination: supportURL) {
                                Label(L("subscription_support"), systemImage: "questionmark.circle")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(HiddifyPalette.connectedTeal)
                                    .padding(.horizontal, 9)
                                    .padding(.vertical, 5)
                                    .background(
                                        Capsule().fill(
                                            HiddifyPalette.pillBackground(
                                                HiddifyPalette.connectedTeal,
                                                scheme: colorScheme,
                                                trueBlack: themeManager.isTrueBlack
                                            )
                                        )
                                    )
                                    .overlay(
                                        Capsule().stroke(
                                            HiddifyPalette.pillBorder(
                                                HiddifyPalette.connectedTeal,
                                                scheme: colorScheme,
                                                trueBlack: themeManager.isTrueBlack
                                            ),
                                            lineWidth: 1
                                        )
                                    )
                            }
                        }
                        Spacer()
                    }
                }

                if let total = subscription.totalBytes, total > 0 {
                    let used = max(0, (subscription.uploadBytes ?? 0) + (subscription.downloadBytes ?? 0))
                    let progress = min(1.0, Double(used) / Double(total))
                    VStack(spacing: 4) {
                        ProgressView(value: progress)
                            .tint(progress > 0.9 ? HiddifyPalette.errorRose : HiddifyPalette.brandIndigo)
                        HStack {
                            Text("\(ConnectionMonitor.formatBytes(Double(used))) / \(ConnectionMonitor.formatBytes(Double(total)))")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                            Spacer()
                            if isSelected {
                                Image(systemName: "checkmark.circle.fill")
                                    .font(.caption)
                                    .foregroundStyle(HiddifyPalette.brandIndigo)
                            }
                        }
                    }
                }
            }
            .contextMenu {
                Button(L("update_now"), systemImage: "arrow.clockwise") {
                    configManager.refreshSubscription(subscription.id)
                }
                Button(L("delete"), systemImage: "trash", role: .destructive) {
                    onDeleteRequest()
                }
            }
        }
    }
}

struct HiddifyAddProfileSheet: View {
    @EnvironmentObject private var configManager: ConfigManager

    var onPasteImport: () -> Void
    var onScanQR: () -> Void
    var onManualNode: () -> Void
    var onImportFile: () -> Void
    var onSubscriptionSubmitted: (String, String, Int?) -> Void

    @State private var showURLForm = false
    @State private var urlInput = ""
    @State private var nameInput = ""
    @State private var updateIntervalHours: Int = 0
    @State private var urlValidationError: String?

    var body: some View {
        HiddifyPageScaffold(
            title: showURLForm ? L("import_url_title") : L("add_profile"),
            leading: showURLForm
                ? .custom(systemName: "chevron.left") { withAnimation { showURLForm = false } }
                : .close,
            dismissKeyboardInteractively: showURLForm
        ) {
            if showURLForm {
                HiddifySectionCard(title: L("details")) {
                    HiddifyTextFieldRow(
                        label: L("name"),
                        placeholder: L("name"),
                        text: $nameInput,
                        disableAutocapitalization: false
                    )
                    HiddifyTextFieldRow(
                        label: L("url"),
                        placeholder: L("url_placeholder"),
                        text: $urlInput,
                        monospaced: true
                    )
                    SubscriptionIntervalPicker(hours: $updateIntervalHours)
                }

                if let urlValidationError {
                    HiddifyAlertBanner(kind: .error, message: urlValidationError)
                }

                HiddifyPrimaryButton(
                    title: L("import"),
                    systemImage: "arrow.down.circle.fill",
                    isDisabled: urlInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                ) {
                    guard let validURL = SubscriptionService.parseSafeHTTPURL(urlInput) else {
                        urlValidationError = L("failed_parse_config")
                        HiddifyHaptics.notify(.error)
                        return
                    }
                    urlValidationError = nil
                    onSubscriptionSubmitted(validURL.absoluteString, nameInput, updateIntervalHours > 0 ? updateIntervalHours : nil)
                }
            } else {
                addOptionCard(
                    title: L("add_from_clipboard"),
                    icon: "doc.on.clipboard.fill",
                    tint: HiddifyPalette.brandIndigo,
                    action: onPasteImport
                )
                addOptionCard(
                    title: L("scan_qr_code"),
                    icon: "qrcode.viewfinder",
                    tint: HiddifyPalette.connectedTeal,
                    action: onScanQR
                )
                addOptionCard(
                    title: L("subscribe_import_url"),
                    icon: "link.badge.plus",
                    tint: HiddifyPalette.brandViolet
                ) {
                    withAnimation { showURLForm = true }
                }
                addOptionCard(
                    title: L("manual_input"),
                    icon: "slider.horizontal.below.rectangle",
                    tint: HiddifyPalette.connectingAmber,
                    action: onManualNode
                )
                addOptionCard(
                    title: L("import_config_file"),
                    icon: "doc.badge.plus",
                    tint: HiddifyPalette.connectedEmerald,
                    action: onImportFile
                )

                HiddifyCard(padding: 14) {
                    HiddifyToggleRow(
                        L("auto_ping_after_import"),
                        subtitle: L("auto_ping_after_import_desc"),
                        isOn: $configManager.autoPingAfterImport
                    )
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private func addOptionCard(title: String, icon: String, tint: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HiddifyCard(padding: 14) {
                HStack(spacing: 14) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(tint.opacity(0.15))
                            .frame(width: 42, height: 42)
                        Image(systemName: icon)
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundStyle(tint)
                    }
                    Text(title)
                        .font(.body.weight(.semibold))
                        .foregroundStyle(.primary)
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
            }
        }
        .buttonStyle(.plain)
    }
}
