import SwiftUI

struct HiddifyProfilesSheetView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var themeManager: ThemeManager

    var presentedAsSheet: Bool = true
    var onAddProfile: (() -> Void)? = nil
    var onProfileSelected: (() -> Void)? = nil

    @State private var showingAddSubscriptionSheet = false

    var body: some View {
        Group {
            if presentedAsSheet {
                NavigationStack {
                    pageContent
                }
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
            } else {
                pageContent
            }
        }
        .sheet(isPresented: $showingAddSubscriptionSheet) {
            SubscriptionEditView(mode: .add)
                .hiddifySheetBackground()
        }
    }

    private var pageContent: some View {
        HiddifyPageScaffold(
            title: presentedAsSheet ? L("profiles") : L("subscriptions"),
            leading: presentedAsSheet ? .close : .back,
            hidesTabBar: !presentedAsSheet
        ) {
            HiddifyCircleIconButton(systemName: "plus", isPrimaryGradient: true) {
                if presentedAsSheet, let onAddProfile {
                    onAddProfile()
                } else {
                    showingAddSubscriptionSheet = true
                }
            }
        } content: {
            if presentedAsSheet {
                // All Profiles option
                profileTile(
                    title: L("all_profiles"),
                    icon: "square.stack.3d.up.fill",
                    nodeCount: configManager.proxies.count,
                    isSelected: configManager.activeProfileId == nil,
                    subtitle: nil,
                    subscription: nil
                ) {
                    configManager.selectProfile(nil)
                    HiddifyHaptics.impact(.light)
                    onProfileSelected?()
                    dismiss()
                }
            }

            if !presentedAsSheet && configManager.subscriptions.isEmpty {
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
                // Subscription profiles
                ForEach(configManager.subscriptions) { sub in
                    let count = configManager.proxies(for: sub.id).count
                    let isSelected = configManager.activeProfileId == sub.id
                    profileTile(
                        title: sub.name,
                        icon: "link.circle.fill",
                        nodeCount: count,
                        isSelected: isSelected,
                        subtitle: "\(L("updated_prefix"))\(sub.lastUpdated?.formatted(date: .numeric, time: .shortened) ?? L("never"))",
                        subscription: sub
                    ) {
                        configManager.selectProfile(sub.id)
                        HiddifyHaptics.impact(.light)
                        onProfileSelected?()
                        if presentedAsSheet {
                            dismiss()
                        }
                    }
                }
            }

            if presentedAsSheet && !configManager.manualProxies.isEmpty {
                HiddifyCard(padding: 14) {
                    HStack(spacing: 12) {
                        Image(systemName: "server.rack")
                            .font(.title3)
                            .foregroundStyle(HiddifyPalette.brandViolet)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(L("local_nodes"))
                                .font(.subheadline.weight(.semibold))
                            Text(String(format: L("nodes_count_format"), configManager.manualProxies.count))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                }
            }
        }
    }

    private func profileTile(
        title: String,
        icon: String,
        nodeCount: Int,
        isSelected: Bool,
        subtitle: String?,
        subscription: ServerSubscription?,
        onTap: @escaping () -> Void
    ) -> some View {
        HiddifyCard(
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
                                Image(systemName: icon)
                                    .font(.system(size: 18, weight: .semibold))
                                    .foregroundStyle(isSelected ? HiddifyPalette.brandIndigo : Color.secondary)
                            }
                            VStack(alignment: .leading, spacing: 3) {
                                Text(title)
                                    .font(.headline)
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                HStack(spacing: 6) {
                                    Text(String(format: L("nodes_count_format"), nodeCount))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    if let expireAt = subscription?.expireAt {
                                        let days = Calendar.current.dateComponents([.day], from: Date(), to: expireAt).day ?? 0
                                        HiddifyBadge(
                                            text: days < 0 ? L("expired") : String(format: L("days_remaining_format"), days),
                                            tint: days < 0 ? HiddifyPalette.errorRose : (days <= 7 ? HiddifyPalette.connectingAmber : HiddifyPalette.connectedEmerald)
                                        )
                                    }
                                }
                                if let subtitle {
                                    Text(subtitle)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                        }
                    }
                    .buttonStyle(.plain)

                    if let subscription {
                        HStack(spacing: 6) {
                            Button {
                                configManager.refreshSubscription(subscription.id)
                                HiddifyHaptics.impact(.light)
                            } label: {
                                Image(systemName: "arrow.clockwise")
                                    .font(.subheadline)
                                    .foregroundStyle(HiddifyPalette.brandIndigo)
                                    .padding(7)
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
                    } else if isSelected {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(HiddifyPalette.brandIndigo)
                            .font(.title3)
                    }
                }

                if let subscription, (subscription.webPageURL != nil || subscription.supportURL != nil) {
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

                if let subscription, let total = subscription.totalBytes, total > 0 {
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
                if let subscription {
                    Button(L("update_now"), systemImage: "arrow.clockwise") {
                        configManager.refreshSubscription(subscription.id)
                    }
                    Button(L("delete"), systemImage: "trash", role: .destructive) {
                        configManager.deleteSubscription(subscription.id)
                    }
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
    var onSubscriptionSubmitted: (String, String) -> Void

    @State private var showURLForm = false
    @State private var urlInput = ""
    @State private var nameInput = ""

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
                }

                HiddifyPrimaryButton(
                    title: L("import"),
                    systemImage: "arrow.down.circle.fill",
                    isDisabled: urlInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                ) {
                    onSubscriptionSubmitted(urlInput, nameInput)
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
