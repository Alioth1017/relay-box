import SwiftUI

struct SubscriptionEditView: View {
    enum Mode {
        case add
        case edit(ServerSubscription)
    }

    let mode: Mode
    var isModalRoot: Bool = false
    var onImportedToast: (@MainActor @Sendable (String, ToastView.ToastType) -> Void)? = nil
    var onImportedAlert: (@MainActor @Sendable (AppAlertMessage) -> Void)? = nil

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var name: String = ""
    @State private var urlString: String = ""
    @State private var updateIntervalHours: Int = 0
    @State private var showDeleteConfirm = false
    @State private var showToast = false
    @State private var toastMessage = ""
    @State private var toastType: ToastView.ToastType = .success

    init(
        mode: Mode,
        isModalRoot: Bool = false,
        onImportedToast: (@MainActor @Sendable (String, ToastView.ToastType) -> Void)? = nil,
        onImportedAlert: (@MainActor @Sendable (AppAlertMessage) -> Void)? = nil
    ) {
        self.mode = mode
        self.isModalRoot = isModalRoot
        self.onImportedToast = onImportedToast
        self.onImportedAlert = onImportedAlert
        switch mode {
        case .add:
            _name = State(initialValue: "")
            _urlString = State(initialValue: "")
            _updateIntervalHours = State(initialValue: 0)
        case .edit(let sub):
            _name = State(initialValue: sub.name)
            _urlString = State(initialValue: sub.url.absoluteString)
            _updateIntervalHours = State(initialValue: max(0, sub.updateIntervalHours ?? 0))
        }
    }

    private var canSave: Bool {
        let hasURL = !urlString.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        if case .edit = mode {
            return !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && hasURL
        }
        return hasURL
    }

    private var isModalAdd: Bool {
        if case .add = mode { return true }
        return false
    }

    var body: some View {
        HiddifyPageScaffold(
            title: title,
            leading: (isModalAdd || isModalRoot) ? .close : .back,
            hidesTabBar: !(isModalAdd || isModalRoot)
        ) {
            HiddifySectionCard(title: L("details")) {
                HiddifyTextFieldRow(
                    label: L("name"),
                    placeholder: L("name"),
                    text: $name,
                    disableAutocapitalization: false
                )
                HiddifyTextFieldRow(
                    label: L("url"),
                    placeholder: "https://example.com/sub",
                    text: $urlString,
                    monospaced: true
                )

                SubscriptionIntervalPicker(hours: $updateIntervalHours)
            }

            if case .edit(let sub) = mode, hasSubscriptionMetadata(sub) {
                HiddifySectionCard(title: L("subscription_info")) {
                    if let total = sub.totalBytes, total > 0 {
                        let used = max(0, (sub.uploadBytes ?? 0) + (sub.downloadBytes ?? 0))
                        VStack(spacing: 6) {
                            HiddifyInfoRow(
                                label: L("subscription_traffic"),
                                value: "\(ConnectionMonitor.formatBytes(Double(used))) / \(ConnectionMonitor.formatBytes(Double(total)))"
                            )
                            ProgressView(value: min(1.0, Double(used) / Double(total)))
                                .tint(HiddifyPalette.brandIndigo)
                        }
                    }
                    if let expireAt = sub.expireAt {
                        HiddifyInfoRow(
                            label: L("subscription_expire"),
                            value: expireAt.formatted(date: .abbreviated, time: .shortened),
                            monospaced: false
                        )
                    }
                    if let webURL = sub.webPageURL {
                        Divider()
                        Link(destination: webURL) {
                            HiddifyNavigationRow(
                                title: L("subscription_website"),
                                systemImage: "safari",
                                tint: HiddifyPalette.brandIndigo
                            )
                        }
                    }
                    if let supportURL = sub.supportURL {
                        Divider()
                        Link(destination: supportURL) {
                            HiddifyNavigationRow(
                                title: L("subscription_support"),
                                systemImage: "questionmark.circle",
                                tint: HiddifyPalette.connectedTeal
                            )
                        }
                    }
                }
            }

            HiddifyPrimaryButton(
                title: L("save"),
                systemImage: "checkmark.circle.fill",
                isDisabled: !canSave
            ) {
                save()
            }

            if case .edit(let sub) = mode {
                let isRefreshing = configManager.refreshingSubscriptionIDs.contains(sub.id)
                Button {
                    guard !isRefreshing else { return }
                    HiddifyHaptics.impact(.light)
                    configManager.refreshSubscription(sub.id) { result in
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
                    HStack(spacing: 8) {
                        if isRefreshing {
                            ProgressView()
                                .scaleEffect(0.8)
                        } else {
                            Image(systemName: "arrow.clockwise")
                                .font(.subheadline.weight(.semibold))
                        }
                        Text(L("update_now"))
                            .font(.subheadline.weight(.bold))
                    }
                    .foregroundStyle(HiddifyPalette.brandIndigo)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 13)
                    .background(
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .fill(
                                HiddifyPalette.pillBackground(
                                    HiddifyPalette.brandIndigo,
                                    scheme: colorScheme,
                                    trueBlack: themeManager.isTrueBlack
                                )
                            )
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .stroke(
                                HiddifyPalette.pillBorder(
                                    HiddifyPalette.brandIndigo,
                                    scheme: colorScheme,
                                    trueBlack: themeManager.isTrueBlack
                                ),
                                lineWidth: 1
                            )
                    )
                    .opacity(isRefreshing ? 0.7 : 1.0)
                }
                .buttonStyle(.plain)
                .disabled(isRefreshing)

                HiddifyDestructiveButton(title: L("delete")) {
                    showDeleteConfirm = true
                }
            }
        }
        .confirmationDialog(L("delete"), isPresented: $showDeleteConfirm, titleVisibility: .visible) {
            if case .edit(let sub) = mode {
                Button(L("delete"), role: .destructive) {
                    configManager.deleteSubscription(sub.id)
                    dismiss()
                }
            }
            Button(L("cancel"), role: .cancel) {}
        }
        .toast(isPresented: $showToast, message: toastMessage, type: toastType)
    }

    private func hasSubscriptionMetadata(_ sub: ServerSubscription) -> Bool {
        (sub.totalBytes ?? 0) > 0 || sub.uploadBytes != nil || sub.downloadBytes != nil || sub.expireAt != nil || sub.webPageURL != nil || sub.supportURL != nil
    }

    private var title: String {
        switch mode {
        case .add: return L("add_subscription")
        case .edit: return L("edit_subscription")
        }
    }

    private func save() {
        guard let validURL = SubscriptionService.parseSafeHTTPURL(urlString) else {
            toastMessage = L("failed_parse_config")
            toastType = .error
            showToast = true
            HiddifyHaptics.notify(.error)
            return
        }
        let interval: Int? = updateIntervalHours > 0 ? updateIntervalHours : nil

        switch mode {
        case .add:
            ProfileImportCoordinator.importSubscription(
                urlString: validURL.absoluteString,
                name: name,
                updateIntervalHours: interval,
                configManager: configManager,
                onToast: onImportedToast ?? { _, _ in },
                onAlert: onImportedAlert ?? { _ in }
            )
        case .edit(let sub):
            configManager.updateSubscription(
                sub.id,
                name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                url: validURL,
                updateIntervalHours: interval,
                updateIntervalProvided: true
            )
        }
        dismiss()
    }
}

struct SubscriptionIntervalPicker: View {
    static let options = [0, 6, 12, 24, 72, 168]

    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager
    @Binding var hours: Int

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(L("subscription_update_interval"))
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 72), spacing: 8)], spacing: 8) {
                ForEach(Self.options, id: \.self) { option in
                    let selected = hours == option
                    let label = option == 0 ? L("update_interval_off") : "\(option)\(L("hours_suffix"))"
                    Button {
                        hours = option
                        HiddifyHaptics.impact(.light)
                    } label: {
                        Text(label)
                            .font(.caption.weight(.bold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                            .background(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .fill(selected ? HiddifyPalette.solidIndigo : HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack))
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .stroke(
                                        selected ? Color.clear : HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack),
                                        lineWidth: 1
                                    )
                            )
                            .foregroundStyle(selected ? Color.white : HiddifyPalette.unselectedLabel(colorScheme))
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(selected ? .isSelected : [])
                }
            }
        }
    }
}
