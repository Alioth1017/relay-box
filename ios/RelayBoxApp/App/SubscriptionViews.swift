import SwiftUI

struct SubscriptionEditView: View {
    enum Mode {
        case add
        case edit(ServerSubscription)
    }

    let mode: Mode
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var name: String = ""
    @State private var urlString: String = ""
    @State private var updateIntervalHours: Int = 0
    private let intervalOptions = [0, 6, 12, 24, 72, 168]

    init(mode: Mode) {
        self.mode = mode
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
        !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !urlString.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var isModalAdd: Bool {
        if case .add = mode { return true }
        return false
    }

    var body: some View {
        HiddifyPageScaffold(
            title: title,
            leading: isModalAdd ? .close : .back,
            hidesTabBar: !isModalAdd,
            dismissKeyboardInteractively: true
        ) {
            HiddifyPillButton(title: L("save"), isDisabled: !canSave) {
                save()
            }
        } content: {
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

                VStack(alignment: .leading, spacing: 8) {
                    Text(L("subscription_update_interval"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 72), spacing: 8)], spacing: 8) {
                        ForEach(intervalOptions, id: \.self) { hours in
                            let selected = updateIntervalHours == hours
                            let label = hours == 0 ? L("update_interval_off") : "\(hours)\(L("hours_suffix"))"
                            Button {
                                updateIntervalHours = hours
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
                        }
                    }
                }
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
                Button {
                    configManager.refreshSubscription(sub.id)
                    HiddifyHaptics.impact(.light)
                    dismiss()
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "arrow.clockwise")
                            .font(.subheadline.weight(.semibold))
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
                }
                .buttonStyle(.plain)

                Button(role: .destructive) {
                    configManager.deleteSubscription(sub.id)
                    HiddifyHaptics.impact(.light)
                    dismiss()
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "trash")
                            .font(.subheadline.weight(.semibold))
                        Text(L("delete"))
                            .font(.subheadline.weight(.bold))
                    }
                    .foregroundStyle(HiddifyPalette.errorRose)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 13)
                    .background(
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .fill(
                                HiddifyPalette.pillBackground(
                                    HiddifyPalette.errorRose,
                                    scheme: colorScheme,
                                    trueBlack: themeManager.isTrueBlack
                                )
                            )
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .stroke(
                                HiddifyPalette.pillBorder(
                                    HiddifyPalette.errorRose,
                                    scheme: colorScheme,
                                    trueBlack: themeManager.isTrueBlack
                                ),
                                lineWidth: 1
                            )
                    )
                }
                .buttonStyle(.plain)
            }
        }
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
        guard let url = URL(string: urlString.trimmingCharacters(in: .whitespacesAndNewlines)) else { return }
        let interval: Int? = updateIntervalHours > 0 ? updateIntervalHours : nil

        switch mode {
        case .add:
            configManager.addSubscription(url: url, name: name.trimmingCharacters(in: .whitespacesAndNewlines))
        case .edit(let sub):
            configManager.updateSubscription(
                sub.id,
                name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                url: url,
                updateIntervalHours: interval,
                updateIntervalProvided: true
            )
        }
        dismiss()
    }
}
