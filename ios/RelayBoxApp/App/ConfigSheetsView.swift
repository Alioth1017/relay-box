import SwiftUI
import Libbox
import UIKit

// MARK: - Add Rule Sheet

struct AddRuleView: View {
    @Environment(\.dismiss) private var dismiss

    @State private var selectedType: RuleType = .domainSuffix
    @State private var value: String = ""
    @State private var selectedPolicy: RulePolicy = .proxy

    var onSave: (Rule) -> Void

    private var needsValue: Bool {
        selectedType != .match && selectedType != .final
    }

    private var canSave: Bool {
        !needsValue || !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        HiddifyPageScaffold(
            title: L("add_rule"),
            leading: .close
        ) {
            HiddifyPillButton(title: L("save"), isDisabled: !canSave) {
                let rule = Rule(
                    type: selectedType,
                    value: value.trimmingCharacters(in: .whitespacesAndNewlines),
                    policy: selectedPolicy
                )
                onSave(rule)
                dismiss()
            }
        } content: {
            HiddifySectionCard(title: L("add_rule")) {
                HiddifyMenuRow(label: L("type"), valueText: selectedType.rawValue, monospaced: true) {
                    ForEach(RuleType.editableCases, id: \.self) { ruleType in
                        Button(ruleType.rawValue) {
                            selectedType = ruleType
                        }
                    }
                }

                if needsValue {
                    HiddifyTextFieldRow(
                        label: L("value"),
                        placeholder: "example.com",
                        text: $value,
                        monospaced: true
                    )
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text(L("policy"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    HiddifySegmentedBar(
                        options: [
                            (RulePolicy.proxy, L("policy_proxy")),
                            (RulePolicy.direct, L("policy_direct")),
                            (RulePolicy.reject, L("policy_reject"))
                        ],
                        selection: $selectedPolicy
                    )
                }
            }

            HiddifyPrimaryButton(
                title: L("save"),
                systemImage: "checkmark.circle.fill",
                isDisabled: !canSave
            ) {
                let rule = Rule(
                    type: selectedType,
                    value: value.trimmingCharacters(in: .whitespacesAndNewlines),
                    policy: selectedPolicy
                )
                onSave(rule)
                dismiss()
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }
}

// MARK: - Config Editor Sheet

struct ConfigEditorView: View {
    @Binding var content: String
    var onSave: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        HiddifyPageScaffold(
            title: L("edit_config"),
            leading: .close,
            scrollable: false
        ) {
            HiddifyPillButton(title: L("save")) {
                onSave(content)
                dismiss()
            }
        } content: {
            HiddifyCard(cornerRadius: 16, padding: 10) {
                TextEditor(text: $content)
                    .font(.system(.footnote, design: .monospaced))
                    .foregroundStyle(.primary)
                    .scrollContentBackground(.hidden)
            }
            .padding(.horizontal, 16)
            .padding(.top, 8)
            .padding(.bottom, 16)
        }
    }
}

// MARK: - Rule Row View

struct RuleRowView: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let rule: Rule
    let onPolicyTap: () -> Void
    let onDelete: () -> Void
    let onSetPolicy: (RulePolicy) -> Void

    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(rule.value.isEmpty ? rule.type.rawValue : rule.value)
                    .font(.caption.weight(.semibold).monospaced())
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Text(rule.type.rawValue)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button(action: onPolicyTap) {
                HiddifyBadge(text: rule.policy.rawValue, tint: ConfigView.policyColor(for: rule.policy))
            }
            .buttonStyle(.plain)

            Button(role: .destructive, action: onDelete) {
                Image(systemName: "trash")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(HiddifyPalette.errorRose)
                    .padding(6)
                    .background(
                        Circle().fill(
                            HiddifyPalette.pillBackground(
                                HiddifyPalette.errorRose,
                                scheme: colorScheme,
                                trueBlack: themeManager.isTrueBlack
                            )
                        )
                    )
                    .overlay(
                        Circle().stroke(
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
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
        )
        .contextMenu {
            Button { onSetPolicy(.proxy) } label: {
                Label(L("policy_proxy"), systemImage: "globe")
            }
            Button { onSetPolicy(.direct) } label: {
                Label(L("policy_direct"), systemImage: "arrow.right")
            }
            Button { onSetPolicy(.reject) } label: {
                Label(L("policy_reject"), systemImage: "nosign")
            }
            Divider()
            Button(role: .destructive, action: onDelete) {
                Label(L("delete"), systemImage: "trash")
            }
        }
    }
}

// MARK: - Custom Rule-Set Sheet

struct AddCustomRuleSetView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var name: String = ""
    @State private var url: String = ""
    @State private var policy: RulePolicy = .proxy
    var onSave: (CustomRuleSet) -> Void

    private var isValid: Bool {
        !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && CustomRuleSet.isValidHTTPSURL(url)
    }

    var body: some View {
        HiddifyPageScaffold(
            title: L("add_rule_set"),
            leading: .close
        ) {
            HiddifyPillButton(title: L("save"), isDisabled: !isValid) {
                let set = CustomRuleSet(
                    name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                    url: url.trimmingCharacters(in: .whitespacesAndNewlines),
                    policy: policy
                )
                onSave(set)
                dismiss()
            }
        } content: {
            HiddifySectionCard(title: L("rule_set_presets")) {
                VStack(spacing: 8) {
                    ForEach(CustomRuleSet.curatedPresets, id: \.url) { preset in
                        Button {
                            let set = CustomRuleSet(
                                name: preset.name,
                                url: preset.url,
                                policy: preset.policy
                            )
                            onSave(set)
                            HiddifyHaptics.notify(.success)
                            dismiss()
                        } label: {
                            HStack {
                                Text(preset.name)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(.primary)
                                Spacer()
                                HiddifyBadge(
                                    text: preset.policy.rawValue,
                                    tint: ConfigView.policyColor(for: preset.policy)
                                )
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 10)
                            .background(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack))
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .stroke(HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            HiddifySectionCard(title: L("details")) {
                HiddifyTextFieldRow(
                    label: L("name"),
                    placeholder: L("name"),
                    text: $name,
                    disableAutocapitalization: false
                )
                HiddifyTextFieldRow(
                    label: L("url"),
                    placeholder: "https://example.com/ruleset.srs",
                    text: $url,
                    monospaced: true
                )
                VStack(alignment: .leading, spacing: 6) {
                    Text(L("policy"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    HiddifySegmentedBar(
                        options: [
                            (RulePolicy.proxy, L("policy_proxy")),
                            (RulePolicy.direct, L("policy_direct")),
                            (RulePolicy.reject, L("policy_reject"))
                        ],
                        selection: $policy
                    )
                }
                HiddifyAlertBanner(kind: .info, message: L("rule_set_https_only"))
            }

            HiddifyPrimaryButton(
                title: L("save"),
                systemImage: "checkmark.circle.fill",
                isDisabled: !isValid
            ) {
                let set = CustomRuleSet(
                    name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                    url: url.trimmingCharacters(in: .whitespacesAndNewlines),
                    policy: policy
                )
                onSave(set)
                dismiss()
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }
}

// MARK: - Redacted Config Preview & Validator Sheet

struct ConfigPreviewSheetView: View {
    @ObservedObject var configManager: ConfigManager
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var redactedJSON: String = ""
    @State private var validationError: String?
    @State private var isValid = false
    @State private var copied = false

    var body: some View {
        HiddifyPageScaffold(
            title: L("view_compiled_config"),
            leading: .close,
            scrollable: false
        ) {
            HiddifyPillButton(
                title: copied ? L("copied") : L("copy_redacted"),
                systemImage: copied ? "checkmark" : "doc.on.doc",
                tint: copied ? HiddifyPalette.connectedEmerald : HiddifyPalette.brandIndigo,
                isDisabled: redactedJSON.isEmpty
            ) {
                UIPasteboard.general.string = redactedJSON
                copied = true
                HiddifyHaptics.notify(.success)
            }
        } content: {
            VStack(spacing: 12) {
                HiddifyAlertBanner(
                    kind: isValid ? .success : .error,
                    message: isValid
                        ? String(format: L("config_valid_singbox"), LibboxVersion())
                        : (validationError ?? L("error"))
                )
                .padding(.horizontal, 16)
                .padding(.top, 8)

                ScrollView {
                    Text(redactedJSON)
                        .font(.caption.monospaced())
                        .foregroundStyle(.primary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(14)
                        .textSelection(.enabled)
                }
                .background(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .fill(HiddifyPalette.surface(colorScheme, trueBlack: themeManager.isTrueBlack))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .stroke(HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                )
                .padding(.horizontal, 16)

                Text(L("config_redacted_notice"))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 14)
            }
        }
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled else { return }
            copied = false
        }
        .onAppear(perform: compileAndValidate)
    }

    private func compileAndValidate() {
        guard let serverID = configManager.selectedServerId,
              let server = configManager.proxies.first(where: { $0.id == serverID }) else {
            isValid = false
            validationError = L("no_servers_tip")
            redactedJSON = "{}"
            return
        }

        do {
            let (_, optionalJSON) = try SnapshotCompiler.compile(config: configManager, server: server)
            guard let rawJSON = optionalJSON else {
                isValid = false
                validationError = L("error")
                redactedJSON = "{}"
                return
            }

            var checkError: NSError?
            let ok = LibboxCheckConfig(rawJSON, &checkError)
            isValid = ok
            validationError = ok ? nil : (checkError?.localizedDescription ?? L("error"))
            // SECURITY: Display and copy ONLY redacted JSON.
            redactedJSON = SingBoxConfigBuilder.redactSecrets(in: rawJSON)
        } catch {
            isValid = false
            validationError = error.localizedDescription
            redactedJSON = "{}"
        }
    }
}
