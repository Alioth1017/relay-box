import SwiftUI
import Libbox
import UIKit

// MARK: - Add / Edit Rule Sheet

struct AddRuleView: View {
    @Environment(\.dismiss) private var dismiss

    let existingRule: Rule?
    @State private var selectedType: RuleType
    @State private var value: String
    @State private var selectedPolicy: RulePolicy

    var onSave: (Rule) -> Void

    init(existingRule: Rule? = nil, onSave: @escaping (Rule) -> Void) {
        self.existingRule = existingRule
        self.onSave = onSave
        _selectedType = State(initialValue: existingRule?.type ?? .domainSuffix)
        _value = State(initialValue: existingRule?.value ?? "")
        _selectedPolicy = State(initialValue: existingRule?.policy ?? .proxy)
    }

    private var availableTypes: [RuleType] {
        var cases = RuleType.editableCases
        if let existing = existingRule?.type, !cases.contains(existing) {
            cases.append(existing)
        }
        return cases
    }

    private var pageTitle: String {
        existingRule == nil ? L("add_rule") : L("edit_rule")
    }

    private var needsValue: Bool {
        selectedType != .match && selectedType != .final
    }

    private var canSave: Bool {
        !needsValue || !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private func commitSave() {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        let rule = Rule(
            id: existingRule?.id ?? UUID(),
            type: selectedType,
            value: needsValue ? trimmed : "",
            policy: selectedPolicy,
            noResolve: existingRule?.noResolve ?? false
        )
        onSave(rule)
        dismiss()
    }

    var body: some View {
        HiddifyPageScaffold(
            title: pageTitle,
            leading: .close
        ) {
            HiddifySectionCard(title: pageTitle) {
                HiddifyMenuRow(label: L("type"), valueText: ConfigView.localizedRuleTypeLabel(for: selectedType)) {
                    ForEach(availableTypes, id: \.self) { ruleType in
                        Button(ConfigView.localizedRuleTypeLabel(for: ruleType)) {
                            selectedType = ruleType
                        }
                    }
                }

                if needsValue {
                    HiddifyTextFieldRow(
                        label: L("value"),
                        placeholder: selectedType == .geoIP ? "CN, JP, US" : "example.com",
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
                commitSave()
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
            title: L("bulk_text_rules"),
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
    var isReordering: Bool = false
    var canMoveUp: Bool = false
    var canMoveDown: Bool = false
    let onEdit: () -> Void
    let onPolicyTap: () -> Void
    let onMoveUp: () -> Void
    let onMoveDown: () -> Void
    let onMoveToTop: () -> Void
    let onDelete: () -> Void
    let onSetPolicy: (RulePolicy) -> Void

    var body: some View {
        HStack(spacing: 10) {
            if isReordering {
                Image(systemName: "line.3.horizontal")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.secondary)
            }

            if isReordering {
                ruleTextBlock
                Spacer()
            } else {
                Button(action: onEdit) {
                    HStack(spacing: 8) {
                        ruleTextBlock
                        Spacer()
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }

            Button(action: onPolicyTap) {
                HiddifyBadge(text: ConfigView.localizedPolicyLabel(for: rule.policy), tint: ConfigView.policyColor(for: rule.policy))
            }
            .buttonStyle(.plain)

            if isReordering {
                HStack(spacing: 5) {
                    reorderCircleButton(
                        systemName: "chevron.up",
                        accessibilityLabel: L("move_up"),
                        enabled: canMoveUp,
                        action: onMoveUp
                    )
                    reorderCircleButton(
                        systemName: "chevron.down",
                        accessibilityLabel: L("move_down"),
                        enabled: canMoveDown,
                        action: onMoveDown
                    )
                }
            } else {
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
                .accessibilityLabel(L("delete"))
            }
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
            Button(action: onEdit) {
                Label(L("edit"), systemImage: "pencil")
            }
            if canMoveUp {
                Button(action: onMoveToTop) {
                    Label(L("move_to_top"), systemImage: "arrow.up.to.line")
                }
                Button(action: onMoveUp) {
                    Label(L("move_up"), systemImage: "arrow.up")
                }
            }
            if canMoveDown {
                Button(action: onMoveDown) {
                    Label(L("move_down"), systemImage: "arrow.down")
                }
            }
            Divider()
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

    private var ruleTextBlock: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(rule.value.isEmpty ? ConfigView.localizedRuleTypeLabel(for: rule.type) : rule.value)
                .font(.caption.weight(.semibold).monospaced())
                .foregroundStyle(.primary)
                .lineLimit(1)
            Text(ConfigView.localizedRuleTypeLabel(for: rule.type))
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    private func reorderCircleButton(
        systemName: String,
        accessibilityLabel: String,
        enabled: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button {
            HiddifyHaptics.impact(.light)
            action()
        } label: {
            Image(systemName: systemName)
                .font(.caption2.weight(.bold))
                .foregroundStyle(HiddifyPalette.brandIndigo)
                .frame(width: 28, height: 28)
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
        .buttonStyle(.plain)
        .disabled(!enabled)
        .opacity(enabled ? 1.0 : 0.35)
        .accessibilityLabel(accessibilityLabel)
    }
}

// MARK: - Custom Rule-Set Sheet (Add / Edit)

struct AddCustomRuleSetView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let existingRuleSet: CustomRuleSet?
    let ruleSetSource: RuleSetSource
    @State private var name: String
    @State private var url: String
    @State private var policy: RulePolicy
    var onSave: (CustomRuleSet) -> Void

    init(
        existingRuleSet: CustomRuleSet? = nil,
        ruleSetSource: RuleSetSource = .sagernet,
        onSave: @escaping (CustomRuleSet) -> Void
    ) {
        self.existingRuleSet = existingRuleSet
        self.ruleSetSource = ruleSetSource
        self.onSave = onSave
        _name = State(initialValue: existingRuleSet?.name ?? "")
        _url = State(initialValue: existingRuleSet?.url ?? "")
        _policy = State(initialValue: existingRuleSet?.policy ?? .proxy)
    }

    private var pageTitle: String {
        existingRuleSet == nil ? L("add_rule_set") : L("edit_rule_set")
    }

    private var isValid: Bool {
        !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && CustomRuleSet.isValidHTTPSURL(url)
    }

    private func commitSave() {
        let set = CustomRuleSet(
            id: existingRuleSet?.id ?? UUID(),
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            tag: existingRuleSet?.tag,
            url: url.trimmingCharacters(in: .whitespacesAndNewlines),
            policy: policy,
            enabled: existingRuleSet?.enabled ?? true
        )
        onSave(set)
        dismiss()
    }

    var body: some View {
        HiddifyPageScaffold(
            title: pageTitle,
            leading: .close
        ) {
            if existingRuleSet == nil {
                HiddifySectionCard(title: L("rule_set_presets")) {
                    VStack(spacing: 8) {
                        ForEach(CustomRuleSet.curatedPresets(for: ruleSetSource), id: \.url) { preset in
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
                                        text: ConfigView.localizedPolicyLabel(for: preset.policy),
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
                commitSave()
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
