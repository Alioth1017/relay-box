import SwiftUI

struct ConfigView: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var showingEditSheet = false
    @State private var showingAddSheet = false
    @State private var showingAddRuleSetSheet = false
    @State private var configContent = ""

    var body: some View {
        HiddifyPageScaffold(
            title: L("config"),
            leading: .back,
            hidesTabBar: true
        ) {
            HiddifyCircleIconButton(systemName: "plus", isPrimaryGradient: true) {
                showingAddSheet = true
            }
        } content: {
            configActionsCard
            customRuleSetsCard
            rulesCard
        }
        .sheet(isPresented: $showingEditSheet) {
            ConfigEditorView(content: $configContent) { newContent in
                configManager.loadConfigContent(newContent)
            }
            .hiddifySheetBackground()
        }
        .sheet(isPresented: $showingAddSheet) {
            AddRuleView { newRule in
                configManager.rules.append(newRule)
                configManager.saveRules()
            }
            .hiddifySheetBackground()
        }
        .sheet(isPresented: $showingAddRuleSetSheet) {
            AddCustomRuleSetView { newRuleSet in
                configManager.addCustomRuleSet(newRuleSet)
            }
            .hiddifySheetBackground()
        }
    }

    // MARK: - Cards

    private var configActionsCard: some View {
        HiddifySectionCard(title: L("config_file")) {
            Button {
                loadConfigFileContent()
                showingEditSheet = true
                HiddifyHaptics.impact(.light)
            } label: {
                HiddifyNavigationRow(
                    title: L("edit_config"),
                    systemImage: "doc.text",
                    tint: HiddifyPalette.brandIndigo
                )
            }
            .buttonStyle(.plain)
        }
    }

    private var customRuleSetsCard: some View {
        HiddifySectionCard(
            title: L("custom_rule_sets"),
            badge: "\(configManager.customRuleSets.count)/\(CustomRuleSet.maxAllowedCount)",
            badgeTint: HiddifyPalette.brandIndigo
        ) {
            HStack {
                Spacer()
                HiddifyPillButton(
                    title: L("add_rule_set"),
                    systemImage: "plus.circle.fill",
                    isDisabled: configManager.customRuleSets.count >= CustomRuleSet.maxAllowedCount
                ) {
                    showingAddRuleSetSheet = true
                    HiddifyHaptics.impact(.light)
                }
            }

            if configManager.customRuleSets.isEmpty {
                HiddifyEmptyStateView(
                    icon: "square.stack.3d.down.right",
                    title: L("no_custom_rule_sets"),
                    tint: HiddifyPalette.idleSlate
                )
            } else {
                VStack(spacing: 8) {
                    ForEach(configManager.customRuleSets) { ruleSet in
                        HStack(spacing: 10) {
                            Toggle(isOn: Binding(
                                get: { ruleSet.enabled },
                                set: { _ in configManager.toggleCustomRuleSet(id: ruleSet.id) }
                            )) {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(ruleSet.name)
                                        .font(.subheadline.weight(.medium))
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                    HiddifyBadge(text: ruleSet.policy.rawValue, tint: Self.policyColor(for: ruleSet.policy))
                                }
                            }
                            .tint(HiddifyPalette.solidIndigo)

                            Button(role: .destructive) {
                                configManager.deleteCustomRuleSet(id: ruleSet.id)
                                HiddifyHaptics.impact(.light)
                            } label: {
                                Image(systemName: "trash")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(HiddifyPalette.errorRose)
                                    .padding(7)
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
                        .padding(10)
                        .background(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: themeManager.isTrueBlack))
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .stroke(HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                        )
                    }
                }
            }
        }
    }

    private var rulesCard: some View {
        HiddifySectionCard(
            title: L("rules"),
            badge: "\(configManager.rules.count)",
            badgeTint: HiddifyPalette.connectedTeal
        ) {
            if configManager.rules.isEmpty {
                HiddifyEmptyStateView(
                    icon: "list.bullet.rectangle",
                    title: L("no_rules"),
                    tint: HiddifyPalette.idleSlate,
                    actionTitle: L("add_rule")
                ) {
                    showingAddSheet = true
                }
            } else {
                LazyVStack(spacing: 8) {
                    ForEach(Array(configManager.rules.enumerated()), id: \.element.id) { index, rule in
                        RuleRowView(
                            rule: rule,
                            onPolicyTap: { cyclePolicy(at: index) },
                            onDelete: {
                                configManager.rules.remove(at: index)
                                configManager.saveRules()
                            },
                            onSetPolicy: { policy in
                                configManager.rules[index].policy = policy
                                configManager.saveRules()
                            }
                        )
                    }
                }
            }
        }
    }

    // MARK: - Helpers

    static func policyColor(for policy: RulePolicy) -> Color {
        switch policy {
        case .proxy: return HiddifyPalette.brandIndigo
        case .direct: return HiddifyPalette.connectingAmber
        case .reject: return HiddifyPalette.errorRose
        }
    }

    private func cyclePolicy(at index: Int) {
        let nextPolicy: RulePolicy
        switch configManager.rules[index].policy {
        case .proxy: nextPolicy = .direct
        case .direct: nextPolicy = .reject
        case .reject: nextPolicy = .proxy
        }
        configManager.rules[index].policy = nextPolicy
        configManager.saveRules()
        HiddifyHaptics.impact(.light)
    }

    private func loadConfigFileContent() {
        var text = "[Rule]\n"
        for rule in configManager.rules {
            text += "\(rule.type.rawValue),\(rule.value),\(rule.policy.rawValue)\n"
        }
        configContent = text
    }
}
