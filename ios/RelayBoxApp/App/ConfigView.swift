import SwiftUI
import UniformTypeIdentifiers

struct ConfigView: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var showingEditSheet = false
    @State private var showingAddSheet = false
    @State private var showingAddRuleSetSheet = false
    @State private var editingRule: Rule?
    @State private var editingRuleSet: CustomRuleSet?
    @State private var ruleSearchText = ""
    @State private var isReorderingRules = false
    @State private var draggingRuleID: UUID?
    @State private var configContent = ""

    var body: some View {
        HiddifyPageScaffold(
            title: L("config"),
            leading: .back,
            hidesTabBar: true
        ) {
            HiddifyPillButton(
                title: L("bulk_text_rules"),
                systemImage: "doc.text"
            ) {
                loadConfigFileContent()
                showingEditSheet = true
            }
            HiddifyCircleIconButton(systemName: "plus", isPrimaryGradient: true) {
                showingAddSheet = true
            }
        } content: {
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
            AddCustomRuleSetView(ruleSetSource: configManager.ruleSetSource) { newRuleSet in
                configManager.addCustomRuleSet(newRuleSet)
            }
            .hiddifySheetBackground()
        }
        .sheet(item: $editingRule) { rule in
            AddRuleView(existingRule: rule) { updated in
                configManager.updateRule(updated)
            }
            .hiddifySheetBackground()
        }
        .sheet(item: $editingRuleSet) { ruleSet in
            AddCustomRuleSetView(existingRuleSet: ruleSet, ruleSetSource: configManager.ruleSetSource) { updated in
                configManager.updateCustomRuleSet(updated)
            }
            .hiddifySheetBackground()
        }
        .onChange(of: ruleSearchText) { _, newValue in
            if !newValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && isReorderingRules {
                isReorderingRules = false
            }
        }
    }

    // MARK: - Cards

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
                                    Button {
                                        configManager.cycleCustomRuleSetPolicy(id: ruleSet.id)
                                        HiddifyHaptics.impact(.light)
                                    } label: {
                                        HiddifyBadge(text: ConfigView.localizedPolicyLabel(for: ruleSet.policy), tint: Self.policyColor(for: ruleSet.policy))
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .tint(HiddifyPalette.solidIndigo)

                            Button {
                                editingRuleSet = ruleSet
                                HiddifyHaptics.impact(.light)
                            } label: {
                                Image(systemName: "pencil")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(HiddifyPalette.brandIndigo)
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
                            .buttonStyle(.plain)
                            .accessibilityLabel(L("edit"))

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
                            .accessibilityLabel(L("delete"))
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
                        .contextMenu {
                            Button {
                                editingRuleSet = ruleSet
                            } label: {
                                Label(L("edit"), systemImage: "pencil")
                            }
                            Button(role: .destructive) {
                                configManager.deleteCustomRuleSet(id: ruleSet.id)
                            } label: {
                                Label(L("delete"), systemImage: "trash")
                            }
                        }
                    }
                }
            }
        }
    }

    private var rulesCard: some View {
        let isFiltering = !ruleSearchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let displayedRules = ConfigManager.filterRules(configManager.rules, query: ruleSearchText)
        let totalCount = configManager.rules.count

        return HiddifySectionCard(
            title: L("rules"),
            badge: "\(totalCount)",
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
                HStack(spacing: 8) {
                    HiddifySearchField(
                        placeholder: L("search_rules"),
                        text: $ruleSearchText,
                        font: .caption
                    )
                    if !isFiltering && totalCount >= 2 {
                        HiddifyPillButton(
                            title: isReorderingRules ? L("done") : L("reorder_rules"),
                            systemImage: isReorderingRules ? "checkmark" : "arrow.up.arrow.down",
                            tint: isReorderingRules ? HiddifyPalette.connectedEmerald : HiddifyPalette.brandIndigo
                        ) {
                            withAnimation(.snappy(duration: 0.22)) {
                                isReorderingRules.toggle()
                            }
                        }
                    }
                }

                if displayedRules.isEmpty {
                    HiddifyEmptyStateView(
                        icon: "magnifyingglass",
                        title: L("no_matching_rules"),
                        tint: HiddifyPalette.idleSlate
                    )
                } else {
                    LazyVStack(spacing: 8) {
                        ForEach(displayedRules, id: \.id) { rule in
                            let fullIndex = configManager.rules.firstIndex(where: { $0.id == rule.id }) ?? 0
                            let row = RuleRowView(
                                rule: rule,
                                isReordering: isReorderingRules && !isFiltering,
                                canMoveUp: fullIndex > 0,
                                canMoveDown: fullIndex < totalCount - 1,
                                onEdit: { editingRule = rule },
                                onPolicyTap: {
                                    configManager.cycleRulePolicy(id: rule.id)
                                    HiddifyHaptics.impact(.light)
                                },
                                onMoveUp: {
                                    withAnimation(.snappy(duration: 0.2)) {
                                        configManager.moveRule(id: rule.id, to: max(0, fullIndex - 1))
                                    }
                                },
                                onMoveDown: {
                                    withAnimation(.snappy(duration: 0.2)) {
                                        configManager.moveRule(id: rule.id, to: min(totalCount - 1, fullIndex + 1))
                                    }
                                },
                                onMoveToTop: {
                                    withAnimation(.snappy(duration: 0.2)) {
                                        configManager.moveRule(id: rule.id, to: 0)
                                    }
                                },
                                onDelete: {
                                    configManager.deleteRule(id: rule.id)
                                    HiddifyHaptics.impact(.light)
                                },
                                onSetPolicy: { policy in
                                    configManager.setRulePolicy(id: rule.id, policy: policy)
                                }
                            )
                            if isReorderingRules && !isFiltering {
                                row
                                    .onDrag {
                                        draggingRuleID = rule.id
                                        return NSItemProvider(object: rule.id.uuidString as NSString)
                                    }
                                    .onDrop(
                                        of: [.text],
                                        delegate: RuleReorderDropDelegate(
                                            targetRuleID: rule.id,
                                            draggingRuleID: $draggingRuleID
                                        ) { sourceID, targetID in
                                            guard let destIdx = configManager.rules.firstIndex(where: { $0.id == targetID }) else {
                                                return
                                            }
                                            withAnimation(.snappy(duration: 0.2)) {
                                                configManager.moveRule(id: sourceID, to: destIdx)
                                            }
                                        }
                                    )
                            } else {
                                row
                            }
                        }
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

    static func localizedPolicyLabel(for policy: RulePolicy) -> String {
        switch policy {
        case .proxy: return L("policy_proxy")
        case .direct: return L("policy_direct")
        case .reject: return L("policy_reject")
        }
    }

    static func localizedRuleTypeLabel(for type: RuleType) -> String {
        switch type {
        case .domain: return L("rule_type_domain")
        case .domainSuffix: return L("rule_type_domain_suffix")
        case .domainKeyword: return L("rule_type_domain_keyword")
        case .ipCIDR: return L("rule_type_ip_cidr")
        case .ipCIDR6: return L("rule_type_ip_cidr6")
        case .geoIP: return L("rule_type_geoip")
        case .userAgent: return L("rule_type_user_agent")
        case .match, .final: return L("rule_type_match")
        }
    }

    private func loadConfigFileContent() {
        var text = "[Rule]\n"
        for rule in configManager.rules {
            text += "\(rule.type.rawValue),\(rule.value),\(rule.policy.rawValue)\n"
        }
        configContent = text
    }
}

private struct RuleReorderDropDelegate: DropDelegate {
    let targetRuleID: UUID
    @Binding var draggingRuleID: UUID?
    let onMove: (UUID, UUID) -> Void

    func dropEntered(info: DropInfo) {
        guard let sourceID = draggingRuleID, sourceID != targetRuleID else { return }
        onMove(sourceID, targetRuleID)
    }

    func performDrop(info: DropInfo) -> Bool {
        draggingRuleID = nil
        return true
    }

    func dropUpdated(info: DropInfo) -> DropProposal? {
        DropProposal(operation: .move)
    }
}
