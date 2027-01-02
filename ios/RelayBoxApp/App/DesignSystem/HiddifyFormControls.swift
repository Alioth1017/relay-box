import SwiftUI
import UIKit

// MARK: - Unified Hiddify Form Input & Display Primitives

struct HiddifyThemePickerGrid: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    var body: some View {
        let isTrueBlack = themeManager.isTrueBlack
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 72), spacing: 8)], spacing: 8) {
            ForEach(AppThemeMode.allCases) { mode in
                let selected = themeManager.mode == mode
                Button {
                    themeManager.mode = mode
                    HiddifyHaptics.impact(.light)
                } label: {
                    VStack(spacing: 6) {
                        Image(systemName: mode.icon)
                            .font(.system(size: 16, weight: .semibold))
                        Text(L(mode.localizationKey))
                            .font(.caption2.weight(.semibold))
                            .lineLimit(1)
                            .minimumScaleFactor(0.75)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(selected ? HiddifyPalette.solidIndigo : HiddifyPalette.surfaceElevated(colorScheme, trueBlack: isTrueBlack))
                    )
                    .overlay {
                        if !selected {
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .stroke(HiddifyPalette.border(colorScheme, trueBlack: isTrueBlack), lineWidth: 1)
                        }
                    }
                    .foregroundStyle(selected ? Color.white : HiddifyPalette.unselectedLabel(colorScheme))
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
    }
}

struct HiddifySegmentedBar<Option: Hashable>: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let options: [(Option, String)]
    @Binding var selection: Option
    var activeTint: Color = HiddifyPalette.solidIndigo

    var body: some View {
        let isTrueBlack = themeManager.isTrueBlack
        HStack(spacing: 6) {
            ForEach(Array(options.enumerated()), id: \.offset) { _, entry in
                let (option, title) = entry
                let selected = selection == option
                Button {
                    selection = option
                    HiddifyHaptics.impact(.light)
                } label: {
                    Text(title)
                        .font(.caption.weight(.bold))
                        .lineLimit(1)
                        .minimumScaleFactor(0.78)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                        .background(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .fill(selected ? activeTint : Color.clear)
                        )
                        .foregroundStyle(selected ? Color.white : HiddifyPalette.unselectedLabel(colorScheme))
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        .padding(4)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: isTrueBlack))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(HiddifyPalette.border(colorScheme, trueBlack: isTrueBlack), lineWidth: 1)
        )
    }
}

struct HiddifySearchField: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let placeholder: String
    @Binding var text: String
    var font: Font = .subheadline

    var body: some View {
        let isTrueBlack = themeManager.isTrueBlack
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            TextField(placeholder, text: $text)
                .font(font)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            if !text.isEmpty {
                Button {
                    text = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(HiddifyPalette.controlSurface(colorScheme, trueBlack: isTrueBlack))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(HiddifyPalette.controlBorder(colorScheme, trueBlack: isTrueBlack), lineWidth: 1)
        )
    }
}

struct HiddifyTextFieldRow: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let label: String
    let placeholder: String
    @Binding var text: String
    var monospaced: Bool = false
    var keyboardType: UIKeyboardType = .default
    var disableAutocapitalization: Bool = true

    var body: some View {
        let isTrueBlack = themeManager.isTrueBlack
        VStack(alignment: .leading, spacing: 6) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            TextField(placeholder, text: $text)
                .font(monospaced ? .subheadline.monospaced() : .subheadline)
                .foregroundStyle(.primary)
                .keyboardType(keyboardType)
                .textInputAutocapitalization(disableAutocapitalization ? .never : .sentences)
                .autocorrectionDisabled(disableAutocapitalization)
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .background(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: isTrueBlack))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(HiddifyPalette.border(colorScheme, trueBlack: isTrueBlack), lineWidth: 1)
                )
        }
    }
}

struct HiddifySecureFieldRow: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let label: String
    let placeholder: String
    @Binding var text: String
    @State private var isRevealed = false

    var body: some View {
        let isTrueBlack = themeManager.isTrueBlack
        VStack(alignment: .leading, spacing: 6) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            HStack(spacing: 8) {
                Group {
                    if isRevealed {
                        TextField(placeholder, text: $text)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    } else {
                        SecureField(placeholder, text: $text)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                }
                .font(.subheadline.monospaced())
                .foregroundStyle(.primary)

                Button {
                    isRevealed.toggle()
                    HiddifyHaptics.impact(.light)
                } label: {
                    Image(systemName: isRevealed ? "eye.slash.fill" : "eye.fill")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: isTrueBlack))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(HiddifyPalette.border(colorScheme, trueBlack: isTrueBlack), lineWidth: 1)
            )
        }
    }
}

struct HiddifyMenuRow<MenuContent: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let label: String
    let valueText: String
    var monospaced: Bool = false
    @ViewBuilder let menuContent: () -> MenuContent

    var body: some View {
        let isTrueBlack = themeManager.isTrueBlack
        HStack(spacing: 12) {
            Text(label)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.primary)
            Spacer()
            Menu {
                menuContent()
            } label: {
                HStack(spacing: 6) {
                    Text(valueText)
                        .font(monospaced ? .caption.weight(.semibold).monospaced() : .caption.weight(.semibold))
                        .lineLimit(1)
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.system(size: 10, weight: .bold))
                }
                .foregroundStyle(HiddifyPalette.brandIndigo)
                .padding(.horizontal, 11)
                .padding(.vertical, 7)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(HiddifyPalette.surfaceElevated(colorScheme, trueBlack: isTrueBlack))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .stroke(HiddifyPalette.border(colorScheme, trueBlack: isTrueBlack), lineWidth: 1)
                )
            }
        }
    }
}

struct HiddifyInfoRow: View {
    let label: String
    let value: String
    var valueTint: Color = .primary
    var monospaced: Bool = true
    var selectable: Bool = false

    var body: some View {
        HStack(spacing: 12) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            if selectable {
                Text(value)
                    .font(monospaced ? .caption.weight(.semibold).monospaced() : .caption.weight(.semibold))
                    .foregroundStyle(valueTint)
                    .multilineTextAlignment(.trailing)
                    .textSelection(.enabled)
            } else {
                Text(value)
                    .font(monospaced ? .caption.weight(.semibold).monospaced() : .caption.weight(.semibold))
                    .foregroundStyle(valueTint)
                    .multilineTextAlignment(.trailing)
            }
        }
    }
}

struct HiddifyDestructiveButton: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let title: String
    var systemImage: String = "trash"
    let action: () -> Void

    var body: some View {
        let isTrueBlack = themeManager.isTrueBlack
        Button {
            HiddifyHaptics.impact(.medium)
            action()
        } label: {
            HStack(spacing: 8) {
                Image(systemName: systemImage)
                    .font(.subheadline.weight(.semibold))
                Text(title)
                    .font(.subheadline.weight(.bold))
            }
            .foregroundStyle(HiddifyPalette.errorRose)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 13)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(HiddifyPalette.pillBackground(HiddifyPalette.errorRose, scheme: colorScheme, trueBlack: isTrueBlack))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .stroke(HiddifyPalette.pillBorder(HiddifyPalette.errorRose, scheme: colorScheme, trueBlack: isTrueBlack), lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }
}
