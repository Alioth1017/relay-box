import SwiftUI
import UIKit

// MARK: - Unified Level-1 / Level-2 / Level-3 Page Chrome & Header Kit

struct HiddifyCircleIconButton: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let systemName: String
    var tint: Color = .primary
    var isPrimaryGradient: Bool = false
    var isDisabled: Bool = false
    var accessibilityLabel: String? = nil
    let action: () -> Void

    private var iconButton: some View {
        let isTrueBlack = themeManager.isTrueBlack
        return Button {
            HiddifyHaptics.impact(.light)
            action()
        } label: {
            Image(systemName: systemName)
                .font(.system(size: isPrimaryGradient ? 15 : 14, weight: isPrimaryGradient ? .bold : .semibold))
                .foregroundStyle(isPrimaryGradient ? Color.white : tint)
                .frame(width: 36, height: 36)
                .background {
                    if isPrimaryGradient {
                        Circle().fill(HiddifyPalette.brandGradient)
                    } else {
                        Circle().fill(HiddifyPalette.controlSurface(colorScheme, trueBlack: isTrueBlack))
                    }
                }
                .overlay {
                    if !isPrimaryGradient {
                        Circle().stroke(HiddifyPalette.controlBorder(colorScheme, trueBlack: isTrueBlack), lineWidth: 1)
                    }
                }
                .shadow(
                    color: isPrimaryGradient
                        ? HiddifyPalette.solidIndigo.opacity(colorScheme == .light ? 0.25 : 0.35)
                        : (colorScheme == .light ? HiddifyPalette.shadowColor(colorScheme) : .clear),
                    radius: 4,
                    x: 0,
                    y: 2
                )
                .opacity(isDisabled ? 0.45 : 1.0)
        }
        .buttonStyle(.plain)
        .disabled(isDisabled)
    }

    @ViewBuilder
    var body: some View {
        if let accessibilityLabel, !accessibilityLabel.isEmpty {
            iconButton.accessibilityLabel(accessibilityLabel)
        } else {
            iconButton
        }
    }
}

struct HiddifyPillButton: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let title: String
    var systemImage: String? = nil
    var tint: Color = HiddifyPalette.brandIndigo
    var isDisabled: Bool = false
    let action: () -> Void

    var body: some View {
        let isTrueBlack = themeManager.isTrueBlack
        Button {
            HiddifyHaptics.impact(.light)
            action()
        } label: {
            HStack(spacing: 5) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.caption.weight(.bold))
                }
                Text(title)
                    .font(.caption.weight(.bold))
                    .lineLimit(1)
            }
            .foregroundStyle(tint)
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(
                Capsule()
                    .fill(HiddifyPalette.pillBackground(tint, scheme: colorScheme, trueBlack: isTrueBlack))
            )
            .overlay(
                Capsule()
                    .stroke(HiddifyPalette.pillBorder(tint, scheme: colorScheme, trueBlack: isTrueBlack), lineWidth: 1)
            )
            .opacity(isDisabled ? 0.45 : 1.0)
        }
        .buttonStyle(.plain)
        .disabled(isDisabled)
    }
}

enum HiddifyPageHeaderLeading {
    case none
    case back
    case close
    case custom(systemName: String, action: () -> Void)

    var isBack: Bool {
        if case .back = self { return true }
        return false
    }
}

struct HiddifyPageHeader<Trailing: View>: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let title: String
    var leading: HiddifyPageHeaderLeading = .none
    @ViewBuilder let trailing: () -> Trailing

    init(
        title: String,
        leading: HiddifyPageHeaderLeading = .none,
        @ViewBuilder trailing: @escaping () -> Trailing
    ) {
        self.title = title
        self.leading = leading
        self.trailing = trailing
    }

    init(
        title: String,
        leading: HiddifyPageHeaderLeading = .none
    ) where Trailing == EmptyView {
        self.title = title
        self.leading = leading
        self.trailing = { EmptyView() }
    }

    var body: some View {
        let scheme = themeManager.resolvedColorScheme(for: colorScheme)
        HStack(spacing: 10) {
            switch leading {
            case .none:
                EmptyView()
            case .back:
                HiddifyCircleIconButton(systemName: "chevron.left", accessibilityLabel: L("back")) {
                    dismiss()
                }
            case .close:
                HiddifyCircleIconButton(systemName: "xmark", accessibilityLabel: L("close")) {
                    dismiss()
                }
            case .custom(let systemName, let action):
                HiddifyCircleIconButton(systemName: systemName, action: action)
            }

            Text(title)
                .font(.title3.weight(.bold))
                .foregroundStyle(HiddifyPalette.primaryText(scheme))
                .lineLimit(1)
                .minimumScaleFactor(0.85)

            Spacer(minLength: 8)

            trailing()
        }
        .padding(.horizontal, 16)
        .padding(.top, 10)
        .padding(.bottom, 6)
    }
}

struct HiddifyPageScaffold<Trailing: View, Content: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let title: String
    var leading: HiddifyPageHeaderLeading = .none
    var hidesTabBar: Bool = false
    var scrollable: Bool = true
    var dismissKeyboardInteractively: Bool = false
    @ViewBuilder let trailing: () -> Trailing
    @ViewBuilder let content: () -> Content

    init(
        title: String,
        leading: HiddifyPageHeaderLeading = .none,
        hidesTabBar: Bool = false,
        scrollable: Bool = true,
        dismissKeyboardInteractively: Bool = false,
        @ViewBuilder trailing: @escaping () -> Trailing,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.title = title
        self.leading = leading
        self.hidesTabBar = hidesTabBar
        self.scrollable = scrollable
        self.dismissKeyboardInteractively = dismissKeyboardInteractively
        self.trailing = trailing
        self.content = content
    }

    init(
        title: String,
        leading: HiddifyPageHeaderLeading = .none,
        hidesTabBar: Bool = false,
        scrollable: Bool = true,
        dismissKeyboardInteractively: Bool = false,
        @ViewBuilder content: @escaping () -> Content
    ) where Trailing == EmptyView {
        self.title = title
        self.leading = leading
        self.hidesTabBar = hidesTabBar
        self.scrollable = scrollable
        self.dismissKeyboardInteractively = dismissKeyboardInteractively
        self.trailing = { EmptyView() }
        self.content = content
    }

    var body: some View {
        let scheme = themeManager.resolvedColorScheme(for: colorScheme)
        ZStack {
            HiddifyPalette.canvas(scheme, trueBlack: themeManager.isTrueBlack)
                .ignoresSafeArea()

            VStack(spacing: 0) {
                HiddifyPageHeader(title: title, leading: leading, trailing: trailing)

                if scrollable {
                    ScrollView(showsIndicators: false) {
                        VStack(spacing: 12) {
                            content()
                        }
                        .padding(.horizontal, 16)
                        .padding(.top, 8)
                        .padding(.bottom, 24)
                    }
                    .scrollDismissesKeyboard(dismissKeyboardInteractively ? .interactively : .automatic)
                } else {
                    content()
                }
            }
        }
        .toolbar(.hidden, for: .navigationBar)
        .toolbar(hidesTabBar ? .hidden : .automatic, for: .tabBar)
        .background {
            if leading.isBack {
                HiddifySwipeBackEnabler()
            }
        }
    }
}

struct HiddifySwipeBackEnabler: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> Controller {
        Controller()
    }

    func updateUIViewController(_ uiViewController: Controller, context: Context) {}

    final class Controller: UIViewController, UIGestureRecognizerDelegate {
        override func viewDidAppear(_ animated: Bool) {
            super.viewDidAppear(animated)
            guard let nav = navigationController,
                  let gesture = nav.interactivePopGestureRecognizer else {
                return
            }
            gesture.isEnabled = true
            gesture.delegate = self
        }

        override func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            guard let nav = navigationController,
                  nav.viewControllers.count <= 1,
                  let gesture = nav.interactivePopGestureRecognizer else {
                return
            }
            gesture.isEnabled = false
            gesture.delegate = nil
        }

        func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
            guard let nav = navigationController else { return false }
            return nav.viewControllers.count > 1
        }
    }
}

struct HiddifySheetBackgroundModifier: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    func body(content: Content) -> some View {
        let scheme = themeManager.resolvedColorScheme(for: colorScheme)
        content
            .presentationBackground(
                HiddifyPalette.canvas(scheme, trueBlack: themeManager.isTrueBlack)
            )
            .preferredColorScheme(themeManager.preferredColorScheme)
            .tint(HiddifyPalette.brandIndigo)
    }
}

extension View {
    func hiddifySheetBackground() -> some View {
        modifier(HiddifySheetBackgroundModifier())
    }
}
