import SwiftUI
import Combine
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
    var hitTargetSize: CGFloat = 36
    let action: () -> Void

    private var circleContent: some View {
        let isTrueBlack = themeManager.isTrueBlack
        return Image(systemName: systemName)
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
            .contentShape(Circle())
            .opacity(isDisabled ? 0.45 : 1.0)
    }

    private var iconButton: some View {
        Button {
            HiddifyHaptics.impact(.light)
            action()
        } label: {
            if hitTargetSize > 36 {
                circleContent
                    .frame(width: hitTargetSize, height: hitTargetSize)
                    .contentShape(Rectangle())
            } else {
                circleContent
            }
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

    var isClose: Bool {
        if case .close = self { return true }
        return false
    }

    var hasLeadingButton: Bool {
        if case .none = self { return false }
        return true
    }
}

struct HiddifyPageHeader<Trailing: View>: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let title: String
    var leading: HiddifyPageHeaderLeading = .none
    var onBack: (() -> Void)? = nil
    var onClose: (() -> Void)? = nil
    @ViewBuilder let trailing: () -> Trailing

    init(
        title: String,
        leading: HiddifyPageHeaderLeading = .none,
        onBack: (() -> Void)? = nil,
        onClose: (() -> Void)? = nil,
        @ViewBuilder trailing: @escaping () -> Trailing
    ) {
        self.title = title
        self.leading = leading
        self.onBack = onBack
        self.onClose = onClose
        self.trailing = trailing
    }

    init(
        title: String,
        leading: HiddifyPageHeaderLeading = .none,
        onBack: (() -> Void)? = nil,
        onClose: (() -> Void)? = nil
    ) where Trailing == EmptyView {
        self.title = title
        self.leading = leading
        self.onBack = onBack
        self.onClose = onClose
        self.trailing = { EmptyView() }
    }

    var body: some View {
        let scheme = themeManager.resolvedColorScheme(for: colorScheme)
        HStack(spacing: leading.hasLeadingButton ? 6 : 10) {
            switch leading {
            case .none:
                EmptyView()
            case .back:
                HiddifyCircleIconButton(
                    systemName: "chevron.left",
                    accessibilityLabel: L("back"),
                    hitTargetSize: 44
                ) {
                    (onBack ?? { dismiss() })()
                }
            case .close:
                HiddifyCircleIconButton(
                    systemName: "xmark",
                    accessibilityLabel: L("close"),
                    hitTargetSize: 44
                ) {
                    (onClose ?? { dismiss() })()
                }
            case .custom(let systemName, let action):
                HiddifyCircleIconButton(
                    systemName: systemName,
                    hitTargetSize: 44,
                    action: action
                )
            }

            Text(title)
                .font(.title3.weight(.bold))
                .foregroundStyle(HiddifyPalette.primaryText(scheme))
                .lineLimit(1)
                .minimumScaleFactor(0.85)

            Spacer(minLength: 8)

            trailing()
        }
        .padding(.leading, leading.hasLeadingButton ? 12 : 16)
        .padding(.trailing, 16)
        .padding(.top, leading.hasLeadingButton ? 6 : 10)
        .padding(.bottom, leading.hasLeadingButton ? 2 : 6)
    }
}

struct HiddifyPageScaffold<Trailing: View, Content: View>: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager
    @StateObject private var navProxy = HiddifyNavigationControllerProxy()

    let title: String
    var leading: HiddifyPageHeaderLeading = .none
    var hidesTabBar: Bool = false
    var scrollable: Bool = true
    var dismissKeyboardInteractively: Bool = true
    @ViewBuilder let trailing: () -> Trailing
    @ViewBuilder let content: () -> Content

    init(
        title: String,
        leading: HiddifyPageHeaderLeading = .none,
        hidesTabBar: Bool = false,
        scrollable: Bool = true,
        dismissKeyboardInteractively: Bool = true,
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
        dismissKeyboardInteractively: Bool = true,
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
                HiddifyPageHeader(
                    title: title,
                    leading: leading,
                    onBack: {
                        if !navProxy.pop() {
                            dismiss()
                        }
                    },
                    onClose: {
                        dismiss()
                        navProxy.dismissModalIfStillPresented()
                    },
                    trailing: trailing
                )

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
        .navigationBarBackButtonHidden(true)
        .toolbar(.hidden, for: .navigationBar)
        .toolbar(hidesTabBar ? .hidden : .automatic, for: .tabBar)
        .toolbar {
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button(L("done")) {
                    UIApplication.shared.sendAction(
                        #selector(UIResponder.resignFirstResponder),
                        to: nil,
                        from: nil,
                        for: nil
                    )
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(HiddifyPalette.brandIndigo)
            }
        }
        .background {
            if leading.isBack || leading.isClose {
                HiddifyNavigationBridge(proxy: navProxy, enableSwipeBack: leading.isBack)
                    .frame(width: 0, height: 0)
                    .allowsHitTesting(false)
            }
        }
    }
}

@MainActor
final class HiddifySwipeBackDelegate: NSObject, UIGestureRecognizerDelegate {
    private static let registry = NSMapTable<UINavigationController, HiddifySwipeBackDelegate>.weakToStrongObjects()

    weak var navigationController: UINavigationController?

    init(navigationController: UINavigationController) {
        self.navigationController = navigationController
        super.init()
    }

    static func install(on navigationController: UINavigationController) {
        let delegate: HiddifySwipeBackDelegate
        if let existing = registry.object(forKey: navigationController) {
            delegate = existing
        } else {
            delegate = HiddifySwipeBackDelegate(navigationController: navigationController)
            registry.setObject(delegate, forKey: navigationController)
        }
        delegate.navigationController = navigationController
        guard let gesture = navigationController.interactivePopGestureRecognizer else {
            return
        }
        gesture.isEnabled = true
        gesture.delegate = delegate
    }

    func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
        guard let nav = navigationController else { return false }
        return nav.viewControllers.count > 1 && nav.transitionCoordinator == nil
    }
}

@MainActor
final class HiddifyNavigationControllerProxy: ObservableObject {
    weak var viewController: UIViewController?

    func attach(_ controller: UIViewController) {
        self.viewController = controller
    }

    static func findNavigationController(from vc: UIViewController?) -> UINavigationController? {
        if let nav = vc?.navigationController {
            return nav
        }
        var responder: UIResponder? = vc?.view
        while let current = responder {
            if let nav = current as? UINavigationController {
                return nav
            }
            if let nav = (current as? UIViewController)?.navigationController {
                return nav
            }
            responder = current.next
        }
        return nil
    }

    static func findStackViewController(for vc: UIViewController?, in nav: UINavigationController) -> UIViewController? {
        var current = vc
        while let node = current {
            if node.parent === nav {
                return node
            }
            current = node.parent
        }
        var responder: UIResponder? = vc?.view
        while let current = responder {
            if let candidate = current as? UIViewController, candidate.parent === nav {
                return candidate
            }
            responder = current.next
        }
        return nil
    }

    @discardableResult
    func pop(animated: Bool = true) -> Bool {
        guard let hostVC = viewController,
              let nav = Self.findNavigationController(from: hostVC) else {
            return false
        }
        if nav.transitionCoordinator != nil {
            return true
        }
        if let stackVC = Self.findStackViewController(for: hostVC, in: nav),
           nav.topViewController !== stackVC {
            return true
        }
        guard nav.viewControllers.count > 1 else {
            return false
        }
        nav.popViewController(animated: animated)
        return true
    }

    func dismissModalIfStillPresented() {
        guard let hostVC = viewController else { return }
        let presentedRoot = Self.findNavigationController(from: hostVC) ?? hostVC
        Task { @MainActor [weak presentedRoot] in
            try? await Task.sleep(for: .milliseconds(150))
            guard let presentedRoot,
                  let presenting = presentedRoot.presentingViewController,
                  !presentedRoot.isBeingDismissed,
                  presentedRoot.viewIfLoaded?.window != nil else {
                return
            }
            presenting.dismiss(animated: true)
        }
    }
}

private struct HiddifyNavigationBridge: UIViewControllerRepresentable {
    let proxy: HiddifyNavigationControllerProxy
    let enableSwipeBack: Bool

    func makeUIViewController(context: Context) -> Controller {
        let controller = Controller()
        controller.enableSwipeBack = enableSwipeBack
        proxy.attach(controller)
        return controller
    }

    func updateUIViewController(_ uiViewController: Controller, context: Context) {
        uiViewController.enableSwipeBack = enableSwipeBack
        proxy.attach(uiViewController)
        uiViewController.installSwipeBackIfNeeded()
    }

    final class Controller: UIViewController {
        var enableSwipeBack = false

        override func loadView() {
            let emptyView = UIView(frame: .zero)
            emptyView.isUserInteractionEnabled = false
            emptyView.backgroundColor = .clear
            emptyView.isOpaque = false
            view = emptyView
        }

        func installSwipeBackIfNeeded() {
            guard enableSwipeBack,
                  let nav = HiddifyNavigationControllerProxy.findNavigationController(from: self) else {
                return
            }
            HiddifySwipeBackDelegate.install(on: nav)
        }

        override func didMove(toParent parent: UIViewController?) {
            super.didMove(toParent: parent)
            installSwipeBackIfNeeded()
        }

        override func viewWillAppear(_ animated: Bool) {
            super.viewWillAppear(animated)
            installSwipeBackIfNeeded()
        }

        override func viewDidAppear(_ animated: Bool) {
            super.viewDidAppear(animated)
            installSwipeBackIfNeeded()
        }
    }
}

struct HiddifySheetBackgroundModifier: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme
    @ObservedObject private var themeManager = ThemeManager.shared

    func body(content: Content) -> some View {
        let scheme = themeManager.resolvedColorScheme(for: colorScheme)
        content
            .environmentObject(ConfigManager.shared)
            .environmentObject(VPNManager.shared)
            .environmentObject(LanguageManager.shared)
            .environmentObject(RuntimeCoordinator.shared)
            .environmentObject(TunnelCommandService.shared)
            .environmentObject(themeManager)
            .environmentObject(RelayBoxRemoteNodeStore.shared)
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
