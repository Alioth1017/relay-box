import SwiftUI

struct ToastView: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let message: String
    let type: ToastType

    enum ToastType: Equatable {
        case success
        case info
        case error

        var icon: String {
            switch self {
            case .success: return "checkmark.circle.fill"
            case .info: return "info.circle.fill"
            case .error: return "xmark.circle.fill"
            }
        }

        var color: Color {
            switch self {
            case .success: return HiddifyPalette.connectedEmerald
            case .info: return HiddifyPalette.brandIndigo
            case .error: return HiddifyPalette.errorRose
            }
        }
    }

    var body: some View {
        let isTrueBlack = themeManager.isTrueBlack
        HStack(spacing: 10) {
            Image(systemName: type.icon)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(type.color)
            Text(message)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.primary)
                .lineLimit(2)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 11)
        .background(
            Capsule()
                .fill(HiddifyPalette.surface(colorScheme, trueBlack: isTrueBlack))
        )
        .overlay(
            Capsule()
                .stroke(HiddifyPalette.border(colorScheme, trueBlack: isTrueBlack), lineWidth: 1)
        )
        .shadow(
            color: colorScheme == .light
                ? Color(red: 0x0F/255, green: 0x17/255, blue: 0x2A/255).opacity(0.14)
                : Color.black.opacity(0.45),
            radius: 12,
            x: 0,
            y: 6
        )
        .padding(.horizontal, 20)
        .padding(.top, 12)
    }
}

struct ToastModifier: ViewModifier {
    @Binding var isPresented: Bool
    let message: String
    let type: ToastView.ToastType
    let duration: TimeInterval = 2.2

    @State private var dismissToken = UUID()

    func body(content: Content) -> some View {
        ZStack(alignment: .top) {
            content

            if isPresented {
                ToastView(message: message, type: type)
                    .transition(.move(edge: .top).combined(with: .opacity))
                    .onTapGesture {
                        withAnimation(.snappy(duration: 0.22)) {
                            isPresented = false
                        }
                    }
                    .task(id: dismissToken) {
                        try? await Task.sleep(for: .seconds(duration))
                        guard !Task.isCancelled else { return }
                        withAnimation(.snappy(duration: 0.25)) {
                            isPresented = false
                        }
                    }
                    .zIndex(1001)
            }
        }
        .onChange(of: isPresented) { _, presented in
            if presented {
                dismissToken = UUID()
            }
        }
        .onChange(of: message) { _, _ in
            if isPresented {
                dismissToken = UUID()
            }
        }
    }
}

extension View {
    func toast(isPresented: Binding<Bool>, message: String, type: ToastView.ToastType = .success) -> some View {
        modifier(ToastModifier(isPresented: isPresented, message: message, type: type))
    }
}
