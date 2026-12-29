import SwiftUI
import NetworkExtension

struct HiddifyConnectionButton: View {
    let status: NEVPNStatus
    let connectedDate: Date?
    var hasError: Bool = false
    let onTap: () -> Void

    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var isPressed = false
    @State private var pulseA = false
    @State private var pulseB = false
    @State private var spinAngle: Double = 0

    private var isConnected: Bool { status == .connected }
    private var isTransitioning: Bool { status == .connecting || status == .reasserting }
    private var isDisconnecting: Bool { status == .disconnecting }
    private var isActive: Bool { isConnected || isTransitioning || isDisconnecting || hasError }

    private var primaryColor: Color {
        if isConnected { return HiddifyPalette.connectedEmerald }
        if isTransitioning || isDisconnecting { return HiddifyPalette.connectingAmber }
        if hasError { return HiddifyPalette.errorRose }
        return HiddifyPalette.brandIndigo
    }

    private var discGradient: LinearGradient {
        if isConnected { return HiddifyPalette.connectedGradient }
        if isTransitioning || isDisconnecting { return HiddifyPalette.connectingGradient }
        if hasError { return HiddifyPalette.errorGradient }

        if colorScheme == .light {
            return LinearGradient(
                colors: [
                    Color(red: 0xFF/255, green: 0xFF/255, blue: 0xFF/255),
                    Color(red: 0xF8/255, green: 0xFA/255, blue: 0xFC/255)
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        } else if themeManager.isTrueBlack {
            return LinearGradient(
                colors: [
                    Color(red: 0x1C/255, green: 0x21/255, blue: 0x30/255),
                    Color(red: 0x10/255, green: 0x13/255, blue: 0x1C/255)
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        } else {
            return LinearGradient(
                colors: [
                    Color(red: 0x24/255, green: 0x2B/255, blue: 0x40/255),
                    Color(red: 0x16/255, green: 0x1B/255, blue: 0x2A/255)
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        }
    }

    private var discBorderColor: Color {
        if isActive { return Color.white.opacity(0.28) }
        if colorScheme == .light { return HiddifyPalette.brandIndigo.opacity(0.32) }
        return HiddifyPalette.brandIndigo.opacity(themeManager.isTrueBlack ? 0.58 : 0.50)
    }

    private var haloOpacity: Double {
        if colorScheme == .light {
            if isConnected { return 0.18 }
            if isTransitioning || isDisconnecting { return 0.15 }
            if hasError { return 0.14 }
            return 0.10
        } else {
            if isConnected { return 0.34 }
            if isTransitioning || isDisconnecting { return 0.26 }
            if hasError { return 0.22 }
            return 0.16
        }
    }

    private var discShadowColor: Color {
        if isActive {
            return primaryColor.opacity(colorScheme == .light ? 0.22 : 0.36)
        }
        return Color(red: 0x0F/255, green: 0x17/255, blue: 0x2A/255)
            .opacity(colorScheme == .light ? 0.10 : 0.42)
    }

    private var statusTitle: String {
        switch status {
        case .connected: return L("connected")
        case .connecting, .reasserting: return L("connecting_status")
        case .disconnecting: return L("disconnecting_status")
        default: return hasError ? L("error") : L("not_connected")
        }
    }

    var body: some View {
        VStack(spacing: 14) {
            Button {
                withAnimation(.spring(response: 0.22, dampingFraction: 0.55)) {
                    isPressed = true
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.12) {
                    withAnimation(.spring(response: 0.35, dampingFraction: 0.65)) {
                        isPressed = false
                    }
                }
                onTap()
            } label: {
                ZStack {
                    // Ambient radial halo
                    Circle()
                        .fill(
                            RadialGradient(
                                colors: [
                                    primaryColor.opacity(haloOpacity),
                                    primaryColor.opacity(0.0)
                                ],
                                center: .center,
                                startRadius: 48,
                                endRadius: 112
                            )
                        )
                        .frame(width: 224, height: 224)

                    // Dual staggered expanding emerald pulse rings
                    if isConnected {
                        Circle()
                            .stroke(primaryColor.opacity(0.55), lineWidth: 2)
                            .frame(width: 136, height: 136)
                            .scaleEffect(pulseA ? 1.52 : 0.96)
                            .opacity(pulseA ? 0.0 : 0.72)
                            .onAppear {
                                pulseA = false
                                withAnimation(.easeOut(duration: 2.0).repeatForever(autoreverses: false)) {
                                    pulseA = true
                                }
                            }
                            .onDisappear { pulseA = false }

                        Circle()
                            .stroke(primaryColor.opacity(0.40), lineWidth: 1.5)
                            .frame(width: 136, height: 136)
                            .scaleEffect(pulseB ? 1.52 : 0.96)
                            .opacity(pulseB ? 0.0 : 0.60)
                            .onAppear {
                                pulseB = false
                                withAnimation(.easeOut(duration: 2.0).delay(0.9).repeatForever(autoreverses: false)) {
                                    pulseB = true
                                }
                            }
                            .onDisappear { pulseB = false }
                    }

                    // Rotating arc or crisp outer ring
                    if isTransitioning || isDisconnecting {
                        Circle()
                            .stroke(primaryColor.opacity(0.18), lineWidth: 3.5)
                            .frame(width: 156, height: 156)

                        Circle()
                            .trim(from: 0.0, to: 0.28)
                            .stroke(primaryColor, style: StrokeStyle(lineWidth: 3.5, lineCap: .round))
                            .frame(width: 156, height: 156)
                            .rotationEffect(.degrees(spinAngle))
                            .onAppear {
                                spinAngle = 0
                                withAnimation(.linear(duration: 1.0).repeatForever(autoreverses: false)) {
                                    spinAngle = 360
                                }
                            }
                    } else {
                        Circle()
                            .stroke(
                                isConnected
                                    ? primaryColor.opacity(0.42)
                                    : HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack),
                                lineWidth: 2
                            )
                            .frame(width: 156, height: 156)
                    }

                    // Sculpted 128pt power circle
                    Circle()
                        .fill(discGradient)
                        .frame(width: 128, height: 128)
                        .overlay(
                            Circle()
                                .stroke(discBorderColor, lineWidth: 1.5)
                        )
                        .shadow(
                            color: discShadowColor,
                            radius: isConnected ? 26 : 14,
                            x: 0,
                            y: 10
                        )

                    Image(systemName: "power")
                        .font(.system(size: 44, weight: .semibold))
                        .foregroundStyle(
                            isActive
                                ? Color.white
                                : (colorScheme == .light ? HiddifyPalette.brandIndigo : Color.white)
                        )
                }
                .scaleEffect(isPressed ? 0.94 : 1.0)
            }
            .buttonStyle(.plain)

            VStack(spacing: 4) {
                HStack(spacing: 7) {
                    Circle()
                        .fill(primaryColor)
                        .frame(width: 8, height: 8)
                    Text(statusTitle)
                        .font(.title3.weight(.bold))
                        .foregroundStyle(.primary)
                }

                if isConnected, let connectedDate {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        Text(Self.formatDuration(from: connectedDate, to: context.date))
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(HiddifyPalette.connectedEmerald)
                    }
                } else {
                    Text(isConnected ? L("tap_to_disconnect") : L("tap_to_connect"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private static func formatDuration(from start: Date, to end: Date) -> String {
        let elapsed = max(0, Int(end.timeIntervalSince(start)))
        let hours = elapsed / 3600
        let minutes = (elapsed % 3600) / 60
        let seconds = elapsed % 60
        return String(format: "%02d:%02d:%02d", hours, minutes, seconds)
    }
}
