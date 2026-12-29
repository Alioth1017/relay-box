#if canImport(Testing)
import Foundation
import SwiftUI
import Testing
import UIKit
@testable import RelayBoxApp

struct Phase14ThemeContrastTests {

    private struct RGBA: Equatable {
        let r: Double
        let g: Double
        let b: Double
        let a: Double

        func isApproximatelyEqual(to other: RGBA, tolerance: Double = 0.001) -> Bool {
            abs(r - other.r) <= tolerance
                && abs(g - other.g) <= tolerance
                && abs(b - other.b) <= tolerance
                && abs(a - other.a) <= tolerance
        }
    }

    // MARK: - Tests

    @Test func accentColorsMeetWCAGAAInBothLightAndDarkModes() {
        let accents: [(name: String, color: Color)] = [
            ("brandIndigo", HiddifyPalette.brandIndigo),
            ("brandViolet", HiddifyPalette.brandViolet),
            ("connectedEmerald", HiddifyPalette.connectedEmerald),
            ("connectedTeal", HiddifyPalette.connectedTeal),
            ("connectingAmber", HiddifyPalette.connectingAmber),
            ("errorRose", HiddifyPalette.errorRose),
            ("idleSlate", HiddifyPalette.idleSlate)
        ]

        let surfaces: [(name: String, scheme: ColorScheme, trueBlack: Bool, style: UIUserInterfaceStyle)] = [
            ("light surface", .light, false, .light),
            ("dark surface", .dark, false, .dark),
            ("trueBlack surface", .dark, true, .dark)
        ]

        for surface in surfaces {
            let background = resolveRGBA(
                HiddifyPalette.surface(surface.scheme, trueBlack: surface.trueBlack),
                style: surface.style
            )
            for accent in accents {
                let foreground = resolveRGBA(accent.color, style: surface.style)
                let ratio = contrastRatio(foreground: foreground, background: background)
                #expect(
                    ratio >= 4.5,
                    "\(accent.name) on \(surface.name) contrast ratio \(String(format: "%.2f", ratio)):1 is below WCAG AA 4.5:1"
                )
            }
        }
    }

    @Test func solidButtonFillsMeetContrastWithWhiteLabels() {
        let solidFills: [(name: String, color: Color)] = [
            ("solidIndigo", HiddifyPalette.solidIndigo),
            ("solidViolet", HiddifyPalette.solidViolet),
            ("solidEmerald", HiddifyPalette.solidEmerald),
            ("solidTeal", HiddifyPalette.solidTeal),
            ("solidAmber", HiddifyPalette.solidAmber),
            ("solidRose", HiddifyPalette.solidRose)
        ]

        let styles: [(name: String, style: UIUserInterfaceStyle)] = [
            ("light", .light),
            ("dark", .dark)
        ]

        for style in styles {
            let whiteLabel = rgba(of: UIColor.white.resolvedColor(with: UITraitCollection(userInterfaceStyle: style.style)))
            for fill in solidFills {
                let background = resolveRGBA(fill.color, style: style.style)
                let ratio = contrastRatio(foreground: whiteLabel, background: background)
                #expect(
                    ratio >= 4.5,
                    "White label on \(fill.name) (\(style.name)) contrast ratio \(String(format: "%.2f", ratio)):1 is below WCAG AA 4.5:1"
                )
            }
        }
    }

    @Test func surfacesAndThemeModesAreDistinctAcrossLightDarkAndTrueBlack() {
        // AppThemeMode -> UIUserInterfaceStyle mapping
        #expect(AppThemeMode.system.userInterfaceStyle == .unspecified)
        #expect(AppThemeMode.light.userInterfaceStyle == .light)
        #expect(AppThemeMode.dark.userInterfaceStyle == .dark)
        #expect(AppThemeMode.trueBlack.userInterfaceStyle == .dark)

        // Surface elevation hierarchy must be visually distinct in every mode
        let modes: [(name: String, scheme: ColorScheme, trueBlack: Bool, style: UIUserInterfaceStyle)] = [
            ("light", .light, false, .light),
            ("dark", .dark, false, .dark),
            ("trueBlack", .dark, true, .dark)
        ]

        for mode in modes {
            let canvas = resolveRGBA(
                HiddifyPalette.canvas(mode.scheme, trueBlack: mode.trueBlack),
                style: mode.style
            )
            let surface = resolveRGBA(
                HiddifyPalette.surface(mode.scheme, trueBlack: mode.trueBlack),
                style: mode.style
            )
            let elevated = resolveRGBA(
                HiddifyPalette.surfaceElevated(mode.scheme, trueBlack: mode.trueBlack),
                style: mode.style
            )

            #expect(!canvas.isApproximatelyEqual(to: surface), "\(mode.name): canvas and surface must be distinct")
            #expect(!surface.isApproximatelyEqual(to: elevated), "\(mode.name): surface and surfaceElevated must be distinct")
            #expect(!canvas.isApproximatelyEqual(to: elevated), "\(mode.name): canvas and surfaceElevated must be distinct")
        }

        // True Black OLED canvas must be pure black (0, 0, 0)
        let oledCanvas = resolveRGBA(
            HiddifyPalette.canvas(.dark, trueBlack: true),
            style: .dark
        )
        #expect(
            oledCanvas.isApproximatelyEqual(to: RGBA(r: 0, g: 0, b: 0, a: 1), tolerance: 0.0001),
            "True Black canvas must be pure black (0, 0, 0), got (\(oledCanvas.r), \(oledCanvas.g), \(oledCanvas.b), a: \(oledCanvas.a))"
        )

        // Unselected labels must meet WCAG AAA (>= 7.0:1) on controlSurface and surfaceElevated
        for mode in modes {
            let label = resolveRGBA(HiddifyPalette.unselectedLabel(mode.scheme), style: mode.style)
            let controlBG = resolveRGBA(
                HiddifyPalette.controlSurface(mode.scheme, trueBlack: mode.trueBlack),
                style: mode.style
            )
            let elevatedBG = resolveRGBA(
                HiddifyPalette.surfaceElevated(mode.scheme, trueBlack: mode.trueBlack),
                style: mode.style
            )

            let controlRatio = contrastRatio(foreground: label, background: controlBG)
            let elevatedRatio = contrastRatio(foreground: label, background: elevatedBG)

            #expect(
                controlRatio >= 7.0,
                "unselectedLabel on controlSurface (\(mode.name)) contrast ratio \(String(format: "%.2f", controlRatio)):1 is below 7.0:1"
            )
            #expect(
                elevatedRatio >= 7.0,
                "unselectedLabel on surfaceElevated (\(mode.name)) contrast ratio \(String(format: "%.2f", elevatedRatio)):1 is below 7.0:1"
            )
        }
    }

    @Test func primaryAndSecondaryTextAndResolvedSchemeGuaranteeReadability() throws {
        let suiteName = "test.phase14.resolved.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let manager = ThemeManager(defaults: defaults, syncsWindowAppearance: false)
        manager.mode = .system
        #expect(manager.resolvedColorScheme(for: .light) == .light)
        #expect(manager.resolvedColorScheme(for: .dark) == .dark)

        manager.mode = .light
        #expect(manager.resolvedColorScheme(for: .dark) == .light)
        #expect(manager.resolvedColorScheme(for: .light) == .light)

        manager.mode = .dark
        #expect(manager.resolvedColorScheme(for: .light) == .dark)
        #expect(manager.resolvedColorScheme(for: .dark) == .dark)

        manager.mode = .trueBlack
        #expect(manager.resolvedColorScheme(for: .light) == .dark)
        #expect(manager.resolvedColorScheme(for: .dark) == .dark)

        let modes: [(name: String, scheme: ColorScheme, trueBlack: Bool, style: UIUserInterfaceStyle)] = [
            ("light", .light, false, .light),
            ("dark", .dark, false, .dark),
            ("trueBlack", .dark, true, .dark)
        ]

        for mode in modes {
            let primary = resolveRGBA(HiddifyPalette.primaryText(mode.scheme), style: mode.style)
            let secondary = resolveRGBA(HiddifyPalette.secondaryText(mode.scheme), style: mode.style)
            let canvas = resolveRGBA(HiddifyPalette.canvas(mode.scheme, trueBlack: mode.trueBlack), style: mode.style)
            let surface = resolveRGBA(HiddifyPalette.surface(mode.scheme, trueBlack: mode.trueBlack), style: mode.style)

            #expect(contrastRatio(foreground: primary, background: canvas) >= 12.0)
            #expect(contrastRatio(foreground: primary, background: surface) >= 12.0)
            #expect(contrastRatio(foreground: secondary, background: canvas) >= 4.5)
            #expect(contrastRatio(foreground: secondary, background: surface) >= 4.5)
        }
    }

    // MARK: - WCAG 2.1 Helpers

    private func resolveRGBA(_ color: Color, style: UIUserInterfaceStyle) -> RGBA {
        let traitCollection = UITraitCollection(userInterfaceStyle: style)
        let resolved = UIColor(color).resolvedColor(with: traitCollection)
        return rgba(of: resolved)
    }

    private func rgba(of color: UIColor) -> RGBA {
        var r: CGFloat = 0
        var g: CGFloat = 0
        var b: CGFloat = 0
        var a: CGFloat = 0

        if let srgb = CGColorSpace(name: CGColorSpace.sRGB),
           let converted = color.cgColor.converted(to: srgb, intent: .defaultIntent, options: nil),
           let components = converted.components {
            if components.count >= 4 {
                return RGBA(
                    r: Double(components[0]),
                    g: Double(components[1]),
                    b: Double(components[2]),
                    a: Double(components[3])
                )
            }
            if components.count == 2 {
                return RGBA(
                    r: Double(components[0]),
                    g: Double(components[0]),
                    b: Double(components[0]),
                    a: Double(components[1])
                )
            }
        }

        if color.getRed(&r, green: &g, blue: &b, alpha: &a) {
            return RGBA(r: Double(r), g: Double(g), b: Double(b), a: Double(a))
        }

        var white: CGFloat = 0
        if color.getWhite(&white, alpha: &a) {
            return RGBA(r: Double(white), g: Double(white), b: Double(white), a: Double(a))
        }

        return RGBA(r: 0, g: 0, b: 0, a: 1)
    }

    private func linearize(_ channel: Double) -> Double {
        let clamped = max(0, min(1, channel))
        return clamped <= 0.04045 ? (clamped / 12.92) : pow((clamped + 0.055) / 1.055, 2.4)
    }

    private func relativeLuminance(_ color: RGBA) -> Double {
        0.2126 * linearize(color.r)
            + 0.7152 * linearize(color.g)
            + 0.0722 * linearize(color.b)
    }

    private func composite(_ foreground: RGBA, over background: RGBA) -> RGBA {
        let alpha = max(0, min(1, foreground.a))
        return RGBA(
            r: foreground.r * alpha + background.r * (1 - alpha),
            g: foreground.g * alpha + background.g * (1 - alpha),
            b: foreground.b * alpha + background.b * (1 - alpha),
            a: 1
        )
    }

    private func contrastRatio(foreground: RGBA, background: RGBA) -> Double {
        let effectiveForeground = foreground.a < 1 ? composite(foreground, over: background) : foreground
        let l1 = relativeLuminance(effectiveForeground)
        let l2 = relativeLuminance(background)
        let lighter = max(l1, l2)
        let darker = min(l1, l2)
        return (lighter + 0.05) / (darker + 0.05)
    }
}
#endif
