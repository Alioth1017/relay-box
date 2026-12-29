#!/bin/bash

set -euo pipefail

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
PROJECT_ROOT="$( cd "$SCRIPT_DIR/.." && pwd )"
APPICON_DIR="${PROJECT_ROOT}/RelayBoxApp/Assets.xcassets/AppIcon.appiconset"

if [ ! -f "${APPICON_DIR}/Contents.json" ]; then
    echo "ERROR: Missing Contents.json at ${APPICON_DIR}" >&2
    exit 1
fi

swift - "${APPICON_DIR}" <<'SWIFT'
import AppKit
import CoreGraphics
import Foundation

let destDir = URL(fileURLWithPath: CommandLine.arguments[1])
let contentsURL = destDir.appendingPathComponent("Contents.json")
let contentsData = try Data(contentsOf: contentsURL)

guard let json = try JSONSerialization.jsonObject(with: contentsData) as? [String: Any],
      let images = json["images"] as? [[String: Any]] else {
    fputs("ERROR: Invalid Contents.json\n", stderr)
    exit(1)
}

let colorSpace = CGColorSpaceCreateDeviceRGB()

func rgba(_ hex: UInt32, _ alpha: CGFloat = 1.0) -> CGColor {
    let r = CGFloat((hex >> 16) & 0xFF) / 255.0
    let g = CGFloat((hex >> 8) & 0xFF) / 255.0
    let b = CGFloat(hex & 0xFF) / 255.0
    return CGColor(colorSpace: colorSpace, components: [r, g, b, alpha])!
}

func makeLinearGradient(_ stops: [(CGColor, CGFloat)]) -> CGGradient {
    let colors = stops.map { $0.0 } as CFArray
    var locations = stops.map { $0.1 }
    return CGGradient(colorsSpace: colorSpace, colors: colors, locations: &locations)!
}

func makeHexPath() -> CGPath {
    let p = CGMutablePath()
    p.move(to: CGPoint(x: 68.33, y: 23.5))
    p.addLine(to: CGPoint(x: 96.91, y: 40.0))
    p.addQuadCurve(to: CGPoint(x: 101.24, y: 47.5), control: CGPoint(x: 101.24, y: 42.5))
    p.addLine(to: CGPoint(x: 101.24, y: 80.5))
    p.addQuadCurve(to: CGPoint(x: 96.91, y: 88.0), control: CGPoint(x: 101.24, y: 85.5))
    p.addLine(to: CGPoint(x: 68.33, y: 104.5))
    p.addQuadCurve(to: CGPoint(x: 59.67, y: 104.5), control: CGPoint(x: 64.0, y: 107.0))
    p.addLine(to: CGPoint(x: 31.09, y: 88.0))
    p.addQuadCurve(to: CGPoint(x: 26.76, y: 80.5), control: CGPoint(x: 26.76, y: 85.5))
    p.addLine(to: CGPoint(x: 26.76, y: 47.5))
    p.addQuadCurve(to: CGPoint(x: 31.09, y: 40.0), control: CGPoint(x: 26.76, y: 42.5))
    p.addLine(to: CGPoint(x: 59.67, y: 23.5))
    p.addQuadCurve(to: CGPoint(x: 68.33, y: 23.5), control: CGPoint(x: 64.0, y: 21.0))
    p.closeSubpath()
    return p
}

func makeConduitPath() -> CGPath {
    let p = CGMutablePath()
    p.move(to: CGPoint(x: 38.0, y: 64.0))
    p.addLine(to: CGPoint(x: 60.0, y: 64.0))
    p.move(to: CGPoint(x: 60.0, y: 64.0))
    p.addCurve(to: CGPoint(x: 87.0, y: 50.0), control1: CGPoint(x: 72.0, y: 64.0), control2: CGPoint(x: 74.0, y: 50.0))
    p.move(to: CGPoint(x: 60.0, y: 64.0))
    p.addCurve(to: CGPoint(x: 87.0, y: 78.0), control1: CGPoint(x: 72.0, y: 64.0), control2: CGPoint(x: 74.0, y: 78.0))
    return p
}

func strokeGradient(
    ctx: CGContext,
    path: CGPath,
    lineWidth: CGFloat,
    lineCap: CGLineCap = .round,
    lineJoin: CGLineJoin = .round,
    gradient: CGGradient,
    start: CGPoint,
    end: CGPoint
) {
    ctx.saveGState()
    ctx.addPath(path)
    ctx.setLineWidth(lineWidth)
    ctx.setLineCap(lineCap)
    ctx.setLineJoin(lineJoin)
    ctx.replacePathWithStrokedPath()
    ctx.clip()
    ctx.drawLinearGradient(gradient, start: start, end: end, options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    ctx.restoreGState()
}

func drawBackground(ctx: CGContext, isMac: Bool) {
    let bgGrad = makeLinearGradient([
        (rgba(0x06202B), 0.0),
        (rgba(0x0B5F66), 0.5),
        (rgba(0x0B8A99), 1.0)
    ])
    let bloomTL = makeLinearGradient([
        (rgba(0x5EEAD4, 0.30), 0.0),
        (rgba(0x5EEAD4, 0.0), 1.0)
    ])
    let bloomBR = makeLinearGradient([
        (rgba(0x38BDF8, 0.34), 0.0),
        (rgba(0x38BDF8, 0.0), 1.0)
    ])

    let fullRect = CGRect(x: 0, y: 0, width: 128, height: 128)

    ctx.saveGState()
    if isMac {
        let macSquircle = CGPath(roundedRect: CGRect(x: 10, y: 10, width: 108, height: 108), cornerWidth: 24, cornerHeight: 24, transform: nil)
        ctx.addPath(macSquircle)
        ctx.clip()
    }

    ctx.drawLinearGradient(bgGrad, start: CGPoint(x: 0, y: 0), end: CGPoint(x: 128, y: 128), options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    ctx.drawRadialGradient(bloomTL, startCenter: CGPoint(x: 22, y: 18), startRadius: 0, endCenter: CGPoint(x: 22, y: 18), endRadius: 84, options: [])
    ctx.drawRadialGradient(bloomBR, startCenter: CGPoint(x: 108, y: 110), startRadius: 0, endCenter: CGPoint(x: 108, y: 110), endRadius: 88, options: [])
    ctx.restoreGState()

    if isMac {
        let rimGrad = makeLinearGradient([
            (rgba(0xCCFBF1, 0.52), 0.0),
            (rgba(0x38BDF8, 0.36), 0.52),
            (rgba(0x5EEAD4, 0.46), 1.0)
        ])
        let rimPath = CGPath(roundedRect: CGRect(x: 10.9, y: 10.9, width: 106.2, height: 106.2), cornerWidth: 23.1, cornerHeight: 23.1, transform: nil)
        strokeGradient(ctx: ctx, path: rimPath, lineWidth: 1.8, gradient: rimGrad, start: CGPoint(x: 12, y: 10), end: CGPoint(x: 116, y: 118))
    }

    _ = fullRect
}

func drawPrismAndConduit(ctx: CGContext, scale: CGFloat) {
    let hexPath = makeHexPath()
    let conduitPath = makeConduitPath()

    ctx.saveGState()
    ctx.translateBy(x: 64, y: 64)
    ctx.scaleBy(x: scale, y: scale)
    ctx.translateBy(x: -64, y: -64)

    // Soft ambient drop shadow beneath prism
    ctx.saveGState()
    ctx.translateBy(x: 0, y: 3.2)
    ctx.addPath(hexPath)
    ctx.setFillColor(rgba(0x03131A, 0.38))
    ctx.fillPath()
    ctx.restoreGState()

    // Sculpted glassmorphic isometric cube facets clipped to rounded hexagon
    ctx.saveGState()
    ctx.addPath(hexPath)
    ctx.clip()

    // Top facet
    let topFacet = CGMutablePath()
    topFacet.addLines(between: [CGPoint(x: 64, y: 19), CGPoint(x: 104, y: 42), CGPoint(x: 64, y: 64), CGPoint(x: 24, y: 42)])
    topFacet.closeSubpath()
    ctx.saveGState()
    ctx.addPath(topFacet)
    ctx.clip()
    let topGrad = makeLinearGradient([(rgba(0xE0FDFA, 0.32), 0.0), (rgba(0x5EEAD4, 0.12), 1.0)])
    ctx.drawLinearGradient(topGrad, start: CGPoint(x: 64, y: 21), end: CGPoint(x: 64, y: 64), options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    ctx.restoreGState()

    // Left facet
    let leftFacet = CGMutablePath()
    leftFacet.addLines(between: [CGPoint(x: 24, y: 42), CGPoint(x: 64, y: 64), CGPoint(x: 64, y: 110), CGPoint(x: 24, y: 87)])
    leftFacet.closeSubpath()
    ctx.saveGState()
    ctx.addPath(leftFacet)
    ctx.clip()
    let leftGrad = makeLinearGradient([(rgba(0x2DD4BF, 0.22), 0.0), (rgba(0x0E7490, 0.12), 1.0)])
    ctx.drawLinearGradient(leftGrad, start: CGPoint(x: 27, y: 43), end: CGPoint(x: 64, y: 107), options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    ctx.restoreGState()

    // Right facet
    let rightFacet = CGMutablePath()
    rightFacet.addLines(between: [CGPoint(x: 64, y: 64), CGPoint(x: 104, y: 42), CGPoint(x: 104, y: 87), CGPoint(x: 64, y: 110)])
    rightFacet.closeSubpath()
    ctx.saveGState()
    ctx.addPath(rightFacet)
    ctx.clip()
    let rightGrad = makeLinearGradient([(rgba(0x042F2E, 0.36), 0.0), (rgba(0x082F49, 0.56), 1.0)])
    ctx.drawLinearGradient(rightGrad, start: CGPoint(x: 64, y: 43), end: CGPoint(x: 101, y: 107), options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    ctx.restoreGState()

    // Inner ridges
    let ridgePath = CGMutablePath()
    ridgePath.move(to: CGPoint(x: 64, y: 64)); ridgePath.addLine(to: CGPoint(x: 26.76, y: 42.5))
    ridgePath.move(to: CGPoint(x: 64, y: 64)); ridgePath.addLine(to: CGPoint(x: 101.24, y: 42.5))
    ridgePath.move(to: CGPoint(x: 64, y: 64)); ridgePath.addLine(to: CGPoint(x: 64, y: 107))
    let ridgeGrad = makeLinearGradient([(rgba(0xCCFBF1, 0.46), 0.0), (rgba(0x2DD4BF, 0.18), 1.0)])
    strokeGradient(ctx: ctx, path: ridgePath, lineWidth: 2.0, gradient: ridgeGrad, start: CGPoint(x: 27, y: 42), end: CGPoint(x: 101, y: 104))

    ctx.restoreGState()

    // Crisp luminous outer prism rim
    let edgeGrad = makeLinearGradient([
        (rgba(0xECFEFF), 0.0),
        (rgba(0x5EEAD4), 0.5),
        (rgba(0x38BDF8), 1.0)
    ])
    strokeGradient(ctx: ctx, path: hexPath, lineWidth: 3.6, gradient: edgeGrad, start: CGPoint(x: 26, y: 21), end: CGPoint(x: 102, y: 107))

    // Fluid luminous relay conduit: soft glow pass
    ctx.saveGState()
    ctx.addPath(conduitPath)
    ctx.setStrokeColor(rgba(0x5EEAD4, 0.18))
    ctx.setLineWidth(9.0)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.strokePath()
    ctx.restoreGState()

    // Node halos
    let hubGlow = makeLinearGradient([(rgba(0x5EEAD4, 0.36), 0.0), (rgba(0x5EEAD4, 0.0), 1.0)])
    ctx.drawRadialGradient(hubGlow, startCenter: CGPoint(x: 60, y: 64), startRadius: 0, endCenter: CGPoint(x: 60, y: 64), endRadius: 16, options: [])
    ctx.setFillColor(rgba(0x38BDF8, 0.22))
    ctx.fillEllipse(in: CGRect(x: 87 - 8.6, y: 50 - 8.6, width: 17.2, height: 17.2))
    ctx.fillEllipse(in: CGRect(x: 87 - 8.6, y: 78 - 8.6, width: 17.2, height: 17.2))

    // Fluid luminous relay conduit: crisp core ribbon
    ctx.saveGState()
    ctx.addPath(conduitPath)
    ctx.setStrokeColor(rgba(0xFFFFFF, 1.0))
    ctx.setLineWidth(5.6)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.strokePath()
    ctx.restoreGState()

    // Sculpted relay nodes
    // Left input node
    let leftNodeRect = CGRect(x: 38 - 5.4, y: 64 - 5.4, width: 10.8, height: 10.8)
    ctx.setFillColor(rgba(0x5EEAD4, 1.0))
    ctx.fillEllipse(in: leftNodeRect)
    ctx.setStrokeColor(rgba(0xFFFFFF, 1.0))
    ctx.setLineWidth(2.4)
    ctx.strokeEllipse(in: leftNodeRect)

    // Center hub node
    ctx.setFillColor(rgba(0xFFFFFF, 1.0))
    ctx.fillEllipse(in: CGRect(x: 60 - 9.0, y: 64 - 9.0, width: 18.0, height: 18.0))
    ctx.saveGState()
    ctx.addEllipse(in: CGRect(x: 60 - 4.4, y: 64 - 4.4, width: 8.8, height: 8.8))
    ctx.clip()
    let coreGrad = makeLinearGradient([(rgba(0x0B847A), 0.0), (rgba(0x0284C7), 1.0)])
    ctx.drawLinearGradient(coreGrad, start: CGPoint(x: 56, y: 60), end: CGPoint(x: 64, y: 68), options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    ctx.restoreGState()

    // Right output nodes
    ctx.setFillColor(rgba(0xFFFFFF, 1.0))
    ctx.fillEllipse(in: CGRect(x: 87 - 5.6, y: 50 - 5.6, width: 11.2, height: 11.2))
    ctx.fillEllipse(in: CGRect(x: 87 - 5.6, y: 78 - 5.6, width: 11.2, height: 11.2))

    ctx.restoreGState()
}

var written = Set<String>()
for entry in images {
    guard let filename = entry["filename"] as? String,
          let sizeStr = entry["size"] as? String,
          let scaleStr = entry["scale"] as? String,
          let idiom = entry["idiom"] as? String else { continue }
    if written.contains(filename) { continue }

    let dims = sizeStr.split(separator: "x").compactMap { Double($0) }
    let scale = Double(scaleStr.replacingOccurrences(of: "x", with: "")) ?? 1.0
    guard dims.count == 2 else { continue }
    let pxW = Int(round(dims[0] * scale))
    let pxH = Int(round(dims[1] * scale))
    let isMac = (idiom == "mac")

    let bitmapInfo: UInt32 = isMac
        ? CGImageAlphaInfo.premultipliedLast.rawValue
        : CGImageAlphaInfo.noneSkipLast.rawValue

    guard let ctx = CGContext(
        data: nil,
        width: pxW,
        height: pxH,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: bitmapInfo
    ) else {
        fputs("ERROR: Failed to create CGContext for \(filename)\n", stderr)
        exit(1)
    }

    ctx.clear(CGRect(x: 0, y: 0, width: pxW, height: pxH))
    // Flip Y axis so SVG top-down coordinates (0..128) map right-side-up.
    ctx.translateBy(x: 0, y: CGFloat(pxH))
    ctx.scaleBy(x: CGFloat(pxW) / 128.0, y: -CGFloat(pxH) / 128.0)

    drawBackground(ctx: ctx, isMac: isMac)
    drawPrismAndConduit(ctx: ctx, scale: isMac ? 0.92 : 1.14)

    guard let outCG = ctx.makeImage() else {
        fputs("ERROR: makeImage failed for \(filename)\n", stderr)
        exit(1)
    }
    let rep = NSBitmapImageRep(cgImage: outCG)
    rep.size = NSSize(width: pxW, height: pxH)
    guard let png = rep.representation(using: .png, properties: [:]) else {
        fputs("ERROR: PNG encoding failed for \(filename)\n", stderr)
        exit(1)
    }
    try png.write(to: destDir.appendingPathComponent(filename))
    written.insert(filename)
}

print("Generated \(written.count) native vector AppIcon PNGs (full-bleed opaque iOS + squircle macOS).")
SWIFT
