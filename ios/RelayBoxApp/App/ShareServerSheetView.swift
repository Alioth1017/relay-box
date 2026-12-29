import SwiftUI
import CoreImage
import CoreImage.CIFilterBuiltins
import UIKit

/// Native CoreImage QR code & share-link export sheet (zero third-party dependencies).
/// Security invariant: never log exported share links or credentials.
struct ShareServerSheetView: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    let server: ProxyServer
    @State private var qrImage: UIImage?
    @State private var copied = false

    private static let ciContext = CIContext()

    private var shareLink: String? {
        ShareLinkParser.export(server)
    }

    var body: some View {
        HiddifyPageScaffold(
            title: L("share_server"),
            leading: .close
        ) {
            HiddifyCard(cornerRadius: 22, padding: 20) {
                VStack(spacing: 14) {
                    Text("\(HiddifyFlagHelper.flag(for: server.name)) \(server.name)")
                        .font(.headline)
                        .foregroundStyle(.primary)
                        .multilineTextAlignment(.center)

                    HiddifyBadge(
                        text: ProtocolTagHelper.summary(for: server),
                        tint: HiddifyPalette.brandIndigo
                    )

                    if let qrImage {
                        Image(uiImage: qrImage)
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 220, height: 220)
                            .padding(14)
                            .background(Color.white)
                            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 16, style: .continuous)
                                    .stroke(HiddifyPalette.border(colorScheme, trueBlack: themeManager.isTrueBlack), lineWidth: 1)
                            )
                    } else {
                        HiddifyEmptyStateView(
                            icon: "qrcode",
                            title: L("export_not_supported"),
                            tint: HiddifyPalette.idleSlate
                        )
                    }
                }
                .frame(maxWidth: .infinity)
            }

            if let shareLink {
                HiddifyPrimaryButton(
                    title: copied ? L("copied") : L("copy_share_link"),
                    systemImage: copied ? "checkmark.circle.fill" : "doc.on.doc"
                ) {
                    UIPasteboard.general.string = shareLink
                    copied = true
                    HiddifyHaptics.notify(.success)
                }
                .task(id: copied) {
                    guard copied else { return }
                    try? await Task.sleep(for: .seconds(2))
                    guard !Task.isCancelled else { return }
                    copied = false
                }
            }

            HiddifyAlertBanner(kind: .warning, message: L("share_link_security_warning"))
        }
        .task {
            if let shareLink {
                qrImage = Self.generateQRCode(from: shareLink)
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private static func generateQRCode(from string: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(string.utf8)
        filter.correctionLevel = "M"
        guard let outputImage = filter.outputImage else { return nil }
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cgImage = ciContext.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}
