import SwiftUI
import Libbox

struct AboutView: View {
    var embedded = false

    private let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0.0"
    private let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"

    var body: some View {
        HiddifyPageScaffold(
            title: L("about"),
            leading: embedded ? .none : .back,
            hidesTabBar: !embedded
        ) {
            HiddifyCard(cornerRadius: 24, padding: 24) {
                VStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 18, style: .continuous)
                            .fill(HiddifyPalette.brandGradient)
                            .frame(width: 68, height: 68)
                        Image(systemName: "shield.lefthalf.filled")
                            .font(.system(size: 32, weight: .semibold))
                            .foregroundStyle(.white)
                    }
                    Text(L("app_name"))
                        .font(.title3.weight(.bold))
                    Text("\(L("version")) \(version) (\(build))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    HiddifyBadge(text: "sing-box \(LibboxVersion())", tint: HiddifyPalette.connectedEmerald)
                }
                .frame(maxWidth: .infinity)
            }

            HiddifyCard(cornerRadius: 18, padding: 14) {
                VStack(spacing: 12) {
                    HiddifyInfoRow(label: "IPC", value: "App Group command.sock")
                    Divider()
                    HiddifyInfoRow(label: L("security_privacy_label"), value: L("security_zero_telemetry"))
                    Divider()
                    HiddifyInfoRow(label: L("language"), value: LanguageManager.shared.currentLanguageDisplayName, monospaced: false)
                }
            }

            HiddifyCard(cornerRadius: 18, padding: 14) {
                VStack(spacing: 12) {
                    NavigationLink(destination: LegalDocumentView(title: L("privacy_policy"), content: L("privacy_content"))) {
                        HiddifyNavigationRow(
                            title: L("privacy_policy"),
                            systemImage: "hand.raised.fill",
                            tint: HiddifyPalette.connectedEmerald
                        )
                    }
                    Divider()
                    NavigationLink(destination: LegalDocumentView(title: L("terms_of_service"), content: L("terms_content"))) {
                        HiddifyNavigationRow(
                            title: L("terms_of_service"),
                            systemImage: "doc.text.fill",
                            tint: HiddifyPalette.brandIndigo
                        )
                    }
                }
            }

            Text(L("copyright"))
                .font(.caption2)
                .foregroundStyle(.secondary)
                .padding(.top, 4)
        }
    }
}
