import Foundation
import UniformTypeIdentifiers
import UIKit

/// Modern SwiftUI alert payload used across Home and Proxies.
struct AppAlertMessage: Identifiable, Equatable, Sendable {
    let id = UUID()
    let title: String
    let message: String
}

/// Shared import flow used by Home and Proxies to eliminate duplication.
/// Security invariant: NEVER log clipboard contents, raw URLs, or imported node credentials.
enum ProfileImportCoordinator {
    static let allowedImportContentTypes: [UTType] = [
        .text,
        .plainText,
        .json,
        UTType(filenameExtension: "yaml"),
        UTType(filenameExtension: "yml")
    ].compactMap { $0 }

    @MainActor
    static func importFromClipboard(
        configManager: ConfigManager,
        onToast: @escaping @MainActor @Sendable (String, ToastView.ToastType) -> Void,
        onAlert: @escaping @MainActor @Sendable (AppAlertMessage) -> Void
    ) {
        guard let raw = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            onToast(L("clipboard_empty"), .info)
            HiddifyHaptics.notify(.warning)
            return
        }
        importPayload(raw, configManager: configManager, onToast: onToast, onAlert: onAlert)
    }

    @MainActor
    static func importSubscription(
        urlString: String,
        name: String,
        configManager: ConfigManager,
        onToast: @escaping @MainActor @Sendable (String, ToastView.ToastType) -> Void,
        onAlert: @escaping @MainActor @Sendable (AppAlertMessage) -> Void
    ) {
        let trimmedURL = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmedURL),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else {
            onAlert(AppAlertMessage(title: L("error"), message: L("failed_parse_config")))
            HiddifyHaptics.notify(.error)
            return
        }

        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let completion: @Sendable (Result<Int, Error>) -> Void = { result in
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    switch result {
                    case .success(let count):
                        onToast(String(format: L("added_servers_format"), count), .success)
                        HiddifyHaptics.notify(.success)
                    case .failure(let error):
                        onAlert(AppAlertMessage(title: L("error"), message: error.localizedDescription))
                        HiddifyHaptics.notify(.error)
                    }
                }
            }
        }

        if trimmedName.isEmpty {
            configManager.addSubscription(fromURL: trimmedURL, completion: completion)
        } else {
            configManager.addSubscription(url: url, name: trimmedName, completion: completion)
        }
    }

    @MainActor
    static func importPayload(
        _ payload: String,
        configManager: ConfigManager,
        onToast: @escaping @MainActor @Sendable (String, ToastView.ToastType) -> Void,
        onAlert: @escaping @MainActor @Sendable (AppAlertMessage) -> Void
    ) {
        let lower = payload.lowercased()
        if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
            importSubscription(urlString: payload, name: "", configManager: configManager, onToast: onToast, onAlert: onAlert)
            return
        }
        if configManager.addServer(fromURL: payload) {
            onToast(L("added_server_success"), .success)
            HiddifyHaptics.notify(.success)
            return
        }
        let summary = configManager.importProfileContent(payload)
        if summary.addedServersCount > 0 || summary.importedRulesCount > 0 {
            onToast(
                String(
                    format: L("import_profile_summary"),
                    summary.addedServersCount,
                    summary.importedRulesCount
                ),
                .success
            )
            HiddifyHaptics.notify(.success)
        } else {
            onAlert(AppAlertMessage(title: L("error"), message: L("failed_parse_config")))
            HiddifyHaptics.notify(.error)
        }
    }

    @MainActor
    static func importFileResult(
        _ result: Result<[URL], Error>,
        configManager: ConfigManager,
        onToast: @escaping @MainActor @Sendable (String, ToastView.ToastType) -> Void,
        onAlert: @escaping @MainActor @Sendable (AppAlertMessage) -> Void
    ) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            Task { @MainActor in
                do {
                    guard let content = try await Self.readFileContent(from: url) else { return }
                    let summary = configManager.importProfileContent(content)
                    if summary.addedServersCount > 0 || summary.importedRulesCount > 0 {
                        onToast(
                            String(
                                format: L("import_profile_summary"),
                                summary.addedServersCount,
                                summary.importedRulesCount
                            ),
                            .success
                        )
                        HiddifyHaptics.notify(.success)
                    } else {
                        onAlert(AppAlertMessage(title: L("error"), message: L("failed_parse_config")))
                        HiddifyHaptics.notify(.error)
                    }
                } catch {
                    onAlert(
                        AppAlertMessage(
                            title: L("error"),
                            message: String(format: L("failed_read_file"), error.localizedDescription)
                        )
                    )
                    HiddifyHaptics.notify(.error)
                }
            }
        case .failure(let error):
            onAlert(AppAlertMessage(title: L("error"), message: error.localizedDescription))
            HiddifyHaptics.notify(.error)
        }
    }

    private nonisolated static func readFileContent(from url: URL) async throws -> String? {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                guard url.startAccessingSecurityScopedResource() else {
                    continuation.resume(returning: nil)
                    return
                }
                defer { url.stopAccessingSecurityScopedResource() }
                do {
                    let content = try String(contentsOf: url, encoding: .utf8)
                    continuation.resume(returning: content)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }
}
