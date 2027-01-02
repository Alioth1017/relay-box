import Foundation
import UniformTypeIdentifiers
import UIKit

/// Modern SwiftUI alert payload used across ContentView, Home, and Proxies.
struct AppAlertMessage: Identifiable, Equatable, Sendable {
    let id = UUID()
    let title: String
    let message: String
}

/// Shared import flow used by ContentView, Home, and Proxies to eliminate duplication.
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
        updateIntervalHours: Int? = nil,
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

        onToast(L("importing_subscription"), .info)
        if trimmedName.isEmpty {
            configManager.addSubscription(fromURL: trimmedURL, updateIntervalHours: updateIntervalHours, completion: completion)
        } else {
            configManager.addSubscription(url: url, name: trimmedName, updateIntervalHours: updateIntervalHours, completion: completion)
        }
    }

    @MainActor
    static func importSubscriptionBatch(
        _ seeds: [RelayBoxSubscriptionSeed],
        configManager: ConfigManager,
        onToast: @escaping @MainActor @Sendable (String, ToastView.ToastType) -> Void,
        onAlert: @escaping @MainActor @Sendable (AppAlertMessage) -> Void
    ) {
        var seenURLs = Set<String>()
        let uniqueSeeds = seeds.filter { seenURLs.insert($0.url.absoluteString).inserted }
        guard !uniqueSeeds.isEmpty else {
            onAlert(AppAlertMessage(title: L("error"), message: L("failed_parse_config")))
            HiddifyHaptics.notify(.error)
            return
        }
        if uniqueSeeds.count == 1, let single = uniqueSeeds.first {
            importSubscription(
                urlString: single.url.absoluteString,
                name: single.name ?? "",
                configManager: configManager,
                onToast: onToast,
                onAlert: onAlert
            )
            return
        }

        onToast(L("importing_subscription"), .info)
        Task { @MainActor in
            var totalServers = 0
            var succeeded = 0
            var failedMessages: [String] = []
            for seed in uniqueSeeds {
                do {
                    let result = try await configManager.upsertAndRefreshSubscription(
                        url: seed.url,
                        name: seed.name ?? "",
                        suppressAutoPing: true
                    )
                    totalServers += result.serverCount
                    succeeded += 1
                } catch {
                    failedMessages.append(error.localizedDescription)
                }
            }
            if succeeded > 0 {
                if totalServers > 0 && configManager.autoPingAfterImport {
                    configManager.testAllLatencies()
                }
                if failedMessages.isEmpty {
                    onToast(String(format: L("added_servers_format"), totalServers), .success)
                    HiddifyHaptics.notify(.success)
                } else {
                    onAlert(AppAlertMessage(
                        title: L("error"),
                        message: "\(String(format: L("added_servers_format"), totalServers))\n\(failedMessages.joined(separator: "\n"))"
                    ))
                    HiddifyHaptics.notify(.warning)
                }
            } else {
                onAlert(AppAlertMessage(
                    title: L("error"),
                    message: failedMessages.first ?? L("failed_parse_config")
                ))
                HiddifyHaptics.notify(.error)
            }
        }
    }

    @MainActor
    static func importPayload(
        _ payload: String,
        configManager: ConfigManager,
        onToast: @escaping @MainActor @Sendable (String, ToastView.ToastType) -> Void,
        onAlert: @escaping @MainActor @Sendable (AppAlertMessage) -> Void
    ) {
        let trimmed = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        if lower.hasPrefix("relaybox://") || lower.hasPrefix("sub://") {
            guard let url = URL(string: trimmed),
                  let action = DeepLinkParser.parse(url) else {
                onAlert(AppAlertMessage(title: L("error"), message: L("failed_parse_config")))
                HiddifyHaptics.notify(.error)
                return
            }
            switch action {
            case .importServer(let server):
                configManager.addServer(server)
                onToast(L("added_server_success"), .success)
                HiddifyHaptics.notify(.success)
            case .importSubscription(let subURL):
                importSubscription(urlString: subURL.absoluteString, name: "", configManager: configManager, onToast: onToast, onAlert: onAlert)
            case .syncSubscriptions(let seeds):
                importSubscriptionBatch(seeds, configManager: configManager, onToast: onToast, onAlert: onAlert)
            case .pairRemoteNode(let pairPayload):
                let store = RelayBoxRemoteNodeStore.shared
                if let existing = store.node(matchingBaseURL: pairPayload.url),
                   let existingPin = existing.pinnedSPKISHA256?.lowercased(),
                   let incomingPin = pairPayload.spkiSHA256?.lowercased(),
                   existingPin != incomingPin {
                    RuntimeCoordinator.shared.pendingDeepLinkAction = .pairRemoteNode(pairPayload)
                    return
                }
                let result = store.upsertByBaseURL(pairPayload)
                if result.pinChanged {
                    Task { await RelayBoxRemoteClient.shared.lock(nodeID: result.node.id) }
                }
                onToast(L("remote_node_saved"), .success)
                HiddifyHaptics.notify(.success)
            }
            return
        }
        if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
            importSubscription(urlString: trimmed, name: "", configManager: configManager, onToast: onToast, onAlert: onAlert)
            return
        }
        if configManager.addServer(fromURL: trimmed) {
            onToast(L("added_server_success"), .success)
            HiddifyHaptics.notify(.success)
            return
        }
        let summary = configManager.importProfileContent(trimmed)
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
