import SwiftUI
import UniformTypeIdentifiers

struct RelayBoxBackupFileDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }
    var data: Data

    init(data: Data = Data()) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        guard let content = configuration.file.regularFileContents else {
            throw CocoaError(.fileReadCorruptFile)
        }
        self.data = content
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

struct BackupRestoreSheetView: View {
    @EnvironmentObject private var configManager: ConfigManager
    @EnvironmentObject private var vpnManager: VPNManager

    @State private var exportPassphrase = ""
    @State private var exportPassphraseConfirm = ""
    @State private var exportDocument = RelayBoxBackupFileDocument()
    @State private var showingExporter = false
    @State private var isExporting = false

    @State private var showingImporter = false
    @State private var pendingImportFilename = ""
    @State private var pendingImportData: Data?
    @State private var restorePassphrase = ""
    @State private var showRestoreConfirm = false
    @State private var isRestoring = false

    @State private var alertMessage: AppAlertMessage?
    @State private var showToast = false
    @State private var toastMessage = ""
    @State private var toastType: ToastView.ToastType = .success

    private var exportFilename: String {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyyMMdd-HHmm"
        return "relaybox-backup-\(formatter.string(from: Date())).json"
    }

    var body: some View {
        HiddifyPageScaffold(
            title: L("backup_and_restore"),
            leading: .close
        ) {
            HiddifySectionCard(
                title: L("backup_and_restore"),
                badge: "AES-256-GCM",
                badgeTint: HiddifyPalette.connectedEmerald
            ) {
                Text(String(
                    format: L("backup_summary_format"),
                    Int64(configManager.subscriptions.count),
                    Int64(configManager.proxies.count),
                    Int64(configManager.rules.count + configManager.customRuleSets.count)
                ))
                .font(.caption.weight(.semibold).monospacedDigit())
                .foregroundStyle(.secondary)

                HiddifyAlertBanner(kind: .info, message: L("backup_security_hint"))
            }

            HiddifySectionCard(title: L("export_encrypted_backup")) {
                HiddifySecureFieldRow(
                    label: L("backup_passphrase"),
                    placeholder: L("backup_passphrase"),
                    text: $exportPassphrase
                )
                HiddifySecureFieldRow(
                    label: L("backup_passphrase_confirm"),
                    placeholder: L("backup_passphrase_confirm"),
                    text: $exportPassphraseConfirm
                )
                HiddifyPrimaryButton(
                    title: L("export_encrypted_backup"),
                    systemImage: "square.and.arrow.up",
                    isLoading: isExporting,
                    isDisabled: exportPassphrase.isEmpty || exportPassphraseConfirm.isEmpty
                ) {
                    prepareExport()
                }
            }

            HiddifySectionCard(title: L("restore_section_title")) {
                Button {
                    showingImporter = true
                    HiddifyHaptics.impact(.light)
                } label: {
                    HiddifyNavigationRow(
                        title: pendingImportFilename.isEmpty ? L("select_backup_file") : pendingImportFilename,
                        systemImage: "doc.badge.arrow.up",
                        tint: HiddifyPalette.brandIndigo
                    )
                }
                .buttonStyle(.plain)

                if pendingImportData != nil {
                    HiddifySecureFieldRow(
                        label: L("backup_passphrase"),
                        placeholder: L("backup_passphrase"),
                        text: $restorePassphrase
                    )
                    HiddifyPrimaryButton(
                        title: L("restore_backup_now"),
                        systemImage: "arrow.clockwise.circle.fill",
                        isLoading: isRestoring,
                        isDisabled: restorePassphrase.isEmpty
                    ) {
                        showRestoreConfirm = true
                    }
                }
            }
        }
        .fileExporter(
            isPresented: $showingExporter,
            document: exportDocument,
            contentType: .json,
            defaultFilename: exportFilename
        ) { result in
            switch result {
            case .success:
                exportPassphrase = ""
                exportPassphraseConfirm = ""
                presentToast(L("backup_exported_success"), type: .success)
                HiddifyHaptics.notify(.success)
            case .failure(let error):
                alertMessage = AppAlertMessage(title: L("error"), message: error.localizedDescription)
                HiddifyHaptics.notify(.error)
            }
        }
        .fileImporter(
            isPresented: $showingImporter,
            allowedContentTypes: [.json, .data],
            allowsMultipleSelection: false
        ) { result in
            handleSelectedImportFile(result)
        }
        .confirmationDialog(L("restore_backup_now"), isPresented: $showRestoreConfirm, titleVisibility: .visible) {
            Button(L("restore_backup_now"), role: .destructive) {
                performRestore()
            }
            Button(L("cancel"), role: .cancel) {}
        }
        .alert(
            alertMessage?.title ?? L("error"),
            isPresented: Binding(
                get: { alertMessage != nil },
                set: { if !$0 { alertMessage = nil } }
            ),
            presenting: alertMessage
        ) { _ in
            Button(L("ok"), role: .cancel) { alertMessage = nil }
        } message: { item in
            Text(item.message)
        }
        .toast(isPresented: $showToast, message: toastMessage, type: toastType)
        .presentationDetents([.large])
        .presentationDragIndicator(.visible)
    }

    private func prepareExport() {
        guard exportPassphrase.count >= EncryptedBackupService.minPassphraseLength else {
            alertMessage = AppAlertMessage(title: L("error"), message: L("backup_passphrase_too_short"))
            HiddifyHaptics.notify(.warning)
            return
        }
        guard exportPassphrase == exportPassphraseConfirm else {
            alertMessage = AppAlertMessage(title: L("error"), message: L("backup_passphrase_mismatch"))
            HiddifyHaptics.notify(.warning)
            return
        }

        let payload = configManager.makeBackupPayload()
        let passphrase = exportPassphrase
        isExporting = true
        Task { @MainActor in
            defer { isExporting = false }
            do {
                let encrypted = try await Task.detached(priority: .userInitiated) {
                    try EncryptedBackupService.exportEncryptedData(payload: payload, passphrase: passphrase)
                }.value
                exportDocument = RelayBoxBackupFileDocument(data: encrypted)
                showingExporter = true
            } catch {
                alertMessage = AppAlertMessage(title: L("error"), message: error.localizedDescription)
                HiddifyHaptics.notify(.error)
            }
        }
    }

    private func handleSelectedImportFile(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            Task { @MainActor in
                do {
                    let loaded = try await Self.readBackupBytes(from: url)
                    guard loaded.count <= EncryptedBackupService.maxBackupBytes else {
                        alertMessage = AppAlertMessage(
                            title: L("error"),
                            message: EncryptedBackupError.fileTooLarge.localizedDescription
                        )
                        return
                    }
                    pendingImportFilename = url.lastPathComponent
                    pendingImportData = loaded
                    restorePassphrase = ""
                } catch {
                    alertMessage = AppAlertMessage(title: L("error"), message: error.localizedDescription)
                }
            }
        case .failure(let error):
            alertMessage = AppAlertMessage(title: L("error"), message: error.localizedDescription)
        }
    }

    private func performRestore() {
        guard let data = pendingImportData else { return }
        let passphrase = restorePassphrase
        isRestoring = true
        Task { @MainActor in
            defer { isRestoring = false }
            do {
                let payload = try await Task.detached(priority: .userInitiated) {
                    try EncryptedBackupService.decryptBackupData(data, passphrase: passphrase)
                }.value
                configManager.applyBackupPayload(payload)
                if vpnManager.isConnected {
                    vpnManager.requestTunnelHotReload(reason: "backup restored", immediate: true)
                }
                restorePassphrase = ""
                pendingImportData = nil
                pendingImportFilename = ""
                presentToast(
                    String(format: L("backup_restored_format"), Int64(payload.servers.count)),
                    type: .success
                )
                HiddifyHaptics.notify(.success)
            } catch {
                alertMessage = AppAlertMessage(title: L("error"), message: error.localizedDescription)
                HiddifyHaptics.notify(.error)
            }
        }
    }

    private func presentToast(_ message: String, type: ToastView.ToastType) {
        toastMessage = message
        toastType = type
        showToast = true
    }

    private nonisolated static func readBackupBytes(from url: URL) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                guard url.startAccessingSecurityScopedResource() else {
                    continuation.resume(throwing: EncryptedBackupError.invalidEnvelope)
                    return
                }
                defer { url.stopAccessingSecurityScopedResource() }
                do {
                    let handle = try FileHandle(forReadingFrom: url)
                    defer { try? handle.close() }
                    let data = try handle.read(upToCount: EncryptedBackupService.maxBackupBytes + 1) ?? Data()
                    continuation.resume(returning: data)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }
}
