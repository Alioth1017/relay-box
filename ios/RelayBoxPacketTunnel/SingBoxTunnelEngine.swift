import Foundation
@preconcurrency import Libbox
@preconcurrency import NetworkExtension

private final class WeakTunnelProviderBox: @unchecked Sendable {
    weak var value: NEPacketTunnelProvider?
    init(_ value: NEPacketTunnelProvider) {
        self.value = value
    }
}

/// Serialized lifecycle wrapper around upstream sing-box `LibboxCommandServer`.
/// Security invariant: never log raw sing-box configuration JSON or credentials.
final class SingBoxTunnelEngine: @unchecked Sendable {
    enum ReloadError: Error, LocalizedError {
        case rolledBack(reloadError: Error)
        case serviceStopped(reloadError: Error, rollbackError: Error?)

        var errorDescription: String? {
            switch self {
            case .rolledBack(let reloadError):
                return reloadError.localizedDescription
            case .serviceStopped(let reloadError, let rollbackError):
                if let rollbackError {
                    return "\(reloadError.localizedDescription) (rollback failed: \(rollbackError.localizedDescription))"
                }
                return reloadError.localizedDescription
            }
        }
    }

    private static let queueKey = DispatchSpecificKey<UInt8>()
    private let queue = DispatchQueue(label: "io.github.alioth1017.relaybox.ios.packettunnel.singbox", qos: .userInitiated)
    private var commandServer: LibboxCommandServer?
    private var platformInterface: SingBoxPlatformInterface?
    private var lastGoodConfigJSON: String?
    private var isStopped = false

    init() {
        queue.setSpecific(key: Self.queueKey, value: 1)
    }

    private func performOnQueue<T>(_ body: () throws -> T) rethrows -> T {
        if DispatchQueue.getSpecific(key: Self.queueKey) != nil {
            return try body()
        }
        return try queue.sync(execute: body)
    }

    func start(
        configJSON: String,
        provider: NEPacketTunnelProvider,
        reloadConfigProvider: @escaping () throws -> String,
        onStage: ((String) -> Void)? = nil,
        onUnexpectedStop: (() -> Void)? = nil
    ) throws {
        try queue.sync {
            isStopped = false
            lastGoodConfigJSON = nil

            let baseDir = AppGroupStorage.containerDir
            let workingDir = baseDir.appendingPathComponent("singbox-working", isDirectory: true)
            let tempDir = baseDir.appendingPathComponent("singbox-temp", isDirectory: true)

            let fm = FileManager.default
            try fm.createDirectory(at: workingDir, withIntermediateDirectories: true)
            try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
            AppGroupStorage.excludeFromBackup(url: workingDir)
            AppGroupStorage.excludeFromBackup(url: tempDir)

            let setupOptions = LibboxSetupOptions()
            setupOptions.basePath = baseDir.path
            setupOptions.workingPath = workingDir.path
            setupOptions.tempPath = tempDir.path
            setupOptions.crashReportSource = "PacketTunnel"
            setupOptions.logMaxLines = 600
            setupOptions.debug = false
            setupOptions.oomKillerEnabled = true
            setupOptions.oomKillerDisabled = false
            #if os(iOS) && !targetEnvironment(macCatalyst)
            setupOptions.oomMemoryLimit = 40 * 1024 * 1024
            #else
            setupOptions.oomMemoryLimit = 0
            #endif

            var setupError: NSError?
            guard LibboxSetup(setupOptions, &setupError) else {
                throw setupError ?? makeError("LibboxSetup failed")
            }
            onStage?("libbox setup complete")

            let providerBox = WeakTunnelProviderBox(provider)
            let platform = SingBoxPlatformInterface(
                tunnel: provider,
                onStop: { [weak self] in
                    let strongSelf = self
                    DispatchQueue.global(qos: .userInitiated).async {
                        onUnexpectedStop?()
                        strongSelf?.stop()
                        providerBox.value?.cancelTunnelWithError(nil)
                    }
                },
                onReload: { [weak self] in
                    guard let self else {
                        throw NSError(domain: "SingBoxTunnelEngine", code: -1, userInfo: [NSLocalizedDescriptionKey: "Tunnel engine released"])
                    }
                    let stopped: Bool = self.performOnQueue { self.isStopped }
                    guard !stopped else {
                        throw self.makeError("sing-box command server is stopped")
                    }
                    let freshConfig = try reloadConfigProvider()
                    try self.reload(configJSON: freshConfig)
                },
                onLogMessage: { message in
                    RBLogger.tunnel.debug("[sing-box] \(message, privacy: .private)")
                    let level = DiagnosticRedactor.classifySeverity(fromMessage: message)
                    PersistentDiagnosticLogStore.shared.append(level: level, category: "CORE", message: message)
                },
                onStage: onStage
            )
            self.platformInterface = platform

            var serverError: NSError?
            guard let server = LibboxNewCommandServer(platform, platform, &serverError) else {
                throw serverError ?? makeError("LibboxNewCommandServer failed")
            }
            self.commandServer = server

            try server.start()
            onStage?("starting sing-box service")
            try server.startOrReloadService(configJSON, options: LibboxOverrideOptions())
            lastGoodConfigJSON = configJSON
            enforceDefaultProxySelection(from: configJSON)
            server.recordScreenState(true)
            PersistentDiagnosticLogStore.shared.append(level: "INFO", category: "ENGINE", message: "sing-box engine started (version=\(LibboxVersion()))")
            RBLogger.tunnel.info("sing-box engine started (version=\(LibboxVersion()))")
        }
    }

    func reload(configJSON: String) throws {
        try performOnQueue {
            try reloadLocked(configJSON: configJSON)
        }
    }

    private func reloadLocked(configJSON: String) throws {
        guard !isStopped, let server = commandServer else {
            throw makeError("sing-box command server is not running")
        }
        // Pre-validate before calling startOrReloadService so invalid JSON never tears down the running tunnel.
        var checkError: NSError?
        guard LibboxCheckConfig(configJSON, &checkError) else {
            let err = checkError ?? makeError("Invalid sing-box configuration")
            PersistentDiagnosticLogStore.shared.append(level: "ERROR", category: "ENGINE", message: "reload pre-check failed: \(err.localizedDescription)")
            RBLogger.tunnel.error("sing-box reload pre-check failed: \(err.localizedDescription)")
            throw ReloadError.rolledBack(reloadError: err)
        }
        let previousConfigJSON = lastGoodConfigJSON
        do {
            try server.startOrReloadService(configJSON, options: LibboxOverrideOptions())
            lastGoodConfigJSON = configJSON
            enforceDefaultProxySelection(from: configJSON)
            PersistentDiagnosticLogStore.shared.append(level: "INFO", category: "ENGINE", message: "sing-box engine reloaded")
            RBLogger.tunnel.info("sing-box engine reloaded")
        } catch let reloadError {
            if let previousConfigJSON, previousConfigJSON != configJSON {
                PersistentDiagnosticLogStore.shared.append(level: "WARN", category: "ENGINE", message: "reload failed, attempting rollback: \(reloadError.localizedDescription)")
                RBLogger.tunnel.warning("sing-box reload failed, attempting rollback: \(reloadError.localizedDescription)")
                do {
                    try server.startOrReloadService(previousConfigJSON, options: LibboxOverrideOptions())
                    lastGoodConfigJSON = previousConfigJSON
                    PersistentDiagnosticLogStore.shared.append(level: "INFO", category: "ENGINE", message: "rolled back to previous config")
                    RBLogger.tunnel.info("sing-box engine rolled back to previous config")
                    throw ReloadError.rolledBack(reloadError: reloadError)
                } catch let rollbackError where !(rollbackError is ReloadError) {
                    lastGoodConfigJSON = nil
                    PersistentDiagnosticLogStore.shared.append(level: "ERROR", category: "ENGINE", message: "rollback failed: \(rollbackError.localizedDescription)")
                    RBLogger.tunnel.error("sing-box rollback failed: \(rollbackError.localizedDescription)")
                    throw ReloadError.serviceStopped(reloadError: reloadError, rollbackError: rollbackError)
                }
            }
            lastGoodConfigJSON = nil
            throw ReloadError.serviceStopped(reloadError: reloadError, rollbackError: nil)
        }
    }

    func stop() {
        performOnQueue {
            isStopped = true
            lastGoodConfigJSON = nil
            if let server = commandServer {
                flushCommandServerLogsBeforeStopLocked()
                do {
                    try server.closeService()
                } catch {
                    RBLogger.tunnel.warning("sing-box closeService error: \(error.localizedDescription)")
                }
                platformInterface?.reset()
                server.close()
            } else {
                platformInterface?.reset()
            }
            commandServer = nil
            platformInterface = nil
            PersistentDiagnosticLogStore.shared.append(level: "INFO", category: "ENGINE", message: "sing-box engine stopped")
            PersistentDiagnosticLogStore.shared.flush()
            RBLogger.tunnel.info("sing-box engine stopped")
        }
    }

    private func flushCommandServerLogsBeforeStopLocked() {
        let options = LibboxCommandClientOptions()
        options.statusInterval = Int64(NSEC_PER_SEC)
        options.addCommand(LibboxCommandLog)
        let handler = OneShotLogFlushHandler()
        guard let client = LibboxNewCommandClient(handler, options) else { return }
        do {
            try client.connect()
        } catch {
            return
        }
        _ = handler.wait(timeout: 0.2)
        try? client.disconnect()
        let lines = handler.drainEntries(maxCount: 250)
        for entry in lines {
            let levelLabel: String
            if entry.level <= 2 {
                levelLabel = "ERROR"
            } else if entry.level == 3 {
                levelLabel = "WARN"
            } else if entry.level == 4 {
                levelLabel = "INFO"
            } else {
                levelLabel = "DEBUG"
            }
            PersistentDiagnosticLogStore.shared.append(
                level: levelLabel,
                category: "CORE_FLUSH",
                message: entry.message
            )
        }
        if !lines.isEmpty {
            PersistentDiagnosticLogStore.shared.flush()
        }
    }

    private final class OneShotLogFlushHandler: NSObject, LibboxCommandClientHandlerProtocol, @unchecked Sendable {
        private let lock = NSLock()
        private let semaphore = DispatchSemaphore(value: 0)
        private var didSignal = false
        private var entries: [(level: Int32, message: String)] = []

        func wait(timeout: TimeInterval) -> Bool {
            semaphore.wait(timeout: .now() + timeout) == .success
        }

        func drainEntries(maxCount: Int) -> [(level: Int32, message: String)] {
            lock.withLock {
                Array(entries.suffix(maxCount))
            }
        }

        func connected() {}
        func disconnected(_ message: String?) { signalOnce() }
        func setDefaultLogLevel(_ level: Int32) {}
        func clearLogs() {}

        func writeLogs(_ messageList: (any LibboxLogIteratorProtocol)?) {
            guard let messageList else { return }
            var batch: [(level: Int32, message: String)] = []
            while messageList.hasNext() {
                guard let entry = messageList.next() else { continue }
                let msg = entry.message.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !msg.isEmpty else { continue }
                batch.append((level: entry.level, message: msg))
            }
            if !batch.isEmpty {
                lock.withLock {
                    entries.append(contentsOf: batch)
                    if entries.count > 250 {
                        entries.removeFirst(entries.count - 250)
                    }
                }
                signalOnce()
            }
        }

        func writeStatus(_ message: LibboxStatusMessage?) {}
        func writeGroups(_ message: (any LibboxOutboundGroupIteratorProtocol)?) {}
        func writeOutbounds(_ message: (any LibboxOutboundGroupItemIteratorProtocol)?) {}
        func initializeClashMode(_ modeList: (any LibboxStringIteratorProtocol)?, currentMode: String?) {}
        func updateClashMode(_ newMode: String?) {}
        func write(_ events: LibboxConnectionEvents?) {}

        private func signalOnce() {
            let shouldSignal = lock.withLock {
                if didSignal { return false }
                didSignal = true
                return true
            }
            if shouldSignal {
                semaphore.signal()
            }
        }
    }

    func pause(completion: (@Sendable () -> Void)? = nil) {
        queue.async { [weak self] in
            guard let self, !self.isStopped else {
                completion?()
                return
            }
            self.commandServer?.recordScreenState(false)
            self.commandServer?.pause()
            completion?()
        }
    }

    func wake() {
        queue.async { [weak self] in
            guard let self, !self.isStopped else { return }
            self.commandServer?.recordScreenState(true)
            self.commandServer?.wakeNow()
        }
    }

    private func enforceDefaultProxySelection(from configJSON: String) {
        guard let target = SingBoxConfigBuilder.extractDefaultProxySelection(from: configJSON) else {
            return
        }
        do {
            guard let client = LibboxNewStandaloneCommandClient() else {
                RBLogger.tunnel.warning("enforceDefaultProxySelection: standalone command client returned nil")
                return
            }
            try client.selectOutbound(target.groupTag, outboundTag: target.defaultTag)
            PersistentDiagnosticLogStore.shared.append(level: "INFO", category: "SELECTOR", message: "enforced '\(target.groupTag)' -> '\(target.defaultTag)'")
            RBLogger.tunnel.info("Enforced proxy selector '\(target.groupTag)' -> '\(target.defaultTag)'")
        } catch {
            PersistentDiagnosticLogStore.shared.append(level: "WARN", category: "SELECTOR", message: "enforceDefaultProxySelection failed: \(error.localizedDescription)")
            RBLogger.tunnel.warning("enforceDefaultProxySelection failed: \(error.localizedDescription)")
        }
    }

    private func makeError(_ message: String) -> NSError {
        NSError(domain: "SingBoxTunnelEngine", code: -1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
