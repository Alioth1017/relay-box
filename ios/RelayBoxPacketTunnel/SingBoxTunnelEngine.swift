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
    private static let queueKey = DispatchSpecificKey<UInt8>()
    private let queue = DispatchQueue(label: "io.github.alioth1017.relaybox.ios.packettunnel.singbox", qos: .userInitiated)
    private var commandServer: LibboxCommandServer?
    private var platformInterface: SingBoxPlatformInterface?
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
        onStage: ((String) -> Void)? = nil
    ) throws {
        try queue.sync {
            isStopped = false

            let baseDir = AppGroupStorage.containerDir
            let workingDir = baseDir.appendingPathComponent("singbox-working", isDirectory: true)
            let tempDir = baseDir.appendingPathComponent("singbox-temp", isDirectory: true)

            let fm = FileManager.default
            try fm.createDirectory(at: workingDir, withIntermediateDirectories: true)
            try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)

            let setupOptions = LibboxSetupOptions()
            setupOptions.basePath = baseDir.path
            setupOptions.workingPath = workingDir.path
            setupOptions.tempPath = tempDir.path
            setupOptions.crashReportSource = "PacketTunnel"
            setupOptions.logMaxLines = 300
            setupOptions.debug = false
            setupOptions.oomKillerEnabled = true
            setupOptions.oomKillerDisabled = false
            #if os(iOS) && !targetEnvironment(macCatalyst)
            setupOptions.oomMemoryLimit = 45 * 1024 * 1024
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
            server.recordScreenState(true)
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
        try server.startOrReloadService(configJSON, options: LibboxOverrideOptions())
        RBLogger.tunnel.info("sing-box engine reloaded")
    }

    func stop() {
        performOnQueue {
            isStopped = true
            if let server = commandServer {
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
            RBLogger.tunnel.info("sing-box engine stopped")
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

    private func makeError(_ message: String) -> NSError {
        NSError(domain: "SingBoxTunnelEngine", code: -1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
