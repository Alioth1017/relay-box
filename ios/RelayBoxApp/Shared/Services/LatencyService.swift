import Foundation
import Network

private final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var didFire = false

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !didFire else { return false }
        didFire = true
        return true
    }
}

/// Main-App-only TCP handshake latency measurement service and refresh timer.
public final class LatencyService: @unchecked Sendable {
    private var latencyTimer: Timer?
    private let schedulerQueue = DispatchQueue(label: "io.github.alioth1017.relaybox.ios.latency.scheduler", qos: .userInitiated)
    private let stateLock = NSLock()
    private var batchGeneration: UInt64 = 0
    private var activeConnections: [UUID: NWConnection] = [:]
    private var pendingServers: [ProxyServer] = []
    private var batchMaxConcurrent: Int = 16
    private var batchCompletionFlags: [UInt64: Bool] = [:]
    private var timerEnabled = false
    private var timerInterval = 0
    private var timerTickHandler: (@Sendable () -> Void)?
    private var isCancelled = false

    public init() {}

    deinit {
        latencyTimer?.invalidate()
        cancelActiveConnections()
    }

    public func testLatency(
        for server: ProxyServer,
        timeout: TimeInterval = 3.0,
        completion: @escaping @Sendable (Int) -> Void
    ) {
        guard let connection = makeProbeConnection(
            for: server,
            timeout: timeout,
            completion: completion
        ) else {
            DispatchQueue.main.async {
                completion(-1)
            }
            return
        }

        connection.start(queue: .global(qos: .userInitiated))
    }

    public func testLatencies(
        for servers: [ProxyServer],
        maxConcurrent: Int = 16,
        timeout: TimeInterval = 3.0,
        onResult: @escaping @Sendable (UUID, Int) -> Void,
        onComplete: (@Sendable () -> Void)? = nil
    ) {
        var seenIDs = Set<UUID>()
        let uniqueServers = servers.filter { seenIDs.insert($0.id).inserted }
        let limit = max(1, maxConcurrent)

        schedulerQueue.async { [weak self] in
            guard let self else { return }

            let generation: UInt64
            let connectionsToCancel: [NWConnection]

            self.stateLock.lock()
            if self.isCancelled {
                self.stateLock.unlock()
                return
            }
            self.batchGeneration &+= 1
            generation = self.batchGeneration
            connectionsToCancel = Array(self.activeConnections.values)
            self.activeConnections.removeAll()
            self.pendingServers = uniqueServers
            self.batchMaxConcurrent = limit
            self.batchCompletionFlags.removeAll()
            self.stateLock.unlock()

            for connection in connectionsToCancel {
                connection.stateUpdateHandler = nil
                connection.cancel()
            }

            guard !uniqueServers.isEmpty else {
                if let onComplete {
                    DispatchQueue.main.async {
                        onComplete()
                    }
                }
                return
            }

            self.pumpBatch(
                generation: generation,
                timeout: timeout,
                onResult: onResult,
                onComplete: onComplete
            )
        }
    }

    private func pumpBatch(
        generation: UInt64,
        timeout: TimeInterval,
        onResult: @escaping @Sendable (UUID, Int) -> Void,
        onComplete: (@Sendable () -> Void)?
    ) {
        while true {
            let server: ProxyServer?
            var shouldNotifyComplete = false

            stateLock.lock()
            guard !isCancelled,
                  batchGeneration == generation,
                  activeConnections.count < batchMaxConcurrent,
                  !pendingServers.isEmpty else {
                if !isCancelled,
                   batchGeneration == generation,
                   pendingServers.isEmpty,
                   activeConnections.isEmpty,
                   batchCompletionFlags[generation] != true {
                    batchCompletionFlags[generation] = true
                    shouldNotifyComplete = true
                }
                stateLock.unlock()
                if shouldNotifyComplete, let onComplete {
                    DispatchQueue.main.async {
                        onComplete()
                    }
                }
                return
            }
            server = pendingServers.removeFirst()
            stateLock.unlock()

            guard let server else { return }
            let serverID = server.id

            guard let connection = makeProbeConnection(
                for: server,
                timeout: timeout,
                completion: { [weak self] result in
                    guard let strongSelf = self else { return }

                    let shouldDeliver: Bool
                    var didFinishBatch = false
                    strongSelf.stateLock.lock()
                    if !strongSelf.isCancelled && strongSelf.batchGeneration == generation {
                        strongSelf.activeConnections.removeValue(forKey: serverID)
                        shouldDeliver = true
                        if strongSelf.pendingServers.isEmpty,
                           strongSelf.activeConnections.isEmpty,
                           strongSelf.batchCompletionFlags[generation] != true {
                            strongSelf.batchCompletionFlags[generation] = true
                            didFinishBatch = true
                        }
                    } else {
                        shouldDeliver = false
                    }
                    strongSelf.stateLock.unlock()

                    guard shouldDeliver else { return }

                    DispatchQueue.main.async {
                        guard strongSelf.isCurrentGeneration(generation) else { return }
                        onResult(serverID, result)
                        if didFinishBatch, let onComplete {
                            onComplete()
                        }
                    }

                    strongSelf.schedulerQueue.async {
                        strongSelf.pumpBatch(
                            generation: generation,
                            timeout: timeout,
                            onResult: onResult,
                            onComplete: onComplete
                        )
                    }
                }
            ) else {
                DispatchQueue.main.async { [weak self] in
                    guard let self, self.isCurrentGeneration(generation) else { return }
                    onResult(serverID, -1)
                }
                continue
            }

            var registered = false
            stateLock.lock()
            if !isCancelled && batchGeneration == generation {
                activeConnections[serverID] = connection
                registered = true
            }
            stateLock.unlock()

            guard registered else {
                connection.stateUpdateHandler = nil
                connection.cancel()
                return
            }

            connection.start(queue: .global(qos: .userInitiated))
        }
    }

    private func makeProbeConnection(
        for server: ProxyServer,
        timeout: TimeInterval,
        completion: @escaping @Sendable (Int) -> Void
    ) -> NWConnection? {
        guard server.port > 0, let port = NWEndpoint.Port(rawValue: server.port) else {
            return nil
        }

        let host = NWEndpoint.Host(server.host)
        let params = NWParameters.tcp
        // Avoid probing through local utun/gVisor FakeIP handshakes (~1ms false positives) while VPN is active.
        params.prohibitedInterfaceTypes = [.other]

        let connection = NWConnection(host: host, port: port, using: params)
        let start = DispatchTime.now()
        let once = OnceFlag()
        let timeoutItemBox = LockedTimeoutBox()

        let finish: @Sendable (Int) -> Void = { [weak connection] value in
            guard once.claim() else { return }

            timeoutItemBox.cancel()
            connection?.stateUpdateHandler = nil
            connection?.cancel()
            DispatchQueue.main.async {
                completion(value)
            }
        }

        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                let end = DispatchTime.now()
                let elapsedMs = Int((end.uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000)
                finish(elapsedMs)
            case .failed:
                finish(-1)
            default:
                break
            }
        }

        let timeoutItem = DispatchWorkItem {
            finish(-2)
        }
        timeoutItemBox.set(timeoutItem)
        DispatchQueue.global().asyncAfter(deadline: .now() + max(0, timeout), execute: timeoutItem)

        return connection
    }

    private func isCurrentGeneration(_ generation: UInt64) -> Bool {
        stateLock.lock()
        let matches = !isCancelled && batchGeneration == generation
        stateLock.unlock()
        return matches
    }

    public func cancelPendingBatch() {
        let connectionsToCancel: [NWConnection]
        stateLock.lock()
        batchGeneration &+= 1
        connectionsToCancel = Array(activeConnections.values)
        activeConnections.removeAll()
        pendingServers.removeAll()
        batchCompletionFlags.removeAll()
        stateLock.unlock()

        for connection in connectionsToCancel {
            connection.stateUpdateHandler = nil
            connection.cancel()
        }
    }

    private func cancelActiveConnections() {
        stateLock.lock()
        isCancelled = true
        let connectionsToCancel = Array(activeConnections.values)
        activeConnections.removeAll()
        pendingServers.removeAll()
        batchCompletionFlags.removeAll()
        stateLock.unlock()

        for connection in connectionsToCancel {
            connection.stateUpdateHandler = nil
            connection.cancel()
        }
    }

    public func updateTimer(enabled: Bool, interval: Int, onTick: @escaping @Sendable () -> Void) {
        stateLock.lock()
        timerEnabled = enabled
        timerInterval = interval
        timerTickHandler = onTick
        stateLock.unlock()

        DispatchQueue.main.async { [weak self] in
            self?.applyTimerOnMain()
        }
    }

    public func pauseTimer() {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.latencyTimer?.invalidate()
            self.latencyTimer = nil
        }
    }

    public func resumeTimer() {
        DispatchQueue.main.async { [weak self] in
            self?.applyTimerOnMain()
        }
    }

    private func applyTimerOnMain() {
        latencyTimer?.invalidate()
        latencyTimer = nil

        let (enabled, interval, handler) = stateLock.withLock {
            (timerEnabled, timerInterval, timerTickHandler)
        }

        if enabled && interval > 0, let handler {
            RBLogger.config.info("Starting latency timer with interval: \(interval)s")
            latencyTimer = Timer.scheduledTimer(withTimeInterval: TimeInterval(interval), repeats: true) { _ in
                handler()
            }
        } else {
            RBLogger.config.info("Stopping latency timer")
        }
    }
}

private final class LockedTimeoutBox: @unchecked Sendable {
    private let lock = NSLock()
    private var item: DispatchWorkItem?

    func set(_ newItem: DispatchWorkItem) {
        lock.lock()
        item = newItem
        lock.unlock()
    }

    func cancel() {
        lock.lock()
        let pending = item
        item = nil
        lock.unlock()
        pending?.cancel()
    }
}
