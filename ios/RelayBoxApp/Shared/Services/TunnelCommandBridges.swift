import Foundation
@preconcurrency import Libbox

// MARK: - STUN Handler Bridge

internal final class STUNTestHandler: NSObject, LibboxSTUNTestHandlerProtocol, @unchecked Sendable {
    private weak var service: TunnelCommandService?

    init(service: TunnelCommandService) {
        self.service = service
        super.init()
    }

    func onError(_ message: String?) {
        service?.handleSTUNError(message ?? "STUN test failed")
    }

    func onProgress(_ progress: LibboxSTUNTestProgress?) {
        guard let progress else { return }
        let snapshot = TunnelSTUNResult(
            externalAddr: progress.externalAddr,
            latencyMs: Int(progress.latencyMs),
            natMapping: progress.natMapping,
            natFiltering: progress.natFiltering,
            natTypeSupported: false
        )
        if !snapshot.externalAddr.isEmpty || snapshot.latencyMs > 0 {
            service?.handleSTUNProgress(snapshot)
        }
    }

    func onResult(_ result: LibboxSTUNTestResult?) {
        guard let result else { return }
        service?.handleSTUNResult(TunnelSTUNResult(
            externalAddr: result.externalAddr,
            latencyMs: Int(result.latencyMs),
            natMapping: result.natMapping,
            natFiltering: result.natFiltering,
            natTypeSupported: result.natTypeSupported
        ))
    }
}

// MARK: - Network Quality Handler Bridge

internal final class NetworkQualityHandler: NSObject, LibboxNetworkQualityTestHandlerProtocol, @unchecked Sendable {
    private weak var service: TunnelCommandService?

    init(service: TunnelCommandService) {
        self.service = service
        super.init()
    }

    func onError(_ message: String?) {
        service?.handleNetworkQualityError(message ?? "Network quality test failed")
    }

    func onProgress(_ progress: LibboxNetworkQualityProgress?) {
        guard let progress else { return }
        service?.handleNetworkQualityProgress(TunnelNetworkQualityResult(
            downloadCapacityBps: progress.downloadCapacity,
            uploadCapacityBps: progress.uploadCapacity,
            downloadRPM: Int(progress.downloadRPM),
            uploadRPM: Int(progress.uploadRPM),
            idleLatencyMs: Int(progress.idleLatencyMs),
            isFinal: false
        ))
    }

    func onResult(_ result: LibboxNetworkQualityResult?) {
        guard let result else { return }
        service?.handleNetworkQualityResult(TunnelNetworkQualityResult(
            downloadCapacityBps: result.downloadCapacity,
            uploadCapacityBps: result.uploadCapacity,
            downloadRPM: Int(result.downloadRPM),
            uploadRPM: Int(result.uploadRPM),
            idleLatencyMs: Int(result.idleLatencyMs),
            isFinal: true
        ))
    }
}

// MARK: - ObjC Protocol Bridge

internal final class ClientHandler: NSObject, LibboxCommandClientHandlerProtocol, @unchecked Sendable {
    private weak var service: TunnelCommandService?
    private let generation: UInt64
    private let connectionsLock = NSLock()
    private var connectionTracker: LibboxConnections?

    init(service: TunnelCommandService, generation: UInt64) {
        self.service = service
        self.generation = generation
        super.init()
    }

    func connected() {
        service?.handleConnected(generation: generation)
    }

    func disconnected(_ message: String?) {
        service?.handleDisconnected(generation: generation, message: message)
    }

    func setDefaultLogLevel(_ level: Int32) {
        // No-op: retain logs emitted by the active sing-box instance.
    }

    func clearLogs() {
        service?.handleClearLogs(generation: generation)
    }

    func writeLogs(_ messageList: (any LibboxLogIteratorProtocol)?) {
        guard let messageList else { return }
        var items: [TunnelLogItem] = []
        let now = Date()
        while messageList.hasNext() {
            guard let entry = messageList.next() else { continue }
            let sanitized = TunnelCommandService.sanitizeLogMessage(entry.message)
            items.append(TunnelLogItem(timestamp: now, level: entry.level, message: sanitized))
        }
        service?.handleLogs(generation: generation, entries: items)
    }

    func writeStatus(_ message: LibboxStatusMessage?) {
        guard let message else { return }
        let snapshot = TunnelStatusSnapshot(
            memoryBytes: message.memory,
            goroutines: Int(message.goroutines),
            connectionsIn: Int(message.connectionsIn),
            connectionsOut: Int(message.connectionsOut),
            trafficAvailable: message.trafficAvailable,
            uplinkSpeed: message.uplink,
            downlinkSpeed: message.downlink,
            uplinkTotal: message.uplinkTotal,
            downlinkTotal: message.downlinkTotal
        )
        service?.handleStatus(generation: generation, snapshot: snapshot)
    }

    func writeGroups(_ message: (any LibboxOutboundGroupIteratorProtocol)?) {
        guard let message else { return }
        var parsedGroups: [TunnelOutboundGroup] = []
        while message.hasNext() {
            guard let group = message.next() else { continue }
            var items: [TunnelOutboundItem] = []
            if let itemIterator = group.getItems() {
                while itemIterator.hasNext() {
                    guard let item = itemIterator.next() else { continue }
                    // urlTestTime from sing-box daemon is Unix seconds.
                    let testDate = item.urlTestTime > 0
                        ? Date(timeIntervalSince1970: TimeInterval(item.urlTestTime))
                        : nil
                    items.append(TunnelOutboundItem(
                        tag: item.tag,
                        type: item.type,
                        urlTestTime: testDate,
                        urlTestDelayMs: Int(item.urlTestDelay)
                    ))
                }
            }
            parsedGroups.append(TunnelOutboundGroup(
                tag: group.tag,
                type: group.type,
                selectable: group.selectable,
                selected: group.selected,
                items: items
            ))
        }
        service?.handleGroups(generation: generation, groups: parsedGroups)
    }

    func writeOutbounds(_ message: (any LibboxOutboundGroupItemIteratorProtocol)?) {
        // Group stream already provides all selector/urltest members and URLTest delays.
    }

    func initializeClashMode(_ modeList: (any LibboxStringIteratorProtocol)?, currentMode: String?) {
        // Clash modes are unused in this native SwiftUI client.
    }

    func updateClashMode(_ newMode: String?) {
        // Clash modes are unused in this native SwiftUI client.
    }

    func write(_ events: LibboxConnectionEvents?) {
        guard let events else { return }
        let items: [TunnelConnectionItem] = connectionsLock.withLock {
            if connectionTracker == nil {
                connectionTracker = LibboxConnections()
            }
            guard let tracker = connectionTracker else { return [] }
            tracker.apply(events)
            tracker.filterState(Int32(LibboxConnectionStateAll))
            tracker.sortByDate()

            guard let iterator = tracker.iterator() else { return [] }
            var result: [TunnelConnectionItem] = []
            result.reserveCapacity(min(TunnelCommandService.maxConnectionsCount, 64))

            while iterator.hasNext() && result.count < TunnelCommandService.maxConnectionsCount {
                guard let conn = iterator.next() else { continue }
                var chain: [String] = []
                if let chainIterator = conn.chain() {
                    while chainIterator.hasNext() {
                        let hop = chainIterator.next()
                        if !hop.isEmpty {
                            chain.append(hop)
                        }
                    }
                }
                // createdAt and closedAt from sing-box daemon are Unix milliseconds.
                let createdAt = Date(timeIntervalSince1970: TimeInterval(conn.createdAt) / 1000.0)
                let closedAt = conn.closedAt > 0
                    ? Date(timeIntervalSince1970: TimeInterval(conn.closedAt) / 1000.0)
                    : nil
                let displayDest = conn.displayDestination()
                result.append(TunnelConnectionItem(
                    id: conn.id_,
                    inbound: conn.inbound,
                    network: conn.network,
                    source: conn.source,
                    destination: conn.destination,
                    domain: conn.domain,
                    displayDestination: displayDest.isEmpty ? (conn.domain.isEmpty ? conn.destination : conn.domain) : displayDest,
                    protocolName: conn.protocol,
                    createdAt: createdAt,
                    closedAt: closedAt,
                    uplink: conn.uplink,
                    downlink: conn.downlink,
                    uplinkTotal: conn.uplinkTotal,
                    downlinkTotal: conn.downlinkTotal,
                    rule: conn.rule,
                    outbound: conn.outbound,
                    outboundType: conn.outboundType,
                    chain: chain
                ))
            }
            return result
        }
        service?.handleConnections(generation: generation, items: items)
    }
}
