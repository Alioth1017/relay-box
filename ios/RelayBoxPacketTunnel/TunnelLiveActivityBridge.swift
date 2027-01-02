import Foundation
@preconcurrency import Libbox
#if canImport(ActivityKit) && !targetEnvironment(macCatalyst)
import ActivityKit
#endif

/// Lightweight status-only Libbox command client inside RelayBoxPacketTunnel.
/// Keeps Lock Screen / Dynamic Island traffic counters fresh when the main app
/// is suspended or the device is asleep, without subscribing to logs, groups, or connections.
final class TunnelLiveActivityBridge: @unchecked Sendable {
    #if canImport(ActivityKit) && !targetEnvironment(macCatalyst)
    private static let statusIntervalNanos: Int64 = 5 * Int64(NSEC_PER_SEC)
    private static let minPublishInterval: TimeInterval = 5.0
    private static let minPublishDeltaBytes: Int64 = 16 * 1024
    private static let maxQuietInterval: TimeInterval = 30.0
    private static let maxConnectRetries = 3
    private static let retryDelay: TimeInterval = 1.0

    private final class SendableBox<Value>: @unchecked Sendable {
        let value: Value
        init(_ value: Value) { self.value = value }
    }

    private struct TrafficSnapshot: Sendable {
        let uplinkTotal: Int64
        let downlinkTotal: Int64
        let uplinkSpeed: Int64
        let downlinkSpeed: Int64
    }

    private let queue = DispatchQueue(
        label: "io.github.alioth1017.relaybox.ios.packettunnel.liveactivity",
        qos: .utility
    )
    private let stateLock = NSLock()
    private var client: LibboxCommandClient?
    private var handler: StatusOnlyHandler?
    private var activeGeneration: UInt64 = 0
    private var isRunning = false
    private var isPaused = false
    private var unexpectedDisconnectCount = 0
    private var lastPublishedState: WidgetVPNState?
    private var lastPublishedAt: Date?
    private var latestTraffic: TrafficSnapshot?

    func start() {
        let generation = stateLock.withLock { () -> UInt64 in
            isRunning = true
            isPaused = false
            unexpectedDisconnectCount = 0
            activeGeneration &+= 1
            return activeGeneration
        }
        queue.async { [weak self] in
            self?.teardownClientLocked()
            self?.connectAttemptLocked(generation: generation, attempt: 0)
        }
    }

    func pauseAndFlush() {
        let generation = stateLock.withLock { () -> UInt64 in
            isPaused = true
            activeGeneration &+= 1
            return activeGeneration
        }
        queue.async { [weak self] in
            guard let self else { return }
            self.teardownClientLocked()
            self.flushLatestTrafficLocked(force: true)
            _ = generation
        }
    }

    func resume() {
        let generation = stateLock.withLock { () -> UInt64? in
            guard isRunning else { return nil }
            isPaused = false
            unexpectedDisconnectCount = 0
            activeGeneration &+= 1
            return activeGeneration
        }
        guard let generation else { return }
        queue.async { [weak self] in
            self?.teardownClientLocked()
            self?.connectAttemptLocked(generation: generation, attempt: 0)
        }
    }

    func stopAndEndLiveActivity() {
        stateLock.withLock {
            isRunning = false
            isPaused = false
            activeGeneration &+= 1
        }
        let finalState = queue.sync { () -> WidgetVPNState in
            self.teardownClientLocked()
            let finalTraffic = self.latestTraffic
            let stored = WidgetStateStore.load()
            let state = WidgetVPNState(
                isConnected: false,
                statusKey: "disconnected",
                nodeName: stored.nodeName,
                modeName: stored.modeName,
                warpActive: stored.warpActive,
                connectedDate: nil,
                updatedAt: Date(),
                uplinkTotal: finalTraffic?.uplinkTotal ?? stored.uplinkTotal,
                downlinkTotal: finalTraffic?.downlinkTotal ?? stored.downlinkTotal,
                uplinkSpeed: 0,
                downlinkSpeed: 0
            )
            WidgetStateStore.save(state)
            self.lastPublishedState = state
            self.lastPublishedAt = state.updatedAt
            self.latestTraffic = nil
            return state
        }
        endActivities(finalState: finalState)
    }

    private func isActiveGeneration(_ generation: UInt64) -> Bool {
        stateLock.withLock {
            isRunning && !isPaused && activeGeneration == generation
        }
    }

    private func connectAttemptLocked(generation: UInt64, attempt: Int) {
        guard isActiveGeneration(generation) else { return }

        let options = LibboxCommandClientOptions()
        options.statusInterval = Self.statusIntervalNanos
        options.addCommand(LibboxCommandStatus)

        let newHandler = StatusOnlyHandler(bridge: self, generation: generation)
        guard let newClient = LibboxNewCommandClient(newHandler, options) else {
            return
        }

        handler = newHandler
        client = newClient

        do {
            try newClient.connect()
        } catch {
            teardownClientLocked()
            guard attempt < Self.maxConnectRetries, isActiveGeneration(generation) else { return }
            queue.asyncAfter(deadline: .now() + Self.retryDelay) { [weak self] in
                self?.connectAttemptLocked(generation: generation, attempt: attempt + 1)
            }
        }
    }

    private func teardownClientLocked() {
        if let existing = client {
            try? existing.disconnect()
        }
        client = nil
        handler = nil
    }

    fileprivate func handleStatus(generation: UInt64, message: LibboxStatusMessage) {
        guard message.trafficAvailable, isActiveGeneration(generation) else { return }
        let snapshot = TrafficSnapshot(
            uplinkTotal: max(0, message.uplinkTotal),
            downlinkTotal: max(0, message.downlinkTotal),
            uplinkSpeed: max(0, message.uplink),
            downlinkSpeed: max(0, message.downlink)
        )
        queue.async { [weak self] in
            guard let self, self.isActiveGeneration(generation) else { return }
            self.latestTraffic = snapshot
            self.flushLatestTrafficLocked(force: false)
        }
    }

    fileprivate func handleDisconnected(generation: UInt64) {
        queue.async { [weak self] in
            guard let self, self.isActiveGeneration(generation) else { return }
            self.teardownClientLocked()
            let backoffDelays: [TimeInterval] = [1.0, 2.0, 4.0]
            let attempt = self.stateLock.withLock { () -> Int? in
                guard self.isRunning && !self.isPaused && self.activeGeneration == generation else { return nil }
                let idx = self.unexpectedDisconnectCount
                self.unexpectedDisconnectCount += 1
                return idx
            }
            guard let attempt, attempt < backoffDelays.count else { return }
            self.queue.asyncAfter(deadline: .now() + backoffDelays[attempt]) { [weak self] in
                guard let self, self.isActiveGeneration(generation) else { return }
                self.connectAttemptLocked(generation: generation, attempt: attempt)
            }
        }
    }

    private func flushLatestTrafficLocked(force: Bool) {
        guard let traffic = latestTraffic else { return }
        let activities = Activity<RelayBoxVPNActivityAttributes>.activities
        let stored = WidgetStateStore.load()
        guard stored.isConnected || stored.statusKey == "connected" else { return }

        let now = Date()
        let candidate = WidgetVPNState(
            isConnected: true,
            statusKey: "connected",
            nodeName: stored.nodeName,
            modeName: stored.modeName,
            warpActive: stored.warpActive,
            connectedDate: stored.connectedDate,
            updatedAt: now,
            uplinkTotal: traffic.uplinkTotal,
            downlinkTotal: traffic.downlinkTotal,
            uplinkSpeed: traffic.uplinkSpeed,
            downlinkSpeed: traffic.downlinkSpeed
        )

        let baseline = lastPublishedState ?? stored
        let shouldPublish = force
            ? (baseline.uplinkTotal != candidate.uplinkTotal || baseline.downlinkTotal != candidate.downlinkTotal)
            : WidgetTrafficFormatter.shouldPublishTrafficUpdate(
                previous: lastPublishedState,
                previousTimestamp: lastPublishedAt,
                current: candidate,
                now: now,
                minInterval: Self.minPublishInterval,
                minDeltaBytes: Self.minPublishDeltaBytes,
                maxQuietInterval: Self.maxQuietInterval
            )

        guard shouldPublish else { return }
        WidgetStateStore.save(candidate)
        lastPublishedState = candidate
        lastPublishedAt = now

        guard !activities.isEmpty else { return }
        let contentState = RelayBoxVPNActivityAttributes.ContentState(
            isConnected: candidate.isConnected,
            statusKey: candidate.statusKey,
            nodeName: candidate.nodeName.isEmpty ? "VPN" : candidate.nodeName,
            modeName: candidate.modeName,
            warpActive: candidate.warpActive,
            connectedDate: candidate.connectedDate,
            uplinkTotal: candidate.uplinkTotal,
            downlinkTotal: candidate.downlinkTotal,
            uplinkSpeed: candidate.uplinkSpeed,
            downlinkSpeed: candidate.downlinkSpeed
        )
        let content = ActivityContent(state: contentState, staleDate: nil)
        for activity in activities {
            let box = SendableBox(activity)
            Task {
                await box.value.update(content)
            }
        }
    }

    private func endActivities(finalState: WidgetVPNState) {
        let activities = Activity<RelayBoxVPNActivityAttributes>.activities
        guard !activities.isEmpty else { return }
        let contentState = RelayBoxVPNActivityAttributes.ContentState(
            isConnected: false,
            statusKey: "disconnected",
            nodeName: finalState.nodeName.isEmpty ? "VPN" : finalState.nodeName,
            modeName: finalState.modeName,
            warpActive: finalState.warpActive,
            connectedDate: nil,
            uplinkTotal: finalState.uplinkTotal,
            downlinkTotal: finalState.downlinkTotal,
            uplinkSpeed: 0,
            downlinkSpeed: 0
        )
        let content = ActivityContent(state: contentState, staleDate: nil)
        for activity in activities {
            let box = SendableBox(activity)
            Task {
                await box.value.end(content, dismissalPolicy: .immediate)
            }
        }
    }

    private final class StatusOnlyHandler: NSObject, LibboxCommandClientHandlerProtocol, @unchecked Sendable {
        private weak var bridge: TunnelLiveActivityBridge?
        private let generation: UInt64

        init(bridge: TunnelLiveActivityBridge, generation: UInt64) {
            self.bridge = bridge
            self.generation = generation
            super.init()
        }

        func connected() {
            bridge?.stateLock.withLock {
                bridge?.unexpectedDisconnectCount = 0
            }
        }

        func disconnected(_ message: String?) {
            bridge?.handleDisconnected(generation: generation)
        }

        func setDefaultLogLevel(_ level: Int32) {}
        func clearLogs() {}
        func writeLogs(_ messageList: (any LibboxLogIteratorProtocol)?) {}

        func writeStatus(_ message: LibboxStatusMessage?) {
            guard let message else { return }
            bridge?.handleStatus(generation: generation, message: message)
        }

        func writeGroups(_ message: (any LibboxOutboundGroupIteratorProtocol)?) {}
        func writeOutbounds(_ message: (any LibboxOutboundGroupItemIteratorProtocol)?) {}
        func initializeClashMode(_ modeList: (any LibboxStringIteratorProtocol)?, currentMode: String?) {}
        func updateClashMode(_ newMode: String?) {}
        func write(_ events: LibboxConnectionEvents?) {}
    }
    #else
    func start() {}
    func pauseAndFlush() {}
    func resume() {}
    func stopAndEndLiveActivity() {
        let stored = WidgetStateStore.load()
        let finalState = WidgetVPNState(
            isConnected: false,
            statusKey: "disconnected",
            nodeName: stored.nodeName,
            modeName: stored.modeName,
            warpActive: stored.warpActive,
            connectedDate: nil,
            updatedAt: Date(),
            uplinkTotal: stored.uplinkTotal,
            downlinkTotal: stored.downlinkTotal,
            uplinkSpeed: 0,
            downlinkSpeed: 0
        )
        WidgetStateStore.save(finalState)
    }
    #endif
}
