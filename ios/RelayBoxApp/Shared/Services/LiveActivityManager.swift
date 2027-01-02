import Foundation
#if canImport(WidgetKit)
import WidgetKit
#endif
#if canImport(ActivityKit) && !targetEnvironment(macCatalyst)
import ActivityKit
#endif

/// Synchronizes display-only VPN state to WidgetKit, iOS 18 Control Center,
/// and Dynamic Island / Lock Screen Live Activity.
/// Security invariant: only non-sensitive display names & status are published.
public final class LiveActivityManager: @unchecked Sendable {
    public static let shared = LiveActivityManager()

    private let stateLock = NSLock()
    private var lastSyncedState: WidgetVPNState?
    private var lastPublishedActivityState: WidgetVPNState?
    private var lastPublishedActivityAt: Date?

    private init() {}

    public func sync(state: WidgetVPNState, enableLiveActivity: Bool) {
        let now = Date()
        let (structureChanged, shouldPublishTraffic) = stateLock.withLock { () -> (Bool, Bool) in
            let structural = !state.hasSameStructure(as: lastSyncedState)
            let publish = structural || WidgetTrafficFormatter.shouldPublishTrafficUpdate(
                previous: lastPublishedActivityState,
                previousTimestamp: lastPublishedActivityAt,
                current: state,
                now: now,
                minInterval: 3.0,
                minDeltaBytes: 8 * 1024,
                maxQuietInterval: 30.0
            )
            lastSyncedState = state
            if publish {
                lastPublishedActivityState = state
                lastPublishedActivityAt = now
            }
            return (structural, publish)
        }

        if structureChanged || shouldPublishTraffic {
            WidgetStateStore.save(state)
        }

        #if canImport(WidgetKit)
        if structureChanged {
            WidgetCenter.shared.reloadAllTimelines()
            #if os(iOS) && !targetEnvironment(macCatalyst)
            if #available(iOS 18.0, *) {
                ControlCenter.shared.reloadAllControls()
            }
            #endif
        }
        #endif

        #if canImport(ActivityKit) && !targetEnvironment(macCatalyst)
        if structureChanged || shouldPublishTraffic || !enableLiveActivity {
            syncActivity(state: state, enabled: enableLiveActivity)
        }
        #endif
    }

    #if canImport(ActivityKit) && !targetEnvironment(macCatalyst)
    private func syncActivity(state: WidgetVPNState, enabled: Bool) {
        guard enabled, ActivityAuthorizationInfo().areActivitiesEnabled else {
            stateLock.withLock {
                lastPublishedActivityState = nil
                lastPublishedActivityAt = nil
            }
            endAllActivities()
            return
        }

        let contentState = RelayBoxVPNActivityAttributes.ContentState(
            isConnected: state.isConnected,
            statusKey: state.statusKey,
            nodeName: state.nodeName.isEmpty ? "VPN" : state.nodeName,
            modeName: state.modeName,
            warpActive: state.warpActive,
            connectedDate: state.connectedDate,
            uplinkTotal: state.uplinkTotal,
            downlinkTotal: state.downlinkTotal,
            uplinkSpeed: state.uplinkSpeed,
            downlinkSpeed: state.downlinkSpeed
        )

        let shouldBeActive = state.statusKey == "connected" || state.statusKey == "connecting"
        let currentActivities = Activity<RelayBoxVPNActivityAttributes>.activities

        if !shouldBeActive {
            endAllActivities(finalState: contentState)
            return
        }

        let activityContent = ActivityContent(state: contentState, staleDate: nil)
        if let existing = currentActivities.first {
            Task {
                await existing.update(activityContent)
            }
        } else {
            do {
                let attributes = RelayBoxVPNActivityAttributes(appName: "RelayBox")
                _ = try Activity.request(
                    attributes: attributes,
                    content: activityContent,
                    pushType: nil
                )
            } catch {
                RBLogger.vpn.debug("Live Activity request skipped: \(error.localizedDescription)")
            }
        }
    }

    private final class SendableBox<Value>: @unchecked Sendable {
        let value: Value
        init(_ value: Value) { self.value = value }
    }

    public func endAllActivities(finalState: RelayBoxVPNActivityAttributes.ContentState? = nil) {
        let activities = Activity<RelayBoxVPNActivityAttributes>.activities
        guard !activities.isEmpty else { return }
        let finalContent = finalState.map { ActivityContent(state: $0, staleDate: nil) }
        for activity in activities {
            let box = SendableBox(activity)
            Task {
                if let finalContent {
                    await box.value.end(finalContent, dismissalPolicy: .immediate)
                } else {
                    await box.value.end(nil, dismissalPolicy: .immediate)
                }
            }
        }
    }
    #endif
}
