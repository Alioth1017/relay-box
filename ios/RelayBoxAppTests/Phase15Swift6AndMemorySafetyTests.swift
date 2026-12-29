#if canImport(Testing)
import Foundation
import Testing
@testable import RelayBoxApp

struct Phase15Swift6AndMemorySafetyTests {
    private final class WeakBox<T: AnyObject> {
        weak var value: T?

        init(_ value: T) {
            self.value = value
        }
    }

    private func requireSendable<T: Sendable>(_: T.Type) {}

    @Test func subscriptionServiceDeallocatesWithoutURLSessionRetainCycle() {
        let weakService: WeakBox<SubscriptionService> = autoreleasepool {
            let service = SubscriptionService()
            return WeakBox(service)
        }
        #expect(weakService.value == nil)
    }

    @Test func warpAndExitIPServicesDeallocateCleanly() async {
        let weakWARP: WeakBox<WARPRegistrationService> = autoreleasepool {
            let service = WARPRegistrationService()
            return WeakBox(service)
        }
        #expect(weakWARP.value == nil)

        let exitIPDeallocated = await MainActor.run {
            weak var weakExit: ExitIPCheckService?
            autoreleasepool {
                let service = ExitIPCheckService()
                weakExit = service
                withExtendedLifetime(service) {}
            }
            return weakExit == nil
        }
        #expect(exitIPDeallocated)
    }

    @Test func allCoreServicesAndSingletonsConformToSendable() {
        requireSendable(ConfigManager.self)
        requireSendable(VPNManager.self)
        requireSendable(RuntimeCoordinator.self)
        requireSendable(TunnelCommandService.self)
        requireSendable(SubscriptionService.self)
        requireSendable(LatencyService.self)
        requireSendable(WARPRegistrationService.self)
        requireSendable(LiveActivityManager.self)
        requireSendable(ThemeManager.self)
        requireSendable(LanguageManager.self)
    }
}
#endif
