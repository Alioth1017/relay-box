import UIKit
@preconcurrency import BackgroundTasks

private final class SendableBox<Value>: @unchecked Sendable {
    let value: Value
    init(_ value: Value) {
        self.value = value
    }
}

class AppDelegate: NSObject, UIApplicationDelegate {
    
    let taskId = "\(Bundle.main.bundleIdentifier ?? "io.github.alioth1017.relaybox.ios").refresh"
    
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey : Any]? = nil) -> Bool {
        // Register Background Task
        BGTaskScheduler.shared.register(forTaskWithIdentifier: taskId, using: nil) { task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            self.handleAppRefresh(task: refreshTask)
        }
        
        return true
    }
    
    func scheduleAppRefresh() {
        let request = BGAppRefreshTaskRequest(identifier: taskId)
        // Fetch no earlier than 15 minutes from now
        request.earliestBeginDate = Date(timeIntervalSinceNow: 15 * 60)
        
        do {
            try BGTaskScheduler.shared.submit(request)
        } catch {
            RBLogger.general.error("Could not schedule app refresh: \(error)")
        }
    }
    
    func handleAppRefresh(task: BGAppRefreshTask) {
        // Schedule the next refresh
        scheduleAppRefresh()
        
        // Create an operation that performs the main part of the background task
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        
        let operation = BlockOperation {
            RBLogger.general.info("[AppDelegate] Background Task Triggered")
            
            // 1. Check if enabled
            if !ConfigManager.shared.enableBackgroundRefresh {
                RBLogger.general.info("[AppDelegate] Background refresh disabled. Skipping.")
                return
            }
            
            // 2. Refresh due subscriptions
            let group = DispatchGroup()
            group.enter()
            RBLogger.general.info("[AppDelegate] Checking due subscriptions in background...")
            ConfigManager.shared.refreshDueSubscriptionsIfNeeded { _ in
                group.leave()
            }
            _ = group.wait(timeout: .now() + 20)
        }
        
        let queueBox = SendableBox(queue)
        let taskBox = SendableBox(task)
        let operationBox = SendableBox(operation)
        let completionFlag = OnceCompletionFlag()
        
        task.expirationHandler = {
            RBLogger.general.warning("[AppDelegate] Background task expired — cancelling promptly")
            queueBox.value.cancelAllOperations()
            operationBox.value.completionBlock = nil
            if completionFlag.claim() {
                taskBox.value.setTaskCompleted(success: false)
            }
        }
        
        operation.completionBlock = {
            let isCancelled = operationBox.value.isCancelled
            operationBox.value.completionBlock = nil
            if completionFlag.claim() {
                taskBox.value.setTaskCompleted(success: !isCancelled)
            }
        }
        
        queue.addOperation(operation)
    }
}

private final class OnceCompletionFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var completed = false

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !completed else { return false }
        completed = true
        return true
    }
}

// MARK: - Notification Names for Mac Menu Actions
extension Notification.Name {
    static let macMenuImportConfig = Notification.Name("macMenuImportConfig")
}
