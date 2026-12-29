import Foundation

public enum ConnectionMonitor {
    private final class LockedByteFormatter: @unchecked Sendable {
        private let lock = NSLock()
        private let formatter: ByteCountFormatter = {
            let formatter = ByteCountFormatter()
            formatter.allowedUnits = [.useKB, .useMB, .useGB]
            formatter.countStyle = .file
            return formatter
        }()

        func string(fromByteCount bytes: Int64) -> String {
            lock.withLock {
                formatter.string(fromByteCount: bytes)
            }
        }
    }

    private static let byteFormatter = LockedByteFormatter()

    public static func formatBytes(_ bytes: Double) -> String {
        let safeBytes: Double
        if bytes.isFinite && bytes > 0 {
            safeBytes = min(bytes, Double(Int64.max))
        } else {
            safeBytes = 0
        }
        return byteFormatter.string(fromByteCount: Int64(safeBytes))
    }
}
