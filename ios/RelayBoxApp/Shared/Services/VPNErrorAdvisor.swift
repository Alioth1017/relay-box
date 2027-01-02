import Foundation

public enum VPNErrorRecoveryAction: Equatable, Sendable {
    case testAndSwitchNode
    case refreshSubscriptions
    case openLogs
    case addProfile
}

public struct VPNErrorAdvice: Equatable, Sendable {
    public enum HintKind: Equatable, Sendable {
        case unreachableNode
        case subscriptionIssue
        case coreConfigIssue
        case noServers
    }

    public let hintKind: HintKind
    public let primaryAction: VPNErrorRecoveryAction
    public let secondaryAction: VPNErrorRecoveryAction?

    public init(
        hintKind: HintKind,
        primaryAction: VPNErrorRecoveryAction,
        secondaryAction: VPNErrorRecoveryAction? = nil
    ) {
        self.hintKind = hintKind
        self.primaryAction = primaryAction
        self.secondaryAction = secondaryAction
    }
}

/// Pure classifier mapping raw VPN error messages to actionable recovery actions.
public enum VPNErrorAdvisor {
    public static func advise(
        errorMessage: String,
        serverCount: Int,
        subscriptionCount: Int
    ) -> VPNErrorAdvice {
        if serverCount <= 0 {
            return VPNErrorAdvice(
                hintKind: .noServers,
                primaryAction: .addProfile,
                secondaryAction: subscriptionCount > 0 ? .refreshSubscriptions : nil
            )
        }

        var msg = errorMessage.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        for prefix in ["tunnel stopped unexpectedly:", "tunnel stopped unexpectedly."] {
            if msg.hasPrefix(prefix) {
                msg = String(msg.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        let subscriptionMarkers = ["subscription", "expired", "quota", "empty response", "no valid proxy"]
        if subscriptionCount > 0, subscriptionMarkers.contains(where: { msg.contains($0) }) {
            return VPNErrorAdvice(
                hintKind: .subscriptionIssue,
                primaryAction: .refreshSubscriptions,
                secondaryAction: .openLogs
            )
        }

        let unreachableMarkers = [
            "timeout",
            "timed out",
            "handshake",
            "tls",
            "eof",
            "refused",
            "unreachable",
            "reset by peer",
            "network"
        ]
        if unreachableMarkers.contains(where: { msg.contains($0) }) {
            return VPNErrorAdvice(
                hintKind: .unreachableNode,
                primaryAction: serverCount >= 2 ? .testAndSwitchNode : .openLogs,
                secondaryAction: serverCount >= 2 ? .openLogs : (subscriptionCount > 0 ? .refreshSubscriptions : nil)
            )
        }

        return VPNErrorAdvice(
            hintKind: .coreConfigIssue,
            primaryAction: .openLogs,
            secondaryAction: serverCount >= 2 ? .testAndSwitchNode : nil
        )
    }
}
