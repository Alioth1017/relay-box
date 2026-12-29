import Foundation

public struct RelayBoxRemoteNodeStatus: Codable, Equatable, Sendable {
    public var running: Bool
    public var regionsCount: Int
    public var version: String
    public var certExpires: String
    public var lastCheckedAt: Date

    public init(
        running: Bool = false,
        regionsCount: Int = 0,
        version: String = "",
        certExpires: String = "",
        lastCheckedAt: Date = Date()
    ) {
        self.running = running
        self.regionsCount = regionsCount
        self.version = version
        self.certExpires = certExpires
        self.lastCheckedAt = lastCheckedAt
    }
}

public struct RelayBoxRemoteNode: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var baseURL: URL
    public var pinnedSPKISHA256: String?
    public var portalURL: URL?
    public var linkedSubscriptionId: UUID?
    public var lastStatus: RelayBoxRemoteNodeStatus?
    public var lastSyncedAt: Date?

    public init(
        id: UUID = UUID(),
        name: String,
        baseURL: URL,
        pinnedSPKISHA256: String? = nil,
        portalURL: URL? = nil,
        linkedSubscriptionId: UUID? = nil,
        lastStatus: RelayBoxRemoteNodeStatus? = nil,
        lastSyncedAt: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.baseURL = baseURL
        self.pinnedSPKISHA256 = pinnedSPKISHA256
        self.portalURL = portalURL
        self.linkedSubscriptionId = linkedSubscriptionId
        self.lastStatus = lastStatus
        self.lastSyncedAt = lastSyncedAt
    }
}

public struct RelayBoxCertProbe: Equatable, Sendable {
    public let subject: String
    public let spkiSHA256: String
    public let trustedByWebPKI: Bool

    public init(subject: String, spkiSHA256: String, trustedByWebPKI: Bool) {
        self.subject = subject
        self.spkiSHA256 = spkiSHA256
        self.trustedByWebPKI = trustedByWebPKI
    }
}

public struct RelayBoxDoctorCheck: Codable, Identifiable, Equatable, Sendable {
    public let step: Int
    public let name: String
    public let status: String
    public let detail: String

    public var id: Int { step }

    public init(step: Int, name: String, status: String, detail: String) {
        self.step = step
        self.name = name
        self.status = status
        self.detail = detail
    }
}

public struct RelayBoxDoctorReport: Equatable, Sendable {
    public let passed: Bool
    public let checks: [RelayBoxDoctorCheck]

    public init(passed: Bool, checks: [RelayBoxDoctorCheck]) {
        self.passed = passed
        self.checks = checks
    }
}

public enum RelayBoxRemoteError: Error, LocalizedError, Equatable, Sendable {
    case invalidURL
    case insecureScheme
    case invalidSPKIPin
    case totpRequired
    case sessionExpired
    case redirectBlocked
    case spkiMismatch
    case untrustedCertificate(RelayBoxCertProbe)
    case httpError(statusCode: Int, message: String)
    case invalidResponse(String)
    case missingSubscriptionURL
    case networkFailure(String)

    public var errorDescription: String? {
        switch self {
        case .invalidURL: return "Invalid server URL"
        case .insecureScheme: return "Remote relay-box management requires HTTPS"
        case .invalidSPKIPin: return "Invalid SPKI SHA-256 certificate pin"
        case .totpRequired: return "Two-factor TOTP code is required"
        case .sessionExpired: return "Remote session expired; please sign in again"
        case .redirectBlocked: return "Unexpected HTTP redirect was blocked for security"
        case .spkiMismatch: return "Server certificate SPKI fingerprint does not match the pinned key"
        case .untrustedCertificate(let probe):
            return "Untrusted TLS certificate for \(probe.subject). Confirm the SPKI fingerprint before trusting."
        case .httpError(let code, let message):
            return message.isEmpty ? "HTTP \(code)" : "HTTP \(code): \(message)"
        case .invalidResponse(let detail): return detail
        case .missingSubscriptionURL: return "Remote server did not return a sing-box subscription URL"
        case .networkFailure(let detail): return detail
        }
    }
}

public enum RelayBoxRemoteURLValidator {
    public static func validateHTTPSBaseURL(_ raw: String) throws -> URL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              let host = components.host, !host.isEmpty else {
            throw RelayBoxRemoteError.invalidURL
        }
        guard scheme == "https" else {
            throw RelayBoxRemoteError.insecureScheme
        }
        guard components.user == nil, components.password == nil else {
            throw RelayBoxRemoteError.invalidURL
        }
        var normalized = components
        normalized.query = nil
        normalized.fragment = nil
        while normalized.path.hasSuffix("/") {
            normalized.path.removeLast()
        }
        guard let url = normalized.url else {
            throw RelayBoxRemoteError.invalidURL
        }
        return url
    }
}
