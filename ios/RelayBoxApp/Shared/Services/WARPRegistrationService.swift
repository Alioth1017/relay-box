import Foundation
import CryptoKit

public struct WARPRegistrationResult: Equatable, Sendable {
    public let privateKey: String
    public let peerPublicKey: String
    public let endpointHost: String
    public let endpointPort: UInt16
    public let localAddress: String
    public let reserved: String

    public init(
        privateKey: String,
        peerPublicKey: String,
        endpointHost: String,
        endpointPort: UInt16,
        localAddress: String,
        reserved: String
    ) {
        self.privateKey = privateKey
        self.peerPublicKey = peerPublicKey
        self.endpointHost = endpointHost
        self.endpointPort = endpointPort
        self.localAddress = localAddress
        self.reserved = reserved
    }
}

public enum WARPRegistrationError: LocalizedError, Sendable {
    case invalidEndpoint
    case httpError(statusCode: Int)
    case invalidResponse

    public var errorDescription: String? {
        switch self {
        case .invalidEndpoint:
            return "Invalid WARP registration endpoint."
        case .httpError(let statusCode):
            return "WARP registration failed (HTTP \(statusCode))."
        case .invalidResponse:
            return "Failed to parse WARP registration response."
        }
    }
}

/// Main-App-only opt-in Cloudflare WARP free account registration helper.
/// Security invariant: NEVER log private keys, public keys, client_id, or raw response payloads.
public final class WARPRegistrationService: @unchecked Sendable {
    public static let defaultPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    public static let defaultEndpointHost = "engage.cloudflareclient.com"
    public static let defaultEndpointPort: UInt16 = 2408
    private static let registrationURL = URL(string: "https://api.cloudflareclient.com/v0a2158/reg")

    private let session: URLSession
    private let ownsSession: Bool

    public init(session: URLSession? = nil) {
        self.ownsSession = (session == nil)
        if let session {
            self.session = session
        } else {
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = 15
            config.timeoutIntervalForResource = 20
            config.httpCookieAcceptPolicy = .never
            config.urlCache = nil
            self.session = URLSession(configuration: config)
        }
    }

    deinit {
        if ownsSession {
            session.finishTasksAndInvalidate()
        }
    }

    public func registerFreeAccount() async throws -> WARPRegistrationResult {
        // Prevent eager ARC release from invalidating `session` across the await in Release builds.
        defer { withExtendedLifetime(self) {} }
        guard let url = Self.registrationURL else {
            throw WARPRegistrationError.invalidEndpoint
        }

        let key = Curve25519.KeyAgreement.PrivateKey()
        let privateKeyBase64 = key.rawRepresentation.base64EncodedString()
        let publicKeyBase64 = key.publicKey.rawRepresentation.base64EncodedString()

        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]

        let payload: [String: Any] = [
            "key": publicKeyBase64,
            "install_id": "",
            "fcm_token": "",
            "tos": formatter.string(from: Date()),
            "model": "iPhone",
            "serial_number": "",
            "locale": "en_US"
        ]

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("okhttp/3.12.1", forHTTPHeaderField: "User-Agent")
        request.setValue("a-6.11-2223", forHTTPHeaderField: "CF-Client-Version")
        request.httpBody = try JSONSerialization.data(withJSONObject: payload)

        let (data, response) = try await session.data(for: request)
        let statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(statusCode) else {
            RBLogger.config.warning("WARP registration HTTP error: status=\(statusCode)")
            throw WARPRegistrationError.httpError(statusCode: statusCode)
        }
        guard data.count <= 256 * 1024 else {
            throw WARPRegistrationError.invalidResponse
        }

        do {
            let parsed = try Self.parseRegistrationResponse(data: data, privateKeyBase64: privateKeyBase64)
            guard Data(base64Encoded: parsed.peerPublicKey)?.count == 32 else {
                throw WARPRegistrationError.invalidResponse
            }
            RBLogger.config.info("WARP registration completed successfully")
            return parsed
        } catch {
            RBLogger.config.warning("WARP registration response parsing failed")
            throw error
        }
    }

    public static func parseRegistrationResponse(
        data: Data,
        privateKeyBase64: String
    ) throws -> WARPRegistrationResult {
        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let config = root["config"] as? [String: Any] else {
            throw WARPRegistrationError.invalidResponse
        }

        let trimmedPriv = privateKeyBase64.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedPriv.isEmpty else {
            throw WARPRegistrationError.invalidResponse
        }

        var peerPublicKey = defaultPeerPublicKey
        var endpointHost = defaultEndpointHost
        var endpointPort = defaultEndpointPort

        if let peers = config["peers"] as? [[String: Any]], let firstPeer = peers.first {
            if let pub = firstPeer["public_key"] as? String {
                let cleanPub = pub.trimmingCharacters(in: .whitespacesAndNewlines)
                if !cleanPub.isEmpty {
                    peerPublicKey = cleanPub
                }
            }
            if let endpoint = firstPeer["endpoint"] as? [String: Any],
               let rawHost = endpoint["host"] as? String {
                let split = splitHostPort(rawHost)
                if !split.host.isEmpty {
                    endpointHost = split.host
                }
                if let port = split.port, port > 0 {
                    endpointPort = port
                }
            }
        }

        var localAddresses: [String] = []
        if let iface = config["interface"] as? [String: Any],
           let addresses = iface["addresses"] as? [String: Any] {
            if let v4 = addresses["v4"] as? String {
                let trimmed = v4.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    localAddresses.append(trimmed.contains("/") ? trimmed : "\(trimmed)/32")
                }
            }
            if let v6 = addresses["v6"] as? String {
                let trimmed = v6.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    localAddresses.append(trimmed.contains("/") ? trimmed : "\(trimmed)/128")
                }
            }
        }

        guard !localAddresses.isEmpty else {
            throw WARPRegistrationError.invalidResponse
        }

        var reserved = ""
        if let rawClientID = config["client_id"] as? String,
           let decoded = Data(base64Encoded: rawClientID.trimmingCharacters(in: .whitespacesAndNewlines)),
           decoded.count >= 3 {
            let bytes = Array(decoded.prefix(3))
            reserved = bytes.map(String.init).joined(separator: ",")
        }

        return WARPRegistrationResult(
            privateKey: trimmedPriv,
            peerPublicKey: peerPublicKey,
            endpointHost: endpointHost,
            endpointPort: endpointPort,
            localAddress: localAddresses.joined(separator: ", "),
            reserved: reserved
        )
    }

    private static func splitHostPort(_ raw: String) -> (host: String, port: UInt16?) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return ("", nil) }

        if trimmed.hasPrefix("["),
           let closeBracket = trimmed.firstIndex(of: "]") {
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeBracket])
            let after = trimmed[trimmed.index(after: closeBracket)...]
            if after.hasPrefix(":"), let port = UInt16(after.dropFirst()) {
                return (host, port)
            }
            return (host, nil)
        }

        if let colon = trimmed.lastIndex(of: ":"),
           trimmed.firstIndex(of: ":") == colon,
           let port = UInt16(trimmed[trimmed.index(after: colon)...]) {
            let host = String(trimmed[..<colon])
            return (host, port)
        }

        return (trimmed, nil)
    }
}
