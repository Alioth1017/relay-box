import Foundation
import Security

private enum TLSValidationMode: Sendable {
    case webPKI
    case pinnedSPKI(String)
    case probeOnly
}

private final class RelayBoxRemoteSessionDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let mode: TLSValidationMode
    private let lock = NSLock()
    private var capturedProbe: RelayBoxCertProbe?

    init(mode: TLSValidationMode) {
        self.mode = mode
    }

    var latestProbe: RelayBoxCertProbe? {
        lock.withLock { capturedProbe }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        // Security invariant: never follow redirects with session cookies or CSRF tokens.
        completionHandler(nil)
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        let leafCert: SecCertificate? = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first

        switch mode {
        case .probeOnly:
            guard let leafCert,
                  let spki = try? RelayBoxASN1SPKI.extractSPKISHA256(from: leafCert) else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            var trustError: CFError?
            let trusted = SecTrustEvaluateWithError(trust, &trustError)
            let subject = RelayBoxASN1SPKI.subjectSummary(from: leafCert)
            lock.withLock {
                capturedProbe = RelayBoxCertProbe(subject: subject, spkiSHA256: spki, trustedByWebPKI: trusted)
            }
            // Probe carries zero credentials; complete handshake solely to read leaf metadata.
            completionHandler(.useCredential, URLCredential(trust: trust))

        case .pinnedSPKI(let expectedHex):
            guard let leafCert,
                  let actualHex = try? RelayBoxASN1SPKI.extractSPKISHA256(from: leafCert),
                  RelayBoxASN1SPKI.constantTimeEquals(expectedHex, actualHex) else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            completionHandler(.useCredential, URLCredential(trust: trust))

        case .webPKI:
            var trustError: CFError?
            if SecTrustEvaluateWithError(trust, &trustError) {
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                if let leafCert,
                   let spki = try? RelayBoxASN1SPKI.extractSPKISHA256(from: leafCert) {
                    let subject = RelayBoxASN1SPKI.subjectSummary(from: leafCert)
                    lock.withLock {
                        capturedProbe = RelayBoxCertProbe(subject: subject, spkiSHA256: spki, trustedByWebPKI: false)
                    }
                }
                completionHandler(.cancelAuthenticationChallenge, nil)
            }
        }
    }
}

/// Main-App-only actor managing isolated in-memory sessions with remote `relay-box` servers.
/// Security invariants:
/// - Ephemeral `URLSession` (zero persistent cookies, zero disk cache).
/// - Redirects disabled.
/// - Strict WebPKI by default, or constant-time ASN.1 DER SPKI SHA-256 leaf pin when explicitly confirmed.
/// - Zero credentials/tokens logged or persisted outside Keychain.
public actor RelayBoxRemoteClient {
    public static let shared = RelayBoxRemoteClient()

    private struct SessionState: Sendable {
        let cookie: String
        let csrfToken: String
    }

    private var sessions: [UUID: SessionState] = [:]
    private let protocolClasses: [AnyClass]?

    public init(protocolClasses: [AnyClass]? = nil) {
        self.protocolClasses = protocolClasses
    }

    public func isUnlocked(nodeID: UUID) -> Bool {
        sessions[nodeID] != nil
    }

    public func lock(nodeID: UUID) {
        sessions.removeValue(forKey: nodeID)
    }

    public func lockAll() {
        sessions.removeAll()
    }

    public func probeCertificate(baseURL: URL) async throws -> RelayBoxCertProbe {
        let validatedURL = try RelayBoxRemoteURLValidator.validateHTTPSBaseURL(baseURL.absoluteString)
        let probeURL = validatedURL.appendingPathComponent("api/me")
        let delegate = RelayBoxRemoteSessionDelegate(mode: .probeOnly)
        let session = makeSession(delegate: delegate)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: probeURL)
        request.httpMethod = "GET"
        do {
            _ = try await session.data(for: request)
        } catch {
            if let probe = delegate.latestProbe {
                return probe
            }
            throw RelayBoxRemoteError.networkFailure(error.localizedDescription)
        }
        guard let probe = delegate.latestProbe else {
            throw RelayBoxRemoteError.invalidResponse(RelayBoxSPKIError.missingCertificate.localizedDescription)
        }
        return probe
    }

    public func login(
        node: RelayBoxRemoteNode,
        password: String,
        totpCode: String? = nil
    ) async throws -> RelayBoxRemoteNodeStatus {
        let baseURL = try RelayBoxRemoteURLValidator.validateHTTPSBaseURL(node.baseURL.absoluteString)
        let loginURL = baseURL.appendingPathComponent("api/login")
        let payload: [String: String] = [
            "password": password,
            "totp_code": (totpCode ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        ]
        let body = try JSONSerialization.data(withJSONObject: payload, options: [])

        let (data, httpResp) = try await performRequest(
            url: loginURL,
            method: "POST",
            pin: node.pinnedSPKISHA256,
            sessionState: nil,
            body: body
        )

        let json = (try? JSONSerialization.jsonObject(with: data, options: [])) as? [String: Any] ?? [:]

        if !(200..<300).contains(httpResp.statusCode) {
            let errMsg = (json["error"] as? String) ?? ""
            throw RelayBoxRemoteError.httpError(statusCode: httpResp.statusCode, message: errMsg)
        }
        if (json["totp_required"] as? Bool) == true {
            throw RelayBoxRemoteError.totpRequired
        }
        guard (json["authenticated"] as? Bool) == true else {
            throw RelayBoxRemoteError.httpError(statusCode: httpResp.statusCode, message: "Authentication rejected")
        }
        guard let sessionCookie = Self.extractSessionCookie(from: httpResp) else {
            throw RelayBoxRemoteError.invalidResponse("Missing relay_session cookie")
        }
        guard let csrf = json["csrf_token"] as? String, !csrf.isEmpty else {
            throw RelayBoxRemoteError.invalidResponse("Missing csrf_token in login response")
        }

        sessions[node.id] = SessionState(cookie: sessionCookie, csrfToken: csrf)
        RBLogger.config.info("Remote node authenticated: host=\(AppGroupStorage.redactedHost(for: baseURL))")

        do {
            return try await refreshStatus(node: node)
        } catch {
            return RelayBoxRemoteNodeStatus(running: true, lastCheckedAt: Date())
        }
    }

    public func refreshStatus(node: RelayBoxRemoteNode) async throws -> RelayBoxRemoteNodeStatus {
        guard let sess = sessions[node.id] else {
            throw RelayBoxRemoteError.sessionExpired
        }
        let baseURL = try RelayBoxRemoteURLValidator.validateHTTPSBaseURL(node.baseURL.absoluteString)
        let (statusData, statusResp) = try await performRequest(
            url: baseURL.appendingPathComponent("api/status"),
            method: "GET",
            pin: node.pinnedSPKISHA256,
            sessionState: sess,
            body: nil
        )
        if statusResp.statusCode == 401 {
            sessions.removeValue(forKey: node.id)
            throw RelayBoxRemoteError.sessionExpired
        }
        guard (200..<300).contains(statusResp.statusCode) else {
            throw RelayBoxRemoteError.httpError(statusCode: statusResp.statusCode, message: "Failed to read status")
        }
        guard let statusJSON = (try? JSONSerialization.jsonObject(with: statusData, options: [])) as? [String: Any] else {
            throw RelayBoxRemoteError.invalidResponse("Invalid /api/status JSON")
        }

        let pid = (statusJSON["sing_box_pid"] as? NSNumber)?.intValue ?? 0
        let regionsCount = (statusJSON["enabled_region_count"] as? NSNumber)?.intValue
            ?? (statusJSON["region_count"] as? NSNumber)?.intValue
            ?? 0
        let certDict = statusJSON["cert"] as? [String: Any]
        let certExpires = (certDict?["not_after"] as? String) ?? ""

        var version = ""
        if let (verData, verResp) = try? await performRequest(
            url: baseURL.appendingPathComponent("api/version"),
            method: "GET",
            pin: node.pinnedSPKISHA256,
            sessionState: sess,
            body: nil
        ), (200..<300).contains(verResp.statusCode),
           let verJSON = (try? JSONSerialization.jsonObject(with: verData, options: [])) as? [String: Any] {
            version = (verJSON["current_version"] as? String) ?? ""
        }

        return RelayBoxRemoteNodeStatus(
            running: pid > 0,
            regionsCount: regionsCount,
            version: version,
            certExpires: certExpires,
            lastCheckedAt: Date()
        )
    }

    public func triggerSync(node: RelayBoxRemoteNode) async throws {
        guard let sess = sessions[node.id] else {
            throw RelayBoxRemoteError.sessionExpired
        }
        let baseURL = try RelayBoxRemoteURLValidator.validateHTTPSBaseURL(node.baseURL.absoluteString)
        let body = try JSONSerialization.data(withJSONObject: ["force_reload": false], options: [])
        let (_, resp) = try await performRequest(
            url: baseURL.appendingPathComponent("api/sync"),
            method: "POST",
            pin: node.pinnedSPKISHA256,
            sessionState: sess,
            body: body
        )
        if resp.statusCode == 401 {
            sessions.removeValue(forKey: node.id)
            throw RelayBoxRemoteError.sessionExpired
        }
        guard (200..<300).contains(resp.statusCode) else {
            throw RelayBoxRemoteError.httpError(statusCode: resp.statusCode, message: "Sync failed")
        }
    }

    public func runDoctor(node: RelayBoxRemoteNode) async throws -> RelayBoxDoctorReport {
        guard let sess = sessions[node.id] else {
            throw RelayBoxRemoteError.sessionExpired
        }
        let baseURL = try RelayBoxRemoteURLValidator.validateHTTPSBaseURL(node.baseURL.absoluteString)
        let body = Data("{}".utf8)
        let (data, resp) = try await performRequest(
            url: baseURL.appendingPathComponent("api/doctor"),
            method: "POST",
            pin: node.pinnedSPKISHA256,
            sessionState: sess,
            body: body
        )
        if resp.statusCode == 401 {
            sessions.removeValue(forKey: node.id)
            throw RelayBoxRemoteError.sessionExpired
        }
        guard (200..<300).contains(resp.statusCode) else {
            throw RelayBoxRemoteError.httpError(statusCode: resp.statusCode, message: "Doctor check failed")
        }
        guard let json = (try? JSONSerialization.jsonObject(with: data, options: [])) as? [String: Any] else {
            throw RelayBoxRemoteError.invalidResponse("Invalid /api/doctor JSON")
        }
        let rawChecks = (json["checks"] as? [[String: Any]]) ?? []
        let checks = rawChecks.enumerated().map { idx, item in
            RelayBoxDoctorCheck(
                step: (item["step"] as? NSNumber)?.intValue ?? (idx + 1),
                name: (item["name"] as? String) ?? "Check \(idx + 1)",
                status: (item["status"] as? String) ?? "unknown",
                detail: (item["detail"] as? String) ?? ""
            )
        }
        let passed = (json["passed"] as? Bool) ?? checks.allSatisfy { $0.status != "fail" }
        return RelayBoxDoctorReport(passed: passed, checks: checks)
    }

    public func fetchExportBundle(node: RelayBoxRemoteNode) async throws -> (singBoxSubURL: URL, portalURL: URL?) {
        guard let sess = sessions[node.id] else {
            throw RelayBoxRemoteError.sessionExpired
        }
        let baseURL = try RelayBoxRemoteURLValidator.validateHTTPSBaseURL(node.baseURL.absoluteString)
        let (data, resp) = try await performRequest(
            url: baseURL.appendingPathComponent("api/export"),
            method: "GET",
            pin: node.pinnedSPKISHA256,
            sessionState: sess,
            body: nil
        )
        if resp.statusCode == 401 {
            sessions.removeValue(forKey: node.id)
            throw RelayBoxRemoteError.sessionExpired
        }
        guard (200..<300).contains(resp.statusCode) else {
            throw RelayBoxRemoteError.httpError(statusCode: resp.statusCode, message: "Export failed")
        }
        guard let json = (try? JSONSerialization.jsonObject(with: data, options: [])) as? [String: Any] else {
            throw RelayBoxRemoteError.invalidResponse("Invalid /api/export JSON")
        }
        let publicURLs = json["public_sub_urls"] as? [String: Any]
        let rawSubURL = (publicURLs?["singbox"] as? String) ?? (json["public_sub_url"] as? String) ?? ""
        guard let subURL = SubscriptionService.parseSafeHTTPURL(rawSubURL) else {
            throw RelayBoxRemoteError.missingSubscriptionURL
        }
        var portalURL: URL?
        if let subs = json["subscriptions"] as? [[String: Any]],
           let first = subs.first(where: { ($0["is_default"] as? Bool) == true }) ?? subs.first,
           let rawPortal = first["portal_url"] as? String {
            portalURL = SubscriptionService.parseSafeHTTPURL(rawPortal)
        }
        return (subURL, portalURL)
    }

    // MARK: - Internal Networking

    private func makeSession(delegate: RelayBoxRemoteSessionDelegate) -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 25
        if let protocolClasses {
            config.protocolClasses = protocolClasses
        }
        return URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    private func performRequest(
        url: URL,
        method: String,
        pin: String?,
        sessionState: SessionState?,
        body: Data?
    ) async throws -> (Data, HTTPURLResponse) {
        let tlsMode: TLSValidationMode
        if let trimmedPin = pin?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmedPin.isEmpty {
            guard RelayBoxASN1SPKI.isValidSPKIHex(trimmedPin) else {
                throw RelayBoxRemoteError.invalidSPKIPin
            }
            tlsMode = .pinnedSPKI(trimmedPin.lowercased())
        } else {
            tlsMode = .webPKI
        }

        let delegate = RelayBoxRemoteSessionDelegate(mode: tlsMode)
        let session = makeSession(delegate: delegate)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if let sessionState {
            request.setValue("relay_session=\(sessionState.cookie)", forHTTPHeaderField: "Cookie")
            if method != "GET" {
                request.setValue(sessionState.csrfToken, forHTTPHeaderField: "X-CSRF-Token")
            }
        }

        do {
            let (data, response) = try await session.data(for: request)
            guard let httpResp = response as? HTTPURLResponse else {
                throw RelayBoxRemoteError.invalidResponse("Non-HTTP response received")
            }
            if (300..<400).contains(httpResp.statusCode) {
                throw RelayBoxRemoteError.redirectBlocked
            }
            return (data, httpResp)
        } catch let remoteErr as RelayBoxRemoteError {
            throw remoteErr
        } catch {
            if case .pinnedSPKI = tlsMode, (error as NSError).domain == NSURLErrorDomain,
               (error as NSError).code == NSURLErrorCancelled || (error as NSError).code == NSURLErrorServerCertificateUntrusted {
                throw RelayBoxRemoteError.spkiMismatch
            }
            if let probe = delegate.latestProbe {
                throw RelayBoxRemoteError.untrustedCertificate(probe)
            }
            throw RelayBoxRemoteError.networkFailure(error.localizedDescription)
        }
    }

    public static func extractSessionCookie(from response: HTTPURLResponse) -> String? {
        guard let rawSetCookie = response.value(forHTTPHeaderField: "Set-Cookie") else {
            return nil
        }
        for segment in rawSetCookie.split(separator: ",") {
            let trimmed = segment.trimmingCharacters(in: .whitespacesAndNewlines)
            for attr in trimmed.split(separator: ";") {
                let part = attr.trimmingCharacters(in: .whitespacesAndNewlines)
                if part.hasPrefix("relay_session=") {
                    let value = String(part.dropFirst("relay_session=".count))
                    if !value.isEmpty {
                        return value
                    }
                }
            }
        }
        return nil
    }
}
