import Foundation

public struct SubscriptionFetchResult: Sendable {
    public let servers: [ProxyServer]
    public let customRuleSets: [CustomRuleSet]
    public let userInfo: ShareLinkParser.SubscriptionUserInfo?
    public let updateIntervalHours: Int?
    public let webPageURL: URL?
    public let supportURL: URL?

    public init(
        servers: [ProxyServer],
        customRuleSets: [CustomRuleSet] = [],
        userInfo: ShareLinkParser.SubscriptionUserInfo?,
        updateIntervalHours: Int?,
        webPageURL: URL?,
        supportURL: URL?
    ) {
        self.servers = servers
        self.customRuleSets = customRuleSets
        self.userInfo = userInfo
        self.updateIntervalHours = updateIntervalHours
        self.webPageURL = webPageURL
        self.supportURL = supportURL
    }
}

private final class RedirectLoggingDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        let targetHost = request.url.map { AppGroupStorage.redactedHost(for: $0) } ?? "<redacted>"
        if response.url?.scheme?.lowercased() == "https",
           request.url?.scheme?.lowercased() != "https" {
            RBLogger.config.warning("Blocked HTTPS->HTTP subscription redirect to host=\(targetHost)")
            completionHandler(nil)
            return
        }
        RBLogger.config.info("Subscription redirect HTTP \(response.statusCode) -> host=\(targetHost)")
        completionHandler(request)
    }
}

/// Main-App-only networking service for fetching subscriptions.
/// Security invariant: log redacted hosts and HTTP status codes only — never log full URLs or payloads.
public final class SubscriptionService: @unchecked Sendable {
    private let session: URLSession

    public init() {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieAcceptPolicy = .never
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 30
        self.session = URLSession(configuration: config, delegate: RedirectLoggingDelegate(), delegateQueue: nil)
    }

    deinit {
        session.finishTasksAndInvalidate()
    }

    public func fetchSubscription(
        url: URL,
        subscriptionId: UUID? = nil,
        completion: @escaping @Sendable (Result<SubscriptionFetchResult, Error>) -> Void
    ) {
        let host = AppGroupStorage.redactedHost(for: url)
        RBLogger.config.info("Fetching subscription from host=\(host)")

        var request = URLRequest(url: url)
        let appVersion = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "3.0.0"
        request.setValue("RelayBox-iOS/\(appVersion) (sing-box)", forHTTPHeaderField: "User-Agent")
        let task = session.dataTask(with: request) { data, response, error in
            if let error = error {
                completion(.failure(ConfigManager.SubscriptionError.networkError(error)))
                return
            }

            guard let httpResponse = response as? HTTPURLResponse else {
                completion(.failure(ConfigManager.SubscriptionError.networkError(
                    NSError(domain: "HTTP", code: -1, userInfo: [NSLocalizedDescriptionKey: "Non-HTTP subscription response"])
                )))
                return
            }
            let statusCode = httpResponse.statusCode

            guard let data = data else {
                completion(.failure(ConfigManager.SubscriptionError.emptyData))
                return
            }

            if statusCode == 404 {
                completion(.failure(ConfigManager.SubscriptionError.networkError(
                    NSError(domain: "HTTP", code: 404, userInfo: [NSLocalizedDescriptionKey: "Server returned 404 Not Found"])
                )))
                return
            }

            guard (200..<300).contains(statusCode) else {
                completion(.failure(ConfigManager.SubscriptionError.networkError(
                    NSError(domain: "HTTP", code: statusCode, userInfo: [NSLocalizedDescriptionKey: "Server returned HTTP \(statusCode)"])
                )))
                return
            }

            guard data.count <= ProfileImportParser.maxInputBytes else {
                RBLogger.config.warning("Subscription payload from host=\(host) exceeded size limit (\(data.count) bytes)")
                completion(.failure(ConfigManager.SubscriptionError.decodingFailed))
                return
            }

            let content = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !content.isEmpty else {
                completion(.failure(ConfigManager.SubscriptionError.emptyData))
                return
            }

            let parsedResult = ProfileImportParser.parse(content)
            var parsedServers = parsedResult.servers
            guard !parsedServers.isEmpty else {
                completion(.failure(ConfigManager.SubscriptionError.noValidServers))
                return
            }

            if let subscriptionId {
                parsedServers = parsedServers.map { server in
                    var tagged = server
                    tagged.subscriptionId = subscriptionId
                    return tagged
                }
            }

            let userInfoHeader = httpResponse.value(forHTTPHeaderField: "Subscription-Userinfo")
            let userInfo = userInfoHeader.map { ShareLinkParser.parseSubscriptionUserInfo($0) }
            let intervalHeader = httpResponse.value(forHTTPHeaderField: "Profile-Update-Interval")
            let intervalHours = intervalHeader.flatMap { Int($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
            let webPageURL = Self.parseSafeHTTPURL(httpResponse.value(forHTTPHeaderField: "Profile-Web-Page-Url"))
            let supportURL = Self.parseSafeHTTPURL(httpResponse.value(forHTTPHeaderField: "Support-Url"))

            RBLogger.config.info("Subscription fetched from host=\(host): parsed \(parsedServers.count) server(s)")
            completion(.success(SubscriptionFetchResult(
                servers: parsedServers,
                customRuleSets: parsedResult.customRuleSets,
                userInfo: userInfo,
                updateIntervalHours: intervalHours,
                webPageURL: webPageURL,
                supportURL: supportURL
            )))
        }
        task.resume()
    }

    public static func parseSafeHTTPURL(_ raw: String?) -> URL? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = components.host, !host.isEmpty else {
            return nil
        }
        return components.url
    }
}
