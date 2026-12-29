import Foundation
import Combine

public struct ExitIPInfo: Equatable, Sendable {
    public let ip: String
    public let countryCode: String
    public let countryName: String
    public let warpStatus: String
    public let checkedAt: Date

    public init(
        ip: String,
        countryCode: String,
        countryName: String,
        warpStatus: String,
        checkedAt: Date = Date()
    ) {
        self.ip = ip
        self.countryCode = countryCode
        self.countryName = countryName
        self.warpStatus = warpStatus
        self.checkedAt = checkedAt
    }

    public var isWARPActive: Bool {
        let normalized = warpStatus.lowercased()
        return normalized == "on" || normalized == "plus"
    }

    public var maskedIP: String {
        if ip.contains(":") {
            let parts = ip.split(separator: ":", omittingEmptySubsequences: false)
            let prefix = parts.prefix(2).joined(separator: ":")
            return prefix.isEmpty ? "***" : "\(prefix)::****"
        }
        let octets = ip.split(separator: ".")
        guard octets.count == 4 else { return "***" }
        return "\(octets[0]).\(octets[1]).\(octets[2]).***"
    }

    public var flagEmoji: String {
        let upper = countryCode.uppercased()
        guard upper.count == 2,
              upper.unicodeScalars.allSatisfy({ $0.value >= 0x41 && $0.value <= 0x5A }) else {
            return "🌐"
        }
        let base: UInt32 = 0x1F1E6 - 0x41
        let scalars = upper.unicodeScalars.compactMap { UnicodeScalar(base + $0.value) }
        guard scalars.count == 2 else { return "🌐" }
        return String(String.UnicodeScalarView(scalars))
    }
}

/// Strictly opt-in, manual-tap Exit IP & Country checker querying Cloudflare trace.
/// Security invariant: NEVER run automatically in the background; NEVER log resolved IP addresses.
@MainActor
public final class ExitIPCheckService: ObservableObject {
    @Published public private(set) var info: ExitIPInfo?
    @Published public private(set) var isChecking: Bool = false
    @Published public private(set) var errorMessage: String?

    private static let traceURL = URL(string: "https://www.cloudflare.com/cdn-cgi/trace")
    private let session: URLSession
    private let ownsSession: Bool
    private var currentTask: Task<Void, Never>?

    public init(session: URLSession? = nil) {
        self.ownsSession = (session == nil)
        if let session {
            self.session = session
        } else {
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = 8
            config.timeoutIntervalForResource = 10
            config.httpCookieAcceptPolicy = .never
            config.urlCache = nil
            self.session = URLSession(configuration: config)
        }
    }

    deinit {
        if ownsSession {
            session.invalidateAndCancel()
        }
    }

    public func checkNow() {
        guard !isChecking, let url = Self.traceURL else { return }
        isChecking = true
        errorMessage = nil

        currentTask = Task { [weak self] in
            guard let self else { return }
            defer {
                self.isChecking = false
                self.currentTask = nil
            }

            do {
                var request = URLRequest(url: url)
                request.cachePolicy = .reloadIgnoringLocalCacheData
                request.timeoutInterval = 8

                let (data, response) = try await self.session.data(for: request)
                let statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
                guard (200..<300).contains(statusCode),
                      let text = String(data: data, encoding: .utf8),
                      let parsed = Self.parseCloudflareTrace(text) else {
                    RBLogger.vpn.warning("Exit IP check failed: status=\(statusCode)")
                    self.errorMessage = "HTTP \(statusCode)"
                    return
                }

                self.info = parsed
                RBLogger.vpn.info("Exit IP check completed (warp=\(parsed.isWARPActive))")
            } catch is CancellationError {
                return
            } catch {
                RBLogger.vpn.warning("Exit IP check failed")
                self.errorMessage = error.localizedDescription
            }
        }
    }

    public func clear() {
        currentTask?.cancel()
        currentTask = nil
        isChecking = false
        info = nil
        errorMessage = nil
    }

    nonisolated public static func parseCloudflareTrace(
        _ text: String,
        now: Date = Date(),
        locale: Locale = .current
    ) -> ExitIPInfo? {
        var values: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = line[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            let val = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            values[key] = val
        }

        guard let ip = values["ip"], !ip.isEmpty else {
            return nil
        }

        let code = (values["loc"] ?? "").uppercased()
        let name: String
        if code.count == 2, let localized = locale.localizedString(forRegionCode: code), !localized.isEmpty {
            name = localized
        } else {
            name = code.isEmpty ? "Unknown" : code
        }

        let warp = values["warp"] ?? "off"
        return ExitIPInfo(
            ip: ip,
            countryCode: code,
            countryName: name,
            warpStatus: warp,
            checkedAt: now
        )
    }
}
