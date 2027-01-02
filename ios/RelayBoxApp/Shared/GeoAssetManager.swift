import Foundation

/// Manages bundled offline core `.srs` binary rule-sets and background refresh.
/// Target-safe for both `RelayBoxApp` and `RelayBoxPacketTunnel` (zero Main-App-only symbols).
public enum GeoAssetManager {
    public static let srsMagic = Data([0x53, 0x52, 0x53]) // "SRS"
    public static let minSRSBytes = 64
    public static let maxSRSBytes = 20 * 1024 * 1024
    public static let sourceMarkerDefaultsKey = "geo_assets_source"
    public static let lastUpdatedAtDefaultsKey = "geo_assets_last_updated_at"

    public struct GeoRefreshSummary: Sendable, Equatable {
        public let updatedCount: Int
        public let totalCount: Int
        public let updatedAt: Date?

        public init(updatedCount: Int, totalCount: Int, updatedAt: Date?) {
            self.updatedCount = updatedCount
            self.totalCount = totalCount
            self.updatedAt = updatedAt
        }
    }

    public static let coreAssetDefinitions: [(fileName: String, tag: String, kind: AssetKind, name: String)] = [
        ("geosite-cn.srs", "geosite-cn", .geosite, "cn"),
        ("geoip-cn.srs", "geoip-cn", .geoip, "cn"),
        ("geosite-category-ads-all.srs", "geosite-category-ads-all", .geosite, "category-ads-all"),
        ("geosite-geolocation-not-cn.srs", "geosite-geolocation-not-cn", .geosite, "geolocation-!cn")
    ]

    public enum AssetKind: Sendable {
        case geosite
        case geoip
    }

    public static var coreAssetFileNames: [String] {
        coreAssetDefinitions.map(\.fileName)
    }

    public static var geoAssetsDirectoryURL: URL {
        AppGroupStorage.containerDir.appendingPathComponent("geo-assets", isDirectory: true)
    }

    public static func isValidSRSData(_ data: Data) -> Bool {
        data.count >= minSRSBytes && data.count <= maxSRSBytes && data.prefix(3) == srsMagic
    }

    public static func isValidSRSFile(at url: URL) -> Bool {
        let fm = FileManager.default
        guard let attrs = try? fm.attributesOfItem(atPath: url.path),
              let size = attrs[.size] as? NSNumber else {
            return false
        }
        let byteCount = size.intValue
        guard byteCount >= minSRSBytes && byteCount <= maxSRSBytes,
              let handle = try? FileHandle(forReadingFrom: url) else {
            return false
        }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 3) else {
            return false
        }
        return header == srsMagic
    }

    @discardableResult
    public static func seedBundledAssetsIfNeeded(
        destinationDir: URL = geoAssetsDirectoryURL,
        bundle: Bundle = .main
    ) -> [URL] {
        let fm = FileManager.default
        do {
            try fm.createDirectory(at: destinationDir, withIntermediateDirectories: true)
            AppGroupStorage.excludeFromBackup(url: destinationDir)
        } catch {
            RBLogger.config.warning("[GeoAssets] Failed to create directory: \(error.localizedDescription)")
            return []
        }

        var seeded: [URL] = []
        for fileName in coreAssetFileNames {
            let destURL = destinationDir.appendingPathComponent(fileName)
            if isValidSRSFile(at: destURL) {
                continue
            }
            let base = (fileName as NSString).deletingPathExtension
            let ext = (fileName as NSString).pathExtension
            let bundledURL = bundle.url(forResource: base, withExtension: ext, subdirectory: "GeoAssets")
                ?? bundle.url(forResource: base, withExtension: ext)
            guard let bundledURL,
                  let data = try? Data(contentsOf: bundledURL),
                  isValidSRSData(data) else {
                continue
            }
            if AppGroupStorage.coordinateWrite(url: destURL, data: data) {
                seeded.append(destURL)
            }
        }
        return seeded
    }

    public static func localSRSPathIfAvailable(tag: String, directoryPath: String?) -> String? {
        guard let directoryPath, !directoryPath.isEmpty else {
            return nil
        }
        let trimmedTag = tag.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmedTag.isEmpty,
              !trimmedTag.contains("/"),
              !trimmedTag.contains("\\"),
              !trimmedTag.contains("..") else {
            return nil
        }
        let candidate = URL(fileURLWithPath: directoryPath, isDirectory: true)
            .appendingPathComponent("\(trimmedTag).srs")
        return isValidSRSFile(at: candidate) ? candidate.path : nil
    }

    public static func lastUpdatedDate(defaults: UserDefaults? = AppGroupStorage.groupDefaults) -> Date? {
        guard let ts = defaults?.double(forKey: lastUpdatedAtDefaultsKey), ts > 0 else {
            return nil
        }
        return Date(timeIntervalSince1970: ts)
    }

    public static func refreshStaleAssetsInBackground(
        source: RuleSetSource,
        destinationDir: URL = geoAssetsDirectoryURL,
        maxAge: TimeInterval = 24 * 60 * 60
    ) {
        Task.detached(priority: .utility) {
            _ = await GeoAssetRefresher.shared.refresh(
                source: source,
                destinationDir: destinationDir,
                maxAge: maxAge,
                force: false
            )
        }
    }

    @discardableResult
    public static func refreshAssetsNow(
        source: RuleSetSource,
        destinationDir: URL = geoAssetsDirectoryURL
    ) async -> GeoRefreshSummary {
        await GeoAssetRefresher.shared.refresh(
            source: source,
            destinationDir: destinationDir,
            maxAge: 0,
            force: true
        )
    }
}

private actor GeoAssetRefresher {
    static let shared = GeoAssetRefresher()

    private var isRefreshing = false

    func refresh(
        source: RuleSetSource,
        destinationDir: URL,
        maxAge: TimeInterval,
        force: Bool
    ) async -> GeoAssetManager.GeoRefreshSummary {
        if !force && isRefreshing {
            return GeoAssetManager.GeoRefreshSummary(
                updatedCount: 0,
                totalCount: GeoAssetManager.coreAssetDefinitions.count,
                updatedAt: GeoAssetManager.lastUpdatedDate()
            )
        }
        isRefreshing = true
        defer { isRefreshing = false }

        let defaults = AppGroupStorage.groupDefaults
        let previousSource = defaults?.string(forKey: GeoAssetManager.sourceMarkerDefaultsKey) ?? ""
        let sourceChanged = previousSource != source.rawValue
        let fm = FileManager.default
        try? fm.createDirectory(at: destinationDir, withIntermediateDirectories: true)

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 25
        config.waitsForConnectivity = false
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }

        let now = Date()
        var allUpdatedOrFresh = true
        var updatedCount = 0

        for asset in GeoAssetManager.coreAssetDefinitions {
            let destURL = destinationDir.appendingPathComponent(asset.fileName)
            let isFresh: Bool = {
                guard !force, !sourceChanged, GeoAssetManager.isValidSRSFile(at: destURL),
                      let attrs = try? fm.attributesOfItem(atPath: destURL.path),
                      let modified = attrs[.modificationDate] as? Date else {
                    return false
                }
                return now.timeIntervalSince(modified) < maxAge
            }()
            if isFresh { continue }

            let remoteURLString: String
            switch asset.kind {
            case .geosite:
                remoteURLString = source.geositeURL(name: asset.name)
            case .geoip:
                remoteURLString = source.geoipURL(code: asset.name)
            }
            guard let remoteURL = URL(string: remoteURLString) else {
                allUpdatedOrFresh = false
                continue
            }

            do {
                let (data, response) = try await session.data(from: remoteURL)
                guard let http = response as? HTTPURLResponse,
                      (200...299).contains(http.statusCode),
                      GeoAssetManager.isValidSRSData(data) else {
                    allUpdatedOrFresh = false
                    continue
                }
                if AppGroupStorage.coordinateWrite(url: destURL, data: data) {
                    updatedCount += 1
                } else {
                    allUpdatedOrFresh = false
                }
            } catch {
                allUpdatedOrFresh = false
                RBLogger.config.debug("[GeoAssets] Refresh skipped for \(asset.fileName): \(error.localizedDescription)")
            }
        }

        if updatedCount > 0 {
            defaults?.set(now.timeIntervalSince1970, forKey: GeoAssetManager.lastUpdatedAtDefaultsKey)
        }
        if allUpdatedOrFresh {
            defaults?.set(source.rawValue, forKey: GeoAssetManager.sourceMarkerDefaultsKey)
        }

        return GeoAssetManager.GeoRefreshSummary(
            updatedCount: updatedCount,
            totalCount: GeoAssetManager.coreAssetDefinitions.count,
            updatedAt: updatedCount > 0 ? now : GeoAssetManager.lastUpdatedDate()
        )
    }
}
