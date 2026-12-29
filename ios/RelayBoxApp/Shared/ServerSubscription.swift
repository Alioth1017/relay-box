import Foundation

public struct ServerSubscription: Codable, Identifiable, Equatable, Sendable {
    public var id = UUID()
    public var url: URL
    public var name: String
    public var lastUpdated: Date?

    // Optional metadata parsed from Subscription-Userinfo / Profile-Update-Interval headers
    public var uploadBytes: Int64?
    public var downloadBytes: Int64?
    public var totalBytes: Int64?
    public var expireAt: Date?
    public var updateIntervalHours: Int?
    public var webPageURL: URL?
    public var supportURL: URL?

    public init(
        id: UUID = UUID(),
        url: URL,
        name: String,
        lastUpdated: Date? = nil,
        uploadBytes: Int64? = nil,
        downloadBytes: Int64? = nil,
        totalBytes: Int64? = nil,
        expireAt: Date? = nil,
        updateIntervalHours: Int? = nil,
        webPageURL: URL? = nil,
        supportURL: URL? = nil
    ) {
        self.id = id
        self.url = url
        self.name = name
        self.lastUpdated = lastUpdated
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
        self.totalBytes = totalBytes
        self.expireAt = expireAt
        self.updateIntervalHours = updateIntervalHours
        self.webPageURL = webPageURL
        self.supportURL = supportURL
    }
}
