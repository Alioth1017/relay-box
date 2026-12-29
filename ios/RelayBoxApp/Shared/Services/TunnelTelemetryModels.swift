import Foundation

// MARK: - Telemetry & Control Models

public struct TunnelStatusSnapshot: Equatable, Sendable {
    public let memoryBytes: Int64
    public let goroutines: Int
    public let connectionsIn: Int
    public let connectionsOut: Int
    public let trafficAvailable: Bool
    public let uplinkSpeed: Int64
    public let downlinkSpeed: Int64
    public let uplinkTotal: Int64
    public let downlinkTotal: Int64

    public init(
        memoryBytes: Int64,
        goroutines: Int,
        connectionsIn: Int,
        connectionsOut: Int,
        trafficAvailable: Bool,
        uplinkSpeed: Int64,
        downlinkSpeed: Int64,
        uplinkTotal: Int64,
        downlinkTotal: Int64
    ) {
        self.memoryBytes = memoryBytes
        self.goroutines = goroutines
        self.connectionsIn = connectionsIn
        self.connectionsOut = connectionsOut
        self.trafficAvailable = trafficAvailable
        self.uplinkSpeed = uplinkSpeed
        self.downlinkSpeed = downlinkSpeed
        self.uplinkTotal = uplinkTotal
        self.downlinkTotal = downlinkTotal
    }

    public static let empty = TunnelStatusSnapshot(
        memoryBytes: 0,
        goroutines: 0,
        connectionsIn: 0,
        connectionsOut: 0,
        trafficAvailable: false,
        uplinkSpeed: 0,
        downlinkSpeed: 0,
        uplinkTotal: 0,
        downlinkTotal: 0
    )
}

public struct TunnelConnectionItem: Identifiable, Equatable, Sendable {
    public let id: String
    public let inbound: String
    public let network: String
    public let source: String
    public let destination: String
    public let domain: String
    public let displayDestination: String
    public let protocolName: String
    public let createdAt: Date
    public let closedAt: Date?
    public let uplink: Int64
    public let downlink: Int64
    public let uplinkTotal: Int64
    public let downlinkTotal: Int64
    public let rule: String
    public let outbound: String
    public let outboundType: String
    public let chain: [String]

    public var isClosed: Bool {
        closedAt != nil
    }

    public init(
        id: String,
        inbound: String,
        network: String,
        source: String,
        destination: String,
        domain: String,
        displayDestination: String,
        protocolName: String,
        createdAt: Date,
        closedAt: Date?,
        uplink: Int64,
        downlink: Int64,
        uplinkTotal: Int64,
        downlinkTotal: Int64,
        rule: String,
        outbound: String,
        outboundType: String,
        chain: [String]
    ) {
        self.id = id
        self.inbound = inbound
        self.network = network
        self.source = source
        self.destination = destination
        self.domain = domain
        self.displayDestination = displayDestination
        self.protocolName = protocolName
        self.createdAt = createdAt
        self.closedAt = closedAt
        self.uplink = uplink
        self.downlink = downlink
        self.uplinkTotal = uplinkTotal
        self.downlinkTotal = downlinkTotal
        self.rule = rule
        self.outbound = outbound
        self.outboundType = outboundType
        self.chain = chain
    }
}

public struct TunnelOutboundItem: Identifiable, Equatable, Sendable {
    public var id: String { tag }
    public let tag: String
    public let type: String
    public let urlTestTime: Date?
    public let urlTestDelayMs: Int

    public init(tag: String, type: String, urlTestTime: Date? = nil, urlTestDelayMs: Int = 0) {
        self.tag = tag
        self.type = type
        self.urlTestTime = urlTestTime
        self.urlTestDelayMs = urlTestDelayMs
    }
}

public struct TunnelOutboundGroup: Identifiable, Equatable, Sendable {
    public var id: String { tag }
    public let tag: String
    public let type: String
    public let selectable: Bool
    public let selected: String
    public let items: [TunnelOutboundItem]

    public init(
        tag: String,
        type: String,
        selectable: Bool,
        selected: String,
        items: [TunnelOutboundItem]
    ) {
        self.tag = tag
        self.type = type
        self.selectable = selectable
        self.selected = selected
        self.items = items
    }
}

public struct TunnelNetworkQualityResult: Equatable, Sendable {
    public let downloadCapacityBps: Int64
    public let uploadCapacityBps: Int64
    public let downloadRPM: Int
    public let uploadRPM: Int
    public let idleLatencyMs: Int
    public let isFinal: Bool

    public init(
        downloadCapacityBps: Int64,
        uploadCapacityBps: Int64,
        downloadRPM: Int,
        uploadRPM: Int,
        idleLatencyMs: Int,
        isFinal: Bool
    ) {
        self.downloadCapacityBps = downloadCapacityBps
        self.uploadCapacityBps = uploadCapacityBps
        self.downloadRPM = downloadRPM
        self.uploadRPM = uploadRPM
        self.idleLatencyMs = idleLatencyMs
        self.isFinal = isFinal
    }
}

public struct TunnelSTUNResult: Equatable, Sendable {
    public let externalAddr: String
    public let latencyMs: Int
    public let natMapping: Int32
    public let natFiltering: Int32
    public let natTypeSupported: Bool

    public init(
        externalAddr: String,
        latencyMs: Int,
        natMapping: Int32,
        natFiltering: Int32,
        natTypeSupported: Bool
    ) {
        self.externalAddr = externalAddr
        self.latencyMs = latencyMs
        self.natMapping = natMapping
        self.natFiltering = natFiltering
        self.natTypeSupported = natTypeSupported
    }
}

public struct TunnelLogItem: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let level: Int32
    public let message: String

    public init(id: UUID = UUID(), timestamp: Date = Date(), level: Int32, message: String) {
        self.id = id
        self.timestamp = timestamp
        self.level = level
        self.message = message
    }
}
