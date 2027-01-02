import Foundation
import CryptoKit
import CommonCrypto
import Security

public enum EncryptedBackupError: Error, LocalizedError, Equatable {
    case weakPassphrase
    case invalidEnvelope
    case unsupportedVersion
    case fileTooLarge
    case decryptionFailed
    case keyDerivationFailed

    public var errorDescription: String? {
        switch self {
        case .weakPassphrase:
            return String(format: L("backup_err_weak_passphrase"), EncryptedBackupService.minPassphraseLength)
        case .invalidEnvelope:
            return L("backup_err_invalid_envelope")
        case .unsupportedVersion:
            return L("backup_err_unsupported_version")
        case .fileTooLarge:
            return L("backup_err_file_too_large")
        case .decryptionFailed:
            return L("backup_err_decryption_failed")
        case .keyDerivationFailed:
            return L("backup_err_key_derivation")
        }
    }
}

public struct BackupSettingsRecord: Codable, Equatable, Sendable {
    public var runningMode: RoutingMode
    public var autoRefreshLatency: Bool
    public var autoRefreshInterval: Int
    public var udpForwarding: Bool
    public var ipv6Support: Bool
    public var enableBackgroundRefresh: Bool
    public var localProxyPort: UInt16
    public var allowLAN: Bool
    public var upstreamDNS: String
    public var enableFakeIP: Bool
    public var enableBuiltinRuleSets: Bool
    public var ruleSetSource: RuleSetSource
    public var enableOnDemand: Bool
    public var onDemandMode: OnDemandMode
    public var onDemandExcludedSSIDs: [String]
    public var remoteDNSType: String
    public var remoteDNSServer: String
    public var activeProfileId: UUID?
    public var regionPreset: RegionPreset
    public var blockAds: Bool
    public var bypassLAN: Bool
    public var resolveDestination: Bool
    public var warpEnabled: Bool
    public var warpChainMode: WARPChainMode
    public var warpPrivateKey: String
    public var warpPeerPublicKey: String
    public var warpEndpointHost: String
    public var warpEndpointPort: UInt16
    public var warpLocalAddress: String
    public var warpReserved: String
    public var globalTLSFragment: Bool
    public var globalTLSRecordFragment: Bool
    public var globalMuxEnabled: Bool
    public var globalMuxProtocol: String
    public var globalMuxPadding: Bool
    public var dnsStrategy: String
    public var independentDNSCache: Bool
    public var tunStack: String
    public var tunMTU: Int
    public var strictRoute: Bool
    public var pinnedServerIds: [UUID]
    public var proxyGridMode: Bool
    public var autoPingAfterImport: Bool
    public var enableLiveActivity: Bool
    public var autoSelectOutbound: Bool
    public var autoCheckExitIP: Bool
    public var coreLogLevel: String?
    public var urlTestURL: String?

    public init(snapshot s: AppSettingsSnapshot) {
        self.runningMode = s.runningMode
        self.autoRefreshLatency = s.autoRefreshLatency
        self.autoRefreshInterval = s.autoRefreshInterval
        self.udpForwarding = s.udpForwarding
        self.ipv6Support = s.ipv6Support
        self.enableBackgroundRefresh = s.enableBackgroundRefresh
        self.localProxyPort = s.localProxyPort
        self.allowLAN = s.allowLAN
        self.upstreamDNS = s.upstreamDNS
        self.enableFakeIP = s.enableFakeIP
        self.enableBuiltinRuleSets = s.enableBuiltinRuleSets
        self.ruleSetSource = s.ruleSetSource
        self.enableOnDemand = s.enableOnDemand
        self.onDemandMode = s.onDemandMode
        self.onDemandExcludedSSIDs = s.onDemandExcludedSSIDs
        self.remoteDNSType = s.remoteDNSType
        self.remoteDNSServer = s.remoteDNSServer
        self.activeProfileId = s.activeProfileId
        self.regionPreset = s.regionPreset
        self.blockAds = s.blockAds
        self.bypassLAN = s.bypassLAN
        self.resolveDestination = s.resolveDestination
        self.warpEnabled = s.warpEnabled
        self.warpChainMode = s.warpChainMode
        self.warpPrivateKey = s.warpPrivateKey
        self.warpPeerPublicKey = s.warpPeerPublicKey
        self.warpEndpointHost = s.warpEndpointHost
        self.warpEndpointPort = s.warpEndpointPort
        self.warpLocalAddress = s.warpLocalAddress
        self.warpReserved = s.warpReserved
        self.globalTLSFragment = s.globalTLSFragment
        self.globalTLSRecordFragment = s.globalTLSRecordFragment
        self.globalMuxEnabled = s.globalMuxEnabled
        self.globalMuxProtocol = s.globalMuxProtocol
        self.globalMuxPadding = s.globalMuxPadding
        self.dnsStrategy = s.dnsStrategy
        self.independentDNSCache = s.independentDNSCache
        self.tunStack = s.tunStack
        self.tunMTU = s.tunMTU
        self.strictRoute = s.strictRoute
        self.pinnedServerIds = s.pinnedServerIds
        self.proxyGridMode = s.proxyGridMode
        self.autoPingAfterImport = s.autoPingAfterImport
        self.enableLiveActivity = s.enableLiveActivity
        self.autoSelectOutbound = s.autoSelectOutbound
        self.autoCheckExitIP = s.autoCheckExitIP
        self.coreLogLevel = CoreLogLevel.normalize(s.coreLogLevel)
        self.urlTestURL = URLTestProbePreset.normalize(s.urlTestURL)
    }

    public func toSnapshot() -> AppSettingsSnapshot {
        AppSettingsSnapshot(
            runningMode: runningMode,
            autoRefreshLatency: autoRefreshLatency,
            autoRefreshInterval: autoRefreshInterval,
            udpForwarding: udpForwarding,
            ipv6Support: ipv6Support,
            enableBackgroundRefresh: enableBackgroundRefresh,
            localProxyPort: localProxyPort,
            allowLAN: allowLAN,
            upstreamDNS: upstreamDNS,
            enableFakeIP: enableFakeIP,
            enableBuiltinRuleSets: enableBuiltinRuleSets,
            ruleSetSource: ruleSetSource,
            enableOnDemand: enableOnDemand,
            onDemandMode: onDemandMode,
            onDemandExcludedSSIDs: onDemandExcludedSSIDs,
            remoteDNSType: remoteDNSType,
            remoteDNSServer: remoteDNSServer,
            activeProfileId: activeProfileId,
            regionPreset: regionPreset,
            blockAds: blockAds,
            bypassLAN: bypassLAN,
            resolveDestination: resolveDestination,
            warpEnabled: warpEnabled,
            warpChainMode: warpChainMode,
            warpPrivateKey: warpPrivateKey,
            warpPeerPublicKey: warpPeerPublicKey,
            warpEndpointHost: warpEndpointHost,
            warpEndpointPort: warpEndpointPort,
            warpLocalAddress: warpLocalAddress,
            warpReserved: warpReserved,
            globalTLSFragment: globalTLSFragment,
            globalTLSRecordFragment: globalTLSRecordFragment,
            globalMuxEnabled: globalMuxEnabled,
            globalMuxProtocol: globalMuxProtocol,
            globalMuxPadding: globalMuxPadding,
            dnsStrategy: dnsStrategy,
            independentDNSCache: independentDNSCache,
            tunStack: tunStack,
            tunMTU: tunMTU,
            strictRoute: strictRoute,
            pinnedServerIds: pinnedServerIds,
            proxyGridMode: proxyGridMode,
            autoPingAfterImport: autoPingAfterImport,
            enableLiveActivity: enableLiveActivity,
            autoSelectOutbound: autoSelectOutbound,
            autoCheckExitIP: autoCheckExitIP,
            coreLogLevel: CoreLogLevel.normalize(coreLogLevel),
            urlTestURL: URLTestProbePreset.normalize(urlTestURL)
        )
    }
}

public struct EncryptedBackupPayload: Codable, Equatable, Sendable {
    public var exportedAt: Date
    public var subscriptions: [ServerSubscription]
    public var servers: [ProxyServer]
    public var rules: [Rule]
    public var customRuleSets: [CustomRuleSet]
    public var selectedServerId: UUID?
    public var settings: BackupSettingsRecord

    public init(
        exportedAt: Date = Date(),
        subscriptions: [ServerSubscription],
        servers: [ProxyServer],
        rules: [Rule],
        customRuleSets: [CustomRuleSet],
        selectedServerId: UUID?,
        settings: BackupSettingsRecord
    ) {
        self.exportedAt = exportedAt
        self.subscriptions = subscriptions
        self.servers = servers
        self.rules = rules
        self.customRuleSets = customRuleSets
        self.selectedServerId = selectedServerId
        self.settings = settings
    }
}

public struct EncryptedBackupEnvelope: Codable, Equatable, Sendable {
    public let format: String
    public let version: Int
    public let kdf: String
    public let iterations: Int
    public let salt: String
    public let nonce: String
    public let ciphertext: String
    public let tag: String
}

/// Device-local AES-256-GCM + PBKDF2-HMAC-SHA256 encrypted backup exporter/importer.
/// Security invariant: NEVER log passphrases, derived keys, or decrypted payloads.
public enum EncryptedBackupService {
    public static let expectedFormat = "relaybox-ios-backup"
    public static let currentVersion = 1
    public static let expectedKDF = "pbkdf2-hmac-sha256"
    public static let defaultIterations = 200_000
    public static let maxBackupBytes = 5 * 1024 * 1024
    public static let minPassphraseLength = 8

    public static func deriveKey(passphrase: String, salt: Data, iterations: Int) throws -> SymmetricKey {
        guard !salt.isEmpty, iterations >= 10_000 else {
            throw EncryptedBackupError.keyDerivationFailed
        }
        let passwordData = Data(passphrase.utf8)
        var derived = Data(count: 32)
        let derivedLength = derived.count
        let status: Int32 = passwordData.withUnsafeBytes { passwordRaw in
            salt.withUnsafeBytes { saltRaw in
                derived.withUnsafeMutableBytes { derivedRaw in
                    guard let derivedBase = derivedRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                          let saltBase = saltRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                        return Int32(kCCParamError)
                    }
                    let passwordBase = passwordRaw.baseAddress?.assumingMemoryBound(to: Int8.self)
                    return CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBase,
                        passwordData.count,
                        saltBase,
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        UInt32(iterations),
                        derivedBase,
                        derivedLength
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw EncryptedBackupError.keyDerivationFailed
        }
        return SymmetricKey(data: derived)
    }

    public static func exportEncryptedData(
        payload: EncryptedBackupPayload,
        passphrase: String,
        iterations: Int = defaultIterations
    ) throws -> Data {
        guard !passphrase.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              passphrase.count >= minPassphraseLength else {
            throw EncryptedBackupError.weakPassphrase
        }

        var salt = Data(count: 16)
        let saltStatus: Int32 = salt.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return errSecAllocate }
            return SecRandomCopyBytes(kSecRandomDefault, raw.count, base)
        }
        guard saltStatus == errSecSuccess else {
            throw EncryptedBackupError.keyDerivationFailed
        }

        let key = try deriveKey(passphrase: passphrase, salt: salt, iterations: iterations)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let plaintext = try encoder.encode(payload)
        let sealed = try AES.GCM.seal(plaintext, using: key)

        let envelope = EncryptedBackupEnvelope(
            format: expectedFormat,
            version: currentVersion,
            kdf: expectedKDF,
            iterations: iterations,
            salt: salt.base64EncodedString(),
            nonce: Data(sealed.nonce).base64EncodedString(),
            ciphertext: sealed.ciphertext.base64EncodedString(),
            tag: sealed.tag.base64EncodedString()
        )
        let outEncoder = JSONEncoder()
        outEncoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try outEncoder.encode(envelope)
    }

    public static func decryptBackupData(_ data: Data, passphrase: String) throws -> EncryptedBackupPayload {
        guard data.count <= maxBackupBytes else {
            throw EncryptedBackupError.fileTooLarge
        }
        guard !passphrase.isEmpty else {
            throw EncryptedBackupError.decryptionFailed
        }

        let envelope: EncryptedBackupEnvelope
        do {
            envelope = try JSONDecoder().decode(EncryptedBackupEnvelope.self, from: data)
        } catch {
            throw EncryptedBackupError.invalidEnvelope
        }

        guard envelope.format == expectedFormat else {
            throw EncryptedBackupError.invalidEnvelope
        }
        guard envelope.version == currentVersion else {
            throw EncryptedBackupError.unsupportedVersion
        }
        guard envelope.kdf == expectedKDF, (10_000...1_000_000).contains(envelope.iterations) else {
            throw EncryptedBackupError.invalidEnvelope
        }
        guard let salt = Data(base64Encoded: envelope.salt),
              salt.count >= 16,
              let nonceData = Data(base64Encoded: envelope.nonce),
              nonceData.count == 12,
              let ciphertext = Data(base64Encoded: envelope.ciphertext),
              let tag = Data(base64Encoded: envelope.tag),
              tag.count == 16,
              let nonce = try? AES.GCM.Nonce(data: nonceData) else {
            throw EncryptedBackupError.invalidEnvelope
        }

        let key = try deriveKey(passphrase: passphrase, salt: salt, iterations: envelope.iterations)
        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            plaintext = try AES.GCM.open(box, using: key)
        } catch {
            throw EncryptedBackupError.decryptionFailed
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(EncryptedBackupPayload.self, from: plaintext)
        } catch {
            throw EncryptedBackupError.invalidEnvelope
        }
    }
}
