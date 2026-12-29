//
//  AppConfig.swift
//  RelayBoxApp
//
//  Created by Alioth on 2026/1/10.
//

import Foundation

public struct AppConfig {
    // MARK: - Platform Detection
    /// Whether the app is running on macOS (via Catalyst or Designed for iPad)
    public static let isMac: Bool = {
        ProcessInfo.processInfo.isiOSAppOnMac || ProcessInfo.processInfo.isMacCatalystApp
    }()
    
    // MARK: - App Group & Bundle Identifiers
    public static let appGroupId: String = {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "RBAppGroupIdentifier") as? String,
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        return "group.io.github.alioth1017.relaybox.ios"
    }()

    public static let keychainService: String = {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "RBKeychainService") as? String,
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        return "io.github.alioth1017.relaybox.ios.secrets"
    }()

    // MARK: - App Store
    public static let appId: String = {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "RBAppStoreID") as? String,
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        return ""
    }()
    
    // MARK: - VPN Settings
    
    // Allow users to customize via UserDefaults (suite shared group)
    // Default to 198.18.0.0/15 range which is reserved for benchmarking but often used for VPNs
    // or standard 10.x.x.x
    
    /// Cached App Group UserDefaults (avoids re-opening the suite on every property access)
    private nonisolated(unsafe) static let groupDefaults = UserDefaults(suiteName: appGroupId)
    
    public static var vpnMtu: Int {
        let value = groupDefaults?.integer(forKey: "tun_mtu") ?? 0
        return (1280...9000).contains(value) ? value : 1500
    }

    // MARK: - sing-box 1.12+ Defaults
    public static let singBoxTunIPv4CIDR = "172.19.0.1/30"
    public static let singBoxTunIPv6CIDR = "fdfe:dcba:9876::1/126"
    public static let singBoxFakeIPv4Range = "198.18.0.0/15"
    public static let singBoxFakeIPv6Range = "fc00::/18"
    public static let defaultDirectDNSServer = "223.5.5.5"
    public static let defaultRemoteDNSServer = "1.1.1.1"
}
