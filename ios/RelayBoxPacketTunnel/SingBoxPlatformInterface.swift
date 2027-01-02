import Foundation
@preconcurrency import Libbox
import Network
import NetworkExtension

private final class LockedResultBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ value: T) {
        self.value = value
    }

    func get() -> T {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    func set(_ newValue: T) {
        lock.lock()
        value = newValue
        lock.unlock()
    }
}

private final class SendableBox<Value>: @unchecked Sendable {
    let value: Value
    init(_ value: Value) {
        self.value = value
    }
}

private final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !claimed else { return false }
        claimed = true
        return true
    }
}

private final class SwiftNetworkInterfaceIterator: NSObject, LibboxNetworkInterfaceIteratorProtocol {
    private var items: [LibboxNetworkInterface]
    private var index = 0

    init(_ items: [LibboxNetworkInterface]) {
        self.items = items
    }

    func hasNext() -> Bool {
        index < items.count
    }

    func next() -> LibboxNetworkInterface? {
        guard index < items.count else { return nil }
        defer { index += 1 }
        return items[index]
    }
}

private final class SwiftStringIterator: NSObject, LibboxStringIteratorProtocol {
    private let items: [String]
    private var index = 0

    init(_ items: [String]) {
        self.items = items
    }

    func hasNext() -> Bool {
        index < items.count
    }

    func len() -> Int32 {
        Int32(items.count)
    }

    func next() -> String {
        guard index < items.count else { return "" }
        defer { index += 1 }
        return items[index]
    }
}

private struct InterfaceAddressInfo {
    var flags: Int32 = 0
    var mtu: Int32 = 0
    var addresses: [String] = []
}

final class SingBoxPlatformInterface: NSObject, LibboxPlatformInterfaceProtocol, LibboxCommandServerHandlerProtocol, @unchecked Sendable {
    private weak var tunnel: NEPacketTunnelProvider?
    private let onStop: () -> Void
    private let onReload: () throws -> Void
    private let onLogMessage: (String) -> Void
    private let onStage: ((String) -> Void)?

    private let stateLock = NSLock()
    private var networkSettings: NEPacketTunnelNetworkSettings?
    private var nwMonitor: NWPathMonitor?
    private var interfaceUpdateListener: (any LibboxInterfaceUpdateListenerProtocol)?
    private var lastNetworkPath: String?
    private var myInterfaceName: String?
    private var isClosed = false

    init(
        tunnel: NEPacketTunnelProvider,
        onStop: @escaping () -> Void,
        onReload: @escaping () throws -> Void,
        onLogMessage: @escaping (String) -> Void,
        onStage: ((String) -> Void)? = nil
    ) {
        self.tunnel = tunnel
        self.onStop = onStop
        self.onReload = onReload
        self.onLogMessage = onLogMessage
        self.onStage = onStage
        super.init()
    }

    func reset() {
        let monitorToCancel: NWPathMonitor?
        stateLock.lock()
        isClosed = true
        networkSettings = nil
        monitorToCancel = nwMonitor
        nwMonitor = nil
        interfaceUpdateListener = nil
        lastNetworkPath = nil
        myInterfaceName = nil
        stateLock.unlock()

        monitorToCancel?.cancel()
    }

    // MARK: - LibboxPlatformInterfaceProtocol

    func openTun(_ options: (any LibboxTunOptionsProtocol)?, ret0_: UnsafeMutablePointer<Int32>?) throws {
        guard let options, let tunnel else {
            throw makeError("TUN options or tunnel provider unavailable")
        }

        let fd = try applyTunSettings(options: options, tunnel: tunnel)
        ret0_?.pointee = fd
    }

    private func applyTunSettings(
        options: any LibboxTunOptionsProtocol,
        tunnel: NEPacketTunnelProvider
    ) throws -> Int32 {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: options.getMTU())

        let ipv4Prefixes = collectRoutePrefixes(options.getInet4Address())
        let ipv6Prefixes = collectRoutePrefixes(options.getInet6Address())

        if options.getAutoRoute() {
            let dnsMode = options.getDNSMode()?.value ?? "hijack"
            if dnsMode != LibboxDNSModeDisabled,
               let iterator = try? options.getDNSServerAddress() {
                let dnsServers = collectStrings(iterator)
                if !dnsServers.isEmpty {
                    let dnsSettings = NEDNSSettings(servers: dnsServers)
                    // Always intercept system DNS queries into the tunnel resolver so
                    // FakeIP / hijack-dns work under full-tunnel default routes on iOS.
                    dnsSettings.matchDomains = [""]
                    dnsSettings.matchDomainsNoSearch = true
                    settings.dnsSettings = dnsSettings
                }
            }

            if !ipv4Prefixes.isEmpty {
                let ipv4Settings = NEIPv4Settings(
                    addresses: ipv4Prefixes.map { $0.address() },
                    subnetMasks: ipv4Prefixes.map { $0.mask() }
                )

                var ipv4Routes = collectRoutePrefixes(options.getInet4RouteAddress()).map {
                    NEIPv4Route(destinationAddress: $0.address(), subnetMask: $0.mask())
                }
                if ipv4Routes.isEmpty {
                    ipv4Routes = [NEIPv4Route.default()]
                }
                let ipv4Excluded = collectRoutePrefixes(options.getInet4RouteExcludeAddress()).map {
                    NEIPv4Route(destinationAddress: $0.address(), subnetMask: $0.mask())
                }
                ipv4Settings.includedRoutes = ipv4Routes
                ipv4Settings.excludedRoutes = ipv4Excluded
                settings.ipv4Settings = ipv4Settings
            }

            if !ipv6Prefixes.isEmpty {
                let ipv6Settings = NEIPv6Settings(
                    addresses: ipv6Prefixes.map { $0.address() },
                    networkPrefixLengths: ipv6Prefixes.map { NSNumber(value: $0.prefix()) }
                )
                var ipv6Routes = collectRoutePrefixes(options.getInet6RouteAddress()).map {
                    NEIPv6Route(destinationAddress: $0.address(), networkPrefixLength: NSNumber(value: $0.prefix()))
                }
                if ipv6Routes.isEmpty {
                    ipv6Routes = [NEIPv6Route.default()]
                }
                let ipv6Excluded = collectRoutePrefixes(options.getInet6RouteExcludeAddress()).map {
                    NEIPv6Route(destinationAddress: $0.address(), networkPrefixLength: NSNumber(value: $0.prefix()))
                }
                ipv6Settings.includedRoutes = ipv6Routes
                ipv6Settings.excludedRoutes = ipv6Excluded
                settings.ipv6Settings = ipv6Settings
            } else if options.getStrictRoute() {
                // Capture direct IPv6 literals into utun on dual-stack networks so they cannot leak outside VPN.
                let sinkholeSettings = NEIPv6Settings(
                    addresses: ["fdfe:dcba:9876::1"],
                    networkPrefixLengths: [126]
                )
                sinkholeSettings.includedRoutes = [NEIPv6Route.default()]
                let ipv6Excluded = collectRoutePrefixes(options.getInet6RouteExcludeAddress()).map {
                    NEIPv6Route(destinationAddress: $0.address(), networkPrefixLength: NSNumber(value: $0.prefix()))
                }
                sinkholeSettings.excludedRoutes = ipv6Excluded
                settings.ipv6Settings = sinkholeSettings
            }
        } else {
            if !ipv4Prefixes.isEmpty {
                settings.ipv4Settings = NEIPv4Settings(
                    addresses: ipv4Prefixes.map { $0.address() },
                    subnetMasks: ipv4Prefixes.map { $0.mask() }
                )
            }
            if !ipv6Prefixes.isEmpty {
                settings.ipv6Settings = NEIPv6Settings(
                    addresses: ipv6Prefixes.map { $0.address() },
                    networkPrefixLengths: ipv6Prefixes.map { NSNumber(value: $0.prefix()) }
                )
            }
        }

        if options.isHTTPProxyEnabled() {
            let proxySettings = NEProxySettings()
            let proxyServer = NEProxyServer(
                address: options.getHTTPProxyServer(),
                port: Int(options.getHTTPProxyServerPort())
            )
            proxySettings.httpServer = proxyServer
            proxySettings.httpsServer = proxyServer
            proxySettings.httpEnabled = true
            proxySettings.httpsEnabled = true

            let bypassDomains = collectStrings(options.getHTTPProxyBypassDomain())
            if !bypassDomains.isEmpty {
                proxySettings.exceptionList = bypassDomains
            }
            let matchDomains = collectStrings(options.getHTTPProxyMatchDomain())
            if !matchDomains.isEmpty {
                proxySettings.matchDomains = matchDomains
            }
            settings.proxySettings = proxySettings
        }

        stateLock.lock()
        networkSettings = settings
        stateLock.unlock()

        onStage?("openTun applying settings")
        try setTunnelNetworkSettingsSync(settings, on: tunnel)

        let tunFd = LibboxGetTunnelFileDescriptor()
        guard tunFd >= 0 else {
            throw makeError("Missing tunnel file descriptor")
        }

        onStage?("openTun ready (fd=\(tunFd))")
        return tunFd
    }

    private func setTunnelNetworkSettingsSync(
        _ settings: NEPacketTunnelNetworkSettings?,
        on tunnel: NEPacketTunnelProvider,
        timeoutSeconds: TimeInterval = 15
    ) throws {
        let semaphore = DispatchSemaphore(value: 0)
        let errorBox = LockedResultBox<Error?>(nil)
        tunnel.setTunnelNetworkSettings(settings) { error in
            errorBox.set(error)
            semaphore.signal()
        }
        let result = semaphore.wait(timeout: .now() + timeoutSeconds)
        if result == .timedOut {
            throw makeError("Timed out applying tunnel network settings")
        }
        if let callbackError = errorBox.get() {
            throw callbackError
        }
    }

    func usePlatformAutoDetectControl() -> Bool {
        false
    }

    func autoDetectControl(_ fd: Int32) throws {}

    func startDefaultInterfaceMonitor(_ listener: (any LibboxInterfaceUpdateListenerProtocol)?) throws {
        guard let listener else { return }

        let monitor = NWPathMonitor()
        let previousMonitor: NWPathMonitor?
        stateLock.lock()
        previousMonitor = nwMonitor
        nwMonitor = monitor
        interfaceUpdateListener = listener
        stateLock.unlock()
        previousMonitor?.cancel()

        let semaphore = DispatchSemaphore(value: 0)
        let once = OnceFlag()
        let listenerBox = SendableBox(listener)

        monitor.pathUpdateHandler = { [weak self] path in
            self?.forwardNetworkPath(path, to: listenerBox.value)
            if once.claim() {
                semaphore.signal()
            }
        }

        monitor.start(queue: DispatchQueue(label: "io.github.alioth1017.relaybox.ios.packettunnel.pathmonitor"))
        _ = semaphore.wait(timeout: .now() + 2.0)
    }

    func closeDefaultInterfaceMonitor(_ listener: (any LibboxInterfaceUpdateListenerProtocol)?) throws {
        let monitorToCancel: NWPathMonitor?
        stateLock.lock()
        monitorToCancel = nwMonitor
        nwMonitor = nil
        interfaceUpdateListener = nil
        lastNetworkPath = nil
        stateLock.unlock()

        monitorToCancel?.cancel()
    }

    private func isExcludedInterface(_ iface: NWInterface, myInterfaceName: String?) -> Bool {
        if iface.type == .loopback {
            return true
        }
        if let myInterfaceName, iface.name == myInterfaceName {
            return true
        }
        let lower = iface.name.lowercased()
        if lower == "lo0" {
            return true
        }
        return lower.hasPrefix("utun")
            || lower.hasPrefix("ipsec")
            || lower.hasPrefix("ppp")
            || lower.hasPrefix("tun")
    }

    private func forwardNetworkPath(_ path: Network.NWPath, to listener: any LibboxInterfaceUpdateListenerProtocol) {
        stateLock.lock()
        let currentMyName = myInterfaceName
        stateLock.unlock()

        let filteredInterfaces = path.availableInterfaces.filter {
            !isExcludedInterface($0, myInterfaceName: currentMyName)
        }
        let description = describeNetworkPath(path, interfaces: filteredInterfaces)
        listener.updateNetworkPath(description)

        stateLock.lock()
        let unchanged = (description == lastNetworkPath)
        if !unchanged {
            lastNetworkPath = description
        }
        stateLock.unlock()

        guard !unchanged else { return }

        guard path.status != .unsatisfied,
              let defaultInterface = filteredInterfaces.first else {
            listener.updateDefaultInterface("", interfaceIndex: -1, isExpensive: false, isConstrained: false)
            return
        }

        listener.updateDefaultInterface(
            defaultInterface.name,
            interfaceIndex: Int32(defaultInterface.index),
            isExpensive: path.isExpensive,
            isConstrained: path.isConstrained
        )
    }

    private func describeNetworkPath(_ path: Network.NWPath, interfaces: [NWInterface]) -> String {
        var components: [String] = []
        switch path.status {
        case .satisfied:
            components.append("satisfied")
        case .unsatisfied:
            components.append("unsatisfied")
        case .requiresConnection:
            components.append("requiresConnection")
        @unknown default:
            components.append("unknown")
        }
        if !interfaces.isEmpty {
            components.append("interfaces=" + interfaces.map { "\($0.name)#\($0.index)" }.joined(separator: ","))
        }
        if path.supportsIPv4 { components.append("ipv4") }
        if path.supportsIPv6 { components.append("ipv6") }
        if path.isExpensive { components.append("expensive") }
        if path.isConstrained { components.append("constrained") }
        return components.joined(separator: " ")
    }

    func getInterfaces() throws -> any LibboxNetworkInterfaceIteratorProtocol {
        stateLock.lock()
        let monitor = nwMonitor
        let currentMyName = myInterfaceName
        stateLock.unlock()

        guard let monitor else {
            throw makeError("Network path monitor not started")
        }
        let path = monitor.currentPath
        guard path.status != .unsatisfied else {
            return SwiftNetworkInterfaceIterator([])
        }

        let filteredInterfaces = path.availableInterfaces.filter {
            !isExcludedInterface($0, myInterfaceName: currentMyName)
        }
        let infoByName = Self.collectSystemInterfaceInfo()

        let items: [LibboxNetworkInterface] = filteredInterfaces.map { iface in
            let item = LibboxNetworkInterface()
            item.index = Int32(iface.index)
            item.name = iface.name
            let info = infoByName[iface.name]
            item.mtu = (info?.mtu ?? 0) > 0 ? (info?.mtu ?? 1500) : 1500
            item.flags = info?.flags ?? 0
            if let addresses = info?.addresses, !addresses.isEmpty {
                item.addresses = SwiftStringIterator(addresses)
            }
            item.metered = path.isExpensive
            switch iface.type {
            case .wifi:
                item.type = LibboxInterfaceTypeWIFI
            case .cellular:
                item.type = LibboxInterfaceTypeCellular
            case .wiredEthernet:
                item.type = LibboxInterfaceTypeEthernet
            default:
                item.type = LibboxInterfaceTypeOther
            }
            return item
        }
        return SwiftNetworkInterfaceIterator(items)
    }

    private static func collectSystemInterfaceInfo() -> [String: InterfaceAddressInfo] {
        var result: [String: InterfaceAddressInfo] = [:]
        var ifaddrPointer: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPointer) == 0, let firstAddr = ifaddrPointer else {
            return result
        }
        defer { freeifaddrs(ifaddrPointer) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            guard let namePtr = current.pointee.ifa_name else { continue }
            let name = String(cString: namePtr)
            var entry = result[name] ?? InterfaceAddressInfo()
            entry.flags |= Int32(bitPattern: current.pointee.ifa_flags)

            guard let addr = current.pointee.ifa_addr else {
                result[name] = entry
                continue
            }

            let family = Int32(addr.pointee.sa_family)
            if family == AF_LINK, let rawData = current.pointee.ifa_data {
                let linkData = rawData.assumingMemoryBound(to: if_data.self).pointee
                let linkMTU = Int32(clamping: linkData.ifi_mtu)
                if linkMTU > 0 {
                    entry.mtu = linkMTU
                }
            } else if family == AF_INET {
                var sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &sin.sin_addr, &buffer, socklen_t(buffer.count)) != nil {
                    let ip = String(cString: buffer)
                    var maskBytes: [UInt8] = [0xFF, 0xFF, 0xFF, 0xFF]
                    if let netmask = current.pointee.ifa_netmask {
                        let maskSin = netmask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                        var addrValue = maskSin.sin_addr.s_addr
                        maskBytes = withUnsafeBytes(of: &addrValue) { Array($0) }
                    }
                    if let cidr = NetworkInterfaceAddressHelper.formatCIDR(address: ip, maskBytes: maskBytes) {
                        entry.addresses.append(cidr)
                    }
                }
            } else if family == AF_INET6 {
                var sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &sin6.sin6_addr, &buffer, socklen_t(buffer.count)) != nil {
                    let ip = String(cString: buffer)
                    var maskBytes = [UInt8](repeating: 0xFF, count: 16)
                    if let netmask = current.pointee.ifa_netmask {
                        let maskSin6 = netmask.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                        var addrValue = maskSin6.sin6_addr
                        maskBytes = withUnsafeBytes(of: &addrValue) { Array($0) }
                    }
                    if let cidr = NetworkInterfaceAddressHelper.formatCIDR(address: ip, maskBytes: maskBytes) {
                        entry.addresses.append(cidr)
                    }
                }
            }
            result[name] = entry
        }
        return result
    }

    func underNetworkExtension() -> Bool {
        true
    }

    func underAppStore() -> Bool {
        true
    }

    func includeAllNetworks() -> Bool {
        false
    }

    func clearDNSCache() {
        let settings: NEPacketTunnelNetworkSettings?
        let closed: Bool
        stateLock.lock()
        closed = isClosed
        settings = networkSettings
        stateLock.unlock()

        guard !closed, let tunnel, let settings else { return }
        tunnel.reasserting = true
        defer { tunnel.reasserting = false }
        try? setTunnelNetworkSettingsSync(nil, on: tunnel)
        do {
            try setTunnelNetworkSettingsSync(settings, on: tunnel)
        } catch {
            RBLogger.tunnel.warning("clearDNSCache restore failed once, retrying: \(error.localizedDescription)")
            do {
                try setTunnelNetworkSettingsSync(settings, on: tunnel)
            } catch let retryError {
                RBLogger.tunnel.error("clearDNSCache failed closed: \(retryError.localizedDescription)")
                onStop()
                tunnel.cancelTunnelWithError(retryError)
            }
        }
    }

    func localDNSTransport() -> (any LibboxLocalDNSTransportProtocol)? {
        nil
    }

    func readWIFIState() -> LibboxWIFIState? {
        LibboxWIFIState("", wifiBSSID: "")
    }

    func registerMyInterface(_ name: String?) {
        let monitor: NWPathMonitor?
        let listener: (any LibboxInterfaceUpdateListenerProtocol)?
        stateLock.lock()
        myInterfaceName = name
        monitor = nwMonitor
        listener = interfaceUpdateListener
        stateLock.unlock()

        if let monitor, let listener {
            forwardNetworkPath(monitor.currentPath, to: listener)
        }
    }

    func tailscaleHostname() -> String {
        ""
    }

    func findConnectionOwner(
        _ ipProtocol: Int32,
        sourceAddress: String?,
        sourcePort: Int32,
        destinationAddress: String?,
        destinationPort: Int32
    ) throws -> LibboxConnectionOwner {
        throw makeError("Not supported on iOS Network Extension")
    }

    func send(_ notification: LibboxNotification?) throws {}

    func cancelNotification(_ identifier: String?, typeID: Int32) throws {}

    func startNeighborMonitor(_ listener: (any LibboxNeighborUpdateListenerProtocol)?) throws {}

    func closeNeighborMonitor(_ listener: (any LibboxNeighborUpdateListenerProtocol)?) throws {}

    func usePlatformShell() -> Bool {
        false
    }

    func checkPlatformShell() throws {
        throw makeError("Platform shell is not supported")
    }

    func openShellSession(
        _ user: LibboxPlatformUser?,
        command: String?,
        environ: (any LibboxStringIteratorProtocol)?,
        term: String?,
        rows: Int32,
        cols: Int32
    ) throws -> any LibboxShellSessionProtocol {
        throw makeError("Platform shell is not supported")
    }

    func lookupUser(_ username: String?) throws -> LibboxPlatformUser {
        throw makeError("User lookup is not supported")
    }

    func lookupSFTPServer(_ error: NSErrorPointer) -> String {
        error?.pointee = makeError("SFTP server is not supported")
        return ""
    }

    func readSystemSSHHostKey(_ error: NSErrorPointer) -> String {
        error?.pointee = makeError("SSH host key is not supported")
        return ""
    }

    func usePlatformBridge() -> Bool {
        false
    }

    func createBridge(_ options: LibboxBridgeOptions?) throws -> any LibboxBridgeSessionProtocol {
        throw makeError("Bridge is not supported")
    }

    // MARK: - LibboxCommandServerHandlerProtocol

    func connectSSHAgent(_ ret0_: UnsafeMutablePointer<Int32>?) throws {
        throw makeError("SSH agent is not supported")
    }

    func getSystemProxyStatus() throws -> LibboxSystemProxyStatus {
        let status = LibboxSystemProxyStatus()
        stateLock.lock()
        let proxySettings = networkSettings?.proxySettings
        stateLock.unlock()

        guard let proxySettings, proxySettings.httpServer != nil else {
            status.available = false
            status.enabled = false
            return status
        }
        status.available = true
        status.enabled = proxySettings.httpEnabled
        return status
    }

    func setSystemProxyEnabled(_ enabled: Bool) throws {
        let settings: NEPacketTunnelNetworkSettings?
        let closed: Bool
        stateLock.lock()
        closed = isClosed
        settings = networkSettings
        stateLock.unlock()

        guard !closed,
              let tunnel,
              let settings,
              let proxySettings = settings.proxySettings,
              proxySettings.httpServer != nil else {
            return
        }
        guard proxySettings.httpEnabled != enabled else { return }
        proxySettings.httpEnabled = enabled
        proxySettings.httpsEnabled = enabled
        settings.proxySettings = proxySettings
        try setTunnelNetworkSettingsSync(settings, on: tunnel)
    }

    func serviceStop() throws {
        onStop()
    }

    func serviceReload() throws {
        try onReload()
    }

    func triggerNativeCrash() throws {
        throw makeError("Native crash trigger is disabled")
    }

    func writeDebugMessage(_ message: String?) {
        guard let message, !message.isEmpty else { return }
        onLogMessage(message)
    }

    // MARK: - Helpers

    private func collectRoutePrefixes(_ iterator: (any LibboxRoutePrefixIteratorProtocol)?) -> [LibboxRoutePrefix] {
        guard let iterator else { return [] }
        var result: [LibboxRoutePrefix] = []
        while iterator.hasNext() {
            if let item = iterator.next() {
                result.append(item)
            }
        }
        return result
    }

    private func collectStrings(_ iterator: (any LibboxStringIteratorProtocol)?) -> [String] {
        guard let iterator else { return [] }
        var result: [String] = []
        while iterator.hasNext() {
            result.append(iterator.next())
        }
        return result
    }

    private func makeError(_ message: String) -> NSError {
        NSError(domain: "SingBoxPlatformInterface", code: -1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
