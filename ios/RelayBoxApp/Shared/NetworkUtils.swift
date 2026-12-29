import Foundation

public class NetworkUtils {
    public static func getAllIPv4Addresses() -> [String] {
        var addresses = [String]()
        
        // Common interface names on iOS/macOS:
        // en0 = WiFi (iOS) or Ethernet (macOS with ethernet)
        // en1-en10 = WiFi (macOS) or secondary interface
        // pdp_ip0, pdp_ip1... = Cellular data (iOS)
        // bridge = Network bridge
        // lo0 = Loopback (included for simulator)
        // awdl0 = Apple Wireless Direct Link (AirDrop, etc.) - exclude
        // utun = VPN tunnel - exclude
        
        let allowedPrefixes = ["en", "pdp_ip", "bridge", "lo"]
        let excludedInterfaces = ["awdl0", "llw0", "anpi", "ap"]
        
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0 else { return [] }
        defer { freeifaddrs(ifaddr) }
        
        var ptr = ifaddr
        while ptr != nil {
            defer { ptr = ptr?.pointee.ifa_next }
            
            guard let interface = ptr?.pointee else { continue }
            let addrFamily = interface.ifa_addr.pointee.sa_family
            
            // IPv4 only
            if addrFamily == UInt8(AF_INET) {
                let name = String(cString: interface.ifa_name)
                
                // Check if interface is in allowed list
                let isAllowed = allowedPrefixes.contains { name.hasPrefix($0) }
                let isExcluded = excludedInterfaces.contains { name.hasPrefix($0) }
                
                if isAllowed && !isExcluded {
                    var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    getnameinfo(interface.ifa_addr, socklen_t(interface.ifa_addr.pointee.sa_len),
                                &hostname, socklen_t(hostname.count),
                                nil, socklen_t(0), NI_NUMERICHOST)
                    let address = String(cString: hostname)
                    
                    // Skip localhost 127.x.x.x for display purposes unless it's the only one
                    if address.hasPrefix("127.") { continue }
                    
                    // Add human-readable label
                    let label = getInterfaceLabel(name: name)
                    addresses.append("\(label): \(address)")
                }
            }
        }
        
        // If no addresses found, show loopback as fallback
        if addresses.isEmpty {
            addresses.append("Localhost: 127.0.0.1")
        }
        
        return addresses
    }
    
    private static func getInterfaceLabel(name: String) -> String {
        switch name {
        case "en0":
            return "WiFi"
        case "en1", "en2", "en3", "en4", "en5":
            return "Ethernet"
        case "lo0":
            return "Localhost"
        case let n where n.hasPrefix("pdp_ip"):
            return "Cellular"
        case let n where n.hasPrefix("bridge"):
            return "Bridge"
        default:
            return name
        }
    }
}
