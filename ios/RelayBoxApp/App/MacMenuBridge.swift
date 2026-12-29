
import Foundation
import UIKit
import ObjectiveC

// MARK: - Dynamic Protocols for AppKit Bridging
// These protocols allow us to cast dynamically loaded objects and call their methods
// without using `performSelector`, providing a cleaner syntax and supporting multiple arguments.

@objc protocol NSMenuItemShim {
    func setTitle(_ title: String)
    func setAction(_ action: Selector?)
    func setTarget(_ target: AnyObject?)
    func setKeyEquivalent(_ key: String)
}

@objc protocol NSStatusItemShim {
    var button: AnyObject? { get } // Returns NSStatusBarButton
    func setMenu(_ menu: AnyObject?)
}

@objc protocol NSButtonShim {
    func setImage(_ image: AnyObject?)
}

@objc protocol NSImageShim {
    func setTemplate(_ isTemplate: Bool)
}

@objc protocol NSMenuShim {
    func initWithTitle(_ title: String) -> AnyObject
    func addItem(_ item: AnyObject)
}

class MacMenuBridge: NSObject, @unchecked Sendable {
    static let shared = MacMenuBridge()
    private var statusItem: NSObject?
    
    // Classes
    private var NSStatusBar: AnyClass?
    private var NSStatusItem: AnyClass?
    private var NSMenu: AnyClass?
    private var NSMenuItem: AnyClass?
    private var NSImage: AnyClass?
    
    override init() {
        super.init()
    }
    
    func setup() {
        #if targetEnvironment(macCatalyst)
        // Ensure UI operations are on main thread
        DispatchQueue.main.async { [weak self] in
            MainActor.assumeIsolated {
                self?.loadAppKit()
                self?.createStatusItem()
            }
        }
        #endif
    }
    
    private func loadAppKit() {
        // Load AppKit framework dynamically
        if let bundle = Bundle(path: "/System/Library/Frameworks/AppKit.framework") {
            bundle.load()
        }
        
        // Resolve classes
        NSStatusBar = NSClassFromString("NSStatusBar")
        NSStatusItem = NSClassFromString("NSStatusItem")
        NSMenu = NSClassFromString("NSMenu")
        NSMenuItem = NSClassFromString("NSMenuItem")
        NSImage = NSClassFromString("NSImage")
    }
    
    private func createStatusItem() {
        guard let NSStatusBar = NSStatusBar,
              let NSMenu = NSMenu,
              let NSMenuItem = NSMenuItem,
              let NSImage = NSImage else {
            RBLogger.general.warning("[MacMenuBridge] Failed to load AppKit classes")
            return
        }
        
        // 1. Get System Status Bar
        // + (NSStatusBar *)systemStatusBar;
        let selSystemStatusBar = NSSelectorFromString("systemStatusBar")
        guard let statusBar = (NSStatusBar as AnyObject).perform(selSystemStatusBar)?.takeUnretainedValue() as? NSObject else {
            RBLogger.general.warning("[MacMenuBridge] Failed to get systemStatusBar")
            return
        }
        
        // 2. Create Status Item with variable length (-1.0)
        // - (NSStatusItem *)statusItemWithLength:(CGFloat)length;
        let selStatusItem = NSSelectorFromString("statusItemWithLength:")
        guard let item = statusBar.perform(selStatusItem, with: -1.0)?.takeUnretainedValue() as? NSObject else {
            RBLogger.general.warning("[MacMenuBridge] Failed to create statusItem")
            return
        }
        self.statusItem = item // Retain it
        
        // Cast to Shim for easier property access
        let validItem = item as? NSStatusItemShim
        
        // 3. Set Button Image
        if let button = validItem?.button {
            // Create Image from System Symbol Name
            // + (nullable instancetype)imageWithSystemSymbolName:(NSString *)symbolName accessibilityDescription:(nullable NSString *)description;
            let selImageWithSymbol = NSSelectorFromString("imageWithSystemSymbolName:accessibilityDescription:")
            if (NSImage as AnyObject).responds(to: selImageWithSymbol) {
                // Use "paperplane" symbol
                let symbolName = "paperplane"
                // Cast to NSObject to ensure perform(_:with:with:) is available
                if let image = (NSImage as AnyObject).perform(selImageWithSymbol, with: symbolName, with: nil)?.takeUnretainedValue() as? NSObject {
                    
                    // Set template
                    if let imageShim = image as? NSImageShim {
                        imageShim.setTemplate(true)
                    }
                    
                    // Set image on button
                    if let buttonShim = button as? NSButtonShim {
                        buttonShim.setImage(image)
                    }
                }
            }
        }
        
        // 4. Create Menu
        // NSMenu *menu = [[NSMenu alloc] initWithTitle:@""];
        let selAlloc = NSSelectorFromString("alloc")
        
        guard let menuAlloc = (NSMenu as AnyObject).perform(selAlloc)?.takeUnretainedValue() as? NSObject else {
            return
        }
        
        // Use Shim for init and usage
        guard let menuShim = menuAlloc as? NSMenuShim else {
            RBLogger.general.warning("[MacMenuBridge] Menu Shim cast failed")
            return
        }
        
        // Init
        // Note: initWithTitle returns the menu object (usually self, but can be replaced)
        // Ignoring return value might be risky if init returns different pointer, but usually safe for NSMenu.
        // Better: let menu = menuShim.initWithTitle("")
        let menuObject = menuShim.initWithTitle("")
        
        // Need to cast the result back to shim to continue using it if it changed identity (unlikely here but correct pattern)
        guard let validMenu = menuObject as? NSMenuShim else { return }
        let menuNSObject = menuObject as? NSObject // For setMenu: later
        
        // 4.1 "Show App"
        if let showItem = createMenuItem(title: L("mac_show_app"), action: #selector(showApp), key: "s") {
            validMenu.addItem(showItem)
        }
        
        // 4.2 Separator
        let selSeparatorItem = NSSelectorFromString("separatorItem")
        if let separator = (NSMenuItem as AnyObject).perform(selSeparatorItem)?.takeUnretainedValue() as? NSObject {
             validMenu.addItem(separator)
        }

        // 4.3 "Toggle"
        if let toggleItem = createMenuItem(title: L("toggle_connection"), action: #selector(toggleConnection), key: "t") {
             validMenu.addItem(toggleItem)
        }
        
        // 4.4 Separator
        if let separator = (NSMenuItem as AnyObject).perform(selSeparatorItem)?.takeUnretainedValue() as? NSObject {
             validMenu.addItem(separator)
        }

        // 4.5 "Quit"
        if let quitItem = createMenuItem(title: L("mac_quit_app"), action: #selector(quitApp), key: "q") {
             validMenu.addItem(quitItem)
        }
        
        // 5. Set Menu on Status Item
        validItem?.setMenu(menuNSObject)
    }
    
    private func createMenuItem(title: String, action: Selector, key: String) -> NSObject? {
        guard let NSMenuItem = NSMenuItem else { return nil }
        
        // Alloc & Init
        let selAlloc = NSSelectorFromString("alloc")
        let selInit = NSSelectorFromString("init")
        
        guard let alloc = (NSMenuItem as AnyObject).perform(selAlloc)?.takeUnretainedValue() as? NSObject,
              let item = alloc.perform(selInit)?.takeUnretainedValue() as? NSObject else {
            return nil
        }
        
        // Use Shim to set properties
        if let shim = item as? NSMenuItemShim {
            shim.setTitle(title)
            shim.setAction(action)
            shim.setKeyEquivalent(key)
            shim.setTarget(self)
            return item
        }
        
        return nil
    }
    
    // MARK: - Actions
    
    @objc func showApp() {
        // Bring app to foreground
        NSObject.cancelPreviousPerformRequests(withTarget: self)
        DispatchQueue.main.async {
            MainActor.assumeIsolated {
                if let scene = UIApplication.shared.connectedScenes.first(where: { $0.activationState == .foregroundActive || $0.activationState == .foregroundInactive }) as? UIWindowScene {
                    scene.windows.first?.makeKeyAndVisible()
                }
            }
        }
    }
    
    @objc func toggleConnection() {
        let vpnManager = VPNManager.shared
        let configManager = ConfigManager.shared
        
        if vpnManager.isConnected {
            vpnManager.disconnect()
        } else {
            let server = configManager.selectedServerId
                .flatMap { id in configManager.proxies.first(where: { $0.id == id }) }
                ?? configManager.proxies.first
            if let server {
                vpnManager.connect(with: server)
            } else {
                RBLogger.general.info("[MacMenuBridge] Cannot connect: No server selected")
            }
        }
    }
    
    @objc func quitApp() {
        ConfigManager.shared.flushPendingPersistence()
        exit(0)
    }
}
