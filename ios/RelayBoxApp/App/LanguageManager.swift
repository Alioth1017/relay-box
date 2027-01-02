import SwiftUI
#if canImport(WidgetKit)
import WidgetKit
#endif

class LanguageManager: ObservableObject, @unchecked Sendable {
    static let shared = LanguageManager()
    
    @AppStorage("selectedLanguage") private var languageCode: String = "system"
    
    @Published var bundle: Bundle?
    @Published var updateId = UUID() // Force redraw

    private lazy var englishBundle: Bundle? = {
        guard let path = Bundle.main.path(forResource: "en", ofType: "lproj") else {
            return nil
        }
        return Bundle(path: path)
    }()
    
    init() {
        AppGroupStorage.groupDefaults?.set(languageCode, forKey: "selectedLanguage")
        if languageCode == "system" {
            bundle = nil // Use main bundle default behavior? No, main bundle follows system.
        } else {
            setLanguage(languageCode)
        }
    }
    
    func setLanguage(_ code: String) {
        languageCode = code
        AppGroupStorage.groupDefaults?.set(code, forKey: "selectedLanguage")
        if code == "system" {
            bundle = nil
        } else if let path = Bundle.main.path(forResource: code, ofType: "lproj"),
                  let languageBundle = Bundle(path: path) {
            bundle = languageBundle
        } else {
            bundle = nil // Fallback
        }
        #if canImport(WidgetKit)
        WidgetCenter.shared.reloadAllTimelines()
        #endif
        updateId = UUID()
    }
    
    var currentLanguageDisplayName: String {
        switch languageCode {
        case "en": return "English"
        case "zh-Hans": return "简体中文"
        case "zh-Hant": return "繁體中文"
        case "ja": return "日本語"
        case "ko": return "한국어"
        case "es": return "Español"
        case "ru": return "Русский"
        default: return L("system_default")
        }
    }
    
    // Helper for strings
    func localizedString(_ key: String) -> String {
        let localized: String

        if let bundle = bundle {
            localized = bundle.localizedString(forKey: key, value: key, table: nil)
        } else {
            localized = Bundle.main.localizedString(forKey: key, value: key, table: nil)
        }

        if localized != key {
            return localized
        }

        if let englishBundle {
            let english = englishBundle.localizedString(forKey: key, value: key, table: nil)
            if english != key {
                return english
            }
        }

        return localized
    }
}

// Global helper for brevity
func L(_ key: String) -> String {
    return LanguageManager.shared.localizedString(key)
}
