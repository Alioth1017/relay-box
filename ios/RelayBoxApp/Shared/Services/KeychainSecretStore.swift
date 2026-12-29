import Foundation
import Security

/// Abstraction for storing small sensitive secrets (e.g. WireGuard/WARP private keys)
/// outside plaintext `UserDefaults` plist files.
public protocol SecretStoring: AnyObject {
    func readSecret(account: String) -> String?
    @discardableResult func writeSecret(_ value: String, account: String) -> Bool
    func deleteSecret(account: String)
}

/// Main-App-only Keychain wrapper using `kSecClassGenericPassword` with
/// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
/// Security invariant: NEVER log secret values — log numeric `OSStatus` only.
public final class KeychainSecretStore: SecretStoring {
    private let service: String

    public init(service: String = AppConfig.keychainService) {
        self.service = service
    }

    public func readSecret(account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess,
              let data = item as? Data,
              let value = String(data: data, encoding: .utf8) else {
            if status != errSecItemNotFound {
                RBLogger.config.warning("Keychain read failed: status=\(status)")
            }
            return nil
        }
        return value
    }

    @discardableResult
    public func writeSecret(_ value: String, account: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            deleteSecret(account: account)
            return true
        }

        guard let data = trimmed.data(using: .utf8) else {
            return false
        }

        let matchQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]

        let updateAttributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]

        let updateStatus = SecItemUpdate(matchQuery as CFDictionary, updateAttributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return true
        }

        if updateStatus == errSecItemNotFound {
            var addQuery = matchQuery
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            if addStatus == errSecSuccess {
                return true
            }
            RBLogger.config.warning("Keychain add failed: status=\(addStatus)")
            return false
        }

        RBLogger.config.warning("Keychain write failed: status=\(updateStatus)")
        return false
    }

    public func deleteSecret(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            RBLogger.config.warning("Keychain delete failed: status=\(status)")
        }
    }
}

/// Thread-safe in-memory secret store for deterministic unit tests.
public final class InMemorySecretStore: SecretStoring {
    private let lock = NSLock()
    private var storage: [String: String] = [:]

    public init() {}

    public func readSecret(account: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return storage[account]
    }

    @discardableResult
    public func writeSecret(_ value: String, account: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        lock.lock()
        defer { lock.unlock() }
        if trimmed.isEmpty {
            storage.removeValue(forKey: account)
        } else {
            storage[account] = trimmed
        }
        return true
    }

    public func deleteSecret(account: String) {
        lock.lock()
        defer { lock.unlock() }
        storage.removeValue(forKey: account)
    }
}
