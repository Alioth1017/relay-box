use std::collections::HashMap;
use std::sync::Mutex;

pub const KEYCHAIN_SERVICE: &str = "io.github.alioth1017.relay-box";

/// Format the OS keychain account identifier for a remote node.
pub fn account_for_node(node_id: &str) -> String {
    format!("remote-node:{node_id}")
}

/// Abstract secret storage backend for remote node credentials.
///
/// Security invariants:
/// - Secrets are never written to `desktop_nodes.json`.
/// - Secrets are never logged or included in error messages.
/// - Secrets are never read automatically by background polling.
pub trait SecretStore: Send + Sync {
    fn set_secret(&self, node_id: &str, secret: &str) -> Result<(), String>;
    fn get_secret(&self, node_id: &str) -> Result<Option<String>, String>;
    fn delete_secret(&self, node_id: &str) -> Result<(), String>;

    fn has_secret(&self, node_id: &str) -> bool {
        self.get_secret(node_id).ok().flatten().is_some()
    }
}

/// Native OS keychain store backed by `keyring` (macOS Keychain, Windows
/// Credential Manager, Linux Secret Service via DBus).
#[derive(Debug, Default)]
pub struct OsKeychainStore;

impl OsKeychainStore {
    pub fn new() -> Self {
        Self
    }

    fn entry_for(node_id: &str) -> Result<keyring::Entry, String> {
        let trimmed = node_id.trim();
        if trimmed.is_empty() {
            return Err("invalid node id for keychain entry".to_string());
        }
        let account = account_for_node(trimmed);
        keyring::Entry::new(KEYCHAIN_SERVICE, &account)
            .map_err(|e| format!("failed to access OS keychain entry: {e}"))
    }
}

impl SecretStore for OsKeychainStore {
    fn set_secret(&self, node_id: &str, secret: &str) -> Result<(), String> {
        if secret.is_empty() {
            return Err("cannot store an empty secret in OS keychain".to_string());
        }
        let entry = Self::entry_for(node_id)?;
        entry
            .set_password(secret)
            .map_err(|e| format!("failed to save credential to OS keychain: {e}"))
    }

    fn get_secret(&self, node_id: &str) -> Result<Option<String>, String> {
        let entry = Self::entry_for(node_id)?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("failed to read credential from OS keychain: {e}")),
        }
    }

    fn delete_secret(&self, node_id: &str) -> Result<(), String> {
        let entry = Self::entry_for(node_id)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(format!("failed to delete credential from OS keychain: {e}")),
        }
    }
}

/// Thread-safe in-memory secret store intended for unit tests.
#[derive(Debug, Default)]
pub struct InMemorySecretStore {
    entries: Mutex<HashMap<String, String>>,
}

impl InMemorySecretStore {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl SecretStore for InMemorySecretStore {
    fn set_secret(&self, node_id: &str, secret: &str) -> Result<(), String> {
        let trimmed = node_id.trim();
        if trimmed.is_empty() {
            return Err("invalid node id".to_string());
        }
        if secret.is_empty() {
            return Err("cannot store an empty secret".to_string());
        }
        let mut map = self
            .entries
            .lock()
            .map_err(|_| "in-memory secret store lock poisoned".to_string())?;
        map.insert(account_for_node(trimmed), secret.to_string());
        Ok(())
    }

    fn get_secret(&self, node_id: &str) -> Result<Option<String>, String> {
        let map = self
            .entries
            .lock()
            .map_err(|_| "in-memory secret store lock poisoned".to_string())?;
        Ok(map.get(&account_for_node(node_id.trim())).cloned())
    }

    fn delete_secret(&self, node_id: &str) -> Result<(), String> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| "in-memory secret store lock poisoned".to_string())?;
        map.remove(&account_for_node(node_id.trim()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_format_uses_remote_node_prefix() {
        assert_eq!(account_for_node("node-abc123"), "remote-node:node-abc123");
    }

    #[test]
    fn in_memory_secret_store_crud_and_has_secret() {
        let store = InMemorySecretStore::new();
        assert_eq!(store.get_secret("n1").unwrap(), None);
        assert!(!store.has_secret("n1"));

        store.set_secret("n1", "s3cr3t-value").unwrap();
        assert!(store.has_secret("n1"));
        assert_eq!(store.get_secret("n1").unwrap(), Some("s3cr3t-value".into()));
        assert!(!store.has_secret("n2"));

        // Overwrite works cleanly.
        store.set_secret("n1", "updated-secret").unwrap();
        assert_eq!(
            store.get_secret("n1").unwrap(),
            Some("updated-secret".into())
        );

        // Delete removes entry and deleting again is idempotent.
        store.delete_secret("n1").unwrap();
        assert_eq!(store.get_secret("n1").unwrap(), None);
        assert!(!store.has_secret("n1"));
        assert!(store.delete_secret("n1").is_ok());
    }

    #[test]
    fn in_memory_secret_store_rejects_empty_inputs() {
        let store = InMemorySecretStore::new();
        assert!(store.set_secret("", "pass").is_err());
        assert!(store.set_secret("n1", "").is_err());
    }
}
