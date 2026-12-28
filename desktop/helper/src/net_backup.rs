//! Transactional OS DNS backup and crash recovery for TUN sessions.
//!
//! Persists pre-TUN DNS state to `<runtime_dir>/net-backup.json` (`0600` on
//! Unix, symlink-rejected) before `sing-box` modifies system routes/DNS, and
//! restores it on clean stop, unexpected child exit, or next daemon startup.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::reject_symlink;

const BACKUP_FILENAME: &str = "net-backup.json";
const STALE_TUN_DNS_IPS: &[&str] = &["198.18.0.1", "172.19.0.1"];
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Saved DNS servers for a single OS network service or interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDnsEntry {
    pub service: String,
    pub servers: Vec<String>,
}

/// Snapshot of system DNS configuration captured before starting TUN.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSnapshot {
    pub services: Vec<ServiceDnsEntry>,
}

impl DnsSnapshot {
    /// Returns `true` if any recorded DNS server matches a known TUN fake/gateway DNS IP.
    pub fn contains_stale_tun_dns(&self) -> bool {
        self.services.iter().any(|entry| {
            entry
                .servers
                .iter()
                .any(|s| STALE_TUN_DNS_IPS.contains(&s.trim()))
        })
    }

    /// Build a reset snapshot targeting only services currently pointing at stale TUN DNS IPs.
    pub fn reset_stale_entries(&self) -> Self {
        let services = self
            .services
            .iter()
            .filter(|entry| {
                entry
                    .servers
                    .iter()
                    .any(|s| STALE_TUN_DNS_IPS.contains(&s.trim()))
            })
            .map(|entry| ServiceDnsEntry {
                service: entry.service.clone(),
                servers: Vec::new(),
            })
            .collect();
        Self { services }
    }
}

/// Platform abstraction for snapshotting and restoring OS DNS settings.
pub trait NetBackupBackend: Send + Sync {
    fn snapshot_dns(&self) -> Result<DnsSnapshot, String>;
    fn restore_dns(&self, snapshot: &DnsSnapshot) -> Result<(), String>;
    fn detect_stale_tun_dns(&self) -> Result<bool, String>;
}

/// Returns the default real OS backend for the current platform.
pub fn default_os_backend() -> Arc<dyn NetBackupBackend> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(MacOsNetBackend)
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(LinuxNetBackend)
    }
    #[cfg(target_os = "windows")]
    {
        Arc::new(WindowsNetBackend)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Arc::new(NoopNetBackend)
    }
}

/// Transactional guard managing `<runtime_dir>/net-backup.json`.
#[derive(Clone)]
pub struct NetBackupGuard {
    backup_path: PathBuf,
    backend: Arc<dyn NetBackupBackend>,
}

impl NetBackupGuard {
    pub fn new(backup_path: PathBuf, backend: Arc<dyn NetBackupBackend>) -> Self {
        Self {
            backup_path,
            backend,
        }
    }

    pub fn with_default_backend(runtime_dir: &Path) -> Self {
        Self::new(runtime_dir.join(BACKUP_FILENAME), default_os_backend())
    }

    pub fn backup_path(&self) -> &Path {
        &self.backup_path
    }

    /// Snapshot current OS DNS state before starting TUN.
    ///
    /// If a backup file already exists (e.g. previous run crashed without
    /// restoring), preserves the existing pre-TUN snapshot rather than
    /// overwriting it with potentially-TUN DNS settings.
    pub fn snapshot_before_tun(&self) -> Result<(), String> {
        reject_symlink(&self.backup_path)?;
        if self.backup_path.exists() {
            return Ok(());
        }
        let snapshot = self.backend.snapshot_dns()?;
        if snapshot.services.is_empty() {
            return Ok(());
        }
        let mut bytes = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| format!("failed to serialize DNS backup: {e}"))?;
        bytes.push(b'\n');
        atomic_write_private(&self.backup_path, &bytes)
    }

    /// Restore OS DNS settings if a backup file is present, removing the file on success.
    pub fn restore_if_present(&self) -> Result<bool, String> {
        reject_symlink(&self.backup_path)?;
        let raw = match fs::read(&self.backup_path) {
            Ok(data) => data,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(format!(
                    "failed to read DNS backup {}: {err}",
                    self.backup_path.display()
                ));
            }
        };
        let snapshot: DnsSnapshot = serde_json::from_slice(&raw)
            .map_err(|e| format!("corrupt DNS backup {}: {e}", self.backup_path.display()))?;
        self.backend.restore_dns(&snapshot)?;
        match fs::remove_file(&self.backup_path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to remove DNS backup {}: {err}",
                    self.backup_path.display()
                ));
            }
        }
        Ok(true)
    }

    /// Recover OS DNS state on daemon startup.
    ///
    /// Restores from `net-backup.json` when present; otherwise checks for
    /// leftover `198.18.0.1` / `172.19.0.1` DNS servers and resets affected
    /// services back to automatic/DHCP DNS.
    pub fn recover_on_startup(&self) -> Result<bool, String> {
        if self.restore_if_present()? {
            return Ok(true);
        }
        if self.backend.detect_stale_tun_dns()? {
            let current = self.backend.snapshot_dns()?;
            let reset = current.reset_stale_entries();
            if !reset.services.is_empty() {
                self.backend.restore_dns(&reset)?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn atomic_write_private(path: &Path, payload: &[u8]) -> Result<(), String> {
    reject_symlink(path)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create backup dir {}: {e}", parent.display()))?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(BACKUP_FILENAME);
    let tmp_path = parent.join(format!(".{fname}.{}.{seq}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temp backup {}: {e}", tmp_path.display()))?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(payload)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write temp backup: {err}"));
    }
    drop(file);

    reject_symlink(path)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to commit DNS backup: {err}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub struct MacOsNetBackend;

#[cfg(target_os = "macos")]
impl MacOsNetBackend {
    const NETWORKSETUP_BIN: &'static str = "/usr/sbin/networksetup";

    fn list_services() -> Result<Vec<String>, String> {
        let out = std::process::Command::new(Self::NETWORKSETUP_BIN)
            .arg("-listallnetworkservices")
            .output()
            .map_err(|e| format!("networksetup -listallnetworkservices failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "networksetup -listallnetworkservices exited with {}",
                out.status
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut services = Vec::new();
        for (idx, line) in stdout.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            // First line is an explanatory header; disabled services start with '*'.
            if idx == 0 && trimmed.to_ascii_lowercase().starts_with("an asterisk") {
                continue;
            }
            if trimmed.starts_with('*') {
                continue;
            }
            services.push(trimmed.to_string());
        }
        Ok(services)
    }

    fn get_dns_servers(service: &str) -> Result<Vec<String>, String> {
        let out = std::process::Command::new(Self::NETWORKSETUP_BIN)
            .arg("-getdnsservers")
            .arg(service)
            .output()
            .map_err(|e| format!("networksetup -getdnsservers failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "networksetup -getdnsservers '{service}' exited with {}",
                out.status
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let servers = stdout
            .lines()
            .map(str::trim)
            .filter(|l| {
                !l.is_empty() && !l.to_ascii_lowercase().starts_with("there aren't any dns")
            })
            .map(str::to_string)
            .collect();
        Ok(servers)
    }
}

#[cfg(target_os = "macos")]
impl NetBackupBackend for MacOsNetBackend {
    fn snapshot_dns(&self) -> Result<DnsSnapshot, String> {
        let services = Self::list_services()?;
        let mut entries = Vec::with_capacity(services.len());
        for service in services {
            if let Ok(servers) = Self::get_dns_servers(&service) {
                entries.push(ServiceDnsEntry { service, servers });
            }
        }
        Ok(DnsSnapshot { services: entries })
    }

    fn restore_dns(&self, snapshot: &DnsSnapshot) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        for entry in &snapshot.services {
            let mut cmd = std::process::Command::new(Self::NETWORKSETUP_BIN);
            cmd.arg("-setdnsservers").arg(&entry.service);
            if entry.servers.is_empty() {
                cmd.arg("Empty");
            } else {
                for server in &entry.servers {
                    cmd.arg(server);
                }
            }
            match cmd.output() {
                Ok(out) if out.status.success() => {}
                Ok(out) => {
                    if first_err.is_none() {
                        first_err = Some(format!(
                            "networksetup -setdnsservers '{}' exited with {}",
                            entry.service, out.status
                        ));
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(format!(
                            "networksetup -setdnsservers '{}' failed: {err}",
                            entry.service
                        ));
                    }
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn detect_stale_tun_dns(&self) -> Result<bool, String> {
        Ok(self.snapshot_dns()?.contains_stale_tun_dns())
    }
}

#[cfg(target_os = "linux")]
pub struct LinuxNetBackend;

#[cfg(target_os = "linux")]
impl LinuxNetBackend {
    fn parse_resolvectl_status(output: &str) -> DnsSnapshot {
        let mut entries = Vec::new();
        let mut current_link: Option<String> = None;
        let mut current_servers: Vec<String> = Vec::new();
        let flush = |link: &mut Option<String>,
                     servers: &mut Vec<String>,
                     out: &mut Vec<ServiceDnsEntry>| {
            if let Some(name) = link.take() {
                if !servers.is_empty() {
                    out.push(ServiceDnsEntry {
                        service: name,
                        servers: std::mem::take(servers),
                    });
                } else {
                    servers.clear();
                }
            }
        };

        for line in output.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("Link ") {
                flush(&mut current_link, &mut current_servers, &mut entries);
                if let Some((_, name_part)) = rest.split_once('(') {
                    if let Some(name) = name_part.split(')').next() {
                        let clean = name.trim();
                        if !clean.is_empty() {
                            current_link = Some(clean.to_string());
                        }
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix("DNS Servers:") {
                for tok in rest.split_whitespace() {
                    current_servers.push(tok.to_string());
                }
            }
        }
        flush(&mut current_link, &mut current_servers, &mut entries);
        DnsSnapshot { services: entries }
    }
}

#[cfg(target_os = "linux")]
impl NetBackupBackend for LinuxNetBackend {
    fn snapshot_dns(&self) -> Result<DnsSnapshot, String> {
        let out = match std::process::Command::new("resolvectl")
            .arg("status")
            .output()
        {
            Ok(o) => o,
            // Best-effort safe fallback when systemd-resolved is not installed.
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(DnsSnapshot::default());
            }
            Err(err) => return Err(format!("resolvectl status failed: {err}")),
        };
        if !out.status.success() {
            return Ok(DnsSnapshot::default());
        }
        Ok(Self::parse_resolvectl_status(&String::from_utf8_lossy(
            &out.stdout,
        )))
    }

    fn restore_dns(&self, snapshot: &DnsSnapshot) -> Result<(), String> {
        for entry in &snapshot.services {
            let mut cmd = std::process::Command::new("resolvectl");
            if entry.servers.is_empty() {
                cmd.arg("revert").arg(&entry.service);
            } else {
                cmd.arg("dns").arg(&entry.service);
                for srv in &entry.servers {
                    cmd.arg(srv);
                }
            }
            match cmd.output() {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(err) => {
                    return Err(format!(
                        "resolvectl restore failed for '{}': {err}",
                        entry.service
                    ));
                }
            }
        }
        Ok(())
    }

    fn detect_stale_tun_dns(&self) -> Result<bool, String> {
        Ok(self.snapshot_dns()?.contains_stale_tun_dns())
    }
}

#[cfg(target_os = "windows")]
pub struct WindowsNetBackend;

#[cfg(target_os = "windows")]
impl NetBackupBackend for WindowsNetBackend {
    fn snapshot_dns(&self) -> Result<DnsSnapshot, String> {
        // Wintun manages adapter-scoped DNS automatically on Windows.
        Ok(DnsSnapshot::default())
    }

    fn restore_dns(&self, _snapshot: &DnsSnapshot) -> Result<(), String> {
        Ok(())
    }

    fn detect_stale_tun_dns(&self) -> Result<bool, String> {
        Ok(false)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub struct NoopNetBackend;

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
impl NetBackupBackend for NoopNetBackend {
    fn snapshot_dns(&self) -> Result<DnsSnapshot, String> {
        Ok(DnsSnapshot::default())
    }

    fn restore_dns(&self, _snapshot: &DnsSnapshot) -> Result<(), String> {
        Ok(())
    }

    fn detect_stale_tun_dns(&self) -> Result<bool, String> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct MockNetBackend {
        current: Mutex<DnsSnapshot>,
        restored: Mutex<Vec<DnsSnapshot>>,
    }

    impl MockNetBackend {
        fn new(initial: DnsSnapshot) -> Self {
            Self {
                current: Mutex::new(initial),
                restored: Mutex::new(Vec::new()),
            }
        }
    }

    impl NetBackupBackend for MockNetBackend {
        fn snapshot_dns(&self) -> Result<DnsSnapshot, String> {
            Ok(self.current.lock().expect("lock").clone())
        }

        fn restore_dns(&self, snapshot: &DnsSnapshot) -> Result<(), String> {
            self.restored.lock().expect("lock").push(snapshot.clone());
            *self.current.lock().expect("lock") = snapshot.clone();
            Ok(())
        }

        fn detect_stale_tun_dns(&self) -> Result<bool, String> {
            Ok(self.current.lock().expect("lock").contains_stale_tun_dns())
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "relay-box-net-backup-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn snapshot_and_restore_lifecycle_with_private_permissions() {
        let dir = temp_dir("lifecycle");
        let original = DnsSnapshot {
            services: vec![ServiceDnsEntry {
                service: "Wi-Fi".to_string(),
                servers: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            }],
        };
        let backend = Arc::new(MockNetBackend::new(original.clone()));
        let guard = NetBackupGuard::new(dir.join(BACKUP_FILENAME), backend.clone());

        guard.snapshot_before_tun().expect("snapshot");
        assert!(guard.backup_path().is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(guard.backup_path())
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Simulate TUN changing DNS to 198.18.0.1 and calling snapshot again.
        *backend.current.lock().expect("lock") = DnsSnapshot {
            services: vec![ServiceDnsEntry {
                service: "Wi-Fi".to_string(),
                servers: vec!["198.18.0.1".to_string()],
            }],
        };
        guard
            .snapshot_before_tun()
            .expect("second snapshot must preserve original");

        let restored = guard.restore_if_present().expect("restore");
        assert!(restored);
        assert!(!guard.backup_path().exists());
        assert_eq!(*backend.current.lock().expect("lock"), original);

        // Second restore is a clean noop.
        assert!(!guard.restore_if_present().expect("noop restore"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_on_startup_restores_backup_file_and_detects_stale_tun_dns() {
        let dir = temp_dir("recover");
        let original = DnsSnapshot {
            services: vec![ServiceDnsEntry {
                service: "Ethernet".to_string(),
                servers: vec!["9.9.9.9".to_string()],
            }],
        };
        let backend = Arc::new(MockNetBackend::new(original.clone()));
        let guard = NetBackupGuard::new(dir.join(BACKUP_FILENAME), backend.clone());

        guard.snapshot_before_tun().expect("snapshot");
        *backend.current.lock().expect("lock") = DnsSnapshot {
            services: vec![ServiceDnsEntry {
                service: "Ethernet".to_string(),
                servers: vec!["172.19.0.1".to_string()],
            }],
        };
        assert!(guard.recover_on_startup().expect("recover from file"));
        assert_eq!(*backend.current.lock().expect("lock"), original);

        // Now simulate missing backup file with leftover 198.18.0.1 / 172.19.0.1 DNS.
        for stale_ip in ["198.18.0.1", "172.19.0.1"] {
            *backend.current.lock().expect("lock") = DnsSnapshot {
                services: vec![
                    ServiceDnsEntry {
                        service: "Wi-Fi".to_string(),
                        servers: vec![stale_ip.to_string()],
                    },
                    ServiceDnsEntry {
                        service: "USB".to_string(),
                        servers: vec!["223.5.5.5".to_string()],
                    },
                ],
            };
            assert!(guard
                .recover_on_startup()
                .expect("recover stale without file"));
            let calls = backend.restored.lock().expect("lock");
            let last = calls.last().expect("restore called");
            assert_eq!(last.services.len(), 1);
            assert_eq!(last.services[0].service, "Wi-Fi");
            assert!(last.services[0].servers.is_empty());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_backup_file() {
        let dir = temp_dir("symlink");
        let target = dir.join("target.json");
        fs::write(&target, b"{}").expect("write target");
        let link = dir.join(BACKUP_FILENAME);
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let backend = Arc::new(MockNetBackend::new(DnsSnapshot::default()));
        let guard = NetBackupGuard::new(link, backend);
        assert!(guard.snapshot_before_tun().is_err());
        assert!(guard.restore_if_present().is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
