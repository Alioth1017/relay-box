//! Cross-platform system proxy management with transactional backup and
//! stale-PID crash recovery.

pub mod linux;
pub mod macos;
pub mod windows;

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors returned by system proxy configuration and recovery operations.
#[derive(Debug, Error)]
pub enum SysProxyError {
    #[error("invalid system proxy configuration: {0}")]
    InvalidConfig(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("command failed: {0}")]
    CommandFailed(String),
    #[error("platform error: {0}")]
    Platform(String),
}

/// Desired OS-level HTTP/HTTPS/SOCKS proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxyConfig {
    pub enable: bool,
    pub host: String,
    pub http_port: u16,
    pub socks_port: u16,
    pub bypass: Vec<String>,
}

/// Default loopback, link-local, and RFC 1918 bypass entries.
pub fn default_bypass_list() -> Vec<String> {
    vec![
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "::1".to_string(),
        "*.local".to_string(),
        "10.0.0.0/8".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
    ]
}

/// Validate a [`SystemProxyConfig`] before persisting snapshots or invoking OS backends.
pub fn validate_proxy_config(cfg: &SystemProxyConfig) -> Result<(), SysProxyError> {
    if !cfg.enable {
        return Ok(());
    }
    if cfg.host.is_empty() {
        return Err(SysProxyError::InvalidConfig(
            "host must not be empty".to_string(),
        ));
    }
    if cfg
        .host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == ';' || c == '=')
    {
        return Err(SysProxyError::InvalidConfig(
            "host must not contain whitespace, control characters, ';' or '='".to_string(),
        ));
    }
    if cfg.http_port == 0 {
        return Err(SysProxyError::InvalidConfig(
            "http_port must be greater than 0".to_string(),
        ));
    }
    if cfg.socks_port == 0 {
        return Err(SysProxyError::InvalidConfig(
            "socks_port must be greater than 0".to_string(),
        ));
    }
    for entry in &cfg.bypass {
        if entry
            .chars()
            .any(|c| c.is_control() || c == '\n' || c == '\r')
        {
            return Err(SysProxyError::InvalidConfig(
                "bypass entries must not contain control characters".to_string(),
            ));
        }
    }
    Ok(())
}

/// Saved proxy settings for a single macOS network service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceProxyState {
    pub service: String,
    pub web_enabled: bool,
    pub web_host: String,
    pub web_port: u16,
    pub secure_enabled: bool,
    pub secure_host: String,
    pub secure_port: u16,
    pub socks_enabled: bool,
    pub socks_host: String,
    pub socks_port: u16,
    pub bypass: Vec<String>,
}

/// Platform-specific snapshot of OS proxy settings captured before applying overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "platform")]
pub enum ProxySnapshot {
    Macos {
        services: Vec<ServiceProxyState>,
    },
    Windows {
        enabled: bool,
        server: String,
        override_list: String,
    },
    Linux {
        mode: String,
        http_host: String,
        http_port: u16,
        https_host: String,
        https_port: u16,
        socks_host: String,
        socks_port: u16,
        ignore_hosts: Vec<String>,
    },
    Noop,
}

/// Transactional backup record written before mutating system proxy settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyBackupRecord {
    pub owner_pid: u32,
    pub owner_start_ts: u64,
    pub previous: ProxySnapshot,
}

/// OS backend abstraction for snapshotting, applying, and restoring system proxy settings.
pub trait ProxyBackend: Send + Sync {
    fn snapshot(&self) -> Result<ProxySnapshot, SysProxyError>;
    fn apply(&self, cfg: &SystemProxyConfig) -> Result<(), SysProxyError>;
    fn restore(&self, snapshot: &ProxySnapshot) -> Result<(), SysProxyError>;
}

/// No-op backend used on unsupported platforms or headless sessions.
#[derive(Debug, Default)]
pub struct NoopBackend;

impl ProxyBackend for NoopBackend {
    fn snapshot(&self) -> Result<ProxySnapshot, SysProxyError> {
        Ok(ProxySnapshot::Noop)
    }

    fn apply(&self, _cfg: &SystemProxyConfig) -> Result<(), SysProxyError> {
        Ok(())
    }

    fn restore(&self, _snapshot: &ProxySnapshot) -> Result<(), SysProxyError> {
        Ok(())
    }
}

/// Return the default [`ProxyBackend`] for the current operating system.
pub fn default_backend() -> Box<dyn ProxyBackend> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacosBackend)
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsBackend)
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxBackend::detect())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Box::new(NoopBackend)
    }
}

/// Best-effort check for whether a process ID is currently alive.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return false;
        };
        // SAFETY: kill(pid, 0) sends no signal and only checks existence/permissions.
        let rc = unsafe { libc::kill(raw_pid, 0) };
        if rc == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: OpenProcess returns null on failure; valid handles are closed before return.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        unsafe { CloseHandle(handle) };
        ok != 0 && exit_code == STILL_ACTIVE as u32
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

fn current_unix_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn reject_symlink(path: &Path) -> Result<(), SysProxyError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(SysProxyError::InvalidConfig(format!(
            "refusing to follow symlink at {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SysProxyError::Io(err)),
    }
}

fn write_backup_atomic(path: &Path, record: &ProxyBackupRecord) -> Result<(), SysProxyError> {
    reject_symlink(path)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }

    let payload = serde_json::to_vec_pretty(record)?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("proxy_backup.json");
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts.open(&tmp_path)?;
    let write_res = (|| -> Result<(), SysProxyError> {
        file.write_all(&payload)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);

    reject_symlink(path)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SysProxyError::Io(err));
    }
    Ok(())
}

fn read_backup(path: &Path) -> Result<Option<ProxyBackupRecord>, SysProxyError> {
    reject_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(SysProxyError::Io(err)),
    };
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let record: ProxyBackupRecord = serde_json::from_slice(&buf)?;
    Ok(Some(record))
}

fn remove_backup_if_exists(path: &Path) -> Result<(), SysProxyError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SysProxyError::Io(err)),
    }
}

/// Transactional guard that persists original proxy state before applying
/// changes and restores it cleanly on disable or crash recovery.
pub struct SysProxyGuard {
    backup_path: PathBuf,
    backend: Box<dyn ProxyBackend>,
    pid_alive_fn: Box<dyn Fn(u32) -> bool + Send + Sync>,
    op_lock: std::sync::Mutex<()>,
}

impl SysProxyGuard {
    /// Construct a guard backed by the current OS proxy backend.
    pub fn new(backup_path: PathBuf) -> Self {
        Self::with_backend(backup_path, default_backend())
    }

    /// Construct a guard with an injected [`ProxyBackend`] (useful for tests).
    pub fn with_backend(backup_path: PathBuf, backend: Box<dyn ProxyBackend>) -> Self {
        Self {
            backup_path,
            backend,
            pid_alive_fn: Box::new(is_pid_alive),
            op_lock: std::sync::Mutex::new(()),
        }
    }

    #[cfg(test)]
    fn with_backend_and_liveness(
        backup_path: PathBuf,
        backend: Box<dyn ProxyBackend>,
        pid_alive_fn: Box<dyn Fn(u32) -> bool + Send + Sync>,
    ) -> Self {
        Self {
            backup_path,
            backend,
            pid_alive_fn,
            op_lock: std::sync::Mutex::new(()),
        }
    }

    /// Return `true` when a regular backup snapshot file currently exists on disk.
    pub fn is_active(&self) -> bool {
        fs::symlink_metadata(&self.backup_path)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
    }

    /// Enable (or disable when `cfg.enable == false`) the system proxy.
    ///
    /// Writes `backup_path` atomically *before* invoking `backend.apply(cfg)`.
    /// Repeated calls while already active preserve the original snapshot.
    /// If `backend.apply(cfg)` fails after creating a new backup, the original
    /// snapshot is restored best-effort and the new backup file is removed.
    pub fn enable(&self, cfg: &SystemProxyConfig) -> Result<(), SysProxyError> {
        validate_proxy_config(cfg)?;
        let _guard = self
            .op_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !cfg.enable {
            let _ = self.disable_locked()?;
            return Ok(());
        }

        reject_symlink(&self.backup_path)?;
        let (created_backup, snapshot_for_rollback) = if !self.backup_path.exists() {
            let previous = self.backend.snapshot()?;
            let record = ProxyBackupRecord {
                owner_pid: std::process::id(),
                owner_start_ts: current_unix_ts(),
                previous: previous.clone(),
            };
            write_backup_atomic(&self.backup_path, &record)?;
            (true, Some(previous))
        } else {
            (false, None)
        };

        if let Err(err) = self.backend.apply(cfg) {
            if created_backup {
                if let Some(prev) = snapshot_for_rollback {
                    let _ = self.backend.restore(&prev);
                }
                let _ = remove_backup_if_exists(&self.backup_path);
            }
            return Err(err);
        }
        Ok(())
    }

    fn disable_locked(&self) -> Result<bool, SysProxyError> {
        let Some(record) = read_backup(&self.backup_path)? else {
            return Ok(false);
        };
        self.backend.restore(&record.previous)?;
        remove_backup_if_exists(&self.backup_path)?;
        Ok(true)
    }

    /// Restore the saved proxy snapshot and remove the backup file.
    /// Returns `Ok(false)` when no backup file exists.
    pub fn disable(&self) -> Result<bool, SysProxyError> {
        let _guard = self
            .op_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.disable_locked()
    }

    /// If a backup exists and its owning PID is no longer alive, restore the
    /// saved snapshot and delete the backup file.
    pub fn recover_if_stale(&self) -> Result<bool, SysProxyError> {
        let _guard = self
            .op_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(record) = read_backup(&self.backup_path)? else {
            return Ok(false);
        };
        if (self.pid_alive_fn)(record.owner_pid) {
            return Ok(false);
        }
        self.backend.restore(&record.previous)?;
        remove_backup_if_exists(&self.backup_path)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct MockState {
        events: Vec<String>,
        snapshot_calls: usize,
        apply_calls: usize,
        restore_calls: usize,
        backup_existed_on_apply: Vec<bool>,
        fail_apply: bool,
        applied_configs: Vec<SystemProxyConfig>,
        restored_snapshots: Vec<ProxySnapshot>,
        snapshot_to_return: Option<ProxySnapshot>,
    }

    struct MockBackend {
        state: Arc<Mutex<MockState>>,
        backup_path: PathBuf,
    }

    impl ProxyBackend for MockBackend {
        fn snapshot(&self) -> Result<ProxySnapshot, SysProxyError> {
            let mut st = self.state.lock().expect("lock mock");
            st.snapshot_calls += 1;
            st.events.push("snapshot".to_string());
            Ok(st.snapshot_to_return.clone().unwrap_or(ProxySnapshot::Noop))
        }

        fn apply(&self, cfg: &SystemProxyConfig) -> Result<(), SysProxyError> {
            let mut st = self.state.lock().expect("lock mock");
            st.apply_calls += 1;
            st.events.push("apply".to_string());
            st.backup_existed_on_apply.push(self.backup_path.is_file());
            if st.fail_apply {
                return Err(SysProxyError::CommandFailed("mock apply failure".into()));
            }
            st.applied_configs.push(cfg.clone());
            Ok(())
        }

        fn restore(&self, snapshot: &ProxySnapshot) -> Result<(), SysProxyError> {
            let mut st = self.state.lock().expect("lock mock");
            st.restore_calls += 1;
            st.events.push("restore".to_string());
            st.restored_snapshots.push(snapshot.clone());
            Ok(())
        }
    }

    fn temp_backup_path(label: &str) -> (PathBuf, PathBuf) {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "relay-box-sysproxy-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let path = dir.join("proxy_backup.json");
        (dir, path)
    }

    fn sample_cfg(http_port: u16, socks_port: u16) -> SystemProxyConfig {
        SystemProxyConfig {
            enable: true,
            host: "127.0.0.1".to_string(),
            http_port,
            socks_port,
            bypass: default_bypass_list(),
        }
    }

    fn sample_snapshot() -> ProxySnapshot {
        ProxySnapshot::Macos {
            services: vec![ServiceProxyState {
                service: "Wi-Fi".to_string(),
                web_enabled: true,
                web_host: "10.0.0.2".to_string(),
                web_port: 8080,
                secure_enabled: false,
                secure_host: String::new(),
                secure_port: 0,
                socks_enabled: false,
                socks_host: String::new(),
                socks_port: 0,
                bypass: vec!["*.internal".to_string()],
            }],
        }
    }

    #[test]
    fn default_bypass_list_contains_expected_entries() {
        let list = default_bypass_list();
        assert_eq!(
            list,
            vec![
                "127.0.0.1",
                "localhost",
                "::1",
                "*.local",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
            ]
        );
    }

    #[test]
    fn validate_proxy_config_rejects_bad_inputs() {
        assert!(validate_proxy_config(&sample_cfg(21810, 21810)).is_ok());

        let disabled_empty = SystemProxyConfig {
            enable: false,
            host: String::new(),
            http_port: 0,
            socks_port: 0,
            bypass: vec![],
        };
        assert!(validate_proxy_config(&disabled_empty).is_ok());

        for bad_host in ["", "127.0.0.1 ", " 127.0.0.1", "127.0.0.1\n", "a;b", "a=b"] {
            let mut cfg = sample_cfg(21810, 21810);
            cfg.host = bad_host.to_string();
            assert!(
                validate_proxy_config(&cfg).is_err(),
                "expected rejection for host {bad_host:?}"
            );
        }

        let mut zero_http = sample_cfg(0, 21810);
        assert!(validate_proxy_config(&zero_http).is_err());
        zero_http.http_port = 21810;
        zero_http.socks_port = 0;
        assert!(validate_proxy_config(&zero_http).is_err());
    }

    #[test]
    fn enable_writes_backup_before_apply_and_disable_restores() {
        let (dir, path) = temp_backup_path("enable-disable");
        let original = sample_snapshot();
        let state = Arc::new(Mutex::new(MockState {
            snapshot_to_return: Some(original.clone()),
            ..Default::default()
        }));
        let guard = SysProxyGuard::with_backend(
            path.clone(),
            Box::new(MockBackend {
                state: Arc::clone(&state),
                backup_path: path.clone(),
            }),
        );

        assert!(!guard.is_active());
        guard.enable(&sample_cfg(21810, 21810)).expect("enable");
        assert!(guard.is_active());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        {
            let st = state.lock().expect("lock");
            assert_eq!(st.events, vec!["snapshot", "apply"]);
            assert_eq!(st.backup_existed_on_apply, vec![true]);
        }

        let restored = guard.disable().expect("disable");
        assert!(restored);
        assert!(!guard.is_active());
        assert!(!guard.disable().expect("second disable noop"));

        {
            let st = state.lock().expect("lock");
            assert_eq!(st.restore_calls, 1);
            assert_eq!(st.restored_snapshots, vec![original]);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn double_enable_preserves_original_snapshot() {
        let (dir, path) = temp_backup_path("double-enable");
        let original = sample_snapshot();
        let state = Arc::new(Mutex::new(MockState {
            snapshot_to_return: Some(original.clone()),
            ..Default::default()
        }));
        let guard = SysProxyGuard::with_backend(
            path.clone(),
            Box::new(MockBackend {
                state: Arc::clone(&state),
                backup_path: path.clone(),
            }),
        );

        guard
            .enable(&sample_cfg(21810, 21810))
            .expect("first enable");
        // Mutate snapshot_to_return to prove a second snapshot is never taken.
        state.lock().expect("lock").snapshot_to_return = Some(ProxySnapshot::Noop);
        guard
            .enable(&sample_cfg(21811, 21811))
            .expect("second enable");

        {
            let st = state.lock().expect("lock");
            assert_eq!(st.snapshot_calls, 1);
            assert_eq!(st.apply_calls, 2);
        }

        assert!(guard.disable().expect("disable"));
        let st = state.lock().expect("lock");
        assert_eq!(st.restored_snapshots, vec![original]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_failure_rolls_back_and_removes_new_backup() {
        let (dir, path) = temp_backup_path("rollback");
        let original = sample_snapshot();
        let state = Arc::new(Mutex::new(MockState {
            fail_apply: true,
            snapshot_to_return: Some(original.clone()),
            ..Default::default()
        }));
        let guard = SysProxyGuard::with_backend(
            path.clone(),
            Box::new(MockBackend {
                state: Arc::clone(&state),
                backup_path: path.clone(),
            }),
        );

        assert!(guard.enable(&sample_cfg(21810, 21810)).is_err());
        assert!(!guard.is_active());

        let st = state.lock().expect("lock");
        assert_eq!(st.events, vec!["snapshot", "apply", "restore"]);
        assert_eq!(st.restored_snapshots, vec![original]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_failure_on_re_enable_keeps_existing_backup() {
        let (dir, path) = temp_backup_path("re-enable-fail");
        let original = sample_snapshot();
        let state = Arc::new(Mutex::new(MockState {
            snapshot_to_return: Some(original.clone()),
            ..Default::default()
        }));
        let guard = SysProxyGuard::with_backend(
            path.clone(),
            Box::new(MockBackend {
                state: Arc::clone(&state),
                backup_path: path.clone(),
            }),
        );

        guard
            .enable(&sample_cfg(21810, 21810))
            .expect("initial enable");
        state.lock().expect("lock").fail_apply = true;
        assert!(guard.enable(&sample_cfg(21812, 21812)).is_err());
        assert!(guard.is_active());
        assert_eq!(state.lock().expect("lock").restore_calls, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_if_stale_respects_owner_liveness() {
        let (dir, path) = temp_backup_path("stale-recovery");
        let original = sample_snapshot();
        let record = ProxyBackupRecord {
            owner_pid: 99_999,
            owner_start_ts: 1_700_000_000,
            previous: original.clone(),
        };
        write_backup_atomic(&path, &record).expect("write backup");

        let state = Arc::new(Mutex::new(MockState::default()));
        let guard_alive = SysProxyGuard::with_backend_and_liveness(
            path.clone(),
            Box::new(MockBackend {
                state: Arc::clone(&state),
                backup_path: path.clone(),
            }),
            Box::new(|_| true),
        );
        assert!(!guard_alive.recover_if_stale().expect("alive check"));
        assert!(path.is_file());
        assert_eq!(state.lock().expect("lock").restore_calls, 0);

        let guard_dead = SysProxyGuard::with_backend_and_liveness(
            path.clone(),
            Box::new(MockBackend {
                state: Arc::clone(&state),
                backup_path: path.clone(),
            }),
            Box::new(|_| false),
        );
        assert!(guard_dead.recover_if_stale().expect("dead check"));
        assert!(!path.is_file());
        assert_eq!(
            state.lock().expect("lock").restored_snapshots,
            vec![original]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_backup_path_is_rejected() {
        let (dir, path) = temp_backup_path("symlink");
        fs::create_dir_all(&dir).expect("mkdir");
        let target = dir.join("real.json");
        fs::write(&target, b"{}").expect("write target");
        std::os::unix::fs::symlink(&target, &path).expect("symlink");

        let state = Arc::new(Mutex::new(MockState::default()));
        let guard = SysProxyGuard::with_backend(
            path.clone(),
            Box::new(MockBackend {
                state,
                backup_path: path,
            }),
        );
        assert!(guard.enable(&sample_cfg(21810, 21810)).is_err());
        assert!(guard.disable().is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
