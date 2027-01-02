//! Strict `sing-box` process runner, SHA-256 verification, and staged config
//! lifecycle management for the privileged helper daemon.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use relay_box_ipc::sanitizer::{sanitize_tun_config, SanitizeOptions, TargetPlatform};
use relay_box_ipc::{CoreMode, CoreStatus, TunCapabilities};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::install::default_install_paths;
use crate::net_backup::NetBackupGuard;
use crate::{constant_time_eq, reject_symlink};

const STAGED_DIRNAME: &str = "staged";
const CACHE_DB_FILENAME: &str = "cache.db";
const CHECK_TIMEOUT: Duration = Duration::from_secs(15);
const STOP_GRACEFUL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_STDERR_LINES: usize = 200;
static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Optional compile-time pinned SHA-256 digest for the `sing-box` binary.
pub const COMPILE_TIME_PINNED_SINGBOX_SHA256: Option<&str> =
    option_env!("RELAY_PINNED_SINGBOX_SHA256");

/// Configuration for [`HelperRunner`].
#[derive(Debug, Clone)]
pub struct HelperRunnerConfig {
    pub sing_box_bin: PathBuf,
    pub runtime_dir: PathBuf,
    pub expected_sha256: Option<String>,
    pub drop_priv_to_nobody: bool,
}

impl HelperRunnerConfig {
    /// Returns the OS-appropriate default root/admin-only runner configuration.
    pub fn default_for_os() -> Self {
        let paths = default_install_paths();
        let expected_sha256 = COMPILE_TIME_PINNED_SINGBOX_SHA256
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Self {
            sing_box_bin: paths.sing_box_bin,
            runtime_dir: paths.runtime_dir,
            expected_sha256,
            drop_priv_to_nobody: true,
        }
    }

    /// Returns the effective SHA-256 pin (compile-time pin takes precedence if set).
    pub fn effective_expected_sha256(&self) -> Option<&str> {
        if let Some(pinned) = COMPILE_TIME_PINNED_SINGBOX_SHA256
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(pinned);
        }
        self.expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

/// Structured error returned by [`HelperRunner::start_tun`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerError {
    pub code: String,
    pub message: String,
}

impl RunnerError {
    fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

#[cfg(windows)]
struct JobObjectGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
unsafe impl Send for JobObjectGuard {}

#[cfg(windows)]
impl JobObjectGuard {
    fn create_kill_on_close() -> Option<Self> {
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                std::ptr::addr_of!(info).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                windows_sys::Win32::Foundation::CloseHandle(handle);
                return None;
            }
            Some(Self(handle))
        }
    }

    fn assign(&self, child: &Child) {
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        if let Some(raw_handle) = child.raw_handle() {
            unsafe {
                let _ = AssignProcessToJobObject(self.0, raw_handle as _);
            }
        }
    }
}

#[cfg(windows)]
impl Drop for JobObjectGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

struct ActiveRun {
    generation: u64,
    pid: u32,
    staged_config: PathBuf,
    child: Option<Child>,
    recent_stderr: Arc<std::sync::Mutex<VecDeque<String>>>,
    #[cfg(windows)]
    _job: Option<JobObjectGuard>,
}

fn push_recent_stderr(buf: &std::sync::Mutex<VecDeque<String>>, line: &str) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut guard) = buf.lock() {
        if guard.len() >= MAX_STDERR_LINES {
            guard.pop_front();
        }
        guard.push_back(trimmed.to_string());
    }
}

fn format_unexpected_exit_error(
    exit: std::process::ExitStatus,
    recent: &VecDeque<String>,
) -> String {
    let tail: Vec<&str> = recent
        .iter()
        .rev()
        .take(3)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if tail.is_empty() {
        format!("sing-box exited unexpectedly: {exit}")
    } else {
        format!(
            "sing-box exited unexpectedly ({exit}): {}",
            tail.join(" | ")
        )
    }
}

struct RunnerState {
    next_generation: u64,
    active: Option<ActiveRun>,
    last_error: Option<String>,
}

/// Manages validation, SHA-256 verification, DNS backup, and lifecycle of a
/// privileged `sing-box` TUN process.
#[derive(Clone)]
pub struct HelperRunner {
    config: HelperRunnerConfig,
    net_backup: NetBackupGuard,
    state: Arc<Mutex<RunnerState>>,
}

impl HelperRunner {
    pub fn new(config: HelperRunnerConfig) -> Self {
        let net_backup = NetBackupGuard::with_default_backend(&config.runtime_dir);
        Self::with_net_backup(config, net_backup)
    }

    pub fn with_net_backup(config: HelperRunnerConfig, net_backup: NetBackupGuard) -> Self {
        Self {
            config,
            net_backup,
            state: Arc::new(Mutex::new(RunnerState {
                next_generation: 1,
                active: None,
                last_error: None,
            })),
        }
    }

    pub fn config(&self) -> &HelperRunnerConfig {
        &self.config
    }

    pub fn net_backup(&self) -> &NetBackupGuard {
        &self.net_backup
    }

    /// Perform startup recovery of any leftover DNS backup or stale TUN DNS entries.
    pub fn recover_on_startup(&self) -> Result<bool, String> {
        self.net_backup.recover_on_startup()
    }

    /// Report live platform, binary, device, and privilege capabilities.
    pub async fn capabilities(&self) -> TunCapabilities {
        let platform_ok = cfg!(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "windows"
        ));
        let bin_ok = self.config.sing_box_bin.is_file();
        let wintun_ok = check_windows_wintun(&self.config.sing_box_bin);
        let dev_tun_ok = check_dev_tun() && wintun_ok;
        let cap_net_admin_ok = check_net_admin_privilege();

        let mut reasons = Vec::new();
        if !platform_ok {
            reasons.push("unsupported OS platform".to_string());
        }
        if !bin_ok {
            reasons.push(format!(
                "sing-box binary missing at {}",
                self.config.sing_box_bin.display()
            ));
        }
        if !wintun_ok {
            reasons.push("wintun.dll missing alongside sing-box.exe".to_string());
        } else if !check_dev_tun() {
            reasons.push("/dev/net/tun device unavailable".to_string());
        }
        if !cap_net_admin_ok {
            reasons.push("helper lacks root/CAP_NET_ADMIN privilege".to_string());
        }

        let capable = platform_ok && bin_ok && dev_tun_ok && cap_net_admin_ok;
        TunCapabilities {
            capable,
            platform_ok,
            dev_tun_ok,
            cap_net_admin_ok,
            helper_installed: true,
            reason: reasons.join("; "),
        }
    }

    /// Return the current lifecycle status of the helper-managed `sing-box` process.
    pub async fn status(&self) -> CoreStatus {
        let mut st = self.state.lock().await;
        if let Some(active) = st.active.as_mut() {
            if let Some(child) = active.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(exit)) => {
                        let staged = active.staged_config.clone();
                        let msg = active
                            .recent_stderr
                            .lock()
                            .map(|buf| format_unexpected_exit_error(exit, &buf))
                            .unwrap_or_else(|_| format!("sing-box exited unexpectedly: {exit}"));
                        st.active = None;
                        st.last_error = Some(msg.clone());
                        drop(st);
                        let _ = fs::remove_file(staged);
                        let _ = self.net_backup.restore_if_present();
                        return CoreStatus {
                            mode: CoreMode::Stopped,
                            running: false,
                            pid: None,
                            last_error: Some(msg),
                            recent_logs: Vec::new(),
                        };
                    }
                    Ok(None) => {
                        let recent_logs = active
                            .recent_stderr
                            .lock()
                            .map(|buf| buf.iter().cloned().collect())
                            .unwrap_or_default();
                        return CoreStatus {
                            mode: CoreMode::HelperTun,
                            running: true,
                            pid: Some(active.pid),
                            last_error: st.last_error.clone(),
                            recent_logs,
                        };
                    }
                    Err(err) => {
                        let msg = format!("failed to poll sing-box status: {err}");
                        let staged = active.staged_config.clone();
                        st.active = None;
                        st.last_error = Some(msg.clone());
                        drop(st);
                        let _ = fs::remove_file(staged);
                        let _ = self.net_backup.restore_if_present();
                        return CoreStatus {
                            mode: CoreMode::Stopped,
                            running: false,
                            pid: None,
                            last_error: Some(msg),
                            recent_logs: Vec::new(),
                        };
                    }
                }
            } else {
                let recent_logs = active
                    .recent_stderr
                    .lock()
                    .map(|buf| buf.iter().cloned().collect())
                    .unwrap_or_default();
                return CoreStatus {
                    mode: CoreMode::HelperTun,
                    running: true,
                    pid: Some(active.pid),
                    last_error: st.last_error.clone(),
                    recent_logs,
                };
            }
        }
        CoreStatus {
            mode: CoreMode::Stopped,
            running: false,
            pid: None,
            last_error: st.last_error.clone(),
            recent_logs: Vec::new(),
        }
    }

    /// Sanitize, verify, check, back up DNS, and launch `sing-box` in TUN mode.
    pub async fn start_tun(&self, raw_config_json: &str) -> Result<CoreStatus, RunnerError> {
        let cache_db_path = self.config.runtime_dir.join(CACHE_DB_FILENAME);
        let opts = SanitizeOptions {
            helper_cache_db_path: cache_db_path.to_string_lossy().into_owned(),
            platform: current_target_platform(),
            require_tun_inbound: true,
        };
        let sanitized = sanitize_tun_config(raw_config_json.as_bytes(), &opts)
            .map_err(|err| RunnerError::new("config_rejected", err.to_string()))?;

        if !self.config.sing_box_bin.is_file() {
            return Err(RunnerError::new(
                "binary_missing",
                format!(
                    "sing-box binary not found at {}",
                    self.config.sing_box_bin.display()
                ),
            ));
        }

        if cfg!(target_os = "windows") && !check_windows_wintun(&self.config.sing_box_bin) {
            return Err(RunnerError::new(
                "wintun_missing",
                "wintun.dll must be co-located next to sing-box.exe",
            ));
        }

        if let Some(expected_hex) = self.config.effective_expected_sha256() {
            verify_file_sha256_opened(&self.config.sing_box_bin, expected_hex)
                .map_err(|err| RunnerError::new("integrity_check_failed", err))?;
        }

        let staged_dir = self.config.runtime_dir.join(STAGED_DIRNAME);
        ensure_private_dir(&staged_dir).map_err(|err| RunnerError::new("staging_failed", err))?;
        let staged_cfg = write_staged_config(&staged_dir, &sanitized)
            .map_err(|err| RunnerError::new("staging_failed", err))?;

        // Run `sing-box check -c <staged_cfg>` with cleared environment and dropped privs if root.
        let check_res = run_singbox_check(
            &self.config.sing_box_bin,
            &staged_cfg,
            self.config.drop_priv_to_nobody,
        )
        .await;
        if let Err(err) = check_res {
            let _ = fs::remove_file(&staged_cfg);
            return Err(RunnerError::new("config_check_failed", err));
        }

        // Stop any existing managed TUN child before starting the replacement.
        let _ = self.stop_tun().await;

        if let Err(err) = self.net_backup.snapshot_before_tun() {
            let _ = fs::remove_file(&staged_cfg);
            return Err(RunnerError::new("dns_backup_failed", err));
        }

        let mut cmd = Command::new(&self.config.sing_box_bin);
        cmd.arg("run")
            .arg("-c")
            .arg(&staged_cfg)
            .arg("--disable-color")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(unix)]
        cmd.env("PATH", "/usr/sbin:/sbin:/usr/bin:/bin");

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                let _ = fs::remove_file(&staged_cfg);
                let _ = self.net_backup.restore_if_present();
                return Err(RunnerError::new(
                    "spawn_failed",
                    format!("failed to spawn sing-box: {err}"),
                ));
            }
        };

        #[cfg(windows)]
        let job = {
            let j = JobObjectGuard::create_kill_on_close();
            if let Some(ref guard) = j {
                guard.assign(&child);
            }
            j
        };

        let pid = child.id().unwrap_or(0);
        let recent_stderr = Arc::new(std::sync::Mutex::new(VecDeque::with_capacity(
            MAX_STDERR_LINES,
        )));
        if let Some(stderr) = child.stderr.take() {
            let stderr_buf = Arc::clone(&recent_stderr);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        push_recent_stderr(&stderr_buf, trimmed);
                        eprintln!("[sing-box-tun] {trimmed}");
                    }
                }
            });
        }

        let generation = {
            let mut st = self.state.lock().await;
            let gen_id = st.next_generation;
            st.next_generation = st.next_generation.wrapping_add(1);
            st.last_error = None;
            st.active = Some(ActiveRun {
                generation: gen_id,
                pid,
                staged_config: staged_cfg.clone(),
                child: Some(child),
                recent_stderr,
                #[cfg(windows)]
                _job: job,
            });
            gen_id
        };

        // Monitor unexpected exit to unlink staged config and restore OS DNS.
        let runner = self.clone();
        tokio::spawn(async move {
            runner.monitor_generation(generation).await;
        });

        Ok(CoreStatus {
            mode: CoreMode::HelperTun,
            running: true,
            pid: if pid > 0 { Some(pid) } else { None },
            last_error: None,
            recent_logs: Vec::new(),
        })
    }

    async fn monitor_generation(&self, generation: u64) {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let cleanup = {
                let mut st = self.state.lock().await;
                let Some(active) = st.active.as_mut() else {
                    return;
                };
                if active.generation != generation {
                    return;
                }
                match active.child.as_mut() {
                    Some(child) => match child.try_wait() {
                        Ok(Some(exit)) => {
                            let staged = active.staged_config.clone();
                            let msg = active
                                .recent_stderr
                                .lock()
                                .map(|buf| format_unexpected_exit_error(exit, &buf))
                                .unwrap_or_else(|_| {
                                    format!("sing-box exited unexpectedly: {exit}")
                                });
                            st.active = None;
                            st.last_error = Some(msg);
                            Some(staged)
                        }
                        Ok(None) => None,
                        Err(err) => {
                            let staged = active.staged_config.clone();
                            st.active = None;
                            st.last_error = Some(format!("sing-box wait failed: {err}"));
                            Some(staged)
                        }
                    },
                    None => return,
                }
            };
            if let Some(staged) = cleanup {
                let _ = fs::remove_file(staged);
                let _ = self.net_backup.restore_if_present();
                return;
            }
        }
    }

    /// Stop the running TUN child (if any), unlink staged config, and restore DNS.
    pub async fn stop_tun(&self) -> Result<CoreStatus, String> {
        let active_opt = {
            let mut st = self.state.lock().await;
            st.next_generation = st.next_generation.wrapping_add(1);
            st.active.take()
        };

        if let Some(mut active) = active_opt {
            if let Some(mut child) = active.child.take() {
                terminate_child(&mut child).await;
            }
            let _ = fs::remove_file(&active.staged_config);
        }

        let restore_res = self.net_backup.restore_if_present();
        let last_error = match &restore_res {
            Ok(_) => None,
            Err(err) => Some(err.clone()),
        };
        self.state.lock().await.last_error = last_error.clone();
        restore_res?;

        Ok(CoreStatus {
            mode: CoreMode::Stopped,
            running: false,
            pid: None,
            last_error: None,
            recent_logs: Vec::new(),
        })
    }
}

/// Open `path` without following symlinks (Unix `O_NOFOLLOW`) or allowing
/// concurrent writes/deletes (Windows `FILE_SHARE_READ`), hash the open handle
/// with SHA-256, and compare against `expected_hex` in constant time.
pub fn verify_file_sha256_opened(path: &Path, expected_hex: &str) -> Result<String, String> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected SHA-256 digest must be exactly 64 hex characters".to_string());
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
        opts.share_mode(FILE_SHARE_READ);
    }

    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to open {} for verification: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat opened file {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
        return Err(format!(
            "SHA-256 mismatch for {}: expected {expected}, got {actual}",
            path.display()
        ));
    }
    Ok(actual)
}

fn current_target_platform() -> TargetPlatform {
    if cfg!(target_os = "macos") {
        TargetPlatform::MacOs
    } else if cfg!(target_os = "windows") {
        TargetPlatform::Windows
    } else {
        TargetPlatform::Linux
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    reject_symlink(dir)?;
    fs::create_dir_all(dir).map_err(|e| format!("failed to create dir {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to chmod 0700 {}: {e}", dir.display()))?;
    }
    Ok(())
}

fn write_staged_config(staged_dir: &Path, payload: &[u8]) -> Result<PathBuf, String> {
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = staged_dir.join(format!("tun-{}-{seq}.json", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts
        .open(&path)
        .map_err(|e| format!("failed to create staged config {}: {e}", path.display()))?;
    let res = (|| -> io::Result<()> {
        file.write_all(payload)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = res {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(format!("failed to write staged config: {err}"));
    }
    Ok(path)
}

async fn run_singbox_check(
    sing_box_bin: &Path,
    staged_cfg: &Path,
    drop_priv_to_nobody: bool,
) -> Result<(), String> {
    #[cfg(unix)]
    let mut check_copy: Option<(PathBuf, PathBuf)> = None;
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut effective_cfg = staged_cfg.to_path_buf();

    let mut cmd = Command::new(sing_box_bin);

    #[cfg(unix)]
    if drop_priv_to_nobody {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

            let (uid, gid) = lookup_nobody_ids().ok_or_else(|| {
                "cannot locate 'nobody' user for unprivileged sing-box check".to_string()
            })?;

            // Create a dedicated directory owned by root:nobody (0750) and a 0640 copy so
            // `nobody` can read only this single config without weakening `staged/` (0700).
            let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let parent = staged_cfg.parent().unwrap_or_else(|| Path::new("/tmp"));
            let check_dir = parent.parent().unwrap_or(parent).join(format!(
                "check-{}-{}",
                std::process::id(),
                seq
            ));
            fs::create_dir_all(&check_dir)
                .map_err(|e| format!("failed to create check dir: {e}"))?;
            let dir_c = CString::new(check_dir.as_os_str().as_bytes())
                .map_err(|_| "check dir path contains NUL byte".to_string())?;
            // SAFETY: valid NUL-terminated path created above.
            if unsafe { libc::chown(dir_c.as_ptr(), 0, gid) } != 0 {
                let _ = fs::remove_dir_all(&check_dir);
                return Err("failed to chown check dir for unprivileged check".to_string());
            }
            fs::set_permissions(&check_dir, fs::Permissions::from_mode(0o750))
                .map_err(|e| format!("failed to chmod check dir: {e}"))?;

            let cfg_bytes = fs::read(staged_cfg)
                .map_err(|e| format!("failed to read staged config for check: {e}"))?;
            let copy_path = check_dir.join("config.json");
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o640)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&copy_path)
                .map_err(|e| format!("failed to create check config copy: {e}"))?;
            if let Err(e) = f.write_all(&cfg_bytes) {
                drop(f);
                let _ = fs::remove_dir_all(&check_dir);
                return Err(format!("failed to write check config copy: {e}"));
            }
            drop(f);
            let file_c = CString::new(copy_path.as_os_str().as_bytes())
                .map_err(|_| "check config path contains NUL byte".to_string())?;
            // SAFETY: valid NUL-terminated path created above.
            if unsafe { libc::chown(file_c.as_ptr(), 0, gid) } != 0 {
                let _ = fs::remove_dir_all(&check_dir);
                return Err("failed to chown check config for unprivileged check".to_string());
            }

            effective_cfg = copy_path.clone();
            check_copy = Some((check_dir, copy_path));

            // Drop supplementary groups, primary GID, then UID in strict POSIX order while
            // still root (Rust's Command::uid/gid runs BEFORE pre_exec, which causes
            // setgroups() to fail with EPERM).
            // SAFETY: setgroups/setgid/setuid/geteuid/getegid are async-signal-safe on Unix.
            unsafe {
                cmd.pre_exec(move || {
                    let gids = [gid as libc::gid_t];
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    let rc_groups = libc::setgroups(1, gids.as_ptr());
                    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                    let rc_groups = 0;
                    if rc_groups != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::setgid(gid) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::setuid(uid) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::geteuid() != uid || libc::getegid() != gid {
                        return Err(io::Error::from_raw_os_error(libc::EPERM));
                    }
                    Ok(())
                });
            }
        }
    }
    #[cfg(not(unix))]
    let _ = drop_priv_to_nobody;

    cmd.arg("check")
        .arg("-c")
        .arg(&effective_cfg)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let check_result = tokio::time::timeout(CHECK_TIMEOUT, cmd.output()).await;
    #[cfg(unix)]
    if let Some((check_dir, copy_path)) = check_copy {
        let _ = fs::remove_file(copy_path);
        let _ = fs::remove_dir_all(check_dir);
    }
    let out = check_result
        .map_err(|_| "sing-box check timed out".to_string())?
        .map_err(|e| format!("failed to execute sing-box check: {e}"))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!("sing-box check exited with {}", out.status)
        } else {
            format!("sing-box check failed: {detail}")
        });
    }
    Ok(())
}

#[cfg(unix)]
fn lookup_nobody_ids() -> Option<(u32, u32)> {
    // SAFETY: static NUL-terminated ASCII string passed to getpwnam.
    unsafe {
        let pw = libc::getpwnam(c"nobody".as_ptr());
        if pw.is_null() {
            None
        } else {
            Some(((*pw).pw_uid, (*pw).pw_gid))
        }
    }
}

async fn terminate_child(child: &mut Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        if let Ok(raw_pid) = i32::try_from(pid) {
            // SAFETY: sends SIGTERM only to the child process we spawned.
            unsafe {
                libc::kill(raw_pid, libc::SIGTERM);
            }
        }
        if tokio::time::timeout(STOP_GRACEFUL_TIMEOUT, child.wait())
            .await
            .is_ok()
        {
            return;
        }
    }
    let _ = child.kill().await;
    let _ = tokio::time::timeout(STOP_GRACEFUL_TIMEOUT, child.wait()).await;
}

fn check_windows_wintun(sing_box_bin: &Path) -> bool {
    if !cfg!(target_os = "windows") {
        return true;
    }
    sing_box_bin
        .parent()
        .map(|dir| dir.join("wintun.dll").is_file())
        .unwrap_or(false)
}

fn check_dev_tun() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new("/dev/net/tun").exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

fn check_net_admin_privilege() -> bool {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() == 0 } {
            return true;
        }
        const CAP_NET_ADMIN_BIT: u64 = 1u64 << 12;
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(hex_val) = line.strip_prefix("CapEff:") {
                    if let Ok(mask) = u64::from_str_radix(hex_val.trim(), 16) {
                        return (mask & CAP_NET_ADMIN_BIT) != 0;
                    }
                }
            }
        }
        false
    }
    #[cfg(target_os = "windows")]
    {
        true
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "relay-box-runner-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn verify_file_sha256_opened_matches_and_rejects_mismatch() {
        let dir = temp_dir("sha256");
        let file = dir.join("sing-box");
        let content = b"fake-sing-box-binary-bytes";
        fs::write(&file, content).expect("write file");
        let expected = hex::encode(Sha256::digest(content));

        let got = verify_file_sha256_opened(&file, &expected.to_ascii_uppercase())
            .expect("digest should match");
        assert_eq!(got, expected);

        let wrong = "0".repeat(64);
        assert!(verify_file_sha256_opened(&file, &wrong).is_err());
        assert!(verify_file_sha256_opened(&file, "not-a-digest").is_err());

        #[cfg(unix)]
        {
            let link = dir.join("sing-box-link");
            std::os::unix::fs::symlink(&file, &link).expect("symlink");
            assert!(verify_file_sha256_opened(&link, &expected).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_staged_config_creates_private_file() {
        let dir = temp_dir("staged");
        let staged_dir = dir.join("staged");
        ensure_private_dir(&staged_dir).expect("ensure dir");
        let cfg = write_staged_config(&staged_dir, br#"{"log":{}}"#).expect("write staged");
        assert!(cfg.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dmode = fs::metadata(&staged_dir)
                .expect("dmeta")
                .permissions()
                .mode()
                & 0o777;
            let fmode = fs::metadata(&cfg).expect("fmeta").permissions().mode() & 0o777;
            assert_eq!(dmode, 0o700);
            assert_eq!(fmode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recent_stderr_buffer_is_bounded_and_formats_tail() {
        let buf = std::sync::Mutex::new(VecDeque::new());
        for i in 0..(MAX_STDERR_LINES + 5) {
            push_recent_stderr(&buf, &format!("line {i}"));
        }
        let guard = buf.lock().unwrap();
        assert_eq!(guard.len(), MAX_STDERR_LINES);
        assert_eq!(guard.front().map(String::as_str), Some("line 5"));

        #[cfg(unix)]
        let status = std::process::Command::new("sh")
            .args(["-c", "exit 1"])
            .status()
            .expect("exit status");
        #[cfg(windows)]
        let status = std::process::Command::new("cmd")
            .args(["/C", "exit 1"])
            .status()
            .expect("exit status");

        let empty = VecDeque::new();
        let msg_empty = format_unexpected_exit_error(status, &empty);
        assert!(msg_empty.starts_with("sing-box exited unexpectedly:"));

        let msg_tail = format_unexpected_exit_error(status, &guard);
        let expected_tail = format!(
            "line {} | line {} | line {}",
            MAX_STDERR_LINES + 2,
            MAX_STDERR_LINES + 3,
            MAX_STDERR_LINES + 4
        );
        assert!(msg_tail.contains(&expected_tail));
    }

    #[cfg(unix)]
    #[test]
    fn lookup_nobody_ids_succeeds_on_unix() {
        let ids = lookup_nobody_ids();
        assert!(ids.is_some(), "expected 'nobody' user to exist on Unix");
        let (uid, _gid) = ids.unwrap();
        assert_ne!(uid, 0, "'nobody' UID must be non-root");
    }
}
