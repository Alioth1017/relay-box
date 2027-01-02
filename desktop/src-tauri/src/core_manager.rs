use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use relay_box_ipc::framing::{read_json_frame, write_json_frame};
use relay_box_ipc::{CoreMode, HelperRequest, HelperResponse, TunCapabilities};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::config::{constant_time_eq, random_hex_token_32, redact_line};

const MAX_LOG_LINES: usize = 1000;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_GRACEFUL_TIMEOUT: Duration = Duration::from_secs(5);
const HELPER_QUERY_TIMEOUT: Duration = Duration::from_millis(2500);
const HELPER_ACTION_TIMEOUT: Duration = Duration::from_secs(15);
const TUN_CAP_CACHE_TTL: Duration = Duration::from_secs(15);
const MAX_RELAY_LOG_BYTES: u64 = 5 * 1024 * 1024;
static RELAY_LOG_WRITES: AtomicU64 = AtomicU64::new(0);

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

struct ManagedCore {
    mode: CoreMode,
    child: Option<Child>,
    pid: Option<u32>,
    last_error: Option<String>,
    #[cfg(windows)]
    _job: Option<JobObjectGuard>,
}

impl Default for ManagedCore {
    fn default() -> Self {
        Self {
            mode: CoreMode::Stopped,
            child: None,
            pid: None,
            last_error: None,
            #[cfg(windows)]
            _job: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CoreStatusPayload {
    pub running: bool,
    pub pid: Option<u32>,
    pub mode: &'static str,
}

/// Default OS-native IPC path for the privileged `relay-box-helper` daemon.
pub fn default_helper_socket_path() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/var/run/relay-box/helper.sock")
    } else if cfg!(target_os = "windows") {
        PathBuf::from(r"\\.\pipe\relay-box-helper-v1")
    } else {
        PathBuf::from("/run/relay-box/helper.sock")
    }
}

/// Returns the fallback TUN capability report when the privileged helper is unreachable.
pub fn default_tun_capabilities() -> TunCapabilities {
    let platform_ok = cfg!(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "windows"
    ));
    TunCapabilities {
        capable: false,
        platform_ok,
        dev_tun_ok: false,
        cap_net_admin_ok: false,
        helper_installed: false,
        reason: "Privileged TUN helper is not installed or not running".to_string(),
    }
}

/// Returns `true` if the `sing-box` JSON config defines at least one `tun` inbound.
pub fn config_has_tun_inbound(raw_json: &str) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        return false;
    };
    val.get("inbounds")
        .and_then(Value::as_array)
        .is_some_and(|inbounds| {
            inbounds.iter().any(|item| {
                item.as_object().is_some_and(|obj| {
                    obj.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case("type")
                            && v.as_str().is_some_and(|t| t.eq_ignore_ascii_case("tun"))
                    })
                })
            })
        })
}

/// Strip `reuse_addr` keys from `inbounds[*]` before passing a TUN config to the
/// privileged helper sanitizer, leaving `<data_dir>/config.json` untouched on disk.
pub fn strip_inbound_reuse_addr(raw_json: &str) -> Result<String, String> {
    let mut val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid config.json: {e}"))?;
    if let Some(inbounds) = val.get_mut("inbounds").and_then(Value::as_array_mut) {
        for item in inbounds.iter_mut() {
            if let Some(obj) = item.as_object_mut() {
                let keys_to_remove: Vec<String> = obj
                    .keys()
                    .filter(|k| k.eq_ignore_ascii_case("reuse_addr"))
                    .cloned()
                    .collect();
                for key in keys_to_remove {
                    obj.remove(&key);
                }
            }
        }
    }
    serde_json::to_string(&val).map_err(|e| format!("failed to serialize sanitized config: {e}"))
}

/// Send one length-prefixed request over OS-native IPC to the privileged helper.
pub async fn send_helper_request(
    socket_path: &Path,
    request: &HelperRequest,
    timeout: Duration,
) -> Result<HelperResponse, String> {
    tokio::time::timeout(timeout, send_helper_request_inner(socket_path, request))
        .await
        .map_err(|_| format!("helper IPC timed out after {}ms", timeout.as_millis()))?
}

#[cfg(unix)]
async fn send_helper_request_inner(
    socket_path: &Path,
    request: &HelperRequest,
) -> Result<HelperResponse, String> {
    let mut stream = tokio::net::UnixStream::connect(socket_path)
        .await
        .map_err(|e| format!("helper IPC connect failed ({}): {e}", socket_path.display()))?;
    write_json_frame(&mut stream, request)
        .await
        .map_err(|e| format!("helper IPC write failed: {e}"))?;
    read_json_frame(&mut stream)
        .await
        .map_err(|e| format!("helper IPC read failed: {e}"))
}

#[cfg(windows)]
async fn send_helper_request_inner(
    socket_path: &Path,
    request: &HelperRequest,
) -> Result<HelperResponse, String> {
    use tokio::net::windows::named_pipe::ClientOptions;

    let mut client = ClientOptions::new()
        .open(socket_path)
        .map_err(|e| format!("helper pipe open failed ({}): {e}", socket_path.display()))?;
    write_json_frame(&mut client, request)
        .await
        .map_err(|e| format!("helper pipe write failed: {e}"))?;
    read_json_frame(&mut client)
        .await
        .map_err(|e| format!("helper pipe read failed: {e}"))
}

/// Single owner of the local `sing-box` child process and its loopback control server.
#[derive(Clone)]
pub struct CoreManager {
    inner: Arc<CoreManagerInner>,
}

struct CoreManagerInner {
    data_dir: PathBuf,
    runtime_dir: PathBuf,
    sing_box_bin: StdMutex<Option<PathBuf>>,
    helper_socket_path: StdMutex<PathBuf>,
    token: String,
    port: u16,
    transition_lock: Mutex<()>,
    state: Mutex<ManagedCore>,
    user_disconnected: AtomicBool,
    cached_tun_caps: Mutex<Option<(tokio::time::Instant, TunCapabilities)>>,
    logs: Arc<StdMutex<VecDeque<String>>>,
    last_helper_log_line: StdMutex<Option<String>>,
    app_handle: StdMutex<Option<AppHandle>>,
    server_task: StdMutex<Option<JoinHandle<()>>>,
}

impl CoreManager {
    pub async fn start_server(
        data_dir: PathBuf,
        runtime_dir: PathBuf,
        sing_box_bin: Option<PathBuf>,
    ) -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let token = random_hex_token_32();
        let inner = Arc::new(CoreManagerInner {
            data_dir,
            runtime_dir,
            sing_box_bin: StdMutex::new(sing_box_bin),
            helper_socket_path: StdMutex::new(default_helper_socket_path()),
            token,
            port,
            transition_lock: Mutex::new(()),
            state: Mutex::new(ManagedCore::default()),
            user_disconnected: AtomicBool::new(false),
            cached_tun_caps: Mutex::new(None),
            logs: Arc::new(StdMutex::new(VecDeque::with_capacity(MAX_LOG_LINES))),
            last_helper_log_line: StdMutex::new(None),
            app_handle: StdMutex::new(None),
            server_task: StdMutex::new(None),
        });

        let mgr = Self {
            inner: Arc::clone(&inner),
        };
        let task_mgr = mgr.clone();
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _peer)) => {
                        let req_mgr = task_mgr.clone();
                        tokio::spawn(async move {
                            let _ = handle_http_connection(stream, req_mgr).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        });
        if let Ok(mut slot) = inner.server_task.lock() {
            *slot = Some(handle);
        }
        Ok(mgr)
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.inner.port)
    }

    pub fn token(&self) -> &str {
        &self.inner.token
    }

    pub fn set_app_handle(&self, handle: AppHandle) {
        if let Ok(mut slot) = self.inner.app_handle.lock() {
            *slot = Some(handle);
        }
    }

    pub fn set_sing_box_bin(&self, path: Option<PathBuf>) {
        if let Ok(mut slot) = self.inner.sing_box_bin.lock() {
            *slot = path;
        }
    }

    pub fn helper_socket_path(&self) -> PathBuf {
        self.inner
            .helper_socket_path
            .lock()
            .map(|p| p.clone())
            .unwrap_or_else(|_| default_helper_socket_path())
    }

    pub fn set_helper_socket_path(&self, path: PathBuf) {
        if let Ok(mut slot) = self.inner.helper_socket_path.lock() {
            *slot = path;
        }
    }

    pub fn set_user_disconnected(&self, disconnected: bool) {
        self.inner
            .user_disconnected
            .store(disconnected, Ordering::SeqCst);
    }

    pub fn is_user_disconnected(&self) -> bool {
        self.inner.user_disconnected.load(Ordering::SeqCst)
    }

    pub async fn invalidate_tun_capabilities_cache(&self) {
        *self.inner.cached_tun_caps.lock().await = None;
    }

    pub async fn query_tun_capabilities(&self) -> TunCapabilities {
        {
            let guard = self.inner.cached_tun_caps.lock().await;
            if let Some((at, ref caps)) = *guard {
                if at.elapsed() < TUN_CAP_CACHE_TTL {
                    return caps.clone();
                }
            }
        }
        self.query_tun_capabilities_fresh().await
    }

    pub async fn query_tun_capabilities_fresh(&self) -> TunCapabilities {
        let socket_path = self.helper_socket_path();
        let caps = match send_helper_request(
            &socket_path,
            &HelperRequest::GetCapabilities,
            HELPER_QUERY_TIMEOUT,
        )
        .await
        {
            Ok(HelperResponse::Ok {
                capabilities: Some(caps),
                ..
            }) => caps,
            Ok(HelperResponse::Error { message, .. }) => TunCapabilities {
                capable: false,
                platform_ok: cfg!(any(
                    target_os = "macos",
                    target_os = "linux",
                    target_os = "windows"
                )),
                dev_tun_ok: false,
                cap_net_admin_ok: false,
                helper_installed: true,
                reason: message,
            },
            Ok(HelperResponse::Ok { .. }) => TunCapabilities {
                capable: false,
                platform_ok: cfg!(any(
                    target_os = "macos",
                    target_os = "linux",
                    target_os = "windows"
                )),
                dev_tun_ok: false,
                cap_net_admin_ok: false,
                helper_installed: true,
                reason: "Helper returned empty capability report".to_string(),
            },
            Err(err) => {
                let mut caps = default_tun_capabilities();
                caps.reason = format!("Privileged TUN helper unavailable: {err}");
                caps
            }
        };
        *self.inner.cached_tun_caps.lock().await =
            Some((tokio::time::Instant::now(), caps.clone()));
        caps
    }

    pub fn push_log(&self, raw_line: &str) {
        let trimmed = raw_line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return;
        }
        let clean = redact_line(trimmed);
        if let Ok(mut buf) = self.inner.logs.lock() {
            if buf.len() >= MAX_LOG_LINES {
                buf.pop_front();
            }
            buf.push_back(clean.clone());
        }
        append_relay_log(&self.inner.runtime_dir, &clean);
        if let Ok(slot) = self.inner.app_handle.lock() {
            if let Some(handle) = slot.as_ref() {
                let _ = handle.emit("local-log", json!({ "line": clean }));
            }
        }
    }

    pub fn get_logs(&self, limit: usize) -> Vec<String> {
        let clamped = limit.clamp(1, MAX_LOG_LINES);
        match self.inner.logs.lock() {
            Ok(buf) => {
                let skip = buf.len().saturating_sub(clamped);
                buf.iter().skip(skip).cloned().collect()
            }
            Err(_) => Vec::new(),
        }
    }

    pub fn read_persisted_relay_logs(&self, max_bytes: usize) -> String {
        let half = (max_bytes / 2).max(4096);
        let mut parts: Vec<String> = Vec::new();
        for name in ["relay.log.1", "relay.log"] {
            let path = self.inner.runtime_dir.join(name);
            if let Ok(bytes) = fs::read(&path) {
                let slice = if bytes.len() > half {
                    &bytes[bytes.len() - half..]
                } else {
                    &bytes[..]
                };
                let mut text = String::from_utf8_lossy(slice).into_owned();
                if bytes.len() > half {
                    if let Some(pos) = text.find('\n') {
                        text = text[pos + 1..].to_string();
                    }
                }
                let redacted = text.lines().map(redact_line).collect::<Vec<_>>().join("\n");
                if !redacted.trim().is_empty() {
                    parts.push(redacted);
                }
            }
        }
        parts.join("\n")
    }

    pub async fn query_helper_status_raw(&self) -> Option<relay_box_ipc::CoreStatus> {
        let socket_path = self.helper_socket_path();
        match send_helper_request(
            &socket_path,
            &HelperRequest::GetStatus,
            HELPER_QUERY_TIMEOUT,
        )
        .await
        {
            Ok(HelperResponse::Ok { core, .. }) => core,
            _ => None,
        }
    }

    fn ingest_helper_logs(&self, recent_logs: &[String]) {
        if recent_logs.is_empty() {
            return;
        }
        let prev = self
            .inner
            .last_helper_log_line
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let start_idx = match prev {
            Some(ref last) => recent_logs
                .iter()
                .rposition(|line| line == last)
                .map(|idx| idx + 1)
                .unwrap_or(0),
            None => 0,
        };
        if start_idx < recent_logs.len() {
            for line in &recent_logs[start_idx..] {
                self.push_log(&format!("[tun-core] {line}"));
            }
            if let Ok(mut guard) = self.inner.last_helper_log_line.lock() {
                *guard = recent_logs.last().cloned();
            }
        }
    }

    pub async fn status(&self) -> CoreStatusPayload {
        let check_helper = {
            let mut st = self.inner.state.lock().await;
            if st.mode == CoreMode::HelperTun {
                true
            } else {
                reconcile_child(&mut st);
                let running = st.pid.is_some();
                return CoreStatusPayload {
                    running,
                    pid: st.pid,
                    mode: if running { "user" } else { "stopped" },
                };
            }
        };

        if check_helper {
            let socket_path = self.helper_socket_path();
            let helper_resp = send_helper_request(
                &socket_path,
                &HelperRequest::GetStatus,
                HELPER_QUERY_TIMEOUT,
            )
            .await;
            let mut st = self.inner.state.lock().await;
            if st.mode != CoreMode::HelperTun {
                reconcile_child(&mut st);
                let running = st.pid.is_some();
                return CoreStatusPayload {
                    running,
                    pid: st.pid,
                    mode: if running { "user" } else { "stopped" },
                };
            }
            match helper_resp {
                Ok(HelperResponse::Ok {
                    core: Some(core), ..
                }) if core.running => {
                    st.pid = core.pid;
                    st.last_error = core.last_error;
                    let recent_logs = core.recent_logs;
                    drop(st);
                    self.ingest_helper_logs(&recent_logs);
                    return CoreStatusPayload {
                        running: true,
                        pid: core.pid,
                        mode: "helper_tun",
                    };
                }
                Ok(HelperResponse::Ok { core, .. }) => {
                    st.mode = CoreMode::Stopped;
                    st.pid = None;
                    st.last_error = core.and_then(|c| c.last_error);
                    return CoreStatusPayload {
                        running: false,
                        pid: None,
                        mode: "stopped",
                    };
                }
                Ok(HelperResponse::Error { message, .. }) => {
                    st.mode = CoreMode::Stopped;
                    st.pid = None;
                    st.last_error = Some(message);
                    return CoreStatusPayload {
                        running: false,
                        pid: None,
                        mode: "stopped",
                    };
                }
                Err(err) => {
                    st.mode = CoreMode::Stopped;
                    st.pid = None;
                    st.last_error = Some(err);
                    return CoreStatusPayload {
                        running: false,
                        pid: None,
                        mode: "stopped",
                    };
                }
            }
        }

        CoreStatusPayload {
            running: false,
            pid: None,
            mode: "stopped",
        }
    }

    pub async fn last_error(&self) -> Option<String> {
        self.inner.state.lock().await.last_error.clone()
    }

    pub async fn start_singbox(&self) -> Result<CoreStatusPayload, (u16, String)> {
        let _transition = self.inner.transition_lock.lock().await;
        self.start_singbox_locked().await
    }

    async fn start_singbox_locked(&self) -> Result<CoreStatusPayload, (u16, String)> {
        let config_path = self.inner.data_dir.join("config.json");
        let raw_cfg = if config_path.is_file() {
            match fs::read_to_string(&config_path) {
                Ok(content) => Some(content),
                Err(err) => {
                    let msg = format!("failed to read config.json: {err}");
                    self.inner.state.lock().await.last_error = Some(msg.clone());
                    return Err((500, msg));
                }
            }
        } else {
            None
        };

        if let Some(ref cfg_text) = raw_cfg {
            if config_has_tun_inbound(cfg_text) {
                let sanitized = strip_inbound_reuse_addr(cfg_text).map_err(|msg| {
                    let m = msg.clone();
                    (400, m)
                })?;

                // Stop any running unprivileged User child before handing off to HelperTun.
                {
                    let mut st = self.inner.state.lock().await;
                    if let Some(mut child) = st.child.take() {
                        terminate_child(&mut child).await;
                        self.push_log("[desktop] stopped user-mode sing-box for TUN handoff");
                    }
                    st.pid = None;
                    st.mode = CoreMode::Stopped;
                    #[cfg(windows)]
                    {
                        st._job = None;
                    }
                }

                let socket_path = self.helper_socket_path();
                let resp = send_helper_request(
                    &socket_path,
                    &HelperRequest::StartTun {
                        config_json: sanitized,
                    },
                    HELPER_ACTION_TIMEOUT,
                )
                .await
                .map_err(|err| {
                    let msg = format!("failed to start TUN via helper: {err}");
                    (503, msg)
                })?;

                let mut st = self.inner.state.lock().await;
                return match resp {
                    HelperResponse::Ok { core, .. } => {
                        let pid = core.and_then(|c| c.pid);
                        st.mode = CoreMode::HelperTun;
                        st.pid = pid;
                        st.last_error = None;
                        self.set_user_disconnected(false);
                        self.push_log(&format!(
                            "[desktop] sing-box core started (helper_tun mode, pid={})",
                            pid.unwrap_or(0)
                        ));
                        Ok(CoreStatusPayload {
                            running: true,
                            pid,
                            mode: "helper_tun",
                        })
                    }
                    HelperResponse::Error { code, message } => {
                        st.mode = CoreMode::Stopped;
                        st.pid = None;
                        st.last_error = Some(message.clone());
                        let http_code =
                            if matches!(code.as_str(), "config_rejected" | "config_check_failed") {
                                400
                            } else {
                                503
                            };
                        Err((http_code, message))
                    }
                };
            }
        }

        // Non-TUN config: ensure any active HelperTun instance is stopped before spawning User mode.
        let need_stop_helper = self.inner.state.lock().await.mode == CoreMode::HelperTun;
        if need_stop_helper {
            let socket_path = self.helper_socket_path();
            match send_helper_request(&socket_path, &HelperRequest::StopTun, HELPER_ACTION_TIMEOUT)
                .await
            {
                Ok(HelperResponse::Ok { .. }) => {}
                Ok(HelperResponse::Error { message, .. }) => {
                    let msg = format!(
                        "failed to stop helper TUN before switching to user mode: {message}"
                    );
                    self.inner.state.lock().await.last_error = Some(msg.clone());
                    return Err((503, msg));
                }
                Err(err) => {
                    let msg = format!("failed to reach helper to stop TUN: {err}");
                    self.inner.state.lock().await.last_error = Some(msg.clone());
                    return Err((503, msg));
                }
            }
            let mut st = self.inner.state.lock().await;
            st.mode = CoreMode::Stopped;
            st.pid = None;
            self.push_log("[desktop] stopped helper_tun sing-box before switching to user mode");
        } else {
            // Reconcile any orphaned helper_tun daemon left behind after a crash/unclean exit.
            let socket_path = self.helper_socket_path();
            if socket_path.exists() {
                if let Ok(HelperResponse::Ok {
                    core: Some(core), ..
                }) = send_helper_request(
                    &socket_path,
                    &HelperRequest::GetStatus,
                    HELPER_ACTION_TIMEOUT,
                )
                .await
                {
                    if core.running {
                        let _ = send_helper_request(
                            &socket_path,
                            &HelperRequest::StopTun,
                            HELPER_ACTION_TIMEOUT,
                        )
                        .await;
                        self.push_log("[desktop] stopped orphaned helper_tun sing-box before starting user mode");
                    }
                }
            }
        }

        let mut st = self.inner.state.lock().await;
        reconcile_child(&mut st);
        if let Some(pid) = st.pid {
            return Ok(CoreStatusPayload {
                running: true,
                pid: Some(pid),
                mode: "user",
            });
        }

        let bin = self
            .inner
            .sing_box_bin
            .lock()
            .ok()
            .and_then(|s| s.clone())
            .filter(|p| p.is_file());
        let Some(sing_box_bin) = bin else {
            let msg = "sing-box binary not found on disk".to_string();
            st.last_error = Some(msg.clone());
            return Err((503, msg));
        };

        if raw_cfg.is_none() {
            let msg = format!("config.json not found at {}", config_path.display());
            st.last_error = Some(msg.clone());
            return Err((400, msg));
        }

        let mut cmd = Command::new(&sing_box_bin);
        cmd.arg("run")
            .arg("-c")
            .arg(&config_path)
            .arg("--disable-color")
            .current_dir(&self.inner.data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                let msg = format!("failed to spawn sing-box: {err}");
                st.last_error = Some(msg.clone());
                return Err((500, msg));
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

        if let Some(stdout) = child.stdout.take() {
            let mgr = self.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    mgr.push_log(&format!("[sing-box] {line}"));
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let mgr = self.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    mgr.push_log(&format!("[sing-box] {line}"));
                }
            });
        }

        let pid = child.id();
        st.child = Some(child);
        st.pid = pid;
        st.mode = CoreMode::User;
        st.last_error = None;
        self.set_user_disconnected(false);
        #[cfg(windows)]
        {
            st._job = job;
        }
        self.push_log(&format!(
            "[desktop] sing-box core started (user mode, pid={})",
            pid.unwrap_or(0)
        ));
        Ok(CoreStatusPayload {
            running: true,
            pid,
            mode: "user",
        })
    }

    pub async fn stop_singbox(&self) -> CoreStatusPayload {
        let _transition = self.inner.transition_lock.lock().await;
        self.stop_singbox_locked().await
    }

    async fn stop_singbox_locked(&self) -> CoreStatusPayload {
        let mode = self.inner.state.lock().await.mode;
        if mode == CoreMode::HelperTun {
            let socket_path = self.helper_socket_path();
            let _ =
                send_helper_request(&socket_path, &HelperRequest::StopTun, HELPER_ACTION_TIMEOUT)
                    .await;
            let mut st = self.inner.state.lock().await;
            st.pid = None;
            st.mode = CoreMode::Stopped;
            self.push_log("[desktop] sing-box core stopped (helper_tun)");
            return CoreStatusPayload {
                running: false,
                pid: None,
                mode: "stopped",
            };
        }

        let mut st = self.inner.state.lock().await;
        if let Some(mut child) = st.child.take() {
            terminate_child(&mut child).await;
            self.push_log("[desktop] sing-box core stopped");
        }
        st.pid = None;
        st.mode = CoreMode::Stopped;
        #[cfg(windows)]
        {
            st._job = None;
        }
        CoreStatusPayload {
            running: false,
            pid: None,
            mode: "stopped",
        }
    }

    pub async fn restart_singbox(&self) -> Result<CoreStatusPayload, (u16, String)> {
        let _transition = self.inner.transition_lock.lock().await;
        let _ = self.stop_singbox_locked().await;
        self.start_singbox_locked().await
    }

    pub async fn restart_singbox_if_active(&self) -> Result<CoreStatusPayload, (u16, String)> {
        let _transition = self.inner.transition_lock.lock().await;
        let is_stopped = {
            let mut st = self.inner.state.lock().await;
            if st.mode != CoreMode::HelperTun {
                reconcile_child(&mut st);
            }
            st.mode == CoreMode::Stopped
        };
        if self.is_user_disconnected() || is_stopped {
            self.push_log("[desktop] config updated while disconnected; keeping core stopped");
            return Ok(CoreStatusPayload {
                running: false,
                pid: None,
                mode: "stopped",
            });
        }
        let _ = self.stop_singbox_locked().await;
        self.start_singbox_locked().await
    }

    pub async fn shutdown(&self) {
        let _ = self.stop_singbox().await;
        if let Ok(mut slot) = self.inner.server_task.lock() {
            if let Some(handle) = slot.take() {
                handle.abort();
            }
        }
    }
}

fn reconcile_child(st: &mut ManagedCore) {
    if let Some(child) = st.child.as_mut() {
        match child.try_wait() {
            Ok(Some(_exit)) => {
                st.child = None;
                st.pid = None;
                st.mode = CoreMode::Stopped;
                #[cfg(windows)]
                {
                    st._job = None;
                }
            }
            Ok(None) => {
                st.pid = child.id();
            }
            Err(_) => {
                st.child = None;
                st.pid = None;
                st.mode = CoreMode::Stopped;
            }
        }
    } else {
        st.pid = None;
        st.mode = CoreMode::Stopped;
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

fn append_relay_log(runtime_dir: &Path, line: &str) {
    append_relay_log_with_limit(runtime_dir, line, MAX_RELAY_LOG_BYTES, false);
}

fn append_relay_log_with_limit(runtime_dir: &Path, line: &str, max_bytes: u64, force_check: bool) {
    if fs::create_dir_all(runtime_dir).is_err() {
        return;
    }
    let path = runtime_dir.join("relay.log");
    if force_check
        || RELAY_LOG_WRITES
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(64)
    {
        let len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if len >= max_bytes {
            let backup = runtime_dir.join("relay.log.1");
            let _ = fs::remove_file(&backup);
            let _ = fs::rename(&path, &backup);
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut fh) = opts.open(path) {
        let _ = writeln!(fh, "{line}");
    }
}

async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    use tokio::io::AsyncBufReadExt;
    let mut buf = Vec::with_capacity(max_bytes.min(256));
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
            };
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "header line too large",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        let len = available.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "header line too large",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
}

async fn handle_http_connection(mut stream: TcpStream, mgr: CoreManager) -> std::io::Result<()> {
    let mut reader = BufReader::new(&mut stream);
    let mut header_bytes = 0usize;
    let request_line = match tokio::time::timeout(
        HTTP_IO_TIMEOUT,
        read_bounded_line(&mut reader, MAX_HTTP_HEADER_BYTES),
    )
    .await
    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
    {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()),
        Err(_) => {
            write_json_response(
                reader.into_inner(),
                431,
                "Request Header Fields Too Large",
                &json!({"error": "headers too large"}),
            )
            .await?;
            return Ok(());
        }
    };
    header_bytes += request_line.len();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("");
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    let mut auth_header: Option<String> = None;
    let mut duplicate_auth = false;
    let mut content_length: Option<usize> = None;
    let mut bad_request = false;

    loop {
        let remaining = MAX_HTTP_HEADER_BYTES.saturating_sub(header_bytes).max(1);
        let line =
            match tokio::time::timeout(HTTP_IO_TIMEOUT, read_bounded_line(&mut reader, remaining))
                .await
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
            {
                Ok(Some(l)) => l,
                Ok(None) => break,
                Err(_) => {
                    write_json_response(
                        reader.into_inner(),
                        431,
                        "Request Header Fields Too Large",
                        &json!({"error": "headers too large"}),
                    )
                    .await?;
                    return Ok(());
                }
            };
        header_bytes += line.len();
        if header_bytes > MAX_HTTP_HEADER_BYTES {
            write_json_response(
                reader.into_inner(),
                431,
                "Request Header Fields Too Large",
                &json!({"error": "headers too large"}),
            )
            .await?;
            return Ok(());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let v = val.trim();
            if lower == "authorization" {
                if auth_header.is_some() {
                    duplicate_auth = true;
                } else {
                    auth_header = Some(v.to_string());
                }
            } else if lower == "transfer-encoding" {
                bad_request = true;
            } else if lower == "content-length" {
                if content_length.is_some() {
                    bad_request = true;
                } else {
                    match v.parse::<usize>() {
                        Ok(n) => content_length = Some(n),
                        Err(_) => bad_request = true,
                    }
                }
            }
        }
    }

    if bad_request {
        write_json_response(
            reader.into_inner(),
            400,
            "Bad Request",
            &json!({"error": "invalid framing headers"}),
        )
        .await?;
        return Ok(());
    }

    let body_len = content_length.unwrap_or(0);
    if body_len > MAX_HTTP_BODY_BYTES {
        write_json_response(
            reader.into_inner(),
            413,
            "Payload Too Large",
            &json!({"error": "body too large"}),
        )
        .await?;
        return Ok(());
    }
    if body_len > 0 {
        let mut discard = vec![0u8; body_len];
        tokio::time::timeout(HTTP_IO_TIMEOUT, reader.read_exact(&mut discard))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
    }

    let authorized = if duplicate_auth {
        false
    } else if let Some(raw_auth) = auth_header.as_deref() {
        let mut split = raw_auth.splitn(2, ' ');
        let scheme = split.next().unwrap_or("");
        let presented = split.next().unwrap_or("").trim();
        scheme.eq_ignore_ascii_case("bearer")
            && !presented.is_empty()
            && constant_time_eq(presented.as_bytes(), mgr.token().as_bytes())
    } else {
        false
    };

    let sock = reader.into_inner();
    if !authorized {
        write_json_response(sock, 401, "Unauthorized", &json!({"error": "unauthorized"})).await?;
        return Ok(());
    }

    match (method, path) {
        ("POST", "/singbox/start") => match mgr.start_singbox().await {
            Ok(status) => write_json_response(sock, 200, "OK", &status).await,
            Err((code, msg)) => {
                let reason = match code {
                    400 => "Bad Request",
                    503 => "Service Unavailable",
                    _ => "Internal Server Error",
                };
                write_json_response(sock, code, reason, &json!({"error": msg})).await
            }
        },
        ("POST", "/singbox/restart") => match mgr.restart_singbox_if_active().await {
            Ok(status) => write_json_response(sock, 200, "OK", &status).await,
            Err((code, msg)) => {
                let reason = match code {
                    400 => "Bad Request",
                    503 => "Service Unavailable",
                    _ => "Internal Server Error",
                };
                write_json_response(sock, code, reason, &json!({"error": msg})).await
            }
        },
        ("POST", "/singbox/stop") => {
            let status = mgr.stop_singbox().await;
            write_json_response(sock, 200, "OK", &status).await
        }
        ("GET", "/singbox/status") => {
            let status = mgr.status().await;
            write_json_response(sock, 200, "OK", &status).await
        }
        ("GET", "/tun/capability") => {
            let caps = mgr.query_tun_capabilities_fresh().await;
            write_json_response(sock, 200, "OK", &caps).await
        }
        (
            _,
            "/singbox/start" | "/singbox/restart" | "/singbox/stop" | "/singbox/status"
            | "/tun/capability",
        ) => {
            write_json_response(
                sock,
                405,
                "Method Not Allowed",
                &json!({"error": "method_not_allowed"}),
            )
            .await
        }
        _ => write_json_response(sock, 404, "Not Found", &json!({"error": "not_found"})).await,
    }
}

async fn write_json_response<T: Serialize>(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &T,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_dirs(label: &str) -> (PathBuf, PathBuf, PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "relay-box-core-mgr-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        let data = root.join("data");
        let run = root.join("run");
        fs::create_dir_all(&data).expect("mkdir data");
        fs::create_dir_all(&run).expect("mkdir run");
        (root, data, run)
    }

    #[tokio::test]
    async fn control_server_enforces_bearer_auth_and_schemas() {
        let (root, data, run) = test_dirs("auth");
        let mgr = CoreManager::start_server(data, run, None)
            .await
            .expect("start server");
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("loopback client");
        let base = mgr.url();

        // Missing token -> 401
        let resp = client
            .get(format!("{base}/singbox/status"))
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), 401);

        // Wrong token -> 401
        let resp = client
            .get(format!("{base}/singbox/status"))
            .bearer_auth("wrong-token")
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), 401);

        // Valid token -> /singbox/status
        let resp = client
            .get(format!("{base}/singbox/status"))
            .bearer_auth(mgr.token())
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), 200);
        let status_json: serde_json::Value = resp.json().await.expect("json");
        assert_eq!(status_json["running"], false);
        assert_eq!(status_json["mode"], "stopped");
        assert!(status_json["pid"].is_null());

        // Valid token -> /tun/capability (live query against nonexistent test socket)
        mgr.set_helper_socket_path(root.join("missing-helper.sock"));
        let resp = client
            .get(format!("{base}/tun/capability"))
            .bearer_auth(mgr.token())
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), 200);
        let caps: TunCapabilities = resp.json().await.expect("caps json");
        assert!(!caps.capable);
        assert!(!caps.helper_installed);
        assert!(!caps.reason.is_empty());

        // Missing sing-box binary -> clean 503 JSON (no panic)
        let resp = client
            .post(format!("{base}/singbox/start"))
            .bearer_auth(mgr.token())
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), 503);

        // Wrong method -> 405, unknown path -> 404
        let resp = client
            .get(format!("{base}/singbox/start"))
            .bearer_auth(mgr.token())
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), 405);

        let resp = client
            .get(format!("{base}/nope"))
            .bearer_auth(mgr.token())
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), 404);

        mgr.shutdown().await;
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn log_ring_buffer_is_bounded_and_redacted() {
        let (root, data, run) = test_dirs("logs");
        let mgr = CoreManager::start_server(data, run, None)
            .await
            .expect("start server");
        for i in 0..550 {
            mgr.push_log(&format!("line {i} Bearer secret-{i}"));
        }
        let lines = mgr.get_logs(500);
        assert_eq!(lines.len(), 500);
        assert!(lines[0].contains("line 50"));
        assert!(!lines[0].contains("secret-50"));
        assert!(lines[0].contains("[REDACTED]"));

        mgr.shutdown().await;
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn restart_singbox_if_active_stays_stopped_when_user_disconnected() {
        let (root, data, run) = test_dirs("restart-guard");
        let mgr = CoreManager::start_server(data, run, None)
            .await
            .expect("start server");
        mgr.set_user_disconnected(true);

        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("loopback client");
        let resp = client
            .post(format!("{}/singbox/restart", mgr.url()))
            .bearer_auth(mgr.token())
            .send()
            .await
            .expect("restart request");
        assert_eq!(resp.status(), 200);
        let payload: Value = resp.json().await.expect("json");
        assert_eq!(payload["running"], false);
        assert_eq!(payload["mode"], "stopped");

        mgr.shutdown().await;
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn relay_log_rotates_when_exceeding_size_limit() {
        let (root, _data, run) = test_dirs("log-rotate");
        let line = "x".repeat(80);
        append_relay_log_with_limit(&run, &line, 128, true);
        append_relay_log_with_limit(&run, &line, 128, true);
        append_relay_log_with_limit(&run, &line, 128, true);

        let rotated = run.join("relay.log.1");
        let current = run.join("relay.log");
        assert!(rotated.is_file(), "expected relay.log.1 to be created");
        assert!(current.is_file(), "expected relay.log to remain present");
        let cur_len = fs::metadata(&current).expect("current metadata").len();
        assert!(
            cur_len < 128,
            "expected rotated relay.log < 128 bytes, got {cur_len}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn strip_inbound_reuse_addr_removes_only_inbound_reuse_addr_keys() {
        let raw = r#"{
            "log": { "level": "info" },
            "inbounds": [
                { "type": "mixed", "tag": "in-auto", "listen": "127.0.0.1", "listen_port": 21810, "reuse_addr": true },
                { "type": "tun", "tag": "in-tun", "address": ["172.19.0.1/30"], "REUSE_ADDR": false }
            ],
            "outbounds": [
                { "type": "direct", "tag": "direct" }
            ]
        }"#;
        assert!(config_has_tun_inbound(raw));

        let stripped = strip_inbound_reuse_addr(raw).expect("strip reuse_addr");
        let val: Value = serde_json::from_str(&stripped).expect("parse stripped");
        assert!(val["inbounds"][0].get("reuse_addr").is_none());
        assert_eq!(val["inbounds"][0]["listen_port"], 21810);
        assert!(val["inbounds"][1].get("REUSE_ADDR").is_none());
        assert_eq!(val["inbounds"][1]["type"], "tun");
        assert_eq!(val["log"]["level"], "info");

        let no_tun = r#"{ "inbounds": [ { "type": "mixed", "listen_port": 21810 } ] }"#;
        assert!(!config_has_tun_inbound(no_tun));
    }
}
