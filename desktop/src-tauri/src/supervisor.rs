use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::Mutex;

use crate::config::{random_hex_token_32, DesktopPaths};
use crate::core_manager::CoreManager;

const DEFAULT_ADMIN_PORT: u16 = 21890;
const DEFAULT_CLASH_API_PORT: u16 = 21891;
const CONTROL_FILENAME: &str = "relay-control.json";
const CLASH_API_FILENAME: &str = "clash_api.json";

#[derive(Debug, Clone)]
struct AdminSession {
    cookie: String,
    csrf_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashProxyDelay {
    pub tag: String,
    pub delay_ms: Option<u64>,
}

/// Manages the local Python `app.supervisor` child process and loopback API clients.
pub struct SupervisorManager {
    paths: DesktopPaths,
    core: CoreManager,
    client: reqwest::Client,
    inner: Mutex<SupervisorInner>,
}

struct SupervisorInner {
    admin_port: u16,
    auth_token: String,
    child: Option<Child>,
    stdin_keepalive: Option<ChildStdin>,
    session: Option<AdminSession>,
    python_bin: Option<PathBuf>,
    backend_root: Option<PathBuf>,
    sing_box_bin: Option<PathBuf>,
}

impl SupervisorManager {
    pub fn new(paths: DesktopPaths, core: CoreManager, resource_dir: Option<&Path>) -> Self {
        // Note: reqwest is built without the `cookies` feature, so no implicit cookie store exists.
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(20))
            .build()
            .expect("build loopback HTTP client");

        let backend_root = resolve_backend_root(resource_dir);
        let python_bin = resolve_python_bin(resource_dir, backend_root.as_deref());
        let sing_box_bin = resolve_sing_box_bin(resource_dir);
        core.set_sing_box_bin(sing_box_bin.clone());

        Self {
            paths,
            core,
            client,
            inner: Mutex::new(SupervisorInner {
                admin_port: pick_free_port(DEFAULT_ADMIN_PORT),
                auth_token: random_hex_token_32(),
                child: None,
                stdin_keepalive: None,
                session: None,
                python_bin,
                backend_root,
                sing_box_bin,
            }),
        }
    }

    pub async fn admin_port(&self) -> u16 {
        self.inner.lock().await.admin_port
    }

    pub async fn is_running(&self) -> bool {
        let mut inner = self.inner.lock().await;
        if let Some(child) = inner.child.as_mut() {
            matches!(child.try_wait(), Ok(None))
        } else {
            false
        }
    }

    pub async fn start(&self) -> Result<u16, String> {
        let mut inner = self.inner.lock().await;
        if let Some(child) = inner.child.as_mut() {
            if matches!(child.try_wait(), Ok(None)) {
                return Ok(inner.admin_port);
            }
            inner.child = None;
            inner.stdin_keepalive = None;
            inner.session = None;
        }

        self.paths
            .ensure_dirs()
            .map_err(|e| format!("failed to prepare app directories: {e}"))?;

        let python_bin = inner
            .python_bin
            .clone()
            .ok_or_else(|| "Python 3 interpreter not found".to_string())?;
        let backend_root = inner
            .backend_root
            .clone()
            .ok_or_else(|| "relay-box backend directory (app/) not found".to_string())?;

        let port = pick_free_port(DEFAULT_ADMIN_PORT);
        let auth_token = random_hex_token_32();
        let sing_box_arg = inner
            .sing_box_bin
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| {
                if cfg!(windows) {
                    "sing-box.exe".to_string()
                } else {
                    "sing-box".to_string()
                }
            });

        let mut cmd = Command::new(&python_bin);
        cmd.arg("-m")
            .arg("app.supervisor")
            .current_dir(&backend_root)
            .env("ADMIN_HOST", "127.0.0.1")
            .env("ADMIN_PORT", port.to_string())
            .env("RELAY_DATA_DIR", &self.paths.data_dir)
            .env("RELAY_RUNTIME_DIR", &self.paths.runtime_dir)
            .env("RELAY_DEPLOY_MODE", "desktop")
            .env("RELAY_STDIN_EOF_EXIT", "1")
            .env("UPDATE_CHECK_ENABLED", "false")
            .env("RELAY_EXTERNAL_SINGBOX_URL", self.core.url())
            .env("RELAY_EXTERNAL_SINGBOX_TOKEN", self.core.token())
            .env("RELAY_DESKTOP_AUTH_TOKEN", &auth_token)
            .env("SING_BOX_BIN", sing_box_arg)
            .env("PYTHONUNBUFFERED", "1")
            .env("PYTHONPATH", &backend_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn app.supervisor: {e}"))?;

        let stdin_pipe = child.stdin.take();
        if let Some(stdout) = child.stdout.take() {
            let core = self.core.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    core.push_log(&line);
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let core = self.core.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    core.push_log(&format!("[supervisor:err] {line}"));
                }
            });
        }

        inner.admin_port = port;
        inner.auth_token = auth_token;
        inner.child = Some(child);
        inner.stdin_keepalive = stdin_pipe;
        inner.session = None;
        drop(inner);

        self.wait_until_ready(Duration::from_secs(15)).await?;
        Ok(port)
    }

    async fn wait_until_ready(&self, timeout: Duration) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let port = self.admin_port().await;
            let url = format!("http://127.0.0.1:{port}/api/me");
            if let Ok(resp) = self
                .client
                .get(&url)
                .timeout(Duration::from_millis(750))
                .send()
                .await
            {
                if resp.status().is_success() {
                    return Ok(());
                }
            }
            if !self.is_running().await {
                return Err("local supervisor exited during startup".to_string());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("timed out waiting for local admin server".to_string());
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }

    async fn ensure_session(&self) -> Result<(u16, AdminSession), String> {
        let (port, token, existing) = {
            let inner = self.inner.lock().await;
            (
                inner.admin_port,
                inner.auth_token.clone(),
                inner.session.clone(),
            )
        };
        if let Some(sess) = existing {
            return Ok((port, sess));
        }
        let url = format!("http://127.0.0.1:{port}/api/desktop/bootstrap");
        let resp = self
            .client
            .post(&url)
            .header("X-Relay-Desktop-Token", token)
            .json(&json!({ "mode": "session" }))
            .send()
            .await
            .map_err(|e| format!("desktop bootstrap request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("desktop bootstrap returned HTTP {}", resp.status()));
        }
        let cookie = extract_session_cookie(resp.headers())
            .ok_or_else(|| "missing relay_session cookie in bootstrap response".to_string())?;
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid bootstrap JSON: {e}"))?;
        let csrf_token = body
            .get("csrf_token")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if csrf_token.is_empty() {
            return Err("missing csrf_token in bootstrap response".to_string());
        }
        let sess = AdminSession { cookie, csrf_token };
        self.inner.lock().await.session = Some(sess.clone());
        Ok((port, sess))
    }

    pub async fn request_exchange_code(&self) -> Result<(u16, String), String> {
        let (port, token) = {
            let inner = self.inner.lock().await;
            (inner.admin_port, inner.auth_token.clone())
        };
        let url = format!("http://127.0.0.1:{port}/api/desktop/bootstrap");
        let resp = self
            .client
            .post(&url)
            .header("X-Relay-Desktop-Token", token)
            .json(&json!({}))
            .send()
            .await
            .map_err(|e| format!("exchange bootstrap failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "exchange bootstrap returned HTTP {}",
                resp.status()
            ));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid exchange JSON: {e}"))?;
        let code = body
            .get("exchange_code")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if code.is_empty() {
            return Err("missing exchange_code in response".to_string());
        }
        Ok((port, code))
    }

    pub async fn fetch_status(&self) -> Result<Value, String> {
        let (port, sess) = self.ensure_session().await?;
        let url = format!("http://127.0.0.1:{port}/api/status");
        let resp = self
            .client
            .get(&url)
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .send()
            .await
            .map_err(|e| format!("local /api/status failed: {e}"))?;
        if resp.status().as_u16() == 401 {
            self.inner.lock().await.session = None;
            return Err("local session expired".to_string());
        }
        if !resp.status().is_success() {
            return Err(format!("local /api/status returned HTTP {}", resp.status()));
        }
        resp.json().await.map_err(|e| e.to_string())
    }

    pub async fn fetch_telemetry(&self) -> Result<Value, String> {
        let (port, sess) = self.ensure_session().await?;
        let url = format!("http://127.0.0.1:{port}/api/telemetry");
        let resp = self
            .client
            .get(&url)
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .send()
            .await
            .map_err(|e| format!("local /api/telemetry failed: {e}"))?;
        if resp.status().as_u16() == 401 {
            self.inner.lock().await.session = None;
            return Err("local session expired".to_string());
        }
        if !resp.status().is_success() {
            return Err(format!(
                "local /api/telemetry returned HTTP {}",
                resp.status()
            ));
        }
        resp.json().await.map_err(|e| e.to_string())
    }

    pub async fn apply_quick_connect(&self, sub_url: &str) -> Result<(), String> {
        let (python_bin, backend_root) = {
            let inner = self.inner.lock().await;
            (inner.python_bin.clone(), inner.backend_root.clone())
        };
        let python_bin = python_bin.ok_or_else(|| "Python 3 interpreter not found".to_string())?;
        let backend_root =
            backend_root.ok_or_else(|| "relay-box backend directory not found".to_string())?;

        let mut tpl = load_desktop_template_via_python(&python_bin, &backend_root).await?;
        if let Some(obj) = tpl.as_object_mut() {
            obj.insert("default_sub_url".to_string(), Value::String(sub_url.into()));
            if let Some(regions) = obj.get_mut("regions").and_then(Value::as_array_mut) {
                if let Some(first) = regions.first_mut().and_then(Value::as_object_mut) {
                    first.insert("sub_url".to_string(), Value::String(sub_url.into()));
                    first.insert("enabled".to_string(), Value::Bool(true));
                }
            }
        }

        let (port, sess) = self.ensure_session().await?;
        let url = format!("http://127.0.0.1:{port}/api/settings");
        let resp = self
            .client
            .put(&url)
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .header("X-CSRF-Token", sess.csrf_token)
            .json(&json!({ "settings": tpl }))
            .send()
            .await
            .map_err(|e| format!("failed to save quick-connect settings: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let err_body: Value = resp.json().await.unwrap_or_default();
            let detail = err_body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("settings validation failed");
            return Err(format!("quick connect failed (HTTP {status}): {detail}"));
        }
        Ok(())
    }

    pub fn read_clash_api_conn(&self) -> Option<(u16, String)> {
        let settings_path = self.paths.data_dir.join("settings.json");
        let port = if let Ok(raw) = fs::read_to_string(&settings_path) {
            serde_json::from_str::<Value>(&raw)
                .ok()
                .and_then(|v| v.get("clash_api_port").and_then(Value::as_u64))
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(DEFAULT_CLASH_API_PORT)
        } else {
            DEFAULT_CLASH_API_PORT
        };
        if port == 0 {
            return None;
        }
        let secret_path = self.paths.data_dir.join(CLASH_API_FILENAME);
        let secret = fs::read_to_string(secret_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v.get("secret").and_then(Value::as_str).map(str::to_string))
            .filter(|s| !s.is_empty())?;
        Some((port, secret))
    }

    pub fn read_lan_auto_port(&self) -> u16 {
        let settings_path = self.paths.data_dir.join("settings.json");
        fs::read_to_string(settings_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v.get("lan_auto_port").and_then(Value::as_u64))
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0)
            .unwrap_or(21810)
    }

    pub fn is_setup_mode(&self) -> bool {
        !self.paths.data_dir.join("settings.json").is_file()
    }

    pub async fn clash_switch_region(&self, target: &str) -> Result<(), String> {
        let (port, secret) = self
            .read_clash_api_conn()
            .ok_or_else(|| "local clash_api is unavailable".to_string())?;
        let url = format_clash_url(port, "/proxies/desktop-out");
        let resp = self
            .client
            .put(url)
            .bearer_auth(secret)
            .json(&json!({ "name": target }))
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .map_err(|e| format!("clash_api switch region failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "clash_api switch region returned HTTP {}",
                resp.status()
            ));
        }
        Ok(())
    }

    pub async fn clash_set_routing_mode(&self, mode: &str) -> Result<(), String> {
        if !matches!(mode, "rule" | "global" | "direct") {
            return Err(format!("invalid routing mode '{mode}'"));
        }
        let (port, secret) = self
            .read_clash_api_conn()
            .ok_or_else(|| "local clash_api is unavailable".to_string())?;
        let url = format_clash_url(port, "/configs");
        let resp = self
            .client
            .patch(url)
            .bearer_auth(secret)
            .json(&json!({ "mode": mode }))
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .map_err(|e| format!("clash_api set mode failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "clash_api set mode returned HTTP {}",
                resp.status()
            ));
        }
        Ok(())
    }

    pub async fn clash_fetch_region_delays(&self) -> Vec<ClashProxyDelay> {
        let Some((port, secret)) = self.read_clash_api_conn() else {
            return Vec::new();
        };
        let url = format_clash_url(port, "/proxies");
        let Ok(resp) = self
            .client
            .get(url)
            .bearer_auth(secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await
        else {
            return Vec::new();
        };
        if !resp.status().is_success() {
            return Vec::new();
        }
        let Ok(body) = resp.json::<Value>().await else {
            return Vec::new();
        };
        extract_delays_from_proxies(&body)
    }

    pub async fn shutdown(&self) {
        if let Some((ctrl_port, ctrl_token)) = read_control_file(&self.paths.runtime_dir) {
            let url = format!("http://127.0.0.1:{ctrl_port}/control/shutdown");
            let _ = self
                .client
                .post(url)
                .bearer_auth(ctrl_token)
                .timeout(Duration::from_secs(3))
                .send()
                .await;
        }
        let mut inner = self.inner.lock().await;
        // Dropping stdin triggers RELAY_STDIN_EOF_EXIT=1 shutdown in app.supervisor.
        inner.stdin_keepalive = None;
        if let Some(mut child) = inner.child.take() {
            if tokio::time::timeout(Duration::from_secs(5), child.wait())
                .await
                .is_err()
            {
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            }
        }
        inner.session = None;
    }
}

pub fn pick_free_port(preferred: u16) -> u16 {
    if preferred > 0 {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", preferred)) {
            if let Ok(addr) = listener.local_addr() {
                return addr.port();
            }
        }
    }
    TcpListener::bind(("127.0.0.1", 0))
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
        .unwrap_or(preferred)
}

pub fn format_clash_url(port: u16, path: &str) -> String {
    let suffix = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    format!("http://127.0.0.1:{port}{suffix}")
}

pub fn extract_session_cookie(headers: &reqwest::header::HeaderMap) -> Option<String> {
    for raw in headers.get_all(reqwest::header::SET_COOKIE) {
        let Ok(val) = raw.to_str() else { continue };
        for part in val.split(';') {
            let trimmed = part.trim();
            if let Some(cookie) = trimmed.strip_prefix("relay_session=") {
                if !cookie.is_empty() {
                    return Some(cookie.to_string());
                }
            }
        }
    }
    None
}

pub fn extract_delays_from_proxies(payload: &Value) -> Vec<ClashProxyDelay> {
    let Some(proxies) = payload.get("proxies").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (tag, entry) in proxies {
        let delay_ms = entry
            .get("history")
            .and_then(Value::as_array)
            .and_then(|hist| hist.last())
            .and_then(|item| item.get("delay"))
            .and_then(Value::as_u64)
            .filter(|d| *d > 0);
        out.push(ClashProxyDelay {
            tag: tag.clone(),
            delay_ms,
        });
    }
    out
}

fn read_control_file(runtime_dir: &Path) -> Option<(u16, String)> {
    let raw = fs::read_to_string(runtime_dir.join(CONTROL_FILENAME)).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let port = val
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())?;
    let token = val
        .get("token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_string();
    Some((port, token))
}

async fn load_desktop_template_via_python(
    python_bin: &Path,
    backend_root: &Path,
) -> Result<Value, String> {
    let mut cmd = Command::new(python_bin);
    cmd.arg("-c")
        .arg("import json; from app.settings import desktop_settings_template; print(json.dumps(desktop_settings_template()))")
        .current_dir(backend_root)
        .env("PYTHONPATH", backend_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let output = cmd
        .output()
        .await
        .map_err(|e| format!("failed to run Python template helper: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("desktop template helper failed: {stderr}"));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("invalid desktop template JSON: {e}"))
}

fn resolve_backend_root(resource_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(res) = resource_dir {
        let bundled = res.join("resources").join("backend");
        if bundled.join("app").join("supervisor.py").is_file() {
            return Some(bundled);
        }
        let flat = res.join("backend");
        if flat.join("app").join("supervisor.py").is_file() {
            return Some(flat);
        }
    }
    if cfg!(debug_assertions) {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if let Some(repo_root) = manifest_dir.parent().and_then(Path::parent) {
            if repo_root.join("app").join("supervisor.py").is_file() {
                return Some(repo_root.to_path_buf());
            }
        }
    }
    None
}

fn resolve_python_bin(resource_dir: Option<&Path>, backend_root: Option<&Path>) -> Option<PathBuf> {
    if let Some(res) = resource_dir {
        let candidates = if cfg!(windows) {
            vec![
                res.join("resources").join("python").join("python.exe"),
                res.join("python").join("python.exe"),
            ]
        } else {
            vec![
                res.join("resources")
                    .join("python")
                    .join("bin")
                    .join("python3"),
                res.join("python").join("bin").join("python3"),
            ]
        };
        for c in candidates {
            if c.is_file() {
                return Some(c);
            }
        }
    }
    if let Some(root) = backend_root {
        let venv = if cfg!(windows) {
            root.join(".venv").join("Scripts").join("python.exe")
        } else {
            root.join(".venv").join("bin").join("python3")
        };
        if venv.is_file() {
            return Some(venv);
        }
    }
    for name in if cfg!(windows) {
        ["python", "python3"]
    } else {
        ["python3", "python"]
    } {
        if let Some(found) = which_in_path(name) {
            return Some(found);
        }
    }
    None
}

fn resolve_sing_box_bin(resource_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(env_bin) = std::env::var_os("SING_BOX_BIN") {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            return Some(p);
        }
    }
    let exe_name = if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    };
    if let Some(res) = resource_dir {
        let direct = res.join("binaries").join(exe_name);
        if direct.is_file() {
            return Some(direct);
        }
        if let Ok(entries) = fs::read_dir(res.join("binaries")) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("sing-box"))
                {
                    return Some(p);
                }
            }
        }
    }
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(exe_dir) = current_exe.parent() {
            let sibling = exe_dir.join(exe_name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    if cfg!(debug_assertions) {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if let Some(repo_root) = manifest_dir.parent().and_then(Path::parent) {
            let repo_bin = repo_root.join("bin").join(exe_name);
            if repo_bin.is_file() {
                return Some(repo_bin);
            }
        }
    }
    which_in_path(exe_name)
}

fn which_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue, SET_COOKIE};

    #[test]
    fn pick_free_port_returns_valid_port() {
        let port = pick_free_port(0);
        assert!(port > 0);
    }

    #[test]
    fn format_clash_url_handles_slashes() {
        assert_eq!(
            format_clash_url(21891, "/proxies/desktop-out"),
            "http://127.0.0.1:21891/proxies/desktop-out"
        );
        assert_eq!(
            format_clash_url(21891, "configs"),
            "http://127.0.0.1:21891/configs"
        );
    }

    #[test]
    fn extract_session_cookie_parses_set_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            SET_COOKIE,
            HeaderValue::from_static("relay_session=abc.def; HttpOnly; SameSite=Strict; Path=/"),
        );
        assert_eq!(extract_session_cookie(&headers).as_deref(), Some("abc.def"));
        assert!(extract_session_cookie(&HeaderMap::new()).is_none());
    }

    #[test]
    fn extract_delays_parses_history() {
        let payload = json!({
            "proxies": {
                "jp": { "history": [{ "delay": 55 }, { "delay": 42 }] },
                "us": { "history": [] }
            }
        });
        let delays = extract_delays_from_proxies(&payload);
        let jp = delays.iter().find(|d| d.tag == "jp").expect("jp entry");
        let us = delays.iter().find(|d| d.tag == "us").expect("us entry");
        assert_eq!(jp.delay_ms, Some(42));
        assert_eq!(us.delay_ms, None);
    }
}
