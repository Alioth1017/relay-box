use std::collections::HashMap;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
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
const STARTUP_READY_TIMEOUT: Duration = if cfg!(windows) {
    Duration::from_secs(30)
} else {
    Duration::from_secs(15)
};

fn build_loopback_client() -> reqwest::Client {
    // Note: reqwest is built without the `cookies` feature, so no implicit cookie store exists.
    reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .expect("build loopback HTTP client")
}

#[cfg(any(windows, test))]
fn strip_windows_verbatim_str(raw: &str) -> Option<String> {
    if let Some(rest) = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
    {
        let unc = format!(r"\\{rest}");
        return (unc.len() < 260).then_some(unc);
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && rest.len() < 260
        {
            return Some(rest.to_string());
        }
    }
    None
}

pub fn normalize_windows_verbatim_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        strip_windows_verbatim_str(&path.to_string_lossy())
            .map(PathBuf::from)
            .unwrap_or_else(|| path.to_path_buf())
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSubscriptionItem {
    pub tag: String,
    pub remark: String,
    pub sub_url: String,
    pub enabled: bool,
    pub top_n: u32,
    pub node_regex: String,
    pub lan_port: u16,
}

const RESERVED_REGION_TAGS: &[&str] = &[
    "auto",
    "direct",
    "block",
    "dns",
    "dns-out",
    "tun",
    "desktop-out",
    "proxy",
    "global",
    "rule",
    "selector",
    "urltest",
];

fn is_reserved_region_tag(tag: &str) -> bool {
    RESERVED_REGION_TAGS
        .iter()
        .any(|r| r.eq_ignore_ascii_case(tag))
}

pub fn generate_unique_region_tag(remark: &str, existing_tags: &[String]) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in remark.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if (ch == '-' || ch == '_' || ch.is_whitespace()) && !slug.is_empty() && !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    let slug = slug.trim_matches(|c| c == '-' || c == '_').to_string();
    let mut base = if slug.is_empty() || !slug.as_bytes()[0].is_ascii_alphanumeric() {
        "sub".to_string()
    } else {
        slug
    };
    if base.len() > 24 {
        base.truncate(24);
        base = base.trim_matches(|c| c == '-' || c == '_').to_string();
        if base.is_empty() {
            base = "sub".to_string();
        }
    }
    let exists = |cand: &str| {
        is_reserved_region_tag(cand) || existing_tags.iter().any(|t| t.eq_ignore_ascii_case(cand))
    };
    if !exists(&base) {
        return base;
    }
    for n in 2..=9999u32 {
        let suffix = format!("-{n}");
        let max_base = 32usize.saturating_sub(suffix.len());
        let trimmed_base = base[..base.len().min(max_base)].trim_matches(|c| c == '-' || c == '_');
        let prefix = if trimmed_base.is_empty() {
            "sub"
        } else {
            trimmed_base
        };
        let cand = format!("{prefix}{suffix}");
        if !exists(&cand) {
            return cand;
        }
    }
    format!("sub-{}", &random_hex_token_32()[..8])
}

pub fn pick_next_region_port(settings: &Value) -> u16 {
    let mut used: std::collections::HashSet<u16> = std::collections::HashSet::new();
    for key in [
        "lan_auto_port",
        "clash_api_port",
        "sub_port",
        "public_vless_port",
        "public_hy2_port",
        "public_ws_port",
        "public_anytls_port",
        "public_tuic_port",
    ] {
        if let Some(p) = settings
            .get(key)
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|p| *p > 0)
        {
            used.insert(p);
        }
    }
    if let Some(regions) = settings.get("regions").and_then(Value::as_array) {
        for r in regions {
            if let Some(p) = r
                .get("lan_port")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|p| *p > 0)
            {
                used.insert(p);
            }
        }
    }
    let start = settings
        .get("lan_auto_port")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|p| *p > 0 && *p < 65000)
        .map_or(21811, |p| p.saturating_add(1));
    for p in start..=65000 {
        if !used.contains(&p) {
            return p;
        }
    }
    for p in 21811..start {
        if !used.contains(&p) {
            return p;
        }
    }
    21899
}

#[derive(Debug, Clone, Default)]
pub struct ClashProxySnapshot {
    pub delays: HashMap<String, u64>,
    pub active_now: HashMap<String, String>,
    pub group_members: HashMap<String, Vec<String>>,
}

pub fn validate_region_tag(tag: &str) -> Result<String, String> {
    let clean = tag.trim().to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 32
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("invalid region tag '{tag}'"));
    }
    Ok(clean)
}

/// Manages the local Python `app.supervisor` child process and loopback API clients.
pub struct SupervisorManager {
    paths: DesktopPaths,
    core: CoreManager,
    client: reqwest::Client,
    start_lock: Mutex<()>,
    shutting_down: AtomicBool,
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
        let client = build_loopback_client();
        let normalized_resource_dir = resource_dir.map(normalize_windows_verbatim_path);
        let backend_root = resolve_backend_root(normalized_resource_dir.as_deref())
            .map(|p| normalize_windows_verbatim_path(&p));
        let python_bin =
            resolve_python_bin(normalized_resource_dir.as_deref(), backend_root.as_deref())
                .map(|p| normalize_windows_verbatim_path(&p));
        let sing_box_bin = resolve_sing_box_bin(normalized_resource_dir.as_deref())
            .map(|p| normalize_windows_verbatim_path(&p));
        core.set_sing_box_bin(sing_box_bin.clone());

        Self {
            paths,
            core,
            client,
            start_lock: Mutex::new(()),
            shutting_down: AtomicBool::new(false),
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

    pub async fn ensure_ready(&self) -> Result<u16, String> {
        if self.is_running().await && self.probe_ready_once().await.is_ok() {
            return Ok(self.admin_port().await);
        }
        self.start().await
    }

    pub async fn start(&self) -> Result<u16, String> {
        let _start_guard = self.start_lock.lock().await;
        if self.shutting_down.load(Ordering::Relaxed) {
            return Err("desktop application is shutting down".to_string());
        }

        let alive_port = {
            let mut inner = self.inner.lock().await;
            if let Some(child) = inner.child.as_mut() {
                if matches!(child.try_wait(), Ok(None)) {
                    Some(inner.admin_port)
                } else {
                    inner.child = None;
                    inner.stdin_keepalive = None;
                    inner.session = None;
                    None
                }
            } else {
                None
            }
        };

        if let Some(port) = alive_port {
            if self.probe_ready_once().await.is_ok() {
                return Ok(port);
            }
            if self.wait_until_ready(Duration::from_secs(5)).await.is_ok() {
                return Ok(port);
            }
            if self.shutting_down.load(Ordering::Relaxed) {
                return Err("desktop application is shutting down".to_string());
            }
            self.core
                .push_log("[desktop] local admin server unresponsive; restarting supervisor");
            self.teardown_child_for_retry().await;
        }

        let mut inner = self.inner.lock().await;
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
            .env("RELAY_SKIP_INITIAL_CORE_START", "1")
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

        if let Err(err) = self.wait_until_ready(STARTUP_READY_TIMEOUT).await {
            self.teardown_child_for_retry().await;
            return Err(err);
        }
        Ok(port)
    }

    async fn probe_ready_once(&self) -> Result<(), String> {
        let port = self.admin_port().await;
        let url = format!("http://127.0.0.1:{port}/api/me");
        let resp = self
            .client
            .get(&url)
            .timeout(Duration::from_millis(750))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(format!("HTTP {}", resp.status()))
        }
    }

    async fn teardown_child_for_retry(&self) {
        let child = {
            let mut inner = self.inner.lock().await;
            inner.stdin_keepalive = None;
            inner.session = None;
            inner.child.take()
        };
        if let Some(mut child) = child {
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        }
    }

    async fn wait_until_ready(&self, timeout: Duration) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.shutting_down.load(Ordering::Relaxed) {
                return Err("desktop application is shutting down".to_string());
            }
            let probe_err = match self.probe_ready_once().await {
                Ok(()) => return Ok(()),
                Err(err) => err,
            };
            if !self.is_running().await {
                return Err("local supervisor exited during startup".to_string());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "timed out waiting for local admin server (last probe: {probe_err})"
                ));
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

    pub async fn fetch_region_nodes(
        &self,
        region_tag: &str,
        refresh: bool,
    ) -> Result<Value, String> {
        let tag = validate_region_tag(region_tag)?;
        let (port, sess) = self.ensure_session().await?;
        let suffix = if refresh { "?refresh=1" } else { "" };
        let url = format!("http://127.0.0.1:{port}/api/regions/{tag}/nodes{suffix}");
        let resp = self
            .client
            .get(&url)
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .timeout(Duration::from_secs(if refresh { 20 } else { 5 }))
            .send()
            .await
            .map_err(|e| format!("local GET /api/regions/{tag}/nodes failed: {e}"))?;
        if resp.status().as_u16() == 401 {
            self.inner.lock().await.session = None;
            return Err("local session expired".to_string());
        }
        if !resp.status().is_success() {
            return Err(format!(
                "local GET /api/regions/{tag}/nodes returned HTTP {}",
                resp.status()
            ));
        }
        resp.json().await.map_err(|e| e.to_string())
    }

    pub async fn select_region_candidate(
        &self,
        group: &str,
        candidate: &str,
    ) -> Result<(), String> {
        let clean_group = validate_region_tag(group)?;
        let clean_cand = candidate.trim();
        if clean_cand.is_empty() || clean_cand.chars().any(char::is_control) {
            return Err("invalid candidate tag".to_string());
        }
        let (port, sess) = self.ensure_session().await?;
        let url = format!("http://127.0.0.1:{port}/api/proxies/select");
        let resp = self
            .client
            .put(&url)
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .header("X-CSRF-Token", sess.csrf_token)
            .json(&json!({ "group": clean_group, "candidate": clean_cand }))
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| format!("local PUT /api/proxies/select failed: {e}"))?;
        if resp.status().as_u16() == 401 {
            self.inner.lock().await.session = None;
            return Err("local session expired".to_string());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let err_body: Value = resp.json().await.unwrap_or_default();
            let detail = err_body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("failed to select proxy candidate");
            return Err(format!("select candidate failed (HTTP {status}): {detail}"));
        }
        Ok(())
    }

    pub async fn pin_region_node(&self, region_tag: &str, node_remark: &str) -> Result<(), String> {
        let tag = validate_region_tag(region_tag)?;
        let clean_remark = node_remark.trim();
        if clean_remark.is_empty() || clean_remark.chars().any(char::is_control) {
            return Err("invalid node remark".to_string());
        }
        let (port, sess) = self.ensure_session().await?;
        let url = format!("http://127.0.0.1:{port}/api/regions/{tag}/nodes");
        let resp = self
            .client
            .put(&url)
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .header("X-CSRF-Token", sess.csrf_token)
            .json(&json!({ "pinned_nodes": [clean_remark] }))
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| format!("local PUT /api/regions/{tag}/nodes failed: {e}"))?;
        if resp.status().as_u16() == 401 {
            self.inner.lock().await.session = None;
            return Err("local session expired".to_string());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let err_body: Value = resp.json().await.unwrap_or_default();
            let detail = err_body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("failed to pin region node");
            return Err(format!("pin node failed (HTTP {status}): {detail}"));
        }
        Ok(())
    }

    pub async fn probe_region_delay(
        &self,
        region_tag: Option<&str>,
        candidate: Option<&str>,
    ) -> Result<Value, String> {
        let mut payload = serde_json::Map::new();
        if let Some(tag) = region_tag {
            payload.insert("tag".to_string(), Value::String(validate_region_tag(tag)?));
        }
        if let Some(cand) = candidate {
            let clean = cand.trim();
            if !clean.is_empty() {
                if clean.chars().any(char::is_control) {
                    return Err("invalid candidate tag".to_string());
                }
                payload.insert("candidate".to_string(), Value::String(clean.to_string()));
            }
        }
        let (port, sess) = self.ensure_session().await?;
        let url = format!("http://127.0.0.1:{port}/api/proxies/delay");
        let resp = self
            .client
            .post(&url)
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .header("X-CSRF-Token", sess.csrf_token)
            .json(&Value::Object(payload))
            .timeout(Duration::from_secs(12))
            .send()
            .await
            .map_err(|e| format!("local POST /api/proxies/delay failed: {e}"))?;
        if resp.status().as_u16() == 401 {
            self.inner.lock().await.session = None;
            return Err("local session expired".to_string());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let err_body: Value = resp.json().await.unwrap_or_default();
            let detail = err_body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("delay probe failed");
            return Err(format!("delay probe failed (HTTP {status}): {detail}"));
        }
        resp.json().await.map_err(|e| e.to_string())
    }

    pub async fn fetch_local_settings(&self) -> Result<Value, String> {
        let (port, sess) = self.ensure_session().await?;
        let url = format!("http://127.0.0.1:{port}/api/settings");
        let resp = self
            .client
            .get(&url)
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| format!("local GET /api/settings failed: {e}"))?;
        if resp.status().as_u16() == 401 {
            self.inner.lock().await.session = None;
            return Err("local session expired".to_string());
        }
        if !resp.status().is_success() {
            return Err(format!(
                "local GET /api/settings returned HTTP {}",
                resp.status()
            ));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid /api/settings JSON: {e}"))?;
        body.get("settings")
            .cloned()
            .ok_or_else(|| "missing settings object in GET /api/settings".to_string())
    }

    pub async fn save_local_settings(
        &self,
        settings: Value,
        skip_reload: bool,
    ) -> Result<(), String> {
        let (port, sess) = self.ensure_session().await?;
        let url = format!("http://127.0.0.1:{port}/api/settings");
        let resp = self
            .client
            .put(&url)
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .header("X-CSRF-Token", sess.csrf_token)
            .json(&json!({ "settings": settings, "skip_reload": skip_reload }))
            .timeout(Duration::from_secs(25))
            .send()
            .await
            .map_err(|e| format!("local PUT /api/settings failed: {e}"))?;
        if resp.status().as_u16() == 401 {
            self.inner.lock().await.session = None;
            return Err("local session expired".to_string());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let err_body: Value = resp.json().await.unwrap_or_default();
            let detail = err_body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("failed to save settings");
            return Err(format!("settings update failed (HTTP {status}): {detail}"));
        }
        Ok(())
    }

    pub async fn set_tun_enabled(&self, enabled: bool, skip_reload: bool) -> Result<(), String> {
        let mut settings = self.fetch_local_settings().await?;
        let obj = settings
            .as_object_mut()
            .ok_or_else(|| "settings payload is not an object".to_string())?;
        obj.insert("tun_enabled".to_string(), Value::Bool(enabled));
        self.save_local_settings(settings, skip_reload).await
    }

    pub fn read_log_level(&self) -> String {
        let raw = std::fs::read_to_string(self.paths.data_dir.join("settings.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| {
                v.get("log_level")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });
        match raw
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("warn") | Some("warning") => "warn".to_string(),
            Some("debug") | Some("trace") => "debug".to_string(),
            _ => "info".to_string(),
        }
    }

    pub async fn set_log_level(&self, level: &str, skip_reload: bool) -> Result<(), String> {
        let clean = match level.trim().to_ascii_lowercase().as_str() {
            "warn" => "warn",
            "info" => "info",
            "debug" => "debug",
            _ => return Err("log_level must be warn, info, or debug".to_string()),
        };
        let mut settings = self.fetch_local_settings().await?;
        let obj = settings
            .as_object_mut()
            .ok_or_else(|| "settings payload is not an object".to_string())?;
        obj.insert("log_level".to_string(), Value::String(clean.to_string()));
        self.save_local_settings(settings, skip_reload).await
    }

    pub async fn fetch_connections_summary(&self) -> Value {
        let Ok((port, sess)) = self.ensure_session().await else {
            return Value::Null;
        };
        let url = format!("http://127.0.0.1:{port}/api/connections");
        let resp = self
            .client
            .get(&url)
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .timeout(Duration::from_secs(3))
            .send()
            .await;
        match resp {
            Ok(r) if r.status().is_success() => r.json().await.unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }

    pub async fn sync_subscriptions(&self, force_reload: bool) -> Result<Value, String> {
        let (port, sess) = self.ensure_session().await?;
        let url = format!("http://127.0.0.1:{port}/api/sync");
        let resp = self
            .client
            .post(&url)
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .header("X-CSRF-Token", sess.csrf_token)
            .json(&json!({ "force_reload": force_reload }))
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| format!("local POST /api/sync failed: {e}"))?;
        if resp.status().as_u16() == 401 {
            self.inner.lock().await.session = None;
            return Err("local session expired".to_string());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let err_body: Value = resp.json().await.unwrap_or_default();
            let detail = err_body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("subscription sync failed");
            return Err(format!("sync failed (HTTP {status}): {detail}"));
        }
        resp.json()
            .await
            .map_err(|e| format!("invalid /api/sync JSON: {e}"))
    }

    pub async fn update_subscription_url(
        &self,
        new_url: &str,
        skip_reload: bool,
    ) -> Result<(), String> {
        let mut settings = self.fetch_local_settings().await?;
        let obj = settings
            .as_object_mut()
            .ok_or_else(|| "settings payload is not an object".to_string())?;
        let old_default = obj
            .get("default_sub_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        obj.insert("default_sub_url".to_string(), Value::String(new_url.into()));
        if let Some(regions) = obj.get_mut("regions").and_then(Value::as_array_mut) {
            if regions.len() == 1 {
                if let Some(r) = regions[0].as_object_mut() {
                    r.insert("sub_url".to_string(), Value::String(new_url.into()));
                }
            } else {
                let mut updated_any = false;
                if !old_default.is_empty() {
                    for r in regions.iter_mut() {
                        if let Some(robj) = r.as_object_mut() {
                            let cur = robj
                                .get("sub_url")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .trim();
                            if cur == old_default {
                                robj.insert("sub_url".to_string(), Value::String(new_url.into()));
                                updated_any = true;
                            }
                        }
                    }
                }
                if !updated_any {
                    let target_idx = regions
                        .iter()
                        .position(|r| r.get("enabled").and_then(Value::as_bool).unwrap_or(true))
                        .or(if regions.is_empty() { None } else { Some(0) });
                    if let Some(robj) = target_idx
                        .and_then(|idx| regions.get_mut(idx))
                        .and_then(Value::as_object_mut)
                    {
                        robj.insert("sub_url".to_string(), Value::String(new_url.into()));
                    }
                }
            }
        }
        self.save_local_settings(settings, skip_reload).await
    }

    pub async fn set_region_top_n(
        &self,
        region_tag: &str,
        top_n: u32,
        skip_reload: bool,
    ) -> Result<(), String> {
        let tag = validate_region_tag(region_tag)?;
        let clamped = top_n.clamp(1, 5);
        let mut settings = self.fetch_local_settings().await?;
        let regions = settings
            .get_mut("regions")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| "settings.regions is missing".to_string())?;
        let target = regions
            .iter_mut()
            .find(|r| {
                r.get("tag")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case(&tag))
            })
            .and_then(Value::as_object_mut)
            .ok_or_else(|| format!("region '{tag}' not found"))?;
        target.insert("top_n".to_string(), Value::from(clamped));
        self.save_local_settings(settings, skip_reload).await
    }

    pub fn list_local_subscriptions(&self) -> Vec<LocalSubscriptionItem> {
        let settings_path = self.paths.data_dir.join("settings.json");
        let Ok(raw) = fs::read_to_string(settings_path) else {
            return Vec::new();
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            return Vec::new();
        };
        let default_url = val
            .get("default_sub_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let Some(regions) = val.get("regions").and_then(Value::as_array) else {
            return Vec::new();
        };
        let mut items = Vec::with_capacity(regions.len());
        for r in regions {
            let tag = r
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if tag.is_empty() {
                continue;
            }
            let remark = r
                .get("remark")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&tag)
                .to_string();
            let raw_sub = r
                .get("sub_url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let sub_url = if raw_sub.is_empty() {
                default_url.clone()
            } else {
                raw_sub.to_string()
            };
            let enabled = r.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let top_n = r
                .get("top_n")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .map_or(1, |n| n.clamp(1, 5));
            let node_regex = r
                .get("node_regex")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let lan_port = r
                .get("lan_port")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .unwrap_or(0);
            items.push(LocalSubscriptionItem {
                tag,
                remark,
                sub_url,
                enabled,
                top_n,
                node_regex,
                lan_port,
            });
        }
        items
    }

    pub async fn add_local_subscription(
        &self,
        remark: &str,
        sub_url: &str,
        node_regex: &str,
        skip_reload: bool,
    ) -> Result<LocalSubscriptionItem, String> {
        let mut settings = self.fetch_local_settings().await?;
        let next_port = pick_next_region_port(&settings);
        let default_protocols = settings
            .get("default_protocols")
            .cloned()
            .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()));
        let default_exclude_regex = settings
            .get("default_exclude_regex")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let regions = settings
            .get_mut("regions")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| "settings.regions is missing".to_string())?;
        let existing_tags: Vec<String> = regions
            .iter()
            .filter_map(|r| r.get("tag").and_then(Value::as_str))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let tag = generate_unique_region_tag(remark, &existing_tags);
        let protocols = default_protocols
            .or_else(|| {
                regions
                    .first()
                    .and_then(|r| r.get("protocols"))
                    .cloned()
                    .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()))
            })
            .unwrap_or_else(|| {
                json!([
                    "anytls",
                    "vless",
                    "hysteria2",
                    "tuic",
                    "trojan",
                    "vmess",
                    "shadowsocks"
                ])
            });
        let exclude_regex = if !default_exclude_regex.is_empty() {
            default_exclude_regex
        } else {
            regions
                .first()
                .and_then(|r| r.get("exclude_regex"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let clean_remark = if remark.trim().is_empty() {
            tag.clone()
        } else {
            remark.trim().to_string()
        };
        let clean_regex = node_regex.trim().to_string();
        let entry = json!({
            "tag": tag,
            "enabled": true,
            "inbound_tag": format!("in-{tag}"),
            "lan_port": next_port,
            "remark": clean_remark,
            "sub_url": sub_url,
            "protocols": protocols,
            "node_regex": clean_regex,
            "exclude_regex": exclude_regex,
            "top_n": 5,
            "detour_exit": "",
            "pinned_nodes": [],
            "blocked_nodes": [],
        });
        regions.push(entry);
        self.save_local_settings(settings, skip_reload).await?;
        Ok(LocalSubscriptionItem {
            tag,
            remark: clean_remark,
            sub_url: sub_url.to_string(),
            enabled: true,
            top_n: 5,
            node_regex: clean_regex,
            lan_port: next_port,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_local_subscription_item(
        &self,
        tag: &str,
        remark: Option<&str>,
        sub_url: Option<&str>,
        enabled: Option<bool>,
        top_n: Option<u32>,
        node_regex: Option<&str>,
        skip_reload: bool,
    ) -> Result<(), String> {
        let clean_tag = validate_region_tag(tag)?;
        let mut settings = self.fetch_local_settings().await?;
        let regions = settings
            .get_mut("regions")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| "settings.regions is missing".to_string())?;
        let mut found_idx: Option<usize> = None;
        for (i, r) in regions.iter().enumerate() {
            if r.get("tag")
                .and_then(Value::as_str)
                .is_some_and(|t| t.trim().eq_ignore_ascii_case(&clean_tag))
            {
                found_idx = Some(i);
                break;
            }
        }
        let idx = found_idx.ok_or_else(|| format!("subscription '{clean_tag}' not found"))?;
        if let Some(new_enabled) = enabled {
            if !new_enabled {
                let other_enabled = regions.iter().enumerate().any(|(i, r)| {
                    i != idx && r.get("enabled").and_then(Value::as_bool).unwrap_or(true)
                });
                if !other_enabled {
                    return Err("At least one subscription must remain enabled".to_string());
                }
            }
        }
        let target = regions[idx]
            .as_object_mut()
            .ok_or_else(|| "subscription entry is not an object".to_string())?;
        if let Some(v) = remark.map(str::trim).filter(|s| !s.is_empty()) {
            target.insert("remark".to_string(), Value::String(v.to_string()));
        }
        if let Some(v) = sub_url.map(str::trim).filter(|s| !s.is_empty()) {
            target.insert("sub_url".to_string(), Value::String(v.to_string()));
        }
        if let Some(v) = enabled {
            target.insert("enabled".to_string(), Value::Bool(v));
        }
        if let Some(v) = top_n {
            target.insert("top_n".to_string(), Value::from(v.clamp(1, 5)));
        }
        if let Some(v) = node_regex {
            target.insert(
                "node_regex".to_string(),
                Value::String(v.trim().to_string()),
            );
        }
        self.save_local_settings(settings, skip_reload).await
    }

    pub async fn delete_local_subscription_item(
        &self,
        tag: &str,
        skip_reload: bool,
    ) -> Result<(), String> {
        let clean_tag = validate_region_tag(tag)?;
        let mut settings = self.fetch_local_settings().await?;
        let regions = settings
            .get_mut("regions")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| "settings.regions is missing".to_string())?;
        if regions.len() <= 1 {
            return Err("Cannot delete the last subscription".to_string());
        }
        let Some(idx) = regions.iter().position(|r| {
            r.get("tag")
                .and_then(Value::as_str)
                .is_some_and(|t| t.trim().eq_ignore_ascii_case(&clean_tag))
        }) else {
            return Err(format!("subscription '{clean_tag}' not found"));
        };
        let other_enabled = regions
            .iter()
            .enumerate()
            .any(|(i, r)| i != idx && r.get("enabled").and_then(Value::as_bool).unwrap_or(true));
        if !other_enabled {
            return Err("At least one enabled subscription must remain".to_string());
        }
        regions.remove(idx);
        self.save_local_settings(settings, skip_reload).await
    }

    pub fn read_region_top_n_map(&self) -> HashMap<String, u32> {
        let mut out = HashMap::new();
        let settings_path = self.paths.data_dir.join("settings.json");
        let Ok(raw) = fs::read_to_string(settings_path) else {
            return out;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            return out;
        };
        if let Some(regions) = val.get("regions").and_then(Value::as_array) {
            for r in regions {
                if let Some(tag) = r.get("tag").and_then(Value::as_str) {
                    let top_n = r
                        .get("top_n")
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                        .filter(|n| *n >= 1)
                        .unwrap_or(1);
                    out.insert(tag.trim().to_ascii_lowercase(), top_n);
                }
            }
        }
        out
    }

    pub fn read_local_subscription_summary(&self) -> (String, usize, String, u32) {
        let settings_path = self.paths.data_dir.join("settings.json");
        let Ok(raw) = fs::read_to_string(settings_path) else {
            return (String::new(), 0, String::new(), 1);
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            return (String::new(), 0, String::new(), 1);
        };
        let regions = val
            .get("regions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let first_tag = regions
            .first()
            .and_then(|r| r.get("tag"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let first_top_n = regions
            .first()
            .and_then(|r| r.get("top_n"))
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n >= 1)
            .unwrap_or(1);
        let default_url = val
            .get("default_sub_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let sub_url = if !default_url.is_empty() {
            default_url
        } else {
            regions
                .first()
                .and_then(|r| r.get("sub_url"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string()
        };
        (sub_url, regions.len(), first_tag, first_top_n)
    }

    pub async fn clash_fetch_routing_mode(&self) -> Option<String> {
        let (port, secret) = self.read_clash_api_conn()?;
        let url = format_clash_url(port, "/configs");
        let resp = self
            .client
            .get(url)
            .bearer_auth(secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body = resp.json::<Value>().await.ok()?;
        let mode = body.get("mode")?.as_str()?.trim().to_ascii_lowercase();
        match mode.as_str() {
            "rule" | "global" | "direct" => Some(mode),
            _ => None,
        }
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
        let snap = self.clash_fetch_proxy_snapshot().await;
        snap.delays
            .into_iter()
            .map(|(tag, ms)| ClashProxyDelay {
                tag,
                delay_ms: Some(ms),
            })
            .collect()
    }

    pub async fn clash_fetch_proxy_snapshot(&self) -> ClashProxySnapshot {
        let Some((port, secret)) = self.read_clash_api_conn() else {
            return ClashProxySnapshot::default();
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
            return ClashProxySnapshot::default();
        };
        if !resp.status().is_success() {
            return ClashProxySnapshot::default();
        }
        let Ok(body) = resp.json::<Value>().await else {
            return ClashProxySnapshot::default();
        };
        extract_proxy_snapshot(&body)
    }

    pub async fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Relaxed);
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

pub fn extract_proxy_snapshot(payload: &Value) -> ClashProxySnapshot {
    let mut snap = ClashProxySnapshot::default();
    let Some(proxies) = payload.get("proxies").and_then(Value::as_object) else {
        return snap;
    };
    for (tag, entry) in proxies {
        if let Some(delay) = entry
            .get("history")
            .and_then(Value::as_array)
            .and_then(|hist| hist.last())
            .and_then(|item| item.get("delay"))
            .and_then(Value::as_u64)
            .filter(|d| *d > 0)
        {
            snap.delays.insert(tag.clone(), delay);
        }
        if let Some(now) = entry
            .get("now")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            snap.active_now.insert(tag.clone(), now.to_string());
        }
        if let Some(all) = entry.get("all").and_then(Value::as_array) {
            let members: Vec<String> = all
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if !members.is_empty() {
                snap.group_members.insert(tag.clone(), members);
            }
        }
    }
    snap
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

    #[test]
    fn extract_proxy_snapshot_parses_now_all_and_delays() {
        let payload = json!({
            "proxies": {
                "desktop-out": {
                    "type": "Selector",
                    "now": "auto",
                    "all": ["auto", "us", "direct"],
                    "history": [{ "delay": 120 }]
                },
                "auto": {
                    "type": "URLTest",
                    "now": "us",
                    "all": ["us"],
                    "history": [{ "delay": 120 }]
                },
                "us": {
                    "type": "Selector",
                    "now": "us#2",
                    "all": ["us#1", "us#2"],
                    "history": [{ "delay": 95 }]
                },
                "us#1": { "type": "AnyTLS", "history": [{ "delay": 140 }] },
                "us#2": { "type": "VLESS", "history": [{ "delay": 95 }] }
            }
        });
        let snap = extract_proxy_snapshot(&payload);
        assert_eq!(
            snap.active_now.get("desktop-out").map(String::as_str),
            Some("auto")
        );
        assert_eq!(snap.active_now.get("auto").map(String::as_str), Some("us"));
        assert_eq!(snap.active_now.get("us").map(String::as_str), Some("us#2"));
        assert_eq!(
            snap.group_members.get("us").map(Vec::as_slice),
            Some(&["us#1".to_string(), "us#2".to_string()][..])
        );
        assert_eq!(snap.delays.get("us#1").copied(), Some(140));
        assert_eq!(snap.delays.get("us#2").copied(), Some(95));
    }

    #[test]
    fn generate_unique_region_tag_handles_unicode_reserved_and_collisions() {
        let existing = vec!["tokyo".to_string(), "sub".to_string(), "sub-2".to_string()];
        assert_eq!(generate_unique_region_tag("东京节点", &existing), "sub-3");
        assert_eq!(generate_unique_region_tag("auto", &existing), "auto-2");
        assert_eq!(generate_unique_region_tag("Tokyo", &existing), "tokyo-2");
        assert_eq!(
            generate_unique_region_tag("Los Angeles Fast!", &existing),
            "los-angeles-fast"
        );
        assert_eq!(
            generate_unique_region_tag("  --direct--  ", &[]),
            "direct-2"
        );
    }

    #[test]
    fn strip_windows_verbatim_str_handles_drive_unc_and_limits() {
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\C:\Users\demo\python.exe").as_deref(),
            Some(r"C:\Users\demo\python.exe")
        );
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\UNC\server\share\dir").as_deref(),
            Some(r"\\server\share\dir")
        );
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\unc\server\share\dir").as_deref(),
            Some(r"\\server\share\dir")
        );
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\file"),
            None
        );
        let long_path = format!(r"\\?\C:\{}", "a".repeat(260));
        assert_eq!(strip_windows_verbatim_str(&long_path), None);
        assert_eq!(strip_windows_verbatim_str(r"C:\normal\path.exe"), None);
    }

    #[tokio::test]
    async fn loopback_client_reaches_ephemeral_listener() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind loopback listener");
        let port = listener.local_addr().expect("local addr").port();
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });
        let client = build_loopback_client();
        let resp = client
            .get(format!("http://127.0.0.1:{port}/api/me"))
            .send()
            .await
            .expect("GET loopback");
        assert!(resp.status().is_success());
        assert_eq!(resp.text().await.expect("body"), "ok");
        let _ = server.await;
    }

    #[test]
    fn pick_next_region_port_skips_used_ports() {
        let settings = json!({
            "lan_auto_port": 21810,
            "clash_api_port": 21812,
            "regions": [
                { "tag": "us", "lan_port": 21811 },
                { "tag": "jp", "lan_port": 21813 }
            ]
        });
        assert_eq!(pick_next_region_port(&settings), 21814);
    }
}
