use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use relay_box_ipc::TunCapabilities;
use relay_box_sysproxy::{default_bypass_list, SysProxyGuard, SystemProxyConfig};
use reqwest::redirect::Policy;
use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

use crate::config::{
    normalize_lang, normalize_remote_url, normalize_theme, save_config, validate_node_name,
    validate_remote_url, validate_spki_pin, validate_sub_url, DesktopConfig, DesktopPaths,
    DesktopPrefs, RemoteNodeConfig,
};
use crate::core_manager::CoreManager;
use crate::keychain::SecretStore;
use crate::remote::{probe_remote_cert, CertProbeResult, RemoteManager, RemoteNodeStatus};
use crate::supervisor::{extract_session_cookie, SupervisorManager};
use crate::updater::{check_for_updates, install_update, UpdaterCheckResult};

pub struct AppState {
    pub paths: DesktopPaths,
    pub config: Mutex<DesktopConfig>,
    pub core: CoreManager,
    pub supervisor: Arc<SupervisorManager>,
    pub remote: RemoteManager,
    pub sysproxy: Arc<SysProxyGuard>,
    pub keychain: Arc<dyn SecretStore>,
    pub ui: Mutex<LocalUiState>,
    pub quitting: AtomicBool,
    pub shutdown_done: Mutex<bool>,
}

#[derive(Debug, Clone)]
pub struct LocalUiState {
    pub routing_mode: String,
    pub active_region: String,
    pub system_proxy_enabled: bool,
    pub tun_enabled: bool,
    pub last_error: String,
}

impl Default for LocalUiState {
    fn default() -> Self {
        Self {
            routing_mode: "rule".to_string(),
            active_region: "auto".to_string(),
            system_proxy_enabled: false,
            tun_enabled: false,
            last_error: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RegionView {
    pub tag: String,
    pub remark: String,
    pub delay_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalStateView {
    pub running: bool,
    pub setup_mode: bool,
    pub connected: bool,
    pub core_mode: String,
    pub admin_port: u16,
    pub lan_auto_port: u16,
    pub routing_mode: String,
    pub active_region: String,
    pub regions: Vec<RegionView>,
    pub system_proxy_enabled: bool,
    pub tun_enabled: bool,
    pub tun_capability: TunCapabilities,
    pub up_bps: u64,
    pub down_bps: u64,
    pub active_conns: u64,
    pub version: String,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteNodeView {
    pub id: String,
    pub name: String,
    pub url: String,
    pub pinned_spki_sha256: String,
    pub has_saved_credential: bool,
    pub connected: bool,
    pub status: Option<RemoteNodeStatus>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HelperStatusPayload {
    pub capable: bool,
    pub platform_ok: bool,
    pub dev_tun_ok: bool,
    pub cap_net_admin_ok: bool,
    pub helper_installed: bool,
    pub reason: String,
    pub socket_path: String,
    pub install_supported: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DesktopStateResponse {
    pub local: LocalStateView,
    pub nodes: Vec<RemoteNodeView>,
    pub prefs: DesktopPrefs,
}

impl AppState {
    pub async fn build_local_view(&self) -> LocalStateView {
        let core_status = self.core.status().await;
        let core_err = self.core.last_error().await.unwrap_or_default();
        let admin_port = self.supervisor.admin_port().await;
        let lan_auto_port = self.supervisor.read_lan_auto_port();
        let setup_mode = self.supervisor.is_setup_mode();
        let sup_running = self.supervisor.is_running().await;

        let ui = self.ui.lock().await.clone();
        let mut regions: Vec<RegionView> = Vec::new();
        let mut up_bps = 0u64;
        let mut down_bps = 0u64;
        let mut active_conns = 0u64;

        if sup_running && !setup_mode {
            if let Ok(status_json) = self.supervisor.fetch_status().await {
                if let Some(upstreams) = status_json.get("upstreams").and_then(Value::as_array) {
                    for u in upstreams {
                        let tag = u
                            .get("tag")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if tag.is_empty() {
                            continue;
                        }
                        let remark = u
                            .get("remark")
                            .and_then(Value::as_str)
                            .unwrap_or(&tag)
                            .to_string();
                        regions.push(RegionView {
                            tag,
                            remark,
                            delay_ms: None,
                        });
                    }
                }
            }
            if let Ok(tel_json) = self.supervisor.fetch_telemetry().await {
                up_bps = tel_json.get("up_bps").and_then(Value::as_u64).unwrap_or(0);
                down_bps = tel_json
                    .get("down_bps")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                active_conns = tel_json
                    .get("active_conns")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
            }
            if core_status.running && !regions.is_empty() {
                let delays = self.supervisor.clash_fetch_region_delays().await;
                for r in &mut regions {
                    if let Some(d) = delays.iter().find(|d| d.tag == r.tag) {
                        r.delay_ms = d.delay_ms;
                    }
                }
            }
        }

        let last_error = if !ui.last_error.is_empty() {
            ui.last_error
        } else {
            core_err
        };

        let tun_capability = self.core.query_tun_capabilities().await;

        LocalStateView {
            running: core_status.running,
            setup_mode,
            connected: core_status.running,
            core_mode: core_status.mode.to_string(),
            admin_port,
            lan_auto_port,
            routing_mode: ui.routing_mode,
            active_region: ui.active_region,
            regions,
            system_proxy_enabled: ui.system_proxy_enabled && self.sysproxy.is_active(),
            tun_enabled: ui.tun_enabled,
            tun_capability,
            up_bps,
            down_bps,
            active_conns,
            version: env!("CARGO_PKG_VERSION").to_string(),
            last_error,
        }
    }

    pub async fn build_node_view(&self, node: &RemoteNodeConfig) -> RemoteNodeView {
        let connected = self.remote.is_connected(&node.id).await;
        let status = if connected {
            self.remote.cached_status(&node.id).await
        } else {
            None
        };
        RemoteNodeView {
            id: node.id.clone(),
            name: node.name.clone(),
            url: node.url.clone(),
            pinned_spki_sha256: node.pinned_spki_sha256.clone().unwrap_or_default(),
            has_saved_credential: node.has_saved_credential,
            connected,
            status,
        }
    }

    pub async fn find_node(&self, node_id: &str) -> Result<RemoteNodeConfig, String> {
        let cfg = self.config.lock().await;
        cfg.nodes
            .iter()
            .find(|n| n.id == node_id)
            .cloned()
            .ok_or_else(|| format!("remote node not found: {node_id}"))
    }

    pub async fn set_node_saved_credential(
        &self,
        node_id: &str,
        saved: bool,
    ) -> Result<RemoteNodeConfig, String> {
        let mut cfg = self.config.lock().await;
        let node = cfg
            .nodes
            .iter_mut()
            .find(|n| n.id == node_id)
            .ok_or_else(|| format!("remote node not found: {node_id}"))?;
        node.has_saved_credential = saved;
        let updated = node.clone();
        save_config(&self.paths.nodes_file, &cfg).map_err(|e| e.to_string())?;
        Ok(updated)
    }

    pub fn is_quitting(&self) -> bool {
        self.quitting.load(Ordering::SeqCst)
    }

    pub fn set_quitting(&self, value: bool) {
        self.quitting.store(value, Ordering::SeqCst);
    }

    pub async fn graceful_shutdown(&self) {
        let mut done = self.shutdown_done.lock().await;
        if *done {
            return;
        }
        let _ = self.sysproxy.disable();
        {
            let mut ui = self.ui.lock().await;
            ui.system_proxy_enabled = false;
        }
        self.supervisor.shutdown().await;
        self.core.shutdown().await;
        *done = true;
    }
}

fn emit_local_state(app: &AppHandle, view: &LocalStateView) {
    crate::tray::sync_tray(app, view);
    let _ = app.emit("state-changed", view);
}

fn sanitize_window_label(node_id: &str) -> String {
    let cleaned: String = node_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "node".to_string()
    } else {
        cleaned
    }
}

async fn run_quick_connect(state: &AppState, raw_sub_url: &str) -> Result<LocalStateView, String> {
    let sub_url = validate_sub_url(raw_sub_url).map_err(|e| e.to_string())?;
    if !state.supervisor.is_running().await {
        state.supervisor.start().await?;
    }
    state.supervisor.apply_quick_connect(&sub_url).await?;
    if let Err((_, msg)) = state.core.start_singbox().await {
        state.ui.lock().await.last_error = msg.clone();
        return Err(msg);
    }
    state.ui.lock().await.last_error.clear();
    Ok(state.build_local_view().await)
}

#[tauri::command]
pub async fn desktop_get_state(
    state: State<'_, Arc<AppState>>,
) -> Result<DesktopStateResponse, String> {
    let local = state.build_local_view().await;
    let (raw_nodes, prefs) = {
        let cfg = state.config.lock().await;
        (cfg.nodes.clone(), cfg.prefs.clone())
    };
    let mut nodes = Vec::with_capacity(raw_nodes.len());
    for n in &raw_nodes {
        nodes.push(state.build_node_view(n).await);
    }
    Ok(DesktopStateResponse {
        local,
        nodes,
        prefs,
    })
}

#[tauri::command]
pub async fn local_quick_connect(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    sub_url: String,
) -> Result<LocalStateView, String> {
    match run_quick_connect(&state, &sub_url).await {
        Ok(view) => {
            emit_local_state(&app, &view);
            Ok(view)
        }
        Err(err) => {
            state.ui.lock().await.last_error = err.clone();
            Err(err)
        }
    }
}

pub async fn set_local_connected(
    state: &AppState,
    connected: bool,
) -> Result<LocalStateView, String> {
    if connected {
        if state.supervisor.is_setup_mode() {
            return Err("Please paste a subscription URL first".to_string());
        }
        if !state.supervisor.is_running().await {
            if let Err(err) = state.supervisor.start().await {
                state.ui.lock().await.last_error = err.clone();
                return Err(err);
            }
        }
        if let Err((_code, msg)) = state.core.start_singbox().await {
            state.ui.lock().await.last_error = msg.clone();
            return Err(msg);
        }
        state.ui.lock().await.last_error.clear();
    } else {
        if state.sysproxy.is_active() {
            let _ = state.sysproxy.disable();
        }
        let _ = state.core.stop_singbox().await;
        let mut ui = state.ui.lock().await;
        ui.system_proxy_enabled = false;
        ui.last_error.clear();
    }
    Ok(state.build_local_view().await)
}

#[tauri::command]
pub async fn local_set_connected(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    connected: bool,
) -> Result<LocalStateView, String> {
    let view = set_local_connected(&state, connected).await?;
    emit_local_state(&app, &view);
    Ok(view)
}

pub async fn switch_local_region(state: &AppState, target: &str) -> Result<LocalStateView, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err("invalid region target".to_string());
    }
    if state.core.status().await.running {
        state.supervisor.clash_switch_region(trimmed).await?;
    }
    state.ui.lock().await.active_region = trimmed.to_string();
    Ok(state.build_local_view().await)
}

#[tauri::command]
pub async fn local_switch_region(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    target: String,
) -> Result<LocalStateView, String> {
    let view = switch_local_region(&state, &target).await?;
    emit_local_state(&app, &view);
    Ok(view)
}

pub async fn set_local_routing_mode(
    state: &AppState,
    mode: &str,
) -> Result<LocalStateView, String> {
    let trimmed = mode.trim();
    if !matches!(trimmed, "rule" | "global" | "direct") {
        return Err(format!("invalid routing mode '{trimmed}'"));
    }
    if state.core.status().await.running {
        state.supervisor.clash_set_routing_mode(trimmed).await?;
    }
    state.ui.lock().await.routing_mode = trimmed.to_string();
    Ok(state.build_local_view().await)
}

#[tauri::command]
pub async fn local_set_routing_mode(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    mode: String,
) -> Result<LocalStateView, String> {
    let view = set_local_routing_mode(&state, &mode).await?;
    emit_local_state(&app, &view);
    Ok(view)
}

pub async fn set_local_system_proxy(
    state: &AppState,
    enabled: bool,
) -> Result<LocalStateView, String> {
    if enabled {
        let port = state.supervisor.read_lan_auto_port();
        let cfg = SystemProxyConfig {
            enable: true,
            host: "127.0.0.1".to_string(),
            http_port: port,
            socks_port: port,
            bypass: default_bypass_list(),
        };
        state
            .sysproxy
            .enable(&cfg)
            .map_err(|e| format!("failed to enable system proxy: {e}"))?;
    } else {
        state
            .sysproxy
            .disable()
            .map_err(|e| format!("failed to disable system proxy: {e}"))?;
    }
    state.ui.lock().await.system_proxy_enabled = enabled;
    Ok(state.build_local_view().await)
}

#[tauri::command]
pub async fn local_set_system_proxy(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<LocalStateView, String> {
    let view = set_local_system_proxy(&state, enabled).await?;
    emit_local_state(&app, &view);
    Ok(view)
}

async fn update_tun_setting_via_admin(state: &AppState, enabled: bool) -> Result<(), String> {
    if !state.supervisor.is_running().await {
        state.supervisor.start().await?;
    }
    let (port, code) = state.supervisor.request_exchange_code().await?;
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| format!("failed to build loopback HTTP client: {e}"))?;

    let ex_url = format!("http://127.0.0.1:{port}/api/desktop/exchange?code={code}");
    let ex_resp = client
        .get(&ex_url)
        .send()
        .await
        .map_err(|e| format!("local desktop exchange failed: {e}"))?;
    let cookie = extract_session_cookie(ex_resp.headers())
        .ok_or_else(|| "missing relay_session cookie from desktop exchange".to_string())?;
    let cookie_hdr = format!("relay_session={cookie}");

    let me_url = format!("http://127.0.0.1:{port}/api/me");
    let me_json: Value = client
        .get(&me_url)
        .header("Cookie", &cookie_hdr)
        .send()
        .await
        .map_err(|e| format!("local /api/me failed: {e}"))?
        .json()
        .await
        .map_err(|e| format!("invalid /api/me JSON: {e}"))?;
    let csrf = me_json
        .get("csrf_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing csrf_token from local /api/me".to_string())?;

    let settings_url = format!("http://127.0.0.1:{port}/api/settings");
    let get_resp = client
        .get(&settings_url)
        .header("Cookie", &cookie_hdr)
        .send()
        .await
        .map_err(|e| format!("local GET /api/settings failed: {e}"))?;
    if !get_resp.status().is_success() {
        return Err(format!(
            "local GET /api/settings returned HTTP {}",
            get_resp.status()
        ));
    }
    let body: Value = get_resp
        .json()
        .await
        .map_err(|e| format!("invalid /api/settings JSON: {e}"))?;
    let mut settings = body
        .get("settings")
        .cloned()
        .ok_or_else(|| "missing settings object in GET /api/settings".to_string())?;
    let obj = settings
        .as_object_mut()
        .ok_or_else(|| "settings payload is not an object".to_string())?;
    obj.insert("tun_enabled".to_string(), Value::Bool(enabled));

    let put_resp = client
        .put(&settings_url)
        .header("Cookie", &cookie_hdr)
        .header("X-CSRF-Token", csrf)
        .json(&json!({ "settings": settings }))
        .send()
        .await
        .map_err(|e| format!("local PUT /api/settings failed: {e}"))?;
    if !put_resp.status().is_success() {
        let status = put_resp.status();
        let err_body: Value = put_resp.json().await.unwrap_or_default();
        let detail = err_body
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("failed to update tun_enabled setting");
        return Err(format!("TUN update failed (HTTP {status}): {detail}"));
    }
    Ok(())
}

fn locate_staged_helper_bin(app: &AppHandle) -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        "relay-box-helper.exe"
    } else {
        "relay-box-helper"
    };
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(dir) = current_exe.parent() {
            let sibling = dir.join(exe_name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    if let Ok(res_dir) = app.path().resource_dir() {
        let bin_dir = res_dir.join("binaries");
        let direct = bin_dir.join(exe_name);
        if direct.is_file() {
            return Some(direct);
        }
        if let Ok(entries) = std::fs::read_dir(&bin_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("relay-box-helper"))
                {
                    return Some(p);
                }
            }
        }
    }
    if cfg!(debug_assertions) {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if let Some(desktop_dir) = manifest_dir.parent() {
            for profile in ["debug", "release"] {
                let candidate = desktop_dir.join("target").join(profile).join(exe_name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn locate_staged_singbox_bin(app: &AppHandle) -> Option<PathBuf> {
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(dir) = current_exe.parent() {
            let sibling = dir.join("sing-box");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    if let Ok(res_dir) = app.path().resource_dir() {
        let direct = res_dir.join("binaries").join("sing-box");
        if direct.is_file() {
            return Some(direct);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

#[cfg(target_os = "macos")]
fn applescript_escape(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

#[tauri::command]
pub async fn helper_status(state: State<'_, Arc<AppState>>) -> Result<HelperStatusPayload, String> {
    let caps = state.core.query_tun_capabilities().await;
    Ok(HelperStatusPayload {
        capable: caps.capable,
        platform_ok: caps.platform_ok,
        dev_tun_ok: caps.dev_tun_ok,
        cap_net_admin_ok: caps.cap_net_admin_ok,
        helper_installed: caps.helper_installed,
        reason: caps.reason,
        socket_path: state
            .core
            .helper_socket_path()
            .to_string_lossy()
            .into_owned(),
        install_supported: cfg!(any(target_os = "macos", target_os = "linux")),
    })
}

#[tauri::command]
pub async fn helper_install(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<HelperStatusPayload, String> {
    let helper_src = locate_staged_helper_bin(&app).ok_or_else(|| {
        "relay-box-helper binary is not built or staged yet. Build with `cargo build --bin relay-box-helper` first."
            .to_string()
    })?;

    #[cfg(target_os = "macos")]
    {
        let helper_dest = "/Library/Application Support/RelayBox/bin/relay-box-helper";
        let singbox_dest = "/Library/Application Support/RelayBox/bin/sing-box";
        let plist_dest = "/Library/LaunchDaemons/io.github.alioth1017.relay-box-helper.plist";
        let sock = "/var/run/relay-box/helper.sock";
        let mut script = format!(
            "mkdir -p '/Library/Application Support/RelayBox/bin' '/var/run/relay-box' && \
             install -o root -g wheel -m 0755 {} {} && ",
            shell_single_quote(&helper_src.to_string_lossy()),
            shell_single_quote(helper_dest),
        );
        if let Some(sb_src) = locate_staged_singbox_bin(&app) {
            script.push_str(&format!(
                "install -o root -g wheel -m 0755 {} {} && ",
                shell_single_quote(&sb_src.to_string_lossy()),
                shell_single_quote(singbox_dest),
            ));
        }
        script.push_str(&format!(
            "{} --print-manifest --socket {} > {} && \
             chown root:wheel {} && chmod 0644 {} && \
             (launchctl bootout system/io.github.alioth1017.relay-box-helper 2>/dev/null || true) && \
             launchctl bootstrap system {}",
            shell_single_quote(helper_dest),
            shell_single_quote(sock),
            shell_single_quote(plist_dest),
            shell_single_quote(plist_dest),
            shell_single_quote(plist_dest),
            shell_single_quote(plist_dest),
        ));
        let osa = format!(
            "do shell script \"{}\" with administrator privileges",
            applescript_escape(&script)
        );
        let status = tokio::process::Command::new("osascript")
            .arg("-e")
            .arg(osa)
            .status()
            .await
            .map_err(|e| format!("failed to launch osascript: {e}"))?;
        if !status.success() {
            return Err("helper installation was cancelled or failed".to_string());
        }
    }

    #[cfg(target_os = "linux")]
    {
        let helper_src_str = helper_src.to_string_lossy().into_owned();
        let script = "set -e; \
            groupadd -f relay-box; \
            id -u _relaybox >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin -g relay-box _relaybox; \
            install -d -m 0755 /usr/local/lib/relay-box; \
            install -o root -g root -m 0755 \"$1\" /usr/local/lib/relay-box/relay-box-helper; \
            /usr/local/lib/relay-box/relay-box-helper --print-manifest | awk '/^# relay-box-helper\\.service$/{f=\"/etc/systemd/system/relay-box-helper.service\";next}/^# relay-box-helper\\.socket$/{f=\"/etc/systemd/system/relay-box-helper.socket\";next}f{print > f}'; \
            systemctl daemon-reload; \
            systemctl enable --now relay-box-helper.socket relay-box-helper.service";
        let status = tokio::process::Command::new("pkexec")
            .arg("/bin/sh")
            .arg("-c")
            .arg(script)
            .arg("relay-box-install")
            .arg(helper_src_str)
            .status()
            .await
            .map_err(|e| format!("failed to launch pkexec: {e}"))?;
        if !status.success() {
            return Err("helper installation via pkexec was cancelled or failed".to_string());
        }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = &state;
        return Err(format!(
            "Run an elevated Administrator shell to install {} as the relay-box helper service.",
            helper_src.display()
        ));
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = tokio::time::sleep(Duration::from_millis(300)).await;
        helper_status(state).await
    }
}

#[tauri::command]
pub async fn helper_uninstall(
    state: State<'_, Arc<AppState>>,
) -> Result<HelperStatusPayload, String> {
    #[cfg(target_os = "macos")]
    {
        let script = "(launchctl bootout system/io.github.alioth1017.relay-box-helper 2>/dev/null || true) && \
            rm -f '/Library/LaunchDaemons/io.github.alioth1017.relay-box-helper.plist' \
            '/Library/Application Support/RelayBox/bin/relay-box-helper' \
            '/var/run/relay-box/helper.sock'";
        let osa = format!(
            "do shell script \"{}\" with administrator privileges",
            applescript_escape(script)
        );
        let status = tokio::process::Command::new("osascript")
            .arg("-e")
            .arg(osa)
            .status()
            .await
            .map_err(|e| format!("failed to launch osascript: {e}"))?;
        if !status.success() {
            return Err("helper uninstall was cancelled or failed".to_string());
        }
    }

    #[cfg(target_os = "linux")]
    {
        let script = "set -e; \
            systemctl disable --now relay-box-helper.service relay-box-helper.socket 2>/dev/null || true; \
            rm -f /etc/systemd/system/relay-box-helper.service /etc/systemd/system/relay-box-helper.socket /usr/local/lib/relay-box/relay-box-helper; \
            systemctl daemon-reload";
        let status = tokio::process::Command::new("pkexec")
            .arg("/bin/sh")
            .arg("-c")
            .arg(script)
            .status()
            .await
            .map_err(|e| format!("failed to launch pkexec: {e}"))?;
        if !status.success() {
            return Err("helper uninstall via pkexec was cancelled or failed".to_string());
        }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = &state;
        return Err(
            "Run an elevated Administrator shell to stop and remove relay-box-helper.exe."
                .to_string(),
        );
    }

    #[cfg(not(target_os = "windows"))]
    {
        state.ui.lock().await.tun_enabled = false;
        helper_status(state).await
    }
}

pub async fn set_local_tun(state: &AppState, enabled: bool) -> Result<LocalStateView, String> {
    if enabled {
        let caps = state.core.query_tun_capabilities().await;
        if !caps.capable {
            return Err(if caps.reason.is_empty() {
                "Privileged TUN helper is not installed or capable".to_string()
            } else {
                caps.reason
            });
        }
    }
    if state.supervisor.is_setup_mode() {
        return Err("Please paste a subscription URL first".to_string());
    }
    update_tun_setting_via_admin(state, enabled).await?;
    state.ui.lock().await.tun_enabled = enabled;
    Ok(state.build_local_view().await)
}

#[tauri::command]
pub async fn local_set_tun(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<LocalStateView, String> {
    let view = set_local_tun(&state, enabled).await?;
    emit_local_state(&app, &view);
    Ok(view)
}

#[tauri::command]
pub async fn local_get_logs(
    state: State<'_, Arc<AppState>>,
    lines: Option<usize>,
) -> Result<Value, String> {
    let limit = lines.unwrap_or(200);
    let out = state.core.get_logs(limit);
    Ok(json!({ "lines": out }))
}

pub async fn open_console_window(
    app: &AppHandle,
    state: &AppState,
    node_id: &str,
) -> Result<Value, String> {
    let (label, title, target_url) = if node_id == "local" {
        if !state.supervisor.is_running().await {
            state.supervisor.start().await?;
        }
        let (port, code) = state.supervisor.request_exchange_code().await?;
        let url_str = format!("http://127.0.0.1:{port}/api/desktop/exchange?code={code}");
        let url = Url::parse(&url_str).map_err(|e| e.to_string())?;
        (
            "console-local".to_string(),
            "relay-box Console (Local)".to_string(),
            url,
        )
    } else {
        let node = state.find_node(node_id).await?;
        let url = validate_remote_url(&node.url).map_err(|e| e.to_string())?;
        let label = format!("console-remote-{}", sanitize_window_label(&node.id));
        let title = format!("relay-box Console — {}", node.name);
        (label, title, url)
    };

    if let Some(existing) = app.get_webview_window(&label) {
        let _ = existing.navigate(target_url);
        let _ = existing.unminimize();
        let _ = existing.set_focus();
    } else {
        WebviewWindowBuilder::new(app, &label, WebviewUrl::External(target_url))
            .title(title)
            .inner_size(1200.0, 780.0)
            .min_inner_size(900.0, 600.0)
            .build()
            .map_err(|e| format!("failed to open console window: {e}"))?;
    }

    Ok(json!({ "opened": true, "nodeId": node_id }))
}

#[tauri::command]
pub async fn open_full_console(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    node_id: String,
) -> Result<Value, String> {
    open_console_window(&app, &state, &node_id).await
}

#[tauri::command]
pub async fn node_probe_cert(url: String) -> Result<CertProbeResult, String> {
    probe_remote_cert(&url).await
}

#[tauri::command]
pub async fn node_add(
    state: State<'_, Arc<AppState>>,
    name: String,
    url: String,
    pinned_spki_sha256: Option<String>,
) -> Result<RemoteNodeView, String> {
    let clean_name = validate_node_name(&name).map_err(|e| e.to_string())?;
    let clean_url = normalize_remote_url(&url).map_err(|e| e.to_string())?;
    let clean_pin = match pinned_spki_sha256 {
        Some(raw) if !raw.trim().is_empty() => {
            Some(validate_spki_pin(&raw).map_err(|e| e.to_string())?)
        }
        _ => None,
    };

    let node = RemoteNodeConfig {
        id: format!("node-{}", Uuid::new_v4().simple()),
        name: clean_name,
        url: clean_url,
        pinned_spki_sha256: clean_pin,
        has_saved_credential: false,
    };

    {
        let mut cfg = state.config.lock().await;
        cfg.nodes.push(node.clone());
        save_config(&state.paths.nodes_file, &cfg).map_err(|e| e.to_string())?;
    }

    Ok(state.build_node_view(&node).await)
}

#[tauri::command]
pub async fn node_remove(
    state: State<'_, Arc<AppState>>,
    node_id: String,
) -> Result<Value, String> {
    {
        let mut cfg = state.config.lock().await;
        let before = cfg.nodes.len();
        cfg.nodes.retain(|n| n.id != node_id);
        if cfg.nodes.len() == before {
            return Err(format!("remote node not found: {node_id}"));
        }
        save_config(&state.paths.nodes_file, &cfg).map_err(|e| e.to_string())?;
    }
    let kc = Arc::clone(&state.keychain);
    let nid = node_id.clone();
    let _ = tokio::task::spawn_blocking(move || kc.delete_secret(&nid)).await;
    state.remote.remove_node(&node_id).await;
    Ok(json!({ "removed": true }))
}

#[tauri::command]
pub async fn node_login(
    state: State<'_, Arc<AppState>>,
    node_id: String,
    password: String,
    totp_code: Option<String>,
    remember_in_keychain: Option<bool>,
) -> Result<Value, String> {
    if password.is_empty() {
        return Err("password must not be empty".to_string());
    }
    let mut node = state.find_node(&node_id).await?;
    let _status = state
        .remote
        .login(&node, &password, totp_code.as_deref())
        .await?;

    let mut keychain_error: Option<String> = None;
    if remember_in_keychain.unwrap_or(false) {
        let kc = Arc::clone(&state.keychain);
        let nid = node_id.clone();
        let pw = password.clone();
        let save_res = tokio::task::spawn_blocking(move || kc.set_secret(&nid, &pw))
            .await
            .map_err(|e| format!("keychain task failed: {e}"))
            .and_then(|r| r);
        match save_res {
            Ok(()) => match state.set_node_saved_credential(&node_id, true).await {
                Ok(updated) => node = updated,
                Err(err) => {
                    keychain_error = Some(format!(
                        "Saved credential in OS Keychain, but failed to update node metadata: {err}"
                    ));
                }
            },
            Err(err) => {
                keychain_error = Some(err);
            }
        }
    }

    let view = state.build_node_view(&node).await;
    Ok(json!({
        "ok": true,
        "node": view,
        "keychain_error": keychain_error,
    }))
}

#[tauri::command]
pub async fn node_unlock_from_keychain(
    state: State<'_, Arc<AppState>>,
    node_id: String,
    totp_code: Option<String>,
) -> Result<Value, String> {
    let node = state.find_node(&node_id).await?;
    let kc = Arc::clone(&state.keychain);
    let nid = node_id.clone();
    let secret = match tokio::task::spawn_blocking(move || kc.get_secret(&nid))
        .await
        .map_err(|e| format!("keychain task failed: {e}"))??
    {
        Some(s) => s,
        None => {
            let _ = state.set_node_saved_credential(&node_id, false).await;
            return Err("No saved password found in OS Keychain for this node.".to_string());
        }
    };
    let _status = state
        .remote
        .login(&node, &secret, totp_code.as_deref())
        .await?;
    let view = state.build_node_view(&node).await;
    Ok(json!({ "ok": true, "node": view }))
}

#[tauri::command]
pub async fn node_forget_keychain(
    state: State<'_, Arc<AppState>>,
    node_id: String,
) -> Result<Value, String> {
    let _ = state.find_node(&node_id).await?;
    let kc = Arc::clone(&state.keychain);
    let nid = node_id.clone();
    tokio::task::spawn_blocking(move || kc.delete_secret(&nid))
        .await
        .map_err(|e| format!("keychain task failed: {e}"))??;
    let updated = state.set_node_saved_credential(&node_id, false).await?;
    let view = state.build_node_view(&updated).await;
    Ok(json!({ "ok": true, "node": view }))
}

#[tauri::command]
pub async fn get_autostart(app: AppHandle) -> Result<bool, String> {
    use tauri_plugin_autostart::ManagerExt;
    app.autolaunch()
        .is_enabled()
        .map_err(|e| format!("failed to query launch-at-login setting: {e}"))
}

#[tauri::command]
pub async fn set_autostart(app: AppHandle, enabled: bool) -> Result<bool, String> {
    use tauri_plugin_autostart::ManagerExt;
    let mgr = app.autolaunch();
    if enabled {
        mgr.enable()
            .map_err(|e| format!("failed to enable launch at login: {e}"))?;
    } else {
        mgr.disable()
            .map_err(|e| format!("failed to disable launch at login: {e}"))?;
    }
    mgr.is_enabled()
        .map_err(|e| format!("failed to verify launch-at-login setting: {e}"))
}

#[tauri::command]
pub async fn updater_check(app: AppHandle) -> Result<UpdaterCheckResult, String> {
    check_for_updates(&app).await
}

#[tauri::command]
pub async fn updater_install(app: AppHandle) -> Result<(), String> {
    install_update(&app).await
}

#[tauri::command]
pub async fn node_refresh(
    state: State<'_, Arc<AppState>>,
    node_id: String,
) -> Result<RemoteNodeView, String> {
    let node = state.find_node(&node_id).await?;
    let _ = state.remote.refresh(&node).await?;
    Ok(state.build_node_view(&node).await)
}

#[tauri::command]
pub async fn node_sync(state: State<'_, Arc<AppState>>, node_id: String) -> Result<Value, String> {
    let node = state.find_node(&node_id).await?;
    state.remote.sync(&node).await?;
    Ok(json!({ "ok": true }))
}

#[tauri::command]
pub async fn node_doctor(
    state: State<'_, Arc<AppState>>,
    node_id: String,
) -> Result<Value, String> {
    let node = state.find_node(&node_id).await?;
    state.remote.doctor(&node).await
}

#[tauri::command]
pub async fn node_import_sub_to_local(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    node_id: String,
) -> Result<Value, String> {
    let node = state.find_node(&node_id).await?;
    let sub_url = state.remote.fetch_subscription_url(&node).await?;
    let view = run_quick_connect(&state, &sub_url).await?;
    emit_local_state(&app, &view);
    Ok(json!({ "ok": true }))
}

#[tauri::command]
pub async fn save_prefs(
    state: State<'_, Arc<AppState>>,
    theme: String,
    lang: String,
) -> Result<Value, String> {
    let mut cfg = state.config.lock().await;
    cfg.prefs.theme = normalize_theme(&theme);
    cfg.prefs.lang = normalize_lang(&lang);
    save_config(&state.paths.nodes_file, &cfg).map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true }))
}
