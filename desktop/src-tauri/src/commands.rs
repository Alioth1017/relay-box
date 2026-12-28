use std::sync::Arc;

use relay_box_ipc::TunCapabilities;
use relay_box_sysproxy::{default_bypass_list, SysProxyGuard, SystemProxyConfig};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Manager, State, WebviewUrl, WebviewWindowBuilder};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

use crate::config::{
    normalize_lang, normalize_remote_url, normalize_theme, save_config, validate_node_name,
    validate_remote_url, validate_spki_pin, validate_sub_url, DesktopConfig, DesktopPaths,
    DesktopPrefs, RemoteNodeConfig,
};
use crate::core_manager::{default_tun_capabilities, CoreManager};
use crate::remote::{probe_remote_cert, CertProbeResult, RemoteManager, RemoteNodeStatus};
use crate::supervisor::SupervisorManager;

pub struct AppState {
    pub paths: DesktopPaths,
    pub config: Mutex<DesktopConfig>,
    pub core: CoreManager,
    pub supervisor: Arc<SupervisorManager>,
    pub remote: RemoteManager,
    pub sysproxy: Arc<SysProxyGuard>,
    pub ui: Mutex<LocalUiState>,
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
    pub connected: bool,
    pub status: Option<RemoteNodeStatus>,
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
            tun_capability: default_tun_capabilities(),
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

    pub async fn graceful_shutdown(&self) {
        let _ = self.sysproxy.disable();
        {
            let mut ui = self.ui.lock().await;
            ui.system_proxy_enabled = false;
        }
        self.supervisor.shutdown().await;
        self.core.shutdown().await;
    }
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
    state: State<'_, Arc<AppState>>,
    sub_url: String,
) -> Result<LocalStateView, String> {
    match run_quick_connect(&state, &sub_url).await {
        Ok(view) => Ok(view),
        Err(err) => {
            state.ui.lock().await.last_error = err.clone();
            Err(err)
        }
    }
}

#[tauri::command]
pub async fn local_set_connected(
    state: State<'_, Arc<AppState>>,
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
pub async fn local_switch_region(
    state: State<'_, Arc<AppState>>,
    target: String,
) -> Result<LocalStateView, String> {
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
pub async fn local_set_routing_mode(
    state: State<'_, Arc<AppState>>,
    mode: String,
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
pub async fn local_set_system_proxy(
    state: State<'_, Arc<AppState>>,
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
pub async fn local_set_tun(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<LocalStateView, String> {
    if enabled {
        let caps = default_tun_capabilities();
        return Err(caps.reason);
    }
    state.ui.lock().await.tun_enabled = false;
    Ok(state.build_local_view().await)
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

#[tauri::command]
pub async fn open_full_console(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    node_id: String,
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
        let node = state.find_node(&node_id).await?;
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
        WebviewWindowBuilder::new(&app, &label, WebviewUrl::External(target_url))
            .title(title)
            .inner_size(1200.0, 780.0)
            .min_inner_size(900.0, 600.0)
            .build()
            .map_err(|e| format!("failed to open console window: {e}"))?;
    }

    Ok(json!({ "opened": true, "nodeId": node_id }))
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
    state.remote.remove_node(&node_id).await;
    Ok(json!({ "removed": true }))
}

#[tauri::command]
pub async fn node_login(
    state: State<'_, Arc<AppState>>,
    node_id: String,
    password: String,
    totp_code: Option<String>,
) -> Result<Value, String> {
    if password.is_empty() {
        return Err("password must not be empty".to_string());
    }
    let node = state.find_node(&node_id).await?;
    let _status = state
        .remote
        .login(&node, &password, totp_code.as_deref())
        .await?;
    let view = state.build_node_view(&node).await;
    Ok(json!({ "ok": true, "node": view }))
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
    state: State<'_, Arc<AppState>>,
    node_id: String,
) -> Result<Value, String> {
    let node = state.find_node(&node_id).await?;
    let sub_url = state.remote.fetch_subscription_url(&node).await?;
    run_quick_connect(&state, &sub_url).await?;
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
