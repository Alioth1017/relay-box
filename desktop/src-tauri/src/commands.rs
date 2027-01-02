use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use relay_box_ipc::TunCapabilities;
use relay_box_sysproxy::{default_bypass_list, SysProxyGuard, SystemProxyConfig};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

use crate::config::{
    normalize_lang, normalize_region_pref, normalize_remote_url, normalize_routing_mode,
    normalize_theme, save_config, validate_node_name, validate_remote_url, validate_spki_pin,
    validate_sub_url, DesktopConfig, DesktopPaths, DesktopPrefs, RemoteNodeConfig,
};
use crate::core_manager::CoreManager;
use crate::keychain::SecretStore;
use crate::remote::{probe_remote_cert, CertProbeResult, RemoteManager, RemoteNodeStatus};
use crate::supervisor::{validate_region_tag, LocalSubscriptionItem, SupervisorManager};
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
    pub staged_helper_bin: Option<PathBuf>,
    pub staged_singbox_bin: Option<PathBuf>,
    pub helper_outdated_cache: Mutex<Option<(tokio::time::Instant, bool)>>,
    pub tray_lang_zh: AtomicBool,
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
    pub pending_region_candidates: std::collections::HashMap<String, Option<String>>,
}

impl LocalUiState {
    pub fn from_data_dir(data_dir: &Path) -> Self {
        Self {
            tun_enabled: read_persisted_tun_enabled(data_dir).unwrap_or(false),
            ..Self::default()
        }
    }
}

pub(crate) fn read_persisted_tun_enabled(data_dir: &Path) -> Option<bool> {
    let raw = std::fs::read_to_string(data_dir.join("settings.json")).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    val.get("tun_enabled").and_then(Value::as_bool)
}

impl Default for LocalUiState {
    fn default() -> Self {
        Self {
            routing_mode: "rule".to_string(),
            active_region: "auto".to_string(),
            system_proxy_enabled: false,
            tun_enabled: false,
            last_error: String::new(),
            pending_region_candidates: std::collections::HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeCandidateView {
    pub remark: String,
    pub protocol: String,
    pub server: String,
    pub server_port: Option<u16>,
    pub status: String,
    pub selected: bool,
    pub pinned: bool,
    pub candidate_tag: String,
    pub delay_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegionView {
    pub tag: String,
    pub remark: String,
    pub delay_ms: Option<u64>,
    pub protocol: String,
    pub server: String,
    pub server_port: Option<u16>,
    pub active_node: String,
    pub active_candidate: String,
    pub selector_group: String,
    pub selectable_count: usize,
    pub total_nodes: usize,
    pub top_n: u32,
    pub nodes: Vec<NodeCandidateView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalSyncResult {
    pub view: LocalStateView,
    pub changed: bool,
    pub regions_count: usize,
    pub cache_fallback_tags: Vec<String>,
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
    pub resolved_region: String,
    pub active_node_name: String,
    pub active_node_protocol: String,
    pub active_node_server: String,
    pub regions: Vec<RegionView>,
    pub system_proxy_enabled: bool,
    pub tun_enabled: bool,
    pub log_level: String,
    pub tun_capability: TunCapabilities,
    pub helper_outdated: bool,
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
    pub helper_outdated: bool,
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
        let log_level = self.supervisor.read_log_level();
        let setup_mode = self.supervisor.is_setup_mode();
        let sup_running = self.supervisor.is_running().await;

        let ui = self.ui.lock().await.clone();
        let mut regions: Vec<RegionView> = Vec::new();
        let mut up_bps = 0u64;
        let mut down_bps = 0u64;
        let mut active_conns = 0u64;
        let mut status_tun_enabled: Option<bool> = None;
        let mut active_region = ui.active_region.clone();
        let mut routing_mode = ui.routing_mode.clone();

        if sup_running && !setup_mode {
            let (status_res, tel_res, proxy_snapshot, live_mode, tun_capability) = tokio::join!(
                self.supervisor.fetch_status(),
                self.supervisor.fetch_telemetry(),
                async {
                    if core_status.running {
                        self.supervisor.clash_fetch_proxy_snapshot().await
                    } else {
                        Default::default()
                    }
                },
                async {
                    if core_status.running {
                        self.supervisor.clash_fetch_routing_mode().await
                    } else {
                        None
                    }
                },
                self.core.query_tun_capabilities(),
            );
            let top_n_map = self.supervisor.read_region_top_n_map();

            if let Ok(status_json) = status_res {
                status_tun_enabled = status_json.get("tun_enabled").and_then(Value::as_bool);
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
                        let protocol = u
                            .get("protocol")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let server = u
                            .get("server")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let server_port = u
                            .get("server_port")
                            .and_then(Value::as_u64)
                            .and_then(|p| u16::try_from(p).ok());
                        let top_n = top_n_map
                            .get(&tag.to_ascii_lowercase())
                            .copied()
                            .unwrap_or(1);
                        regions.push(RegionView {
                            tag,
                            remark,
                            delay_ms: None,
                            protocol,
                            server,
                            server_port,
                            active_node: String::new(),
                            active_candidate: String::new(),
                            selector_group: String::new(),
                            selectable_count: 0,
                            total_nodes: 0,
                            top_n,
                            nodes: Vec::new(),
                        });
                    }
                }
            }
            if let Ok(tel_json) = tel_res {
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
            if let Some(live_region) = proxy_snapshot
                .active_now
                .get("desktop-out")
                .filter(|s| !s.is_empty())
            {
                active_region = live_region.clone();
                if active_region != ui.active_region {
                    self.ui.lock().await.active_region = active_region.clone();
                }
            }
            if let Some(mode) = live_mode {
                if mode != ui.routing_mode {
                    self.ui.lock().await.routing_mode = mode.clone();
                }
                routing_mode = mode;
            }

            let fetch_count = regions.len().min(12);
            let mut node_set = tokio::task::JoinSet::new();
            for (idx, r) in regions.iter().take(fetch_count).enumerate() {
                let sup = Arc::clone(&self.supervisor);
                let tag = r.tag.clone();
                node_set.spawn(async move { (idx, sup.fetch_region_nodes(&tag, false).await) });
            }
            let mut node_results: Vec<Option<Value>> = vec![None; fetch_count];
            while let Some(joined) = node_set.join_next().await {
                if let Ok((idx, Ok(val))) = joined {
                    if idx < node_results.len() {
                        node_results[idx] = Some(val);
                    }
                }
            }

            for (idx, r) in regions.iter_mut().take(fetch_count).enumerate() {
                r.delay_ms = proxy_snapshot.delays.get(&r.tag).copied();
                if let Some(ref nodes_json) = node_results[idx] {
                    let failover = nodes_json.get("failover");
                    let failover_active_cand = failover
                        .and_then(|f| f.get("active_candidate"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let failover_active_remark = failover
                        .and_then(|f| f.get("active_remark"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let failover_group = failover
                        .and_then(|f| f.get("group"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let failover_delay = failover
                        .and_then(|f| f.get("last_delay_ms"))
                        .and_then(Value::as_u64)
                        .filter(|d| *d > 0);

                    let live_active_cand = proxy_snapshot
                        .active_now
                        .get(&format!("{}-hop", r.tag))
                        .or_else(|| proxy_snapshot.active_now.get(&r.tag))
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .map(|c| {
                            if c.ends_with("-auto") {
                                proxy_snapshot
                                    .active_now
                                    .get(&c)
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(c)
                            } else {
                                c
                            }
                        })
                        .unwrap_or_else(|| failover_active_cand.clone());

                    if r.delay_ms.is_none() {
                        r.delay_ms = failover_delay;
                    }
                    r.selector_group = failover_group;
                    r.active_candidate = live_active_cand.clone();

                    let mut raw_nodes: Vec<RawNodeCandidate> = Vec::new();
                    let mut selectable_count = 0usize;
                    if let Some(arr) = nodes_json.get("nodes").and_then(Value::as_array) {
                        for item in arr {
                            let status = item
                                .get("status")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            if matches!(status.as_str(), "blocked" | "excluded_regex") {
                                continue;
                            }
                            let remark = item
                                .get("remark")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .trim()
                                .to_string();
                            if remark.is_empty() {
                                continue;
                            }
                            let protocol = item
                                .get("protocol")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let server = item
                                .get("server")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let server_port = item
                                .get("server_port")
                                .and_then(Value::as_u64)
                                .and_then(|p| u16::try_from(p).ok());
                            let in_pool = item
                                .get("selected")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            let pinned =
                                item.get("pinned").and_then(Value::as_bool).unwrap_or(false);
                            let candidate_tag = item
                                .get("candidate_tag")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            if !candidate_tag.is_empty() {
                                selectable_count += 1;
                            }
                            let delay_ms = item
                                .get("delay_ms")
                                .and_then(Value::as_u64)
                                .filter(|d| *d > 0)
                                .or_else(|| {
                                    if !candidate_tag.is_empty() {
                                        proxy_snapshot.delays.get(&candidate_tag).copied()
                                    } else {
                                        None
                                    }
                                });
                            raw_nodes.push(RawNodeCandidate {
                                view: NodeCandidateView {
                                    remark,
                                    protocol,
                                    server,
                                    server_port,
                                    status,
                                    selected: false,
                                    pinned,
                                    candidate_tag,
                                    delay_ms,
                                },
                                in_pool,
                            });
                        }
                    }

                    let group_delay = proxy_snapshot.delays.get(&r.tag).copied();
                    let mut parsed_nodes =
                        apply_single_active_node(raw_nodes, &live_active_cand, group_delay);

                    parsed_nodes.sort_by_key(|n| {
                        let rank = if n.selected {
                            0u8
                        } else if !n.candidate_tag.is_empty() {
                            1u8
                        } else {
                            2u8
                        };
                        (rank, n.candidate_tag.clone())
                    });

                    r.total_nodes = parsed_nodes.len();
                    r.selectable_count = selectable_count;
                    if let Some(sel_node) = parsed_nodes.iter().find(|n| n.selected) {
                        r.active_node = sel_node.remark.clone();
                    } else if !failover_active_remark.is_empty() {
                        r.active_node = failover_active_remark;
                    }
                    r.nodes = parsed_nodes;
                }
            }

            let resolved_region = if active_region == "direct" {
                "direct".to_string()
            } else if active_region == "auto" {
                proxy_snapshot
                    .active_now
                    .get("auto")
                    .cloned()
                    .or_else(|| regions.first().map(|r| r.tag.clone()))
                    .unwrap_or_default()
            } else {
                active_region.clone()
            };

            let (active_node_name, active_node_protocol, active_node_server) =
                if resolved_region == "direct" {
                    (String::new(), "direct".to_string(), String::new())
                } else if let Some(reg) = regions.iter().find(|r| r.tag == resolved_region) {
                    let sel = reg.nodes.iter().find(|n| n.selected);
                    let name = if !reg.active_node.is_empty() {
                        reg.active_node.clone()
                    } else if let Some(n) = sel {
                        n.remark.clone()
                    } else {
                        String::new()
                    };
                    let proto = sel
                        .map(|n| n.protocol.clone())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| reg.protocol.clone());
                    let host = sel
                        .map(|n| (n.server.as_str(), n.server_port))
                        .filter(|(s, _)| !s.is_empty())
                        .unwrap_or((reg.server.as_str(), reg.server_port));
                    let server_disp = if host.0.is_empty() {
                        String::new()
                    } else if let Some(p) = host.1 {
                        format!("{}:{p}", host.0)
                    } else {
                        host.0.to_string()
                    };
                    (name, proto, server_disp)
                } else {
                    (String::new(), String::new(), String::new())
                };

            let last_error = if !ui.last_error.is_empty() {
                ui.last_error
            } else {
                core_err
            };

            let effective_tun = if core_status.mode == "helper_tun" {
                true
            } else if let Some(backend_tun) = status_tun_enabled {
                backend_tun
            } else {
                ui.tun_enabled
            };
            if effective_tun != ui.tun_enabled {
                self.ui.lock().await.tun_enabled = effective_tun;
            }

            let helper_outdated = if tun_capability.helper_installed {
                self.is_helper_outdated().await
            } else {
                false
            };

            return LocalStateView {
                running: core_status.running,
                setup_mode,
                connected: core_status.running,
                core_mode: core_status.mode.to_string(),
                admin_port,
                lan_auto_port,
                routing_mode,
                active_region,
                resolved_region,
                active_node_name,
                active_node_protocol,
                active_node_server,
                regions,
                system_proxy_enabled: ui.system_proxy_enabled && self.sysproxy.is_active(),
                tun_enabled: effective_tun,
                log_level,
                tun_capability,
                helper_outdated,
                up_bps,
                down_bps,
                active_conns,
                version: env!("CARGO_PKG_VERSION").to_string(),
                last_error,
            };
        }

        let last_error = if !ui.last_error.is_empty() {
            ui.last_error
        } else {
            core_err
        };

        let effective_tun = if core_status.mode == "helper_tun" {
            true
        } else if let Some(backend_tun) = status_tun_enabled {
            backend_tun
        } else {
            ui.tun_enabled
        };
        if effective_tun != ui.tun_enabled {
            self.ui.lock().await.tun_enabled = effective_tun;
        }

        let tun_capability = self.core.query_tun_capabilities().await;
        let helper_outdated = if tun_capability.helper_installed {
            self.is_helper_outdated().await
        } else {
            false
        };

        LocalStateView {
            running: core_status.running,
            setup_mode,
            connected: core_status.running,
            core_mode: core_status.mode.to_string(),
            admin_port,
            lan_auto_port,
            routing_mode: ui.routing_mode,
            active_region,
            resolved_region: String::new(),
            active_node_name: String::new(),
            active_node_protocol: String::new(),
            active_node_server: String::new(),
            regions,
            system_proxy_enabled: ui.system_proxy_enabled && self.sysproxy.is_active(),
            tun_enabled: effective_tun,
            log_level,
            tun_capability,
            helper_outdated,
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

    pub fn current_tray_lang(&self) -> String {
        if self.tray_lang_zh.load(Ordering::SeqCst) {
            "zh".to_string()
        } else {
            "en".to_string()
        }
    }

    pub fn set_tray_lang(&self, lang: &str) {
        let is_zh = lang.trim().to_ascii_lowercase().starts_with("zh");
        self.tray_lang_zh.store(is_zh, Ordering::SeqCst);
    }

    pub async fn persist_prefs_patch<F>(&self, mutate: F)
    where
        F: FnOnce(&mut DesktopPrefs),
    {
        let mut cfg = self.config.lock().await;
        mutate(&mut cfg.prefs);
        if let Err(err) = save_config(&self.paths.nodes_file, &cfg) {
            self.core
                .push_log(&format!("[desktop] failed to persist preferences: {err}"));
        }
    }

    pub async fn apply_saved_clash_state(&self) {
        let (routing_mode, active_region, pending_candidates) = {
            let ui = self.ui.lock().await;
            (
                ui.routing_mode.clone(),
                ui.active_region.clone(),
                ui.pending_region_candidates.clone(),
            )
        };
        let mut ready = false;
        for _ in 0..12 {
            if self.supervisor.clash_fetch_routing_mode().await.is_some() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        if !ready {
            return;
        }
        // Always push routing_mode and active_region so stale sing-box-cache.db entries are overwritten.
        let _ = self.supervisor.clash_set_routing_mode(&routing_mode).await;
        let _ = self.supervisor.clash_switch_region(&active_region).await;

        if !pending_candidates.is_empty() {
            let snap = self.supervisor.clash_fetch_proxy_snapshot().await;
            let mut applied_tags: Vec<String> = Vec::new();
            for (reg_tag, maybe_cand) in &pending_candidates {
                let hop_group = format!("{reg_tag}-hop");
                let mut selected = false;
                for group in [hop_group.as_str(), reg_tag.as_str()] {
                    if let Some(members) = snap.group_members.get(group) {
                        if members.len() > 1 {
                            let target = maybe_cand
                                .as_deref()
                                .and_then(|c| {
                                    if members.iter().any(|m| m == c) {
                                        Some(c.to_string())
                                    } else if c.ends_with("-auto") {
                                        let group_auto = format!("{group}-auto");
                                        if members.iter().any(|m| m == &group_auto) {
                                            Some(group_auto)
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                })
                                .or_else(|| members.iter().find(|m| !m.ends_with("-auto")).cloned())
                                .unwrap_or_else(|| members[0].clone());
                            if self
                                .supervisor
                                .select_region_candidate(group, &target)
                                .await
                                .is_ok()
                            {
                                selected = true;
                            }
                            break;
                        }
                    }
                }
                if selected || !snap.group_members.is_empty() {
                    applied_tags.push(reg_tag.clone());
                }
            }
            if !applied_tags.is_empty() {
                let mut ui = self.ui.lock().await;
                for tag in applied_tags {
                    ui.pending_region_candidates.remove(&tag);
                }
            }
        }
    }

    pub async fn invalidate_helper_outdated_cache(&self) {
        *self.helper_outdated_cache.lock().await = None;
    }

    pub async fn is_helper_outdated(&self) -> bool {
        {
            let guard = self.helper_outdated_cache.lock().await;
            if let Some((at, outdated)) = *guard {
                if at.elapsed() < Duration::from_secs(15) {
                    return outdated;
                }
            }
        }
        self.is_helper_outdated_fresh().await
    }

    pub async fn is_helper_outdated_fresh(&self) -> bool {
        let helper = self.staged_helper_bin.clone();
        let singbox = self.staged_singbox_bin.clone();
        let outdated = tokio::task::spawn_blocking(move || {
            detect_helper_outdated(helper.as_deref(), singbox.as_deref())
        })
        .await
        .unwrap_or(false);
        *self.helper_outdated_cache.lock().await = Some((tokio::time::Instant::now(), outdated));
        outdated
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
    state.supervisor.ensure_ready().await?;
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
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<DesktopStateResponse, String> {
    let local = state.build_local_view().await;
    crate::tray::sync_tray(&app, &local);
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
        state.core.set_user_disconnected(false);
        if let Err(err) = state.supervisor.ensure_ready().await {
            state.ui.lock().await.last_error = err.clone();
            return Err(err);
        }
        if let Err((_code, msg)) = state.core.start_singbox().await {
            state.ui.lock().await.last_error = msg.clone();
            return Err(msg);
        }
        state.ui.lock().await.last_error.clear();
        state.apply_saved_clash_state().await;
    } else {
        state.core.set_user_disconnected(true);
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
    let pref_region = normalize_region_pref(trimmed);
    state
        .persist_prefs_patch(|p| p.last_active_region = pref_region)
        .await;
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

pub async fn select_local_node(
    state: &AppState,
    region_tag: &str,
    node_remark: &str,
    candidate_tag: Option<&str>,
) -> Result<LocalStateView, String> {
    let clean_tag = validate_region_tag(region_tag)?;
    let clean_remark = node_remark.trim();
    if clean_remark.is_empty() || clean_remark.chars().any(char::is_control) {
        return Err("invalid node remark".to_string());
    }

    let mut switched_instantly = false;
    if let Some(cand) = candidate_tag.map(str::trim).filter(|s| !s.is_empty()) {
        if state.core.status().await.running {
            let snap = state.supervisor.clash_fetch_proxy_snapshot().await;
            let hop_group = format!("{clean_tag}-hop");
            for group in [hop_group.as_str(), clean_tag.as_str()] {
                if let Some(members) = snap.group_members.get(group) {
                    if members.len() > 1 && members.iter().any(|m| m == cand) {
                        state
                            .supervisor
                            .select_region_candidate(group, cand)
                            .await?;
                        switched_instantly = true;
                        break;
                    }
                }
            }
        }
    }

    state.ui.lock().await.active_region = clean_tag.clone();

    if switched_instantly {
        state
            .ui
            .lock()
            .await
            .pending_region_candidates
            .remove(&clean_tag);
        if state.core.status().await.running {
            let _ = state.supervisor.clash_switch_region(&clean_tag).await;
        }
    } else {
        state
            .supervisor
            .pin_region_node(&clean_tag, clean_remark)
            .await?;
        state
            .ui
            .lock()
            .await
            .pending_region_candidates
            .insert(clean_tag.clone(), None);
        if state.core.status().await.running {
            if let Err((_code, msg)) = state.core.restart_singbox().await {
                state.ui.lock().await.last_error = msg.clone();
                return Err(msg);
            }
            state.ui.lock().await.last_error.clear();
            state.apply_saved_clash_state().await;
        }
    }

    state
        .persist_prefs_patch(|p| p.last_active_region = clean_tag)
        .await;
    Ok(state.build_local_view().await)
}

#[tauri::command]
pub async fn local_select_node(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    region_tag: String,
    node_remark: String,
    candidate_tag: Option<String>,
) -> Result<LocalStateView, String> {
    let view =
        select_local_node(&state, &region_tag, &node_remark, candidate_tag.as_deref()).await?;
    emit_local_state(&app, &view);
    Ok(view)
}

#[tauri::command]
pub async fn local_probe_delays(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    region_tag: Option<String>,
) -> Result<LocalStateView, String> {
    let clean_tag = match region_tag.as_deref() {
        Some(raw) if !raw.trim().is_empty() && raw.trim() != "auto" && raw.trim() != "direct" => {
            Some(validate_region_tag(raw)?)
        }
        _ => None,
    };

    if state.core.status().await.running {
        let mut probe_set = tokio::task::JoinSet::new();
        {
            let sup = Arc::clone(&state.supervisor);
            let tag = clean_tag.clone();
            probe_set.spawn(async move {
                let _ = sup.probe_region_delay(tag.as_deref(), None).await;
            });
        }
        if let Some(ref tag) = clean_tag {
            let snap = state.supervisor.clash_fetch_proxy_snapshot().await;
            let hop_group = format!("{tag}-hop");
            for group in [hop_group.as_str(), tag.as_str()] {
                if let Some(members) = snap.group_members.get(group) {
                    if members.len() > 1 {
                        for cand in members.iter().take(8) {
                            let sup = Arc::clone(&state.supervisor);
                            let t = tag.clone();
                            let c = cand.clone();
                            probe_set.spawn(async move {
                                let _ = sup.probe_region_delay(Some(&t), Some(&c)).await;
                            });
                        }
                        break;
                    }
                }
            }
        }
        while probe_set.join_next().await.is_some() {}
    }

    let view = state.build_local_view().await;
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
    let pref_mode = normalize_routing_mode(trimmed);
    state
        .persist_prefs_patch(|p| p.last_routing_mode = pref_mode)
        .await;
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
    state
        .persist_prefs_patch(|p| p.restore_sysproxy = enabled)
        .await;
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

pub fn format_terminal_proxy_command(port: u16) -> String {
    if cfg!(windows) {
        format!("set http_proxy=http://127.0.0.1:{port} && set https_proxy=http://127.0.0.1:{port}")
    } else {
        format!(
            "export https_proxy=http://127.0.0.1:{port} http_proxy=http://127.0.0.1:{port} all_proxy=socks5://127.0.0.1:{port}"
        )
    }
}

pub fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to launch pbcopy: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("failed to write to pbcopy: {e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("failed waiting for pbcopy: {e}"))?;
        if !status.success() {
            return Err("pbcopy exited with non-zero status".to_string());
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut child = Command::new("cmd")
            .args(["/C", "clip"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to launch clip: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("failed to write to clip: {e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("failed waiting for clip: {e}"))?;
        if !status.success() {
            return Err("clip exited with non-zero status".to_string());
        }
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let candidates: &[(&str, &[&str])] = &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ];
        let mut last_err = "no clipboard tool found (install wl-copy, xclip, or xsel)".to_string();
        for (bin, args) in candidates {
            match Command::new(bin)
                .args(*args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        if let Err(e) = stdin.write_all(text.as_bytes()) {
                            last_err = format!("failed to write to {bin}: {e}");
                            continue;
                        }
                    }
                    match child.wait() {
                        Ok(status) if status.success() => return Ok(()),
                        Ok(_) => last_err = format!("{bin} exited with non-zero status"),
                        Err(e) => last_err = format!("failed waiting for {bin}: {e}"),
                    }
                }
                Err(e) => {
                    last_err = format!("{bin} unavailable: {e}");
                }
            }
        }
        Err(last_err)
    }
}

pub async fn sync_local_subscription(state: &AppState) -> Result<LocalSyncResult, String> {
    if state.supervisor.is_setup_mode() {
        return Err("Please paste a subscription URL first".to_string());
    }
    state.supervisor.ensure_ready().await?;
    let res = state.supervisor.sync_subscriptions(false).await?;
    let changed = res.get("changed").and_then(Value::as_bool).unwrap_or(false);
    let regions_count = res
        .get("regions_count")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);
    let cache_fallback_tags: Vec<String> = res
        .get("cache_fallback_tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let view = state.build_local_view().await;
    Ok(LocalSyncResult {
        view,
        changed,
        regions_count,
        cache_fallback_tags,
    })
}

#[tauri::command]
pub async fn local_sync_subscription(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<LocalSyncResult, String> {
    let res = sync_local_subscription(&state).await?;
    emit_local_state(&app, &res.view);
    Ok(res)
}

#[tauri::command]
pub async fn local_get_subscription(state: State<'_, Arc<AppState>>) -> Result<Value, String> {
    let (sub_url, region_count, default_region_tag, top_n) =
        state.supervisor.read_local_subscription_summary();
    Ok(json!({
        "sub_url": sub_url,
        "region_count": region_count,
        "default_region_tag": default_region_tag,
        "top_n": top_n,
    }))
}

#[tauri::command]
pub async fn local_update_subscription(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    sub_url: String,
) -> Result<LocalStateView, String> {
    let clean_url = validate_sub_url(&sub_url).map_err(|e| e.to_string())?;
    if state.supervisor.is_setup_mode() {
        let view = run_quick_connect(&state, &clean_url).await?;
        emit_local_state(&app, &view);
        return Ok(view);
    }
    state.supervisor.ensure_ready().await?;
    let was_running = state.core.status().await.running;
    state
        .supervisor
        .update_subscription_url(&clean_url, true)
        .await?;
    if was_running {
        if let Err((_code, msg)) = state.core.restart_singbox().await {
            state.ui.lock().await.last_error = msg.clone();
            return Err(msg);
        }
        state.ui.lock().await.last_error.clear();
        state.apply_saved_clash_state().await;
    }
    let view = state.build_local_view().await;
    emit_local_state(&app, &view);
    Ok(view)
}

#[tauri::command]
pub async fn local_list_subscriptions(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<LocalSubscriptionItem>, String> {
    Ok(state.supervisor.list_local_subscriptions())
}

#[tauri::command]
pub async fn local_add_subscription(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    remark: String,
    sub_url: String,
    node_regex: Option<String>,
) -> Result<LocalStateView, String> {
    let clean_url = validate_sub_url(&sub_url).map_err(|e| e.to_string())?;
    let clean_remark = remark.trim();
    if clean_remark.chars().any(char::is_control) || clean_remark.chars().count() > 64 {
        return Err("invalid subscription name".to_string());
    }
    let clean_regex = node_regex.unwrap_or_default();
    if clean_regex.chars().any(char::is_control) || clean_regex.len() > 256 {
        return Err("invalid node filter regex".to_string());
    }
    if state.supervisor.is_setup_mode() {
        let view = run_quick_connect(&state, &clean_url).await?;
        emit_local_state(&app, &view);
        return Ok(view);
    }
    state.supervisor.ensure_ready().await?;
    let was_running = state.core.status().await.running;
    state
        .supervisor
        .add_local_subscription(clean_remark, &clean_url, &clean_regex, true)
        .await?;
    if was_running {
        if let Err((_code, msg)) = state.core.restart_singbox().await {
            state.ui.lock().await.last_error = msg.clone();
            return Err(msg);
        }
        state.ui.lock().await.last_error.clear();
        state.apply_saved_clash_state().await;
    }
    let view = state.build_local_view().await;
    emit_local_state(&app, &view);
    Ok(view)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn local_save_subscription_item(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    tag: String,
    remark: Option<String>,
    sub_url: Option<String>,
    enabled: Option<bool>,
    top_n: Option<u32>,
    node_regex: Option<String>,
) -> Result<LocalStateView, String> {
    let clean_url = match sub_url {
        Some(raw) if !raw.trim().is_empty() => {
            Some(validate_sub_url(&raw).map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    if let Some(ref r) = remark {
        if r.trim().chars().any(char::is_control) || r.trim().chars().count() > 64 {
            return Err("invalid subscription name".to_string());
        }
    }
    if let Some(ref rx) = node_regex {
        if rx.chars().any(char::is_control) || rx.len() > 256 {
            return Err("invalid node filter regex".to_string());
        }
    }
    if state.supervisor.is_setup_mode() {
        return Err("Please paste a subscription URL first".to_string());
    }
    state.supervisor.ensure_ready().await?;
    let was_running = state.core.status().await.running;
    state
        .supervisor
        .update_local_subscription_item(
            &tag,
            remark.as_deref(),
            clean_url.as_deref(),
            enabled,
            top_n,
            node_regex.as_deref(),
            true,
        )
        .await?;
    if enabled == Some(false) {
        let mut ui = state.ui.lock().await;
        if ui.active_region.eq_ignore_ascii_case(tag.trim()) {
            ui.active_region = "auto".to_string();
            drop(ui);
            state
                .persist_prefs_patch(|p| p.last_active_region = "auto".to_string())
                .await;
        }
    }
    if was_running {
        if let Err((_code, msg)) = state.core.restart_singbox().await {
            state.ui.lock().await.last_error = msg.clone();
            return Err(msg);
        }
        state.ui.lock().await.last_error.clear();
        state.apply_saved_clash_state().await;
    }
    let view = state.build_local_view().await;
    emit_local_state(&app, &view);
    Ok(view)
}

#[tauri::command]
pub async fn local_delete_subscription(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    tag: String,
) -> Result<LocalStateView, String> {
    if state.supervisor.is_setup_mode() {
        return Err("Please paste a subscription URL first".to_string());
    }
    state.supervisor.ensure_ready().await?;
    let was_running = state.core.status().await.running;
    state
        .supervisor
        .delete_local_subscription_item(&tag, true)
        .await?;
    {
        let mut ui = state.ui.lock().await;
        if ui.active_region.eq_ignore_ascii_case(tag.trim()) {
            ui.active_region = "auto".to_string();
            drop(ui);
            state
                .persist_prefs_patch(|p| p.last_active_region = "auto".to_string())
                .await;
        }
    }
    if was_running {
        if let Err((_code, msg)) = state.core.restart_singbox().await {
            state.ui.lock().await.last_error = msg.clone();
            return Err(msg);
        }
        state.ui.lock().await.last_error.clear();
        state.apply_saved_clash_state().await;
    }
    let view = state.build_local_view().await;
    emit_local_state(&app, &view);
    Ok(view)
}

#[tauri::command]
pub async fn local_upgrade_node_pool(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    region_tag: String,
    top_n: Option<u32>,
) -> Result<LocalStateView, String> {
    if state.supervisor.is_setup_mode() {
        return Err("Please paste a subscription URL first".to_string());
    }
    state.supervisor.ensure_ready().await?;
    let n = top_n.unwrap_or(5).clamp(1, 5);
    let was_running = state.core.status().await.running;
    state
        .supervisor
        .set_region_top_n(&region_tag, n, true)
        .await?;
    if was_running {
        if let Err((_code, msg)) = state.core.restart_singbox().await {
            state.ui.lock().await.last_error = msg.clone();
            return Err(msg);
        }
        state.ui.lock().await.last_error.clear();
        state.apply_saved_clash_state().await;
    }
    let view = state.build_local_view().await;
    emit_local_state(&app, &view);
    Ok(view)
}

pub(crate) fn locate_staged_helper_bin(app: &AppHandle) -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        "relay-box-helper.exe"
    } else {
        "relay-box-helper"
    };
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(dir) = current_exe.parent() {
            let sibling = crate::supervisor::normalize_windows_verbatim_path(&dir.join(exe_name));
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    if let Ok(res_dir) = app.path().resource_dir() {
        let res_dir = crate::supervisor::normalize_windows_verbatim_path(&res_dir);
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

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn locate_staged_singbox_bin(app: &AppHandle) -> Option<PathBuf> {
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(dir) = current_exe.parent() {
            let sibling = dir.join("sing-box");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    if let Ok(res_dir) = app.path().resource_dir() {
        let bin_dir = res_dir.join("binaries");
        let direct = bin_dir.join("sing-box");
        if direct.is_file() {
            return Some(direct);
        }
        if let Ok(entries) = std::fs::read_dir(&bin_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && entry
                        .file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with("sing-box"))
                {
                    return Some(path);
                }
            }
        }
    }
    if cfg!(debug_assertions) {
        let dev_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("bin")
            .join("sing-box");
        if dev_path.is_file() {
            return Some(dev_path);
        }
    }
    None
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn sha256_file_hex(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

#[cfg(target_os = "macos")]
fn has_quarantine_xattr(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let name = c"com.apple.quarantine";
    // SAFETY: valid NUL-terminated strings; zero-length probe reads no buffer.
    let rc = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            name.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            0,
        )
    };
    rc >= 0
}

pub fn detect_helper_outdated(staged_helper: Option<&Path>, staged_singbox: Option<&Path>) -> bool {
    #[cfg(target_os = "macos")]
    {
        let installed_helper =
            Path::new("/Library/Application Support/RelayBox/bin/relay-box-helper");
        if !installed_helper.is_file() {
            return false;
        }
        if has_quarantine_xattr(installed_helper) {
            return true;
        }
        if let Some(src_helper) = staged_helper.filter(|p| p.is_file()) {
            let src_len = std::fs::metadata(src_helper).ok().map(|m| m.len());
            let dst_len = std::fs::metadata(installed_helper).ok().map(|m| m.len());
            if src_len != dst_len {
                return true;
            }
            if let (Some(a), Some(b)) = (
                sha256_file_hex(src_helper),
                sha256_file_hex(installed_helper),
            ) {
                if a != b {
                    return true;
                }
            }
        }
        let installed_sb = Path::new("/Library/Application Support/RelayBox/bin/sing-box");
        if let Some(src_sb) = staged_singbox.filter(|p| p.is_file()) {
            if !installed_sb.is_file() {
                return true;
            }
            if has_quarantine_xattr(installed_sb) {
                return true;
            }
            let src_len = std::fs::metadata(src_sb).ok().map(|m| m.len());
            let dst_len = std::fs::metadata(installed_sb).ok().map(|m| m.len());
            if src_len != dst_len {
                return true;
            }
            if let (Some(a), Some(b)) = (sha256_file_hex(src_sb), sha256_file_hex(installed_sb)) {
                if a != b {
                    return true;
                }
            }
        } else if installed_sb.is_file() && has_quarantine_xattr(installed_sb) {
            return true;
        }
        false
    }

    #[cfg(target_os = "linux")]
    {
        let installed_helper = Path::new("/usr/local/lib/relay-box/relay-box-helper");
        if !installed_helper.is_file() {
            return false;
        }
        if let Some(src_helper) = staged_helper.filter(|p| p.is_file()) {
            let src_len = std::fs::metadata(src_helper).ok().map(|m| m.len());
            let dst_len = std::fs::metadata(installed_helper).ok().map(|m| m.len());
            if src_len != dst_len {
                return true;
            }
            if let (Some(a), Some(b)) = (
                sha256_file_hex(src_helper),
                sha256_file_hex(installed_helper),
            ) {
                if a != b {
                    return true;
                }
            }
        }
        let installed_sb = Path::new("/usr/local/lib/relay-box/sing-box");
        if let Some(src_sb) = staged_singbox.filter(|p| p.is_file()) {
            if !installed_sb.is_file() {
                return true;
            }
            let src_len = std::fs::metadata(src_sb).ok().map(|m| m.len());
            let dst_len = std::fs::metadata(installed_sb).ok().map(|m| m.len());
            if src_len != dst_len {
                return true;
            }
            if let (Some(a), Some(b)) = (sha256_file_hex(src_sb), sha256_file_hex(installed_sb)) {
                if a != b {
                    return true;
                }
            }
        }
        false
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (staged_helper, staged_singbox);
        false
    }
}

pub(crate) fn apply_native_window_theme(window: &tauri::WebviewWindow, theme: &str) {
    let target = match theme.trim().to_ascii_lowercase().as_str() {
        "dark" => Some(tauri::Theme::Dark),
        "light" => Some(tauri::Theme::Light),
        _ => None,
    };
    let _ = window.set_theme(target);
}

#[cfg(target_os = "macos")]
fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

#[cfg(target_os = "macos")]
fn applescript_escape(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

async fn build_helper_status_payload(state: &AppState) -> HelperStatusPayload {
    let caps = state.core.query_tun_capabilities_fresh().await;
    let helper_outdated = if caps.helper_installed {
        state.is_helper_outdated_fresh().await
            || caps.reason.contains("unauthorized_peer")
            || caps.reason.contains("SHA-256 mismatch")
    } else {
        false
    };
    HelperStatusPayload {
        capable: caps.capable,
        platform_ok: caps.platform_ok,
        dev_tun_ok: caps.dev_tun_ok,
        cap_net_admin_ok: caps.cap_net_admin_ok,
        helper_installed: caps.helper_installed,
        helper_outdated,
        reason: caps.reason,
        socket_path: state
            .core
            .helper_socket_path()
            .to_string_lossy()
            .into_owned(),
        install_supported: cfg!(any(target_os = "macos", target_os = "linux")),
    }
}

#[tauri::command]
pub async fn helper_status(state: State<'_, Arc<AppState>>) -> Result<HelperStatusPayload, String> {
    Ok(build_helper_status_payload(&state).await)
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
             chown root:staff '/var/run/relay-box' && chmod 0755 '/var/run/relay-box' && \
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
        script.push_str(
            "(xattr -d com.apple.quarantine '/Library/Application Support/RelayBox/bin/relay-box-helper' '/Library/Application Support/RelayBox/bin/sing-box' 2>/dev/null || true) && ",
        );
        script.push_str(&format!(
            "{} --print-manifest --socket {} > {} && \
             chown root:wheel {} && chmod 0644 {} && \
             (launchctl bootout system/io.github.alioth1017.relay-box-helper 2>/dev/null || true) && \
             launchctl bootstrap system {} && \
             (launchctl kickstart -k system/io.github.alioth1017.relay-box-helper >/dev/null 2>&1 || true)",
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
        // Copy staged binaries out of any unprivileged AppImage FUSE mount (/tmp/.mount_*)
        // before calling pkexec, since Linux kernel FUSE denies open() to root without allow_other.
        let stage_dir =
            std::env::temp_dir().join(format!("relay-box-install-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&stage_dir);
        std::fs::create_dir_all(&stage_dir)
            .map_err(|e| format!("failed to create temp staging dir: {e}"))?;
        let staged_helper_copy = stage_dir.join("relay-box-helper");
        std::fs::copy(&helper_src, &staged_helper_copy)
            .map_err(|e| format!("failed to stage relay-box-helper: {e}"))?;
        let staged_sb_copy = if let Some(sb_src) = locate_staged_singbox_bin(&app) {
            let dst = stage_dir.join("sing-box");
            std::fs::copy(&sb_src, &dst).map_err(|e| format!("failed to stage sing-box: {e}"))?;
            Some(dst)
        } else {
            None
        };
        // SAFETY: geteuid has no preconditions.
        let caller_uid = unsafe { libc::geteuid() };
        let is_appimage = std::env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(|s| s.starts_with("/tmp/.mount_")))
            .unwrap_or(false);
        let mut manifest_flags = format!("--allow-uid {caller_uid}");
        if is_appimage {
            manifest_flags.push_str(" --allow-appimage");
        }
        let sb_arg = staged_sb_copy
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let script = format!(
            "set -e; \
            install -d -m 0755 /usr/local/lib/relay-box; \
            install -o root -g root -m 0755 \"$1\" /usr/local/lib/relay-box/relay-box-helper; \
            if [ -n \"$2\" ]; then install -o root -g root -m 0755 \"$2\" /usr/local/lib/relay-box/sing-box; fi; \
            systemctl disable --now relay-box-helper.socket 2>/dev/null || true; \
            rm -f /etc/systemd/system/relay-box-helper.socket; \
            /usr/local/lib/relay-box/relay-box-helper --print-manifest {manifest_flags} | awk '/^# relay-box-helper\\.service$/{{f=\"/etc/systemd/system/relay-box-helper.service\";next}}f{{print > f}}'; \
            systemctl daemon-reload; \
            systemctl enable --now relay-box-helper.service"
        );
        let status = tokio::process::Command::new("pkexec")
            .arg("/bin/sh")
            .arg("-c")
            .arg(script)
            .arg("relay-box-install")
            .arg(staged_helper_copy.to_string_lossy().into_owned())
            .arg(sb_arg)
            .status()
            .await
            .map_err(|e| format!("failed to launch pkexec: {e}"));
        let _ = std::fs::remove_dir_all(&stage_dir);
        let status = status?;
        if !status.success() {
            return Err("helper installation via pkexec was cancelled or failed".to_string());
        }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = &state;
        Err(format!(
            "Run an elevated Administrator shell to install {} as the relay-box helper service.",
            helper_src.display()
        ))
    }

    #[cfg(not(target_os = "windows"))]
    {
        state.invalidate_helper_outdated_cache().await;
        let mut last = build_helper_status_payload(&state).await;
        for _ in 0..15 {
            if last.helper_installed {
                state.core.invalidate_tun_capabilities_cache().await;
                state.invalidate_helper_outdated_cache().await;
                let view = state.build_local_view().await;
                emit_local_state(&app, &view);
                return Ok(last);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            last = build_helper_status_payload(&state).await;
        }
        if last.helper_installed {
            state.core.invalidate_tun_capabilities_cache().await;
            state.invalidate_helper_outdated_cache().await;
            let view = state.build_local_view().await;
            emit_local_state(&app, &view);
            Ok(last)
        } else if last.reason.trim().is_empty() {
            Err("helper installed, but IPC socket did not become reachable".to_string())
        } else {
            Err(last.reason)
        }
    }
}

#[tauri::command]
pub async fn helper_uninstall(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<HelperStatusPayload, String> {
    if state.core.status().await.mode == "helper_tun" {
        let _ = state.core.stop_singbox().await;
    }
    if !state.supervisor.is_setup_mode()
        && read_persisted_tun_enabled(&state.paths.data_dir) == Some(true)
    {
        let _ = state.supervisor.ensure_ready().await;
        let _ = state.supervisor.set_tun_enabled(false, true).await;
    }
    #[cfg(target_os = "macos")]
    {
        let script = "(launchctl bootout system/io.github.alioth1017.relay-box-helper 2>/dev/null || true) && \
            rm -f '/Library/LaunchDaemons/io.github.alioth1017.relay-box-helper.plist' \
            '/Library/Application Support/RelayBox/bin/relay-box-helper' \
            '/Library/Application Support/RelayBox/bin/sing-box' \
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
            rm -f /etc/systemd/system/relay-box-helper.service /etc/systemd/system/relay-box-helper.socket /usr/local/lib/relay-box/relay-box-helper /usr/local/lib/relay-box/sing-box; \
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
        Err(
            "Run an elevated Administrator shell to stop and remove relay-box-helper.exe."
                .to_string(),
        )
    }

    #[cfg(not(target_os = "windows"))]
    {
        state.ui.lock().await.tun_enabled = false;
        state.core.invalidate_tun_capabilities_cache().await;
        state.invalidate_helper_outdated_cache().await;
        let mut last = build_helper_status_payload(&state).await;
        for _ in 0..10 {
            if !last.helper_installed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
            last = build_helper_status_payload(&state).await;
        }
        let view = state.build_local_view().await;
        emit_local_state(&app, &view);
        Ok(last)
    }
}

pub async fn set_local_tun(state: &AppState, enabled: bool) -> Result<LocalStateView, String> {
    if enabled {
        let caps = state.core.query_tun_capabilities_fresh().await;
        if !caps.capable {
            return Err(if caps.reason.is_empty() {
                "Privileged TUN helper is not installed or capable".to_string()
            } else {
                caps.reason
            });
        }
        if state.is_helper_outdated_fresh().await {
            return Err(
                "Privileged TUN helper is outdated. Click 'Update Helper' first.".to_string(),
            );
        }
    }
    if state.supervisor.is_setup_mode() {
        return Err("Please paste a subscription URL first".to_string());
    }
    state.supervisor.ensure_ready().await?;
    let was_running = state.core.status().await.running;
    state.supervisor.set_tun_enabled(enabled, true).await?;
    if was_running {
        if let Err((_code, msg)) = state.core.restart_singbox().await {
            if enabled {
                let _ = state.supervisor.set_tun_enabled(false, true).await;
                state.ui.lock().await.tun_enabled = false;
                let _ = state.core.start_singbox().await;
            }
            state.ui.lock().await.last_error = msg.clone();
            return Err(msg);
        }
        state.ui.lock().await.last_error.clear();
        state.apply_saved_clash_state().await;
    }
    state.ui.lock().await.tun_enabled = enabled;
    if enabled {
        let had_sysproxy = state.ui.lock().await.system_proxy_enabled || state.sysproxy.is_active();
        if had_sysproxy {
            let _ = state.sysproxy.disable();
            state.ui.lock().await.system_proxy_enabled = false;
            state
                .core
                .push_log("[desktop] disabled system proxy after enabling TUN mode");
        }
        state
            .persist_prefs_patch(|p| p.restore_sysproxy = false)
            .await;
    }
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
    let limit = lines.unwrap_or(500);
    let out = state.core.get_logs(limit);
    Ok(json!({ "lines": out }))
}

#[tauri::command]
pub async fn local_set_log_level(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    level: String,
) -> Result<LocalStateView, String> {
    let clean = match level.trim().to_ascii_lowercase().as_str() {
        "warn" => "warn",
        "info" => "info",
        "debug" => "debug",
        _ => return Err("log_level must be warn, info, or debug".to_string()),
    };
    state.supervisor.ensure_ready().await?;
    let was_running = state.core.status().await.running;
    state.supervisor.set_log_level(clean, true).await?;
    if was_running {
        if let Err((_code, msg)) = state.core.restart_singbox().await {
            state.ui.lock().await.last_error = msg.clone();
            return Err(msg);
        }
        state.ui.lock().await.last_error.clear();
        state.apply_saved_clash_state().await;
    }
    let view = state.build_local_view().await;
    emit_local_state(&app, &view);
    Ok(view)
}

pub(crate) fn redact_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "password"
                        | "uuid"
                        | "private_key"
                        | "public_key"
                        | "pre_shared_key"
                        | "short_id"
                        | "secret"
                        | "sub_token"
                        | "bot_token"
                        | "webhook_url"
                        | "totp_secret"
                        | "api_token"
                        | "csrf_token"
                        | "cookie"
                ) {
                    out.insert(k.clone(), Value::String("<redacted>".to_string()));
                } else if lower == "sub_url" || lower == "default_sub_url" {
                    let redacted_url = v
                        .as_str()
                        .map(|raw| match Url::parse(raw.trim()) {
                            Ok(u) => {
                                let host = u.host_str().unwrap_or("<redacted>");
                                if let Some(port) = u.port() {
                                    format!("{}://{host}:{port}/<redacted>", u.scheme())
                                } else {
                                    format!("{}://{host}/<redacted>", u.scheme())
                                }
                            }
                            Err(_) if raw.trim().is_empty() => String::new(),
                            Err(_) => "<redacted>".to_string(),
                        })
                        .unwrap_or_default();
                    out.insert(k.clone(), Value::String(redacted_url));
                } else {
                    out.insert(k.clone(), redact_json_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_json_value).collect()),
        Value::String(s) => Value::String(crate::config::redact_line(s)),
        _ => val.clone(),
    }
}

fn reveal_diagnostic_file(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open")
            .arg("-R")
            .arg(path)
            .spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("explorer.exe")
            .arg(format!("/select,{}", path.display()))
            .spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(parent) = path.parent() {
            let _ = std::process::Command::new("xdg-open").arg(parent).spawn();
        }
    }
}

pub async fn reset_region_to_auto_candidate(state: &AppState, region_tag: &str) {
    let clean_tag = region_tag.trim();
    if clean_tag.is_empty() {
        return;
    }
    state
        .ui
        .lock()
        .await
        .pending_region_candidates
        .remove(clean_tag);
    if state.core.status().await.running {
        let snap = state.supervisor.clash_fetch_proxy_snapshot().await;
        let hop_group = format!("{clean_tag}-hop");
        for group in [hop_group.as_str(), clean_tag] {
            if let Some(members) = snap.group_members.get(group) {
                let auto_cand = format!("{group}-auto");
                if members.iter().any(|m| m == &auto_cand) {
                    let _ = state
                        .supervisor
                        .select_region_candidate(group, &auto_cand)
                        .await;
                    return;
                }
            }
        }
    }
    state
        .ui
        .lock()
        .await
        .pending_region_candidates
        .insert(clean_tag.to_string(), Some(format!("{clean_tag}-auto")));
}

#[tauri::command]
pub async fn local_export_diagnostics(
    state: State<'_, Arc<AppState>>,
    reveal: Option<bool>,
) -> Result<Value, String> {
    export_local_diagnostics(&state, reveal.unwrap_or(true)).await
}

pub async fn export_local_diagnostics(state: &AppState, reveal: bool) -> Result<Value, String> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let core_status = state.core.status().await;
    let helper_raw = state.core.query_helper_status_raw().await;
    let tun_caps = state.core.query_tun_capabilities().await;
    let helper_outdated = if tun_caps.helper_installed {
        state.is_helper_outdated().await
    } else {
        false
    };
    let ui_snapshot = state.ui.lock().await.clone();
    let local_view = state.build_local_view().await;
    let clash_mode = if core_status.running {
        state.supervisor.clash_fetch_routing_mode().await
    } else {
        None
    };
    let clash_snap = if core_status.running {
        state.supervisor.clash_fetch_proxy_snapshot().await
    } else {
        Default::default()
    };
    let conns_json = if core_status.running {
        state.supervisor.fetch_connections_summary().await
    } else {
        Value::Null
    };
    let status_json = state.supervisor.fetch_status().await.ok();

    let mut lines: Vec<String> = Vec::with_capacity(256);
    lines.push("RelayBox Desktop Diagnostic Bundle (Redacted)".to_string());
    lines.push(format!("generated_unix_ts: {now_unix}"));
    lines.push(String::new());

    // [1/6] Environment & Core Runtime
    lines.push("=== [1/6] ENVIRONMENT & CORE RUNTIME ===".to_string());
    lines.push(format!("app_version: {}", env!("CARGO_PKG_VERSION")));
    lines.push(format!(
        "os: {} arch: {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    lines.push(format!(
        "core_running: {} mode: {} pid: {:?}",
        core_status.running, core_status.mode, core_status.pid
    ));
    lines.push(format!(
        "sysproxy_active: {} ui_sysproxy: {} tun_enabled: {} log_level: {}",
        state.sysproxy.is_active(),
        ui_snapshot.system_proxy_enabled,
        local_view.tun_enabled,
        local_view.log_level
    ));
    lines.push(format!(
        "tun_capable: {} helper_installed: {} helper_outdated: {} reason: {}",
        tun_caps.capable,
        tun_caps.helper_installed,
        helper_outdated,
        crate::config::redact_line(&tun_caps.reason)
    ));
    lines.push(format!(
        "ui_routing_mode: {} ui_active_region: {} last_error: {}",
        ui_snapshot.routing_mode,
        ui_snapshot.active_region,
        crate::config::redact_line(&local_view.last_error)
    ));
    lines.push(String::new());

    // [2/6] UI vs Clash Kernel Outbound Topology
    lines.push("=== [2/6] UI VS CLASH KERNEL OUTBOUND TOPOLOGY ===".to_string());
    lines.push(format!(
        "clash_live_mode: {}",
        clash_mode.as_deref().unwrap_or("unavailable")
    ));
    lines.push(format!(
        "ui_resolved_region: {} active_node: {} ({}) {}",
        local_view.resolved_region,
        local_view.active_node_name,
        local_view.active_node_protocol,
        local_view.active_node_server
    ));
    if let Some(desktop_now) = clash_snap.active_now.get("desktop-out") {
        lines.push(format!("kernel_desktop_out_selected: {desktop_now}"));
    }
    let mut group_keys: Vec<&String> = clash_snap.active_now.keys().collect();
    group_keys.sort();
    for key in group_keys {
        let now_val = clash_snap
            .active_now
            .get(key)
            .map(String::as_str)
            .unwrap_or("");
        let members = clash_snap
            .group_members
            .get(key)
            .map(|v| v.join(", "))
            .unwrap_or_default();
        lines.push(format!("  group[{key}] now={now_val} members=[{members}]"));
    }
    let mut delay_keys: Vec<&String> = clash_snap.delays.keys().collect();
    delay_keys.sort();
    if !delay_keys.is_empty() {
        let delay_pairs: Vec<String> = delay_keys
            .into_iter()
            .take(64)
            .map(|k| format!("{k}={}ms", clash_snap.delays.get(k).copied().unwrap_or(0)))
            .collect();
        lines.push(format!("delays: {}", delay_pairs.join(", ")));
    }
    lines.push(String::new());

    // [3/6] Active Connections Snapshot
    lines.push("=== [3/6] ACTIVE CONNECTIONS SNAPSHOT (UP TO 50) ===".to_string());
    if let Some(arr) = conns_json.get("connections").and_then(Value::as_array) {
        if arr.is_empty() {
            lines.push("(none)".to_string());
        } else {
            for row in arr.iter().take(50) {
                let net = row.get("network").and_then(Value::as_str).unwrap_or("?");
                let host = row
                    .get("host")
                    .and_then(Value::as_str)
                    .map(crate::config::redact_line)
                    .unwrap_or_default();
                let rule = row.get("rule").and_then(Value::as_str).unwrap_or("");
                let chains = row
                    .get("chains")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" -> ")
                    })
                    .unwrap_or_default();
                lines.push(format!(
                    "  [{net}] host={host} rule={rule} chains=[{chains}]"
                ));
            }
        }
    } else {
        lines.push("(unavailable)".to_string());
    }
    lines.push(String::new());

    // [4/6] Geo Assets & Admin Status
    lines.push("=== [4/6] GEO ASSETS & ADMIN STATUS ===".to_string());
    if let Some(st) = status_json {
        let pretty = serde_json::to_string_pretty(&redact_json_value(&st)).unwrap_or_default();
        lines.push(pretty);
    } else {
        lines.push("(admin status unavailable)".to_string());
    }
    let geo_dir = state.paths.data_dir.join("cache").join("geo");
    if let Ok(entries) = std::fs::read_dir(&geo_dir) {
        let mut srs_lines: Vec<String> = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("srs") {
                let meta = p.metadata().ok();
                let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("?");
                srs_lines.push(format!("  - {name} size={size}"));
            }
        }
        srs_lines.sort();
        lines.push(format!("local_geo_assets ({}):", srs_lines.len()));
        lines.extend(srs_lines);
    } else {
        lines.push("local_geo_assets: unavailable".to_string());
    }
    lines.push(String::new());

    // [5/6] Redacted Settings & Effective sing-box Config
    lines.push("=== [5/6] REDACTED SETTINGS & EFFECTIVE SING-BOX CONFIG ===".to_string());
    for (label, path) in [
        ("settings.json", state.paths.data_dir.join("settings.json")),
        ("config.json", state.paths.data_dir.join("config.json")),
    ] {
        lines.push(format!("--- {label} (redacted) ---"));
        match std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        {
            Some(val) => {
                lines.push(
                    serde_json::to_string_pretty(&redact_json_value(&val)).unwrap_or_default(),
                );
            }
            None => lines.push("(unavailable)".to_string()),
        }
    }
    lines.push(String::new());

    // [6/6] Privileged Helper & Core Persistent Logs
    lines.push("=== [6/6] PRIVILEGED HELPER & CORE PERSISTENT LOGS ===".to_string());
    if let Some(h) = helper_raw {
        lines.push(format!(
            "helper_status: mode={:?} running={} pid={:?} last_error={:?}",
            h.mode, h.running, h.pid, h.last_error
        ));
        if !h.recent_logs.is_empty() {
            lines.push("--- helper recent stderr ---".to_string());
            for l in &h.recent_logs {
                lines.push(crate::config::redact_line(l));
            }
        }
    } else {
        lines.push("helper_status: unavailable".to_string());
    }
    lines.push(String::new());
    lines.push("--- persisted relay.log(.1) ---".to_string());
    let persisted = state.core.read_persisted_relay_logs(512 * 1024);
    lines.push(if persisted.is_empty() {
        "(empty)".to_string()
    } else {
        persisted
    });
    lines.push(String::new());
    lines.push("--- in-memory core log ring ---".to_string());
    let mem_logs = state.core.get_logs(1000);
    if mem_logs.is_empty() {
        lines.push("(empty)".to_string());
    } else {
        lines.extend(mem_logs);
    }

    let report = lines.join("\n") + "\n";
    let export_dir = directories::UserDirs::new()
        .and_then(|u| u.download_dir().map(Path::to_path_buf))
        .filter(|d| d.is_dir())
        .unwrap_or_else(|| state.paths.data_dir.join("diagnostics"));
    std::fs::create_dir_all(&export_dir)
        .map_err(|e| format!("failed to create export directory: {e}"))?;
    let filename = format!("relaybox-desktop-diagnostics-{now_unix}.log");
    let out_path = export_dir.join(&filename);
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut fh = opts
            .open(&out_path)
            .map_err(|e| format!("failed to create diagnostics file: {e}"))?;
        fh.write_all(report.as_bytes())
            .map_err(|e| format!("failed to write diagnostics file: {e}"))?;
    }
    if reveal {
        reveal_diagnostic_file(&out_path);
    }
    Ok(json!({
        "path": out_path.to_string_lossy(),
        "filename": filename,
        "bytes": report.len()
    }))
}

pub async fn open_console_window(
    app: &AppHandle,
    state: &AppState,
    node_id: &str,
) -> Result<Value, String> {
    let (pref_theme, pref_lang) = {
        let cfg = state.config.lock().await;
        (cfg.prefs.theme.clone(), cfg.prefs.lang.clone())
    };
    let (label, title, target_url) = if node_id == "local" {
        state.supervisor.ensure_ready().await?;
        let (port, code) = state.supervisor.request_exchange_code().await?;
        let url_str = format!(
            "http://127.0.0.1:{port}/api/desktop/exchange?code={code}&theme={pref_theme}&lang={pref_lang}"
        );
        let url = Url::parse(&url_str).map_err(|e| e.to_string())?;
        (
            "console-local".to_string(),
            "RelayBox Console (Local)".to_string(),
            url,
        )
    } else {
        let node = state.find_node(node_id).await?;
        let url = validate_remote_url(&node.url).map_err(|e| e.to_string())?;
        let label = format!("console-remote-{}", sanitize_window_label(&node.id));
        let title = format!("RelayBox Console — {}", node.name);
        (label, title, url)
    };

    crate::tray::activate_app_window(app);

    if let Some(existing) = app.get_webview_window(&label) {
        apply_native_window_theme(&existing, &pref_theme);
        let _ = existing.navigate(target_url);
        let _ = existing.show();
        let _ = existing.unminimize();
        let _ = existing.set_focus();
    } else {
        let win = WebviewWindowBuilder::new(app, &label, WebviewUrl::External(target_url))
            .title(title)
            .inner_size(1200.0, 780.0)
            .min_inner_size(900.0, 600.0)
            .build()
            .map_err(|e| format!("failed to open console window: {e}"))?;
        apply_native_window_theme(&win, &pref_theme);
        let _ = win.set_focus();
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
    let clean_url = validate_sub_url(&sub_url).map_err(|e| e.to_string())?;
    let view = if state.supervisor.is_setup_mode() {
        run_quick_connect(&state, &clean_url).await?
    } else {
        state.supervisor.ensure_ready().await?;
        let was_running = state.core.status().await.running;
        let existing = state.supervisor.list_local_subscriptions();
        if existing.iter().any(|item| item.sub_url.trim() == clean_url) {
            state.supervisor.sync_subscriptions(false).await?;
        } else {
            let clean_remark: String = node
                .name
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            let remark = if clean_remark.is_empty() {
                "Remote".to_string()
            } else {
                clean_remark
            };
            state
                .supervisor
                .add_local_subscription(&remark, &clean_url, "", true)
                .await?;
        }
        if was_running {
            if let Err((_code, msg)) = state.core.restart_singbox().await {
                state.ui.lock().await.last_error = msg.clone();
                return Err(msg);
            }
            state.ui.lock().await.last_error.clear();
            state.apply_saved_clash_state().await;
        }
        state.build_local_view().await
    };
    emit_local_state(&app, &view);
    Ok(json!({ "ok": true }))
}

#[tauri::command]
pub async fn save_prefs(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    theme: String,
    lang: String,
    auto_connect: Option<bool>,
    start_minimized: Option<bool>,
) -> Result<Value, String> {
    let norm_lang = normalize_lang(&lang);
    let norm_theme = normalize_theme(&theme);
    let updated_prefs = {
        let mut cfg = state.config.lock().await;
        cfg.prefs.theme = norm_theme.clone();
        cfg.prefs.lang = norm_lang.clone();
        if let Some(v) = auto_connect {
            cfg.prefs.auto_connect = v;
        }
        if let Some(v) = start_minimized {
            cfg.prefs.start_minimized = v;
        }
        save_config(&state.paths.nodes_file, &cfg).map_err(|e| e.to_string())?;
        cfg.prefs.clone()
    };
    for win in app.webview_windows().values() {
        apply_native_window_theme(win, &norm_theme);
    }
    if let Some(console_win) = app.get_webview_window("console-local") {
        let payload = serde_json::to_string(&json!({
            "theme": norm_theme,
            "lang": norm_lang,
        }))
        .unwrap_or_else(|_| "{}".to_string());
        let js = format!(
            "window.__relayApplyDesktopPrefs && window.__relayApplyDesktopPrefs({payload});"
        );
        let _ = console_win.eval(&js);
    }
    state.set_tray_lang(&norm_lang);
    let view = state.build_local_view().await;
    crate::tray::sync_tray_with_lang(&app, &view, &norm_lang);
    Ok(json!({ "ok": true, "prefs": updated_prefs }))
}

struct RawNodeCandidate {
    view: NodeCandidateView,
    in_pool: bool,
}

fn apply_single_active_node(
    mut items: Vec<RawNodeCandidate>,
    active_cand: &str,
    group_delay_ms: Option<u64>,
) -> Vec<NodeCandidateView> {
    let mut active_idx: Option<usize> = None;
    if !active_cand.is_empty() {
        active_idx = items.iter().position(|it| {
            !it.view.candidate_tag.is_empty() && it.view.candidate_tag == active_cand
        });
    }
    if active_idx.is_none() {
        active_idx = items
            .iter()
            .position(|it| !it.view.candidate_tag.is_empty())
            .or_else(|| items.iter().position(|it| it.in_pool));
    }
    for (idx, it) in items.iter_mut().enumerate() {
        let is_active = active_idx == Some(idx);
        it.view.selected = is_active;
        if it.view.delay_ms.is_none() && is_active {
            it.view.delay_ms = group_delay_ms;
        }
    }
    items.into_iter().map(|it| it.view).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_terminal_proxy_command_includes_port() {
        let cmd = format_terminal_proxy_command(21810);
        assert!(cmd.contains("127.0.0.1:21810"));
        if cfg!(windows) {
            assert!(cmd.contains("http_proxy=http://127.0.0.1:21810"));
        } else {
            assert!(cmd.contains("export https_proxy=http://127.0.0.1:21810"));
            assert!(cmd.contains("all_proxy=socks5://127.0.0.1:21810"));
        }
    }

    #[test]
    fn pick_single_active_candidate_marks_only_one_node() {
        let mk = |remark: &str, cand: &str, in_pool: bool, delay: Option<u64>| RawNodeCandidate {
            view: NodeCandidateView {
                remark: remark.to_string(),
                protocol: "anytls".to_string(),
                server: "1.2.3.4".to_string(),
                server_port: Some(443),
                status: "selected".to_string(),
                selected: false,
                pinned: false,
                candidate_tag: cand.to_string(),
                delay_ms: delay,
            },
            in_pool,
        };
        let items = vec![
            mk("n1", "la#1", true, None),
            mk("n2", "la#2", true, None),
            mk("n3", "la#3", true, Some(310)),
            mk("n4", "", false, None),
        ];
        let out = apply_single_active_node(items, "la#2", Some(491));
        let active: Vec<&str> = out
            .iter()
            .filter(|n| n.selected)
            .map(|n| n.remark.as_str())
            .collect();
        assert_eq!(active, vec!["n2"]);
        assert_eq!(out[0].delay_ms, None);
        assert_eq!(out[1].delay_ms, Some(491));
        assert_eq!(out[2].delay_ms, Some(310));
        assert_eq!(out[3].delay_ms, None);
    }

    #[test]
    fn redact_json_value_masks_secrets_and_sub_url_tokens() {
        let input = json!({
            "password": "secret-password",
            "nested": {
                "uuid": "11111111-2222-3333-4444-555555555555",
                "private_key": "priv-key",
                "short_id": "abcd1234",
                "sub_url": "https://sub.example.com:8443/sub/topsecret?token=xyz"
            },
            "note": "GET /sub/abc123?token=999"
        });
        let redacted = redact_json_value(&input);
        assert_eq!(redacted["password"], "<redacted>");
        assert_eq!(redacted["nested"]["uuid"], "<redacted>");
        assert_eq!(redacted["nested"]["private_key"], "<redacted>");
        assert_eq!(redacted["nested"]["short_id"], "<redacted>");
        assert_eq!(
            redacted["nested"]["sub_url"],
            "https://sub.example.com:8443/<redacted>"
        );
        let note = redacted["note"].as_str().unwrap_or("");
        assert!(!note.contains("abc123"));
        assert!(!note.contains("999"));
    }
}
