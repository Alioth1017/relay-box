use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::json;
use tauri::image::Image;
use tauri::menu::{
    CheckMenuItem, CheckMenuItemBuilder, MenuBuilder, MenuItem, MenuItemBuilder,
    PredefinedMenuItem, Submenu, SubmenuBuilder,
};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Runtime};

use crate::commands::{
    copy_text_to_clipboard, export_local_diagnostics, format_terminal_proxy_command,
    open_console_window, reset_region_to_auto_candidate, select_local_node, set_local_connected,
    set_local_routing_mode, set_local_system_proxy, set_local_tun, switch_local_region,
    sync_local_subscription, AppState, LocalStateView,
};

pub const MAIN_TRAY_ID: &str = "main-tray";
pub const ICON_SIZE: u32 = 32;

const MENU_SHOW: &str = "show";
const MENU_TOGGLE_CONNECT: &str = "toggle_connect";
const MENU_TOGGLE_SYSPROXY: &str = "toggle_sysproxy";
const MENU_TOGGLE_TUN: &str = "toggle_tun";
const MENU_MODE_RULE: &str = "mode_rule";
const MENU_MODE_GLOBAL: &str = "mode_global";
const MENU_MODE_DIRECT: &str = "mode_direct";
const MENU_REGION_AUTO: &str = "region_auto";
const MENU_REGION_DIRECT: &str = "region_direct";
const MENU_REGION_TAG_PREFIX: &str = "region_tag:";
const MENU_NODE_SEL_PREFIX: &str = "node_sel:";
const MENU_SYNC_SUB: &str = "sync_sub";
const MENU_COPY_PROXY_CMD: &str = "copy_proxy_cmd";
const MENU_EXPORT_DIAG: &str = "export_diag";
const MENU_OPEN_CONSOLE: &str = "open_console";
const MENU_QUIT: &str = "quit";

type NodeActionMap = HashMap<String, (String, String, Option<String>)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayVisualState {
    Idle,
    User,
    Proxy,
    Tun,
}

/// Derive the visual tray state from the current local core view.
pub fn tray_visual_state(view: &LocalStateView) -> TrayVisualState {
    if !view.connected {
        TrayVisualState::Idle
    } else if view.tun_enabled {
        TrayVisualState::Tun
    } else if view.system_proxy_enabled {
        TrayVisualState::Proxy
    } else {
        TrayVisualState::User
    }
}

fn smoothstep_cov(dist: f32) -> f32 {
    // Anti-aliased coverage for signed distance <= 0 (1.0 inside, 0.0 outside).
    (0.5 - dist).clamp(0.0, 1.0)
}

fn hex_sdf(px: f32, py: f32, r: f32) -> f32 {
    // Exact pointy-top regular hexagon SDF centered at origin.
    const K0: f32 = -0.866_025_4;
    const K1: f32 = 0.5;
    const K2: f32 = 0.577_350_26;
    let mut x = px.abs();
    let mut y = py.abs();
    let dot = 2.0 * (K0 * x + K1 * y).min(0.0);
    x -= dot * K0;
    y -= dot * K1;
    let clamped_x = x.clamp(-K2 * r, K2 * r);
    x -= clamped_x;
    y -= r;
    let dist = (x * x + y * y).sqrt();
    if y < 0.0 {
        -dist
    } else {
        dist
    }
}

fn state_rgb(state: TrayVisualState) -> (u8, u8, u8) {
    if cfg!(target_os = "macos") {
        // Template images use alpha mask and adapt automatically to light/dark menu bars.
        (255, 255, 255)
    } else {
        match state {
            TrayVisualState::Idle => (120, 144, 156), // muted slate
            TrayVisualState::User => (11, 132, 122),  // Luminous Teal #0b847a
            TrayVisualState::Proxy => (3, 115, 176),  // Ocean Cyan #0373b0
            TrayVisualState::Tun => (5, 133, 92),     // Emerald #05855c
        }
    }
}

fn segment_sdf(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let denom = (bax * bax + bay * bay).max(1e-6);
    let h = ((pax * bax + pay * bay) / denom).clamp(0.0, 1.0);
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    (dx * dx + dy * dy).sqrt()
}

fn relay_fork_cov(px: f32, py: f32) -> f32 {
    // Signature RelayBox Y-branch routing node emblem:
    // left input node -> center hub -> upper-right & lower-right output nodes.
    let in_x = -6.0_f32;
    let hub_x = -0.6_f32;
    let out_x = 5.4_f32;
    let out_y = 4.3_f32;

    let stem = segment_sdf(px, py, in_x, 0.0, hub_x, 0.0) - 1.05;
    let upper = segment_sdf(px, py, hub_x, 0.0, out_x, -out_y) - 1.05;
    let lower = segment_sdf(px, py, hub_x, 0.0, out_x, out_y) - 1.05;

    let node_in = ((px - in_x).powi(2) + py.powi(2)).sqrt() - 2.1;
    let node_hub = ((px - hub_x).powi(2) + py.powi(2)).sqrt() - 1.85;
    let node_top = ((px - out_x).powi(2) + (py + out_y).powi(2)).sqrt() - 2.1;
    let node_bot = ((px - out_x).powi(2) + (py - out_y).powi(2)).sqrt() - 2.1;

    let dist = stem
        .min(upper)
        .min(lower)
        .min(node_in)
        .min(node_hub)
        .min(node_top)
        .min(node_bot);
    smoothstep_cov(dist)
}

/// Render a crisp 32x32 RGBA tray icon (`32 * 32 * 4 = 4096` bytes) in pure Rust.
pub fn render_tray_icon_bytes(state: TrayVisualState) -> Vec<u8> {
    let size = ICON_SIZE as usize;
    let mut rgba = vec![0u8; size * size * 4];
    let center = (ICON_SIZE as f32 - 1.0) * 0.5;
    let (r, g, b) = state_rgb(state);

    for y in 0..size {
        for x in 0..size {
            let px = x as f32 - center;
            let py = y as f32 - center;
            let d = (px * px + py * py).sqrt();

            let cov = match state {
                TrayVisualState::Idle => {
                    // RelayBox hexagon outline + subtle hollow center ring.
                    let hex_border = hex_sdf(px, py, 12.2).abs() - 1.35;
                    let inner_ring = (d - 3.6).abs() - 1.0;
                    smoothstep_cov(hex_border).max(smoothstep_cov(inner_ring)) * 0.68
                }
                TrayVisualState::User => {
                    // RelayBox hexagon outline + filled center node.
                    let hex_border = hex_sdf(px, py, 12.2).abs() - 1.5;
                    let center_dot = d - 3.2;
                    smoothstep_cov(hex_border).max(smoothstep_cov(center_dot))
                }
                TrayVisualState::Proxy => {
                    // RelayBox hexagon outline + crisp Y-branch routing fork inside.
                    let hex_border = hex_sdf(px, py, 12.4).abs() - 1.65;
                    smoothstep_cov(hex_border).max(relay_fork_cov(px, py))
                }
                TrayVisualState::Tun => {
                    // Solid RelayBox hexagon with negative-space Y-branch routing fork cutout.
                    let hex_fill = smoothstep_cov(hex_sdf(px, py, 12.6));
                    let fork = relay_fork_cov(px, py);
                    hex_fill * (1.0 - fork)
                }
            };

            let alpha = (cov.clamp(0.0, 1.0) * 255.0).round() as u8;
            let idx = (y * size + x) * 4;
            if alpha > 0 {
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = alpha;
            }
        }
    }

    rgba
}

struct TrayStrings {
    open_app: &'static str,
    connect: &'static str,
    disconnect: &'static str,
    system_proxy: &'static str,
    tun_mode: &'static str,
    tun_mode_unavailable: &'static str,
    routing_mode: &'static str,
    mode_rule: &'static str,
    mode_global: &'static str,
    mode_direct: &'static str,
    region: &'static str,
    region_auto: &'static str,
    region_direct: &'static str,
    select_region_auto: &'static str,
    sync_sub: &'static str,
    copy_proxy_cmd: &'static str,
    export_diag: &'static str,
    open_console: &'static str,
    quit: &'static str,
    tooltip_disconnected: &'static str,
    tooltip_connected_prefix: &'static str,
    tooltip_mode_tun: &'static str,
    tooltip_mode_proxy: &'static str,
    tooltip_mode_user: &'static str,
}

fn is_zh_lang(lang: &str) -> bool {
    lang.trim().to_ascii_lowercase().starts_with("zh")
}

fn tray_strings(lang: &str) -> TrayStrings {
    if is_zh_lang(lang) {
        TrayStrings {
            open_app: "打开 RelayBox",
            connect: "连接",
            disconnect: "断开连接",
            system_proxy: "系统代理",
            tun_mode: "TUN 模式",
            tun_mode_unavailable: "TUN 模式（需先安装助手）",
            routing_mode: "路由模式",
            mode_rule: "规则",
            mode_global: "全局",
            mode_direct: "直连",
            region: "地区",
            region_auto: "自动",
            region_direct: "直连",
            select_region_auto: "选择此地区（自动节点）",
            sync_sub: "同步订阅",
            copy_proxy_cmd: "复制终端代理命令",
            export_diag: "导出诊断日志",
            open_console: "打开完整控制台",
            quit: "退出 RelayBox",
            tooltip_disconnected: "RelayBox — 未连接",
            tooltip_connected_prefix: "RelayBox — 已连接",
            tooltip_mode_tun: "TUN",
            tooltip_mode_proxy: "系统代理",
            tooltip_mode_user: "用户模式",
        }
    } else {
        TrayStrings {
            open_app: "Open RelayBox",
            connect: "Connect",
            disconnect: "Disconnect",
            system_proxy: "System Proxy",
            tun_mode: "TUN Mode",
            tun_mode_unavailable: "TUN Mode (Helper Required)",
            routing_mode: "Routing Mode",
            mode_rule: "Rule",
            mode_global: "Global",
            mode_direct: "Direct",
            region: "Region",
            region_auto: "Auto",
            region_direct: "Direct",
            select_region_auto: "Select Region (Auto Node)",
            sync_sub: "Sync Subscription",
            copy_proxy_cmd: "Copy Proxy Env Command",
            export_diag: "Export Diagnostics",
            open_console: "Open Full Console",
            quit: "Quit RelayBox",
            tooltip_disconnected: "RelayBox — Disconnected",
            tooltip_connected_prefix: "RelayBox — Connected",
            tooltip_mode_tun: "TUN",
            tooltip_mode_proxy: "System Proxy",
            tooltip_mode_user: "User",
        }
    }
}

pub fn build_tray_tooltip(view: &LocalStateView) -> String {
    build_tray_tooltip_localized(view, "en")
}

pub fn build_tray_tooltip_localized(view: &LocalStateView, lang: &str) -> String {
    let s = tray_strings(lang);
    if !view.connected {
        return s.tooltip_disconnected.to_string();
    }
    let mode_label = if view.tun_enabled {
        s.tooltip_mode_tun
    } else if view.system_proxy_enabled {
        s.tooltip_mode_proxy
    } else {
        s.tooltip_mode_user
    };
    let routing_label = match view.routing_mode.as_str() {
        "global" => s.mode_global,
        "direct" => s.mode_direct,
        _ => s.mode_rule,
    };
    let region_label = if view.active_region == "direct" {
        s.region_direct.to_string()
    } else if !view.active_node_name.is_empty() {
        view.active_node_name.clone()
    } else if view.active_region == "auto" {
        s.region_auto.to_string()
    } else {
        view.active_region.clone()
    };
    if is_zh_lang(lang) {
        format!(
            "{}（{mode_label} · {routing_label} · {region_label}）",
            s.tooltip_connected_prefix
        )
    } else {
        format!(
            "{} ({mode_label} · {} · {region_label})",
            s.tooltip_connected_prefix, view.routing_mode
        )
    }
}

pub struct TrayHandles<R: Runtime> {
    inner: Mutex<TrayHandlesInner<R>>,
}

struct TrayHandlesInner<R: Runtime> {
    show: MenuItem<R>,
    toggle_connect: MenuItem<R>,
    toggle_sysproxy: CheckMenuItem<R>,
    toggle_tun: CheckMenuItem<R>,
    mode_submenu: Submenu<R>,
    region_submenu: Submenu<R>,
    sync_sub: MenuItem<R>,
    copy_proxy_cmd: MenuItem<R>,
    export_diag: MenuItem<R>,
    open_console: MenuItem<R>,
    quit: MenuItem<R>,
    last_visual_state: TrayVisualState,
    last_region_sig: String,
    last_lang: String,
    node_actions: NodeActionMap,
}

pub(crate) fn activate_app_window<R: Runtime>(app: &AppHandle<R>) {
    #[cfg(target_os = "macos")]
    {
        let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
        let _ = app.show();
    }
    #[cfg(not(target_os = "macos"))]
    let _ = app;
}

pub(crate) fn show_main_window<R: Runtime>(app: &AppHandle<R>) {
    activate_app_window(app);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Hide the macOS Dock icon when no app windows are visible, leaving only the menu bar tray icon.
pub(crate) fn hide_to_tray_if_no_visible_windows<R: Runtime>(app: &AppHandle<R>) {
    #[cfg(target_os = "macos")]
    {
        let any_visible = app
            .webview_windows()
            .values()
            .any(|w| w.is_visible().unwrap_or(false));
        if !any_visible {
            let _ = app.set_activation_policy(tauri::ActivationPolicy::Accessory);
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = app;
}

fn build_mode_submenu<R: Runtime>(
    app: &AppHandle<R>,
    active_mode: &str,
    s: &TrayStrings,
) -> tauri::Result<Submenu<R>> {
    let rule = CheckMenuItemBuilder::with_id(MENU_MODE_RULE, s.mode_rule)
        .checked(active_mode == "rule")
        .build(app)?;
    let global = CheckMenuItemBuilder::with_id(MENU_MODE_GLOBAL, s.mode_global)
        .checked(active_mode == "global")
        .build(app)?;
    let direct = CheckMenuItemBuilder::with_id(MENU_MODE_DIRECT, s.mode_direct)
        .checked(active_mode == "direct")
        .build(app)?;

    SubmenuBuilder::new(app, s.routing_mode)
        .item(&rule)
        .item(&global)
        .item(&direct)
        .build()
}

fn populate_mode_submenu<R: Runtime>(
    app: &AppHandle<R>,
    submenu: &Submenu<R>,
    active_mode: &str,
    s: &TrayStrings,
) -> tauri::Result<()> {
    let existing = submenu.items()?;
    for item in existing {
        let _ = submenu.remove(&item);
    }
    let rule = CheckMenuItemBuilder::with_id(MENU_MODE_RULE, s.mode_rule)
        .checked(active_mode == "rule")
        .build(app)?;
    let global = CheckMenuItemBuilder::with_id(MENU_MODE_GLOBAL, s.mode_global)
        .checked(active_mode == "global")
        .build(app)?;
    let direct = CheckMenuItemBuilder::with_id(MENU_MODE_DIRECT, s.mode_direct)
        .checked(active_mode == "direct")
        .build(app)?;
    submenu.append(&rule)?;
    submenu.append(&global)?;
    submenu.append(&direct)?;
    Ok(())
}

fn populate_region_submenu<R: Runtime>(
    app: &AppHandle<R>,
    submenu: &Submenu<R>,
    view: &LocalStateView,
    s: &TrayStrings,
    node_actions: &mut NodeActionMap,
) -> tauri::Result<()> {
    let existing = submenu.items()?;
    for item in existing {
        let _ = submenu.remove(&item);
    }
    node_actions.clear();

    let auto = CheckMenuItemBuilder::with_id(MENU_REGION_AUTO, s.region_auto)
        .checked(view.active_region == "auto")
        .build(app)?;
    submenu.append(&auto)?;

    let mut seen_tags = std::collections::HashSet::new();
    let mut node_idx = 0usize;
    for r in &view.regions {
        if r.tag.is_empty() || !seen_tags.insert(r.tag.as_str()) {
            continue;
        }
        let clean_remark: String = r
            .remark
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        let display_name = if clean_remark.is_empty() {
            r.tag.clone()
        } else {
            clean_remark
        };
        let node_part = r
            .active_node
            .chars()
            .filter(|c| !c.is_control())
            .take(40)
            .collect::<String>();
        let full_name = if !node_part.is_empty() && node_part != display_name {
            format!("{display_name} · {node_part}")
        } else {
            display_name
        };
        let label = if let Some(ms) = r.delay_ms {
            format!("{full_name} ({ms} ms)")
        } else {
            full_name
        };

        if r.nodes.len() > 1 {
            let mut reg_builder = SubmenuBuilder::new(app, label);
            let reg_auto = CheckMenuItemBuilder::with_id(
                format!("{MENU_REGION_TAG_PREFIX}{}", r.tag),
                s.select_region_auto,
            )
            .checked(view.active_region == r.tag)
            .build(app)?;
            let reg_sep = PredefinedMenuItem::separator(app)?;
            reg_builder = reg_builder.item(&reg_auto).item(&reg_sep);
            for n in r.nodes.iter().take(15) {
                let id = format!("{MENU_NODE_SEL_PREFIX}{node_idx}");
                node_idx += 1;
                let cand = (!n.candidate_tag.is_empty()).then(|| n.candidate_tag.clone());
                node_actions.insert(id.clone(), (r.tag.clone(), n.remark.clone(), cand));

                let clean_node: String = n
                    .remark
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(48)
                    .collect();
                let mut n_label = clean_node;
                if !n.protocol.is_empty() {
                    n_label.push_str(&format!(" [{}]", n.protocol));
                }
                if let Some(ms) = n.delay_ms {
                    n_label.push_str(&format!(" ({ms} ms)"));
                }
                let n_item = CheckMenuItemBuilder::with_id(id, n_label)
                    .checked(view.resolved_region == r.tag && n.selected)
                    .build(app)?;
                reg_builder = reg_builder.item(&n_item);
            }
            let reg_sub = reg_builder.build()?;
            submenu.append(&reg_sub)?;
        } else {
            let id = format!("{MENU_REGION_TAG_PREFIX}{}", r.tag);
            let item = CheckMenuItemBuilder::with_id(id, label)
                .checked(view.active_region == r.tag)
                .build(app)?;
            submenu.append(&item)?;
        }
    }

    let direct = CheckMenuItemBuilder::with_id(MENU_REGION_DIRECT, s.region_direct)
        .checked(view.active_region == "direct")
        .build(app)?;
    submenu.append(&direct)?;
    Ok(())
}

type NodeSigEntry<'a> = (&'a str, bool, Option<u64>);
type RegionSigEntry<'a> = (
    &'a str,
    &'a str,
    &'a str,
    Option<u64>,
    Vec<NodeSigEntry<'a>>,
);

fn region_signature(view: &LocalStateView) -> String {
    let items: Vec<RegionSigEntry<'_>> = view
        .regions
        .iter()
        .map(|r| {
            let nodes_sig = r
                .nodes
                .iter()
                .take(15)
                .map(|n| (n.remark.as_str(), n.selected, n.delay_ms))
                .collect();
            (
                r.tag.as_str(),
                r.remark.as_str(),
                r.active_node.as_str(),
                r.delay_ms,
                nodes_sig,
            )
        })
        .collect();
    serde_json::to_string(&(
        view.routing_mode.as_str(),
        view.active_region.as_str(),
        view.resolved_region.as_str(),
        view.active_node_name.as_str(),
        items,
    ))
    .unwrap_or_default()
}

fn handle_menu_event(app: &AppHandle, state: Arc<AppState>, menu_id: String) {
    if menu_id == MENU_SHOW {
        show_main_window(app);
        return;
    }

    if menu_id == MENU_QUIT {
        state.set_quitting(true);
        let app_quit = app.clone();
        tauri::async_runtime::spawn(async move {
            state.graceful_shutdown().await;
            app_quit.exit(0);
        });
        return;
    }

    let app_clone = app.clone();
    tauri::async_runtime::spawn(async move {
        match menu_id.as_str() {
            MENU_TOGGLE_CONNECT => {
                let target = !state.core.status().await.running;
                match set_local_connected(&state, target).await {
                    Ok(view) => {
                        sync_tray(&app_clone, &view);
                        let _ = app_clone.emit("state-changed", &view);
                    }
                    Err(err) => {
                        state
                            .core
                            .push_log(&format!("[tray] connect toggle failed: {err}"));
                        state.ui.lock().await.last_error = err;
                        let view = state.build_local_view().await;
                        sync_tray(&app_clone, &view);
                        let _ = app_clone.emit("state-changed", &view);
                    }
                }
            }
            MENU_TOGGLE_SYSPROXY => {
                let target =
                    !(state.ui.lock().await.system_proxy_enabled && state.sysproxy.is_active());
                match set_local_system_proxy(&state, target).await {
                    Ok(view) => {
                        sync_tray(&app_clone, &view);
                        let _ = app_clone.emit("state-changed", &view);
                    }
                    Err(err) => {
                        state
                            .core
                            .push_log(&format!("[tray] sysproxy toggle failed: {err}"));
                        state.ui.lock().await.last_error = err;
                        let view = state.build_local_view().await;
                        sync_tray(&app_clone, &view);
                        let _ = app_clone.emit("state-changed", &view);
                    }
                }
            }
            MENU_TOGGLE_TUN => {
                let target = !state.ui.lock().await.tun_enabled;
                match set_local_tun(&state, target).await {
                    Ok(view) => {
                        sync_tray(&app_clone, &view);
                        let _ = app_clone.emit("state-changed", &view);
                    }
                    Err(err) => {
                        state
                            .core
                            .push_log(&format!("[tray] TUN toggle failed: {err}"));
                        state.ui.lock().await.last_error = err;
                        let view = state.build_local_view().await;
                        sync_tray(&app_clone, &view);
                        let _ = app_clone.emit("state-changed", &view);
                    }
                }
            }
            MENU_SYNC_SUB => match sync_local_subscription(&state).await {
                Ok(res) => {
                    sync_tray(&app_clone, &res.view);
                    let _ = app_clone.emit("state-changed", &res.view);
                    let lang = state.current_tray_lang();
                    let msg = if res.changed {
                        if is_zh_lang(&lang) {
                            "订阅已同步并更新"
                        } else {
                            "Subscription synced and updated"
                        }
                    } else if is_zh_lang(&lang) {
                        "订阅已是最新"
                    } else {
                        "Subscription is already up to date"
                    };
                    let _ =
                        app_clone.emit("tray-toast", json!({ "variant": "ok", "message": msg }));
                }
                Err(err) => {
                    state
                        .core
                        .push_log(&format!("[tray] subscription sync failed: {err}"));
                    state.ui.lock().await.last_error = err.clone();
                    let view = state.build_local_view().await;
                    sync_tray(&app_clone, &view);
                    let _ = app_clone.emit("state-changed", &view);
                    let _ = app_clone
                        .emit("tray-toast", json!({ "variant": "danger", "message": err }));
                }
            },
            MENU_COPY_PROXY_CMD => {
                let port = state.supervisor.read_lan_auto_port();
                let cmd = format_terminal_proxy_command(port);
                let res = tokio::task::spawn_blocking(move || copy_text_to_clipboard(&cmd))
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r);
                let lang = state.current_tray_lang();
                match res {
                    Ok(()) => {
                        let msg = if is_zh_lang(&lang) {
                            "已复制终端代理命令"
                        } else {
                            "Terminal proxy command copied"
                        };
                        let _ = app_clone
                            .emit("tray-toast", json!({ "variant": "ok", "message": msg }));
                    }
                    Err(err) => {
                        state
                            .core
                            .push_log(&format!("[tray] copy proxy command failed: {err}"));
                        let _ = app_clone
                            .emit("tray-toast", json!({ "variant": "danger", "message": err }));
                    }
                }
            }
            MENU_EXPORT_DIAG => {
                let lang = state.current_tray_lang();
                match export_local_diagnostics(&state, true).await {
                    Ok(_) => {
                        let msg = if is_zh_lang(&lang) {
                            "已导出诊断日志"
                        } else {
                            "Diagnostics exported"
                        };
                        let _ = app_clone
                            .emit("tray-toast", json!({ "variant": "ok", "message": msg }));
                    }
                    Err(err) => {
                        state
                            .core
                            .push_log(&format!("[tray] export diagnostics failed: {err}"));
                        let _ = app_clone
                            .emit("tray-toast", json!({ "variant": "danger", "message": err }));
                    }
                }
            }
            MENU_MODE_RULE => {
                if let Ok(view) = set_local_routing_mode(&state, "rule").await {
                    sync_tray(&app_clone, &view);
                    let _ = app_clone.emit("state-changed", &view);
                }
            }
            MENU_MODE_GLOBAL => {
                if let Ok(view) = set_local_routing_mode(&state, "global").await {
                    sync_tray(&app_clone, &view);
                    let _ = app_clone.emit("state-changed", &view);
                }
            }
            MENU_MODE_DIRECT => {
                if let Ok(view) = set_local_routing_mode(&state, "direct").await {
                    sync_tray(&app_clone, &view);
                    let _ = app_clone.emit("state-changed", &view);
                }
            }
            MENU_REGION_AUTO => {
                if let Ok(view) = switch_local_region(&state, "auto").await {
                    sync_tray(&app_clone, &view);
                    let _ = app_clone.emit("state-changed", &view);
                }
            }
            MENU_REGION_DIRECT => {
                if let Ok(view) = switch_local_region(&state, "direct").await {
                    sync_tray(&app_clone, &view);
                    let _ = app_clone.emit("state-changed", &view);
                }
            }
            MENU_OPEN_CONSOLE => {
                if let Err(err) = open_console_window(&app_clone, &state, "local").await {
                    state
                        .core
                        .push_log(&format!("[tray] open console failed: {err}"));
                    let _ = app_clone
                        .emit("tray-toast", json!({ "variant": "danger", "message": err }));
                }
            }
            other => {
                if let Some(tag) = other.strip_prefix(MENU_REGION_TAG_PREFIX) {
                    reset_region_to_auto_candidate(&state, tag).await;
                    if let Ok(view) = switch_local_region(&state, tag).await {
                        sync_tray(&app_clone, &view);
                        let _ = app_clone.emit("state-changed", &view);
                    }
                } else if other.starts_with(MENU_NODE_SEL_PREFIX) {
                    let target =
                        app_clone
                            .try_state::<TrayHandles<tauri::Wry>>()
                            .and_then(|handles| {
                                handles
                                    .inner
                                    .lock()
                                    .ok()
                                    .and_then(|inner| inner.node_actions.get(other).cloned())
                            });
                    if let Some((region_tag, remark, cand)) = target {
                        match select_local_node(&state, &region_tag, &remark, cand.as_deref()).await
                        {
                            Ok(view) => {
                                sync_tray(&app_clone, &view);
                                let _ = app_clone.emit("state-changed", &view);
                            }
                            Err(err) => {
                                state
                                    .core
                                    .push_log(&format!("[tray] node switch failed: {err}"));
                                state.ui.lock().await.last_error = err;
                                let view = state.build_local_view().await;
                                sync_tray(&app_clone, &view);
                                let _ = app_clone.emit("state-changed", &view);
                            }
                        }
                    }
                }
            }
        }
    });
}

/// Set up the native dynamic system tray icon and context menu.
pub fn setup_tray(app: &AppHandle, state: Arc<AppState>, lang: &str) -> tauri::Result<()> {
    let norm_lang = if is_zh_lang(lang) { "zh" } else { "en" };
    let s = tray_strings(norm_lang);
    let show = MenuItemBuilder::with_id(MENU_SHOW, s.open_app).build(app)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let toggle_connect = MenuItemBuilder::with_id(MENU_TOGGLE_CONNECT, s.connect).build(app)?;
    let toggle_sysproxy = CheckMenuItemBuilder::with_id(MENU_TOGGLE_SYSPROXY, s.system_proxy)
        .checked(false)
        .build(app)?;
    let toggle_tun = CheckMenuItemBuilder::with_id(MENU_TOGGLE_TUN, s.tun_mode)
        .checked(false)
        .build(app)?;
    let mode_submenu = build_mode_submenu(app, "rule", &s)?;
    let region_submenu = SubmenuBuilder::new(app, s.region).build()?;
    {
        let auto = CheckMenuItemBuilder::with_id(MENU_REGION_AUTO, s.region_auto)
            .checked(true)
            .build(app)?;
        let direct = CheckMenuItemBuilder::with_id(MENU_REGION_DIRECT, s.region_direct)
            .checked(false)
            .build(app)?;
        region_submenu.append(&auto)?;
        region_submenu.append(&direct)?;
    }
    let sep2 = PredefinedMenuItem::separator(app)?;
    let sync_sub = MenuItemBuilder::with_id(MENU_SYNC_SUB, s.sync_sub).build(app)?;
    let copy_proxy_cmd =
        MenuItemBuilder::with_id(MENU_COPY_PROXY_CMD, s.copy_proxy_cmd).build(app)?;
    let export_diag = MenuItemBuilder::with_id(MENU_EXPORT_DIAG, s.export_diag).build(app)?;
    let open_console = MenuItemBuilder::with_id(MENU_OPEN_CONSOLE, s.open_console).build(app)?;
    let sep3 = PredefinedMenuItem::separator(app)?;
    let quit = MenuItemBuilder::with_id(MENU_QUIT, s.quit).build(app)?;

    let menu = MenuBuilder::new(app)
        .item(&show)
        .item(&sep1)
        .item(&toggle_connect)
        .item(&toggle_sysproxy)
        .item(&toggle_tun)
        .item(&mode_submenu)
        .item(&region_submenu)
        .item(&sep2)
        .item(&sync_sub)
        .item(&copy_proxy_cmd)
        .item(&export_diag)
        .item(&open_console)
        .item(&sep3)
        .item(&quit)
        .build()?;

    let initial_icon = Image::new_owned(
        render_tray_icon_bytes(TrayVisualState::Idle),
        ICON_SIZE,
        ICON_SIZE,
    );

    let handles = TrayHandles {
        inner: Mutex::new(TrayHandlesInner {
            show,
            toggle_connect,
            toggle_sysproxy,
            toggle_tun,
            mode_submenu,
            region_submenu,
            sync_sub,
            copy_proxy_cmd,
            export_diag,
            open_console,
            quit,
            last_visual_state: TrayVisualState::Idle,
            last_region_sig: String::new(),
            last_lang: norm_lang.to_string(),
            node_actions: HashMap::new(),
        }),
    };
    app.manage(handles);

    let state_for_menu = Arc::clone(&state);
    let mut tray_builder = TrayIconBuilder::with_id(MAIN_TRAY_ID);
    tray_builder = if cfg!(target_os = "macos") {
        tray_builder.icon_templated(initial_icon)
    } else {
        tray_builder.icon(initial_icon)
    };
    let _tray = tray_builder
        .tooltip(s.tooltip_disconnected)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app_handle, event| {
            handle_menu_event(
                app_handle,
                Arc::clone(&state_for_menu),
                event.id().as_ref().to_string(),
            );
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(())
}

/// Synchronize tray icon, tooltip, menu item states, and submenus with `view`
/// using the currently active language stored on [`AppState`].
pub fn sync_tray(app: &AppHandle, view: &LocalStateView) {
    let lang = app
        .try_state::<Arc<AppState>>()
        .map(|st| st.current_tray_lang())
        .unwrap_or_else(|| "en".to_string());
    sync_tray_with_lang(app, view, &lang);
}

/// Synchronize tray icon, tooltip, menu item states, and submenus with `view` and `lang`.
/// Always non-fatal on failure.
pub fn sync_tray_with_lang(app: &AppHandle, view: &LocalStateView, lang: &str) {
    let norm_lang = if is_zh_lang(lang) { "zh" } else { "en" };
    let s = tray_strings(norm_lang);
    let next_state = tray_visual_state(view);
    let tooltip = build_tray_tooltip_localized(view, norm_lang);

    if let Some(tray) = app.tray_by_id(MAIN_TRAY_ID) {
        let _ = tray.set_tooltip(Some(tooltip));
        if let Some(handles) = app.try_state::<TrayHandles<tauri::Wry>>() {
            if let Ok(mut inner) = handles.inner.lock() {
                if inner.last_visual_state != next_state {
                    let img =
                        Image::new_owned(render_tray_icon_bytes(next_state), ICON_SIZE, ICON_SIZE);
                    if cfg!(target_os = "macos") {
                        let _ = tray.set_icon_templated(Some(img));
                    } else {
                        let _ = tray.set_icon(Some(img));
                    }
                    inner.last_visual_state = next_state;
                }
                let lang_changed = inner.last_lang != norm_lang;
                if lang_changed {
                    let _ = inner.show.set_text(s.open_app);
                    let _ = inner.toggle_sysproxy.set_text(s.system_proxy);
                    let _ = inner.mode_submenu.set_text(s.routing_mode);
                    let _ = inner.region_submenu.set_text(s.region);
                    let _ = inner.sync_sub.set_text(s.sync_sub);
                    let _ = inner.copy_proxy_cmd.set_text(s.copy_proxy_cmd);
                    let _ = inner.export_diag.set_text(s.export_diag);
                    let _ = inner.open_console.set_text(s.open_console);
                    let _ = inner.quit.set_text(s.quit);
                    inner.last_lang = norm_lang.to_string();
                }
                let tun_available = view.tun_capability.capable || view.tun_enabled;
                let _ = inner.toggle_tun.set_enabled(tun_available);
                let _ = inner.toggle_tun.set_text(if tun_available {
                    s.tun_mode
                } else {
                    s.tun_mode_unavailable
                });
                let _ = inner.toggle_connect.set_text(if view.connected {
                    s.disconnect
                } else {
                    s.connect
                });
                let _ = inner.toggle_sysproxy.set_checked(view.system_proxy_enabled);
                let _ = inner.toggle_tun.set_checked(view.tun_enabled);

                let sig = region_signature(view);
                if lang_changed || inner.last_region_sig != sig {
                    let _ = populate_mode_submenu(app, &inner.mode_submenu, &view.routing_mode, &s);
                    let region_submenu = inner.region_submenu.clone();
                    let _ = populate_region_submenu(
                        app,
                        &region_submenu,
                        view,
                        &s,
                        &mut inner.node_actions,
                    );
                    inner.last_region_sig = sig;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_tray_icon_bytes_size_and_distinctness() {
        let idle = render_tray_icon_bytes(TrayVisualState::Idle);
        let user = render_tray_icon_bytes(TrayVisualState::User);
        let proxy = render_tray_icon_bytes(TrayVisualState::Proxy);
        let tun = render_tray_icon_bytes(TrayVisualState::Tun);

        let expected_len = (ICON_SIZE * ICON_SIZE * 4) as usize;
        assert_eq!(expected_len, 4096);
        assert_eq!(idle.len(), expected_len);
        assert_eq!(user.len(), expected_len);
        assert_eq!(proxy.len(), expected_len);
        assert_eq!(tun.len(), expected_len);

        // Every state must produce non-empty visible pixels.
        for buf in [&idle, &user, &proxy, &tun] {
            let opaque = buf.iter().skip(3).step_by(4).filter(|&&a| a > 0).count();
            assert!(opaque > 50, "expected visible icon pixels, got {opaque}");
        }

        // All 4 states must be visually distinct.
        assert_ne!(idle, user);
        assert_ne!(idle, proxy);
        assert_ne!(idle, tun);
        assert_ne!(user, proxy);
        assert_ne!(user, tun);
        assert_ne!(proxy, tun);
    }

    #[test]
    fn build_tray_tooltip_uses_relaybox_brand() {
        let mut view = LocalStateView {
            running: false,
            setup_mode: false,
            connected: false,
            core_mode: "user".to_string(),
            admin_port: 20890,
            lan_auto_port: 20810,
            routing_mode: "rule".to_string(),
            active_region: "auto".to_string(),
            resolved_region: String::new(),
            active_node_name: String::new(),
            active_node_protocol: String::new(),
            active_node_server: String::new(),
            regions: Vec::new(),
            system_proxy_enabled: false,
            tun_enabled: false,
            log_level: "info".to_string(),
            tun_capability: relay_box_ipc::TunCapabilities {
                capable: false,
                platform_ok: true,
                dev_tun_ok: true,
                cap_net_admin_ok: false,
                helper_installed: false,
                reason: String::new(),
            },
            helper_outdated: false,
            up_bps: 0,
            down_bps: 0,
            active_conns: 0,
            version: "3.0.0".to_string(),
            last_error: String::new(),
        };
        assert_eq!(build_tray_tooltip(&view), "RelayBox — Disconnected");

        view.running = true;
        view.connected = true;
        view.system_proxy_enabled = true;
        view.active_region = "jp".to_string();
        assert_eq!(
            build_tray_tooltip(&view),
            "RelayBox — Connected (System Proxy · rule · jp)"
        );

        view.tun_enabled = true;
        view.routing_mode = "global".to_string();
        assert_eq!(
            build_tray_tooltip(&view),
            "RelayBox — Connected (TUN · global · jp)"
        );
    }

    #[test]
    fn build_tray_tooltip_localized_supports_zh_and_en() {
        let mut view = LocalStateView {
            running: false,
            setup_mode: false,
            connected: false,
            core_mode: "user".to_string(),
            admin_port: 20890,
            lan_auto_port: 20810,
            routing_mode: "rule".to_string(),
            active_region: "auto".to_string(),
            resolved_region: String::new(),
            active_node_name: String::new(),
            active_node_protocol: String::new(),
            active_node_server: String::new(),
            regions: Vec::new(),
            system_proxy_enabled: false,
            tun_enabled: false,
            log_level: "info".to_string(),
            tun_capability: relay_box_ipc::TunCapabilities {
                capable: false,
                platform_ok: true,
                dev_tun_ok: true,
                cap_net_admin_ok: false,
                helper_installed: false,
                reason: String::new(),
            },
            helper_outdated: false,
            up_bps: 0,
            down_bps: 0,
            active_conns: 0,
            version: "3.1.0".to_string(),
            last_error: String::new(),
        };
        assert_eq!(
            build_tray_tooltip_localized(&view, "zh"),
            "RelayBox — 未连接"
        );
        view.running = true;
        view.connected = true;
        view.tun_enabled = true;
        assert_eq!(
            build_tray_tooltip_localized(&view, "zh"),
            "RelayBox — 已连接（TUN · 规则 · 自动）"
        );
        assert_eq!(
            build_tray_tooltip_localized(&view, "en"),
            "RelayBox — Connected (TUN · rule · Auto)"
        );
        view.active_node_name = "anytls-us-01".to_string();
        assert_eq!(
            build_tray_tooltip_localized(&view, "zh"),
            "RelayBox — 已连接（TUN · 规则 · anytls-us-01）"
        );
        assert_eq!(
            build_tray_tooltip_localized(&view, "en"),
            "RelayBox — Connected (TUN · rule · anytls-us-01)"
        );
    }

    #[test]
    fn region_signature_changes_when_active_node_or_delay_changes() {
        let mut view = LocalStateView {
            running: true,
            setup_mode: false,
            connected: true,
            core_mode: "user".to_string(),
            admin_port: 20890,
            lan_auto_port: 20810,
            routing_mode: "rule".to_string(),
            active_region: "us".to_string(),
            resolved_region: "us".to_string(),
            active_node_name: "node-a".to_string(),
            active_node_protocol: "vless".to_string(),
            active_node_server: "a.example.com:443".to_string(),
            regions: vec![crate::commands::RegionView {
                tag: "us".to_string(),
                remark: "US".to_string(),
                delay_ms: Some(100),
                protocol: "vless".to_string(),
                server: "a.example.com".to_string(),
                server_port: Some(443),
                active_node: "node-a".to_string(),
                active_candidate: "us#1".to_string(),
                selector_group: "us".to_string(),
                selectable_count: 2,
                total_nodes: 2,
                top_n: 5,
                nodes: vec![crate::commands::NodeCandidateView {
                    remark: "node-a".to_string(),
                    protocol: "vless".to_string(),
                    server: "a.example.com".to_string(),
                    server_port: Some(443),
                    status: "selected".to_string(),
                    selected: true,
                    pinned: false,
                    candidate_tag: "us#1".to_string(),
                    delay_ms: Some(100),
                }],
            }],
            system_proxy_enabled: false,
            tun_enabled: false,
            log_level: "info".to_string(),
            tun_capability: relay_box_ipc::TunCapabilities {
                capable: false,
                platform_ok: true,
                dev_tun_ok: true,
                cap_net_admin_ok: false,
                helper_installed: false,
                reason: String::new(),
            },
            helper_outdated: false,
            up_bps: 0,
            down_bps: 0,
            active_conns: 0,
            version: "3.1.0".to_string(),
            last_error: String::new(),
        };
        let sig1 = region_signature(&view);
        view.regions[0].nodes[0].delay_ms = Some(145);
        let sig2 = region_signature(&view);
        assert_ne!(sig1, sig2);

        view.regions[0].nodes[0].selected = false;
        let sig3 = region_signature(&view);
        assert_ne!(sig2, sig3);
    }
}
