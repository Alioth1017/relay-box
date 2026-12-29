use std::sync::{Arc, Mutex};

use tauri::image::Image;
use tauri::menu::{
    CheckMenuItem, CheckMenuItemBuilder, MenuBuilder, MenuItem, MenuItemBuilder,
    PredefinedMenuItem, Submenu, SubmenuBuilder,
};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Runtime};

use crate::commands::{
    open_console_window, set_local_connected, set_local_routing_mode, set_local_system_proxy,
    set_local_tun, switch_local_region, AppState, LocalStateView,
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
const MENU_OPEN_CONSOLE: &str = "open_console";
const MENU_QUIT: &str = "quit";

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
                    // Crisp hollow ring.
                    let ring = (d - 10.5).abs() - 1.25;
                    smoothstep_cov(ring) * 0.72
                }
                TrayVisualState::User => {
                    // Hollow ring + subtle inner dot.
                    let ring = (d - 10.5).abs() - 1.35;
                    let dot = d - 3.9;
                    smoothstep_cov(ring).max(smoothstep_cov(dot) * 0.9)
                }
                TrayVisualState::Proxy => {
                    // Bold solid outer ring + filled core circle.
                    let ring = (d - 10.8).abs() - 1.75;
                    let core = d - 5.6;
                    smoothstep_cov(ring).max(smoothstep_cov(core))
                }
                TrayVisualState::Tun => {
                    // Hexagon contour + filled center core.
                    let h = hex_sdf(px, py, 10.8);
                    let border = h.abs() - 1.5;
                    let core = d - 4.8;
                    smoothstep_cov(border).max(smoothstep_cov(core))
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

pub fn build_tray_tooltip(view: &LocalStateView) -> String {
    if !view.connected {
        return "RelayBox — Disconnected".to_string();
    }
    let mode_label = if view.tun_enabled {
        "TUN"
    } else if view.system_proxy_enabled {
        "System Proxy"
    } else {
        "User"
    };
    format!(
        "RelayBox — Connected ({mode_label} · {} · {})",
        view.routing_mode, view.active_region
    )
}

pub struct TrayHandles<R: Runtime> {
    inner: Mutex<TrayHandlesInner<R>>,
}

struct TrayHandlesInner<R: Runtime> {
    toggle_connect: MenuItem<R>,
    toggle_sysproxy: CheckMenuItem<R>,
    toggle_tun: CheckMenuItem<R>,
    mode_submenu: Submenu<R>,
    region_submenu: Submenu<R>,
    last_visual_state: TrayVisualState,
    last_region_sig: String,
}

fn show_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn build_mode_submenu<R: Runtime>(
    app: &AppHandle<R>,
    active_mode: &str,
) -> tauri::Result<Submenu<R>> {
    let rule = CheckMenuItemBuilder::with_id(MENU_MODE_RULE, "Rule")
        .checked(active_mode == "rule")
        .build(app)?;
    let global = CheckMenuItemBuilder::with_id(MENU_MODE_GLOBAL, "Global")
        .checked(active_mode == "global")
        .build(app)?;
    let direct = CheckMenuItemBuilder::with_id(MENU_MODE_DIRECT, "Direct")
        .checked(active_mode == "direct")
        .build(app)?;

    SubmenuBuilder::new(app, "Routing Mode")
        .item(&rule)
        .item(&global)
        .item(&direct)
        .build()
}

fn populate_mode_submenu<R: Runtime>(
    app: &AppHandle<R>,
    submenu: &Submenu<R>,
    active_mode: &str,
) -> tauri::Result<()> {
    let existing = submenu.items()?;
    for item in existing {
        let _ = submenu.remove(&item);
    }
    let rule = CheckMenuItemBuilder::with_id(MENU_MODE_RULE, "Rule")
        .checked(active_mode == "rule")
        .build(app)?;
    let global = CheckMenuItemBuilder::with_id(MENU_MODE_GLOBAL, "Global")
        .checked(active_mode == "global")
        .build(app)?;
    let direct = CheckMenuItemBuilder::with_id(MENU_MODE_DIRECT, "Direct")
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
) -> tauri::Result<()> {
    let existing = submenu.items()?;
    for item in existing {
        let _ = submenu.remove(&item);
    }

    let auto = CheckMenuItemBuilder::with_id(MENU_REGION_AUTO, "Auto")
        .checked(view.active_region == "auto")
        .build(app)?;
    submenu.append(&auto)?;

    let mut seen_tags = std::collections::HashSet::new();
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
        let label = if let Some(ms) = r.delay_ms {
            format!("{display_name} ({ms} ms)")
        } else {
            display_name
        };
        let id = format!("{MENU_REGION_TAG_PREFIX}{}", r.tag);
        let item = CheckMenuItemBuilder::with_id(id, label)
            .checked(view.active_region == r.tag)
            .build(app)?;
        submenu.append(&item)?;
    }

    let direct = CheckMenuItemBuilder::with_id(MENU_REGION_DIRECT, "Direct")
        .checked(view.active_region == "direct")
        .build(app)?;
    submenu.append(&direct)?;
    Ok(())
}

fn region_signature(view: &LocalStateView) -> String {
    let items: Vec<(&str, &str, Option<u64>)> = view
        .regions
        .iter()
        .map(|r| (r.tag.as_str(), r.remark.as_str(), r.delay_ms))
        .collect();
    serde_json::to_string(&(
        view.routing_mode.as_str(),
        view.active_region.as_str(),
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
                        let view = state.build_local_view().await;
                        sync_tray(&app_clone, &view);
                        let _ = app_clone.emit("state-changed", &view);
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
                }
            }
            other => {
                if let Some(tag) = other.strip_prefix(MENU_REGION_TAG_PREFIX) {
                    if let Ok(view) = switch_local_region(&state, tag).await {
                        sync_tray(&app_clone, &view);
                        let _ = app_clone.emit("state-changed", &view);
                    }
                }
            }
        }
    });
}

/// Set up the native dynamic system tray icon and context menu.
pub fn setup_tray(app: &AppHandle, state: Arc<AppState>) -> tauri::Result<()> {
    let show = MenuItemBuilder::with_id(MENU_SHOW, "Open RelayBox").build(app)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let toggle_connect = MenuItemBuilder::with_id(MENU_TOGGLE_CONNECT, "Connect").build(app)?;
    let toggle_sysproxy = CheckMenuItemBuilder::with_id(MENU_TOGGLE_SYSPROXY, "System Proxy")
        .checked(false)
        .build(app)?;
    let toggle_tun = CheckMenuItemBuilder::with_id(MENU_TOGGLE_TUN, "TUN Mode")
        .checked(false)
        .build(app)?;
    let mode_submenu = build_mode_submenu(app, "rule")?;
    let region_submenu = SubmenuBuilder::new(app, "Region").build()?;
    {
        let auto = CheckMenuItemBuilder::with_id(MENU_REGION_AUTO, "Auto")
            .checked(true)
            .build(app)?;
        let direct = CheckMenuItemBuilder::with_id(MENU_REGION_DIRECT, "Direct")
            .checked(false)
            .build(app)?;
        region_submenu.append(&auto)?;
        region_submenu.append(&direct)?;
    }
    let sep2 = PredefinedMenuItem::separator(app)?;
    let open_console =
        MenuItemBuilder::with_id(MENU_OPEN_CONSOLE, "Open Full Console").build(app)?;
    let quit = MenuItemBuilder::with_id(MENU_QUIT, "Quit RelayBox").build(app)?;

    let menu = MenuBuilder::new(app)
        .item(&show)
        .item(&sep1)
        .item(&toggle_connect)
        .item(&toggle_sysproxy)
        .item(&toggle_tun)
        .item(&mode_submenu)
        .item(&region_submenu)
        .item(&sep2)
        .item(&open_console)
        .item(&quit)
        .build()?;

    let initial_icon = Image::new_owned(
        render_tray_icon_bytes(TrayVisualState::Idle),
        ICON_SIZE,
        ICON_SIZE,
    );

    let handles = TrayHandles {
        inner: Mutex::new(TrayHandlesInner {
            toggle_connect,
            toggle_sysproxy,
            toggle_tun,
            mode_submenu,
            region_submenu,
            last_visual_state: TrayVisualState::Idle,
            last_region_sig: String::new(),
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
        .tooltip("RelayBox — Disconnected")
        .menu(&menu)
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(move |app_handle, event| {
            handle_menu_event(
                app_handle,
                Arc::clone(&state_for_menu),
                event.id().as_ref().to_string(),
            );
        })
        .on_tray_icon_event(|tray, event| {
            if !cfg!(target_os = "macos") {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    show_main_window(tray.app_handle());
                }
            }
        })
        .build(app)?;

    Ok(())
}

/// Synchronize tray icon, tooltip, menu item states, and submenus with `view`.
/// Always non-fatal on failure.
pub fn sync_tray(app: &AppHandle, view: &LocalStateView) {
    let next_state = tray_visual_state(view);
    let tooltip = build_tray_tooltip(view);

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
                let _ = inner.toggle_connect.set_text(if view.connected {
                    "Disconnect"
                } else {
                    "Connect"
                });
                let _ = inner.toggle_sysproxy.set_checked(view.system_proxy_enabled);
                let _ = inner.toggle_tun.set_checked(view.tun_enabled);

                let sig = region_signature(view);
                if inner.last_region_sig != sig {
                    let _ = populate_mode_submenu(app, &inner.mode_submenu, &view.routing_mode);
                    let _ = populate_region_submenu(app, &inner.region_submenu, view);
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
            regions: Vec::new(),
            system_proxy_enabled: false,
            tun_enabled: false,
            tun_capability: relay_box_ipc::TunCapabilities {
                capable: false,
                platform_ok: true,
                dev_tun_ok: true,
                cap_net_admin_ok: false,
                helper_installed: false,
                reason: String::new(),
            },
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
}
