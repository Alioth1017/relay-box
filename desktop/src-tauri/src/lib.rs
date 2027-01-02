pub mod commands;
pub mod config;
pub mod core_manager;
pub mod keychain;
pub mod remote;
pub mod supervisor;
pub mod tray;
pub mod updater;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use relay_box_sysproxy::SysProxyGuard;
use tauri::{Emitter, Manager, RunEvent, WindowEvent};
use tauri_plugin_autostart::MacosLauncher;
use tokio::sync::Mutex;

use crate::commands::{AppState, LocalUiState};
use crate::config::{load_config, DesktopPaths};
use crate::core_manager::CoreManager;
use crate::keychain::OsKeychainStore;
use crate::remote::RemoteManager;
use crate::supervisor::SupervisorManager;

pub fn run() {
    #[cfg(target_os = "linux")]
    {
        // Block same-UID ptrace injection against the desktop binary.
        // SAFETY: prctl(PR_SET_DUMPABLE, 0, ...) takes simple integer arguments.
        unsafe {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
    }

    remote::install_default_crypto_provider();

    let paths = DesktopPaths::resolve().expect("resolve desktop data paths");
    paths.ensure_dirs().expect("create desktop data dirs");

    let sysproxy = Arc::new(SysProxyGuard::new(paths.proxy_backup_path.clone()));
    if let Err(err) = sysproxy.recover_if_stale() {
        eprintln!("[relay-box] warning: stale proxy recovery failed: {err}");
    }

    let loaded_config = load_config(&paths.nodes_file).unwrap_or_default();
    let shutting_down = Arc::new(AtomicBool::new(false));
    let shutdown_flag_evt = Arc::clone(&shutting_down);

    let core = tauri::async_runtime::block_on(CoreManager::start_server(
        paths.data_dir.clone(),
        paths.runtime_dir.clone(),
        None,
    ))
    .expect("start local core control server");

    // Register single-instance FIRST so duplicate launches focus the existing window.
    let mut builder = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if !args.iter().any(|a| a == "--minimized") {
                tray::show_main_window(app);
            }
        }))
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ));

    if let Some(pk) = updater::configured_pubkey() {
        builder = builder.plugin(tauri_plugin_updater::Builder::new().pubkey(pk).build());
    }

    let app = builder
        .setup(move |app| {
            let resource_dir = app.path().resource_dir().ok();
            core.set_app_handle(app.handle().clone());

            let supervisor = Arc::new(SupervisorManager::new(
                paths.clone(),
                core.clone(),
                resource_dir.as_deref(),
            ));

            let initial_theme = loaded_config.prefs.theme.clone();
            let initial_lang = loaded_config.prefs.lang.clone();
            let auto_connect = loaded_config.prefs.auto_connect;
            let start_minimized = loaded_config.prefs.start_minimized;
            let restore_sysproxy = loaded_config.prefs.restore_sysproxy;
            let last_routing_mode = loaded_config.prefs.last_routing_mode.clone();
            let last_active_region = loaded_config.prefs.last_active_region.clone();
            let mut initial_ui = LocalUiState::from_data_dir(&paths.data_dir);
            initial_ui.routing_mode = last_routing_mode;
            initial_ui.active_region = last_active_region;
            let staged_helper_bin = commands::locate_staged_helper_bin(app.handle());
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            let staged_singbox_bin = commands::locate_staged_singbox_bin(app.handle());
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            let staged_singbox_bin = None;
            let state = Arc::new(AppState {
                paths: paths.clone(),
                config: Mutex::new(loaded_config),
                core: core.clone(),
                supervisor: Arc::clone(&supervisor),
                remote: RemoteManager::new(),
                sysproxy: Arc::clone(&sysproxy),
                keychain: Arc::new(OsKeychainStore::new()),
                ui: Mutex::new(initial_ui),
                staged_helper_bin,
                staged_singbox_bin,
                helper_outdated_cache: Mutex::new(None),
                tray_lang_zh: AtomicBool::new(
                    initial_lang.trim().to_ascii_lowercase().starts_with("zh"),
                ),
                quitting: AtomicBool::new(false),
                shutdown_done: Mutex::new(false),
            });

            app.manage(Arc::clone(&state));

            if let Some(main_win) = app.get_webview_window("main") {
                commands::apply_native_window_theme(&main_win, &initial_theme);
            }

            if let Err(err) = tray::setup_tray(app.handle(), Arc::clone(&state), &initial_lang) {
                eprintln!("[relay-box] warning: system tray setup failed: {err}");
            }

            let launched_minimized = std::env::args().any(|a| a == "--minimized");
            if launched_minimized || start_minimized {
                if let Some(main_win) = app.get_webview_window("main") {
                    let _ = main_win.hide();
                }
                tray::hide_to_tray_if_no_visible_windows(app.handle());
            }

            // Start the local Python supervisor in the background so UI renders instantly.
            let sup_boot = Arc::clone(&supervisor);
            let core_boot = core.clone();
            let state_boot = Arc::clone(&state);
            let app_boot = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                if let Err(err) = sup_boot.start().await {
                    core_boot.push_log(&format!("[desktop] supervisor startup failed: {err}"));
                } else if !state_boot.supervisor.is_setup_mode() {
                    if auto_connect {
                        match commands::set_local_connected(&state_boot, true).await {
                            Ok(_) => {
                                if restore_sysproxy && !state_boot.ui.lock().await.tun_enabled {
                                    let _ =
                                        commands::set_local_system_proxy(&state_boot, true).await;
                                }
                            }
                            Err(err) => {
                                core_boot
                                    .push_log(&format!("[desktop] auto-connect failed: {err}"));
                            }
                        }
                    } else {
                        core_boot.set_user_disconnected(true);
                    }
                }
                let view = state_boot.build_local_view().await;
                tray::sync_tray(&app_boot, &view);
                let _ = app_boot.emit("state-changed", &view);
            });

            // Handle Unix SIGTERM / SIGINT cleanly so OS system proxy & helper TUN are restored.
            #[cfg(unix)]
            {
                let state_sig = Arc::clone(&state);
                let app_sig = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    use tokio::signal::unix::{signal, SignalKind};
                    let mut sigterm = signal(SignalKind::terminate()).ok();
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = async {
                            if let Some(ref mut s) = sigterm {
                                s.recv().await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => {}
                    }
                    state_sig.set_quitting(true);
                    state_sig.graceful_shutdown().await;
                    app_sig.exit(0);
                });
            }

            // Low-frequency background tray sync while main window is hidden in tray.
            let state_bg = Arc::clone(&state);
            let app_bg = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(10));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    if state_bg.is_quitting() {
                        break;
                    }
                    let main_visible = app_bg
                        .get_webview_window("main")
                        .and_then(|w| w.is_visible().ok())
                        .unwrap_or(false);
                    if main_visible {
                        continue;
                    }
                    let view = state_bg.build_local_view().await;
                    tray::sync_tray(&app_bg, &view);
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    let quitting = window
                        .app_handle()
                        .try_state::<Arc<AppState>>()
                        .is_some_and(|st| st.is_quitting());
                    if !quitting {
                        let has_tray = window.app_handle().tray_by_id(tray::MAIN_TRAY_ID).is_some();
                        if has_tray {
                            api.prevent_close();
                            let _ = window.hide();
                            tray::hide_to_tray_if_no_visible_windows(window.app_handle());
                        } else if let Some(st) = window.app_handle().try_state::<Arc<AppState>>() {
                            api.prevent_close();
                            let st_exit = Arc::clone(&st);
                            let app_exit = window.app_handle().clone();
                            st_exit.set_quitting(true);
                            tauri::async_runtime::spawn(async move {
                                st_exit.graceful_shutdown().await;
                                app_exit.exit(0);
                            });
                        }
                    }
                }
            } else if matches!(event, WindowEvent::Destroyed) {
                tray::hide_to_tray_if_no_visible_windows(window.app_handle());
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::desktop_get_state,
            commands::local_quick_connect,
            commands::local_set_connected,
            commands::local_switch_region,
            commands::local_select_node,
            commands::local_probe_delays,
            commands::local_set_routing_mode,
            commands::local_set_system_proxy,
            commands::local_set_tun,
            commands::local_sync_subscription,
            commands::local_get_subscription,
            commands::local_update_subscription,
            commands::local_list_subscriptions,
            commands::local_add_subscription,
            commands::local_save_subscription_item,
            commands::local_delete_subscription,
            commands::local_upgrade_node_pool,
            commands::helper_status,
            commands::helper_install,
            commands::helper_uninstall,
            commands::local_get_logs,
            commands::local_set_log_level,
            commands::local_export_diagnostics,
            commands::open_full_console,
            commands::node_probe_cert,
            commands::node_add,
            commands::node_remove,
            commands::node_login,
            commands::node_unlock_from_keychain,
            commands::node_forget_keychain,
            commands::node_refresh,
            commands::node_sync,
            commands::node_doctor,
            commands::node_import_sub_to_local,
            commands::save_prefs,
            commands::get_autostart,
            commands::set_autostart,
            commands::updater_check,
            commands::updater_install,
        ])
        .build(tauri::generate_context!())
        .expect("error while building relay-box desktop application");

    app.run(move |app_handle, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen {
            has_visible_windows,
            ..
        } => {
            let main_visible = app_handle
                .get_webview_window("main")
                .and_then(|w| w.is_visible().ok())
                .unwrap_or(false);
            if !has_visible_windows || !main_visible {
                tray::show_main_window(app_handle);
            }
        }
        RunEvent::ExitRequested { .. } | RunEvent::Exit
            if !shutdown_flag_evt.swap(true, Ordering::SeqCst) =>
        {
            if let Some(state) = app_handle.try_state::<Arc<AppState>>() {
                state.set_quitting(true);
                let st = Arc::clone(state.inner());
                tauri::async_runtime::block_on(async move {
                    st.graceful_shutdown().await;
                });
            }
        }
        _ => {}
    });
}
