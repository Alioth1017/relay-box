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
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            None,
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

            let state = Arc::new(AppState {
                paths: paths.clone(),
                config: Mutex::new(loaded_config),
                core: core.clone(),
                supervisor: Arc::clone(&supervisor),
                remote: RemoteManager::new(),
                sysproxy: Arc::clone(&sysproxy),
                keychain: Arc::new(OsKeychainStore::new()),
                ui: Mutex::new(LocalUiState::default()),
                quitting: AtomicBool::new(false),
                shutdown_done: Mutex::new(false),
            });

            app.manage(Arc::clone(&state));

            if let Err(err) = tray::setup_tray(app.handle(), Arc::clone(&state)) {
                eprintln!("[relay-box] warning: system tray setup failed: {err}");
            }

            // Start the local Python supervisor in the background so UI renders instantly.
            let sup_boot = Arc::clone(&supervisor);
            let core_boot = core.clone();
            let state_boot = Arc::clone(&state);
            let app_boot = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                if let Err(err) = sup_boot.start().await {
                    core_boot.push_log(&format!("[desktop] supervisor startup failed: {err}"));
                }
                let view = state_boot.build_local_view().await;
                tray::sync_tray(&app_boot, &view);
                let _ = app_boot.emit("state-changed", &view);
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() != "main" {
                return;
            }
            if let WindowEvent::CloseRequested { api, .. } = event {
                let quitting = window
                    .app_handle()
                    .try_state::<Arc<AppState>>()
                    .is_some_and(|st| st.is_quitting());
                if !quitting {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::desktop_get_state,
            commands::local_quick_connect,
            commands::local_set_connected,
            commands::local_switch_region,
            commands::local_set_routing_mode,
            commands::local_set_system_proxy,
            commands::local_set_tun,
            commands::helper_status,
            commands::helper_install,
            commands::helper_uninstall,
            commands::local_get_logs,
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
