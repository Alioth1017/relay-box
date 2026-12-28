pub mod commands;
pub mod config;
pub mod core_manager;
pub mod remote;
pub mod supervisor;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use relay_box_sysproxy::SysProxyGuard;
use tauri::{Manager, RunEvent};
use tokio::sync::Mutex;

use crate::commands::{AppState, LocalUiState};
use crate::config::{load_config, DesktopPaths};
use crate::core_manager::CoreManager;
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

    let app = tauri::Builder::default()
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
                ui: Mutex::new(LocalUiState::default()),
            });

            // Start the local Python supervisor in the background so UI renders instantly.
            let sup_boot = Arc::clone(&supervisor);
            let core_boot = core.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(err) = sup_boot.start().await {
                    core_boot.push_log(&format!("[desktop] supervisor startup failed: {err}"));
                }
            });

            app.manage(state);
            Ok(())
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
            commands::node_refresh,
            commands::node_sync,
            commands::node_doctor,
            commands::node_import_sub_to_local,
            commands::save_prefs,
        ])
        .build(tauri::generate_context!())
        .expect("error while building relay-box desktop application");

    app.run(move |app_handle, event| match event {
        RunEvent::ExitRequested { .. } | RunEvent::Exit
            if !shutdown_flag_evt.swap(true, Ordering::SeqCst) =>
        {
            if let Some(state) = app_handle.try_state::<Arc<AppState>>() {
                let st = Arc::clone(state.inner());
                tauri::async_runtime::block_on(async move {
                    st.graceful_shutdown().await;
                });
            }
        }
        _ => {}
    });
}
