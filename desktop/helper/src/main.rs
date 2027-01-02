//! CLI entry point for the privileged `relay-box-helper` daemon.

use std::path::PathBuf;
use std::process::ExitCode;

use relay_box_helper::install::{
    default_install_paths, render_linux_systemd_service, render_macos_launchd_plist,
};
use relay_box_helper::runner::{HelperRunner, HelperRunnerConfig};
use relay_box_helper::server::{default_peer_policy, run_server};
use tokio::sync::watch;

struct CliArgs {
    socket_path: PathBuf,
    runtime_dir: PathBuf,
    sing_box_bin: PathBuf,
    dev_allow_any_peer: bool,
    allow_uid: Option<u32>,
    allow_appimage: bool,
    run_daemon: bool,
    print_manifest: bool,
    show_version: bool,
    show_help: bool,
}

fn parse_args() -> Result<CliArgs, String> {
    let defaults = default_install_paths();
    let mut socket_path = defaults.socket_path;
    let mut runtime_dir = defaults.runtime_dir;
    let mut sing_box_bin = defaults.sing_box_bin;
    #[cfg_attr(not(debug_assertions), allow(unused_mut))]
    let mut dev_allow_any_peer = false;
    let mut allow_uid: Option<u32> = None;
    let mut allow_appimage = false;
    let mut run_daemon = false;
    let mut print_manifest = false;
    let mut show_version = false;
    let mut show_help = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--socket requires a path argument".to_string())?;
                socket_path = PathBuf::from(val);
            }
            "--runtime-dir" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--runtime-dir requires a path argument".to_string())?;
                runtime_dir = PathBuf::from(val);
            }
            "--sing-box" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--sing-box requires a path argument".to_string())?;
                sing_box_bin = PathBuf::from(val);
            }
            "--allow-uid" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--allow-uid requires a numeric UID argument".to_string())?;
                let uid: u32 = val
                    .parse()
                    .map_err(|_| format!("invalid --allow-uid value: {val}"))?;
                if uid == 0 {
                    return Err("--allow-uid must be a non-root UID".to_string());
                }
                allow_uid = Some(uid);
            }
            "--allow-appimage" => {
                allow_appimage = true;
            }
            "--dev-allow-any-peer" => {
                #[cfg(debug_assertions)]
                {
                    dev_allow_any_peer = true;
                }
                #[cfg(not(debug_assertions))]
                {
                    return Err("--dev-allow-any-peer is forbidden in release builds".to_string());
                }
            }
            "--run-daemon" => {
                run_daemon = true;
            }
            "--print-manifest" => {
                print_manifest = true;
            }
            "--version" => {
                show_version = true;
            }
            "--help" | "-h" => {
                show_help = true;
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    Ok(CliArgs {
        socket_path,
        runtime_dir,
        sing_box_bin,
        dev_allow_any_peer,
        allow_uid,
        allow_appimage,
        run_daemon,
        print_manifest,
        show_version,
        show_help,
    })
}

fn print_usage() {
    println!(
        "relay-box-helper {}\n\
         Usage:\n\
         \trelay-box-helper --run-daemon [--socket <path>] [--runtime-dir <path>] [--sing-box <path>]\n\
         \trelay-box-helper --print-manifest [--socket <path>] [--sing-box <path>]\n\
         \trelay-box-helper --version",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("[relay-box-helper] error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if args.show_help {
        print_usage();
        return ExitCode::SUCCESS;
    }

    if args.show_version {
        println!("relay-box-helper {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    if args.print_manifest {
        let helper_bin =
            std::env::current_exe().unwrap_or_else(|_| default_install_paths().helper_bin);
        if cfg!(target_os = "macos") {
            print!(
                "{}",
                render_macos_launchd_plist(&helper_bin, &args.socket_path)
            );
        } else if cfg!(target_os = "linux") {
            println!("# relay-box-helper.service");
            print!(
                "{}",
                render_linux_systemd_service(
                    &helper_bin,
                    &args.sing_box_bin,
                    args.allow_uid,
                    args.allow_appimage,
                )
            );
        } else {
            println!(
                "Windows Named Pipe helper endpoint: {}",
                args.socket_path.display()
            );
        }
        return ExitCode::SUCCESS;
    }

    if !args.run_daemon {
        print_usage();
        return ExitCode::FAILURE;
    }

    let runner_cfg = HelperRunnerConfig {
        sing_box_bin: args.sing_box_bin,
        runtime_dir: args.runtime_dir,
        expected_sha256: HelperRunnerConfig::default_for_os().expected_sha256,
        drop_priv_to_nobody: true,
    };
    let runner = HelperRunner::new(runner_cfg);
    match runner.recover_on_startup() {
        Ok(true) => eprintln!("[relay-box-helper] recovered leftover DNS state on startup"),
        Ok(false) => {}
        Err(err) => eprintln!("[relay-box-helper] warning: startup DNS recovery failed: {err}"),
    }

    let mut policy = default_peer_policy(args.dev_allow_any_peer);
    if let Some(uid) = args.allow_uid {
        policy.allowed_uids = Some(vec![uid]);
    }
    policy.allow_appimage = args.allow_appimage;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        #[cfg(unix)]
        {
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
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = shutdown_tx.send(true);
    });

    if let Err(err) = run_server(&args.socket_path, runner, policy, shutdown_rx).await {
        eprintln!("[relay-box-helper] server failed: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
