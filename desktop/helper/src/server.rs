//! OS-native IPC server for the privileged `relay-box-helper` daemon.
//!
//! Uses strictly Unix domain sockets (macOS/Linux) or Named Pipes with
//! restricted SDDL (Windows). ZERO TCP listeners. Every connection is verified
//! via `relay_box_ipc::peer_auth` before any request frame is parsed.

use std::path::{Path, PathBuf};
use std::time::Duration;

use relay_box_ipc::framing::{read_json_frame, write_json_frame};
use relay_box_ipc::peer_auth::{verify_peer_identity, PeerPolicy, DEFAULT_MIN_WINDOWS_INTEGRITY};
use relay_box_ipc::{HelperRequest, HelperResponse};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use crate::runner::HelperRunner;

const READ_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const HANDLE_TIMEOUT: Duration = Duration::from_secs(20);

/// Build the default strict [`PeerPolicy`] for the current operating system.
///
/// `allow_dev_any_peer` is ONLY honored in debug builds; release builds always
/// enforce full executable prefix and tracer checks.
pub fn default_peer_policy(allow_dev_any_peer: bool) -> PeerPolicy {
    let allow_dev_fallback = cfg!(debug_assertions) && allow_dev_any_peer;
    let allowed_exe_prefixes = if cfg!(target_os = "macos") {
        vec![
            PathBuf::from("/Applications/RelayBox.app/Contents/MacOS"),
            PathBuf::from("/Applications/relay-box.app/Contents/MacOS"),
        ]
    } else if cfg!(target_os = "windows") {
        let program_files = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        vec![
            program_files.join("RelayBox"),
            program_files.join("relay-box"),
        ]
    } else {
        vec![
            PathBuf::from("/usr/bin/relay-box-desktop"),
            PathBuf::from("/usr/local/bin/relay-box-desktop"),
            PathBuf::from("/opt/RelayBox"),
            PathBuf::from("/opt/relay-box"),
            PathBuf::from("/usr/lib/relay-box"),
            PathBuf::from("/usr/local/lib/relay-box"),
        ]
    };
    PeerPolicy {
        allowed_exe_prefixes,
        allowed_uids: None,
        allow_appimage: false,
        min_windows_integrity: DEFAULT_MIN_WINDOWS_INTEGRITY,
        reject_traced: true,
        allow_dev_fallback,
    }
}

/// Dispatch one authenticated [`HelperRequest`] against `runner`.
pub async fn dispatch_request(runner: &HelperRunner, request: HelperRequest) -> HelperResponse {
    match request {
        HelperRequest::GetCapabilities => HelperResponse::Ok {
            message: None,
            core: None,
            capabilities: Some(runner.capabilities().await),
        },
        HelperRequest::GetStatus => HelperResponse::Ok {
            message: None,
            core: Some(runner.status().await),
            capabilities: None,
        },
        HelperRequest::StartTun { config_json } => match runner.start_tun(&config_json).await {
            Ok(core) => HelperResponse::Ok {
                message: Some("TUN started".to_string()),
                core: Some(core),
                capabilities: None,
            },
            Err(err) => HelperResponse::Error {
                code: err.code,
                message: err.message,
            },
        },
        HelperRequest::StopTun => match runner.stop_tun().await {
            Ok(core) => HelperResponse::Ok {
                message: Some("TUN stopped".to_string()),
                core: Some(core),
                capabilities: None,
            },
            Err(message) => HelperResponse::Error {
                code: "stop_failed".to_string(),
                message,
            },
        },
    }
}

async fn serve_authenticated_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    runner: HelperRunner,
) {
    let req: HelperRequest = match tokio::time::timeout(READ_TIMEOUT, read_json_frame(&mut stream))
        .await
    {
        Ok(Ok(req)) => req,
        Ok(Err(err)) => {
            let resp = HelperResponse::Error {
                code: "invalid_request".to_string(),
                message: err.to_string(),
            };
            let _ = tokio::time::timeout(WRITE_TIMEOUT, write_json_frame(&mut stream, &resp)).await;
            return;
        }
        Err(_) => return,
    };

    let resp = match tokio::time::timeout(HANDLE_TIMEOUT, dispatch_request(&runner, req)).await {
        Ok(r) => r,
        Err(_) => HelperResponse::Error {
            code: "timeout".to_string(),
            message: "helper operation timed out".to_string(),
        },
    };
    let _ = tokio::time::timeout(WRITE_TIMEOUT, write_json_frame(&mut stream, &resp)).await;
}

/// Run the helper IPC server until `shutdown` signals `true`.
pub async fn run_server(
    socket_path: &Path,
    runner: HelperRunner,
    policy: PeerPolicy,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        run_unix_server(socket_path, runner, policy, shutdown).await
    }
    #[cfg(windows)]
    {
        run_windows_pipe_server(socket_path, runner, policy, shutdown).await
    }
}

#[cfg(target_os = "macos")]
fn lookup_macos_staff_gid() -> Option<u32> {
    // SAFETY: static NUL-terminated ASCII string passed to getgrnam.
    unsafe {
        let gr = libc::getgrnam(c"staff".as_ptr());
        if gr.is_null() {
            None
        } else {
            Some((*gr).gr_gid)
        }
    }
}

#[cfg(target_os = "macos")]
fn set_macos_staff_group_if_root(path: &Path) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let gid = lookup_macos_staff_gid()
        .ok_or_else(|| "cannot locate 'staff' group for macOS helper socket".to_string())?;
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("path contains NUL byte: {}", path.display()))?;
    // SAFETY: `c_path` is a valid NUL-terminated path created above.
    if unsafe { libc::chown(c_path.as_ptr(), 0, gid) } != 0 {
        return Err(format!(
            "failed to chown {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn prepare_unix_socket_path(socket_path: &Path) -> Result<(), String> {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create socket dir {}: {e}", parent.display()))?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o755));
            #[cfg(target_os = "macos")]
            set_macos_staff_group_if_root(parent)?;
        }
    }

    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_socket() {
                fs::remove_file(socket_path).map_err(|e| {
                    format!(
                        "failed to remove stale socket {}: {e}",
                        socket_path.display()
                    )
                })?;
            } else {
                return Err(format!(
                    "refusing to unlink non-socket path {}",
                    socket_path.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed to stat socket path {}: {err}",
                socket_path.display()
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
async fn run_unix_server(
    socket_path: &Path,
    runner: HelperRunner,
    policy: PeerPolicy,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    prepare_unix_socket_path(socket_path)?;
    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("failed to bind unix socket {}: {e}", socket_path.display()))?;
    #[cfg(target_os = "macos")]
    {
        set_macos_staff_group_if_root(socket_path)?;
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660))
            .map_err(|e| format!("failed to chmod 0660 {}: {e}", socket_path.display()))?;
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(uids) = &policy.allowed_uids {
            if uids.len() == 1 && unsafe { libc::geteuid() } == 0 {
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt;
                let c_path = CString::new(socket_path.as_os_str().as_bytes())
                    .map_err(|_| format!("path contains NUL byte: {}", socket_path.display()))?;
                // SAFETY: valid NUL-terminated path created above.
                if unsafe { libc::chown(c_path.as_ptr(), uids[0], 0) } != 0 {
                    return Err(format!(
                        "failed to chown {}: {}",
                        socket_path.display(),
                        std::io::Error::last_os_error()
                    ));
                }
                fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("failed to chmod 0600 {}: {e}", socket_path.display()))?;
            } else {
                fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660))
                    .map_err(|e| format!("failed to chmod 0660 {}: {e}", socket_path.display()))?;
            }
        } else {
            fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660))
                .map_err(|e| format!("failed to chmod 0660 {}: {e}", socket_path.display()))?;
        }
    }

    let result = loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break Ok(());
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((mut stream, _addr)) => {
                        let req_runner = runner.clone();
                        let req_policy = policy.clone();
                        tokio::spawn(async move {
                            let peer = match relay_box_ipc::peer_auth::extract_unix_peer(&stream) {
                                Ok(p) => p,
                                Err(err) => {
                                    let resp = HelperResponse::Error {
                                        code: "unauthorized_peer".to_string(),
                                        message: err.to_string(),
                                    };
                                    let _ = tokio::time::timeout(
                                        WRITE_TIMEOUT,
                                        write_json_frame(&mut stream, &resp),
                                    )
                                    .await;
                                    return;
                                }
                            };
                            if let Err(err) = verify_peer_identity(&peer, &req_policy) {
                                let resp = HelperResponse::Error {
                                    code: "unauthorized_peer".to_string(),
                                    message: err.to_string(),
                                };
                                let _ = tokio::time::timeout(
                                    WRITE_TIMEOUT,
                                    write_json_frame(&mut stream, &resp),
                                )
                                .await;
                                return;
                            }
                            serve_authenticated_stream(stream, req_runner).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    };

    drop(listener);
    let _ = fs::remove_file(socket_path);
    let _ = runner.stop_tun().await;
    result
}

#[cfg(windows)]
fn create_secured_pipe(
    pipe_name: &str,
    sddl: &str,
    first_instance: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    let sddl_wide: Vec<u16> = OsStr::new(sddl)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sd_ptr: *mut std::ffi::c_void = std::ptr::null_mut();

    // SAFETY: `sddl_wide` is NUL-terminated UTF-16 and `sd_ptr` is a valid out-pointer.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_ptr as *mut _ as *mut _,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd_ptr.is_null() {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    struct SdGuard(*mut std::ffi::c_void);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    let _sd_guard = SdGuard(sd_ptr);

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_ptr,
        bInheritHandle: 0,
    };

    // SAFETY: `sa` and `sd_ptr` remain live for the duration of `create_with_security_attributes_raw`.
    let pipe = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(pipe_name, std::ptr::addr_of_mut!(sa).cast())
    }
    .map_err(|e| format!("failed to create named pipe '{pipe_name}': {e}"))?;

    Ok(pipe)
}

#[cfg(windows)]
async fn run_windows_pipe_server(
    pipe_path: &Path,
    runner: HelperRunner,
    policy: PeerPolicy,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;

    let pipe_name = pipe_path.to_string_lossy().into_owned();
    let sddl = relay_box_ipc::peer_auth::build_pipe_sddl(None)
        .map_err(|e| format!("failed to build pipe SDDL: {e}"))?;

    let mut current = create_secured_pipe(&pipe_name, &sddl, true)?;
    let result = loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break Ok(());
                }
            }
            conn_res = current.connect() => {
                if let Err(err) = conn_res {
                    eprintln!("[helper] named pipe connect error (retrying): {err}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    match create_secured_pipe(&pipe_name, &sddl, false) {
                        Ok(replacement) => current = replacement,
                        Err(e) => break Err(e),
                    }
                    continue;
                }
                let next = create_secured_pipe(&pipe_name, &sddl, false)?;
                let mut connected = std::mem::replace(&mut current, next);
                let req_runner = runner.clone();
                let req_policy = policy.clone();
                tokio::spawn(async move {
                    let peer = match relay_box_ipc::peer_auth::extract_named_pipe_peer(
                        connected.as_raw_handle() as isize,
                    ) {
                        Ok(p) => p,
                        Err(err) => {
                            let resp = HelperResponse::Error {
                                code: "unauthorized_peer".to_string(),
                                message: err.to_string(),
                            };
                            let _ = tokio::time::timeout(
                                WRITE_TIMEOUT,
                                write_json_frame(&mut connected, &resp),
                            )
                            .await;
                            return;
                        }
                    };
                    if let Err(err) = verify_peer_identity(&peer, &req_policy) {
                        let resp = HelperResponse::Error {
                            code: "unauthorized_peer".to_string(),
                            message: err.to_string(),
                        };
                        let _ = tokio::time::timeout(
                            WRITE_TIMEOUT,
                            write_json_frame(&mut connected, &resp),
                        )
                        .await;
                        return;
                    }
                    serve_authenticated_stream(connected, req_runner).await;
                });
            }
        }
    };

    let _ = runner.stop_tun().await;
    result
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::net_backup::{DnsSnapshot, NetBackupBackend, NetBackupGuard};
    use crate::runner::HelperRunnerConfig;
    use relay_box_ipc::CoreMode;
    use serde_json::json;
    use std::fs;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::net::UnixStream;

    struct NoopBackend;
    impl NetBackupBackend for NoopBackend {
        fn snapshot_dns(&self) -> Result<DnsSnapshot, String> {
            Ok(DnsSnapshot::default())
        }
        fn restore_dns(&self, _snapshot: &DnsSnapshot) -> Result<(), String> {
            Ok(())
        }
        fn detect_stale_tun_dns(&self) -> Result<bool, String> {
            Ok(false)
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos();
        // Keep socket path well below macOS SUN_LEN (104 bytes).
        let dir = PathBuf::from("/tmp").join(format!("rbh-{label}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    async fn roundtrip(socket_path: &Path, req: &HelperRequest) -> HelperResponse {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .expect("connect unix socket");
        write_json_frame(&mut stream, req)
            .await
            .expect("write request");
        read_json_frame(&mut stream).await.expect("read response")
    }

    fn base_tun_config() -> serde_json::Value {
        json!({
            "log": { "level": "info" },
            "inbounds": [
                { "type": "mixed", "tag": "in-auto", "listen": "127.0.0.1", "listen_port": 21810 },
                { "type": "tun", "tag": "in-tun", "address": ["172.19.0.1/30"], "mtu": 1500, "stack": "mixed" }
            ],
            "outbounds": [
                { "type": "direct", "tag": "direct" }
            ]
        })
    }

    #[tokio::test]
    async fn end_to_end_unix_socket_capabilities_status_and_malicious_payloads() {
        let dir = temp_dir("e2e");
        let socket_path = dir.join("helper.sock");
        let cfg = HelperRunnerConfig {
            sing_box_bin: dir.join("missing-sing-box"),
            runtime_dir: dir.clone(),
            expected_sha256: None,
            drop_priv_to_nobody: false,
        };
        let guard = NetBackupGuard::new(dir.join("net-backup.json"), Arc::new(NoopBackend));
        let runner = HelperRunner::with_net_backup(cfg, guard);
        let policy = PeerPolicy {
            allow_dev_fallback: true,
            ..PeerPolicy::default()
        };
        let (tx, rx) = watch::channel(false);

        let srv_sock = socket_path.clone();
        let server_task =
            tokio::spawn(async move { run_server(&srv_sock, runner, policy, rx).await });

        for _ in 0..40 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(socket_path.exists(), "unix socket should exist");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&socket_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o660, "unix socket must stay strictly 0660");
        }

        // GetCapabilities
        let caps_resp = roundtrip(&socket_path, &HelperRequest::GetCapabilities).await;
        match caps_resp {
            HelperResponse::Ok {
                capabilities: Some(caps),
                ..
            } => {
                assert!(caps.helper_installed);
                assert!(!caps.capable, "missing sing-box should report not capable");
            }
            other => panic!("unexpected capabilities response: {other:?}"),
        }

        // GetStatus
        let status_resp = roundtrip(&socket_path, &HelperRequest::GetStatus).await;
        match status_resp {
            HelperResponse::Ok {
                core: Some(core), ..
            } => {
                assert_eq!(core.mode, CoreMode::Stopped);
                assert!(!core.running);
                assert_eq!(core.pid, None);
            }
            other => panic!("unexpected status response: {other:?}"),
        }

        // 1. tor outbound
        let mut tor_cfg = base_tun_config();
        tor_cfg["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "type": "tor", "tag": "bad-tor" }));

        // 2. log.output (sanitized/stripped; fails with binary_missing or missing tun)
        let log_output_cfg = json!({
            "log": { "level": "info", "output": "/etc/passwd" },
            "inbounds": [],
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });

        // 3. external_ui
        let mut ext_ui_cfg = base_tun_config();
        ext_ui_cfg["experimental"] = json!({
            "clash_api": {
                "external_controller": "127.0.0.1:21891",
                "secret": "0123456789abcdef0123456789abcdef",
                "external_ui": "/var/www"
            }
        });

        // 4. certificate_path
        let mut cert_path_cfg = base_tun_config();
        cert_path_cfg["inbounds"][0]["tls"] = json!({
            "enabled": true,
            "certificate_path": "/etc/ssl/private/key.pem"
        });

        // 5. v2ray-plugin
        let mut v2ray_cfg = base_tun_config();
        v2ray_cfg["outbounds"].as_array_mut().unwrap().push(json!({
            "type": "shadowsocks",
            "tag": "ss-bad",
            "server": "edge.example.com",
            "server_port": 443,
            "method": "aes-256-gcm",
            "password": "demo",
            "plugin": "v2ray-plugin"
        }));

        for (label, payload) in [
            ("tor", tor_cfg),
            ("log.output", log_output_cfg),
            ("external_ui", ext_ui_cfg),
            ("certificate_path", cert_path_cfg),
            ("v2ray-plugin", v2ray_cfg),
        ] {
            let resp = roundtrip(
                &socket_path,
                &HelperRequest::StartTun {
                    config_json: payload.to_string(),
                },
            )
            .await;
            assert!(
                matches!(resp, HelperResponse::Error { ref code, .. } if code == "config_rejected"),
                "expected config_rejected error for malicious payload '{label}', got {resp:?}"
            );
        }

        let _ = tx.send(true);
        let srv_res = server_task.await.expect("join server");
        assert!(srv_res.is_ok(), "server returned error: {srv_res:?}");
        assert!(!socket_path.exists(), "socket must be unlinked on shutdown");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unix_socket_rejects_unauthorized_peer() {
        let dir = temp_dir("unauth");
        let socket_path = dir.join("helper.sock");
        let cfg = HelperRunnerConfig {
            sing_box_bin: dir.join("missing-sing-box"),
            runtime_dir: dir.clone(),
            expected_sha256: None,
            drop_priv_to_nobody: false,
        };
        let guard = NetBackupGuard::new(dir.join("net-backup.json"), Arc::new(NoopBackend));
        let runner = HelperRunner::with_net_backup(cfg, guard);
        let policy = PeerPolicy {
            allowed_exe_prefixes: vec![PathBuf::from("/nonexistent/relay-box-only")],
            allow_dev_fallback: false,
            ..PeerPolicy::default()
        };
        let (tx, rx) = watch::channel(false);

        let srv_sock = socket_path.clone();
        let server_task =
            tokio::spawn(async move { run_server(&srv_sock, runner, policy, rx).await });

        for _ in 0..40 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let resp = roundtrip(&socket_path, &HelperRequest::GetCapabilities).await;
        assert!(
            matches!(resp, HelperResponse::Error { ref code, .. } if code == "unauthorized_peer"),
            "expected unauthorized_peer error, got {resp:?}"
        );

        let _ = tx.send(true);
        let _ = server_task.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_peer_policy_includes_relaybox_and_legacy_prefixes() {
        let policy = default_peer_policy(false);
        assert!(!policy.allow_dev_fallback);
        if cfg!(target_os = "macos") {
            assert!(policy
                .allowed_exe_prefixes
                .contains(&PathBuf::from("/Applications/RelayBox.app/Contents/MacOS")));
            assert!(policy
                .allowed_exe_prefixes
                .contains(&PathBuf::from("/Applications/relay-box.app/Contents/MacOS")));
        } else if cfg!(target_os = "windows") {
            let program_files = std::env::var_os("ProgramFiles")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
            assert!(policy
                .allowed_exe_prefixes
                .contains(&program_files.join("RelayBox")));
            assert!(policy
                .allowed_exe_prefixes
                .contains(&program_files.join("relay-box")));
        } else {
            assert!(policy
                .allowed_exe_prefixes
                .contains(&PathBuf::from("/opt/RelayBox")));
            assert!(policy
                .allowed_exe_prefixes
                .contains(&PathBuf::from("/opt/relay-box")));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_staff_group_lookup_succeeds() {
        assert!(lookup_macos_staff_gid().is_some());
    }
}
