//! Cross-platform IPC peer identity extraction, policy enforcement, and
//! Windows Named Pipe SDDL construction.

use std::path::{Component, Path, PathBuf};

use thiserror::Error;

/// Default minimum Windows mandatory integrity RID (`SECURITY_MANDATORY_MEDIUM_RID`).
pub const DEFAULT_MIN_WINDOWS_INTEGRITY: u32 = 0x2000;

/// Maximum accepted length for a Windows SID string embedded into SDDL.
const MAX_SID_LEN: usize = 128;

/// Verified metadata extracted from the OS kernel for an IPC peer process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: u32,
    pub uid: Option<u32>,
    pub exe_path: Option<PathBuf>,
    pub tracer_pid: Option<u32>,
    pub integrity_rid: Option<u32>,
    pub user_sid: Option<String>,
}

/// Authorization policy enforced against a [`PeerIdentity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPolicy {
    pub allowed_exe_prefixes: Vec<PathBuf>,
    pub allowed_uids: Option<Vec<u32>>,
    pub allow_appimage: bool,
    pub min_windows_integrity: u32,
    pub reject_traced: bool,
    pub allow_dev_fallback: bool,
}

impl Default for PeerPolicy {
    fn default() -> Self {
        Self {
            allowed_exe_prefixes: Vec::new(),
            allowed_uids: None,
            allow_appimage: false,
            min_windows_integrity: DEFAULT_MIN_WINDOWS_INTEGRITY,
            reject_traced: true,
            allow_dev_fallback: false,
        }
    }
}

/// Errors produced during peer extraction, policy checks, or SDDL generation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PeerAuthError {
    #[error("peer PID must not be zero")]
    InvalidPid,
    #[error("peer UID {actual:?} is not in the allowed UID list")]
    UnauthorizedUid { actual: Option<u32> },
    #[error("peer process is being traced (TracerPid={0})")]
    PeerTraced(u32),
    #[error("peer integrity RID 0x{actual:x} is below required minimum 0x{minimum:x}")]
    LowIntegrity { actual: u32, minimum: u32 },
    #[error("peer executable path is missing")]
    MissingExePath,
    #[error("refusing to trust interpreter executable '{0}'")]
    UntrustedInterpreter(String),
    #[error("peer executable '{0}' is outside allowed prefixes")]
    UnauthorizedExePath(String),
    #[error("invalid Windows SID '{0}'")]
    InvalidSid(String),
    #[error("failed to extract peer identity: {0}")]
    ExtractionFailed(String),
}

/// Check whether `peer` satisfies every constraint in `policy`.
pub fn verify_peer_identity(peer: &PeerIdentity, policy: &PeerPolicy) -> Result<(), PeerAuthError> {
    if peer.pid == 0 {
        return Err(PeerAuthError::InvalidPid);
    }

    if let Some(ref allowed_uids) = policy.allowed_uids {
        match peer.uid {
            Some(uid) if allowed_uids.contains(&uid) => {}
            other => return Err(PeerAuthError::UnauthorizedUid { actual: other }),
        }
    }

    if policy.reject_traced {
        let tracer = peer.tracer_pid.unwrap_or(0);
        if tracer > 0 {
            return Err(PeerAuthError::PeerTraced(tracer));
        }
    }

    if let Some(rid) = peer.integrity_rid {
        if rid < policy.min_windows_integrity {
            return Err(PeerAuthError::LowIntegrity {
                actual: rid,
                minimum: policy.min_windows_integrity,
            });
        }
    }

    if !policy.allow_dev_fallback {
        let exe = peer
            .exe_path
            .as_ref()
            .ok_or(PeerAuthError::MissingExePath)?;
        if is_python_interpreter(exe) {
            return Err(PeerAuthError::UntrustedInterpreter(
                exe.display().to_string(),
            ));
        }

        let norm_exe = normalize_for_prefix_check(exe)
            .ok_or_else(|| PeerAuthError::UnauthorizedExePath(exe.display().to_string()))?;

        let prefix_allowed = policy.allowed_exe_prefixes.iter().any(|prefix| {
            normalize_for_prefix_check(prefix)
                .is_some_and(|norm_prefix| norm_exe.starts_with(&norm_prefix))
        });
        let appimage_allowed = policy.allow_appimage
            && policy.allowed_uids.is_some()
            && norm_exe.to_str().is_some_and(|s| {
                s.starts_with("/tmp/.mount_") && s.ends_with("/usr/bin/relay-box-desktop")
            });
        if !prefix_allowed && !appimage_allowed {
            return Err(PeerAuthError::UnauthorizedExePath(
                exe.display().to_string(),
            ));
        }
    }

    Ok(())
}

fn is_python_interpreter(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    if matches!(stem, "python" | "python3" | "pythonw" | "pythonw3") {
        return true;
    }
    if let Some(rest) = stem.strip_prefix("python3.") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    }
    false
}

/// Canonicalize when possible on disk; otherwise require an absolute path with
/// no `.` or `..` traversal components so component-wise `starts_with` stays sound.
fn normalize_for_prefix_check(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    if !path.is_absolute() {
        return None;
    }
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir | Component::ParentDir => return None,
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Parse `TracerPid:` from Linux `/proc/<pid>/status` contents.
pub fn parse_tracer_pid(status_contents: &str) -> Option<u32> {
    for line in status_contents.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("TracerPid:") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

/// Build a restrictive Windows Named Pipe SDDL granting full control only to
/// `SY` (SYSTEM) and `BA` (Builtin Administrators), plus optional `GRGW` for a
/// validated `user_sid`. Never emits `WD` (Everyone) or `AU` (Authenticated Users).
pub fn build_pipe_sddl(user_sid: Option<&str>) -> Result<String, PeerAuthError> {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    if let Some(sid) = user_sid {
        validate_windows_sid(sid)?;
        sddl.push_str("(A;;GRGW;;;");
        sddl.push_str(sid);
        sddl.push(')');
    }
    Ok(sddl)
}

fn validate_windows_sid(sid: &str) -> Result<(), PeerAuthError> {
    const FORBIDDEN_BROAD_SIDS: &[&str] = &[
        "S-1-1-0",      // Everyone
        "S-1-5-7",      // Anonymous Logon
        "S-1-5-11",     // Authenticated Users
        "S-1-5-32-545", // Builtin Users
        "S-1-5-32-546", // Guests
    ];
    if sid.len() > MAX_SID_LEN {
        return Err(PeerAuthError::InvalidSid(sid.to_string()));
    }
    if FORBIDDEN_BROAD_SIDS.contains(&sid) {
        return Err(PeerAuthError::InvalidSid(sid.to_string()));
    }
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return Err(PeerAuthError::InvalidSid(sid.to_string()));
    };
    if rest.is_empty()
        || rest.starts_with('-')
        || rest.ends_with('-')
        || rest.contains("--")
        || !rest.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err(PeerAuthError::InvalidSid(sid.to_string()));
    }
    Ok(())
}

/// Extract peer PID, UID, and executable path from a connected macOS Unix socket.
#[cfg(target_os = "macos")]
pub fn extract_unix_peer(stream: &tokio::net::UnixStream) -> Result<PeerIdentity, PeerAuthError> {
    use std::ffi::CStr;
    use std::os::unix::io::AsRawFd;

    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERPID: libc::c_int = 0x002;
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

    extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }

    let fd = stream.as_raw_fd();

    let mut pid: libc::pid_t = 0;
    let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `fd` is a live UnixStream descriptor and `pid` has matching `pid_len`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut pid_len,
        )
    };
    if rc != 0 {
        return Err(PeerAuthError::ExtractionFailed(format!(
            "getsockopt(LOCAL_PEERPID) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if pid <= 0 {
        return Err(PeerAuthError::InvalidPid);
    }

    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: `fd` is a live UnixStream descriptor and `uid`/`gid` are valid out-pointers.
    let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
    if rc != 0 {
        return Err(PeerAuthError::ExtractionFailed(format!(
            "getpeereid failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    // SAFETY: `buf` is writable for `buf.len()` bytes.
    let path_len = unsafe {
        proc_pidpath(
            pid,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as u32,
        )
    };
    let exe_path = if path_len > 0 {
        buf.truncate((path_len as usize).min(buf.len() - 1));
        buf.push(0);
        CStr::from_bytes_until_nul(&buf)
            .ok()
            .and_then(|c| c.to_str().ok())
            .map(PathBuf::from)
    } else {
        None
    };

    Ok(PeerIdentity {
        pid: pid as u32,
        uid: Some(uid),
        exe_path,
        tracer_pid: None,
        integrity_rid: None,
        user_sid: None,
    })
}

/// Extract peer PID, UID, executable path, and `TracerPid` on Linux.
#[cfg(target_os = "linux")]
pub fn extract_unix_peer(stream: &tokio::net::UnixStream) -> Result<PeerIdentity, PeerAuthError> {
    let cred = stream
        .peer_cred()
        .map_err(|e| PeerAuthError::ExtractionFailed(format!("peer_cred failed: {e}")))?;
    let pid = cred.pid().ok_or(PeerAuthError::InvalidPid)?;
    if pid <= 0 {
        return Err(PeerAuthError::InvalidPid);
    }
    let pid_u32 = pid as u32;
    let exe_path = std::fs::read_link(format!("/proc/{pid_u32}/exe")).ok();
    let tracer_pid = std::fs::read_to_string(format!("/proc/{pid_u32}/status"))
        .ok()
        .and_then(|contents| parse_tracer_pid(&contents));

    Ok(PeerIdentity {
        pid: pid_u32,
        uid: Some(cred.uid()),
        exe_path,
        tracer_pid,
        integrity_rid: None,
        user_sid: None,
    })
}

/// Extract peer PID, executable path, and integrity RID from a Windows Named Pipe.
#[cfg(target_os = "windows")]
pub fn extract_named_pipe_peer(pipe_handle: isize) -> Result<PeerIdentity, PeerAuthError> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
        TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: guard owns the handle obtained from OpenProcess/OpenProcessToken.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    let handle = pipe_handle as HANDLE;
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(PeerAuthError::ExtractionFailed(
            "invalid pipe handle".to_string(),
        ));
    }

    let mut pid: u32 = 0;
    // SAFETY: `handle` is validated non-null/non-invalid and `pid` is a valid out-pointer.
    let ok = unsafe { GetNamedPipeClientProcessId(handle, &mut pid) };
    if ok == 0 {
        return Err(PeerAuthError::ExtractionFailed(format!(
            "GetNamedPipeClientProcessId failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if pid == 0 {
        return Err(PeerAuthError::InvalidPid);
    }

    // SAFETY: querying client PID with least-privilege flag.
    let proc_raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_raw.is_null() {
        return Err(PeerAuthError::ExtractionFailed(format!(
            "OpenProcess failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let _proc_guard = HandleGuard(proc_raw);

    let mut path_buf = vec![0u16; 32768];
    let mut path_len = path_buf.len() as u32;
    // SAFETY: `path_buf` holds `path_len` UTF-16 code units.
    let q_ok = unsafe {
        QueryFullProcessImageNameW(
            proc_raw,
            PROCESS_NAME_WIN32,
            path_buf.as_mut_ptr(),
            &mut path_len,
        )
    };
    let exe_path = if q_ok != 0 && path_len > 0 {
        Some(PathBuf::from(OsString::from_wide(
            &path_buf[..path_len as usize],
        )))
    } else {
        None
    };

    let mut token_raw: HANDLE = std::ptr::null_mut();
    // SAFETY: valid process handle and out-pointer.
    let t_ok = unsafe { OpenProcessToken(proc_raw, TOKEN_QUERY, &mut token_raw) };
    if t_ok == 0 || token_raw.is_null() {
        return Err(PeerAuthError::ExtractionFailed(
            "OpenProcessToken failed for named pipe peer".to_string(),
        ));
    }
    let _token_guard = HandleGuard(token_raw);
    let mut needed: u32 = 0;
    // SAFETY: probe required buffer size with null buffer.
    unsafe {
        GetTokenInformation(
            token_raw,
            TokenIntegrityLevel,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    if (needed as usize) < std::mem::size_of::<TOKEN_MANDATORY_LABEL>() {
        return Err(PeerAuthError::ExtractionFailed(
            "TokenIntegrityLevel buffer size unavailable".to_string(),
        ));
    }
    let mut info_buf = vec![0u64; (needed as usize).div_ceil(8)];
    let buf_bytes = info_buf.len() * 8;
    // SAFETY: `info_buf` is 8-byte aligned with at least `needed` bytes capacity.
    let got = unsafe {
        GetTokenInformation(
            token_raw,
            TokenIntegrityLevel,
            info_buf.as_mut_ptr().cast(),
            buf_bytes as u32,
            &mut needed,
        )
    };
    if got == 0 {
        return Err(PeerAuthError::ExtractionFailed(
            "GetTokenInformation(TokenIntegrityLevel) failed".to_string(),
        ));
    }
    // SAFETY: buffer contains valid, properly aligned TOKEN_MANDATORY_LABEL returned by Windows.
    let integrity_rid = unsafe {
        let tml = &*(info_buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>());
        let sid = tml.Label.Sid;
        if sid.is_null() {
            return Err(PeerAuthError::ExtractionFailed(
                "TokenIntegrityLevel returned null SID".to_string(),
            ));
        }
        let count_ptr = GetSidSubAuthorityCount(sid);
        if count_ptr.is_null() || *count_ptr == 0 {
            return Err(PeerAuthError::ExtractionFailed(
                "GetSidSubAuthorityCount returned empty SID".to_string(),
            ));
        }
        let rid_ptr = GetSidSubAuthority(sid, u32::from(*count_ptr - 1));
        if rid_ptr.is_null() {
            return Err(PeerAuthError::ExtractionFailed(
                "GetSidSubAuthority returned null".to_string(),
            ));
        }
        Some(*rid_ptr)
    };

    Ok(PeerIdentity {
        pid,
        uid: None,
        exe_path,
        tracer_pid: None,
        integrity_rid,
        user_sid: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    fn sample_prefix() -> &'static str {
        r"C:\Program Files\RelayBox"
    }

    #[cfg(not(windows))]
    fn sample_prefix() -> &'static str {
        "/Applications/RelayBox.app"
    }

    #[cfg(windows)]
    fn sample_exe() -> &'static str {
        r"C:\Program Files\RelayBox\relay-box-desktop.exe"
    }

    #[cfg(not(windows))]
    fn sample_exe() -> &'static str {
        "/Applications/RelayBox.app/Contents/MacOS/relay-box-desktop"
    }

    fn sample_policy() -> PeerPolicy {
        PeerPolicy {
            allowed_exe_prefixes: vec![PathBuf::from(sample_prefix())],
            allowed_uids: Some(vec![501]),
            allow_appimage: false,
            min_windows_integrity: DEFAULT_MIN_WINDOWS_INTEGRITY,
            reject_traced: true,
            allow_dev_fallback: false,
        }
    }

    fn sample_peer() -> PeerIdentity {
        PeerIdentity {
            pid: 4242,
            uid: Some(501),
            exe_path: Some(PathBuf::from(sample_exe())),
            tracer_pid: Some(0),
            integrity_rid: Some(0x2000),
            user_sid: None,
        }
    }

    #[test]
    fn verify_peer_accepts_valid_identity() {
        assert_eq!(
            verify_peer_identity(&sample_peer(), &sample_policy()),
            Ok(())
        );
    }

    #[test]
    fn verify_peer_rejects_zero_pid_and_unauthorized_uid() {
        let mut p = sample_peer();
        p.pid = 0;
        assert_eq!(
            verify_peer_identity(&p, &sample_policy()),
            Err(PeerAuthError::InvalidPid)
        );

        let mut p2 = sample_peer();
        p2.uid = Some(502);
        assert!(matches!(
            verify_peer_identity(&p2, &sample_policy()),
            Err(PeerAuthError::UnauthorizedUid { actual: Some(502) })
        ));

        let mut p3 = sample_peer();
        p3.uid = None;
        assert!(matches!(
            verify_peer_identity(&p3, &sample_policy()),
            Err(PeerAuthError::UnauthorizedUid { actual: None })
        ));
    }

    #[test]
    fn verify_peer_rejects_traced_and_low_integrity() {
        let mut traced = sample_peer();
        traced.tracer_pid = Some(999);
        assert_eq!(
            verify_peer_identity(&traced, &sample_policy()),
            Err(PeerAuthError::PeerTraced(999))
        );

        let mut low = sample_peer();
        low.integrity_rid = Some(0x1000);
        assert_eq!(
            verify_peer_identity(&low, &sample_policy()),
            Err(PeerAuthError::LowIntegrity {
                actual: 0x1000,
                minimum: 0x2000,
            })
        );
    }

    #[test]
    fn verify_peer_blocks_python_interpreters() {
        let base = PathBuf::from(sample_prefix());
        for name in ["python", "python3", "python3.12", "python.exe"] {
            let exe = base.join(name);
            let mut p = sample_peer();
            p.exe_path = Some(exe.clone());
            assert!(
                matches!(
                    verify_peer_identity(&p, &sample_policy()),
                    Err(PeerAuthError::UntrustedInterpreter(_))
                ),
                "expected python rejection for {}",
                exe.display()
            );
        }
    }

    #[test]
    fn verify_peer_blocks_unauthorized_and_prefix_collision_paths() {
        #[cfg(windows)]
        let bad_paths = [
            r"C:\Temp\relay-box-desktop.exe",
            r"C:\Program Files\RelayBox-evil\relay-box-desktop.exe",
            r"C:\Program Files\RelayBox\..\evil\relay-box-desktop.exe",
            r"relative\relay-box-desktop.exe",
        ];
        #[cfg(not(windows))]
        let bad_paths = [
            "/tmp/relay-box-desktop",
            "/Applications/RelayBox.app-evil/relay-box-desktop",
            "/Applications/RelayBox.app/../evil/relay-box-desktop",
            "relative/relay-box-desktop",
        ];
        for bad in bad_paths {
            let mut p = sample_peer();
            p.exe_path = Some(PathBuf::from(bad));
            assert!(
                matches!(
                    verify_peer_identity(&p, &sample_policy()),
                    Err(PeerAuthError::UnauthorizedExePath(_))
                ),
                "expected rejection for path {bad}"
            );
        }
    }

    #[test]
    fn verify_peer_allows_missing_exe_only_in_dev_fallback() {
        let mut p = sample_peer();
        p.exe_path = None;
        assert_eq!(
            verify_peer_identity(&p, &sample_policy()),
            Err(PeerAuthError::MissingExePath)
        );

        let mut dev = sample_policy();
        dev.allow_dev_fallback = true;
        assert_eq!(verify_peer_identity(&p, &dev), Ok(()));
    }

    #[test]
    fn parse_tracer_pid_handles_linux_status() {
        let status = "Name:\trelay-box\nState:\tS (sleeping)\nTracerPid:\t0\nUid:\t1000\n";
        assert_eq!(parse_tracer_pid(status), Some(0));

        let traced = "Name:\trelay-box\nTracerPid:\t12345\n";
        assert_eq!(parse_tracer_pid(traced), Some(12345));

        assert_eq!(parse_tracer_pid("Name:\trelay-box\n"), None);
    }

    #[test]
    fn build_pipe_sddl_omits_wd_au_and_rejects_injection() {
        let base = build_pipe_sddl(None).expect("base sddl");
        assert_eq!(base, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        assert!(!base.contains("WD"));
        assert!(!base.contains("AU"));

        let sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let with_user = build_pipe_sddl(Some(sid)).expect("user sddl");
        assert_eq!(
            with_user,
            format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})")
        );
        assert!(!with_user.contains("WD"));
        assert!(!with_user.contains("AU"));

        for bad in [
            "",
            "WD",
            "AU",
            "S-1-5-21-123)(A;;GA;;;WD",
            "S-2-5-21-123",
            "S-1-",
            "S-1-5--21",
            "S-1-5-21-",
            "S-1-5-21-abc",
            &format!("S-1-5-{}", "1".repeat(130)),
        ] {
            assert!(
                matches!(
                    build_pipe_sddl(Some(bad)),
                    Err(PeerAuthError::InvalidSid(_))
                ),
                "expected SDDL rejection for SID {bad:?}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn extract_unix_peer_works_on_macos_socketpair() {
        let (a, _b) = tokio::net::UnixStream::pair().expect("socketpair");
        let peer = extract_unix_peer(&a).expect("extract peer");
        assert_eq!(peer.pid, std::process::id());
        assert!(peer.uid.is_some());
        assert!(peer.exe_path.is_some());
    }
}
