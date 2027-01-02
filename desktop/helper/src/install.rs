//! Service manifest generators and default OS installation paths for the
//! privileged `relay-box-helper` daemon.

use std::path::{Path, PathBuf};

/// Resolved default OS-level installation paths for the helper daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPaths {
    pub helper_bin: PathBuf,
    pub sing_box_bin: PathBuf,
    pub runtime_dir: PathBuf,
    pub socket_path: PathBuf,
}

/// Default OS-native IPC endpoint path for the privileged helper.
pub fn default_socket_path() -> &'static str {
    if cfg!(target_os = "macos") {
        "/var/run/relay-box/helper.sock"
    } else if cfg!(target_os = "windows") {
        r"\\.\pipe\relay-box-helper-v1"
    } else {
        "/run/relay-box/helper.sock"
    }
}

/// Default root/admin-only installation paths for the current OS.
pub fn default_install_paths() -> InstallPaths {
    if cfg!(target_os = "macos") {
        InstallPaths {
            helper_bin: PathBuf::from("/Library/Application Support/RelayBox/bin/relay-box-helper"),
            sing_box_bin: PathBuf::from("/Library/Application Support/RelayBox/bin/sing-box"),
            runtime_dir: PathBuf::from("/var/run/relay-box"),
            socket_path: PathBuf::from("/var/run/relay-box/helper.sock"),
        }
    } else if cfg!(target_os = "windows") {
        let program_files = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let program_data = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        InstallPaths {
            helper_bin: program_files
                .join("relay-box")
                .join("bin")
                .join("relay-box-helper.exe"),
            sing_box_bin: program_files
                .join("relay-box")
                .join("bin")
                .join("sing-box.exe"),
            runtime_dir: program_data.join("relay-box"),
            socket_path: PathBuf::from(r"\\.\pipe\relay-box-helper-v1"),
        }
    } else {
        InstallPaths {
            helper_bin: PathBuf::from("/usr/local/lib/relay-box/relay-box-helper"),
            sing_box_bin: PathBuf::from("/usr/local/lib/relay-box/sing-box"),
            runtime_dir: PathBuf::from("/run/relay-box"),
            socket_path: PathBuf::from("/run/relay-box/helper.sock"),
        }
    }
}

/// Escape XML special characters for safe launchd plist rendering.
pub fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render a hardened macOS `launchd` daemon property list.
pub fn render_macos_launchd_plist(helper_bin: &Path, socket_path: &Path) -> String {
    let bin = xml_escape(&helper_bin.to_string_lossy());
    let sock = xml_escape(&socket_path.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.github.alioth1017.relay-box-helper</string>
  <key>GroupName</key>
  <string>staff</string>
  <key>ProgramArguments</key>
  <array>
    <string>{bin}</string>
    <string>--run-daemon</string>
    <string>--socket</string>
    <string>{sock}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>/var/log/relay-box-helper.log</string>
  <key>StandardErrorPath</key>
  <string>/var/log/relay-box-helper.log</string>
  <key>ThrottleInterval</key>
  <integer>5</integer>
</dict>
</plist>
"#
    )
}

/// Render a hardened Linux systemd `.service` unit for `relay-box-helper`.
///
/// Runs as root (matching macOS launchd and Windows Service) so `/proc/<pid>/exe` remains readable
/// despite `PR_SET_DUMPABLE=0` and `resolvectl` DNS restore works without Polkit denials.
pub fn render_linux_systemd_service(
    helper_bin: &Path,
    sing_box_bin: &Path,
    allow_uid: Option<u32>,
    allow_appimage: bool,
) -> String {
    let bin = sanitize_systemd_arg(&helper_bin.to_string_lossy());
    let sb = sanitize_systemd_arg(&sing_box_bin.to_string_lossy());
    let mut exec_args = format!("{bin} --run-daemon --sing-box {sb}");
    if let Some(uid) = allow_uid {
        exec_args.push_str(&format!(" --allow-uid {uid}"));
    }
    if allow_appimage {
        exec_args.push_str(" --allow-appimage");
    }
    format!(
        r#"[Unit]
Description=relay-box Privileged TUN Helper
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={exec_args}
Restart=on-failure
RestartSec=3
RuntimeDirectory=relay-box
RuntimeDirectoryMode=0755
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=no
ReadWritePaths=/run/relay-box
UMask=0007

[Install]
WantedBy=multi-user.target
"#
    )
}

/// Render a Linux systemd `.socket` unit for `relay-box-helper`.
pub fn render_linux_systemd_socket(socket_path: &Path) -> String {
    let sock = socket_path.to_string_lossy().replace(['\r', '\n'], "");
    format!(
        r#"[Unit]
Description=relay-box Privileged TUN Helper Socket

[Socket]
ListenStream={sock}
RuntimeDirectory=relay-box
RuntimeDirectoryMode=0750
SocketMode=0660
SocketGroup=relay-box
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
"#
    )
}

fn sanitize_systemd_arg(raw: &str) -> String {
    let cleaned = raw.replace(['\r', '\n'], "");
    if cleaned.contains(' ') || cleaned.contains('"') || cleaned.contains('\\') {
        let escaped = cleaned.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_plist_escapes_xml_special_characters() {
        let plist = render_macos_launchd_plist(
            Path::new("/Library/App & <Support>/bin/relay-box-helper"),
            Path::new("/var/run/relay-box/helper\"'&.sock"),
        );
        assert!(plist.contains("io.github.alioth1017.relay-box-helper"));
        assert!(plist.contains("&amp; &lt;Support&gt;"));
        assert!(plist.contains("helper&quot;&apos;&amp;.sock"));
        assert!(!plist.contains("App & <Support>"));
        assert!(plist.contains("<string>--run-daemon</string>"));
    }

    #[test]
    fn macos_plist_sets_staff_group_name() {
        let plist = render_macos_launchd_plist(
            Path::new("/Library/Application Support/RelayBox/bin/relay-box-helper"),
            Path::new("/var/run/relay-box/helper.sock"),
        );
        assert!(plist.contains("<key>GroupName</key>"));
        assert!(plist.contains("<string>staff</string>"));
    }

    #[test]
    fn linux_systemd_service_includes_hardening_directives() {
        let svc = render_linux_systemd_service(
            Path::new("/usr/local/lib/relay-box/relay-box-helper"),
            Path::new("/usr/local/lib/relay-box/sing-box"),
            Some(1000),
            true,
        );
        for required in [
            "RuntimeDirectory=relay-box",
            "RuntimeDirectoryMode=0755",
            "--allow-uid 1000",
            "--allow-appimage",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "ReadWritePaths=/run/relay-box",
        ] {
            assert!(svc.contains(required), "missing directive: {required}");
        }
    }

    #[test]
    fn linux_systemd_socket_includes_permissions_and_group() {
        let sock = render_linux_systemd_socket(Path::new("/run/relay-box/helper.sock"));
        for required in [
            "ListenStream=/run/relay-box/helper.sock",
            "RuntimeDirectory=relay-box",
            "RuntimeDirectoryMode=0750",
            "SocketMode=0660",
            "SocketGroup=relay-box",
        ] {
            assert!(sock.contains(required), "missing directive: {required}");
        }
    }

    #[test]
    fn default_paths_are_non_empty_and_consistent() {
        let paths = default_install_paths();
        assert!(!paths.helper_bin.as_os_str().is_empty());
        assert!(!paths.sing_box_bin.as_os_str().is_empty());
        assert!(!paths.runtime_dir.as_os_str().is_empty());
        assert_eq!(paths.socket_path, PathBuf::from(default_socket_path()));
    }
}
