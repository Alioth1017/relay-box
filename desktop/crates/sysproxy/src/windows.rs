//! Windows system proxy backend using WinINET registry keys and
//! `InternetSetOptionW` notifications.

use crate::{ProxyBackend, ProxySnapshot, SysProxyError, SystemProxyConfig};

/// Format the WinINET `ProxyServer` registry value for HTTP, HTTPS, and SOCKS.
pub fn format_windows_proxy_server(host: &str, http_port: u16, socks_port: u16) -> String {
    format!("http={host}:{http_port};https={host}:{http_port};socks={host}:{socks_port}")
}

/// Format the WinINET `ProxyOverride` registry value from bypass entries.
///
/// Always appends `<local>` when not already present (case-insensitive).
pub fn format_windows_proxy_override(bypass: &[String]) -> String {
    let mut entries: Vec<String> = Vec::new();
    for raw in bypass {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        match s {
            "10.0.0.0/8" => entries.push("10.*".to_string()),
            "127.0.0.0/8" => entries.push("127.*".to_string()),
            "169.254.0.0/16" => entries.push("169.254.*".to_string()),
            "192.168.0.0/16" => entries.push("192.168.*".to_string()),
            "172.16.0.0/12" => {
                for octet in 16..=31 {
                    entries.push(format!("172.{octet}.*"));
                }
            }
            _ => entries.push(s.to_string()),
        }
    }
    if !entries.iter().any(|e| e.eq_ignore_ascii_case("<local>")) {
        entries.push("<local>".to_string());
    }
    entries.join(";")
}

/// Windows WinINET registry-backed [`ProxyBackend`].
#[derive(Debug, Default)]
pub struct WindowsBackend;

#[cfg(target_os = "windows")]
mod imp {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
    };

    use super::{format_windows_proxy_override, format_windows_proxy_server};
    use crate::{ProxySnapshot, SysProxyError, SystemProxyConfig};

    const INTERNET_SETTINGS_KEY: &str =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    struct RegKey(HKEY);

    impl Drop for RegKey {
        fn drop(&mut self) {
            // SAFETY: self.0 is a valid key handle returned by RegOpenKeyExW.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn open_internet_settings(access: u32) -> Result<RegKey, SysProxyError> {
        let subkey = to_wide(INTERNET_SETTINGS_KEY);
        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: subkey is NUL-terminated UTF-16 and hkey is a valid out pointer.
        let status =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, access, &mut hkey) };
        if status != ERROR_SUCCESS {
            return Err(SysProxyError::Platform(format!(
                "RegOpenKeyExW failed with error {status}"
            )));
        }
        Ok(RegKey(hkey))
    }

    fn read_dword(key: &RegKey, name: &str) -> Result<u32, SysProxyError> {
        let wide_name = to_wide(name);
        let mut value: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let mut reg_type: u32 = 0;
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                wide_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                (&mut value as *mut u32).cast::<u8>(),
                &mut size,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(0);
        }
        if status != ERROR_SUCCESS {
            return Err(SysProxyError::Platform(format!(
                "RegQueryValueExW({name}) failed with error {status}"
            )));
        }
        Ok(value)
    }

    fn read_string(key: &RegKey, name: &str) -> Result<String, SysProxyError> {
        let wide_name = to_wide(name);
        let mut size: u32 = 0;
        let mut reg_type: u32 = 0;
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                wide_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                ptr::null_mut(),
                &mut size,
            )
        };
        if status == ERROR_FILE_NOT_FOUND || size == 0 {
            return Ok(String::new());
        }
        if status != ERROR_SUCCESS {
            return Err(SysProxyError::Platform(format!(
                "RegQueryValueExW({name}) sizing failed with error {status}"
            )));
        }
        let len = (size as usize).div_ceil(2);
        let mut buf: Vec<u16> = vec![0; len];
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                wide_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut size,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(SysProxyError::Platform(format!(
                "RegQueryValueExW({name}) read failed with error {status}"
            )));
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Ok(String::from_utf16_lossy(&buf[..end]))
    }

    fn write_dword(key: &RegKey, name: &str, value: u32) -> Result<(), SysProxyError> {
        let wide_name = to_wide(name);
        let bytes = value.to_ne_bytes();
        let status = unsafe {
            RegSetValueExW(
                key.0,
                wide_name.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(SysProxyError::Platform(format!(
                "RegSetValueExW({name}) failed with error {status}"
            )));
        }
        Ok(())
    }

    fn write_string(key: &RegKey, name: &str, value: &str) -> Result<(), SysProxyError> {
        let wide_name = to_wide(name);
        let wide_val = to_wide(value);
        let byte_len = (wide_val.len() * std::mem::size_of::<u16>()) as u32;
        let status = unsafe {
            RegSetValueExW(
                key.0,
                wide_name.as_ptr(),
                0,
                REG_SZ,
                wide_val.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(SysProxyError::Platform(format!(
                "RegSetValueExW({name}) failed with error {status}"
            )));
        }
        Ok(())
    }

    fn notify_wininet() {
        unsafe {
            InternetSetOptionW(
                ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                ptr::null(),
                0,
            );
            InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null(), 0);
        }
    }

    pub(super) fn snapshot() -> Result<ProxySnapshot, SysProxyError> {
        let key = open_internet_settings(KEY_READ)?;
        let enabled = read_dword(&key, "ProxyEnable")? != 0;
        let server = read_string(&key, "ProxyServer")?;
        let override_list = read_string(&key, "ProxyOverride")?;
        Ok(ProxySnapshot::Windows {
            enabled,
            server,
            override_list,
        })
    }

    pub(super) fn apply(cfg: &SystemProxyConfig) -> Result<(), SysProxyError> {
        let key = open_internet_settings(KEY_WRITE)?;
        let server = format_windows_proxy_server(&cfg.host, cfg.http_port, cfg.socks_port);
        let override_list = format_windows_proxy_override(&cfg.bypass);
        write_string(&key, "ProxyServer", &server)?;
        write_string(&key, "ProxyOverride", &override_list)?;
        write_dword(&key, "ProxyEnable", 1)?;
        notify_wininet();
        Ok(())
    }

    pub(super) fn restore(snapshot: &ProxySnapshot) -> Result<(), SysProxyError> {
        let ProxySnapshot::Windows {
            enabled,
            server,
            override_list,
        } = snapshot
        else {
            return Ok(());
        };
        let key = open_internet_settings(KEY_WRITE)?;
        write_dword(&key, "ProxyEnable", u32::from(*enabled))?;
        write_string(&key, "ProxyServer", server)?;
        write_string(&key, "ProxyOverride", override_list)?;
        notify_wininet();
        Ok(())
    }
}

impl ProxyBackend for WindowsBackend {
    fn snapshot(&self) -> Result<ProxySnapshot, SysProxyError> {
        #[cfg(target_os = "windows")]
        {
            imp::snapshot()
        }
        #[cfg(not(target_os = "windows"))]
        {
            Err(SysProxyError::Platform(
                "Windows backend is only available on Windows".to_string(),
            ))
        }
    }

    fn apply(&self, cfg: &SystemProxyConfig) -> Result<(), SysProxyError> {
        #[cfg(target_os = "windows")]
        {
            imp::apply(cfg)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = cfg;
            Err(SysProxyError::Platform(
                "Windows backend is only available on Windows".to_string(),
            ))
        }
    }

    fn restore(&self, snapshot: &ProxySnapshot) -> Result<(), SysProxyError> {
        #[cfg(target_os = "windows")]
        {
            imp::restore(snapshot)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = snapshot;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_windows_proxy_server_string() {
        assert_eq!(
            format_windows_proxy_server("127.0.0.1", 21810, 21811),
            "http=127.0.0.1:21810;https=127.0.0.1:21810;socks=127.0.0.1:21811"
        );
    }

    #[test]
    fn formats_windows_proxy_override_appends_local_once() {
        let bypass = vec![
            "127.0.0.1".to_string(),
            " localhost ".to_string(),
            String::new(),
            "*.local".to_string(),
        ];
        assert_eq!(
            format_windows_proxy_override(&bypass),
            "127.0.0.1;localhost;*.local;<local>"
        );

        let with_local = vec!["127.0.0.1".to_string(), "<LOCAL>".to_string()];
        assert_eq!(
            format_windows_proxy_override(&with_local),
            "127.0.0.1;<LOCAL>"
        );

        assert_eq!(format_windows_proxy_override(&[]), "<local>");
    }

    #[test]
    fn expands_rfc1918_cidrs_for_wininet_proxy_override() {
        let bypass = vec![
            "10.0.0.0/8".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
        ];
        let formatted = format_windows_proxy_override(&bypass);
        assert!(formatted.contains("10.*"));
        assert!(formatted.contains("172.16.*"));
        assert!(formatted.contains("172.31.*"));
        assert!(formatted.contains("192.168.*"));
        assert!(formatted.ends_with(";<local>"));
    }
}
