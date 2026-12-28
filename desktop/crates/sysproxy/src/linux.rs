//! Linux system proxy backend using GNOME `gsettings`, with graceful fallback
//! to a no-op backend in headless environments.

use std::process::Command;

use crate::{ProxyBackend, ProxySnapshot, SysProxyError, SystemProxyConfig};

/// Return `true` when `DBUS_SESSION_BUS_ADDRESS` is present and non-empty.
pub fn has_dbus_session(dbus_env: Option<&str>) -> bool {
    dbus_env.map(|v| !v.trim().is_empty()).unwrap_or(false)
}

/// Parse a quoted string returned by `gsettings get`.
pub fn parse_gsettings_string(output: &str) -> String {
    let trimmed = output.trim();
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return inner.replace("\\'", "'").replace("\\\\", "\\");
    }
    trimmed.to_string()
}

/// Parse an unsigned 16-bit integer returned by `gsettings get`.
pub fn parse_gsettings_u16(output: &str) -> u16 {
    output.trim().parse::<u16>().unwrap_or(0)
}

/// Parse a GVariant string array (e.g. `['localhost', '127.0.0.0/8']` or `@as []`).
pub fn parse_gsettings_string_list(output: &str) -> Vec<String> {
    let trimmed = output.trim();
    let trimmed = trimmed.strip_prefix("@as ").unwrap_or(trimmed).trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    if inner.trim().is_empty() {
        return Vec::new();
    }
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quote {
            escaped = true;
            continue;
        }
        if ch == '\'' {
            in_quote = !in_quote;
            continue;
        }
        if ch == ',' && !in_quote {
            let item = current.trim();
            if !item.is_empty() {
                items.push(item.to_string());
            }
            current.clear();
            continue;
        }
        current.push(ch);
    }
    let item = current.trim();
    if !item.is_empty() {
        items.push(item.to_string());
    }
    items
}

/// Format a slice of host patterns as a GVariant string array literal.
pub fn format_gsettings_string_list(items: &[String]) -> String {
    let formatted: Vec<String> = items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            let escaped = s.replace('\\', "\\\\").replace('\'', "\\'");
            format!("'{escaped}'")
        })
        .collect();
    format!("[{}]", formatted.join(", "))
}

/// Linux `gsettings`-backed [`ProxyBackend`] with automatic no-op fallback.
#[derive(Debug, Clone)]
pub struct LinuxBackend {
    use_gsettings: bool,
}

impl LinuxBackend {
    /// Detect whether GNOME `gsettings` and a D-Bus session are available.
    pub fn detect() -> Self {
        let dbus_ok = has_dbus_session(std::env::var("DBUS_SESSION_BUS_ADDRESS").ok().as_deref());
        let gsettings_ok = dbus_ok
            && Command::new("gsettings")
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        Self {
            use_gsettings: gsettings_ok,
        }
    }

    /// Construct a headless no-op Linux backend.
    pub fn noop() -> Self {
        Self {
            use_gsettings: false,
        }
    }

    fn gsettings_get(schema: &str, key: &str) -> Result<String, SysProxyError> {
        let out = Command::new("gsettings")
            .args(["get", schema, key])
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(SysProxyError::CommandFailed(format!(
                "gsettings get {schema} {key} failed: {stderr}"
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    fn gsettings_set(schema: &str, key: &str, value: &str) -> Result<(), SysProxyError> {
        let out = Command::new("gsettings")
            .args(["set", schema, key, value])
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(SysProxyError::CommandFailed(format!(
                "gsettings set {schema} {key} failed: {stderr}"
            )));
        }
        Ok(())
    }
}

impl Default for LinuxBackend {
    fn default() -> Self {
        Self::detect()
    }
}

impl ProxyBackend for LinuxBackend {
    fn snapshot(&self) -> Result<ProxySnapshot, SysProxyError> {
        if !self.use_gsettings {
            return Ok(ProxySnapshot::Noop);
        }
        let mode = parse_gsettings_string(&Self::gsettings_get("org.gnome.system.proxy", "mode")?);
        let ignore_hosts = parse_gsettings_string_list(&Self::gsettings_get(
            "org.gnome.system.proxy",
            "ignore-hosts",
        )?);
        let http_host =
            parse_gsettings_string(&Self::gsettings_get("org.gnome.system.proxy.http", "host")?);
        let http_port =
            parse_gsettings_u16(&Self::gsettings_get("org.gnome.system.proxy.http", "port")?);
        let https_host = parse_gsettings_string(&Self::gsettings_get(
            "org.gnome.system.proxy.https",
            "host",
        )?);
        let https_port = parse_gsettings_u16(&Self::gsettings_get(
            "org.gnome.system.proxy.https",
            "port",
        )?);
        let socks_host = parse_gsettings_string(&Self::gsettings_get(
            "org.gnome.system.proxy.socks",
            "host",
        )?);
        let socks_port = parse_gsettings_u16(&Self::gsettings_get(
            "org.gnome.system.proxy.socks",
            "port",
        )?);
        Ok(ProxySnapshot::Linux {
            mode,
            http_host,
            http_port,
            https_host,
            https_port,
            socks_host,
            socks_port,
            ignore_hosts,
        })
    }

    fn apply(&self, cfg: &SystemProxyConfig) -> Result<(), SysProxyError> {
        if !self.use_gsettings {
            return Ok(());
        }
        let http_port = cfg.http_port.to_string();
        let socks_port = cfg.socks_port.to_string();
        let ignore_hosts = format_gsettings_string_list(&cfg.bypass);
        let quoted_host = format!("'{}'", cfg.host.replace('\\', "\\\\").replace('\'', "\\'"));

        Self::gsettings_set("org.gnome.system.proxy.http", "host", &quoted_host)?;
        Self::gsettings_set("org.gnome.system.proxy.http", "port", &http_port)?;
        Self::gsettings_set("org.gnome.system.proxy.https", "host", &quoted_host)?;
        Self::gsettings_set("org.gnome.system.proxy.https", "port", &http_port)?;
        Self::gsettings_set("org.gnome.system.proxy.socks", "host", &quoted_host)?;
        Self::gsettings_set("org.gnome.system.proxy.socks", "port", &socks_port)?;
        Self::gsettings_set("org.gnome.system.proxy", "ignore-hosts", &ignore_hosts)?;
        Self::gsettings_set("org.gnome.system.proxy", "mode", "'manual'")?;
        Ok(())
    }

    fn restore(&self, snapshot: &ProxySnapshot) -> Result<(), SysProxyError> {
        if !self.use_gsettings {
            return Ok(());
        }
        let ProxySnapshot::Linux {
            mode,
            http_host,
            http_port,
            https_host,
            https_port,
            socks_host,
            socks_port,
            ignore_hosts,
        } = snapshot
        else {
            return Ok(());
        };
        let quote = |s: &str| format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"));

        Self::gsettings_set("org.gnome.system.proxy.http", "host", &quote(http_host))?;
        Self::gsettings_set(
            "org.gnome.system.proxy.http",
            "port",
            &http_port.to_string(),
        )?;
        Self::gsettings_set("org.gnome.system.proxy.https", "host", &quote(https_host))?;
        Self::gsettings_set(
            "org.gnome.system.proxy.https",
            "port",
            &https_port.to_string(),
        )?;
        Self::gsettings_set("org.gnome.system.proxy.socks", "host", &quote(socks_host))?;
        Self::gsettings_set(
            "org.gnome.system.proxy.socks",
            "port",
            &socks_port.to_string(),
        )?;
        Self::gsettings_set(
            "org.gnome.system.proxy",
            "ignore-hosts",
            &format_gsettings_string_list(ignore_hosts),
        )?;
        Self::gsettings_set("org.gnome.system.proxy", "mode", &quote(mode))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_dbus_session_presence() {
        assert!(!has_dbus_session(None));
        assert!(!has_dbus_session(Some("")));
        assert!(!has_dbus_session(Some("   ")));
        assert!(has_dbus_session(Some("unix:path=/run/user/1000/bus")));
    }

    #[test]
    fn parses_gsettings_primitives() {
        assert_eq!(parse_gsettings_string("'manual'\n"), "manual");
        assert_eq!(parse_gsettings_string("''"), "");
        assert_eq!(parse_gsettings_string("none"), "none");
        assert_eq!(parse_gsettings_u16("21810\n"), 21810);
        assert_eq!(parse_gsettings_u16("not-a-port"), 0);
    }

    #[test]
    fn roundtrips_gsettings_string_list() {
        assert!(parse_gsettings_string_list("@as []\n").is_empty());
        assert!(parse_gsettings_string_list("[]").is_empty());

        let parsed = parse_gsettings_string_list("['localhost', '127.0.0.0/8', '*.local']\n");
        assert_eq!(parsed, vec!["localhost", "127.0.0.0/8", "*.local"]);

        let formatted = format_gsettings_string_list(&parsed);
        assert_eq!(formatted, "['localhost', '127.0.0.0/8', '*.local']");
        assert_eq!(parse_gsettings_string_list(&formatted), parsed);

        let with_quote = vec!["foo'bar".to_string(), "a\\b".to_string()];
        let fmt_escaped = format_gsettings_string_list(&with_quote);
        assert_eq!(parse_gsettings_string_list(&fmt_escaped), with_quote);
    }

    #[test]
    fn noop_linux_backend_succeeds() {
        let backend = LinuxBackend::noop();
        assert_eq!(backend.snapshot().expect("snapshot"), ProxySnapshot::Noop);
        assert!(backend
            .apply(&SystemProxyConfig {
                enable: true,
                host: "127.0.0.1".to_string(),
                http_port: 21810,
                socks_port: 21810,
                bypass: vec![],
            })
            .is_ok());
        assert!(backend.restore(&ProxySnapshot::Noop).is_ok());
    }
}
