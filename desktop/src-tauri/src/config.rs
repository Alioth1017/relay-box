use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use directories::ProjectDirs;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

const APP_QUALIFIER: &str = "io.github.alioth1017";
const APP_ORG: &str = "relay-box";
const APP_NAME: &str = "relay-box";
const NODES_FILENAME: &str = "desktop_nodes.json";
const PROXY_BACKUP_FILENAME: &str = "proxy_backup.json";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to resolve application data directory")]
    NoDataDir,
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("invalid SPKI SHA-256 pin: {0}")]
    InvalidPin(String),
    #[error("invalid node name: {0}")]
    InvalidName(String),
    #[error("refusing to follow symlink at {0}")]
    Symlink(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Constant-time byte slice equality check (does not short-circuit on mismatch).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(ba ^ bb);
    }
    diff == 0
}

/// Generate a cryptographically random 32-byte token encoded as 64 lowercase hex chars.
pub fn random_hex_token_32() -> String {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Resolved filesystem paths for desktop client state and runtime artifacts.
#[derive(Debug, Clone)]
pub struct DesktopPaths {
    pub root_dir: PathBuf,
    pub data_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub nodes_file: PathBuf,
    pub proxy_backup_path: PathBuf,
}

impl DesktopPaths {
    pub fn resolve() -> Result<Self, ConfigError> {
        let root_dir = if let Some(override_dir) = std::env::var_os("RELAY_DESKTOP_DATA_DIR") {
            let trimmed = PathBuf::from(override_dir);
            if trimmed.as_os_str().is_empty() {
                default_project_dir()?
            } else {
                trimmed
            }
        } else {
            default_project_dir()?
        };
        Ok(Self::from_root(root_dir))
    }

    pub fn from_root(root_dir: PathBuf) -> Self {
        let data_dir = root_dir.join("data");
        let runtime_dir = root_dir.join("run");
        let nodes_file = root_dir.join(NODES_FILENAME);
        let proxy_backup_path = runtime_dir.join(PROXY_BACKUP_FILENAME);
        Self {
            root_dir,
            data_dir,
            runtime_dir,
            nodes_file,
            proxy_backup_path,
        }
    }

    pub fn ensure_dirs(&self) -> Result<(), ConfigError> {
        fs::create_dir_all(&self.root_dir)?;
        fs::create_dir_all(&self.data_dir)?;
        fs::create_dir_all(&self.runtime_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.root_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&self.data_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&self.runtime_dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }
}

fn default_project_dir() -> Result<PathBuf, ConfigError> {
    ProjectDirs::from(APP_QUALIFIER, APP_ORG, APP_NAME)
        .map(|p| p.data_local_dir().to_path_buf())
        .ok_or(ConfigError::NoDataDir)
}

/// Persisted remote node entry. Never stores passwords or TOTP secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteNodeConfig {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub pinned_spki_sha256: Option<String>,
    /// Non-secret metadata indicating whether a credential was saved in the OS keychain.
    #[serde(default)]
    pub has_saved_credential: bool,
}

fn default_theme() -> String {
    "auto".to_string()
}

fn default_lang() -> String {
    "en".to_string()
}

fn default_true() -> bool {
    true
}

fn default_routing_mode() -> String {
    "rule".to_string()
}

fn default_active_region() -> String {
    "auto".to_string()
}

/// Persisted desktop UI preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopPrefs {
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_lang")]
    pub lang: String,
    #[serde(default = "default_true")]
    pub auto_connect: bool,
    #[serde(default)]
    pub start_minimized: bool,
    #[serde(default = "default_routing_mode")]
    pub last_routing_mode: String,
    #[serde(default = "default_active_region")]
    pub last_active_region: String,
    #[serde(default)]
    pub restore_sysproxy: bool,
}

impl Default for DesktopPrefs {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            lang: default_lang(),
            auto_connect: true,
            start_minimized: false,
            last_routing_mode: default_routing_mode(),
            last_active_region: default_active_region(),
            restore_sysproxy: false,
        }
    }
}

/// On-disk JSON config persisted to `desktop_nodes.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopConfig {
    #[serde(default)]
    pub nodes: Vec<RemoteNodeConfig>,
    #[serde(default)]
    pub prefs: DesktopPrefs,
}

pub fn normalize_theme(raw: &str) -> String {
    match raw.trim() {
        "light" => "light".to_string(),
        "dark" => "dark".to_string(),
        _ => "auto".to_string(),
    }
}

pub fn normalize_lang(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.to_ascii_lowercase().starts_with("zh") {
        "zh-CN".to_string()
    } else {
        "en".to_string()
    }
}

pub fn normalize_routing_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "global" => "global".to_string(),
        "direct" => "direct".to_string(),
        _ => "rule".to_string(),
    }
}

pub fn normalize_region_pref(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) || trimmed.chars().count() > 48 {
        "auto".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn validate_node_name(raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidName("name must not be empty".into()));
    }
    if trimmed.chars().count() > 80 {
        return Err(ConfigError::InvalidName(
            "name must be 80 characters or fewer".into(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ConfigError::InvalidName(
            "name must not contain control characters".into(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_spki_pin(raw: &str) -> Result<String, ConfigError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ConfigError::InvalidPin(
            "must be exactly 64 hexadecimal characters".into(),
        ));
    }
    Ok(normalized)
}

pub fn is_loopback_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if clean == "localhost" {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Validate a remote relay-box node URL.
///
/// Permits `https://` for any valid host and `http://` strictly for loopback
/// hosts (local dev/testing). Rejects userinfo credentials, control characters,
/// queries, and fragments.
pub fn validate_remote_url(raw: &str) -> Result<Url, ConfigError> {
    if raw.chars().any(char::is_control) {
        return Err(ConfigError::InvalidUrl(
            "URL must not contain control characters".into(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidUrl("URL must not be empty".into()));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(ConfigError::InvalidUrl(
            "URL must not contain whitespace".into(),
        ));
    }
    let url = Url::parse(trimmed).map_err(|e| ConfigError::InvalidUrl(e.to_string()))?;
    let scheme = url.scheme();
    let host = url
        .host_str()
        .ok_or_else(|| ConfigError::InvalidUrl("missing host".into()))?;
    match scheme {
        "https" => {}
        "http" => {
            if !is_loopback_host(host) {
                return Err(ConfigError::InvalidUrl(
                    "http:// is only allowed for loopback hosts; use https://".into(),
                ));
            }
        }
        other => {
            return Err(ConfigError::InvalidUrl(format!(
                "unsupported scheme '{other}'; use https://"
            )));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::InvalidUrl(
            "URL must not contain embedded credentials".into(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ConfigError::InvalidUrl(
            "remote node URL must not contain query or fragment".into(),
        ));
    }
    Ok(url)
}

/// Normalize a validated remote node URL string (trimming a trailing slash).
pub fn normalize_remote_url(raw: &str) -> Result<String, ConfigError> {
    let url = validate_remote_url(raw)?;
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// Validate a subscription URL for local quick connect.
pub fn validate_sub_url(raw: &str) -> Result<String, ConfigError> {
    if raw.chars().any(char::is_control) {
        return Err(ConfigError::InvalidUrl(
            "subscription URL must not contain control characters".into(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidUrl(
            "subscription URL must not be empty".into(),
        ));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(ConfigError::InvalidUrl(
            "subscription URL must not contain whitespace".into(),
        ));
    }
    let url = Url::parse(trimmed).map_err(|e| ConfigError::InvalidUrl(e.to_string()))?;
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(ConfigError::InvalidUrl(format!(
                "unsupported subscription scheme '{other}'; use http:// or https://"
            )));
        }
    }
    if url.host_str().is_none() {
        return Err(ConfigError::InvalidUrl("missing host".into()));
    }
    Ok(url.to_string())
}

fn reject_symlink(path: &Path) -> Result<(), ConfigError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(ConfigError::Symlink(path.display().to_string()))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ConfigError::Io(err)),
    }
}

/// Atomically write bytes to `path` with `0600` permissions on Unix and no symlink traversal.
pub fn atomic_write_private(path: &Path, payload: &[u8]) -> Result<(), ConfigError> {
    reject_symlink(path)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("desktop.json");
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts.open(&tmp_path)?;
    let write_res = (|| -> Result<(), io::Error> {
        file.write_all(payload)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::Io(err));
    }
    drop(file);

    reject_symlink(path)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::Io(err));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn load_config(path: &Path) -> Result<DesktopConfig, ConfigError> {
    reject_symlink(path)?;
    match fs::read(path) {
        Ok(bytes) => {
            let mut cfg: DesktopConfig = serde_json::from_slice(&bytes)?;
            cfg.prefs.theme = normalize_theme(&cfg.prefs.theme);
            cfg.prefs.lang = normalize_lang(&cfg.prefs.lang);
            cfg.prefs.last_routing_mode = normalize_routing_mode(&cfg.prefs.last_routing_mode);
            cfg.prefs.last_active_region = normalize_region_pref(&cfg.prefs.last_active_region);
            Ok(cfg)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(DesktopConfig::default()),
        Err(err) => Err(ConfigError::Io(err)),
    }
}

pub fn save_config(path: &Path, cfg: &DesktopConfig) -> Result<(), ConfigError> {
    let mut bytes = serde_json::to_vec_pretty(cfg)?;
    bytes.push(b'\n');
    atomic_write_private(path, &bytes)
}

/// Redact tokens, session cookies, credentials, and subscription paths from log lines.
pub fn redact_line(input: &str) -> String {
    let mut out = input.to_string();
    out = redact_after_prefix(&out, "Bearer ", |c| !c.is_whitespace() && c != '"');
    out = redact_after_prefix(&out, "relay_session=", |c| {
        c != ';' && !c.is_whitespace() && c != '"'
    });
    out = redact_after_prefix(&out, "/sub/", |c| {
        c != '/' && c != '?' && c != '#' && !c.is_whitespace() && c != '"'
    });
    for key in [
        "token=",
        "secret=",
        "password=",
        "access_token=",
        "api_key=",
        "key=",
    ] {
        out = redact_query_param(&out, key);
    }
    out = redact_url_userinfo(&out);
    out
}

fn redact_after_prefix<F>(input: &str, prefix: &str, is_val: F) -> String
where
    F: Fn(char) -> bool,
{
    let lower_in = input.to_ascii_lowercase();
    let lower_prefix = prefix.to_ascii_lowercase();
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower_in[cursor..].find(&lower_prefix) {
        let start = cursor + rel;
        let val_start = start + prefix.len();
        result.push_str(&input[cursor..val_start]);
        let mut end = val_start;
        for ch in input[val_start..].chars() {
            if is_val(ch) {
                end += ch.len_utf8();
            } else {
                break;
            }
        }
        if end > val_start {
            result.push_str("[REDACTED]");
        }
        cursor = end;
    }
    result.push_str(&input[cursor..]);
    result
}

fn redact_query_param(input: &str, key_eq: &str) -> String {
    let lower_in = input.to_ascii_lowercase();
    let lower_key = key_eq.to_ascii_lowercase();
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower_in[cursor..].find(&lower_key) {
        let start = cursor + rel;
        let prev = input[..start].chars().next_back();
        if !matches!(prev, Some('?') | Some('&')) {
            result.push_str(&input[cursor..start + key_eq.len()]);
            cursor = start + key_eq.len();
            continue;
        }
        let val_start = start + key_eq.len();
        result.push_str(&input[cursor..val_start]);
        let mut end = val_start;
        for ch in input[val_start..].chars() {
            if ch != '&' && ch != '#' && !ch.is_whitespace() && ch != '"' && ch != '\'' {
                end += ch.len_utf8();
            } else {
                break;
            }
        }
        if end > val_start {
            result.push_str("[REDACTED]");
        }
        cursor = end;
    }
    result.push_str(&input[cursor..]);
    result
}

fn redact_url_userinfo(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = input[cursor..].find("://") {
        let scheme_end = cursor + rel + 3;
        result.push_str(&input[cursor..scheme_end]);
        let rest = &input[scheme_end..];
        let seg_end = rest
            .find(|c: char| c.is_whitespace() || c == '/' || c == '?' || c == '#' || c == '"')
            .unwrap_or(rest.len());
        let authority = &rest[..seg_end];
        if let Some(at_pos) = authority.rfind('@') {
            if authority[..at_pos].contains(':') {
                result.push_str("[REDACTED]@");
                result.push_str(&authority[at_pos + 1..]);
                cursor = scheme_end + seg_end;
                continue;
            }
        }
        result.push_str(authority);
        cursor = scheme_end + seg_end;
    }
    result.push_str(&input[cursor..]);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_and_unix_permissions() {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "relay-box-desktop-cfg-test-{}-{seq}",
            std::process::id()
        ));
        let paths = DesktopPaths::from_root(dir.clone());
        paths.ensure_dirs().expect("ensure dirs");

        let cfg = DesktopConfig {
            nodes: vec![RemoteNodeConfig {
                id: "node-1".to_string(),
                name: "Tokyo VPS".to_string(),
                url: "https://tokyo.example.com:20890".to_string(),
                pinned_spki_sha256: Some("a".repeat(64)),
                has_saved_credential: false,
            }],
            prefs: DesktopPrefs {
                theme: "dark".to_string(),
                lang: "zh-CN".to_string(),
                ..DesktopPrefs::default()
            },
        };
        save_config(&paths.nodes_file, &cfg).expect("save config");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&paths.nodes_file)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let raw = fs::read_to_string(&paths.nodes_file).expect("read raw");
        assert!(!raw.contains("password"));
        assert!(!raw.contains("totp"));

        let loaded = load_config(&paths.nodes_file).expect("load config");
        assert_eq!(loaded, cfg);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_prefs_deserializes_legacy_json_with_defaults() {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "relay-box-desktop-legacy-cfg-{}-{seq}",
            std::process::id()
        ));
        let paths = DesktopPaths::from_root(dir.clone());
        paths.ensure_dirs().expect("ensure dirs");
        fs::write(
            &paths.nodes_file,
            r#"{"nodes":[],"prefs":{"theme":"dark","lang":"zh-CN"}}"#,
        )
        .expect("write legacy config");

        let loaded = load_config(&paths.nodes_file).expect("load legacy config");
        assert_eq!(loaded.prefs.theme, "dark");
        assert_eq!(loaded.prefs.lang, "zh-CN");
        assert!(loaded.prefs.auto_connect);
        assert!(!loaded.prefs.start_minimized);
        assert_eq!(loaded.prefs.last_routing_mode, "rule");
        assert_eq!(loaded.prefs.last_active_region, "auto");
        assert!(!loaded.prefs.restore_sysproxy);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_remote_url_enforces_scheme_and_rejects_userinfo() {
        assert!(validate_remote_url("https://node.example.com:20890").is_ok());
        assert!(validate_remote_url("http://127.0.0.1:20890").is_ok());
        assert!(validate_remote_url("http://[::1]:20890").is_ok());
        assert!(validate_remote_url("http://localhost:20890").is_ok());

        for bad in [
            "",
            "http://example.com:20890",
            "ftp://example.com",
            "https://user:pass@example.com:20890",
            "https://user@example.com:20890",
            "https://example.com:20890?token=abc",
            "https://example.com:20890#frag",
            "https://example.com\n:20890",
            "javascript:alert(1)",
        ] {
            assert!(
                validate_remote_url(bad).is_err(),
                "expected error for URL: {bad:?}"
            );
        }
    }

    #[test]
    fn constant_time_eq_and_spki_validation() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abc", b"abcd"));

        assert_eq!(
            validate_spki_pin(&"AB".repeat(32)).expect("valid pin"),
            "ab".repeat(32)
        );
        assert!(validate_spki_pin("abcd").is_err());
        assert!(validate_spki_pin(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn redact_line_masks_secrets() {
        let line = "Authorization: Bearer supersecret relay_session=xyz123 GET /sub/tok99?token=abc&foo=1 https://u:p@host/";
        let clean = redact_line(line);
        assert!(!clean.contains("supersecret"));
        assert!(!clean.contains("xyz123"));
        assert!(!clean.contains("tok99"));
        assert!(!clean.contains("token=abc"));
        assert!(!clean.contains("u:p@"));
    }
}
