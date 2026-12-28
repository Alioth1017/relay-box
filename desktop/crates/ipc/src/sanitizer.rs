//! Strict AST allowlist sanitizer for `sing-box` TUN configurations passed to
//! the privileged helper daemon.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use thiserror::Error;
use url::Url;

use crate::MAX_TUN_CONFIG_BYTES;

/// Maximum permitted JSON nesting depth.
pub const MAX_JSON_DEPTH: usize = 24;

/// Maximum permitted length for Shadowsocks `plugin_opts`.
pub const MAX_OBFS_PLUGIN_OPTS_LEN: usize = 256;

/// Minimum permitted port for local inbound listeners and `clash_api`.
pub const MIN_SAFE_PORT: u16 = 1024;

/// Minimum permitted length for `experimental.clash_api.secret`.
pub const MIN_CLASH_SECRET_LEN: usize = 32;

const ALLOWED_TOP_LEVEL_KEYS: &[&str] = &[
    "log",
    "dns",
    "inbounds",
    "outbounds",
    "endpoints",
    "route",
    "experimental",
];

const FORBIDDEN_KEY_SUFFIXES: &[&str] = &["_path", "_file", "_dir", "_directory"];

const FORBIDDEN_KEYS_EXACT: &[&str] = &[
    "executable",
    "executable_path",
    "external_ui",
    "external_ui_download_url",
    "external_ui_download_detour",
    "netns",
    "bind_interface",
    "protect_path",
    "routing_mark",
    "inet4_bind_address",
    "inet6_bind_address",
    "bind_address_no_port",
    "reuse_addr",
];

const ALLOWED_LOG_KEYS: &[&str] = &["level", "timestamp", "disabled"];

const ALLOWED_OUTBOUND_TYPES: &[&str] = &[
    "direct",
    "block",
    "selector",
    "urltest",
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria2",
    "tuic",
    "anytls",
    "socks",
    "http",
];

const ALLOWED_SS_PLUGINS: &[&str] = &["obfs-local", "obfs"];

const ALLOWED_TUN_STACKS: &[&str] = &["system", "gvisor", "mixed"];

const ALLOWED_INBOUND_TYPES: &[&str] = &["tun", "mixed", "socks", "http"];

const ALLOWED_EXPERIMENTAL_KEYS: &[&str] = &["clash_api", "cache_file"];

/// Target operating system used for platform-specific TUN validation rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetPlatform {
    MacOs,
    Windows,
    Linux,
}

/// Sanitization policy parameters supplied by the privileged helper itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizeOptions {
    pub helper_cache_db_path: String,
    pub platform: TargetPlatform,
    pub require_tun_inbound: bool,
}

/// Security or structural violation reported by [`sanitize_tun_config`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SanitizeError {
    #[error("configuration payload length {len} exceeds limit {max} bytes")]
    PayloadTooLarge { len: usize, max: usize },
    #[error("configuration is not valid UTF-8: {0}")]
    InvalidUtf8(String),
    #[error("invalid JSON configuration: {0}")]
    InvalidJson(String),
    #[error("JSON nesting depth exceeds maximum {MAX_JSON_DEPTH}")]
    NestingTooDeep,
    #[error("duplicate or case-colliding JSON key '{key}' at {path}")]
    DuplicateKey { path: String, key: String },
    #[error("invalid helper_cache_db_path: {0}")]
    InvalidCacheDbPath(String),
    #[error("configuration root must be a JSON object")]
    RootNotObject,
    #[error("forbidden top-level key '{0}'")]
    ForbiddenTopLevelKey(String),
    #[error("forbidden key '{key}' at {path}")]
    ForbiddenKey { path: String, key: String },
    #[error("invalid field '{path}': {reason}")]
    InvalidField { path: String, reason: String },
    #[error("forbidden outbound type '{0}'")]
    ForbiddenOutboundType(String),
    #[error("forbidden endpoint type '{0}'")]
    ForbiddenEndpointType(String),
    #[error("forbidden inbound type '{0}'")]
    ForbiddenInboundType(String),
    #[error("missing required 'tun' inbound")]
    MissingTunInbound,
    #[error("invalid remote rule_set URL at {path}: {reason}")]
    InvalidRuleSetUrl { path: String, reason: String },
}

/// Strictly parse JSON while enforcing `MAX_JSON_DEPTH` and rejecting exact or
/// case-colliding duplicate keys within the same object.
struct StrictJsonSeed {
    depth: usize,
    path: String,
}

impl<'de> DeserializeSeed<'de> for StrictJsonSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictJsonVisitor {
            depth: self.depth,
            path: self.path,
        })
    }
}

struct StrictJsonVisitor {
    depth: usize,
    path: String,
}

impl StrictJsonVisitor {
    fn enter_container<E: de::Error>(&self) -> Result<usize, E> {
        let next = self.depth + 1;
        if next > MAX_JSON_DEPTH {
            return Err(E::custom(format!("NESTING_TOO_DEEP:{MAX_JSON_DEPTH}")));
        }
        Ok(next)
    }
}

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value within depth limit")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite floating-point number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let next_depth = self.enter_container()?;
        let mut items = Vec::new();
        let mut idx = 0usize;
        while let Some(val) = seq.next_element_seed(StrictJsonSeed {
            depth: next_depth,
            path: format!("{}[{idx}]", self.path),
        })? {
            items.push(val);
            idx += 1;
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let next_depth = self.enter_container()?;
        let mut obj = Map::new();
        let mut seen_lower = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !key.is_ascii() {
                return Err(de::Error::custom(format!(
                    "NON_ASCII_KEY:{}:{}",
                    self.path, key
                )));
            }
            let lower = key.to_ascii_lowercase();
            if !seen_lower.insert(lower) {
                return Err(de::Error::custom(format!(
                    "DUPLICATE_KEY:{}:{}",
                    self.path, key
                )));
            }
            let child_path = format!("{}.{key}", self.path);
            let val = map.next_value_seed(StrictJsonSeed {
                depth: next_depth,
                path: child_path,
            })?;
            obj.insert(key, val);
        }
        Ok(Value::Object(obj))
    }
}

fn parse_strict_json(text: &str) -> Result<Value, SanitizeError> {
    let mut de = serde_json::Deserializer::from_str(text);
    let seed = StrictJsonSeed {
        depth: 0,
        path: "$".to_string(),
    };
    let value = seed.deserialize(&mut de).map_err(|err| {
        let msg = err.to_string();
        if msg.contains("NESTING_TOO_DEEP:") {
            SanitizeError::NestingTooDeep
        } else if let Some(rest) = msg.split("DUPLICATE_KEY:").nth(1) {
            let mut parts = rest.splitn(2, ':');
            let path = parts.next().unwrap_or("$").to_string();
            let raw_key = parts.next().unwrap_or("").to_string();
            let key = raw_key
                .split(" at line ")
                .next()
                .unwrap_or(&raw_key)
                .to_string();
            SanitizeError::DuplicateKey { path, key }
        } else {
            SanitizeError::InvalidJson(msg)
        }
    })?;
    de.end()
        .map_err(|err| SanitizeError::InvalidJson(err.to_string()))?;
    Ok(value)
}

/// Validate and canonicalize a `sing-box` TUN JSON configuration.
pub fn sanitize_tun_config(
    raw_json: &[u8],
    opts: &SanitizeOptions,
) -> Result<Vec<u8>, SanitizeError> {
    if raw_json.len() > MAX_TUN_CONFIG_BYTES {
        return Err(SanitizeError::PayloadTooLarge {
            len: raw_json.len(),
            max: MAX_TUN_CONFIG_BYTES,
        });
    }
    if opts.helper_cache_db_path.is_empty()
        || opts.helper_cache_db_path.chars().any(char::is_control)
    {
        return Err(SanitizeError::InvalidCacheDbPath(
            "must be non-empty and contain no control characters".to_string(),
        ));
    }

    let text =
        std::str::from_utf8(raw_json).map_err(|e| SanitizeError::InvalidUtf8(e.to_string()))?;
    let parsed = parse_strict_json(text)?;
    let Value::Object(raw_root) = parsed else {
        return Err(SanitizeError::RootNotObject);
    };

    // Canonicalize top-level keys to lowercase after strict allowlist check.
    let mut root = Map::new();
    for (key, value) in raw_root {
        let lower = key.to_ascii_lowercase();
        if !ALLOWED_TOP_LEVEL_KEYS.contains(&lower.as_str()) {
            return Err(SanitizeError::ForbiddenTopLevelKey(key));
        }
        root.insert(lower, value);
    }

    // Recursive case-insensitive forbidden-key sweep across the entire AST.
    sweep_forbidden_keys(&root, "$", 0)?;

    // Section-by-section strict validation and canonicalization.
    if let Some(log_val) = root.get_mut("log") {
        sanitize_log(log_val)?;
    }
    if let Some(dns_val) = root.get("dns") {
        validate_dns(dns_val)?;
    }
    if let Some(outbounds_val) = root.get_mut("outbounds") {
        sanitize_outbounds(outbounds_val)?;
    }
    if let Some(endpoints_val) = root.get("endpoints") {
        validate_endpoints(endpoints_val)?;
    }

    let mut has_tun = false;
    if let Some(inbounds_val) = root.get("inbounds") {
        has_tun = validate_inbounds(inbounds_val, opts.platform)?;
    }
    if opts.require_tun_inbound && !has_tun {
        return Err(SanitizeError::MissingTunInbound);
    }

    if let Some(route_val) = root.get("route") {
        validate_route(route_val)?;
    }
    if let Some(exp_val) = root.get_mut("experimental") {
        sanitize_experimental(exp_val, &opts.helper_cache_db_path)?;
    }

    serde_json::to_vec(&Value::Object(root)).map_err(|e| SanitizeError::InvalidJson(e.to_string()))
}

fn sweep_forbidden_keys(
    obj: &Map<String, Value>,
    path: &str,
    depth: usize,
) -> Result<(), SanitizeError> {
    let is_experimental = depth == 1 && path == "$.experimental";
    for (key, value) in obj {
        let lower = key.to_ascii_lowercase();
        let child_path = format!("{path}.{key}");
        let is_cache_file_exception = is_experimental && lower == "cache_file" && value.is_object();

        if FORBIDDEN_KEYS_EXACT.contains(&lower.as_str()) {
            return Err(SanitizeError::ForbiddenKey {
                path: path.to_string(),
                key: key.clone(),
            });
        }
        if !is_cache_file_exception
            && FORBIDDEN_KEY_SUFFIXES
                .iter()
                .any(|suffix| lower.ends_with(suffix))
        {
            return Err(SanitizeError::ForbiddenKey {
                path: path.to_string(),
                key: key.clone(),
            });
        }

        match value {
            Value::Object(child) => sweep_forbidden_keys(child, &child_path, depth + 1)?,
            Value::Array(items) => sweep_forbidden_array(items, &child_path, depth + 1)?,
            _ => {}
        }
    }
    Ok(())
}

fn sweep_forbidden_array(items: &[Value], path: &str, depth: usize) -> Result<(), SanitizeError> {
    for (idx, item) in items.iter().enumerate() {
        let item_path = format!("{path}[{idx}]");
        match item {
            Value::Object(child) => sweep_forbidden_keys(child, &item_path, depth + 1)?,
            Value::Array(nested) => sweep_forbidden_array(nested, &item_path, depth + 1)?,
            _ => {}
        }
    }
    Ok(())
}

fn find_key_ci<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<(&'a String, &'a Value)> {
    obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(name))
}

fn remove_key_ci(obj: &mut Map<String, Value>, name: &str) {
    let to_remove: Vec<String> = obj
        .keys()
        .filter(|k| k.eq_ignore_ascii_case(name))
        .cloned()
        .collect();
    for k in to_remove {
        obj.remove(&k);
    }
}

fn sanitize_log(val: &mut Value) -> Result<(), SanitizeError> {
    let Value::Object(raw) = val else {
        return Err(SanitizeError::InvalidField {
            path: "$.log".to_string(),
            reason: "must be an object".to_string(),
        });
    };
    let mut clean = Map::new();
    for (key, value) in std::mem::take(raw) {
        let lower = key.to_ascii_lowercase();
        if lower == "output" {
            // Unconditionally strip log.output regardless of casing.
            continue;
        }
        if !ALLOWED_LOG_KEYS.contains(&lower.as_str()) {
            return Err(SanitizeError::ForbiddenKey {
                path: "$.log".to_string(),
                key,
            });
        }
        match lower.as_str() {
            "level" if !value.is_string() => {
                return Err(SanitizeError::InvalidField {
                    path: "$.log.level".to_string(),
                    reason: "must be a string".to_string(),
                });
            }
            "timestamp" | "disabled" if !value.is_boolean() => {
                return Err(SanitizeError::InvalidField {
                    path: format!("$.log.{lower}"),
                    reason: "must be a boolean".to_string(),
                });
            }
            _ => {}
        }
        clean.insert(lower, value);
    }
    *raw = clean;
    Ok(())
}

fn sanitize_outbounds(val: &mut Value) -> Result<(), SanitizeError> {
    let Value::Array(items) = val else {
        return Err(SanitizeError::InvalidField {
            path: "$.outbounds".to_string(),
            reason: "must be an array".to_string(),
        });
    };
    for (idx, item) in items.iter_mut().enumerate() {
        let path = format!("$.outbounds[{idx}]");
        let Value::Object(obj) = item else {
            return Err(SanitizeError::InvalidField {
                path,
                reason: "must be an object".to_string(),
            });
        };
        let outbound_type = find_key_ci(obj, "type")
            .and_then(|(_, v)| v.as_str())
            .ok_or_else(|| SanitizeError::InvalidField {
                path: format!("{path}.type"),
                reason: "must be a string".to_string(),
            })?
            .to_ascii_lowercase();

        if !ALLOWED_OUTBOUND_TYPES.contains(&outbound_type.as_str()) {
            return Err(SanitizeError::ForbiddenOutboundType(outbound_type));
        }

        if outbound_type == "shadowsocks" {
            validate_shadowsocks_plugin(obj, &path)?;
        }
    }
    Ok(())
}

fn validate_shadowsocks_plugin(obj: &Map<String, Value>, path: &str) -> Result<(), SanitizeError> {
    let plugin = match find_key_ci(obj, "plugin") {
        None => None,
        Some((k, v)) => {
            let s = v.as_str().ok_or_else(|| SanitizeError::InvalidField {
                path: format!("{path}.{k}"),
                reason: "must be a string".to_string(),
            })?;
            let lower = s.to_ascii_lowercase();
            if !ALLOWED_SS_PLUGINS.contains(&lower.as_str()) {
                return Err(SanitizeError::InvalidField {
                    path: format!("{path}.{k}"),
                    reason: format!("disallowed shadowsocks plugin '{s}'"),
                });
            }
            Some(lower)
        }
    };

    if let Some((opts_key, opts_val)) = find_key_ci(obj, "plugin_opts") {
        if plugin.is_none() {
            return Err(SanitizeError::InvalidField {
                path: format!("{path}.{opts_key}"),
                reason: "plugin_opts requires an allowed plugin".to_string(),
            });
        }
        let opts = opts_val
            .as_str()
            .ok_or_else(|| SanitizeError::InvalidField {
                path: format!("{path}.{opts_key}"),
                reason: "must be a string".to_string(),
            })?;
        validate_obfs_plugin_opts(opts, &format!("{path}.{opts_key}"))?;
    }
    Ok(())
}

fn validate_obfs_plugin_opts(opts: &str, path: &str) -> Result<(), SanitizeError> {
    if opts.len() > MAX_OBFS_PLUGIN_OPTS_LEN {
        return Err(SanitizeError::InvalidField {
            path: path.to_string(),
            reason: format!("exceeds {MAX_OBFS_PLUGIN_OPTS_LEN} bytes"),
        });
    }
    if opts.is_empty() {
        return Err(SanitizeError::InvalidField {
            path: path.to_string(),
            reason: "must not be empty".to_string(),
        });
    }
    if opts.contains("..") || opts.contains('\\') || opts.chars().any(char::is_control) {
        return Err(SanitizeError::InvalidField {
            path: path.to_string(),
            reason: "contains forbidden path or control characters".to_string(),
        });
    }
    let mut seen_keys = HashSet::new();
    for segment in opts.split(';') {
        if segment.is_empty() {
            return Err(SanitizeError::InvalidField {
                path: path.to_string(),
                reason: "contains empty option segment".to_string(),
            });
        }
        if segment.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '&' | '|' | '$' | '`' | '(' | ')' | '<' | '>' | '"' | '\'' | '/'
                )
        }) {
            return Err(SanitizeError::InvalidField {
                path: path.to_string(),
                reason: "contains forbidden metacharacters".to_string(),
            });
        }
        let (k, v) = segment
            .split_once('=')
            .ok_or_else(|| SanitizeError::InvalidField {
                path: path.to_string(),
                reason: format!("expected key=value pair, got '{segment}'"),
            })?;
        let key_lower = k.to_ascii_lowercase();
        if !seen_keys.insert(key_lower.clone()) {
            return Err(SanitizeError::InvalidField {
                path: path.to_string(),
                reason: format!("duplicate plugin_opts key '{k}'"),
            });
        }
        match key_lower.as_str() {
            "obfs" => {
                if !matches!(v.to_ascii_lowercase().as_str(), "http" | "tls") {
                    return Err(SanitizeError::InvalidField {
                        path: path.to_string(),
                        reason: format!("obfs must be 'http' or 'tls', got '{v}'"),
                    });
                }
            }
            "obfs-host" => {
                if !is_safe_hostname(v) {
                    return Err(SanitizeError::InvalidField {
                        path: path.to_string(),
                        reason: format!("invalid obfs-host '{v}'"),
                    });
                }
            }
            _ => {
                return Err(SanitizeError::InvalidField {
                    path: path.to_string(),
                    reason: format!("disallowed plugin_opts key '{k}'"),
                });
            }
        }
    }
    Ok(())
}

fn is_safe_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn validate_endpoints(val: &Value) -> Result<(), SanitizeError> {
    let Value::Array(items) = val else {
        return Err(SanitizeError::InvalidField {
            path: "$.endpoints".to_string(),
            reason: "must be an array".to_string(),
        });
    };
    for (idx, item) in items.iter().enumerate() {
        let path = format!("$.endpoints[{idx}]");
        let Value::Object(obj) = item else {
            return Err(SanitizeError::InvalidField {
                path,
                reason: "must be an object".to_string(),
            });
        };
        let ep_type = find_key_ci(obj, "type")
            .and_then(|(_, v)| v.as_str())
            .ok_or_else(|| SanitizeError::InvalidField {
                path: format!("{path}.type"),
                reason: "must be a string".to_string(),
            })?
            .to_ascii_lowercase();
        if ep_type != "wireguard" {
            return Err(SanitizeError::ForbiddenEndpointType(ep_type));
        }
        // Require inline private_key string (no empty or non-string placeholders).
        let pk = find_key_ci(obj, "private_key")
            .and_then(|(_, v)| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if pk.is_empty() {
            return Err(SanitizeError::InvalidField {
                path: format!("{path}.private_key"),
                reason: "wireguard endpoint requires an inline private_key string".to_string(),
            });
        }
    }
    Ok(())
}

fn validate_inbounds(val: &Value, platform: TargetPlatform) -> Result<bool, SanitizeError> {
    let Value::Array(items) = val else {
        return Err(SanitizeError::InvalidField {
            path: "$.inbounds".to_string(),
            reason: "must be an array".to_string(),
        });
    };
    let mut has_tun = false;
    for (idx, item) in items.iter().enumerate() {
        let path = format!("$.inbounds[{idx}]");
        let Value::Object(obj) = item else {
            return Err(SanitizeError::InvalidField {
                path,
                reason: "must be an object".to_string(),
            });
        };

        // Check TLS restrictions across all inbounds.
        if let Some((tls_key, tls_val)) = find_key_ci(obj, "tls") {
            let tls_path = format!("{path}.{tls_key}");
            let Value::Object(tls_obj) = tls_val else {
                return Err(SanitizeError::InvalidField {
                    path: tls_path,
                    reason: "must be an object".to_string(),
                });
            };
            for forbidden in ["acme", "ech", "certificate_path", "key_path"] {
                if let Some((found_key, _)) = find_key_ci(tls_obj, forbidden) {
                    return Err(SanitizeError::ForbiddenKey {
                        path: tls_path,
                        key: found_key.clone(),
                    });
                }
            }
        }

        let inbound_type = find_key_ci(obj, "type")
            .and_then(|(_, v)| v.as_str())
            .ok_or_else(|| SanitizeError::InvalidField {
                path: format!("{path}.type"),
                reason: "must be a string".to_string(),
            })?
            .to_ascii_lowercase();

        if !ALLOWED_INBOUND_TYPES.contains(&inbound_type.as_str()) {
            return Err(SanitizeError::ForbiddenInboundType(inbound_type));
        }

        match inbound_type.as_str() {
            "tun" => {
                has_tun = true;
                validate_tun_inbound(obj, &path, platform)?;
            }
            "mixed" | "socks" | "http" => {
                validate_proxy_inbound(obj, &path)?;
            }
            _ => unreachable!("checked against ALLOWED_INBOUND_TYPES"),
        }
    }
    Ok(has_tun)
}

fn validate_tun_inbound(
    obj: &Map<String, Value>,
    path: &str,
    platform: TargetPlatform,
) -> Result<(), SanitizeError> {
    if let Some((plat_key, plat_val)) = find_key_ci(obj, "platform") {
        let plat_path = format!("{path}.{plat_key}");
        let Value::Object(plat_obj) = plat_val else {
            return Err(SanitizeError::InvalidField {
                path: plat_path,
                reason: "must be an object".to_string(),
            });
        };
        if let Some((hp_key, _)) = find_key_ci(plat_obj, "http_proxy") {
            return Err(SanitizeError::ForbiddenKey {
                path: plat_path,
                key: hp_key.clone(),
            });
        }
    }

    if let Some((mtu_key, mtu_val)) = find_key_ci(obj, "mtu") {
        let mtu = mtu_val
            .as_u64()
            .ok_or_else(|| SanitizeError::InvalidField {
                path: format!("{path}.{mtu_key}"),
                reason: "must be an integer in 576..=65535".to_string(),
            })?;
        if !(576..=65535).contains(&mtu) {
            return Err(SanitizeError::InvalidField {
                path: format!("{path}.{mtu_key}"),
                reason: format!("mtu {mtu} out of range 576..=65535"),
            });
        }
    }

    if let Some((stack_key, stack_val)) = find_key_ci(obj, "stack") {
        let stack = stack_val
            .as_str()
            .ok_or_else(|| SanitizeError::InvalidField {
                path: format!("{path}.{stack_key}"),
                reason: "must be a string".to_string(),
            })?;
        if !ALLOWED_TUN_STACKS.contains(&stack.to_ascii_lowercase().as_str()) {
            return Err(SanitizeError::InvalidField {
                path: format!("{path}.{stack_key}"),
                reason: format!("unsupported TUN stack '{stack}'"),
            });
        }
    }

    if let Some((if_key, if_val)) = find_key_ci(obj, "interface_name") {
        let iface = if_val.as_str().ok_or_else(|| SanitizeError::InvalidField {
            path: format!("{path}.{if_key}"),
            reason: "must be a string".to_string(),
        })?;
        if platform == TargetPlatform::MacOs && !iface.is_empty() && !is_valid_macos_utun(iface) {
            return Err(SanitizeError::InvalidField {
                path: format!("{path}.{if_key}"),
                reason: format!("macOS interface_name must match ^utun[0-9]+$, got '{iface}'"),
            });
        }
    }

    Ok(())
}

fn is_valid_macos_utun(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix("utun") else {
        return false;
    };
    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}

fn validate_proxy_inbound(obj: &Map<String, Value>, path: &str) -> Result<(), SanitizeError> {
    let port_val = find_key_ci(obj, "listen_port")
        .map(|(_, v)| v)
        .ok_or_else(|| SanitizeError::InvalidField {
            path: format!("{path}.listen_port"),
            reason: "required for proxy inbound".to_string(),
        })?;
    let port = port_val
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| SanitizeError::InvalidField {
            path: format!("{path}.listen_port"),
            reason: "must be an integer port".to_string(),
        })?;
    if port < MIN_SAFE_PORT {
        return Err(SanitizeError::InvalidField {
            path: format!("{path}.listen_port"),
            reason: format!("port {port} must be >= {MIN_SAFE_PORT}"),
        });
    }

    let listen = find_key_ci(obj, "listen")
        .and_then(|(_, v)| v.as_str())
        .ok_or_else(|| SanitizeError::InvalidField {
            path: format!("{path}.listen"),
            reason: "required string address".to_string(),
        })?;

    if !is_strict_loopback_ip(listen) {
        let users = find_key_ci(obj, "users")
            .and_then(|(_, v)| v.as_array())
            .ok_or_else(|| SanitizeError::InvalidField {
                path: format!("{path}.users"),
                reason: "non-loopback listen requires non-empty users array with passwords"
                    .to_string(),
            })?;
        if users.is_empty() {
            return Err(SanitizeError::InvalidField {
                path: format!("{path}.users"),
                reason: "users array must not be empty for non-loopback listen".to_string(),
            });
        }
        for (uidx, user) in users.iter().enumerate() {
            let uobj = user
                .as_object()
                .ok_or_else(|| SanitizeError::InvalidField {
                    path: format!("{path}.users[{uidx}]"),
                    reason: "must be an object".to_string(),
                })?;
            let pw = find_key_ci(uobj, "password")
                .and_then(|(_, v)| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if pw.is_empty() {
                return Err(SanitizeError::InvalidField {
                    path: format!("{path}.users[{uidx}].password"),
                    reason: "must be a non-empty string".to_string(),
                });
            }
        }
    }

    Ok(())
}

fn is_strict_loopback_ip(raw: &str) -> bool {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    match unbracketed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4 == Ipv4Addr::LOCALHOST,
        Ok(IpAddr::V6(v6)) => v6 == Ipv6Addr::LOCALHOST,
        Err(_) => false,
    }
}

fn validate_route(val: &Value) -> Result<(), SanitizeError> {
    let Value::Object(obj) = val else {
        return Err(SanitizeError::InvalidField {
            path: "$.route".to_string(),
            reason: "must be an object".to_string(),
        });
    };
    if let Some((rs_key, rs_val)) = find_key_ci(obj, "rule_set") {
        let rs_path = format!("$.route.{rs_key}");
        let Value::Array(items) = rs_val else {
            return Err(SanitizeError::InvalidField {
                path: rs_path,
                reason: "must be an array".to_string(),
            });
        };
        for (idx, item) in items.iter().enumerate() {
            let item_path = format!("{rs_path}[{idx}]");
            let Value::Object(rs_obj) = item else {
                return Err(SanitizeError::InvalidField {
                    path: item_path,
                    reason: "must be an object".to_string(),
                });
            };
            let rs_type = find_key_ci(rs_obj, "type")
                .and_then(|(_, v)| v.as_str())
                .ok_or_else(|| SanitizeError::InvalidField {
                    path: format!("{item_path}.type"),
                    reason: "must be a string".to_string(),
                })?
                .to_ascii_lowercase();
            if rs_type != "remote" {
                return Err(SanitizeError::InvalidField {
                    path: format!("{item_path}.type"),
                    reason: format!("rule_set type must be 'remote', got '{rs_type}'"),
                });
            }
            let raw_url = find_key_ci(rs_obj, "url")
                .and_then(|(_, v)| v.as_str())
                .ok_or_else(|| SanitizeError::InvalidRuleSetUrl {
                    path: format!("{item_path}.url"),
                    reason: "must be a string".to_string(),
                })?;
            validate_remote_ruleset_url(raw_url, &format!("{item_path}.url"))?;
        }
    }
    Ok(())
}

fn validate_remote_ruleset_url(raw: &str, path: &str) -> Result<(), SanitizeError> {
    if raw.chars().any(char::is_control) {
        return Err(SanitizeError::InvalidRuleSetUrl {
            path: path.to_string(),
            reason: "contains control characters".to_string(),
        });
    }
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return Err(SanitizeError::InvalidRuleSetUrl {
            path: path.to_string(),
            reason: "must be non-empty without whitespace".to_string(),
        });
    }
    let url = Url::parse(raw).map_err(|e| SanitizeError::InvalidRuleSetUrl {
        path: path.to_string(),
        reason: e.to_string(),
    })?;
    if url.scheme() != "https" {
        return Err(SanitizeError::InvalidRuleSetUrl {
            path: path.to_string(),
            reason: format!("scheme must be 'https', got '{}'", url.scheme()),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SanitizeError::InvalidRuleSetUrl {
            path: path.to_string(),
            reason: "embedded userinfo is forbidden".to_string(),
        });
    }
    let host_str = url
        .host_str()
        .ok_or_else(|| SanitizeError::InvalidRuleSetUrl {
            path: path.to_string(),
            reason: "missing host".to_string(),
        })?;
    let host_lower = host_str
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower == "metadata.google.internal"
    {
        return Err(SanitizeError::InvalidRuleSetUrl {
            path: path.to_string(),
            reason: format!("forbidden host '{host_str}'"),
        });
    }
    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        if is_forbidden_remote_ip(ip) {
            return Err(SanitizeError::InvalidRuleSetUrl {
                path: path.to_string(),
                reason: format!("forbidden IP address '{ip}'"),
            });
        }
    }
    Ok(())
}

fn is_forbidden_remote_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_this_net = oct[0] == 0;
            let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
            let is_benchmark = oct[0] == 198 && (18..=19).contains(&oct[1]);
            let is_metadata = oct == [169, 254, 169, 254];
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_this_net
                || is_cgnat
                || is_benchmark
                || is_metadata
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_remote_ip(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0];
            let is_v4_compat = segs[0..6] == [0, 0, 0, 0, 0, 0];
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_nat64
                || is_v4_compat
        }
    }
}

fn validate_dns(val: &Value) -> Result<(), SanitizeError> {
    let Value::Object(obj) = val else {
        return Err(SanitizeError::InvalidField {
            path: "$.dns".to_string(),
            reason: "must be an object".to_string(),
        });
    };
    if let Some((servers_key, servers_val)) = find_key_ci(obj, "servers") {
        let servers_path = format!("$.dns.{servers_key}");
        let Value::Array(servers) = servers_val else {
            return Err(SanitizeError::InvalidField {
                path: servers_path,
                reason: "must be an array".to_string(),
            });
        };
        for (idx, srv) in servers.iter().enumerate() {
            let srv_path = format!("{servers_path}[{idx}]");
            let Value::Object(srv_obj) = srv else {
                return Err(SanitizeError::InvalidField {
                    path: srv_path,
                    reason: "must be an object".to_string(),
                });
            };
            let srv_type = find_key_ci(srv_obj, "type")
                .and_then(|(_, v)| v.as_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();

            for path_key in ["path", "file", "dir", "directory"] {
                if let Some((found_key, found_val)) = find_key_ci(srv_obj, path_key) {
                    if path_key == "path" && matches!(srv_type.as_str(), "https" | "h3") {
                        let http_path =
                            found_val
                                .as_str()
                                .ok_or_else(|| SanitizeError::InvalidField {
                                    path: format!("{srv_path}.{found_key}"),
                                    reason: "DoH path must be a string".to_string(),
                                })?;
                        if !is_safe_http_query_path(http_path) {
                            return Err(SanitizeError::InvalidField {
                                path: format!("{srv_path}.{found_key}"),
                                reason: format!("invalid DoH HTTP path '{http_path}'"),
                            });
                        }
                        continue;
                    }
                    return Err(SanitizeError::ForbiddenKey {
                        path: srv_path,
                        key: found_key.clone(),
                    });
                }
            }
            if srv_type == "hosts" {
                if let Some((addr_key, addr_val)) = find_key_ci(srv_obj, "address") {
                    if let Some(addr) = addr_val.as_str() {
                        if looks_like_fs_path(addr) {
                            return Err(SanitizeError::InvalidField {
                                path: format!("{srv_path}.{addr_key}"),
                                reason: "hosts DNS server must not reference filesystem paths"
                                    .to_string(),
                            });
                        }
                    }
                }
            }
            if let Some((addr_key, addr_val)) = find_key_ci(srv_obj, "address") {
                if let Some(addr) = addr_val.as_str() {
                    if looks_like_fs_path(addr) {
                        return Err(SanitizeError::InvalidField {
                            path: format!("{srv_path}.{addr_key}"),
                            reason: "DNS server address must not reference a filesystem path"
                                .to_string(),
                        });
                    }
                }
            }
            if let Some((srv_key, srv_val)) = find_key_ci(srv_obj, "server") {
                if let Some(host) = srv_val.as_str() {
                    if looks_like_fs_path(host) {
                        return Err(SanitizeError::InvalidField {
                            path: format!("{srv_path}.{srv_key}"),
                            reason: "DNS server host must not reference a filesystem path"
                                .to_string(),
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn is_safe_http_query_path(raw: &str) -> bool {
    raw.starts_with('/')
        && !raw.contains("..")
        && !raw.contains('\\')
        && !raw.contains("://")
        && !raw.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn looks_like_fs_path(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("file://")
        || s.starts_with('/')
        || s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with("~/")
        || s.starts_with('\\')
    {
        return true;
    }
    // Windows drive path such as C:\ or C:/
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn sanitize_experimental(val: &mut Value, helper_cache_db_path: &str) -> Result<(), SanitizeError> {
    let Value::Object(raw) = val else {
        return Err(SanitizeError::InvalidField {
            path: "$.experimental".to_string(),
            reason: "must be an object".to_string(),
        });
    };
    let mut clean = Map::new();
    for (key, mut value) in std::mem::take(raw) {
        let lower = key.to_ascii_lowercase();
        if !ALLOWED_EXPERIMENTAL_KEYS.contains(&lower.as_str()) {
            return Err(SanitizeError::ForbiddenKey {
                path: "$.experimental".to_string(),
                key,
            });
        }
        match lower.as_str() {
            "clash_api" => sanitize_clash_api(&mut value)?,
            "cache_file" => sanitize_cache_file(&mut value, helper_cache_db_path)?,
            _ => unreachable!("checked against ALLOWED_EXPERIMENTAL_KEYS"),
        }
        clean.insert(lower, value);
    }
    *raw = clean;
    Ok(())
}

fn sanitize_clash_api(val: &mut Value) -> Result<(), SanitizeError> {
    let Value::Object(obj) = val else {
        return Err(SanitizeError::InvalidField {
            path: "$.experimental.clash_api".to_string(),
            reason: "must be an object".to_string(),
        });
    };
    for key in obj.keys() {
        if key.to_ascii_lowercase().starts_with("external_ui") {
            return Err(SanitizeError::ForbiddenKey {
                path: "$.experimental.clash_api".to_string(),
                key: key.clone(),
            });
        }
    }

    let ctrl = find_key_ci(obj, "external_controller")
        .and_then(|(_, v)| v.as_str())
        .ok_or_else(|| SanitizeError::InvalidField {
            path: "$.experimental.clash_api.external_controller".to_string(),
            reason: "must be a string of form 127.0.0.1:<port> or [::1]:<port>".to_string(),
        })?;
    validate_loopback_controller(ctrl)?;

    let secret = find_key_ci(obj, "secret")
        .and_then(|(_, v)| v.as_str())
        .ok_or_else(|| SanitizeError::InvalidField {
            path: "$.experimental.clash_api.secret".to_string(),
            reason: "must be a string".to_string(),
        })?;
    if secret.len() < MIN_CLASH_SECRET_LEN || secret.chars().any(char::is_control) {
        return Err(SanitizeError::InvalidField {
            path: "$.experimental.clash_api.secret".to_string(),
            reason: format!("secret must be at least {MIN_CLASH_SECRET_LEN} characters"),
        });
    }

    remove_key_ci(obj, "access_control_allow_origin");
    obj.insert(
        "access_control_allow_origin".to_string(),
        Value::Array(Vec::new()),
    );
    Ok(())
}

fn validate_loopback_controller(ctrl: &str) -> Result<(), SanitizeError> {
    if ctrl.trim() != ctrl {
        return Err(SanitizeError::InvalidField {
            path: "$.experimental.clash_api.external_controller".to_string(),
            reason: "must not contain leading or trailing whitespace".to_string(),
        });
    }
    let addr: SocketAddr = ctrl.parse().map_err(|_| SanitizeError::InvalidField {
        path: "$.experimental.clash_api.external_controller".to_string(),
        reason: format!("invalid socket address '{ctrl}'"),
    })?;
    let is_exact_loopback = match addr {
        SocketAddr::V4(v4) => *v4.ip() == Ipv4Addr::LOCALHOST,
        SocketAddr::V6(v6) => *v6.ip() == Ipv6Addr::LOCALHOST,
    };
    if !is_exact_loopback || addr.port() < MIN_SAFE_PORT {
        return Err(SanitizeError::InvalidField {
            path: "$.experimental.clash_api.external_controller".to_string(),
            reason: format!(
                "must be 127.0.0.1:<port >= {MIN_SAFE_PORT}> or [::1]:<port >= {MIN_SAFE_PORT}>"
            ),
        });
    }
    Ok(())
}

fn sanitize_cache_file(val: &mut Value, helper_cache_db_path: &str) -> Result<(), SanitizeError> {
    let Value::Object(obj) = val else {
        return Err(SanitizeError::InvalidField {
            path: "$.experimental.cache_file".to_string(),
            reason: "must be an object".to_string(),
        });
    };
    remove_key_ci(obj, "path");
    obj.insert(
        "path".to_string(),
        Value::String(helper_cache_db_path.to_string()),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mac_opts() -> SanitizeOptions {
        SanitizeOptions {
            helper_cache_db_path: "/Library/Application Support/relay-box/cache.db".to_string(),
            platform: TargetPlatform::MacOs,
            require_tun_inbound: true,
        }
    }

    fn valid_desktop_tun_config() -> Value {
        json!({
            "log": { "level": "info", "timestamp": true },
            "dns": {
                "servers": [
                    { "tag": "remote-dns", "type": "https", "server": "1.1.1.1", "path": "/dns-query" },
                    { "tag": "direct-dns", "type": "udp", "server": "223.5.5.5" }
                ]
            },
            "inbounds": [
                {
                    "type": "mixed",
                    "tag": "in-auto",
                    "listen": "127.0.0.1",
                    "listen_port": 21810
                },
                {
                    "type": "tun",
                    "tag": "in-tun",
                    "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                    "mtu": 1500,
                    "stack": "mixed",
                    "auto_route": true,
                    "strict_route": true
                }
            ],
            "outbounds": [
                { "type": "selector", "tag": "desktop-out", "outbounds": ["auto", "direct"] },
                { "type": "urltest", "tag": "auto", "outbounds": ["ss-node"] },
                {
                    "type": "shadowsocks",
                    "tag": "ss-node",
                    "server": "edge.example.com",
                    "server_port": 443,
                    "method": "aes-256-gcm",
                    "password": "demo",
                    "plugin": "obfs-local",
                    "plugin_opts": "obfs=tls;obfs-host=cdn.example.com"
                },
                { "type": "direct", "tag": "direct" }
            ],
            "endpoints": [
                {
                    "type": "wireguard",
                    "tag": "wg-ep",
                    "private_key": "inline-base64-key"
                }
            ],
            "route": {
                "auto_detect_interface": true,
                "default_domain_resolver": "direct-dns",
                "rule_set": [
                    {
                        "type": "remote",
                        "tag": "geosite-cn",
                        "format": "binary",
                        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
                        "download_detour": "auto"
                    }
                ]
            },
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "path": "/attacker/chosen/cache.db"
                },
                "clash_api": {
                    "external_controller": "127.0.0.1:21891",
                    "secret": "0123456789abcdef0123456789abcdef",
                    "access_control_allow_origin": ["https://evil.example"]
                }
            }
        })
    }

    #[test]
    fn valid_dual_stack_tun_desktop_config_passes_and_rewrites_fields() {
        let input = serde_json::to_vec(&valid_desktop_tun_config()).expect("serialize");
        let out_bytes = sanitize_tun_config(&input, &mac_opts()).expect("must sanitize");
        let out: Value = serde_json::from_slice(&out_bytes).expect("parse output");

        assert_eq!(
            out["experimental"]["cache_file"]["path"],
            "/Library/Application Support/relay-box/cache.db"
        );
        assert_eq!(
            out["experimental"]["clash_api"]["access_control_allow_origin"],
            json!([])
        );
        assert_eq!(out["log"]["level"], "info");
        assert!(out["log"].get("output").is_none());
    }

    #[test]
    fn strips_log_output_case_insensitively() {
        let mut cfg = valid_desktop_tun_config();
        cfg["log"]["OutPut"] = json!("/etc/passwd");
        let bytes = serde_json::to_vec(&cfg).expect("serialize");
        let out: Value =
            serde_json::from_slice(&sanitize_tun_config(&bytes, &mac_opts()).expect("ok"))
                .expect("parse");
        assert!(out["log"].get("output").is_none());
        assert!(out["log"].get("OutPut").is_none());
    }

    #[test]
    fn rejects_oversized_invalid_utf8_deep_nesting_and_non_object() {
        let huge = vec![b' '; MAX_TUN_CONFIG_BYTES + 1];
        assert!(matches!(
            sanitize_tun_config(&huge, &mac_opts()),
            Err(SanitizeError::PayloadTooLarge { .. })
        ));
        assert!(matches!(
            sanitize_tun_config(&[0xff, 0xfe], &mac_opts()),
            Err(SanitizeError::InvalidUtf8(_))
        ));
        assert!(matches!(
            sanitize_tun_config(b"[]", &mac_opts()),
            Err(SanitizeError::RootNotObject)
        ));

        let deep = format!(
            "{}{}",
            "{\"a\":".repeat(30),
            "1".to_string() + &"}".repeat(30)
        );
        assert!(matches!(
            sanitize_tun_config(deep.as_bytes(), &mac_opts()),
            Err(SanitizeError::NestingTooDeep)
        ));
    }

    #[test]
    fn rejects_duplicate_and_case_colliding_keys() {
        let raw = br#"{"log":{"level":"info"},"LOG":{"level":"debug"}}"#;
        assert!(matches!(
            sanitize_tun_config(raw, &mac_opts()),
            Err(SanitizeError::DuplicateKey { .. })
        ));
    }

    #[test]
    fn rejects_forbidden_top_level_keys() {
        for bad in ["services", "certificate", "ntp", "unknown_root"] {
            let mut cfg = valid_desktop_tun_config();
            cfg[bad] = json!({});
            let bytes = serde_json::to_vec(&cfg).expect("serialize");
            assert!(
                matches!(
                    sanitize_tun_config(&bytes, &mac_opts()),
                    Err(SanitizeError::ForbiddenTopLevelKey(_))
                ),
                "expected rejection for top-level key {bad}"
            );
        }
    }

    #[test]
    fn rejects_recursive_forbidden_keys_case_insensitively() {
        for (bad_key, bad_val) in [
            ("netns", json!("host")),
            ("Netns", json!("host")),
            ("bind_interface", json!("eth0")),
            ("protect_path", json!("/tmp/sock")),
            ("routing_mark", json!(123)),
            ("executable", json!("/bin/sh")),
            ("executable_path", json!("/bin/sh")),
            ("external_ui", json!("/var/www")),
            (
                "external_ui_download_url",
                json!("https://example.com/ui.zip"),
            ),
            ("external_ui_download_detour", json!("direct")),
            ("inet4_bind_address", json!("0.0.0.0")),
            ("inet6_bind_address", json!("::")),
            ("bind_address_no_port", json!(true)),
            ("reuse_addr", json!(true)),
            ("certificate_path", json!("/etc/ssl/cert.pem")),
            ("custom_FILE", json!("/etc/shadow")),
            ("cache_dir", json!("/tmp")),
            ("data_directory", json!("/tmp")),
        ] {
            let mut cfg = valid_desktop_tun_config();
            cfg["outbounds"][3][bad_key] = bad_val;
            let bytes = serde_json::to_vec(&cfg).expect("serialize");
            assert!(
                matches!(
                    sanitize_tun_config(&bytes, &mac_opts()),
                    Err(SanitizeError::ForbiddenKey { .. })
                ),
                "expected rejection for forbidden key {bad_key}"
            );
        }
    }

    #[test]
    fn rejects_forbidden_key_inside_cache_file() {
        let mut cfg = valid_desktop_tun_config();
        cfg["experimental"]["cache_file"]["extra_file"] = json!("/etc/passwd");
        let bytes = serde_json::to_vec(&cfg).expect("serialize");
        assert!(matches!(
            sanitize_tun_config(&bytes, &mac_opts()),
            Err(SanitizeError::ForbiddenKey { .. })
        ));
    }

    #[test]
    fn rejects_tor_ssh_and_unknown_outbounds() {
        for bad in ["tor", "ssh", "exec", "tailscale"] {
            let mut cfg = valid_desktop_tun_config();
            cfg["outbounds"].as_array_mut().unwrap().push(json!({
                "type": bad,
                "tag": "bad"
            }));
            let bytes = serde_json::to_vec(&cfg).expect("serialize");
            assert!(
                matches!(
                    sanitize_tun_config(&bytes, &mac_opts()),
                    Err(SanitizeError::ForbiddenOutboundType(_))
                ),
                "expected rejection for outbound {bad}"
            );
        }
    }

    #[test]
    fn validates_shadowsocks_plugin_and_plugin_opts_case_insensitively() {
        // v2ray-plugin rejected
        let mut cfg = valid_desktop_tun_config();
        cfg["outbounds"][2]["Plugin"] = json!("v2ray-plugin");
        cfg["outbounds"][2]
            .as_object_mut()
            .unwrap()
            .remove("plugin");
        let bytes = serde_json::to_vec(&cfg).expect("serialize");
        assert!(sanitize_tun_config(&bytes, &mac_opts()).is_err());

        // Malicious plugin_opts rejected
        for bad_opts in [
            "obfs=http;cert=/etc/passwd",
            "obfs=http;key=/etc/key",
            "obfs=http;path=/bin/sh",
            "obfs=http;obfs-host=../evil.com",
            "obfs=http;obfs-host=a.com$(id)",
            "obfs=quic",
            "obfs=http;obfs-host=a\\b",
        ] {
            let mut c = valid_desktop_tun_config();
            c["outbounds"][2]["plugin_opts"] = json!(bad_opts);
            let b = serde_json::to_vec(&c).expect("serialize");
            assert!(
                sanitize_tun_config(&b, &mac_opts()).is_err(),
                "expected rejection for plugin_opts: {bad_opts}"
            );
        }
    }

    #[test]
    fn rejects_tailscale_endpoint_and_missing_wireguard_key() {
        let mut cfg = valid_desktop_tun_config();
        cfg["endpoints"][0]["type"] = json!("tailscale");
        assert!(matches!(
            sanitize_tun_config(&serde_json::to_vec(&cfg).unwrap(), &mac_opts()),
            Err(SanitizeError::ForbiddenEndpointType(_))
        ));

        let mut cfg2 = valid_desktop_tun_config();
        cfg2["endpoints"][0]
            .as_object_mut()
            .unwrap()
            .remove("private_key");
        assert!(sanitize_tun_config(&serde_json::to_vec(&cfg2).unwrap(), &mac_opts()).is_err());
    }

    #[test]
    fn validates_tun_platform_proxy_mtu_stack_and_macos_interface() {
        // Missing tun when required
        let mut no_tun = valid_desktop_tun_config();
        no_tun["inbounds"].as_array_mut().unwrap().remove(1);
        assert!(matches!(
            sanitize_tun_config(&serde_json::to_vec(&no_tun).unwrap(), &mac_opts()),
            Err(SanitizeError::MissingTunInbound)
        ));

        // platform.http_proxy rejected
        let mut hp = valid_desktop_tun_config();
        hp["inbounds"][1]["platform"] = json!({ "http_proxy": { "enabled": true } });
        assert!(sanitize_tun_config(&serde_json::to_vec(&hp).unwrap(), &mac_opts()).is_err());

        // invalid macOS interface_name rejected, utun10 accepted
        let mut bad_if = valid_desktop_tun_config();
        bad_if["inbounds"][1]["interface_name"] = json!("rb-tun0");
        assert!(sanitize_tun_config(&serde_json::to_vec(&bad_if).unwrap(), &mac_opts()).is_err());

        let mut ok_if = valid_desktop_tun_config();
        ok_if["inbounds"][1]["interface_name"] = json!("utun10");
        assert!(sanitize_tun_config(&serde_json::to_vec(&ok_if).unwrap(), &mac_opts()).is_ok());

        // Non-macOS allows rb-tun0
        let linux_opts = SanitizeOptions {
            platform: TargetPlatform::Linux,
            ..mac_opts()
        };
        assert!(sanitize_tun_config(&serde_json::to_vec(&bad_if).unwrap(), &linux_opts).is_ok());

        // Invalid mtu & stack
        let mut bad_mtu = valid_desktop_tun_config();
        bad_mtu["inbounds"][1]["mtu"] = json!(500);
        assert!(sanitize_tun_config(&serde_json::to_vec(&bad_mtu).unwrap(), &mac_opts()).is_err());

        let mut bad_stack = valid_desktop_tun_config();
        bad_stack["inbounds"][1]["stack"] = json!("lwip");
        assert!(
            sanitize_tun_config(&serde_json::to_vec(&bad_stack).unwrap(), &mac_opts()).is_err()
        );
    }

    #[test]
    fn validates_proxy_inbounds_and_tls_and_hysteria2_masquerade() {
        // Low port rejected
        let mut low_port = valid_desktop_tun_config();
        low_port["inbounds"][0]["listen_port"] = json!(80);
        assert!(sanitize_tun_config(&serde_json::to_vec(&low_port).unwrap(), &mac_opts()).is_err());

        // Non-loopback without auth rejected, with auth accepted
        let mut lan_no_auth = valid_desktop_tun_config();
        lan_no_auth["inbounds"][0]["listen"] = json!("0.0.0.0");
        assert!(
            sanitize_tun_config(&serde_json::to_vec(&lan_no_auth).unwrap(), &mac_opts()).is_err()
        );

        let mut lan_with_auth = lan_no_auth.clone();
        lan_with_auth["inbounds"][0]["users"] = json!([{ "username": "u", "password": "secret" }]);
        assert!(
            sanitize_tun_config(&serde_json::to_vec(&lan_with_auth).unwrap(), &mac_opts()).is_ok()
        );

        // hysteria2 object masquerade rejected
        let mut hy2 = valid_desktop_tun_config();
        hy2["inbounds"].as_array_mut().unwrap().push(json!({
            "type": "hysteria2",
            "tag": "hy2-in",
            "masquerade": { "type": "file", "directory": "/etc" }
        }));
        assert!(sanitize_tun_config(&serde_json::to_vec(&hy2).unwrap(), &mac_opts()).is_err());

        // tls.acme and tls.ech rejected
        for tls_field in ["acme", "ech"] {
            let mut c = valid_desktop_tun_config();
            c["inbounds"][0]["tls"] = json!({ tls_field: {} });
            assert!(sanitize_tun_config(&serde_json::to_vec(&c).unwrap(), &mac_opts()).is_err());
        }
    }

    #[test]
    fn validates_remote_rule_set_urls_and_rejects_local_and_private_ips() {
        let mut local_rs = valid_desktop_tun_config();
        local_rs["route"]["rule_set"][0]["type"] = json!("local");
        assert!(sanitize_tun_config(&serde_json::to_vec(&local_rs).unwrap(), &mac_opts()).is_err());

        for bad_url in [
            "http://example.com/a.srs",
            "https://user:pass@example.com/a.srs",
            "https://127.0.0.1/a.srs",
            "https://[::1]/a.srs",
            "https://[::ffff:127.0.0.1]/a.srs",
            "https://10.0.0.1/a.srs",
            "https://169.254.169.254/latest/meta-data/",
            "https://192.168.1.1/a.srs",
            "https://localhost/a.srs",
            "https://example.com/a.srs\n",
        ] {
            let mut c = valid_desktop_tun_config();
            c["route"]["rule_set"][0]["url"] = json!(bad_url);
            assert!(
                matches!(
                    sanitize_tun_config(&serde_json::to_vec(&c).unwrap(), &mac_opts()),
                    Err(SanitizeError::InvalidRuleSetUrl { .. })
                ),
                "expected rejection for rule_set url {bad_url}"
            );
        }
    }

    #[test]
    fn rejects_dns_hosts_with_path_and_filesystem_addresses() {
        let mut hosts_path = valid_desktop_tun_config();
        hosts_path["dns"]["servers"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "type": "hosts",
                "tag": "h",
                "path": "/etc/hosts"
            }));
        assert!(
            sanitize_tun_config(&serde_json::to_vec(&hosts_path).unwrap(), &mac_opts()).is_err()
        );

        let mut file_addr = valid_desktop_tun_config();
        file_addr["dns"]["servers"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "type": "hosts",
                "tag": "h2",
                "address": "file:///etc/hosts"
            }));
        assert!(
            sanitize_tun_config(&serde_json::to_vec(&file_addr).unwrap(), &mac_opts()).is_err()
        );

        let mut bad_doh_path = valid_desktop_tun_config();
        bad_doh_path["dns"]["servers"][0]["path"] = json!("/../etc/passwd");
        assert!(
            sanitize_tun_config(&serde_json::to_vec(&bad_doh_path).unwrap(), &mac_opts()).is_err()
        );
    }

    #[test]
    fn locks_down_experimental_debug_v2ray_and_clash_api() {
        for forbidden in ["debug", "v2ray_api"] {
            let mut c = valid_desktop_tun_config();
            c["experimental"][forbidden] = json!({});
            assert!(sanitize_tun_config(&serde_json::to_vec(&c).unwrap(), &mac_opts()).is_err());
        }

        // Short secret rejected
        let mut short = valid_desktop_tun_config();
        short["experimental"]["clash_api"]["secret"] = json!("short-secret");
        assert!(sanitize_tun_config(&serde_json::to_vec(&short).unwrap(), &mac_opts()).is_err());

        // Non-loopback or low-port controller rejected
        for ctrl in ["0.0.0.0:21891", "127.0.0.1:80", "localhost:21891"] {
            let mut c = valid_desktop_tun_config();
            c["experimental"]["clash_api"]["external_controller"] = json!(ctrl);
            assert!(
                sanitize_tun_config(&serde_json::to_vec(&c).unwrap(), &mac_opts()).is_err(),
                "expected rejection for controller {ctrl}"
            );
        }

        // IPv6 loopback controller accepted
        let mut v6 = valid_desktop_tun_config();
        v6["experimental"]["clash_api"]["external_controller"] = json!("[::1]:21891");
        assert!(sanitize_tun_config(&serde_json::to_vec(&v6).unwrap(), &mac_opts()).is_ok());

        // external_ui* inside clash_api rejected
        let mut ui = valid_desktop_tun_config();
        ui["experimental"]["clash_api"]["external_ui"] = json!("/tmp/ui");
        assert!(sanitize_tun_config(&serde_json::to_vec(&ui).unwrap(), &mac_opts()).is_err());
    }
}
