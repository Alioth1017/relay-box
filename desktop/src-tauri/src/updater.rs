use std::cmp::Ordering;
use std::time::Duration;

use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::AppHandle;
use url::Url;

pub const DEFAULT_UPDATER_ENDPOINT: &str =
    "https://github.com/Alioth1017/relay-box/releases/latest/download/latest.json";

const MAX_MANIFEST_BYTES: usize = 128 * 1024;
const UNSIGNED_INSTALL_ERR: &str = "In-app auto-install requires a signed release build with RELAY_UPDATER_PUBKEY; please download the update from GitHub Releases.";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdaterCheckResult {
    pub configured: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub release_notes: Option<String>,
    pub download_url: Option<String>,
    pub message: String,
}

/// Return the compile-time Ed25519 updater public key when embedded in release builds.
pub fn configured_pubkey() -> Option<&'static str> {
    option_env!("RELAY_UPDATER_PUBKEY")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Return whether this build includes a compile-time Ed25519 updater public key.
pub fn is_updater_configured() -> bool {
    configured_pubkey().is_some()
}

/// Return the Tauri v2 updater platform key for the current target OS and architecture.
pub fn current_platform_key() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "darwin-aarch64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "darwin-x86_64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "windows-x86_64"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "windows-aarch64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "linux-aarch64"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
    )))]
    {
        "unknown"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedVersion {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Option<Vec<String>>,
}

fn parse_version(raw: &str) -> Option<ParsedVersion> {
    let trimmed = raw.trim();
    let no_prefix = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let no_build = no_prefix.split('+').next()?.trim();
    if no_build.is_empty() {
        return None;
    }

    let (core, pre) = match no_build.split_once('-') {
        Some((c, p)) => {
            if p.is_empty() {
                return None;
            }
            (
                c,
                Some(p.split('.').map(str::to_string).collect::<Vec<_>>()),
            )
        }
        None => (no_build, None),
    };

    if let Some(ref parts) = pre {
        if parts.iter().any(|p| p.is_empty()) {
            return None;
        }
    }

    let mut nums = core.split('.');
    let major = nums.next()?.parse::<u64>().ok()?;
    let minor = nums.next()?.parse::<u64>().ok()?;
    let patch = nums.next()?.parse::<u64>().ok()?;
    if nums.next().is_some() {
        return None;
    }

    Some(ParsedVersion {
        major,
        minor,
        patch,
        prerelease: pre,
    })
}

fn cmp_prerelease_ident(a: &str, b: &str) -> Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(na), Ok(nb)) => na.cmp(&nb),
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

fn cmp_versions(a: &ParsedVersion, b: &ParsedVersion) -> Ordering {
    a.major
        .cmp(&b.major)
        .then_with(|| a.minor.cmp(&b.minor))
        .then_with(|| a.patch.cmp(&b.patch))
        .then_with(|| match (&a.prerelease, &b.prerelease) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(pa), Some(pb)) => {
                for (ia, ib) in pa.iter().zip(pb.iter()) {
                    let ord = cmp_prerelease_ident(ia, ib);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                pa.len().cmp(&pb.len())
            }
        })
}

/// Return `true` when `candidate` is strictly newer than `current` per SemVer rules.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    let (Some(cur), Some(cand)) = (parse_version(current), parse_version(candidate)) else {
        return false;
    };
    cmp_versions(&cand, &cur) == Ordering::Greater
}

fn validate_https_url(raw: &str) -> Result<String, String> {
    if raw.chars().any(char::is_control) {
        return Err("updater download URL contains control characters".to_string());
    }
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("invalid updater URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err(format!(
            "updater download URL must use https:// (got {}://)",
            parsed.scheme()
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("updater download URL is missing host".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("updater download URL must not contain credentials".to_string());
    }
    Ok(parsed.to_string())
}

/// Strictly parse a Tauri v2 `latest.json` updater manifest.
pub fn parse_updater_manifest(
    raw: &[u8],
    current_version: &str,
    platform_key: &str,
) -> Result<UpdaterCheckResult, String> {
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "updater manifest exceeds maximum allowed size ({} bytes)",
            MAX_MANIFEST_BYTES
        ));
    }
    let doc: Value =
        serde_json::from_slice(raw).map_err(|e| format!("malformed updater manifest JSON: {e}"))?;
    let latest_version = doc
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "updater manifest missing required 'version' field".to_string())?
        .to_string();

    if parse_version(&latest_version).is_none() {
        return Err(format!(
            "updater manifest has invalid semver version '{latest_version}'"
        ));
    }

    let release_notes = doc
        .get("notes")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let platforms = doc
        .get("platforms")
        .and_then(Value::as_object)
        .ok_or_else(|| "updater manifest missing 'platforms' object".to_string())?;

    let download_url = if let Some(entry) = platforms.get(platform_key) {
        let raw_url = entry
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("platform '{platform_key}' entry missing 'url'"))?;
        Some(validate_https_url(raw_url)?)
    } else {
        None
    };

    let latest_clean = latest_version.trim().trim_start_matches(['v', 'V']);
    let current_clean = current_version.trim().trim_start_matches(['v', 'V']);
    let update_available = is_newer_version(current_clean, latest_clean);
    let message = if update_available {
        if download_url.is_some() {
            format!("Update available: v{latest_clean} (current v{current_clean}).")
        } else {
            format!("Update v{latest_clean} found, but no package is listed for {platform_key}.")
        }
    } else {
        format!("You are up to date (v{current_clean}).")
    };

    Ok(UpdaterCheckResult {
        configured: false,
        current_version: current_version.to_string(),
        latest_version: Some(latest_version),
        update_available,
        release_notes,
        download_url,
        message,
    })
}

async fn check_unsigned_manifest(current_version: &str) -> Result<UpdaterCheckResult, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                attempt.error("too many redirects")
            } else if attempt.url().scheme() != "https" {
                attempt.error("refusing non-https redirect for updater manifest")
            } else {
                attempt.follow()
            }
        }))
        .build()
        .map_err(|e| format!("failed to build HTTPS client: {e}"))?;

    let mut resp = match client.get(DEFAULT_UPDATER_ENDPOINT).send().await {
        Ok(r) => r,
        Err(e) => {
            return Ok(UpdaterCheckResult {
                configured: false,
                current_version: current_version.to_string(),
                latest_version: None,
                update_available: false,
                release_notes: None,
                download_url: None,
                message: format!(
                    "Unable to check GitHub Releases right now ({e}). Unsigned build — in-app install is disabled."
                ),
            });
        }
    };

    if !resp.status().is_success() {
        return Ok(UpdaterCheckResult {
            configured: false,
            current_version: current_version.to_string(),
            latest_version: None,
            update_available: false,
            release_notes: None,
            download_url: None,
            message: format!(
                "No published update manifest found (HTTP {}). You are running v{current_version}.",
                resp.status()
            ),
        });
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed reading updater manifest: {e}"))?
    {
        if buf.len() + chunk.len() > MAX_MANIFEST_BYTES {
            return Err(format!(
                "updater manifest exceeds maximum allowed size ({} bytes)",
                MAX_MANIFEST_BYTES
            ));
        }
        buf.extend_from_slice(&chunk);
    }

    let mut parsed = parse_updater_manifest(&buf, current_version, current_platform_key())?;
    parsed.configured = false;
    if parsed.update_available {
        parsed.message = format!(
            "{} Signed build required for in-app auto-install; download from GitHub Releases.",
            parsed.message
        );
    }
    Ok(parsed)
}

/// Check for desktop application updates.
///
/// Uses Ed25519-verified `tauri-plugin-updater` when `RELAY_UPDATER_PUBKEY` is
/// compiled in, or falls back to a read-only HTTPS check of `latest.json` on
/// unsigned development builds.
pub async fn check_for_updates(app: &AppHandle) -> Result<UpdaterCheckResult, String> {
    let current_version = env!("CARGO_PKG_VERSION");

    if let Some(pubkey) = configured_pubkey() {
        use tauri_plugin_updater::UpdaterExt;

        let endpoint = Url::parse(DEFAULT_UPDATER_ENDPOINT)
            .map_err(|e| format!("invalid default updater endpoint: {e}"))?;
        let updater = app
            .updater_builder()
            .pubkey(pubkey.to_string())
            .endpoints(vec![endpoint])
            .map_err(|e| format!("failed to configure updater endpoint: {e}"))?
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("failed to build updater: {e}"))?;

        match updater.check().await {
            Ok(Some(update)) => {
                let latest = update.version.clone();
                let notes = update.body.clone();
                Ok(UpdaterCheckResult {
                    configured: true,
                    current_version: current_version.to_string(),
                    latest_version: Some(latest.clone()),
                    update_available: true,
                    release_notes: notes,
                    download_url: Some(update.download_url.to_string()),
                    message: format!("Signed update v{latest} is ready to install."),
                })
            }
            Ok(None) => Ok(UpdaterCheckResult {
                configured: true,
                current_version: current_version.to_string(),
                latest_version: Some(current_version.to_string()),
                update_available: false,
                release_notes: None,
                download_url: None,
                message: format!("You are up to date (v{current_version})."),
            }),
            Err(e) => Err(format!("update check failed: {e}")),
        }
    } else {
        let _ = app;
        check_unsigned_manifest(current_version).await
    }
}

/// Require a compile-time Ed25519 updater public key before any in-app install.
pub fn ensure_signed_pubkey() -> Result<&'static str, String> {
    configured_pubkey().ok_or_else(|| UNSIGNED_INSTALL_ERR.to_string())
}

/// Download and install a verified update.
///
/// Always fails closed when `RELAY_UPDATER_PUBKEY` is not embedded at compile time.
pub async fn install_update(app: &AppHandle) -> Result<(), String> {
    let pubkey = ensure_signed_pubkey()?;

    use tauri_plugin_updater::UpdaterExt;

    let endpoint = Url::parse(DEFAULT_UPDATER_ENDPOINT)
        .map_err(|e| format!("invalid default updater endpoint: {e}"))?;
    let updater = app
        .updater_builder()
        .pubkey(pubkey.to_string())
        .endpoints(vec![endpoint])
        .map_err(|e| format!("failed to configure updater endpoint: {e}"))?
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| format!("failed to build updater: {e}"))?;

    let update = updater
        .check()
        .await
        .map_err(|e| format!("update check failed: {e}"))?
        .ok_or_else(|| "no update is currently available".to_string())?;

    update
        .download_and_install(|_chunk, _total| {}, || {})
        .await
        .map_err(|e| format!("failed to download or install signed update: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_newer_version_semver_cases() {
        assert!(is_newer_version("3.0.0", "3.0.1"));
        assert!(is_newer_version("3.0.0", "3.1.0"));
        assert!(is_newer_version("3.0.0", "4.0.0"));
        assert!(is_newer_version("3.0.0", "v3.0.1"));
        assert!(is_newer_version("v3.0.0", "3.0.1"));

        assert!(!is_newer_version("3.0.0", "3.0.0"));
        assert!(!is_newer_version("3.0.0", "v3.0.0"));
        assert!(!is_newer_version("3.0.1", "3.0.0"));
        assert!(!is_newer_version("3.1.0", "3.0.9"));

        // Prerelease ordering.
        assert!(is_newer_version("3.0.0-beta.1", "3.0.0"));
        assert!(is_newer_version("3.0.0-beta.1", "3.0.0-beta.2"));
        assert!(is_newer_version("3.0.0-alpha.9", "3.0.0-alpha.10"));
        assert!(is_newer_version("3.0.0-alpha.1", "3.0.0-beta.1"));
        assert!(!is_newer_version("3.0.0", "3.0.0-beta.1"));
        assert!(!is_newer_version("3.0.0-beta.2", "3.0.0-beta.1"));

        // Invalid inputs safely return false.
        assert!(!is_newer_version("3.0.0", "invalid"));
        assert!(!is_newer_version("not-semver", "3.0.1"));
    }

    #[test]
    fn parse_updater_manifest_valid_update() {
        let json = br#"{
            "version": "3.1.0",
            "notes": "Bug fixes and improvements",
            "platforms": {
                "darwin-aarch64": {
                    "url": "https://github.com/Alioth1017/relay-box/releases/download/v3.1.0/relay-box.app.tar.gz",
                    "signature": "dW50cnVzdGVkIGNvbW1lbnQ="
                }
            }
        }"#;
        let res = parse_updater_manifest(json, "3.0.0", "darwin-aarch64").expect("valid manifest");
        assert!(!res.configured);
        assert_eq!(res.current_version, "3.0.0");
        assert_eq!(res.latest_version.as_deref(), Some("3.1.0"));
        assert!(res.update_available);
        assert_eq!(
            res.release_notes.as_deref(),
            Some("Bug fixes and improvements")
        );
        assert!(res
            .download_url
            .as_deref()
            .is_some_and(|u| u.starts_with("https://")));
    }

    #[test]
    fn parse_updater_manifest_up_to_date_and_missing_platform() {
        let json = br#"{
            "version": "v3.0.0",
            "platforms": {
                "windows-x86_64": {
                    "url": "https://github.com/Alioth1017/relay-box/releases/download/v3.0.0/setup.exe"
                }
            }
        }"#;
        let res = parse_updater_manifest(json, "3.0.0", "linux-x86_64").expect("valid manifest");
        assert!(!res.update_available);
        assert_eq!(res.download_url, None);
    }

    #[test]
    fn parse_updater_manifest_rejects_malformed_and_non_https() {
        assert!(parse_updater_manifest(b"{not json", "3.0.0", "darwin-aarch64").is_err());

        let non_https = br#"{
            "version": "3.1.0",
            "platforms": {
                "darwin-aarch64": {
                    "url": "http://example.com/update.tar.gz"
                }
            }
        }"#;
        assert!(parse_updater_manifest(non_https, "3.0.0", "darwin-aarch64").is_err());

        let oversized = vec![b' '; MAX_MANIFEST_BYTES + 1];
        assert!(parse_updater_manifest(&oversized, "3.0.0", "darwin-aarch64").is_err());
    }

    #[test]
    fn unsigned_build_install_fails_closed() {
        if configured_pubkey().is_none() {
            assert_eq!(
                ensure_signed_pubkey().unwrap_err(),
                "In-app auto-install requires a signed release build with RELAY_UPDATER_PUBKEY; please download the update from GitHub Releases."
            );
        }
    }
}
