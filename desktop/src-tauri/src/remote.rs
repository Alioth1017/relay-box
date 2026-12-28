use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use reqwest::redirect::Policy;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use x509_parser::parse_x509_certificate;

use crate::config::{constant_time_eq, validate_remote_url, validate_spki_pin, RemoteNodeConfig};
use crate::supervisor::extract_session_cookie;

#[derive(Debug, Clone)]
struct NodeSession {
    cookie: String,
    csrf_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteNodeStatus {
    pub running: bool,
    pub regions_count: usize,
    pub version: String,
    pub cert_expires: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertProbeResult {
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
    pub spki_sha256: String,
    pub trusted_by_webpki: bool,
}

#[derive(Debug, Clone)]
struct ParsedCertMeta {
    subject: String,
    issuer: String,
    not_after: String,
    spki_sha256: String,
}

/// Extract leaf certificate metadata and SHA-256 hash of its DER SubjectPublicKeyInfo.
pub fn extract_cert_meta(cert_der: &[u8]) -> Result<(String, String, String, String), String> {
    let (_rem, cert) = parse_x509_certificate(cert_der)
        .map_err(|e| format!("failed to parse X.509 certificate: {e}"))?;
    let spki_der = cert.public_key().raw;
    let spki_sha256 = hex::encode(Sha256::digest(spki_der));
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let not_after = cert
        .validity()
        .not_after
        .to_rfc2822()
        .unwrap_or_else(|_| cert.validity().not_after.to_string());
    Ok((subject, issuer, not_after, spki_sha256))
}

/// Compute lowercase 64-hex SHA-256 of a leaf certificate's DER SubjectPublicKeyInfo.
pub fn compute_spki_sha256(cert_der: &[u8]) -> Result<String, String> {
    let (_rem, cert) = parse_x509_certificate(cert_der)
        .map_err(|e| format!("failed to parse X.509 certificate: {e}"))?;
    Ok(hex::encode(Sha256::digest(cert.public_key().raw)))
}

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // Keep pure-ring TLS provider so Windows/macOS/Linux CI builds stay free of cmake/nasm.
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn install_default_crypto_provider() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn webpki_root_store() -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(roots)
}

/// Custom rustls verifier enforcing a constant-time SPKI SHA-256 leaf pin.
#[derive(Debug)]
pub struct SpkiPinVerifier {
    expected_spki_hex: String,
}

impl SpkiPinVerifier {
    pub fn new(expected_spki_hex: &str) -> Result<Self, String> {
        let normalized = validate_spki_pin(expected_spki_hex).map_err(|e| e.to_string())?;
        Ok(Self {
            expected_spki_hex: normalized,
        })
    }
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = compute_spki_sha256(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if constant_time_eq(actual.as_bytes(), self.expected_spki_hex.as_bytes()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "SPKI SHA-256 pin mismatch",
                )))),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = ring_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, &algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = ring_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, &algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Probe-only verifier that captures leaf cert metadata & WebPKI trust result.
/// NEVER used for HTTP requests carrying credentials.
#[derive(Debug)]
struct ProbeCertVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    captured: Arc<StdMutex<Option<(ParsedCertMeta, bool)>>>,
}

impl ServerCertVerifier for ProbeCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let trusted = self
            .webpki
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .is_ok();
        let (subject, issuer, not_after, spki_sha256) = extract_cert_meta(end_entity.as_ref())
            .map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
        if let Ok(mut slot) = self.captured.lock() {
            *slot = Some((
                ParsedCertMeta {
                    subject,
                    issuer,
                    not_after,
                    spki_sha256,
                },
                trusted,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = ring_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, &algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = ring_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, &algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Inspect a remote HTTPS server's leaf certificate without sending any HTTP request or credentials.
pub async fn probe_remote_cert(raw_url: &str) -> Result<CertProbeResult, String> {
    let url = validate_remote_url(raw_url).map_err(|e| e.to_string())?;
    if url.scheme() != "https" {
        return Err("certificate probe requires an https:// URL".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "missing host".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = url.port_or_known_default().unwrap_or(443);

    let roots = webpki_root_store();
    let provider = ring_provider();
    let webpki = WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(&provider))
        .build()
        .map_err(|e| format!("failed to build WebPKI verifier: {e}"))?;
    let captured = Arc::new(StdMutex::new(None));
    let verifier = Arc::new(ProbeCertVerifier {
        webpki,
        captured: Arc::clone(&captured),
    });

    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name =
        ServerName::try_from(host.clone()).map_err(|e| format!("invalid server name: {e}"))?;

    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
        .await
        .map_err(|_| "TLS probe TCP connect timed out".to_string())?
        .map_err(|e| format!("TLS probe connect failed: {e}"))?;

    let _tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "TLS probe handshake timed out".to_string())?
        .map_err(|e| format!("TLS probe handshake failed: {e}"))?;

    let (meta, trusted) = captured
        .lock()
        .ok()
        .and_then(|s| s.clone())
        .ok_or_else(|| "server did not present a TLS certificate".to_string())?;

    Ok(CertProbeResult {
        subject: meta.subject,
        issuer: meta.issuer,
        not_after: meta.not_after,
        spki_sha256: meta.spki_sha256,
        trusted_by_webpki: trusted,
    })
}

fn build_node_client(pinned_spki_sha256: Option<&str>) -> Result<reqwest::Client, String> {
    let builder = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {e}"))?;

    let tls_cfg = if let Some(pin) = pinned_spki_sha256.filter(|s| !s.trim().is_empty()) {
        let verifier = Arc::new(SpkiPinVerifier::new(pin)?);
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let roots = webpki_root_store();
        builder
            .with_root_certificates((*roots).clone())
            .with_no_client_auth()
    };

    // Note: reqwest is built without the `cookies` feature, so no implicit cookie store exists.
    reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .use_preconfigured_tls(tls_cfg)
        .build()
        .map_err(|e| format!("failed to build remote HTTP client: {e}"))
}

/// Manages isolated in-memory sessions for remote relay-box nodes.
pub struct RemoteManager {
    sessions: Mutex<HashMap<String, NodeSession>>,
    statuses: Mutex<HashMap<String, RemoteNodeStatus>>,
}

impl RemoteManager {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            statuses: Mutex::new(HashMap::new()),
        }
    }

    pub async fn is_connected(&self, node_id: &str) -> bool {
        self.sessions.lock().await.contains_key(node_id)
    }

    pub async fn cached_status(&self, node_id: &str) -> Option<RemoteNodeStatus> {
        self.statuses.lock().await.get(node_id).cloned()
    }

    pub async fn remove_node(&self, node_id: &str) {
        self.sessions.lock().await.remove(node_id);
        self.statuses.lock().await.remove(node_id);
    }

    pub async fn login(
        &self,
        node: &RemoteNodeConfig,
        password: &str,
        totp_code: Option<&str>,
    ) -> Result<RemoteNodeStatus, String> {
        let client = build_node_client(node.pinned_spki_sha256.as_deref())?;
        let base = node.url.trim_end_matches('/');
        let url = format!("{base}/api/login");
        let resp = client
            .post(&url)
            .json(&json!({
                "password": password,
                "totp_code": totp_code.unwrap_or("").trim(),
            }))
            .send()
            .await
            .map_err(|e| format!("remote login failed: {e}"))?;

        let status_code = resp.status();
        let cookie = extract_session_cookie(resp.headers());
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid login response: {e}"))?;

        if !status_code.is_success() {
            let msg = body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("authentication failed");
            return Err(format!("HTTP {status_code}: {msg}"));
        }
        if body
            .get("totp_required")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err("2FA TOTP code is required".to_string());
        }
        if !body
            .get("authenticated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err("authentication rejected by remote node".to_string());
        }

        let cookie = cookie.ok_or_else(|| "missing relay_session cookie".to_string())?;
        let csrf_token = body
            .get("csrf_token")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if csrf_token.is_empty() {
            return Err("missing csrf_token in login response".to_string());
        }

        self.sessions
            .lock()
            .await
            .insert(node.id.clone(), NodeSession { cookie, csrf_token });

        match self.refresh(node).await {
            Ok(st) => Ok(st),
            Err(_) => {
                let fallback = RemoteNodeStatus {
                    running: true,
                    regions_count: 0,
                    version: String::new(),
                    cert_expires: String::new(),
                };
                self.statuses
                    .lock()
                    .await
                    .insert(node.id.clone(), fallback.clone());
                Ok(fallback)
            }
        }
    }

    pub async fn refresh(&self, node: &RemoteNodeConfig) -> Result<RemoteNodeStatus, String> {
        let sess = self
            .sessions
            .lock()
            .await
            .get(&node.id)
            .cloned()
            .ok_or_else(|| "remote node is locked; please sign in first".to_string())?;
        let client = build_node_client(node.pinned_spki_sha256.as_deref())?;
        let base = node.url.trim_end_matches('/');

        let resp = client
            .get(format!("{base}/api/status"))
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .send()
            .await
            .map_err(|e| format!("remote status request failed: {e}"))?;

        if resp.status().as_u16() == 401 {
            self.remove_node(&node.id).await;
            return Err("remote session expired; please sign in again".to_string());
        }
        if !resp.status().is_success() {
            return Err(format!(
                "remote /api/status returned HTTP {}",
                resp.status()
            ));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid remote status JSON: {e}"))?;

        let running = body
            .get("sing_box_pid")
            .and_then(Value::as_u64)
            .is_some_and(|p| p > 0);
        let regions_count = body
            .get("enabled_region_count")
            .or_else(|| body.get("region_count"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let cert_expires = body
            .get("cert")
            .and_then(|c| c.get("not_after"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let version = match client
            .get(format!("{base}/api/version"))
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .timeout(Duration::from_secs(5))
            .send()
            .await
        {
            Ok(vresp) if vresp.status().is_success() => vresp
                .json::<Value>()
                .await
                .ok()
                .and_then(|v| {
                    v.get("current_version")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_default(),
            _ => String::new(),
        };

        let status = RemoteNodeStatus {
            running,
            regions_count,
            version,
            cert_expires,
        };
        self.statuses
            .lock()
            .await
            .insert(node.id.clone(), status.clone());
        Ok(status)
    }

    pub async fn sync(&self, node: &RemoteNodeConfig) -> Result<(), String> {
        let sess = self
            .sessions
            .lock()
            .await
            .get(&node.id)
            .cloned()
            .ok_or_else(|| "remote node is locked; please sign in first".to_string())?;
        let client = build_node_client(node.pinned_spki_sha256.as_deref())?;
        let base = node.url.trim_end_matches('/');

        let resp = client
            .post(format!("{base}/api/sync"))
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .header("X-CSRF-Token", sess.csrf_token)
            .json(&json!({ "force_reload": false }))
            .send()
            .await
            .map_err(|e| format!("remote sync failed: {e}"))?;
        if resp.status().as_u16() == 401 {
            self.remove_node(&node.id).await;
            return Err("remote session expired".to_string());
        }
        if !resp.status().is_success() {
            return Err(format!("remote /api/sync returned HTTP {}", resp.status()));
        }
        Ok(())
    }

    pub async fn doctor(&self, node: &RemoteNodeConfig) -> Result<Value, String> {
        let sess = self
            .sessions
            .lock()
            .await
            .get(&node.id)
            .cloned()
            .ok_or_else(|| "remote node is locked; please sign in first".to_string())?;
        let client = build_node_client(node.pinned_spki_sha256.as_deref())?;
        let base = node.url.trim_end_matches('/');

        let resp = client
            .post(format!("{base}/api/doctor"))
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .header("X-CSRF-Token", sess.csrf_token)
            .json(&json!({}))
            .send()
            .await
            .map_err(|e| format!("remote doctor failed: {e}"))?;
        if resp.status().as_u16() == 401 {
            self.remove_node(&node.id).await;
            return Err("remote session expired".to_string());
        }
        if !resp.status().is_success() {
            return Err(format!(
                "remote /api/doctor returned HTTP {}",
                resp.status()
            ));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid doctor JSON: {e}"))?;
        Ok(body)
    }

    pub async fn fetch_subscription_url(&self, node: &RemoteNodeConfig) -> Result<String, String> {
        let sess = self
            .sessions
            .lock()
            .await
            .get(&node.id)
            .cloned()
            .ok_or_else(|| "remote node is locked; please sign in first".to_string())?;
        let client = build_node_client(node.pinned_spki_sha256.as_deref())?;
        let base = node.url.trim_end_matches('/');

        let resp = client
            .get(format!("{base}/api/export"))
            .header("Cookie", format!("relay_session={}", sess.cookie))
            .send()
            .await
            .map_err(|e| format!("remote export request failed: {e}"))?;
        if resp.status().as_u16() == 401 {
            self.remove_node(&node.id).await;
            return Err("remote session expired".to_string());
        }
        if !resp.status().is_success() {
            return Err(format!(
                "remote /api/export returned HTTP {}",
                resp.status()
            ));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid export JSON: {e}"))?;

        let sub_url = body
            .get("public_sub_urls")
            .and_then(|u| u.get("singbox").or_else(|| u.get("v2rayn")))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                body.get("public_sub_url")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .ok_or_else(|| "remote node has no ready public subscription URL".to_string())?;

        Ok(sub_url.to_string())
    }
}

impl Default for RemoteManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_pin_verifier_matches_and_rejects_self_signed_cert() {
        let mut params_a =
            rcgen::CertificateParams::new(vec!["node-a.example.com".into()]).expect("params A");
        params_a
            .distinguished_name
            .push(rcgen::DnType::CommonName, "node-a.example.com");
        let key_a = rcgen::KeyPair::generate().expect("key A");
        let cert_a = params_a.self_signed(&key_a).expect("generate cert A");

        let cert_b = rcgen::generate_simple_self_signed(vec!["node-b.example.com".into()])
            .expect("generate cert B");

        let der_a = cert_a.der();
        let der_b = cert_b.cert.der();
        let pin_a = compute_spki_sha256(der_a.as_ref()).expect("spki A");
        let pin_b = compute_spki_sha256(der_b.as_ref()).expect("spki B");
        assert_eq!(pin_a.len(), 64);
        assert_ne!(pin_a, pin_b);

        let (subject, issuer, not_after, extracted_pin) =
            extract_cert_meta(der_a.as_ref()).expect("meta A");
        assert!(
            subject.contains("node-a.example.com"),
            "unexpected subject: {subject}"
        );
        assert!(
            issuer.contains("node-a.example.com"),
            "unexpected issuer: {issuer}"
        );
        assert!(!not_after.is_empty());
        assert_eq!(extracted_pin, pin_a);

        let verifier = SpkiPinVerifier::new(&pin_a).expect("verifier");
        let sni = ServerName::try_from("node-a.example.com".to_string()).expect("sni");
        let now = UnixTime::now();

        assert!(verifier
            .verify_server_cert(der_a, &[], &sni, &[], now)
            .is_ok());
        assert!(verifier
            .verify_server_cert(der_b, &[], &sni, &[], now)
            .is_err());
    }

    #[test]
    fn spki_pin_verifier_rejects_bad_hex() {
        assert!(SpkiPinVerifier::new("not-a-pin").is_err());
        assert!(SpkiPinVerifier::new(&"zz".repeat(32)).is_err());
    }
}
