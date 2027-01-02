//! Shared IPC protocol types, framing, peer authentication, and TUN config
//! sanitization between the relay-box desktop app and the privileged TUN helper
//! daemon.

pub mod framing;
pub mod peer_auth;
pub mod sanitizer;

use serde::{Deserialize, Serialize};

/// Current wire protocol version for helper IPC messages.
pub const IPC_PROTOCOL_VERSION: u32 = 1;

/// Maximum accepted size of a `StartTun` JSON configuration payload (512 KiB).
pub const MAX_TUN_CONFIG_BYTES: usize = 512 * 1024;

/// Active ownership mode of the local `sing-box` core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoreMode {
    Stopped,
    User,
    HelperTun,
}

/// Snapshot of the local `sing-box` core lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStatus {
    pub mode: CoreMode,
    pub running: bool,
    pub pid: Option<u32>,
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_logs: Vec<String>,
}

impl Default for CoreStatus {
    fn default() -> Self {
        Self {
            mode: CoreMode::Stopped,
            running: false,
            pid: None,
            last_error: None,
            recent_logs: Vec::new(),
        }
    }
}

/// Platform capability report for running a TUN interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunCapabilities {
    pub capable: bool,
    pub platform_ok: bool,
    pub dev_tun_ok: bool,
    pub cap_net_admin_ok: bool,
    pub helper_installed: bool,
    pub reason: String,
}

/// Declarative request sent from the desktop app to the privileged helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperRequest {
    StartTun { config_json: String },
    StopTun,
    GetStatus,
    GetCapabilities,
}

/// Response returned by the privileged helper for a [`HelperRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HelperResponse {
    Ok {
        message: Option<String>,
        core: Option<CoreStatus>,
        capabilities: Option<TunCapabilities>,
    },
    Error {
        code: String,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_spec() {
        assert_eq!(IPC_PROTOCOL_VERSION, 1);
        assert_eq!(MAX_TUN_CONFIG_BYTES, 512 * 1024);
    }

    #[test]
    fn core_mode_serde_roundtrip() {
        for (mode, expected_json) in [
            (CoreMode::Stopped, "\"stopped\""),
            (CoreMode::User, "\"user\""),
            (CoreMode::HelperTun, "\"helper_tun\""),
        ] {
            let encoded = serde_json::to_string(&mode).expect("serialize CoreMode");
            assert_eq!(encoded, expected_json);
            let decoded: CoreMode = serde_json::from_str(&encoded).expect("deserialize CoreMode");
            assert_eq!(decoded, mode);
        }
    }

    #[test]
    fn core_status_default_and_roundtrip() {
        let default_status = CoreStatus::default();
        assert_eq!(default_status.mode, CoreMode::Stopped);
        assert!(!default_status.running);
        assert_eq!(default_status.pid, None);
        assert_eq!(default_status.last_error, None);

        let running = CoreStatus {
            mode: CoreMode::HelperTun,
            running: true,
            pid: Some(4242),
            last_error: Some("transient warning".to_string()),
            recent_logs: vec!["line 1".to_string()],
        };
        let encoded = serde_json::to_string(&running).expect("serialize CoreStatus");
        let decoded: CoreStatus = serde_json::from_str(&encoded).expect("deserialize CoreStatus");
        assert_eq!(decoded, running);

        // Backward compatibility: older helpers omit `recent_logs`.
        let legacy: CoreStatus = serde_json::from_str(
            r#"{"mode":"stopped","running":false,"pid":null,"last_error":null}"#,
        )
        .expect("deserialize legacy CoreStatus");
        assert!(legacy.recent_logs.is_empty());
    }

    #[test]
    fn tun_capabilities_roundtrip() {
        let caps = TunCapabilities {
            capable: true,
            platform_ok: true,
            dev_tun_ok: true,
            cap_net_admin_ok: false,
            helper_installed: true,
            reason: String::new(),
        };
        let encoded = serde_json::to_string(&caps).expect("serialize TunCapabilities");
        let decoded: TunCapabilities =
            serde_json::from_str(&encoded).expect("deserialize TunCapabilities");
        assert_eq!(decoded, caps);
    }

    #[test]
    fn helper_request_roundtrip_and_tags() {
        let requests = [
            (
                HelperRequest::StartTun {
                    config_json: "{\"inbounds\":[]}".to_string(),
                },
                "start_tun",
            ),
            (HelperRequest::StopTun, "stop_tun"),
            (HelperRequest::GetStatus, "get_status"),
            (HelperRequest::GetCapabilities, "get_capabilities"),
        ];

        for (req, expected_op) in requests {
            let value = serde_json::to_value(&req).expect("serialize HelperRequest");
            assert_eq!(value.get("op").and_then(|v| v.as_str()), Some(expected_op));
            let decoded: HelperRequest =
                serde_json::from_value(value).expect("deserialize HelperRequest");
            assert_eq!(decoded, req);
        }
    }

    #[test]
    fn helper_response_roundtrip_and_tags() {
        let ok_resp = HelperResponse::Ok {
            message: Some("started".to_string()),
            core: Some(CoreStatus {
                mode: CoreMode::HelperTun,
                running: true,
                pid: Some(1234),
                last_error: None,
                recent_logs: Vec::new(),
            }),
            capabilities: Some(TunCapabilities {
                capable: true,
                platform_ok: true,
                dev_tun_ok: true,
                cap_net_admin_ok: true,
                helper_installed: true,
                reason: String::new(),
            }),
        };
        let ok_value = serde_json::to_value(&ok_resp).expect("serialize ok HelperResponse");
        assert_eq!(ok_value.get("status").and_then(|v| v.as_str()), Some("ok"));
        let decoded_ok: HelperResponse =
            serde_json::from_value(ok_value).expect("deserialize ok HelperResponse");
        assert_eq!(decoded_ok, ok_resp);

        let err_resp = HelperResponse::Error {
            code: "config_rejected".to_string(),
            message: "payload exceeds limit".to_string(),
        };
        let err_value = serde_json::to_value(&err_resp).expect("serialize err HelperResponse");
        assert_eq!(
            err_value.get("status").and_then(|v| v.as_str()),
            Some("error")
        );
        let decoded_err: HelperResponse =
            serde_json::from_value(err_value).expect("deserialize err HelperResponse");
        assert_eq!(decoded_err, err_resp);
    }
}
