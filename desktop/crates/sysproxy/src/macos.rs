//! macOS system proxy backend using `/usr/sbin/networksetup`.

use crate::{ProxyBackend, ProxySnapshot, SysProxyError, SystemProxyConfig};

/// Parsed output from `networksetup -get*proxy`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SingleProxyOutput {
    pub enabled: bool,
    pub server: String,
    pub port: u16,
}

/// Parse active service names from `networksetup -listallnetworkservices`.
///
/// Skips the informational header line, blank lines, and `*`-prefixed disabled
/// services.
pub fn parse_network_services(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty() && !line.starts_with('*') && !line.starts_with("An asterisk")
        })
        .map(ToOwned::to_owned)
        .collect()
}

/// Parse `Enabled` / `Server` / `Port` fields from `networksetup -get*proxy`.
pub fn parse_proxy_output(output: &str) -> SingleProxyOutput {
    let mut parsed = SingleProxyOutput::default();
    for line in output.lines() {
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        match key.as_str() {
            "enabled" => parsed.enabled = val.eq_ignore_ascii_case("yes"),
            "server" => parsed.server = val.to_string(),
            "port" => parsed.port = val.parse::<u16>().unwrap_or(0),
            _ => {}
        }
    }
    parsed
}

/// Parse bypass domains from `networksetup -getproxybypassdomains`.
pub fn parse_bypass_output(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("There aren't any bypass domains"))
        .map(ToOwned::to_owned)
        .collect()
}

/// macOS `networksetup`-backed [`ProxyBackend`].
#[derive(Debug, Default)]
pub struct MacosBackend;

#[cfg(target_os = "macos")]
mod imp {
    use std::process::Command;

    use super::{parse_bypass_output, parse_network_services, parse_proxy_output};
    use crate::{ProxySnapshot, ServiceProxyState, SysProxyError, SystemProxyConfig};

    const NETWORKSETUP_BIN: &str = "/usr/sbin/networksetup";

    fn run_networksetup(args: &[&str]) -> Result<String, SysProxyError> {
        let out = Command::new(NETWORKSETUP_BIN).args(args).output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(SysProxyError::CommandFailed(format!(
                "networksetup {} failed: {detail}",
                args.join(" ")
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    fn list_services() -> Result<Vec<String>, SysProxyError> {
        let stdout = run_networksetup(&["-listallnetworkservices"])?;
        Ok(parse_network_services(&stdout))
    }

    fn set_proxy_state(flag: &str, service: &str, enabled: bool) -> Result<(), SysProxyError> {
        let state = if enabled { "on" } else { "off" };
        run_networksetup(&[flag, service, state])?;
        Ok(())
    }

    fn restore_single_proxy(
        set_flag: &str,
        state_flag: &str,
        service: &str,
        enabled: bool,
        host: &str,
        port: u16,
    ) -> Result<(), SysProxyError> {
        if !host.is_empty() && port > 0 {
            let port_str = port.to_string();
            run_networksetup(&[set_flag, service, host, &port_str])?;
        }
        set_proxy_state(state_flag, service, enabled)
    }

    pub(super) fn snapshot() -> Result<ProxySnapshot, SysProxyError> {
        let mut services = Vec::new();
        for service in list_services()? {
            let web = parse_proxy_output(&run_networksetup(&["-getwebproxy", &service])?);
            let secure = parse_proxy_output(&run_networksetup(&["-getsecurewebproxy", &service])?);
            let socks =
                parse_proxy_output(&run_networksetup(&["-getsocksfirewallproxy", &service])?);
            let bypass =
                parse_bypass_output(&run_networksetup(&["-getproxybypassdomains", &service])?);
            services.push(ServiceProxyState {
                service,
                web_enabled: web.enabled,
                web_host: web.server,
                web_port: web.port,
                secure_enabled: secure.enabled,
                secure_host: secure.server,
                secure_port: secure.port,
                socks_enabled: socks.enabled,
                socks_host: socks.server,
                socks_port: socks.port,
                bypass,
            });
        }
        Ok(ProxySnapshot::Macos { services })
    }

    pub(super) fn apply(cfg: &SystemProxyConfig) -> Result<(), SysProxyError> {
        let http_port = cfg.http_port.to_string();
        let socks_port = cfg.socks_port.to_string();
        let services = list_services()?;
        if services.is_empty() {
            return Err(SysProxyError::Platform(
                "no active macOS network services found".to_string(),
            ));
        }

        for service in services {
            run_networksetup(&["-setwebproxy", &service, &cfg.host, &http_port])?;
            run_networksetup(&["-setsecurewebproxy", &service, &cfg.host, &http_port])?;
            run_networksetup(&["-setsocksfirewallproxy", &service, &cfg.host, &socks_port])?;

            if cfg.bypass.is_empty() {
                run_networksetup(&["-setproxybypassdomains", &service, "Empty"])?;
            } else {
                let mut args: Vec<&str> = Vec::with_capacity(cfg.bypass.len() + 2);
                args.push("-setproxybypassdomains");
                args.push(&service);
                for entry in &cfg.bypass {
                    args.push(entry.as_str());
                }
                run_networksetup(&args)?;
            }

            set_proxy_state("-setwebproxystate", &service, true)?;
            set_proxy_state("-setsecurewebproxystate", &service, true)?;
            set_proxy_state("-setsocksfirewallproxystate", &service, true)?;
        }
        Ok(())
    }

    pub(super) fn restore(snapshot: &ProxySnapshot) -> Result<(), SysProxyError> {
        let ProxySnapshot::Macos { services } = snapshot else {
            return Ok(());
        };
        for st in services {
            restore_single_proxy(
                "-setwebproxy",
                "-setwebproxystate",
                &st.service,
                st.web_enabled,
                &st.web_host,
                st.web_port,
            )?;
            restore_single_proxy(
                "-setsecurewebproxy",
                "-setsecurewebproxystate",
                &st.service,
                st.secure_enabled,
                &st.secure_host,
                st.secure_port,
            )?;
            restore_single_proxy(
                "-setsocksfirewallproxy",
                "-setsocksfirewallproxystate",
                &st.service,
                st.socks_enabled,
                &st.socks_host,
                st.socks_port,
            )?;

            if st.bypass.is_empty() {
                run_networksetup(&["-setproxybypassdomains", &st.service, "Empty"])?;
            } else {
                let mut args: Vec<&str> = Vec::with_capacity(st.bypass.len() + 2);
                args.push("-setproxybypassdomains");
                args.push(&st.service);
                for entry in &st.bypass {
                    args.push(entry.as_str());
                }
                run_networksetup(&args)?;
            }
        }
        Ok(())
    }
}

impl ProxyBackend for MacosBackend {
    fn snapshot(&self) -> Result<ProxySnapshot, SysProxyError> {
        #[cfg(target_os = "macos")]
        {
            imp::snapshot()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(SysProxyError::Platform(
                "macOS backend is only available on macOS".to_string(),
            ))
        }
    }

    fn apply(&self, cfg: &SystemProxyConfig) -> Result<(), SysProxyError> {
        #[cfg(target_os = "macos")]
        {
            imp::apply(cfg)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = cfg;
            Err(SysProxyError::Platform(
                "macOS backend is only available on macOS".to_string(),
            ))
        }
    }

    fn restore(&self, snapshot: &ProxySnapshot) -> Result<(), SysProxyError> {
        #[cfg(target_os = "macos")]
        {
            imp::restore(snapshot)
        }
        #[cfg(not(target_os = "macos"))]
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
    fn parses_network_services_skipping_header_and_disabled() {
        let sample = "\
An asterisk (*) denotes that a network service is disabled.
Wi-Fi
*Thunderbolt Bridge
USB 10/100/1000 LAN

*iPhone USB
";
        assert_eq!(
            parse_network_services(sample),
            vec!["Wi-Fi", "USB 10/100/1000 LAN"]
        );
    }

    #[test]
    fn parses_proxy_output_enabled_and_disabled() {
        let enabled_out = "\
Enabled: Yes
Server: 127.0.0.1
Port: 21810
Authenticated Proxy Enabled: 0
";
        assert_eq!(
            parse_proxy_output(enabled_out),
            SingleProxyOutput {
                enabled: true,
                server: "127.0.0.1".to_string(),
                port: 21810,
            }
        );

        let disabled_out = "\
Enabled: No
Server:
Port: 0
";
        assert_eq!(
            parse_proxy_output(disabled_out),
            SingleProxyOutput {
                enabled: false,
                server: String::new(),
                port: 0,
            }
        );
    }

    #[test]
    fn parses_bypass_output_handles_empty_sentinel() {
        let empty = "There aren't any bypass domains set on Wi-Fi.\n";
        assert!(parse_bypass_output(empty).is_empty());

        let populated = "127.0.0.1\nlocalhost\n*.local\n\n";
        assert_eq!(
            parse_bypass_output(populated),
            vec!["127.0.0.1", "localhost", "*.local"]
        );
    }
}
