"""Portable settings loading, validation, and runtime path resolution."""

from __future__ import annotations

import copy
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_SETTINGS_CACHE_LOCK = threading.Lock()
_SETTINGS_CACHE: dict[tuple[str, int, int, int, str, str], dict[str, Any]] = {}

REPO_ROOT = Path(__file__).resolve().parent.parent
SETTINGS_SCHEMA_VERSION = 1
DNS_MODES = ("local", "custom")
DNS_STRATEGIES = ("", "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only")
TUIC_CONGESTION_CONTROLS = ("bbr", "cubic", "new_reno")
_DNS_SCHEMES = frozenset({"https", "tls", "udp"})

DEFAULT_PROTOCOLS = [
    "anytls",
    "vless",
    "hysteria2",
    "tuic",
    "trojan",
    "vmess",
    "shadowsocks",
]

DEFAULT_EXCLUDE_REGEX = (
    r"(?i)(剩余流量|套餐到期|过期时间|官网|重置|流量重置|expire|traffic|notice)"
)
SUB_RULE_TEMPLATES = ("minimal", "cn_direct")
SUB_CUSTOM_RULE_TYPES = ("domain", "domain_suffix", "domain_keyword", "ip_cidr")
SUB_CUSTOM_RULE_POLICIES = ("proxy", "direct", "reject")
MAX_SUB_CUSTOM_RULES = 100
_DOMAIN_KEYWORD_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CUSTOM_RULE_CTRL_RE = re.compile(r"[\r\n\x00\u0085\u2028\u2029\[\]=;,/]")

PROTOCOL_ALIASES = {
    "hy2": "hysteria2",
    "hysteria": "hysteria2",
    "ss": "shadowsocks",
    "shadowsocks2022": "shadowsocks",
}

TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
RESERVED_TAGS = {"auto", "direct", "block", "dns", "dns-out", "tun"}
TUN_STACKS = ("mixed", "system", "gvisor")
DEFAULT_TUN_EXCLUDE_ADDRESSES = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
)
DEFAULT_DESKTOP_TUN_EXCLUDE_ADDRESSES = tuple(
    dict.fromkeys(
        (
            *DEFAULT_TUN_EXCLUDE_ADDRESSES,
            "::1/128",
            "fe80::/10",
            "fc00::/7",
            "224.0.0.0/4",
            "ff00::/8",
        )
    )
)
FORBIDDEN_TUN_IFACE_PREFIXES = (
    "eth",
    "ens",
    "enp",
    "eno",
    "docker",
    "br-",
    "wg",
    "tailscale",
    "veth",
    "tunl",
)
FORBIDDEN_TUN_IFACES = {"lo"}
TUN_IFACE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,14}$")
_CAP_NET_ADMIN_BIT = 1 << 12
HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
MAX_REGEX_LENGTH = 512
ALLOWED_PROXY_SCHEMES = {"http", "https", "socks5", "socks5h"}
_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog"}
_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("fd00:ec2::254"),
}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_SUB_TOKEN_RE = re.compile(r"/sub/[^/\s?#\"'&]+")
_PORTAL_TOKEN_RE = re.compile(r"/portal/[^/\s?#\"'&]+")
_QUERY_SECRET_RE = re.compile(
    r"([?&](?:token|key|secret|password|pass|auth|access_token|api_key)=)[^&\s\"'#]+",
    re.IGNORECASE,
)
_URL_AUTH_RE = re.compile(r"((?:https?|socks5h?|socks4a?)://)[^\s/@\"']+:[^\s/@\"']+@")
_AUTH_HEADER_RE = re.compile(r"(Authorization:\s*(?:Bearer|Basic)\s+)\S+", re.IGNORECASE)
_SESSION_COOKIE_RE = re.compile(r"(relay_session=)[^;\s\"']+", re.IGNORECASE)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
)
_TELEGRAM_BOT_RE = re.compile(r"(/bot)[0-9]+:[A-Za-z0-9_-]{20,}")
TELEGRAM_BOT_TOKEN_RE = re.compile(r"^\d{5,16}:[A-Za-z0-9_-]{20,128}$")


def validate_telegram_bot_token(token: str) -> str:
    """Validate a Telegram Bot API token strictly to prevent URL path/query injection."""
    if not isinstance(token, str):
        raise ValueError("Invalid Telegram bot_token type")
    if any(ch in token for ch in ("\r", "\n", "\x00")):
        raise ValueError("Telegram bot_token must not contain control characters")
    val = token.strip()
    if not val:
        raise ValueError("Telegram bot_token must not be empty")
    if any(ch.isspace() or ch in {"/", "?", "#"} for ch in val) or not TELEGRAM_BOT_TOKEN_RE.match(val):
        raise ValueError("Invalid Telegram bot_token format (expected '<digits>:<token>')")
    return val


def curl_escape(val: str) -> str:
    """Escape a value for safe embedding inside a double-quoted curl -K config string."""
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")


def format_url_host(host: str) -> str:
    """Wrap bare IPv6 literals in brackets for valid URI authority formatting."""
    clean = str(host or "").strip()
    if clean.startswith("[") and clean.endswith("]"):
        return clean
    try:
        ip_obj = ipaddress.ip_address(clean)
        if isinstance(ip_obj, ipaddress.IPv6Address):
            return f"[{clean}]"
    except ValueError:
        pass
    return clean


def validate_proxy_url(proxy_url: str, label: str = "fetch_proxy") -> str:
    """Validate an optional HTTP(S) or SOCKS5(H) proxy URL."""
    val = str(proxy_url or "").strip()
    if not val:
        return ""
    if val.startswith("-") or "\x00" in val or any(ch.isspace() for ch in val):
        raise ValueError(f"{label} must not start with '-' or contain whitespace or control characters")
    parsed = urlsplit(val)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if scheme not in ALLOWED_PROXY_SCHEMES or not host:
        raise ValueError(
            f"{label} must use one of {sorted(ALLOWED_PROXY_SCHEMES)} with a valid host"
        )
    if host in _METADATA_HOSTS:
        raise ValueError(f"{label} must not target metadata hosts")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{label} has an invalid port") from exc
    eff_port = port if port is not None else (443 if scheme == "https" else 80 if scheme == "http" else 1080)
    if (host == "localhost" or host.endswith(".localhost")) and get_admin_enabled() and eff_port == get_admin_port():
        raise ValueError(f"{label} must not target local Admin Console port")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        norm_ip = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
        if (
            norm_ip in _METADATA_IPS
            or norm_ip.is_link_local
            or norm_ip.is_unspecified
            or norm_ip.is_multicast
            or norm_ip.is_reserved
        ):
            raise ValueError(f"{label} must not target metadata/link-local/unspecified IP")
        if norm_ip.is_loopback and get_admin_enabled() and eff_port == get_admin_port():
            raise ValueError(f"{label} must not target local Admin Console port")
    return val


def redact_sensitive_text(text: str) -> str:
    """Redact subscription/portal path tokens, sensitive query parameters, URL creds, auth headers, cookies, bot tokens, and keys."""
    if (
        "/sub/" not in text
        and "/portal/" not in text
        and "/bot" not in text
        and "://" not in text
        and "=" not in text
        and "PRIVATE KEY" not in text
        and "auth" not in text.lower()
    ):
        return text
    redacted = _PEM_PRIVATE_KEY_RE.sub("<redacted-private-key>", text)
    redacted = _TELEGRAM_BOT_RE.sub(r"\1<redacted>", redacted)
    redacted = _SUB_TOKEN_RE.sub("/sub/<redacted>", redacted)
    redacted = _PORTAL_TOKEN_RE.sub("/portal/<redacted>", redacted)
    redacted = _QUERY_SECRET_RE.sub(r"\1<redacted>", redacted)
    redacted = _URL_AUTH_RE.sub(r"\1<redacted>@", redacted)
    redacted = _AUTH_HEADER_RE.sub(r"\1<redacted>", redacted)
    redacted = _SESSION_COOKIE_RE.sub(r"\1<redacted>", redacted)
    return redacted


def _validate_hostname(value: str, label: str) -> str:
    val = value.strip()
    if not val or len(val) > 253:
        raise ValueError(f"{label} must be a valid hostname or IP address, got {value!r}")
    try:
        ipaddress.ip_address(val)
        return val
    except ValueError:
        pass
    labels = val.rstrip(".").split(".")
    if not labels or not all(HOSTNAME_LABEL_RE.match(part) for part in labels):
        raise ValueError(f"{label} must be a valid hostname or IP address, got {value!r}")
    return val


def _validate_email(value: str, label: str) -> str:
    val = value.strip()
    if not val or len(val) > 254 or not EMAIL_RE.match(val):
        raise ValueError(f"{label} must be a valid email address, got {value!r}")
    return val


def normalize_protocol_name(name: str) -> str:
    """Normalize protocol alias to canonical sing-box outbound type."""
    lowered = name.strip().lower()
    return PROTOCOL_ALIASES.get(lowered, lowered)


def get_data_dir(cli_override: Path | None = None) -> Path:
    """Resolve runtime data directory path."""
    if cli_override is not None:
        return cli_override.expanduser().resolve()
    env_dir = os.environ.get("RELAY_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    if sys.platform != "win32":
        docker_default = Path("/data")
        if docker_default.exists():
            return docker_default
    return (REPO_ROOT / "data").resolve()


def get_sing_box_bin() -> Path:
    """Resolve sing-box binary path."""
    env_bin = os.environ.get("SING_BOX_BIN", "").strip()
    if env_bin:
        return Path(env_bin).expanduser()
    bin_name = "sing-box.exe" if sys.platform == "win32" else "sing-box"
    found = shutil.which(bin_name)
    if found:
        return Path(found)
    if sys.platform != "win32":
        usr_local = Path("/usr/local/bin/sing-box")
        if usr_local.exists():
            return usr_local
    return REPO_ROOT / "bin" / bin_name


def get_admin_enabled() -> bool:
    """Return whether the embedded Web Admin console is enabled."""
    val = os.environ.get("ADMIN_ENABLED", "true").strip().lower()
    return val not in {"0", "false", "no", "off"}


def get_admin_port() -> int:
    """Resolve Web Admin listen port from environment (default 20890)."""
    raw = os.environ.get("ADMIN_PORT", "20890").strip()
    return _parse_port(raw or 20890, "ADMIN_PORT")


def get_admin_host() -> str:
    """Resolve Web Admin listen host from environment (default 127.0.0.1 for safety)."""
    val = os.environ.get("ADMIN_HOST", "127.0.0.1").strip()
    return val or "127.0.0.1"


def is_public_admin_allowed_in_tun_mode() -> bool:
    """Return True when ALLOW_PUBLIC_ADMIN_IN_TUN_MODE explicitly opts in."""
    val = os.environ.get("ALLOW_PUBLIC_ADMIN_IN_TUN_MODE", "").strip().lower()
    return val in {"1", "true", "yes"}


def check_tun_environment() -> dict[str, Any]:
    """Check TUN runtime prerequisites (external desktop helper or Linux 3-gate check).

    When both RELAY_EXTERNAL_SINGBOX_URL and RELAY_EXTERNAL_SINGBOX_TOKEN are set,
    strictly validates a loopback http:// URL and queries GET /tun/capability.
    Otherwise requires:
      1. sys.platform == "linux"
      2. /dev/net/tun exists, is a character device, and can be opened O_RDWR
      3. /proc/self/status CapEff hex mask has bit 12 (CAP_NET_ADMIN) set
    """
    ext_url = os.environ.get("RELAY_EXTERNAL_SINGBOX_URL", "").strip()
    ext_token = os.environ.get("RELAY_EXTERNAL_SINGBOX_TOKEN", "").strip()
    if ext_url or ext_token:
        def _ext_fail(reason: str, *, helper_installed: bool = False) -> dict[str, Any]:
            return {
                "capable": False,
                "platform_ok": False,
                "dev_tun_ok": False,
                "cap_net_admin_ok": False,
                "reason": reason,
                "helper_installed": helper_installed,
            }

        if not (ext_url and ext_token):
            return _ext_fail(
                "Both RELAY_EXTERNAL_SINGBOX_URL and RELAY_EXTERNAL_SINGBOX_TOKEN must be set together"
            )
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in ext_url):
            return _ext_fail("RELAY_EXTERNAL_SINGBOX_URL contains invalid whitespace or control characters")
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in ext_token):
            return _ext_fail("RELAY_EXTERNAL_SINGBOX_TOKEN contains invalid whitespace or control characters")
        parsed = urlsplit(ext_url)
        if parsed.scheme.lower() != "http":
            return _ext_fail("RELAY_EXTERNAL_SINGBOX_URL must use http:// loopback URL")
        if parsed.username is not None or parsed.password is not None:
            return _ext_fail("RELAY_EXTERNAL_SINGBOX_URL must not contain userinfo credentials")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            return _ext_fail("RELAY_EXTERNAL_SINGBOX_URL must not include path, query, or fragment")
        host = (parsed.hostname or "").strip()
        if host not in {"127.0.0.1", "::1"}:
            return _ext_fail("RELAY_EXTERNAL_SINGBOX_URL must target loopback 127.0.0.1 or [::1]")
        try:
            port = parsed.port
        except ValueError:
            return _ext_fail("RELAY_EXTERNAL_SINGBOX_URL has an invalid port")
        if port is None or not (1 <= port <= 65535):
            return _ext_fail("RELAY_EXTERNAL_SINGBOX_URL must specify a valid port (1..65535)")

        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection(host, port, timeout=1.5)
            conn.request(
                "GET",
                "/tun/capability",
                headers={"Authorization": f"Bearer {ext_token}"},
            )
            resp = conn.getresponse()
            body = resp.read(65536)
        except (OSError, http.client.HTTPException) as exc:
            return _ext_fail(f"External TUN capability check failed: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

        if resp.status != 200:
            return _ext_fail(f"External TUN capability endpoint returned HTTP {resp.status}")
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return _ext_fail(f"External TUN capability endpoint returned invalid JSON: {exc}")
        if not isinstance(payload, dict):
            return _ext_fail("External TUN capability endpoint returned non-object JSON")
        capable = bool(payload.get("capable", False))
        return {
            "capable": capable,
            "platform_ok": bool(payload.get("platform_ok", capable)),
            "dev_tun_ok": bool(payload.get("dev_tun_ok", capable)),
            "cap_net_admin_ok": bool(payload.get("cap_net_admin_ok", capable)),
            "reason": "" if capable else str(payload.get("reason") or "TUN capability unavailable"),
            "helper_installed": bool(payload.get("helper_installed", False)),
        }

    dev_path = "/dev/net/tun"
    proc_status = Path("/proc/self/status")

    platform_ok = sys.platform == "linux"
    dev_tun_ok = False
    cap_net_admin_ok = False
    reasons: list[str] = []

    if not platform_ok:
        reasons.append(
            f"TUN mode is only supported on Linux hosts (current platform: {sys.platform})"
        )
    else:
        try:
            st = os.stat(dev_path)
        except OSError as exc:
            reasons.append(f"/dev/net/tun is unavailable ({exc})")
        else:
            if not stat.S_ISCHR(st.st_mode):
                reasons.append("/dev/net/tun is not a character device")
            else:
                try:
                    fd = os.open(dev_path, os.O_RDWR)
                except OSError as exc:
                    reasons.append(f"Cannot open /dev/net/tun read/write ({exc})")
                else:
                    os.close(fd)
                    dev_tun_ok = True

        try:
            status_text = proc_status.read_text(encoding="utf-8")
        except OSError as exc:
            reasons.append(f"Cannot read /proc/self/status ({exc})")
        else:
            cap_eff_hex = ""
            for line in status_text.splitlines():
                if line.startswith("CapEff:"):
                    cap_eff_hex = line.split(":", 1)[1].strip()
                    break
            if not cap_eff_hex:
                reasons.append("CapEff entry missing from /proc/self/status")
            else:
                try:
                    cap_eff = int(cap_eff_hex, 16)
                except ValueError:
                    reasons.append(
                        f"Invalid CapEff value in /proc/self/status: {cap_eff_hex!r}"
                    )
                else:
                    if cap_eff & _CAP_NET_ADMIN_BIT:
                        cap_net_admin_ok = True
                    else:
                        reasons.append(
                            "Missing CAP_NET_ADMIN capability (bit 12 not set in CapEff)"
                        )

    capable = platform_ok and dev_tun_ok and cap_net_admin_ok
    return {
        "capable": capable,
        "platform_ok": platform_ok,
        "dev_tun_ok": dev_tun_ok,
        "cap_net_admin_ok": cap_net_admin_ok,
        "reason": "" if capable else "; ".join(reasons),
    }


def check_tun_activation_allowed(settings: dict[str, Any]) -> tuple[bool, str, str]:
    """Check whether activating a settings dict with tun_enabled=True is allowed.

    Returns (allowed, zh_error_message, en_error_message).
    """
    if not settings.get("tun_enabled", False):
        return (True, "", "")
    if get_admin_host() == "0.0.0.0" and not is_public_admin_allowed_in_tun_mode():
        return (
            False,
            "TUN 模式禁止在 ADMIN_HOST=0.0.0.0 下启用（防止管理端暴露公网）。请设置 ADMIN_BIND_IP=127.0.0.1（推荐）或显式设置 ALLOW_PUBLIC_ADMIN_IN_TUN_MODE=true。",
            "Refusing to enable TUN mode with ADMIN_HOST=0.0.0.0 (would expose Web Admin on public interfaces). Set ADMIN_BIND_IP=127.0.0.1 (recommended) or explicitly set ALLOW_PUBLIC_ADMIN_IN_TUN_MODE=true.",
        )
    tun_env = check_tun_environment()
    if not tun_env["capable"]:
        reason = str(tun_env["reason"] or "TUN prerequisites not met")
        return (
            False,
            f"当前运行环境不支持 TUN 模式: {reason}",
            f"TUN mode is not supported in this runtime environment: {reason}",
        )
    return (True, "", "")


def get_runtime_dir() -> Path:
    """Resolve directory for ephemeral supervisor PID/state/log files."""
    env_dir = os.environ.get("RELAY_RUNTIME_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
        return Path(base) / "relay-box" / "run"
    return Path("/tmp")


def get_pid_file() -> Path:
    return get_runtime_dir() / "relay-supervisor.pid"


def get_state_file() -> Path:
    return get_runtime_dir() / "relay-state.json"


def get_log_file() -> Path:
    return get_runtime_dir() / "relay.log"


def _parse_int(value: Any, label: str) -> int:
    if isinstance(value, (bool, float)):
        raise ValueError(f"{label} must be an integer, got {value!r}")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be an integer, got {value!r}") from exc


def _parse_port(value: Any, label: str) -> int:
    port = _parse_int(value, label)
    if not (1 <= port <= 65535):
        raise ValueError(f"{label} must be between 1 and 65535, got {port}")
    return port


def _validate_regex(pattern: str, label: str) -> str:
    if pattern:
        if len(pattern) > MAX_REGEX_LENGTH:
            raise ValueError(f"{label} exceeds maximum length ({MAX_REGEX_LENGTH} chars)")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"{label} is not a valid regular expression: {exc}") from exc
    return pattern


def validate_dns_server_url(raw_url: str, label: str = "dns_remote", *, allow_empty: bool = False) -> str:
    """Validate a custom DNS server URL (https://, tls://, or udp://) blocking SSRF targets."""
    val = str(raw_url or "").strip()
    if not val:
        if allow_empty:
            return ""
        raise ValueError(f"{label} must not be empty")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in val):
        raise ValueError(f"{label} must not contain whitespace or control characters")
    parsed = urlsplit(val)
    scheme = parsed.scheme.lower()
    if scheme not in _DNS_SCHEMES:
        raise ValueError(f"{label} must use https://, tls://, or udp://")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{label} must not contain credentials")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError(f"{label} must include a valid host")
    if host == "localhost" or host.endswith(".localhost") or host in _METADATA_HOSTS:
        raise ValueError(f"{label} must not target localhost or metadata hosts")
    _validate_hostname(host, label)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{label} has an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"{label} port must be between 1 and 65535")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        norm_ip = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
        if (
            norm_ip in _METADATA_IPS
            or norm_ip.is_loopback
            or norm_ip.is_link_local
            or norm_ip.is_unspecified
            or norm_ip.is_multicast
            or norm_ip.is_reserved
        ):
            raise ValueError(f"{label} must not target loopback/link-local/metadata/reserved IP")
    return val


def _normalize_node_list(raw_list: Any, label: str, *, max_items: int) -> list[str]:
    if raw_list is None:
        return []
    if not isinstance(raw_list, list):
        raise ValueError(f"{label} must be a list of strings")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_list:
        val = str(item or "").replace("\r", "").replace("\n", "").replace("\x00", "").strip()
        if not val:
            continue
        if len(val) > 200:
            raise ValueError(f"{label} entry exceeds 200 characters")
        if val not in seen:
            seen.add(val)
            out.append(val)
            if len(out) > max_items:
                raise ValueError(f"{label} exceeds maximum of {max_items} entries")
    return out


def default_settings_template() -> dict[str, Any]:
    """Return a clean starter settings dict for Web Setup Mode."""
    return {
        "schema_version": SETTINGS_SCHEMA_VERSION,
        "desktop_client_mode": False,
        "domain": "relay.example.com",
        "sni": "www.apple.com",
        "public_vless_enabled": True,
        "public_vless_port": 20820,
        "sub_server_enabled": True,
        "sub_port": 20880,
        "lan_auto_port": 20810,
        "lan_auto_remark": "relay-自动测速",
        "lan_listen": "0.0.0.0",
        "lan_auth_enabled": True,
        "acme_email": "admin@example.com",
        "sync_interval_minutes": 60,
        "fetch_timeout_seconds": 15,
        "fetch_user_agent": "v2rayN/7.0",
        "fetch_proxy": "",
        "default_protocols": list(DEFAULT_PROTOCOLS),
        "default_sub_url": "",
        "default_exclude_regex": DEFAULT_EXCLUDE_REGEX,
        "sub_rule_template": "minimal",
        "sub_custom_rules": [],
        "clash_api_port": 20891,
        "public_hy2_enabled": False,
        "public_hy2_port": 20821,
        "public_hy2_mport_enabled": False,
        "public_hy2_mport_start": 20000,
        "public_hy2_mport_end": 30000,
        "public_hy2_hop_interval": 30,
        "public_hy2_up_mbps": 100,
        "public_hy2_down_mbps": 100,
        "public_hy2_masquerade": "",
        "public_ws_enabled": False,
        "public_ws_mode": "tls",
        "public_ws_port": 20822,
        "public_ws_path": "/ws",
        "public_ws_host": "",
        "public_ws_public_port": 443,
        "dns_mode": "local",
        "dns_remote": "https://1.1.1.1/dns-query",
        "dns_direct": "udp://223.5.5.5:53",
        "dns_strategy": "",
        "public_anytls_enabled": False,
        "public_anytls_port": 20823,
        "public_tuic_enabled": False,
        "public_tuic_port": 20824,
        "public_tuic_congestion": "bbr",
        "public_resolve_private_block": False,
        "failover_enabled": False,
        "failover_interval_seconds": 60,
        "failover_threshold": 3,
        "failover_timeout_ms": 5000,
        "metrics_enabled": False,
        "portal_enabled": False,
        "tun_enabled": False,
        "tun_interface_name": "rb-tun0",
        "tun_address": "198.18.0.1/30",
        "tun_address_v6": "",
        "tun_mtu": 1500,
        "tun_stack": "mixed",
        "tun_auto_route": False,
        "tun_strict_route": False,
        "tun_route_exclude_address": list(DEFAULT_TUN_EXCLUDE_ADDRESSES),
        "tun_outbound": "auto",
        "exit_nodes": [],
        "rule_set_source": "sagernet",
        "rule_sets": [],
        "route_rules": [],
        "regions": [
            {
                "tag": "us",
                "enabled": True,
                "remark": "relay-US",
                "lan_port": 20811,
                "sub_url": "",
                "protocols": list(DEFAULT_PROTOCOLS),
                "node_regex": "",
                "exclude_regex": DEFAULT_EXCLUDE_REGEX,
                "top_n": 1,
                "detour_exit": "",
                "pinned_nodes": [],
                "blocked_nodes": [],
            }
        ],
    }


def desktop_settings_template() -> dict[str, Any]:
    """Return a clean desktop client starter settings dict (loopback-only, CN Direct, dual-stack TUN)."""
    from app.rulesets import BUILTIN_RULE_SETS_MAP

    tpl = default_settings_template()
    tpl.update(
        {
            "desktop_client_mode": True,
            "domain": "127.0.0.1",
            "lan_listen": "127.0.0.1",
            "lan_auth_enabled": False,
            "public_vless_enabled": False,
            "sub_server_enabled": False,
            "lan_auto_port": 21810,
            "clash_api_port": 21891,
            "sub_port": 21880,
            "dns_mode": "custom",
            "dns_remote": "https://1.1.1.1/dns-query",
            "dns_direct": "udp://223.5.5.5:53",
            "dns_strategy": "prefer_ipv4",
            "tun_interface_name": "auto",
            "tun_address": "172.19.0.1/30",
            "tun_address_v6": "fdfe:dcba:9876::1/126",
            "tun_stack": "gvisor" if sys.platform == "win32" else "mixed",
            "tun_auto_route": True,
            "tun_strict_route": True,
            "tun_route_exclude_address": list(DEFAULT_DESKTOP_TUN_EXCLUDE_ADDRESSES),
            "rule_sets": [
                {
                    "id": "cn-geosite",
                    "name": "China Domains (CN)",
                    "url": BUILTIN_RULE_SETS_MAP["geosite-cn"]["url"],
                    "format": "binary",
                    "update_interval": "24h",
                    "download_detour": "auto",
                },
                {
                    "id": "cn-geoip",
                    "name": "China IPs (CN)",
                    "url": BUILTIN_RULE_SETS_MAP["geoip-cn"]["url"],
                    "format": "binary",
                    "update_interval": "24h",
                    "download_detour": "auto",
                },
            ],
            "route_rules": [
                {
                    "id": "non-cn-proxy",
                    "name": "Non-CN Proxy (!CN)",
                    "enabled": True,
                    "domains": [],
                    "rule_sets": ["geosite-geolocation-not-cn"],
                    "outbound": "auto",
                },
                {
                    "id": "cn-direct",
                    "name": "CN Direct",
                    "enabled": True,
                    "domains": [],
                    "rule_sets": ["cn-geosite", "cn-geoip"],
                    "outbound": "direct",
                },
            ],
        }
    )
    tpl["regions"][0]["lan_port"] = 21811
    tpl["regions"][0]["top_n"] = 5
    return tpl


def validate_settings_dict(raw: Any, source_label: str = "settings.json") -> dict[str, Any]:
    """Validate and normalize a settings dictionary."""
    if not isinstance(raw, dict):
        raise ValueError(f"{source_label} must contain a JSON object")

    raw_schema = raw.get("schema_version")
    if raw_schema is None:
        schema_version = 1
    elif isinstance(raw_schema, bool) or not isinstance(raw_schema, int):
        raise ValueError("schema_version must be an integer")
    elif raw_schema < 1 or raw_schema > SETTINGS_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported schema_version {raw_schema}; supported: 1..{SETTINGS_SCHEMA_VERSION}"
        )
    else:
        schema_version = raw_schema

    required_str = ("domain", "sni", "lan_auto_remark")
    for key in required_str:
        val = str(raw.get(key) or "").strip()
        if not val:
            raise ValueError(f"{source_label} missing required non-empty field: {key}")

    desktop_client_mode = raw.get("desktop_client_mode", False)
    if not isinstance(desktop_client_mode, bool):
        raise ValueError("desktop_client_mode must be a boolean")
    lan_auth_enabled = raw.get("lan_auth_enabled", True)
    if not isinstance(lan_auth_enabled, bool):
        raise ValueError("lan_auth_enabled must be a boolean")
    public_vless_enabled = raw.get("public_vless_enabled", True)
    if not isinstance(public_vless_enabled, bool):
        raise ValueError("public_vless_enabled must be a boolean")
    sub_server_enabled = raw.get("sub_server_enabled", True)
    if not isinstance(sub_server_enabled, bool):
        raise ValueError("sub_server_enabled must be a boolean")

    public_vless_port = _parse_port(raw.get("public_vless_port"), "public_vless_port")
    sub_port = _parse_port(raw.get("sub_port"), "sub_port")
    lan_auto_port = _parse_port(raw.get("lan_auto_port"), "lan_auto_port")

    raw_default_protocols = raw.get("default_protocols")
    if raw_default_protocols is None:
        default_protocols = list(DEFAULT_PROTOCOLS)
    elif isinstance(raw_default_protocols, list) and len(raw_default_protocols) > 0:
        default_protocols = [
            normalize_protocol_name(str(p)) for p in raw_default_protocols if str(p).strip()
        ]
        if not default_protocols:
            raise ValueError("default_protocols must contain at least one protocol")
    else:
        raise ValueError("default_protocols must be a non-empty list of strings")

    default_sub_url = str(raw.get("default_sub_url") or "").strip()
    if "default_exclude_regex" in raw and raw["default_exclude_regex"] is not None:
        default_exclude_regex = str(raw["default_exclude_regex"])
    else:
        default_exclude_regex = DEFAULT_EXCLUDE_REGEX
    _validate_regex(default_exclude_regex, "default_exclude_regex")

    raw_regions = raw.get("regions")
    if not isinstance(raw_regions, list) or len(raw_regions) == 0:
        raise ValueError(f"{source_label} must define a non-empty 'regions' list")

    raw_clash_port = raw.get("clash_api_port", 20891)
    if raw_clash_port is None or raw_clash_port == "":
        clash_api_port = 20891
    else:
        clash_api_port = _parse_int(raw_clash_port, "clash_api_port")
        if clash_api_port != 0 and not (1 <= clash_api_port <= 65535):
            raise ValueError(f"clash_api_port must be 0 (disabled) or 1..65535, got {clash_api_port}")

    public_hy2_enabled = raw.get("public_hy2_enabled", False)
    if not isinstance(public_hy2_enabled, bool):
        raise ValueError("public_hy2_enabled must be a boolean")
    raw_hy2_port = raw.get("public_hy2_port", 20821)
    public_hy2_port = _parse_port(20821 if raw_hy2_port is None or raw_hy2_port == "" else raw_hy2_port, "public_hy2_port")
    public_hy2_mport_enabled = raw.get("public_hy2_mport_enabled", False)
    if not isinstance(public_hy2_mport_enabled, bool):
        raise ValueError("public_hy2_mport_enabled must be a boolean")
    raw_mport_start = raw.get("public_hy2_mport_start", 20000)
    public_hy2_mport_start = _parse_int(
        20000 if raw_mport_start is None or raw_mport_start == "" else raw_mport_start,
        "public_hy2_mport_start",
    )
    raw_mport_end = raw.get("public_hy2_mport_end", 30000)
    public_hy2_mport_end = _parse_int(
        30000 if raw_mport_end is None or raw_mport_end == "" else raw_mport_end,
        "public_hy2_mport_end",
    )
    raw_hop_interval = raw.get("public_hy2_hop_interval", 30)
    public_hy2_hop_interval = _parse_int(
        30 if raw_hop_interval is None or raw_hop_interval == "" else raw_hop_interval,
        "public_hy2_hop_interval",
    )
    if not (1024 <= public_hy2_mport_start < public_hy2_mport_end <= 65535):
        raise ValueError(
            "public_hy2_mport range must satisfy 1024 <= start < end <= 65535"
        )
    mport_span = public_hy2_mport_end - public_hy2_mport_start + 1
    if not (10 <= mport_span <= 20000):
        raise ValueError(
            f"public_hy2_mport range span must be between 10 and 20000 ports (got {mport_span})"
        )
    if not (10 <= public_hy2_hop_interval <= 3600):
        raise ValueError("public_hy2_hop_interval must be between 10 and 3600 seconds")
    raw_hy2_up = raw.get("public_hy2_up_mbps", 100)
    public_hy2_up_mbps = _parse_int(100 if raw_hy2_up is None or raw_hy2_up == "" else raw_hy2_up, "public_hy2_up_mbps")
    if not (1 <= public_hy2_up_mbps <= 10000):
        raise ValueError("public_hy2_up_mbps must be between 1 and 10000")
    raw_hy2_down = raw.get("public_hy2_down_mbps", 100)
    public_hy2_down_mbps = _parse_int(100 if raw_hy2_down is None or raw_hy2_down == "" else raw_hy2_down, "public_hy2_down_mbps")
    if not (1 <= public_hy2_down_mbps <= 10000):
        raise ValueError("public_hy2_down_mbps must be between 1 and 10000")

    public_ws_enabled = raw.get("public_ws_enabled", False)
    if not isinstance(public_ws_enabled, bool):
        raise ValueError("public_ws_enabled must be a boolean")
    public_ws_mode = str(raw.get("public_ws_mode") or "tls").strip().lower()
    if public_ws_mode not in {"tls", "reverse_proxy"}:
        raise ValueError("public_ws_mode must be 'tls' or 'reverse_proxy'")
    raw_ws_port = raw.get("public_ws_port", 20822)
    public_ws_port = _parse_port(20822 if raw_ws_port is None or raw_ws_port == "" else raw_ws_port, "public_ws_port")
    public_ws_path = str(raw.get("public_ws_path") or "/ws").strip()
    if not re.match(r"^/[A-Za-z0-9/_-]{1,127}$", public_ws_path):
        raise ValueError("public_ws_path must match ^/[A-Za-z0-9/_-]{1,127}$")
    raw_ws_host = str(raw.get("public_ws_host") or "").strip()
    public_ws_host = _validate_hostname(raw_ws_host, "public_ws_host") if raw_ws_host else ""
    raw_ws_pub_port = raw.get("public_ws_public_port", 443)
    public_ws_public_port = _parse_port(
        443 if raw_ws_pub_port is None or raw_ws_pub_port == "" else raw_ws_pub_port,
        "public_ws_public_port",
    )

    dns_mode = str(raw.get("dns_mode") or "local").strip().lower()
    if dns_mode not in DNS_MODES:
        raise ValueError(f"dns_mode must be one of {list(DNS_MODES)}")
    raw_dns_remote = str(raw.get("dns_remote") or "").strip()
    dns_remote = validate_dns_server_url(
        raw_dns_remote,
        "dns_remote",
        allow_empty=(dns_mode != "custom"),
    )
    dns_direct = validate_dns_server_url(
        str(raw.get("dns_direct") or "").strip(),
        "dns_direct",
        allow_empty=True,
    )
    dns_strategy = str(raw.get("dns_strategy") or "").strip().lower()
    if dns_strategy not in DNS_STRATEGIES:
        raise ValueError(f"dns_strategy must be one of {list(DNS_STRATEGIES)}")

    public_anytls_enabled = raw.get("public_anytls_enabled", False)
    if not isinstance(public_anytls_enabled, bool):
        raise ValueError("public_anytls_enabled must be a boolean")
    raw_anytls_port = raw.get("public_anytls_port", 20823)
    public_anytls_port = _parse_port(
        20823 if raw_anytls_port is None or raw_anytls_port == "" else raw_anytls_port,
        "public_anytls_port",
    )

    public_tuic_enabled = raw.get("public_tuic_enabled", False)
    if not isinstance(public_tuic_enabled, bool):
        raise ValueError("public_tuic_enabled must be a boolean")
    raw_tuic_port = raw.get("public_tuic_port", 20824)
    public_tuic_port = _parse_port(
        20824 if raw_tuic_port is None or raw_tuic_port == "" else raw_tuic_port,
        "public_tuic_port",
    )
    public_tuic_congestion = str(raw.get("public_tuic_congestion") or "bbr").strip().lower()
    if public_tuic_congestion not in TUIC_CONGESTION_CONTROLS:
        raise ValueError(f"public_tuic_congestion must be one of {list(TUIC_CONGESTION_CONTROLS)}")

    public_resolve_private_block = raw.get("public_resolve_private_block", False)
    if not isinstance(public_resolve_private_block, bool):
        raise ValueError("public_resolve_private_block must be a boolean")

    failover_enabled = raw.get("failover_enabled", False)
    if not isinstance(failover_enabled, bool):
        raise ValueError("failover_enabled must be a boolean")
    raw_fo_int = raw.get("failover_interval_seconds", 60)
    failover_interval_seconds = _parse_int(60 if raw_fo_int is None or raw_fo_int == "" else raw_fo_int, "failover_interval_seconds")
    if not (15 <= failover_interval_seconds <= 3600):
        raise ValueError("failover_interval_seconds must be between 15 and 3600")
    raw_fo_thr = raw.get("failover_threshold", 3)
    failover_threshold = _parse_int(3 if raw_fo_thr is None or raw_fo_thr == "" else raw_fo_thr, "failover_threshold")
    if not (1 <= failover_threshold <= 10):
        raise ValueError("failover_threshold must be between 1 and 10")
    raw_fo_to = raw.get("failover_timeout_ms", 5000)
    failover_timeout_ms = _parse_int(5000 if raw_fo_to is None or raw_fo_to == "" else raw_fo_to, "failover_timeout_ms")
    if not (500 <= failover_timeout_ms <= 15000):
        raise ValueError("failover_timeout_ms must be between 500 and 15000")

    metrics_enabled = raw.get("metrics_enabled", False)
    if not isinstance(metrics_enabled, bool):
        raise ValueError("metrics_enabled must be a boolean")
    portal_enabled = raw.get("portal_enabled", False)
    if not isinstance(portal_enabled, bool):
        raise ValueError("portal_enabled must be a boolean")

    tun_enabled = raw.get("tun_enabled", False)
    if not isinstance(tun_enabled, bool):
        raise ValueError("tun_enabled must be a boolean")
    tun_interface_name = str(raw.get("tun_interface_name") or "rb-tun0").strip()
    if tun_interface_name.lower() == "auto":
        tun_interface_name = "auto"
    else:
        if not TUN_IFACE_RE.match(tun_interface_name):
            raise ValueError(
                f"tun_interface_name must match {TUN_IFACE_RE.pattern!r}, got {tun_interface_name!r}"
            )
        tun_iface_lower = tun_interface_name.lower()
        if tun_iface_lower in FORBIDDEN_TUN_IFACES or any(
            tun_iface_lower.startswith(prefix) for prefix in FORBIDDEN_TUN_IFACE_PREFIXES
        ):
            raise ValueError(
                f"tun_interface_name {tun_interface_name!r} uses a forbidden system or VPN interface name"
            )
    tun_address = str(raw.get("tun_address") or "198.18.0.1/30").strip()
    if "/" not in tun_address:
        raise ValueError(f"tun_address must be a valid CIDR (e.g. '198.18.0.1/30'), got {tun_address!r}")
    try:
        tun_net = ipaddress.ip_network(tun_address, strict=False)
        tun_iface_ip = ipaddress.ip_interface(tun_address).ip
    except ValueError as exc:
        raise ValueError(f"tun_address must be a valid IPv4/IPv6 CIDR, got {tun_address!r}") from exc
    if tun_net.prefixlen == 0:
        raise ValueError(f"tun_address must not be a /0 catch-all prefix, got {tun_address!r}")
    if (
        tun_iface_ip.is_unspecified
        or tun_iface_ip.is_multicast
        or tun_net.network_address.is_unspecified
        or tun_net.network_address.is_multicast
    ):
        raise ValueError(f"tun_address must not use an unspecified or multicast address, got {tun_address!r}")
    tun_address_v6 = str(raw.get("tun_address_v6") or "").strip()
    if tun_address_v6:
        if "/" not in tun_address_v6:
            raise ValueError(
                f"tun_address_v6 must be a valid IPv6 CIDR (e.g. 'fdfe:dcba:9876::1/126'), got {tun_address_v6!r}"
            )
        try:
            tun_v6_iface = ipaddress.IPv6Interface(tun_address_v6)
        except ValueError as exc:
            raise ValueError(
                f"tun_address_v6 must be a valid IPv6 CIDR, got {tun_address_v6!r}"
            ) from exc
        if tun_v6_iface.network.prefixlen == 0:
            raise ValueError(f"tun_address_v6 must not be a /0 catch-all prefix, got {tun_address_v6!r}")
        if (
            tun_v6_iface.ip.is_unspecified
            or tun_v6_iface.ip.is_multicast
            or tun_v6_iface.network.network_address.is_unspecified
            or tun_v6_iface.network.network_address.is_multicast
        ):
            raise ValueError(
                f"tun_address_v6 must not use an unspecified or multicast address, got {tun_address_v6!r}"
            )
    raw_tun_mtu = raw.get("tun_mtu", 1500)
    tun_mtu = _parse_int(1500 if raw_tun_mtu is None or raw_tun_mtu == "" else raw_tun_mtu, "tun_mtu")
    if not (1280 <= tun_mtu <= 9000):
        raise ValueError(f"tun_mtu must be between 1280 and 9000, got {tun_mtu}")
    tun_stack = str(raw.get("tun_stack") or "mixed").strip().lower()
    if tun_stack not in TUN_STACKS:
        raise ValueError(f"tun_stack must be one of {list(TUN_STACKS)}, got {tun_stack!r}")
    tun_auto_route = raw.get("tun_auto_route", False)
    if not isinstance(tun_auto_route, bool):
        raise ValueError("tun_auto_route must be a boolean")
    tun_strict_route = raw.get("tun_strict_route", False)
    if not isinstance(tun_strict_route, bool):
        raise ValueError("tun_strict_route must be a boolean")
    raw_tun_excl = raw.get("tun_route_exclude_address")
    if raw_tun_excl is None:
        tun_route_exclude_address = list(DEFAULT_TUN_EXCLUDE_ADDRESSES)
    else:
        if not isinstance(raw_tun_excl, list):
            raise ValueError("tun_route_exclude_address must be a list of CIDR strings")
        tun_route_exclude_address = []
        seen_excl: set[str] = set()
        for entry_raw in raw_tun_excl:
            if not isinstance(entry_raw, str):
                raise ValueError("tun_route_exclude_address entries must be strings")
            entry = entry_raw.strip()
            if not entry:
                continue
            if "/" not in entry:
                raise ValueError(
                    f"tun_route_exclude_address entry must be a valid CIDR, got {entry!r}"
                )
            try:
                excl_net = ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(
                    f"tun_route_exclude_address entry is not a valid CIDR: {entry!r}"
                ) from exc
            norm_excl = str(excl_net)
            if norm_excl not in seen_excl:
                seen_excl.add(norm_excl)
                tun_route_exclude_address.append(norm_excl)
                if len(tun_route_exclude_address) > 32:
                    raise ValueError("tun_route_exclude_address cannot exceed 32 entries")
    tun_outbound = str(raw.get("tun_outbound") or "auto").strip().lower()
    public_hy2_masquerade = str(raw.get("public_hy2_masquerade") or "").strip()
    if public_hy2_masquerade:
        if any(ch.isspace() for ch in public_hy2_masquerade) or "\x00" in public_hy2_masquerade:
            raise ValueError("public_hy2_masquerade must not contain whitespace or control characters")
        m_parsed = urlsplit(public_hy2_masquerade)
        m_host = (m_parsed.hostname or "").strip().lower().rstrip(".")
        if m_parsed.scheme.lower() != "https" or not m_host:
            raise ValueError("public_hy2_masquerade must be a valid https:// URL")
        if m_parsed.username or m_parsed.password:
            raise ValueError("public_hy2_masquerade must not embed userinfo credentials")
        if m_host == "localhost" or m_host.endswith(".localhost") or m_host in _METADATA_HOSTS:
            raise ValueError("public_hy2_masquerade must not target loopback/metadata hosts")
        try:
            m_ip = ipaddress.ip_address(m_host)
        except ValueError:
            m_ip = None
        if m_ip is not None:
            norm_m_ip = getattr(m_ip, "ipv4_mapped", None) or m_ip
            if (
                norm_m_ip in _METADATA_IPS
                or (isinstance(norm_m_ip, ipaddress.IPv4Address) and norm_m_ip in _CGNAT_NET)
                or norm_m_ip.is_private
                or norm_m_ip.is_loopback
                or norm_m_ip.is_link_local
                or norm_m_ip.is_unspecified
                or norm_m_ip.is_reserved
                or norm_m_ip.is_multicast
            ):
                raise ValueError(
                    "public_hy2_masquerade must not target private/loopback/link-local/metadata/CGNAT IP"
                )
        else:
            try:
                m_infos = socket.getaddrinfo(m_host, None)
            except OSError:
                m_infos = []
            for m_info in m_infos:
                m_addr = str(m_info[4][0]).split("%", 1)[0]
                try:
                    resolved_m_ip = ipaddress.ip_address(m_addr)
                except ValueError:
                    continue
                norm_m_ip = getattr(resolved_m_ip, "ipv4_mapped", None) or resolved_m_ip
                if (
                    norm_m_ip in _METADATA_IPS
                    or (isinstance(norm_m_ip, ipaddress.IPv4Address) and norm_m_ip in _CGNAT_NET)
                    or norm_m_ip.is_private
                    or norm_m_ip.is_loopback
                    or norm_m_ip.is_link_local
                    or norm_m_ip.is_unspecified
                    or norm_m_ip.is_reserved
                    or norm_m_ip.is_multicast
                ):
                    raise ValueError(
                        "public_hy2_masquerade host resolves to private/loopback/link-local/metadata/CGNAT IP"
                    )

    used_tags: set[str] = set()
    used_ports: dict[int, str] = {}
    if get_admin_enabled():
        used_ports[get_admin_port()] = "ADMIN_PORT"
    active_port_checks: list[tuple[int, str]] = []
    if public_vless_enabled:
        active_port_checks.append((public_vless_port, "public_vless_port"))
    if sub_server_enabled:
        active_port_checks.append((sub_port, "sub_port"))
    active_port_checks.append((lan_auto_port, "lan_auto_port"))
    for p, name in active_port_checks:
        if p in used_ports:
            raise ValueError(f"Port conflict: {name} ({p}) already used by {used_ports[p]}")
        used_ports[p] = name
    if public_hy2_enabled:
        if public_hy2_port in used_ports:
            raise ValueError(
                f"Port conflict: public_hy2_port ({public_hy2_port}) already used by {used_ports[public_hy2_port]}"
            )
        used_ports[public_hy2_port] = "public_hy2_port"
    if public_ws_enabled:
        if public_ws_port in used_ports:
            raise ValueError(
                f"Port conflict: public_ws_port ({public_ws_port}) already used by {used_ports[public_ws_port]}"
            )
        used_ports[public_ws_port] = "public_ws_port"
    if public_anytls_enabled:
        if public_anytls_port in used_ports:
            raise ValueError(
                f"Port conflict: public_anytls_port ({public_anytls_port}) already used by {used_ports[public_anytls_port]}"
            )
        used_ports[public_anytls_port] = "public_anytls_port"
    if public_tuic_enabled:
        if public_hy2_enabled and public_tuic_port == public_hy2_port:
            raise ValueError(
                f"Port conflict: public_tuic_port ({public_tuic_port}) conflicts with public_hy2_port"
            )
        if public_tuic_port in used_ports:
            raise ValueError(
                f"Port conflict: public_tuic_port ({public_tuic_port}) already used by {used_ports[public_tuic_port]}"
            )
        used_ports[public_tuic_port] = "public_tuic_port"
    if clash_api_port > 0:
        if clash_api_port in used_ports:
            raise ValueError(
                f"Port conflict: clash_api_port ({clash_api_port}) already used by {used_ports[clash_api_port]}"
            )
        used_ports[clash_api_port] = "clash_api_port"

    regions: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_regions):
        if not isinstance(item, dict):
            raise ValueError(f"regions[{idx}] must be an object")

        tag = str(item.get("tag") or "").strip().lower()
        if not tag or not TAG_RE.match(tag):
            raise ValueError(
                f"regions[{idx}].tag must match {TAG_RE.pattern!r}, got {item.get('tag')!r}"
            )
        if tag in RESERVED_TAGS:
            raise ValueError(f"regions[{idx}].tag {tag!r} is reserved")
        if tag in used_tags:
            raise ValueError(f"Duplicate region tag: {tag!r}")
        used_tags.add(tag)

        lan_port = _parse_port(item.get("lan_port"), f"regions[{idx}].lan_port")
        if lan_port in used_ports:
            raise ValueError(
                f"Port conflict: regions[{idx}].lan_port ({lan_port}) already used by {used_ports[lan_port]}"
            )
        used_ports[lan_port] = f"regions[{idx}]({tag})"

        sub_url = str(item.get("sub_url") or "").strip() or default_sub_url
        if not sub_url and not desktop_client_mode:
            raise ValueError(
                f"regions[{idx}]({tag}) requires 'sub_url' (or set top-level 'default_sub_url')"
            )

        remark = str(item.get("remark") or f"relay-{tag}").strip()

        raw_protocols = item.get("protocols")
        if raw_protocols is None:
            protocols = list(default_protocols)
        elif isinstance(raw_protocols, list) and len(raw_protocols) > 0:
            protocols = [
                normalize_protocol_name(str(p)) for p in raw_protocols if str(p).strip()
            ]
            if not protocols:
                raise ValueError(f"regions[{idx}]({tag}).protocols cannot be empty")
        else:
            raise ValueError(f"regions[{idx}]({tag}).protocols must be a non-empty list")

        node_regex = _validate_regex(
            str(item.get("node_regex") or ""), f"regions[{idx}]({tag}).node_regex"
        )
        if "exclude_regex" in item and item["exclude_regex"] is not None:
            exclude_regex = str(item["exclude_regex"])
        else:
            exclude_regex = default_exclude_regex
        _validate_regex(exclude_regex, f"regions[{idx}]({tag}).exclude_regex")

        if "enabled" in item:
            if not isinstance(item["enabled"], bool):
                raise ValueError(f"regions[{idx}]({tag}).enabled must be a boolean")
            enabled = item["enabled"]
        else:
            enabled = True

        raw_top_n = item.get("top_n", 1)
        top_n = _parse_int(1 if raw_top_n is None or raw_top_n == "" else raw_top_n, f"regions[{idx}]({tag}).top_n")
        if not (1 <= top_n <= 5):
            raise ValueError(f"regions[{idx}]({tag}).top_n must be between 1 and 5, got {top_n}")
        detour_exit = str(item.get("detour_exit") or "").strip().lower()
        pinned_nodes = _normalize_node_list(
            item.get("pinned_nodes"), f"regions[{idx}]({tag}).pinned_nodes", max_items=20
        )
        blocked_nodes = _normalize_node_list(
            item.get("blocked_nodes"), f"regions[{idx}]({tag}).blocked_nodes", max_items=100
        )

        regions.append(
            {
                "tag": tag,
                "enabled": enabled,
                "inbound_tag": f"in-{tag}",
                "lan_port": lan_port,
                "remark": remark,
                "sub_url": sub_url,
                "protocols": protocols,
                "node_regex": node_regex,
                "exclude_regex": exclude_regex,
                "top_n": top_n,
                "detour_exit": detour_exit,
                "pinned_nodes": pinned_nodes,
                "blocked_nodes": blocked_nodes,
            }
        )

    enabled_tags = {str(r["tag"]) for r in regions if r["enabled"]}
    if not enabled_tags:
        raise ValueError(f"{source_label} must have at least one enabled region")

    if public_hy2_mport_enabled:
        reserved_ports: list[tuple[int, str]] = [
            (get_admin_port(), "ADMIN_PORT"),
            (lan_auto_port, "lan_auto_port"),
        ]
        if public_vless_enabled:
            reserved_ports.append((public_vless_port, "public_vless_port"))
        if sub_server_enabled:
            reserved_ports.append((sub_port, "sub_port"))
        if public_hy2_enabled:
            reserved_ports.append((public_hy2_port, "public_hy2_port"))
        if public_ws_enabled:
            reserved_ports.append((public_ws_port, "public_ws_port"))
        if public_anytls_enabled:
            reserved_ports.append((public_anytls_port, "public_anytls_port"))
        if public_tuic_enabled:
            reserved_ports.append((public_tuic_port, "public_tuic_port"))
        if clash_api_port > 0:
            reserved_ports.append((clash_api_port, "clash_api_port"))
        for r in regions:
            reserved_ports.append((int(r["lan_port"]), f"regions({r['tag']}).lan_port"))
        for rport, rlabel in reserved_ports:
            if public_hy2_mport_start <= rport <= public_hy2_mport_end:
                raise ValueError(
                    f"public_hy2_mport range {public_hy2_mport_start}-{public_hy2_mport_end} "
                    f"overlaps with {rlabel} ({rport})"
                )

    if tun_enabled:
        if dns_mode != "custom":
            raise ValueError(
                "TUN mode requires dns_mode='custom' (dns_mode='local' is forbidden to prevent DNS routing loops)"
            )
        if tun_outbound != "auto" and tun_outbound not in enabled_tags:
            raise ValueError(
                f"tun_outbound {tun_outbound!r} must be 'auto' or an enabled region tag"
            )
    elif tun_outbound != "auto" and tun_outbound not in used_tags:
        raise ValueError(
            f"tun_outbound {tun_outbound!r} must be 'auto' or a configured region tag"
        )

    sync_interval = _parse_int(raw.get("sync_interval_minutes", 60), "sync_interval_minutes")
    if sync_interval < 0:
        raise ValueError("sync_interval_minutes must be >= 0")
    fetch_timeout = _parse_int(raw.get("fetch_timeout_seconds", 15), "fetch_timeout_seconds")
    if not (1 <= fetch_timeout <= 120):
        raise ValueError("fetch_timeout_seconds must be between 1 and 120")
    fetch_proxy = validate_proxy_url(str(raw.get("fetch_proxy") or "").strip(), "fetch_proxy")

    all_public_disabled = not any(
        (
            public_vless_enabled,
            public_hy2_enabled,
            public_ws_enabled,
            public_anytls_enabled,
            public_tuic_enabled,
        )
    )
    raw_domain = str(raw["domain"]).strip()
    if all_public_disabled and raw_domain.lower() in {"127.0.0.1", "localhost"}:
        domain = raw_domain.lower()
    else:
        domain = _validate_hostname(raw_domain, "domain")
    sni = _validate_hostname(str(raw["sni"]), "sni")
    raw_acme_email = str(raw.get("acme_email") or "").strip()
    if raw_acme_email:
        acme_email = _validate_email(raw_acme_email, "acme_email")
    elif all_public_disabled and domain == "localhost":
        acme_email = "admin@example.com"
    else:
        try:
            ipaddress.ip_address(domain)
            acme_email = "admin@example.com"
        except ValueError:
            acme_email = _validate_email(f"admin@{domain}", "acme_email")
    fetch_user_agent = str(raw.get("fetch_user_agent") or "v2rayN/7.0").strip()
    if "\r" in fetch_user_agent or "\n" in fetch_user_agent:
        raise ValueError("fetch_user_agent must not contain CR/LF characters")
    lan_listen = str(raw.get("lan_listen") or "0.0.0.0").strip() or "0.0.0.0"
    try:
        parsed_lan_listen = ipaddress.ip_address(lan_listen)
    except ValueError as exc:
        raise ValueError(f"lan_listen must be a valid IP address, got {lan_listen!r}") from exc
    if not lan_auth_enabled and parsed_lan_listen not in {
        ipaddress.IPv4Address("127.0.0.1"),
        ipaddress.IPv6Address("::1"),
    }:
        raise ValueError(
            f"lan_auth_enabled=False requires loopback lan_listen ('127.0.0.1' or '::1'), got {lan_listen!r}"
        )

    raw_tpl = str(raw.get("sub_rule_template") or "minimal").strip().lower()
    if raw_tpl not in SUB_RULE_TEMPLATES:
        raise ValueError(
            f"sub_rule_template must be one of {list(SUB_RULE_TEMPLATES)}, got {raw.get('sub_rule_template')!r}"
        )

    # Validate optional structured custom client routing rules (closed schema, additive v2.2)
    raw_custom_rules = raw.get("sub_custom_rules")
    sub_custom_rules: list[dict[str, str]] = []
    if raw_custom_rules is not None:
        if not isinstance(raw_custom_rules, list):
            raise ValueError("sub_custom_rules must be a list")
        if len(raw_custom_rules) > MAX_SUB_CUSTOM_RULES:
            raise ValueError(f"sub_custom_rules cannot exceed {MAX_SUB_CUSTOM_RULES} entries")
        _allowed_rule_keys = {"type", "value", "policy"}
        for idx, entry in enumerate(raw_custom_rules):
            if not isinstance(entry, dict):
                raise ValueError(f"sub_custom_rules[{idx}] must be an object")
            extra_keys = set(entry.keys()) - _allowed_rule_keys
            if extra_keys:
                raise ValueError(
                    f"sub_custom_rules[{idx}] contains unsupported keys: {sorted(extra_keys)}"
                )
            rtype = str(entry.get("type") or "").strip().lower()
            if rtype not in SUB_CUSTOM_RULE_TYPES:
                raise ValueError(
                    f"sub_custom_rules[{idx}].type must be one of {list(SUB_CUSTOM_RULE_TYPES)}, got {entry.get('type')!r}"
                )
            rpolicy = str(entry.get("policy") or "").strip().lower()
            if rpolicy not in SUB_CUSTOM_RULE_POLICIES:
                raise ValueError(
                    f"sub_custom_rules[{idx}].policy must be one of {list(SUB_CUSTOM_RULE_POLICIES)}, got {entry.get('policy')!r}"
                )
            raw_val = entry.get("value")
            if not isinstance(raw_val, str):
                raise ValueError(f"sub_custom_rules[{idx}].value must be a string")
            if any(ch in raw_val for ch in ("\r", "\n", "\x00", "\u0085", "\u2028", "\u2029")):
                raise ValueError(f"sub_custom_rules[{idx}].value contains forbidden control/newline characters")
            rval = raw_val.strip()
            if not rval or any(ch.isspace() for ch in rval):
                raise ValueError(f"sub_custom_rules[{idx}].value must be non-empty without whitespace")
            if rtype in {"domain", "domain_suffix"}:
                if _CUSTOM_RULE_CTRL_RE.search(rval) or ":" in rval or "://" in rval or len(rval) > 253:
                    raise ValueError(f"sub_custom_rules[{idx}].value is not a valid domain")
                norm_domain = rval.lower().rstrip(".")
                try:
                    ipaddress.ip_address(norm_domain)
                except ValueError:
                    pass
                else:
                    raise ValueError(
                        f"sub_custom_rules[{idx}].value must be a domain name (use ip_cidr for IP literals)"
                    )
                labels = norm_domain.split(".")
                if not norm_domain or not all(HOSTNAME_LABEL_RE.match(part) for part in labels):
                    raise ValueError(f"sub_custom_rules[{idx}].value is not a valid domain: {rval!r}")
                rval = norm_domain
            elif rtype == "domain_keyword":
                if not _DOMAIN_KEYWORD_RE.match(rval):
                    raise ValueError(
                        f"sub_custom_rules[{idx}].value must match {_DOMAIN_KEYWORD_RE.pattern!r}"
                    )
            else:
                if any(ch in rval for ch in ("[", "]", "=", ";", ",")):
                    raise ValueError(f"sub_custom_rules[{idx}].value contains forbidden characters")
                try:
                    net = ipaddress.ip_network(rval, strict=False)
                except ValueError as exc:
                    raise ValueError(
                        f"sub_custom_rules[{idx}].value must be a valid IP/CIDR: {rval!r}"
                    ) from exc
                if net.prefixlen == 0:
                    raise ValueError(f"sub_custom_rules[{idx}].value must not be a /0 prefix")
                rval = str(net)
            sub_custom_rules.append({"type": rtype, "value": rval, "policy": rpolicy})

    # Validate optional static exit nodes (for detour chaining)
    raw_exits = raw.get("exit_nodes")
    exit_nodes: list[dict[str, Any]] = []
    exit_ids: set[str] = set()
    if raw_exits is not None:
        if not isinstance(raw_exits, list):
            raise ValueError("exit_nodes must be a list")
        if len(raw_exits) > 20:
            raise ValueError("exit_nodes cannot exceed 20 entries")
        import base64 as _b64

        def _is_blocked_exit_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
            norm_ip = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
            if (
                norm_ip in _METADATA_IPS
                or norm_ip.is_loopback
                or norm_ip.is_unspecified
                or norm_ip.is_link_local
                or norm_ip.is_multicast
            ):
                return True
            return bool(
                norm_ip.is_reserved
                and not (isinstance(norm_ip, ipaddress.IPv4Address) and norm_ip in _CGNAT_NET)
            )

        def _validate_exit_host(host_val: str, label: str) -> str:
            clean_host = host_val.strip()
            if clean_host.startswith("[") and clean_host.endswith("]"):
                clean_host = clean_host[1:-1]
            server = _validate_hostname(clean_host, label)
            srv_lower = server.lower().rstrip(".")
            if srv_lower == "localhost" or srv_lower.endswith(".localhost") or srv_lower in _METADATA_HOSTS:
                raise ValueError(f"{label} must not target loopback/metadata hosts")
            lit_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None
            try:
                lit_ip = ipaddress.ip_address(srv_lower)
            except ValueError:
                lit_ip = None
            if lit_ip is not None:
                if _is_blocked_exit_ip(lit_ip):
                    raise ValueError(
                        f"{label} must not target loopback/unspecified/link-local/metadata/reserved IP"
                    )
            else:
                try:
                    infos = socket.getaddrinfo(srv_lower, None)
                except OSError:
                    infos = []
                for info in infos:
                    addr_str = str(info[4][0]).split("%", 1)[0]
                    try:
                        resolved_ip = ipaddress.ip_address(addr_str)
                    except ValueError:
                        continue
                    if _is_blocked_exit_ip(resolved_ip):
                        raise ValueError(
                            f"{label} resolves to blocked loopback/unspecified/link-local/metadata/reserved IP"
                        )
            return server

        def _validate_wg_key(raw_key: Any, label: str, *, required: bool = True) -> str:
            k = str(raw_key or "").strip()
            if not k:
                if required:
                    raise ValueError(f"{label} is required")
                return ""
            if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in k):
                raise ValueError(f"{label} contains invalid characters")
            try:
                decoded = _b64.b64decode(k, validate=True)
            except Exception as exc:
                raise ValueError(f"{label} must be a valid Base64 WireGuard key") from exc
            if len(decoded) != 32:
                raise ValueError(f"{label} must decode to exactly 32 bytes")
            return k

        for idx, item in enumerate(raw_exits):
            if not isinstance(item, dict):
                raise ValueError(f"exit_nodes[{idx}] must be an object")
            eid = str(item.get("id") or "").strip().lower()
            if not eid or len(eid) > 32 or not TAG_RE.match(eid):
                raise ValueError(f"exit_nodes[{idx}].id must match {TAG_RE.pattern!r} (max 32 chars)")
            if eid in RESERVED_TAGS or eid in exit_ids or eid in used_tags:
                raise ValueError(f"exit_nodes[{idx}].id {eid!r} conflicts with reserved/existing tag")
            exit_ids.add(eid)
            etype = str(item.get("type") or "socks").strip().lower()
            if etype not in {"socks", "http", "wireguard", "uri"}:
                raise ValueError(
                    f"exit_nodes[{idx}]({eid}).type must be 'socks', 'http', 'wireguard', or 'uri'"
                )
            remark = str(item.get("remark") or eid).strip()[:60]
            if etype in {"socks", "http"}:
                server = _validate_exit_host(str(item.get("server") or ""), f"exit_nodes[{idx}]({eid}).server")
                server_port = _parse_port(item.get("server_port"), f"exit_nodes[{idx}]({eid}).server_port")
                username = str(item.get("username") or "")
                password = str(item.get("password") or "")
                if len(username) > 256 or any(c in username for c in ("\r", "\n", "\x00")):
                    raise ValueError(f"exit_nodes[{idx}]({eid}).username contains invalid characters")
                if len(password) > 256 or any(c in password for c in ("\r", "\n", "\x00")):
                    raise ValueError(f"exit_nodes[{idx}]({eid}).password contains invalid characters")
                tls_enabled = item.get("tls", False)
                if not isinstance(tls_enabled, bool):
                    raise ValueError(f"exit_nodes[{idx}]({eid}).tls must be a boolean")
                exit_nodes.append(
                    {
                        "id": eid,
                        "remark": remark,
                        "type": etype,
                        "server": server,
                        "server_port": server_port,
                        "username": username,
                        "password": password,
                        "tls": tls_enabled if etype == "http" else False,
                    }
                )
            elif etype == "wireguard":
                server = _validate_exit_host(str(item.get("server") or ""), f"exit_nodes[{idx}]({eid}).server")
                server_port = _parse_port(item.get("server_port"), f"exit_nodes[{idx}]({eid}).server_port")
                raw_local = item.get("local_address")
                if isinstance(raw_local, str):
                    local_list = [p.strip() for p in raw_local.split(",") if p.strip()]
                elif isinstance(raw_local, list):
                    local_list = [str(p or "").strip() for p in raw_local if str(p or "").strip()]
                else:
                    local_list = []
                if not (1 <= len(local_list) <= 2):
                    raise ValueError(f"exit_nodes[{idx}]({eid}).local_address must contain 1 or 2 IP CIDRs")
                normalized_locals: list[str] = []
                v4_count = 0
                v6_count = 0
                for addr_cidr in local_list:
                    try:
                        iface = ipaddress.ip_interface(addr_cidr)
                    except ValueError as exc:
                        raise ValueError(
                            f"exit_nodes[{idx}]({eid}).local_address contains invalid CIDR {addr_cidr!r}"
                        ) from exc
                    if iface.ip.is_unspecified or iface.ip.is_multicast or iface.ip.is_reserved:
                        raise ValueError(
                            f"exit_nodes[{idx}]({eid}).local_address must not use unspecified/multicast/reserved address {addr_cidr!r}"
                        )
                    if isinstance(iface.ip, ipaddress.IPv4Address):
                        v4_count += 1
                    else:
                        v6_count += 1
                    if v4_count > 1 or v6_count > 1:
                        raise ValueError(
                            f"exit_nodes[{idx}]({eid}).local_address allows at most 1 IPv4 and 1 IPv6 address"
                        )
                    normalized_locals.append(str(iface))
                local_list = normalized_locals
                private_key = _validate_wg_key(item.get("private_key"), f"exit_nodes[{idx}]({eid}).private_key")
                peer_public_key = _validate_wg_key(
                    item.get("peer_public_key"), f"exit_nodes[{idx}]({eid}).peer_public_key"
                )
                pre_shared_key = _validate_wg_key(
                    item.get("pre_shared_key"), f"exit_nodes[{idx}]({eid}).pre_shared_key", required=False
                )
                raw_reserved = item.get("reserved")
                reserved: list[int] = []
                if raw_reserved is not None and raw_reserved != "" and raw_reserved != []:
                    if isinstance(raw_reserved, str):
                        res_str = raw_reserved.strip()
                        if res_str.startswith("[") and res_str.endswith("]"):
                            res_str = res_str[1:-1].strip()
                        if "," in res_str:
                            parts: list[Any] = [p.strip() for p in res_str.split(",") if p.strip()]
                        else:
                            try:
                                dec_res = _b64.b64decode(res_str, validate=True)
                            except Exception as exc:
                                raise ValueError(
                                    f"exit_nodes[{idx}]({eid}).reserved must be 3 integers (0..255) or 3-byte Base64"
                                ) from exc
                            if len(dec_res) != 3:
                                raise ValueError(
                                    f"exit_nodes[{idx}]({eid}).reserved Base64 must decode to exactly 3 bytes"
                                )
                            parts = list(dec_res)
                    elif isinstance(raw_reserved, list):
                        parts = raw_reserved
                    else:
                        raise ValueError(f"exit_nodes[{idx}]({eid}).reserved must be 3 integers (0..255)")
                    if len(parts) != 3:
                        raise ValueError(f"exit_nodes[{idx}]({eid}).reserved must contain exactly 3 integers")
                    for rv in parts:
                        ri = _parse_int(rv, f"exit_nodes[{idx}]({eid}).reserved")
                        if not (0 <= ri <= 255):
                            raise ValueError(f"exit_nodes[{idx}]({eid}).reserved values must be 0..255")
                        reserved.append(ri)
                raw_mtu = item.get("mtu", 1280)
                mtu = _parse_int(1280 if raw_mtu is None or raw_mtu == "" else raw_mtu, f"exit_nodes[{idx}]({eid}).mtu")
                if not (576 <= mtu <= 1500):
                    raise ValueError(f"exit_nodes[{idx}]({eid}).mtu must be between 576 and 1500")
                exit_nodes.append(
                    {
                        "id": eid,
                        "remark": remark,
                        "type": "wireguard",
                        "server": server,
                        "server_port": server_port,
                        "local_address": local_list,
                        "private_key": private_key,
                        "peer_public_key": peer_public_key,
                        "pre_shared_key": pre_shared_key,
                        "reserved": reserved,
                        "mtu": mtu,
                    }
                )
            else:
                uri_str = str(item.get("uri") or "").strip()
                if not uri_str:
                    raise ValueError(f"exit_nodes[{idx}]({eid}).uri is required")
                if len(uri_str) > 4096 or any(ch in uri_str for ch in ("\r", "\n", "\x00")):
                    raise ValueError(f"exit_nodes[{idx}]({eid}).uri is invalid or too long")
                from app.parsers import parse_subscription

                parsed_nodes = parse_subscription(uri_str)
                if len(parsed_nodes) != 1:
                    raise ValueError(
                        f"exit_nodes[{idx}]({eid}).uri must parse to exactly 1 valid proxy node (got {len(parsed_nodes)})"
                    )
                exit_nodes.append(
                    {
                        "id": eid,
                        "remark": remark,
                        "type": "uri",
                        "uri": uri_str,
                    }
                )

    for r in regions:
        if r["detour_exit"] and r["detour_exit"] not in exit_ids:
            raise ValueError(
                f"Region {r['tag']!r} references unknown detour_exit {r['detour_exit']!r}"
            )

    # Validate optional custom remote rule-sets (.srs / .json)
    from app.rulesets import (
        ALLOWED_RULE_SET_FORMATS,
        ALLOWED_RULE_SET_SOURCES,
        ALLOWED_UPDATE_INTERVALS,
        BUILTIN_RULE_SETS_MAP,
        validate_custom_ruleset_url,
    )

    rule_set_source = str(raw.get("rule_set_source") or "sagernet").strip().lower()
    if rule_set_source not in ALLOWED_RULE_SET_SOURCES:
        raise ValueError(
            f"rule_set_source must be one of {ALLOWED_RULE_SET_SOURCES}, got {rule_set_source!r}"
        )

    raw_rule_sets = raw.get("rule_sets")
    rule_sets: list[dict[str, Any]] = []
    custom_rs_ids: set[str] = set()
    if raw_rule_sets is not None:
        if not isinstance(raw_rule_sets, list):
            raise ValueError("rule_sets must be a list")
        if len(raw_rule_sets) > 20:
            raise ValueError("rule_sets cannot exceed 20 entries")
        allowed_detours = {"auto", "direct", *used_tags}
        for idx, item in enumerate(raw_rule_sets):
            if not isinstance(item, dict):
                raise ValueError(f"rule_sets[{idx}] must be an object")
            rs_id = str(item.get("id") or "").strip().lower()
            if not rs_id or len(rs_id) > 40 or not TAG_RE.match(rs_id):
                raise ValueError(f"rule_sets[{idx}].id must match {TAG_RE.pattern!r} (max 40 chars)")
            if rs_id in BUILTIN_RULE_SETS_MAP or rs_id in custom_rs_ids:
                raise ValueError(f"rule_sets[{idx}].id {rs_id!r} conflicts with built-in or existing rule-set")
            custom_rs_ids.add(rs_id)
            rs_name = str(item.get("name") or rs_id).strip()[:60]
            rs_url = validate_custom_ruleset_url(str(item.get("url") or ""), f"rule_sets[{idx}]({rs_id}).url")
            rs_fmt = str(item.get("format") or "binary").strip().lower()
            if rs_fmt not in ALLOWED_RULE_SET_FORMATS:
                raise ValueError(f"rule_sets[{idx}]({rs_id}).format must be one of {ALLOWED_RULE_SET_FORMATS}")
            rs_interval = str(item.get("update_interval") or "24h").strip().lower()
            if rs_interval not in ALLOWED_UPDATE_INTERVALS:
                raise ValueError(
                    f"rule_sets[{idx}]({rs_id}).update_interval must be one of {ALLOWED_UPDATE_INTERVALS}"
                )
            rs_detour = str(item.get("download_detour") or "auto").strip().lower()
            if rs_detour not in allowed_detours:
                raise ValueError(
                    f"rule_sets[{idx}]({rs_id}).download_detour {rs_detour!r} must be one of {sorted(allowed_detours)}"
                )
            rule_sets.append(
                {
                    "id": rs_id,
                    "name": rs_name,
                    "url": rs_url,
                    "format": rs_fmt,
                    "update_interval": rs_interval,
                    "download_detour": rs_detour,
                }
            )

    # Validate optional smart domain / rule-set routing rules (for auto traffic)
    raw_rules = raw.get("route_rules")
    route_rules: list[dict[str, Any]] = []
    if raw_rules is not None:
        if not isinstance(raw_rules, list):
            raise ValueError("route_rules must be a list")
        if len(raw_rules) > 50:
            raise ValueError("route_rules cannot exceed 50 entries")
        allowed_outbounds = {"direct", "auto", "block", *used_tags}
        allowed_rule_sets = set(BUILTIN_RULE_SETS_MAP.keys()) | custom_rs_ids
        seen_rule_ids: set[str] = set()
        for idx, item in enumerate(raw_rules):
            if not isinstance(item, dict):
                raise ValueError(f"route_rules[{idx}] must be an object")
            rid = str(item.get("id") or f"rule-{idx + 1}").strip().lower()
            if not rid or len(rid) > 32 or not TAG_RE.match(rid):
                raise ValueError(f"route_rules[{idx}].id must match {TAG_RE.pattern!r} (max 32 chars)")
            if rid in seen_rule_ids:
                raise ValueError(f"Duplicate route_rules id: {rid!r}")
            seen_rule_ids.add(rid)
            rname = str(item.get("name") or rid).strip()[:60]
            renabled = item.get("enabled", True)
            if not isinstance(renabled, bool):
                raise ValueError(f"route_rules[{idx}]({rid}).enabled must be a boolean")
            raw_domains = item.get("domains")
            domains: list[str] = []
            if raw_domains is not None:
                if not isinstance(raw_domains, list):
                    raise ValueError(f"route_rules[{idx}]({rid}).domains must be a list")
                if len(raw_domains) > 100:
                    raise ValueError(f"route_rules[{idx}]({rid}).domains cannot exceed 100 entries")
                seen_d: set[str] = set()
                for d_raw in raw_domains:
                    d = str(d_raw or "").strip().lower().lstrip(".").rstrip(".")
                    if not d:
                        continue
                    if len(d) > 253 or any(ch.isspace() for ch in d):
                        raise ValueError(f"Invalid domain suffix {d_raw!r} in route_rules[{idx}]({rid})")
                    parts = d.split(".")
                    if not all(HOSTNAME_LABEL_RE.match(p) for p in parts):
                        raise ValueError(f"Invalid domain suffix {d_raw!r} in route_rules[{idx}]({rid})")
                    if d not in seen_d:
                        seen_d.add(d)
                        domains.append(d)
            raw_rs_refs = item.get("rule_sets")
            rs_refs: list[str] = []
            if raw_rs_refs is not None:
                if not isinstance(raw_rs_refs, list):
                    raise ValueError(f"route_rules[{idx}]({rid}).rule_sets must be a list")
                seen_rs: set[str] = set()
                for rs_raw in raw_rs_refs:
                    rs_clean = str(rs_raw or "").strip().lower()
                    if not rs_clean:
                        continue
                    if rs_clean not in allowed_rule_sets:
                        raise ValueError(
                            f"route_rules[{idx}]({rid}) references unknown rule-set {rs_raw!r}"
                        )
                    if rs_clean not in seen_rs:
                        seen_rs.add(rs_clean)
                        rs_refs.append(rs_clean)
            if not domains and not rs_refs:
                raise ValueError(
                    f"route_rules[{idx}]({rid}) must specify at least one domain suffix or rule-set"
                )
            outbound = str(item.get("outbound") or "").strip().lower()
            if outbound not in allowed_outbounds:
                raise ValueError(
                    f"route_rules[{idx}]({rid}).outbound {outbound!r} must be one of {sorted(allowed_outbounds)}"
                )
            route_rules.append(
                {
                    "id": rid,
                    "name": rname,
                    "enabled": renabled,
                    "domains": domains,
                    "rule_sets": rs_refs,
                    "outbound": outbound,
                }
            )

    return {
        "schema_version": schema_version,
        "desktop_client_mode": desktop_client_mode,
        "domain": domain,
        "sni": sni,
        "public_vless_enabled": public_vless_enabled,
        "public_vless_port": public_vless_port,
        "sub_server_enabled": sub_server_enabled,
        "sub_port": sub_port,
        "lan_auto_port": lan_auto_port,
        "lan_auto_remark": str(raw["lan_auto_remark"]).strip(),
        "lan_listen": lan_listen,
        "lan_auth_enabled": lan_auth_enabled,
        "acme_email": acme_email,
        "sync_interval_minutes": sync_interval,
        "fetch_timeout_seconds": fetch_timeout,
        "fetch_user_agent": fetch_user_agent,
        "fetch_proxy": fetch_proxy,
        "default_protocols": default_protocols,
        "default_sub_url": default_sub_url,
        "default_exclude_regex": default_exclude_regex,
        "sub_rule_template": raw_tpl,
        "sub_custom_rules": sub_custom_rules,
        "clash_api_port": clash_api_port,
        "public_hy2_enabled": public_hy2_enabled,
        "public_hy2_port": public_hy2_port,
        "public_hy2_mport_enabled": public_hy2_mport_enabled,
        "public_hy2_mport_start": public_hy2_mport_start,
        "public_hy2_mport_end": public_hy2_mport_end,
        "public_hy2_hop_interval": public_hy2_hop_interval,
        "public_hy2_up_mbps": public_hy2_up_mbps,
        "public_hy2_down_mbps": public_hy2_down_mbps,
        "public_hy2_masquerade": public_hy2_masquerade,
        "public_ws_enabled": public_ws_enabled,
        "public_ws_mode": public_ws_mode,
        "public_ws_port": public_ws_port,
        "public_ws_path": public_ws_path,
        "public_ws_host": public_ws_host,
        "public_ws_public_port": public_ws_public_port,
        "dns_mode": dns_mode,
        "dns_remote": dns_remote,
        "dns_direct": dns_direct,
        "dns_strategy": dns_strategy,
        "public_anytls_enabled": public_anytls_enabled,
        "public_anytls_port": public_anytls_port,
        "public_tuic_enabled": public_tuic_enabled,
        "public_tuic_port": public_tuic_port,
        "public_tuic_congestion": public_tuic_congestion,
        "public_resolve_private_block": public_resolve_private_block,
        "failover_enabled": failover_enabled,
        "failover_interval_seconds": failover_interval_seconds,
        "failover_threshold": failover_threshold,
        "failover_timeout_ms": failover_timeout_ms,
        "metrics_enabled": metrics_enabled,
        "portal_enabled": portal_enabled,
        "tun_enabled": tun_enabled,
        "tun_interface_name": tun_interface_name,
        "tun_address": tun_address,
        "tun_address_v6": tun_address_v6,
        "tun_mtu": tun_mtu,
        "tun_stack": tun_stack,
        "tun_auto_route": tun_auto_route,
        "tun_strict_route": tun_strict_route,
        "tun_route_exclude_address": tun_route_exclude_address,
        "tun_outbound": tun_outbound,
        "exit_nodes": exit_nodes,
        "rule_set_source": rule_set_source,
        "rule_sets": rule_sets,
        "route_rules": route_rules,
        "regions": regions,
        "log_level": _validate_log_level(raw.get("log_level")),
    }


ALLOWED_LOG_LEVELS = frozenset({"error", "warn", "info", "debug", "trace"})


def _validate_log_level(raw_val: Any) -> str:
    if raw_val is None or str(raw_val).strip() == "":
        return "info"
    level = str(raw_val).strip().lower()
    if level not in ALLOWED_LOG_LEVELS:
        raise ValueError(f"Invalid log_level {raw_val!r}: expected one of {sorted(ALLOWED_LOG_LEVELS)}")
    return level


def load_settings(settings_path: Path) -> dict[str, Any]:
    """Load and validate settings.json (cached by resolved path, stat sig, and admin port env)."""
    try:
        st = settings_path.stat()
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"{settings_path} not found. Open the Web Admin console or copy data/settings.example.json to {settings_path}."
        ) from exc
    cache_key = (
        str(settings_path.resolve()),
        int(st.st_mtime_ns),
        int(st.st_size),
        int(st.st_ino),
        os.environ.get("ADMIN_ENABLED", "true"),
        os.environ.get("ADMIN_PORT", "20890"),
    )
    with _SETTINGS_CACHE_LOCK:
        cached = _SETTINGS_CACHE.get(cache_key)
    if cached is not None:
        return copy.deepcopy(cached)
    raw = json.loads(settings_path.read_text(encoding="utf-8"))
    validated = validate_settings_dict(raw, source_label=str(settings_path))
    with _SETTINGS_CACHE_LOCK:
        if len(_SETTINGS_CACHE) >= 16:
            _SETTINGS_CACHE.clear()
        _SETTINGS_CACHE[cache_key] = validated
    return copy.deepcopy(validated)
