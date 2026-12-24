"""Portable settings loading, validation, and runtime path resolution."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent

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

PROTOCOL_ALIASES = {
    "hy2": "hysteria2",
    "hysteria": "hysteria2",
    "ss": "shadowsocks",
    "shadowsocks2022": "shadowsocks",
}

TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
RESERVED_TAGS = {"auto", "direct", "block", "dns", "dns-out"}
HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
MAX_REGEX_LENGTH = 512
ALLOWED_PROXY_SCHEMES = {"http", "https", "socks5", "socks5h"}
_SUB_TOKEN_RE = re.compile(r"/sub/[^/\s?#\"'&]+")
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
    if val.startswith("-") or any(ch.isspace() for ch in val):
        raise ValueError(f"{label} must not start with '-' or contain whitespace")
    parsed = urlsplit(val)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_PROXY_SCHEMES or not parsed.hostname:
        raise ValueError(
            f"{label} must use one of {sorted(ALLOWED_PROXY_SCHEMES)} with a valid host"
        )
    return val


def redact_sensitive_text(text: str) -> str:
    """Redact subscription path tokens, sensitive query parameters, URL creds, auth headers, cookies, and keys."""
    redacted = _PEM_PRIVATE_KEY_RE.sub("<redacted-private-key>", text)
    redacted = _SUB_TOKEN_RE.sub("/sub/<redacted>", redacted)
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
    docker_default = Path("/data")
    if docker_default.exists():
        return docker_default
    return (REPO_ROOT / "data").resolve()


def get_sing_box_bin() -> Path:
    """Resolve sing-box binary path."""
    env_bin = os.environ.get("SING_BOX_BIN", "").strip()
    if env_bin:
        return Path(env_bin).expanduser()
    found = shutil.which("sing-box")
    if found:
        return Path(found)
    usr_local = Path("/usr/local/bin/sing-box")
    if usr_local.exists():
        return usr_local
    return REPO_ROOT / "bin" / "sing-box"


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


def get_runtime_dir() -> Path:
    """Resolve directory for ephemeral supervisor PID/state/log files."""
    env_dir = os.environ.get("RELAY_RUNTIME_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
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


def default_settings_template() -> dict[str, Any]:
    """Return a clean starter settings dict for Web Setup Mode."""
    return {
        "domain": "relay.example.com",
        "sni": "www.apple.com",
        "public_vless_port": 20820,
        "sub_port": 20880,
        "lan_auto_port": 20810,
        "lan_auto_remark": "relay-自动测速",
        "lan_listen": "0.0.0.0",
        "acme_email": "admin@example.com",
        "sync_interval_minutes": 60,
        "fetch_timeout_seconds": 15,
        "fetch_user_agent": "v2rayN/7.0",
        "fetch_proxy": "",
        "default_protocols": list(DEFAULT_PROTOCOLS),
        "default_sub_url": "",
        "default_exclude_regex": DEFAULT_EXCLUDE_REGEX,
        "sub_rule_template": "minimal",
        "clash_api_port": 20891,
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
            }
        ],
    }


def validate_settings_dict(raw: Any, source_label: str = "settings.json") -> dict[str, Any]:
    """Validate and normalize a settings dictionary."""
    if not isinstance(raw, dict):
        raise ValueError(f"{source_label} must contain a JSON object")

    required_str = ("domain", "sni", "lan_auto_remark")
    for key in required_str:
        val = str(raw.get(key) or "").strip()
        if not val:
            raise ValueError(f"{source_label} missing required non-empty field: {key}")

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

    used_tags: set[str] = set()
    used_ports: dict[int, str] = {}
    if get_admin_enabled():
        used_ports[get_admin_port()] = "ADMIN_PORT"
    for p, name in (
        (public_vless_port, "public_vless_port"),
        (sub_port, "sub_port"),
        (lan_auto_port, "lan_auto_port"),
    ):
        if p in used_ports:
            raise ValueError(f"Port conflict: {name} ({p}) already used by {used_ports[p]}")
        used_ports[p] = name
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
        if not sub_url:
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
            }
        )

    if not any(r["enabled"] for r in regions):
        raise ValueError(f"{source_label} must have at least one enabled region")

    sync_interval = _parse_int(raw.get("sync_interval_minutes", 60), "sync_interval_minutes")
    if sync_interval < 0:
        raise ValueError("sync_interval_minutes must be >= 0")
    fetch_timeout = _parse_int(raw.get("fetch_timeout_seconds", 15), "fetch_timeout_seconds")
    if not (1 <= fetch_timeout <= 120):
        raise ValueError("fetch_timeout_seconds must be between 1 and 120")
    fetch_proxy = validate_proxy_url(str(raw.get("fetch_proxy") or "").strip(), "fetch_proxy")

    domain = _validate_hostname(str(raw["domain"]), "domain")
    sni = _validate_hostname(str(raw["sni"]), "sni")
    raw_acme_email = str(raw.get("acme_email") or "").strip()
    if raw_acme_email:
        acme_email = _validate_email(raw_acme_email, "acme_email")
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
        ipaddress.ip_address(lan_listen)
    except ValueError as exc:
        raise ValueError(f"lan_listen must be a valid IP address, got {lan_listen!r}") from exc

    raw_tpl = str(raw.get("sub_rule_template") or "minimal").strip().lower()
    if raw_tpl not in SUB_RULE_TEMPLATES:
        raise ValueError(
            f"sub_rule_template must be one of {list(SUB_RULE_TEMPLATES)}, got {raw.get('sub_rule_template')!r}"
        )

    return {
        "domain": domain,
        "sni": sni,
        "public_vless_port": public_vless_port,
        "sub_port": sub_port,
        "lan_auto_port": lan_auto_port,
        "lan_auto_remark": str(raw["lan_auto_remark"]).strip(),
        "lan_listen": lan_listen,
        "acme_email": acme_email,
        "sync_interval_minutes": sync_interval,
        "fetch_timeout_seconds": fetch_timeout,
        "fetch_user_agent": fetch_user_agent,
        "fetch_proxy": fetch_proxy,
        "default_protocols": default_protocols,
        "default_sub_url": default_sub_url,
        "default_exclude_regex": default_exclude_regex,
        "sub_rule_template": raw_tpl,
        "clash_api_port": clash_api_port,
        "regions": regions,
    }


def load_settings(settings_path: Path) -> dict[str, Any]:
    """Load and validate settings.json for subscription-based relay."""
    if not settings_path.exists():
        raise FileNotFoundError(
            f"{settings_path} not found. Open the Web Admin console or copy data/settings.example.json to {settings_path}."
        )
    raw = json.loads(settings_path.read_text(encoding="utf-8"))
    return validate_settings_dict(raw, source_label=str(settings_path))
