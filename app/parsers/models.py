"""Shared models and sing-box 1.14 config builders for subscription parsers."""

from __future__ import annotations

import base64
import binascii
import ipaddress
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from app.settings import normalize_protocol_name

_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata.goog"})
_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_UNSAFE_PLUGIN_OPTS_CHARS = frozenset("`$|&<>")
ALLOWED_SS_PLUGIN_OPT_KEYS = frozenset(
    {
        "obfs",
        "obfs-host",
        "obfs-uri",
        "mode",
        "host",
        "path",
        "tls",
        "mux",
        "fast-open",
    }
)

SUPPORTED_PROTOCOLS = {
    "anytls",
    "vless",
    "hysteria2",
    "tuic",
    "trojan",
    "vmess",
    "shadowsocks",
}
ALLOWED_SS_PLUGINS = frozenset({"obfs-local", "v2ray-plugin", "obfs"})


def strip_ctrl_chars(val: str) -> str:
    """Strip CR, LF, and NUL characters from untrusted subscription strings."""
    return val.replace("\r", "").replace("\n", "").replace("\x00", "")


def validate_outbound_server(server: str) -> str:
    """Validate an upstream proxy server host/IP, blocking loopback, unspecified, link-local, and metadata."""
    clean = strip_ctrl_chars(str(server or "")).strip()
    if not clean or len(clean) > 253 or clean.startswith("-") or any(ch.isspace() for ch in clean):
        raise ValueError(f"Invalid outbound server host: {server!r}")
    low = clean.lower().rstrip(".")
    if low == "localhost" or low.endswith(".localhost") or low in _METADATA_HOSTS:
        raise ValueError(f"Blocked outbound server host: {clean!r}")
    unbracketed = low[1:-1] if low.startswith("[") and low.endswith("]") else low
    try:
        ip_obj = ipaddress.ip_address(unbracketed)
    except ValueError:
        return clean
    norm = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
    if (
        norm in _METADATA_IPS
        or norm.is_loopback
        or norm.is_unspecified
        or norm.is_link_local
        or norm.is_multicast
        or norm.is_reserved
    ):
        raise ValueError(f"Blocked outbound server IP: {clean!r}")
    return clean


def sanitize_ss_plugin_opts(opts: str) -> str:
    """Validate Shadowsocks plugin_opts against an explicit key allowlist and reject unsafe inputs."""
    cleaned = strip_ctrl_chars(str(opts or "")).strip()
    if any(ch in _UNSAFE_PLUGIN_OPTS_CHARS for ch in cleaned):
        raise ValueError("Shadowsocks plugin_opts contains unsafe characters")
    if len(cleaned) > 512:
        raise ValueError("Shadowsocks plugin_opts exceeds 512 characters")
    if not cleaned:
        return ""
    normalized_parts: list[str] = []
    for raw_part in cleaned.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        if "=" in part:
            key, val = part.split("=", 1)
            key_clean = key.strip().lower()
            val_clean = val.strip()
            if key_clean not in ALLOWED_SS_PLUGIN_OPT_KEYS:
                raise ValueError(f"Unsupported Shadowsocks plugin_opts key: {key_clean!r}")
            if key_clean in {"path", "obfs-uri"}:
                decoded_val = val_clean
                for _ in range(3):
                    nxt = unquote(decoded_val)
                    if nxt == decoded_val:
                        break
                    decoded_val = nxt
                if ".." in val_clean or "\\" in val_clean or ".." in decoded_val or "\\" in decoded_val:
                    raise ValueError(f"Unsafe Shadowsocks plugin_opts value for {key_clean!r}")
            normalized_parts.append(f"{key_clean}={val_clean}")
        else:
            flag_clean = part.lower()
            if flag_clean not in ALLOWED_SS_PLUGIN_OPT_KEYS:
                raise ValueError(f"Unsupported Shadowsocks plugin_opts flag: {flag_clean!r}")
            normalized_parts.append(flag_clean)
    return ";".join(normalized_parts)


@dataclass
class ParsedNode:
    """Normalized proxy node extracted from an upstream subscription."""

    protocol: str
    remark: str
    outbound: dict[str, Any]
    source_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "remark": self.remark,
            "outbound": self.outbound,
            "source_url": self.source_url,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ParsedNode:
        return cls(
            protocol=str(data["protocol"]),
            remark=str(data.get("remark") or ""),
            outbound=dict(data["outbound"]),
            source_url=str(data.get("source_url") or ""),
        )


def normalize_protocol(name: str) -> str:
    """Normalize protocol alias (e.g., hy2 -> hysteria2, ss -> shadowsocks)."""
    return normalize_protocol_name(name)


def is_truthy(val: Any) -> bool:
    """Parse common boolean strings/ints from URI query parameters or YAML."""
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    return str(val or "").strip().lower() in {"1", "true", "yes", "on", "tls", "verify"}


def decode_base64_flexible(raw: str) -> bytes:
    """Decode standard or URL-safe Base64, tolerating whitespace and missing '=' padding."""
    cleaned = "".join(raw.split())
    if not cleaned:
        raise ValueError("Empty base64 input")
    # Convert URL-safe alphabet to standard alphabet
    translated = cleaned.replace("-", "+").replace("_", "/")
    remainder = len(translated) % 4
    if remainder == 1:
        raise ValueError("Invalid base64 length")
    if remainder:
        translated += "=" * (4 - remainder)
    try:
        return base64.b64decode(translated, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Invalid base64 payload: {exc}") from exc


def split_csv(val: Any) -> list[str]:
    """Split a comma-separated string or coerce a list into non-empty strings."""
    if val is None:
        return []
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    return [part.strip() for part in str(val).split(",") if part.strip()]


def build_tls_config(
    *,
    enabled: bool = True,
    server_name: str = "",
    insecure: bool = False,
    alpn: list[str] | None = None,
    fingerprint: str = "",
    reality_public_key: str = "",
    reality_short_id: str = "",
) -> dict[str, Any] | None:
    """Build a sing-box 1.14 TLS object; returns None when TLS is disabled."""
    if not enabled:
        return None

    tls_cfg: dict[str, Any] = {"enabled": True}
    sni = strip_ctrl_chars(server_name).strip()
    if sni:
        tls_cfg["server_name"] = sni
    if insecure:
        tls_cfg["insecure"] = True
    if alpn:
        cleaned_alpn = [strip_ctrl_chars(str(a)).strip() for a in alpn if strip_ctrl_chars(str(a)).strip()]
        if cleaned_alpn:
            tls_cfg["alpn"] = cleaned_alpn

    pbk = strip_ctrl_chars(reality_public_key).strip()
    fp = strip_ctrl_chars(fingerprint).strip()
    if pbk:
        # sing-box 1.14 requires uTLS when Reality is enabled.
        tls_cfg["utls"] = {"enabled": True, "fingerprint": fp or "chrome"}
        reality_cfg: dict[str, Any] = {
            "enabled": True,
            "public_key": pbk,
        }
        sid = strip_ctrl_chars(reality_short_id).strip()
        if sid:
            reality_cfg["short_id"] = sid
        tls_cfg["reality"] = reality_cfg
    elif fp:
        tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}

    return tls_cfg


def build_transport_config(
    *,
    network: str,
    path: str = "",
    host: str = "",
    service_name: str = "",
    headers: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Build a sing-box 1.14 transport object; returns None for raw tcp/none."""
    net = (network or "tcp").strip().lower()
    if net in {"", "tcp", "raw", "none"}:
        return None

    clean_host = strip_ctrl_chars(host).strip()
    clean_service_name = strip_ctrl_chars(service_name).strip()
    clean_path = strip_ctrl_chars(path).strip()

    if net == "ws":
        transport: dict[str, Any] = {"type": "ws"}
        ws_path = clean_path or "/"
        # Extract ?ed=<num> early data parameter if present in WS path.
        if "?" in ws_path:
            split = urlsplit(ws_path)
            qs = parse_qs(split.query, keep_blank_values=True)
            if qs.get("ed"):
                try:
                    max_ed = int(qs["ed"][0])
                    if max_ed > 0:
                        transport["max_early_data"] = max_ed
                        transport["early_data_header_name"] = "Sec-WebSocket-Protocol"
                except ValueError:
                    pass
                # Rebuild query without 'ed'
                remaining_pairs = []
                for k, vals in qs.items():
                    if k == "ed":
                        continue
                    for v in vals:
                        remaining_pairs.append(f"{k}={v}" if v else k)
                ws_path = split.path or "/"
                if remaining_pairs:
                    ws_path = f"{ws_path}?{'&'.join(remaining_pairs)}"
        transport["path"] = ws_path
        merged_headers: dict[str, str] = {}
        if headers:
            for k, v in headers.items():
                ck = strip_ctrl_chars(str(k)).strip()
                cv = strip_ctrl_chars(str(v)).strip()
                if ck and cv:
                    merged_headers[ck] = cv
        if clean_host and not any(k.lower() == "host" for k in merged_headers):
            merged_headers["Host"] = clean_host
        if merged_headers:
            transport["headers"] = merged_headers
        return transport

    if net == "grpc":
        transport = {"type": "grpc"}
        if clean_service_name:
            transport["service_name"] = clean_service_name
        return transport

    if net in {"http", "h2"}:
        transport = {"type": "http"}
        hosts = [strip_ctrl_chars(h).strip() for h in split_csv(clean_host) if strip_ctrl_chars(h).strip()]
        if hosts:
            transport["host"] = hosts
        if clean_path:
            transport["path"] = clean_path
        return transport

    if net == "httpupgrade":
        transport = {"type": "httpupgrade"}
        if clean_host:
            transport["host"] = clean_host
        if clean_path:
            transport["path"] = clean_path
        return transport

    raise ValueError(f"Unsupported transport network: {network!r}")


def parse_bandwidth_mbps(raw: Any) -> int | None:
    """Parse Hysteria2 bandwidth string like '100', '100 mbps', '1 gbps' into Mbps int."""
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)):
        val = int(raw)
        return val if val > 0 else None
    text = str(raw).strip().lower()
    if not text:
        return None
    multiplier = 1
    if text.endswith("gbps"):
        multiplier = 1000
        text = text[:-4].strip()
    elif text.endswith("mbps"):
        text = text[:-4].strip()
    elif text.endswith("g"):
        multiplier = 1000
        text = text[:-1].strip()
    elif text.endswith("m"):
        text = text[:-1].strip()
    try:
        val = int(float(text) * multiplier)
        return val if val > 0 else None
    except ValueError:
        return None


__all__ = [
    "ALLOWED_SS_PLUGINS",
    "SUPPORTED_PROTOCOLS",
    "ParsedNode",
    "build_tls_config",
    "build_transport_config",
    "decode_base64_flexible",
    "is_truthy",
    "normalize_protocol",
    "parse_bandwidth_mbps",
    "sanitize_ss_plugin_opts",
    "split_csv",
    "strip_ctrl_chars",
    "validate_outbound_server",
]
