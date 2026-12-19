"""Shared models and sing-box 1.14 config builders for subscription parsers."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlsplit

from app.settings import PROTOCOL_ALIASES, normalize_protocol_name

SUPPORTED_PROTOCOLS = {
    "anytls",
    "vless",
    "hysteria2",
    "tuic",
    "trojan",
    "vmess",
    "shadowsocks",
}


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
    def from_dict(cls, data: dict[str, Any]) -> "ParsedNode":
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
    sni = server_name.strip()
    if sni:
        tls_cfg["server_name"] = sni
    if insecure:
        tls_cfg["insecure"] = True
    if alpn:
        cleaned_alpn = [str(a).strip() for a in alpn if str(a).strip()]
        if cleaned_alpn:
            tls_cfg["alpn"] = cleaned_alpn

    pbk = reality_public_key.strip()
    fp = fingerprint.strip()
    if pbk:
        # sing-box 1.14 requires uTLS when Reality is enabled.
        tls_cfg["utls"] = {"enabled": True, "fingerprint": fp or "chrome"}
        reality_cfg: dict[str, Any] = {
            "enabled": True,
            "public_key": pbk,
        }
        sid = reality_short_id.strip()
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

    if net == "ws":
        transport: dict[str, Any] = {"type": "ws"}
        ws_path = path.strip() or "/"
        # Extract ?ed=<num> early data parameter if present in WS path.
        if "?" in ws_path:
            split = urlsplit(ws_path)
            qs = parse_qs(split.query, keep_blank_values=True)
            if "ed" in qs and qs["ed"]:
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
            merged_headers.update({str(k): str(v) for k, v in headers.items() if str(v)})
        if host.strip() and not any(k.lower() == "host" for k in merged_headers):
            merged_headers["Host"] = host.strip()
        if merged_headers:
            transport["headers"] = merged_headers
        return transport

    if net == "grpc":
        transport = {"type": "grpc"}
        if service_name.strip():
            transport["service_name"] = service_name.strip()
        return transport

    if net in {"http", "h2"}:
        transport = {"type": "http"}
        hosts = split_csv(host)
        if hosts:
            transport["host"] = hosts
        if path.strip():
            transport["path"] = path.strip()
        return transport

    if net == "httpupgrade":
        transport = {"type": "httpupgrade"}
        if host.strip():
            transport["host"] = host.strip()
        if path.strip():
            transport["path"] = path.strip()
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
    "PROTOCOL_ALIASES",
    "ParsedNode",
    "SUPPORTED_PROTOCOLS",
    "build_tls_config",
    "build_transport_config",
    "decode_base64_flexible",
    "is_truthy",
    "normalize_protocol",
    "parse_bandwidth_mbps",
    "split_csv",
]
