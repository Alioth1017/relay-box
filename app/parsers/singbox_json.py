"""Native sing-box JSON subscription parser."""

from __future__ import annotations

import copy
from typing import Any

from app.parsers.models import ParsedNode, SUPPORTED_PROTOCOLS, normalize_protocol


HOST_DIALER_FIELDS = {
    "detour",
    "bind_interface",
    "routing_mark",
    "inet4_bind_address",
    "inet6_bind_address",
}


def _sanitize_outbound(obj: Any) -> Any:
    """Recursively strip local *_path references and host-level dialer fields."""
    if isinstance(obj, dict):
        return {
            k: _sanitize_outbound(v)
            for k, v in obj.items()
            if not (isinstance(k, str) and (k.lower().endswith("_path") or k in HOST_DIALER_FIELDS))
        }
    if isinstance(obj, list):
        return [_sanitize_outbound(item) for item in obj]
    return obj


def parse_singbox_json(data: dict[str, Any]) -> list[ParsedNode]:
    """Extract supported proxy outbounds from a sing-box JSON document."""
    outbounds = data.get("outbounds")
    if not isinstance(outbounds, list):
        raise ValueError("sing-box JSON subscription missing 'outbounds' list")

    nodes: list[ParsedNode] = []
    for item in outbounds:
        if not isinstance(item, dict):
            continue
        raw_type = str(item.get("type") or "").strip()
        if not raw_type:
            continue
        protocol = normalize_protocol(raw_type)
        if protocol not in SUPPORTED_PROTOCOLS:
            continue
        if not item.get("server") or not item.get("server_port"):
            continue

        cloned = copy.deepcopy(item)
        remark = str(cloned.pop("tag", "") or f"{cloned['server']}:{cloned['server_port']}")
        cloned = _sanitize_outbound(cloned)
        cloned["type"] = protocol
        nodes.append(ParsedNode(protocol=protocol, remark=remark, outbound=cloned))

    return nodes
