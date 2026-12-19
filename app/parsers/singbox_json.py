"""Native sing-box JSON subscription parser."""

from __future__ import annotations

import copy
from typing import Any

from app.parsers.models import ParsedNode, SUPPORTED_PROTOCOLS, normalize_protocol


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
        cloned.pop("detour", None)
        cloned["type"] = protocol
        nodes.append(ParsedNode(protocol=protocol, remark=remark, outbound=cloned))

    return nodes
