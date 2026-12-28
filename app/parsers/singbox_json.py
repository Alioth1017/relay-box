"""Native sing-box JSON subscription parser."""

from __future__ import annotations

import copy
from typing import Any

from app.parsers.models import (
    ALLOWED_SS_PLUGINS,
    SUPPORTED_PROTOCOLS,
    ParsedNode,
    normalize_protocol,
    sanitize_ss_plugin_opts,
    strip_ctrl_chars,
    validate_outbound_server,
)

HOST_DIALER_FIELDS = {
    "detour",
    "bind_interface",
    "routing_mark",
    "inet4_bind_address",
    "inet6_bind_address",
    "netns",
    "protect_path",
    "bind_address_no_port",
    "reuse_addr",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
}


_CTRL_STR_FIELDS = {"server_name", "path", "service_name"}


def _sanitize_outbound(obj: Any) -> Any:
    """Recursively strip local *_path references, host dialer fields, and CR/LF/NUL in transport/TLS strings."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if isinstance(k, str) and (k.lower().endswith("_path") or k.lower() in HOST_DIALER_FIELDS):
                continue
            if k in _CTRL_STR_FIELDS and isinstance(v, str):
                cleaned[k] = strip_ctrl_chars(v)
            elif k == "host":
                if isinstance(v, str):
                    cleaned[k] = strip_ctrl_chars(v)
                elif isinstance(v, list):
                    cleaned[k] = [strip_ctrl_chars(x) if isinstance(x, str) else _sanitize_outbound(x) for x in v]
                else:
                    cleaned[k] = _sanitize_outbound(v)
            elif k == "headers" and isinstance(v, dict):
                hdrs: dict[str, Any] = {}
                for hk, hv in v.items():
                    if not isinstance(hk, str):
                        continue
                    ck = strip_ctrl_chars(hk).strip()
                    if not ck:
                        continue
                    if isinstance(hv, str):
                        cv = strip_ctrl_chars(hv).strip()
                        if cv:
                            hdrs[ck] = cv
                    else:
                        hdrs[ck] = _sanitize_outbound(hv)
                cleaned[k] = hdrs
            else:
                cleaned[k] = _sanitize_outbound(v)
        return cleaned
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
        raw_port = item.get("server_port")
        if isinstance(raw_port, bool) or not isinstance(raw_port, int) or not (1 <= raw_port <= 65535):
            continue
        try:
            safe_server = validate_outbound_server(str(item["server"]))
        except ValueError:
            continue

        cloned = copy.deepcopy(item)
        remark = strip_ctrl_chars(str(cloned.pop("tag", "") or f"{safe_server}:{raw_port}"))
        cloned = _sanitize_outbound(cloned)
        cloned["server"] = safe_server
        cloned["server_port"] = raw_port
        cloned["type"] = protocol
        for cred_key in ("password", "uuid", "method"):
            if isinstance(cloned.get(cred_key), str):
                cloned[cred_key] = strip_ctrl_chars(cloned[cred_key])
        if protocol == "shadowsocks":
            raw_plugin_keys = [k for k in list(cloned.keys()) if isinstance(k, str) and k.lower() == "plugin"]
            raw_opts_keys = [k for k in list(cloned.keys()) if isinstance(k, str) and k.lower() == "plugin_opts"]
            raw_plugin_val = cloned.get(raw_plugin_keys[-1]) if raw_plugin_keys else None
            raw_opts_val = cloned.get(raw_opts_keys[-1]) if raw_opts_keys else None
            for pk in raw_plugin_keys:
                cloned.pop(pk, None)
            for ok in raw_opts_keys:
                cloned.pop(ok, None)
            if raw_plugin_val is not None:
                plugin_name = str(raw_plugin_val).strip().lower()
                if plugin_name in ALLOWED_SS_PLUGINS:
                    cloned["plugin"] = plugin_name
                    if isinstance(raw_opts_val, str):
                        try:
                            cloned["plugin_opts"] = sanitize_ss_plugin_opts(raw_opts_val)
                        except ValueError:
                            pass
        nodes.append(ParsedNode(protocol=protocol, remark=remark, outbound=cloned))

    return nodes
