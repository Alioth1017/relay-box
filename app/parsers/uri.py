"""URI share-link parser converting proxy URIs into sing-box 1.14 outbounds."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from app.parsers.models import (
    ALLOWED_SS_PLUGINS,
    ParsedNode,
    build_tls_config,
    build_transport_config,
    decode_base64_flexible,
    is_truthy,
    parse_bandwidth_mbps,
    sanitize_ss_plugin_opts,
    split_csv,
    strip_ctrl_chars,
    validate_outbound_server,
)

SUPPORTED_URI_SCHEMES = (
    "anytls://",
    "vless://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "trojan://",
    "vmess://",
    "ss://",
)


def _parse_query_lower(query: str) -> dict[str, str]:
    """Parse URL query string once into lowercase-keyed dict keeping first non-empty value."""
    if not query:
        return {}
    out: dict[str, str] = {}
    for k, v in parse_qsl(query, keep_blank_values=True):
        if v == "":
            continue
        kl = k.lower()
        if kl not in out:
            out[kl] = v
    return out


def _qs_first(qs: dict[str, str], *keys: str, default: str = "") -> str:
    for key in keys:
        val = qs.get(key)
        if val:
            return val
        val_low = qs.get(key.lower())
        if val_low:
            return val_low
    return default


def _parse_insecure(qs: dict[str, str]) -> bool:
    for k in ("insecure", "allowinsecure", "allow_insecure"):
        val = qs.get(k)
        if val:
            return is_truthy(val)
    return False


def _extract_host_port(parsed) -> tuple[str, int]:
    host = parsed.hostname
    if not host:
        raise ValueError("Missing host")
    host = validate_outbound_server(host)
    port = parsed.port
    if port is None or not (1 <= port <= 65535):
        raise ValueError(f"Invalid or missing port: {port!r}")
    return host, port


def _extract_full_userinfo(parsed) -> str:
    """Return raw URL-unquoted userinfo preserving colons (important for passwords containing ':')."""
    netloc = parsed.netloc
    if "@" not in netloc:
        return ""
    userinfo, _ = netloc.rsplit("@", 1)
    return unquote(userinfo)


def _parse_anytls(line: str) -> ParsedNode:
    parsed = urlsplit(line)
    host, port = _extract_host_port(parsed)
    password = _extract_full_userinfo(parsed)
    if not password:
        raise ValueError("anytls URI missing password")
    qs = _parse_query_lower(parsed.query)
    remark = unquote(parsed.fragment) if parsed.fragment else f"{host}:{port}"

    tls_cfg = build_tls_config(
        enabled=True,
        server_name=_qs_first(qs, "sni", "peer", "servername"),
        insecure=_parse_insecure(qs),
        alpn=split_csv(_qs_first(qs, "alpn")),
        fingerprint=_qs_first(qs, "fp"),
    )
    outbound: dict[str, Any] = {
        "type": "anytls",
        "server": host,
        "server_port": port,
        "password": password,
        "tls": tls_cfg,
    }
    return ParsedNode(protocol="anytls", remark=remark, outbound=outbound)


def _parse_vless(line: str) -> ParsedNode:
    parsed = urlsplit(line)
    host, port = _extract_host_port(parsed)
    uuid_str = _extract_full_userinfo(parsed)
    if not uuid_str:
        raise ValueError("vless URI missing UUID")
    qs = _parse_query_lower(parsed.query)
    remark = unquote(parsed.fragment) if parsed.fragment else f"{host}:{port}"

    security = _qs_first(qs, "security").lower()
    pbk = _qs_first(qs, "pbk")
    if not security:
        security = "reality" if pbk else "none"

    outbound: dict[str, Any] = {
        "type": "vless",
        "server": host,
        "server_port": port,
        "uuid": uuid_str,
    }
    flow = _qs_first(qs, "flow")
    if flow:
        outbound["flow"] = flow

    if security in {"tls", "reality"}:
        sni = _qs_first(qs, "sni", "peer", "servername")
        tls_cfg = build_tls_config(
            enabled=True,
            server_name=sni,
            insecure=_parse_insecure(qs),
            alpn=split_csv(_qs_first(qs, "alpn")),
            fingerprint=_qs_first(qs, "fp"),
            reality_public_key=pbk if security == "reality" else "",
            reality_short_id=_qs_first(qs, "sid") if security == "reality" else "",
        )
        if tls_cfg:
            outbound["tls"] = tls_cfg

    net_type = _qs_first(qs, "type", "net", default="tcp")
    transport = build_transport_config(
        network=net_type,
        path=unquote(_qs_first(qs, "path")),
        host=_qs_first(qs, "host"),
        service_name=unquote(_qs_first(qs, "servicename", "service_name")),
    )
    if transport:
        outbound["transport"] = transport

    return ParsedNode(protocol="vless", remark=remark, outbound=outbound)


_HY2_MPORT_RE = re.compile(r"^(\d+)-(\d+)$")


def _parse_hy2_mport(raw: str) -> str:
    """Validate single contiguous Hysteria2 mport range (start-end) and normalize to 'start:end'."""
    match = _HY2_MPORT_RE.match(raw.strip())
    if not match:
        raise ValueError(f"Invalid hysteria2 mport range: {raw!r}")
    start = int(match.group(1))
    end = int(match.group(2))
    if not (1024 <= start < end <= 65535):
        raise ValueError(f"hysteria2 mport out of bounds (1024..65535): {raw!r}")
    span = end - start + 1
    if not (10 <= span <= 20000):
        raise ValueError(f"hysteria2 mport span must be 10..20000 ports: {raw!r}")
    return f"{start}:{end}"


def _parse_hysteria2(line: str) -> ParsedNode:
    parsed = urlsplit(line)
    host, port = _extract_host_port(parsed)
    password = _extract_full_userinfo(parsed)
    if not password:
        raise ValueError("hysteria2 URI missing password")
    qs = _parse_query_lower(parsed.query)
    remark = unquote(parsed.fragment) if parsed.fragment else f"{host}:{port}"

    tls_cfg = build_tls_config(
        enabled=True,
        server_name=_qs_first(qs, "sni", "peer", "servername"),
        insecure=_parse_insecure(qs),
        alpn=split_csv(_qs_first(qs, "alpn")),
    )
    outbound: dict[str, Any] = {
        "type": "hysteria2",
        "server": host,
        "server_port": port,
        "password": password,
        "tls": tls_cfg,
    }
    obfs_type = strip_ctrl_chars(_qs_first(qs, "obfs")).strip()
    obfs_password = strip_ctrl_chars(unquote(_qs_first(qs, "obfs-password", "obfs_password")))
    if obfs_type and obfs_type.lower() != "none":
        obfs_cfg: dict[str, Any] = {"type": obfs_type}
        if obfs_password:
            obfs_cfg["password"] = obfs_password
        outbound["obfs"] = obfs_cfg

    up_mbps = parse_bandwidth_mbps(_qs_first(qs, "upmbps", "up"))
    down_mbps = parse_bandwidth_mbps(_qs_first(qs, "downmbps", "down"))
    if up_mbps:
        outbound["up_mbps"] = up_mbps
    if down_mbps:
        outbound["down_mbps"] = down_mbps

    mport_raw = _qs_first(qs, "mport")
    if mport_raw:
        outbound["server_ports"] = [_parse_hy2_mport(mport_raw)]

    return ParsedNode(protocol="hysteria2", remark=remark, outbound=outbound)


def _parse_tuic(line: str) -> ParsedNode:
    parsed = urlsplit(line)
    host, port = _extract_host_port(parsed)
    userinfo = _extract_full_userinfo(parsed)
    if ":" not in userinfo:
        raise ValueError("tuic URI requires uuid:password in userinfo")
    uuid_str, password = userinfo.split(":", 1)
    if not uuid_str:
        raise ValueError("tuic URI missing uuid")
    qs = _parse_query_lower(parsed.query)
    remark = unquote(parsed.fragment) if parsed.fragment else f"{host}:{port}"

    tls_cfg = build_tls_config(
        enabled=True,
        server_name=_qs_first(qs, "sni", "peer", "servername"),
        insecure=_parse_insecure(qs),
        alpn=split_csv(_qs_first(qs, "alpn")),
    )
    outbound: dict[str, Any] = {
        "type": "tuic",
        "server": host,
        "server_port": port,
        "uuid": uuid_str,
        "password": password,
        "tls": tls_cfg,
    }
    cc = _qs_first(qs, "congestion_control", "congestion-controller")
    if cc:
        outbound["congestion_control"] = cc
    udp_mode = _qs_first(qs, "udp_relay_mode", "udp-relay-mode")
    if udp_mode:
        outbound["udp_relay_mode"] = udp_mode

    return ParsedNode(protocol="tuic", remark=remark, outbound=outbound)


def _parse_trojan(line: str) -> ParsedNode:
    parsed = urlsplit(line)
    host, port = _extract_host_port(parsed)
    password = _extract_full_userinfo(parsed)
    if not password:
        raise ValueError("trojan URI missing password")
    qs = _parse_query_lower(parsed.query)
    remark = unquote(parsed.fragment) if parsed.fragment else f"{host}:{port}"

    security = _qs_first(qs, "security", default="tls").lower()
    tls_enabled = security != "none"
    outbound: dict[str, Any] = {
        "type": "trojan",
        "server": host,
        "server_port": port,
        "password": password,
    }
    if tls_enabled:
        tls_cfg = build_tls_config(
            enabled=True,
            server_name=_qs_first(qs, "sni", "peer", "servername") or _qs_first(qs, "host"),
            insecure=_parse_insecure(qs),
            alpn=split_csv(_qs_first(qs, "alpn")),
            fingerprint=_qs_first(qs, "fp"),
        )
        if tls_cfg:
            outbound["tls"] = tls_cfg

    transport = build_transport_config(
        network=_qs_first(qs, "type", "net", default="tcp"),
        path=unquote(_qs_first(qs, "path")),
        host=_qs_first(qs, "host"),
        service_name=unquote(_qs_first(qs, "servicename", "service_name")),
    )
    if transport:
        outbound["transport"] = transport

    return ParsedNode(protocol="trojan", remark=remark, outbound=outbound)


def _parse_vmess(line: str) -> ParsedNode:
    encoded = line[len("vmess://"):].strip()
    fragment = ""
    if "#" in encoded:
        encoded, fragment = encoded.split("#", 1)
    raw = decode_base64_flexible(encoded).decode("utf-8")
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("vmess payload must be a JSON object")

    host = validate_outbound_server(str(obj.get("add") or ""))
    port = int(obj.get("port") or 0)
    if not (1 <= port <= 65535):
        raise ValueError(f"vmess invalid port: {port}")
    uuid_str = str(obj.get("id") or "").strip()
    if not uuid_str:
        raise ValueError("vmess missing 'id'")

    remark = str(obj.get("ps") or "").strip() or (unquote(fragment) if fragment else f"{host}:{port}")
    security = str(obj.get("scy") or "auto").strip() or "auto"
    alter_id = int(obj.get("aid") or 0)

    outbound: dict[str, Any] = {
        "type": "vmess",
        "server": host,
        "server_port": port,
        "uuid": uuid_str,
        "security": security,
        "alter_id": alter_id,
    }

    tls_flag = str(obj.get("tls") or "").strip().lower()
    if tls_flag in {"tls", "1", "true"}:
        sni = str(obj.get("sni") or obj.get("host") or "").strip()
        insecure = is_truthy(obj.get("allowInsecure")) or is_truthy(obj.get("insecure"))
        tls_cfg = build_tls_config(
            enabled=True,
            server_name=sni,
            insecure=insecure,
            alpn=split_csv(obj.get("alpn")),
            fingerprint=str(obj.get("fp") or ""),
        )
        if tls_cfg:
            outbound["tls"] = tls_cfg

    net = str(obj.get("net") or "tcp").strip().lower()
    v_path = str(obj.get("path") or "").strip()
    v_host = str(obj.get("host") or "").strip()
    # In vmess JSON, grpc stores serviceName in 'path'
    service_name = v_path if net == "grpc" else ""
    transport = build_transport_config(
        network=net,
        path=v_path if net != "grpc" else "",
        host=v_host,
        service_name=service_name,
    )
    if transport:
        outbound["transport"] = transport

    return ParsedNode(protocol="vmess", remark=remark, outbound=outbound)


def _parse_shadowsocks(line: str) -> ParsedNode:
    parsed = urlsplit(line)
    remark = unquote(parsed.fragment) if parsed.fragment else ""
    qs = _parse_query_lower(parsed.query)

    method = ""
    password = ""
    host = ""
    port = 0

    if "@" in parsed.netloc:
        # SIP002: ss://<base64(method:password)>@host:port or plain ss://method:password@host:port
        host, port = _extract_host_port(parsed)
        raw_userinfo, _ = parsed.netloc.rsplit("@", 1)
        unquoted_userinfo = unquote(raw_userinfo)
        if ":" in unquoted_userinfo:
            method, password = unquoted_userinfo.split(":", 1)
        else:
            decoded = decode_base64_flexible(unquoted_userinfo).decode("utf-8")
            if ":" not in decoded:
                raise ValueError("Invalid SIP002 shadowsocks userinfo")
            method, password = decoded.split(":", 1)
    else:
        # Legacy: ss://<base64(method:password@host:port)>#remark
        raw_payload = parsed.netloc + parsed.path
        decoded = decode_base64_flexible(unquote(raw_payload)).decode("utf-8")
        reparsed = urlsplit(f"ss://{decoded}")
        host, port = _extract_host_port(reparsed)
        userinfo = _extract_full_userinfo(reparsed)
        if ":" not in userinfo:
            raise ValueError("Invalid legacy shadowsocks userinfo")
        method, password = userinfo.split(":", 1)

    if not method or not password:
        raise ValueError("shadowsocks URI missing method or password")

    if not remark:
        remark = f"{host}:{port}"

    outbound: dict[str, Any] = {
        "type": "shadowsocks",
        "server": host,
        "server_port": port,
        "method": method,
        "password": password,
    }

    plugin_raw = unquote(_qs_first(qs, "plugin"))
    if plugin_raw:
        if ";" in plugin_raw:
            plugin_name, plugin_opts = plugin_raw.split(";", 1)
            clean_name = plugin_name.strip()
            if clean_name.lower() in ALLOWED_SS_PLUGINS:
                outbound["plugin"] = clean_name
                clean_opts = sanitize_ss_plugin_opts(plugin_opts)
                if clean_opts:
                    outbound["plugin_opts"] = clean_opts
        else:
            clean_name = plugin_raw.strip()
            if clean_name.lower() in ALLOWED_SS_PLUGINS:
                outbound["plugin"] = clean_name

    return ParsedNode(protocol="shadowsocks", remark=remark, outbound=outbound)


def parse_uri_line(line: str) -> ParsedNode | None:
    """Parse a single proxy share-link URI into a ParsedNode, or return None for blank/comment lines."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    raw_scheme, sep, _ = stripped.partition("://")
    if not sep:
        return None
    scheme = raw_scheme.lower()

    if scheme == "anytls":
        return _parse_anytls(stripped)
    if scheme == "vless":
        return _parse_vless(stripped)
    if scheme in ("hysteria2", "hy2"):
        return _parse_hysteria2(stripped)
    if scheme == "tuic":
        return _parse_tuic(stripped)
    if scheme == "trojan":
        return _parse_trojan(stripped)
    if scheme == "vmess":
        return _parse_vmess(stripped)
    if scheme == "ss":
        return _parse_shadowsocks(stripped)
    return None
