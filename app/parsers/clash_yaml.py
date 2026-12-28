"""Clash / Mihomo YAML subscription parser converting proxies into sing-box 1.14 outbounds."""

from __future__ import annotations

import re
import sys
from typing import Any

from app.parsers.models import (
    ALLOWED_SS_PLUGINS,
    ParsedNode,
    build_tls_config,
    build_transport_config,
    is_truthy,
    normalize_protocol,
    parse_bandwidth_mbps,
    sanitize_ss_plugin_opts,
    split_csv,
    strip_ctrl_chars,
    validate_outbound_server,
)

_TOP_LEVEL_KEY_RE = re.compile(r"""^["']?[A-Za-z0-9_.-]+["']?\s*:""")
_HY2_PORTS_RE = re.compile(r"^(\d+)-(\d+)$")
_HY2_HOP_INTERVAL_RE = re.compile(r"^(\d+)s?$")


def _parse_clash_hy2_ports(raw_ports: Any) -> str:
    if not isinstance(raw_ports, str):
        raise ValueError(f"Clash hysteria2 ports must be a 'start-end' string, got {raw_ports!r}")
    match = _HY2_PORTS_RE.match(raw_ports.strip())
    if not match:
        raise ValueError(f"Invalid Clash hysteria2 ports range: {raw_ports!r}")
    start = int(match.group(1))
    end = int(match.group(2))
    if not (1024 <= start < end <= 65535):
        raise ValueError(f"Clash hysteria2 ports out of bounds (1024..65535): {raw_ports!r}")
    span = end - start + 1
    if not (10 <= span <= 20000):
        raise ValueError(f"Clash hysteria2 ports span must be 10..20000 ports: {raw_ports!r}")
    return f"{start}:{end}"


def _parse_clash_hy2_hop_interval(raw_hop: Any) -> str:
    if isinstance(raw_hop, bool):
        raise ValueError(f"Invalid Clash hysteria2 hop-interval: {raw_hop!r}")
    if isinstance(raw_hop, int):
        interval = raw_hop
    elif isinstance(raw_hop, str):
        match = _HY2_HOP_INTERVAL_RE.match(raw_hop.strip())
        if not match:
            raise ValueError(f"Invalid Clash hysteria2 hop-interval: {raw_hop!r}")
        interval = int(match.group(1))
    else:
        raise ValueError(f"Invalid Clash hysteria2 hop-interval: {raw_hop!r}")
    if not (10 <= interval <= 3600):
        raise ValueError(f"Clash hysteria2 hop-interval must be 10..3600 seconds: {raw_hop!r}")
    return f"{interval}s"


def _convert_clash_proxy(proxy: dict[str, Any]) -> ParsedNode | None:
    raw_type = str(proxy.get("type") or "").strip()
    if not raw_type:
        return None
    protocol = normalize_protocol(raw_type)
    server = str(proxy.get("server") or "").strip()
    port_raw = proxy.get("port")
    if not server or not port_raw:
        return None
    server = validate_outbound_server(server)
    port = int(port_raw)
    if not (1 <= port <= 65535):
        return None
    remark = str(proxy.get("name") or f"{server}:{port}").strip()
    sni = str(proxy.get("sni") or proxy.get("servername") or "").strip()
    insecure = is_truthy(proxy.get("skip-cert-verify"))
    fp = str(proxy.get("client-fingerprint") or "").strip()
    alpn = split_csv(proxy.get("alpn"))

    if protocol == "anytls":
        password = str(proxy.get("password") or "")
        if not password:
            raise ValueError(f"Clash anytls proxy {remark!r} missing password")
        tls_cfg = build_tls_config(
            enabled=True, server_name=sni, insecure=insecure, alpn=alpn, fingerprint=fp
        )
        return ParsedNode(
            protocol="anytls",
            remark=remark,
            outbound={
                "type": "anytls",
                "server": server,
                "server_port": port,
                "password": password,
                "tls": tls_cfg,
            },
        )

    if protocol == "vless":
        uuid_str = str(proxy.get("uuid") or "").strip()
        if not uuid_str:
            raise ValueError(f"Clash vless proxy {remark!r} missing uuid")
        outbound: dict[str, Any] = {
            "type": "vless",
            "server": server,
            "server_port": port,
            "uuid": uuid_str,
        }
        flow = str(proxy.get("flow") or "").strip()
        if flow:
            outbound["flow"] = flow

        reality_opts = proxy.get("reality-opts")
        pbk = ""
        sid = ""
        if isinstance(reality_opts, dict):
            pbk = str(reality_opts.get("public-key") or "").strip()
            sid = str(reality_opts.get("short-id") or "").strip()

        tls_enabled = is_truthy(proxy.get("tls")) or bool(pbk)
        if tls_enabled:
            tls_cfg = build_tls_config(
                enabled=True,
                server_name=sni,
                insecure=insecure,
                alpn=alpn,
                fingerprint=fp,
                reality_public_key=pbk,
                reality_short_id=sid,
            )
            if tls_cfg:
                outbound["tls"] = tls_cfg

        transport = _build_clash_transport(proxy)
        if transport:
            outbound["transport"] = transport
        return ParsedNode(protocol="vless", remark=remark, outbound=outbound)

    if protocol == "hysteria2":
        password = str(proxy.get("password") or "")
        if not password:
            raise ValueError(f"Clash hysteria2 proxy {remark!r} missing password")
        tls_cfg = build_tls_config(enabled=True, server_name=sni, insecure=insecure, alpn=alpn)
        outbound = {
            "type": "hysteria2",
            "server": server,
            "server_port": port,
            "password": password,
            "tls": tls_cfg,
        }
        obfs = strip_ctrl_chars(str(proxy.get("obfs") or "")).strip()
        if obfs and obfs.lower() != "none":
            obfs_cfg: dict[str, Any] = {"type": obfs}
            obfs_pw = strip_ctrl_chars(str(proxy.get("obfs-password") or ""))
            if obfs_pw:
                obfs_cfg["password"] = obfs_pw
            outbound["obfs"] = obfs_cfg
        up_mbps = parse_bandwidth_mbps(proxy.get("up"))
        down_mbps = parse_bandwidth_mbps(proxy.get("down"))
        if up_mbps:
            outbound["up_mbps"] = up_mbps
        if down_mbps:
            outbound["down_mbps"] = down_mbps
        raw_ports = proxy.get("ports")
        has_ports = raw_ports is not None and str(raw_ports).strip() != ""
        if has_ports:
            outbound["server_ports"] = [_parse_clash_hy2_ports(raw_ports)]
        raw_hop = proxy.get("hop-interval")
        if raw_hop is not None and str(raw_hop).strip() != "":
            hop_interval = _parse_clash_hy2_hop_interval(raw_hop)
            if has_ports:
                outbound["hop_interval"] = hop_interval
        return ParsedNode(protocol="hysteria2", remark=remark, outbound=outbound)

    if protocol == "tuic":
        uuid_str = str(proxy.get("uuid") or "").strip()
        password = str(proxy.get("password") or "")
        if not uuid_str:
            raise ValueError(f"Clash tuic proxy {remark!r} missing uuid")
        tls_cfg = build_tls_config(enabled=True, server_name=sni, insecure=insecure, alpn=alpn)
        outbound = {
            "type": "tuic",
            "server": server,
            "server_port": port,
            "uuid": uuid_str,
            "password": password,
            "tls": tls_cfg,
        }
        cc = str(proxy.get("congestion-controller") or "").strip()
        if cc:
            outbound["congestion_control"] = cc
        udp_mode = str(proxy.get("udp-relay-mode") or "").strip()
        if udp_mode:
            outbound["udp_relay_mode"] = udp_mode
        return ParsedNode(protocol="tuic", remark=remark, outbound=outbound)

    if protocol == "trojan":
        password = str(proxy.get("password") or "")
        if not password:
            raise ValueError(f"Clash trojan proxy {remark!r} missing password")
        tls_cfg = build_tls_config(
            enabled=True, server_name=sni, insecure=insecure, alpn=alpn, fingerprint=fp
        )
        outbound = {
            "type": "trojan",
            "server": server,
            "server_port": port,
            "password": password,
            "tls": tls_cfg,
        }
        transport = _build_clash_transport(proxy)
        if transport:
            outbound["transport"] = transport
        return ParsedNode(protocol="trojan", remark=remark, outbound=outbound)

    if protocol == "vmess":
        uuid_str = str(proxy.get("uuid") or "").strip()
        if not uuid_str:
            raise ValueError(f"Clash vmess proxy {remark!r} missing uuid")
        outbound = {
            "type": "vmess",
            "server": server,
            "server_port": port,
            "uuid": uuid_str,
            "security": str(proxy.get("cipher") or "auto").strip() or "auto",
            "alter_id": int(proxy.get("alterId") or 0),
        }
        if is_truthy(proxy.get("tls")):
            tls_cfg = build_tls_config(
                enabled=True, server_name=sni, insecure=insecure, alpn=alpn, fingerprint=fp
            )
            if tls_cfg:
                outbound["tls"] = tls_cfg
        transport = _build_clash_transport(proxy)
        if transport:
            outbound["transport"] = transport
        return ParsedNode(protocol="vmess", remark=remark, outbound=outbound)

    if protocol == "shadowsocks":
        method = str(proxy.get("cipher") or "").strip()
        password = str(proxy.get("password") or "")
        if not method or not password:
            raise ValueError(f"Clash shadowsocks proxy {remark!r} missing cipher or password")
        outbound = {
            "type": "shadowsocks",
            "server": server,
            "server_port": port,
            "method": method,
            "password": password,
        }
        plugin = strip_ctrl_chars(str(proxy.get("plugin") or "")).strip()
        if plugin and plugin.lower() in ALLOWED_SS_PLUGINS:
            outbound["plugin"] = plugin
            plugin_opts = proxy.get("plugin-opts")
            if isinstance(plugin_opts, str):
                clean_opts = sanitize_ss_plugin_opts(plugin_opts)
                if clean_opts:
                    outbound["plugin_opts"] = clean_opts
            elif isinstance(plugin_opts, dict) and plugin_opts:
                outbound["plugin_opts"] = sanitize_ss_plugin_opts(_format_ss_plugin_opts(plugin, plugin_opts))
        return ParsedNode(protocol="shadowsocks", remark=remark, outbound=outbound)

    return None


def _format_ss_plugin_opts(plugin: str, opts: dict[str, Any]) -> str:
    pairs: list[str] = []
    if plugin == "obfs":
        mapping = {"mode": "obfs", "host": "obfs-host"}
        for k, v in opts.items():
            pairs.append(f"{mapping.get(k, k)}={v}")
    else:
        for k, v in opts.items():
            if v is True:
                pairs.append(str(k))
            elif v not in (False, None, ""):
                pairs.append(f"{k}={v}")
    return ";".join(pairs)


def _build_clash_transport(proxy: dict[str, Any]) -> dict[str, Any] | None:
    network = str(proxy.get("network") or "tcp").strip().lower()
    if network in {"", "tcp", "raw", "none"}:
        return None

    if network == "ws":
        raw_ws_opts = proxy.get("ws-opts")
        opts: dict[str, Any] = raw_ws_opts if isinstance(raw_ws_opts, dict) else {}
        raw_headers = opts.get("headers")
        headers: dict[str, Any] = raw_headers if isinstance(raw_headers, dict) else {}
        host = ""
        for k, v in headers.items():
            if str(k).lower() == "host":
                host = str(v)
                break
        transport = build_transport_config(
            network="ws",
            path=str(opts.get("path") or "/"),
            host=host,
            headers={str(k): str(v) for k, v in headers.items()},
        )
        if transport and opts.get("max-early-data"):
            try:
                ed = int(opts["max-early-data"])
                if ed > 0:
                    transport["max_early_data"] = ed
                    transport["early_data_header_name"] = strip_ctrl_chars(
                        str(opts.get("early-data-header-name") or "Sec-WebSocket-Protocol")
                    ).strip() or "Sec-WebSocket-Protocol"
            except (TypeError, ValueError):
                pass
        return transport

    if network == "grpc":
        raw_grpc_opts = proxy.get("grpc-opts")
        grpc_opts: dict[str, Any] = raw_grpc_opts if isinstance(raw_grpc_opts, dict) else {}
        return build_transport_config(
            network="grpc",
            service_name=str(grpc_opts.get("grpc-service-name") or ""),
        )

    if network in {"h2", "http"}:
        opts_key = "h2-opts" if network == "h2" else "http-opts"
        raw_http_opts = proxy.get(opts_key)
        http_opts: dict[str, Any] = raw_http_opts if isinstance(raw_http_opts, dict) else {}
        raw_hosts = http_opts.get("host") or []
        host = ",".join(str(h) for h in raw_hosts if str(h).strip()) if isinstance(raw_hosts, list) else str(raw_hosts)
        raw_path = http_opts.get("path") or "/"
        path = str(raw_path[0] if isinstance(raw_path, list) and raw_path else raw_path)
        return build_transport_config(network="http", path=path, host=host)

    return None


def _extract_proxies_yaml_slice(text: str) -> str | None:
    """Extract only the top-level `proxies:` block when free of YAML anchors/aliases."""
    lines = text.splitlines(keepends=True)
    start_idx = -1
    for idx, line in enumerate(lines):
        if line.startswith("proxies:"):
            rest = line[len("proxies:"):].split("#", 1)[0].strip()
            if rest:
                # Inline flow sequence or scalar; let full loader handle it.
                return None
            start_idx = idx
            break
    if start_idx < 0:
        return None

    end_idx = len(lines)
    for idx in range(start_idx + 1, len(lines)):
        line = lines[idx]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0] not in (" ", "\t") and (
            line.startswith(("...", "---")) or _TOP_LEVEL_KEY_RE.match(line)
        ):
            end_idx = idx
            break
    sliced = "".join(lines[start_idx:end_idx])
    if "&" in sliced or "*" in sliced:
        return None
    return sliced


def parse_clash_yaml(text: str) -> list[ParsedNode]:
    """Parse a Clash/Mihomo YAML subscription document."""
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError(
            "PyYAML is required to parse Clash YAML subscriptions. Install PyYAML or run inside Docker."
        ) from exc

    text = text.lstrip("\ufeff")
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    doc: Any = None
    sliced = _extract_proxies_yaml_slice(text)
    if sliced is not None:
        try:
            candidate = yaml.load(sliced, Loader=loader)
            if isinstance(candidate, dict) and isinstance(candidate.get("proxies"), list):
                doc = candidate
        except yaml.YAMLError:
            doc = None
    if doc is None:
        doc = yaml.load(text, Loader=loader)
    if not isinstance(doc, dict) or not isinstance(doc.get("proxies"), list):
        raise ValueError("Clash YAML subscription missing top-level 'proxies' list")

    nodes: list[ParsedNode] = []
    for idx, item in enumerate(doc["proxies"], start=1):
        if not isinstance(item, dict):
            continue
        try:
            node = _convert_clash_proxy(item)
        except Exception as exc:
            print(
                f"[parser] Warning: skipped malformed Clash proxy #{idx}: {exc}",
                file=sys.stderr,
                flush=True,
            )
            continue
        if node is not None:
            nodes.append(node)
    return nodes
