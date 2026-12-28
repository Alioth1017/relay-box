"""Unified multi-format subscription exporter for normalized ParsedNode lists.

Generates share-link URIs (v2rayN/Shadowrocket), Clash/Mihomo YAML,
sing-box 1.14 client JSON, Surge 5+ INI, and Loon INI profiles with strict
control-character/INI-injection sanitization and deterministic tag deduplication.
"""

from __future__ import annotations

import base64
import copy
import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from app.parsers.models import ParsedNode, strip_ctrl_chars
from app.platform_compat import atomic_replace_retry, secure_chmod_fd, secure_chmod_path
from app.settings import format_url_host, normalize_protocol_name

_INI_UNSAFE_RE = re.compile(r'[\x00-\x1f\x7f\u0085\u2028\u2029,=;\[\]"]+')
_MULTI_SPACE_RE = re.compile(r" {2,}")
_RESERVED_NODE_NAMES = frozenset({"direct", "block", "proxy", "auto", "reject"})

_CUSTOM_RULE_TYPES = frozenset({"domain", "domain_suffix", "domain_keyword", "ip_cidr"})
_CUSTOM_RULE_POLICIES = frozenset({"proxy", "direct", "reject"})
_MAX_CUSTOM_RULES = 100
_CUSTOM_RULE_UNSAFE_RE = re.compile(r"[\x00-\x1f\x7f\u0085\u2028\u2029\[\]=;,\r\n]")
_CUSTOM_RULE_KEYWORD_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CUSTOM_RULE_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_HY2_MPORT_VALUE_RE = re.compile(r"^(\d{4,5})[:-](\d{4,5})$")
_HY2_HOP_INTERVAL_RE = re.compile(r"^(\d+)s?$")
_POLICY_TO_TARGET = {
    "proxy": "RELAY",
    "direct": "DIRECT",
    "reject": "REJECT",
}
_RULE_TYPE_TO_PREFIX = {
    "domain": "DOMAIN",
    "domain_suffix": "DOMAIN-SUFFIX",
    "domain_keyword": "DOMAIN-KEYWORD",
}


class _QuotedStr(str):
    """Marker subclass serialized as a double-quoted YAML scalar (e.g. Clash Hy2 ports)."""


def _extract_hy2_mport(outbound: dict[str, Any]) -> tuple[int, int, int] | None:
    """Extract and validate Hysteria2 port-hopping (start, end, hop_interval_sec) from an outbound dict."""
    raw_ports = outbound.get("server_ports")
    if not isinstance(raw_ports, list) or len(raw_ports) != 1:
        return None
    port_spec = raw_ports[0]
    if not isinstance(port_spec, str):
        return None
    match = _HY2_MPORT_VALUE_RE.match(port_spec.strip())
    if not match:
        return None
    start = int(match.group(1))
    end = int(match.group(2))
    if not (1024 <= start < end <= 65535):
        return None

    raw_interval = outbound.get("hop_interval")
    if raw_interval is None or raw_interval == "":
        interval = 30
    elif isinstance(raw_interval, bool):
        return None
    elif isinstance(raw_interval, int):
        interval = raw_interval
    elif isinstance(raw_interval, str):
        imatch = _HY2_HOP_INTERVAL_RE.match(raw_interval.strip())
        if not imatch:
            return None
        interval = int(imatch.group(1))
    else:
        return None
    if not (10 <= interval <= 3600):
        return None
    return start, end, interval


def _validate_custom_domain(value: str, rtype: str) -> str:
    clean = value.lower()
    if len(clean) > 253 or clean.startswith(".") or clean.endswith("."):
        raise ValueError(f"Invalid {rtype} value in custom_rules: {value!r}")
    labels = clean.split(".")
    for label in labels:
        if not label or not _CUSTOM_RULE_LABEL_RE.match(label):
            raise ValueError(f"Invalid {rtype} label in custom_rules: {value!r}")
    return clean


def _validate_custom_rules(raw_rules: list[dict[str, Any]] | None) -> list[tuple[str, str, str]]:
    """Defensively validate structured custom routing rules for all export formats."""
    if not raw_rules:
        return []
    if not isinstance(raw_rules, list):
        raise ValueError("custom_rules must be a list")
    if len(raw_rules) > _MAX_CUSTOM_RULES:
        raise ValueError(f"custom_rules exceeds maximum of {_MAX_CUSTOM_RULES} entries")
    validated: list[tuple[str, str, str]] = []
    for idx, item in enumerate(raw_rules):
        if not isinstance(item, dict):
            raise ValueError(f"custom_rules[{idx}] must be an object")
        rtype = str(item.get("type") or "").strip().lower()
        if rtype not in _CUSTOM_RULE_TYPES:
            raise ValueError(f"custom_rules[{idx}].type must be one of {sorted(_CUSTOM_RULE_TYPES)}")
        policy = str(item.get("policy") or "").strip().lower()
        if policy not in _CUSTOM_RULE_POLICIES:
            raise ValueError(f"custom_rules[{idx}].policy must be one of {sorted(_CUSTOM_RULE_POLICIES)}")
        raw_val = item.get("value")
        if not isinstance(raw_val, str):
            raise ValueError(f"custom_rules[{idx}].value must be a string")
        if _CUSTOM_RULE_UNSAFE_RE.search(raw_val):
            raise ValueError(f"custom_rules[{idx}].value contains disallowed characters")
        val = raw_val.strip()
        if not val:
            raise ValueError(f"custom_rules[{idx}].value must not be empty")
        if rtype in ("domain", "domain_suffix"):
            norm = _validate_custom_domain(val, rtype)
        elif rtype == "domain_keyword":
            if not _CUSTOM_RULE_KEYWORD_RE.match(val):
                raise ValueError(f"custom_rules[{idx}].value is not a valid domain_keyword")
            norm = val
        else:
            try:
                net = ipaddress.ip_network(val, strict=False)
            except ValueError as exc:
                raise ValueError(f"custom_rules[{idx}].value is not a valid IP CIDR: {val!r}") from exc
            if net.prefixlen == 0:
                raise ValueError(f"custom_rules[{idx}].value must not be a /0 CIDR")
            norm = str(net)
        if _CUSTOM_RULE_UNSAFE_RE.search(norm):
            raise ValueError(f"custom_rules[{idx}].value contains unsafe characters")
        validated.append((rtype, norm, policy))
    return validated


def _format_rule_lines(
    validated_rules: list[tuple[str, str, str]],
    *,
    ini_strict: bool = False,
) -> list[str]:
    lines: list[str] = []
    for rtype, val, policy in validated_rules:
        target = _POLICY_TO_TARGET[policy]
        if rtype == "ip_cidr":
            prefix = "IP-CIDR6" if ":" in val else "IP-CIDR"
            line = f"{prefix},{val},{target},no-resolve"
        else:
            prefix = _RULE_TYPE_TO_PREFIX[rtype]
            line = f"{prefix},{val},{target}"
        if ini_strict and any(ch in line for ch in ("\r", "\n", "\u0085", "\u2028", "\u2029", "[", "]", "=", ";")):
            raise ValueError(f"Unsafe INI characters in custom rule: {line!r}")
        lines.append(line)
    return lines

CN_DIRECT_SUFFIXES: tuple[str, ...] = (
    "cn",
    "qq.com",
    "wechat.com",
    "alicdn.com",
    "alipay.com",
    "alibaba.com",
    "aliyun.com",
    "taobao.com",
    "tmall.com",
    "jd.com",
    "360buyimg.com",
    "baidu.com",
    "bdstatic.com",
    "bilibili.com",
    "hdslb.com",
    "bilivideo.com",
    "zhihu.com",
    "zhimg.com",
    "douyin.com",
    "bytedance.com",
    "163.com",
    "126.net",
    "netease.com",
    "meituan.com",
    "dianping.com",
    "xiaomi.com",
    "mi.com",
    "huawei.com",
    "ctrip.com",
    "weibo.com",
    "csdn.net",
    "gitee.com",
    "feishu.cn",
    "dingtalk.com",
)


def _clean_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return strip_ctrl_chars(str(value))


def sanitize_ini_value(value: Any, fallback: str = "") -> str:
    """Strip control/line-separator chars and INI-injection delimiters (, = [ ] ; \") for Surge/Loon."""
    raw = _clean_str(value, "")
    cleaned = _INI_UNSAFE_RE.sub(" ", raw)
    cleaned = _MULTI_SPACE_RE.sub(" ", cleaned).strip()
    while cleaned.startswith(("#", "//")):
        cleaned = cleaned.lstrip("#/").strip()
    return cleaned or fallback


def _sanitize_outbound_strings(obj: Any) -> Any:
    if isinstance(obj, str):
        return strip_ctrl_chars(obj)
    if isinstance(obj, list):
        return [_sanitize_outbound_strings(item) for item in obj]
    if isinstance(obj, dict):
        return {strip_ctrl_chars(str(k)): _sanitize_outbound_strings(v) for k, v in obj.items()}
    return obj


def _write_secure_file_if_changed(path: Path, data: str) -> bool:
    """Write text atomically with 0600 perms only when contents differ from disk."""
    encoded = data.encode("utf-8")
    if path.is_file():
        try:
            if path.read_bytes() == encoded:
                if (path.stat().st_mode & 0o777) != 0o600:
                    secure_chmod_path(path, 0o600)
                return False
        except OSError:
            pass
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        secure_chmod_fd(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
        atomic_replace_retry(tmp_path, path)
        secure_chmod_path(path, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return True


def deduplicate_nodes(nodes: list[ParsedNode]) -> list[ParsedNode]:
    """Return copied nodes with sanitized, unique remarks avoiding reserved names."""
    used_lower: set[str] = set()
    result: list[ParsedNode] = []
    for node in nodes:
        proto = normalize_protocol_name(_clean_str(node.protocol or node.outbound.get("type")))
        base = _clean_str(node.remark).strip() or "node"
        counter = 1
        candidate = base
        while candidate.lower() in used_lower or candidate.lower() in _RESERVED_NODE_NAMES:
            counter += 1
            candidate = f"{base} #{counter}"
        used_lower.add(candidate.lower())

        outbound_copy = _sanitize_outbound_strings(copy.deepcopy(node.outbound))
        if isinstance(outbound_copy, dict):
            outbound_copy["type"] = proto
        result.append(
            ParsedNode(
                protocol=proto,
                remark=candidate,
                outbound=outbound_copy if isinstance(outbound_copy, dict) else {},
                source_url=_clean_str(node.source_url),
            )
        )
    return result


def _get_tls(outbound: dict[str, Any]) -> dict[str, Any]:
    raw = outbound.get("tls")
    return raw if isinstance(raw, dict) else {}


def _get_transport(outbound: dict[str, Any]) -> dict[str, Any]:
    raw = outbound.get("transport")
    return raw if isinstance(raw, dict) else {}


def _get_ws_host(transport: dict[str, Any], fallback: str = "") -> str:
    headers = transport.get("headers")
    if isinstance(headers, dict):
        for k, v in headers.items():
            if str(k).lower() == "host" and v:
                return _clean_str(v).strip()
    return _clean_str(fallback).strip()


def _get_alpn_list(tls_cfg: dict[str, Any]) -> list[str]:
    raw = tls_cfg.get("alpn")
    if isinstance(raw, list):
        return [_clean_str(item).strip() for item in raw if _clean_str(item).strip()]
    if isinstance(raw, str) and raw.strip():
        return [_clean_str(raw).strip()]
    return []


def _get_fingerprint(tls_cfg: dict[str, Any]) -> str:
    utls = tls_cfg.get("utls")
    if isinstance(utls, dict) and utls.get("enabled", True):
        return _clean_str(utls.get("fingerprint")).strip()
    return ""


def _get_reality(tls_cfg: dict[str, Any]) -> tuple[str, str]:
    reality = tls_cfg.get("reality")
    if isinstance(reality, dict) and reality.get("enabled", True):
        pbk = _clean_str(reality.get("public_key")).strip()
        sid = _clean_str(reality.get("short_id")).strip()
        return pbk, sid
    return "", ""


def build_uri_from_node(node: ParsedNode) -> str:
    """Convert a single normalized ParsedNode into its standard share-link URI."""
    ob = node.outbound
    proto = normalize_protocol_name(_clean_str(node.protocol or ob.get("type")))
    remark = _clean_str(node.remark).strip() or "node"
    server = _clean_str(ob.get("server")).strip()
    port = int(ob.get("server_port") or 0)
    if not server or not (1 <= port <= 65535):
        return ""
    url_host = format_url_host(server)
    tls_cfg = _get_tls(ob)
    tls_enabled = bool(tls_cfg.get("enabled", False))
    sni = _clean_str(tls_cfg.get("server_name")).strip()
    alpn = _get_alpn_list(tls_cfg)
    fp = _get_fingerprint(tls_cfg)
    pbk, sid = _get_reality(tls_cfg)
    transport = _get_transport(ob)
    net_type = _clean_str(transport.get("type") or "tcp").strip().lower()
    frag = quote(remark)

    if proto == "vless":
        uid = _clean_str(ob.get("uuid")).strip()
        if not uid:
            return ""
        params: dict[str, str] = {"encryption": "none"}
        flow = _clean_str(ob.get("flow")).strip()
        if flow:
            params["flow"] = flow
        if pbk:
            params["security"] = "reality"
            if sni:
                params["sni"] = sni
            params["fp"] = fp or "chrome"
            params["pbk"] = pbk
            if sid:
                params["sid"] = sid
        elif tls_enabled:
            params["security"] = "tls"
            if sni:
                params["sni"] = sni
            if fp:
                params["fp"] = fp
            if alpn:
                params["alpn"] = ",".join(alpn)
        else:
            params["security"] = "none"
        params["type"] = net_type or "tcp"
        if net_type == "ws":
            ws_host = _get_ws_host(transport, sni or server)
            ws_path = _clean_str(transport.get("path") or "/").strip()
            if ws_host:
                params["host"] = ws_host
            if ws_path:
                params["path"] = ws_path
        elif net_type == "grpc":
            svc = _clean_str(transport.get("service_name")).strip()
            if svc:
                params["serviceName"] = svc
        elif net_type == "httpupgrade":
            hu_host = _clean_str(transport.get("host")).strip()
            hu_path = _clean_str(transport.get("path")).strip()
            if hu_host:
                params["host"] = hu_host
            if hu_path:
                params["path"] = hu_path
        if tls_cfg.get("insecure"):
            params["insecure"] = "1"
        return f"vless://{quote(uid, safe='')}@{url_host}:{port}?{urlencode(params)}#{frag}"

    if proto == "hysteria2":
        pw = _clean_str(ob.get("password")).strip()
        if not pw:
            return ""
        params = {}
        if sni:
            params["sni"] = sni
        if alpn:
            params["alpn"] = ",".join(alpn)
        obfs = ob.get("obfs")
        if isinstance(obfs, dict) and obfs.get("type"):
            params["obfs"] = _clean_str(obfs["type"]).strip()
            if obfs.get("password"):
                params["obfs-password"] = _clean_str(obfs["password"]).strip()
        if tls_cfg.get("insecure"):
            params["insecure"] = "1"
        mport = _extract_hy2_mport(ob)
        if mport is not None:
            start, end, _interval = mport
            params["mport"] = f"{start}-{end}"
        qs = f"?{urlencode(params)}" if params else ""
        return f"hysteria2://{quote(pw, safe='')}@{url_host}:{port}{qs}#{frag}"

    if proto == "anytls":
        pw = _clean_str(ob.get("password")).strip()
        if not pw:
            return ""
        params = {}
        if sni:
            params["sni"] = sni
        if alpn:
            params["alpn"] = ",".join(alpn)
        if fp:
            params["fp"] = fp
        if tls_cfg.get("insecure"):
            params["insecure"] = "1"
        qs = f"?{urlencode(params)}" if params else ""
        return f"anytls://{quote(pw, safe='')}@{url_host}:{port}{qs}#{frag}"

    if proto == "tuic":
        uid = _clean_str(ob.get("uuid")).strip()
        pw = _clean_str(ob.get("password")).strip()
        if not uid or not pw:
            return ""
        params = {}
        cc = _clean_str(ob.get("congestion_control")).strip()
        if cc:
            params["congestion_control"] = cc
        if alpn:
            params["alpn"] = ",".join(alpn)
        if sni:
            params["sni"] = sni
        udp_mode = _clean_str(ob.get("udp_relay_mode")).strip()
        if udp_mode:
            params["udp_relay_mode"] = udp_mode
        if tls_cfg.get("insecure"):
            params["allow_insecure"] = "1"
        qs = f"?{urlencode(params)}" if params else ""
        return f"tuic://{quote(uid, safe='')}:{quote(pw, safe='')}@{url_host}:{port}{qs}#{frag}"

    if proto == "trojan":
        pw = _clean_str(ob.get("password")).strip()
        if not pw:
            return ""
        params = {}
        if tls_enabled:
            params["security"] = "tls"
            if sni:
                params["sni"] = sni
            if fp:
                params["fp"] = fp
            if alpn:
                params["alpn"] = ",".join(alpn)
            if tls_cfg.get("insecure"):
                params["allowInsecure"] = "1"
        else:
            params["security"] = "none"
        if net_type and net_type != "tcp":
            params["type"] = net_type
            if net_type == "ws":
                ws_host = _get_ws_host(transport, "")
                ws_path = _clean_str(transport.get("path")).strip()
                if ws_host:
                    params["host"] = ws_host
                if ws_path:
                    params["path"] = ws_path
            elif net_type == "grpc":
                svc = _clean_str(transport.get("service_name")).strip()
                if svc:
                    params["serviceName"] = svc
        qs = f"?{urlencode(params)}" if params else ""
        return f"trojan://{quote(pw, safe='')}@{url_host}:{port}{qs}#{frag}"

    if proto == "vmess":
        uid = _clean_str(ob.get("uuid")).strip()
        if not uid:
            return ""
        vmess_obj: dict[str, Any] = {
            "v": "2",
            "ps": remark,
            "add": server,
            "port": str(port),
            "id": uid,
            "aid": str(int(ob.get("alter_id") or 0)),
            "scy": _clean_str(ob.get("security") or "auto").strip(),
            "net": net_type or "tcp",
            "type": "none",
            "host": "",
            "path": "",
            "tls": "tls" if tls_enabled else "",
        }
        if tls_enabled:
            if sni:
                vmess_obj["sni"] = sni
            if fp:
                vmess_obj["fp"] = fp
            if alpn:
                vmess_obj["alpn"] = ",".join(alpn)
            if tls_cfg.get("insecure"):
                vmess_obj["allowInsecure"] = "1"
        if net_type == "ws":
            vmess_obj["host"] = _get_ws_host(transport, "")
            vmess_obj["path"] = _clean_str(transport.get("path") or "/")
        elif net_type == "grpc":
            vmess_obj["path"] = _clean_str(transport.get("service_name"))
        elif net_type in {"http", "h2"}:
            hosts = transport.get("host")
            vmess_obj["host"] = ",".join(_clean_str(h) for h in hosts) if isinstance(hosts, list) else _clean_str(hosts)
            vmess_obj["path"] = _clean_str(transport.get("path") or "/")
        elif net_type == "httpupgrade":
            vmess_obj["host"] = _clean_str(transport.get("host"))
            vmess_obj["path"] = _clean_str(transport.get("path") or "/")
        encoded = base64.b64encode(
            json.dumps(vmess_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        return f"vmess://{encoded}"

    if proto == "shadowsocks":
        method = _clean_str(ob.get("method")).strip()
        pw = _clean_str(ob.get("password")).strip()
        if not method or not pw:
            return ""
        userinfo = base64.urlsafe_b64encode(f"{method}:{pw}".encode()).decode("ascii").rstrip("=")
        params = {}
        plugin = _clean_str(ob.get("plugin")).strip()
        if plugin:
            plugin_opts = _clean_str(ob.get("plugin_opts")).strip()
            params["plugin"] = f"{plugin};{plugin_opts}" if plugin_opts else plugin
        qs = f"?{urlencode(params)}" if params else ""
        return f"ss://{userinfo}@{url_host}:{port}{qs}#{frag}"

    return ""


def _node_to_clash_proxy(node: ParsedNode) -> dict[str, Any] | None:
    ob = node.outbound
    proto = normalize_protocol_name(_clean_str(node.protocol or ob.get("type")))
    name = _clean_str(node.remark).strip() or "node"
    server = _clean_str(ob.get("server")).strip()
    port = int(ob.get("server_port") or 0)
    if not server or not (1 <= port <= 65535):
        return None
    tls_cfg = _get_tls(ob)
    tls_enabled = bool(tls_cfg.get("enabled", False))
    sni = _clean_str(tls_cfg.get("server_name")).strip()
    alpn = _get_alpn_list(tls_cfg)
    fp = _get_fingerprint(tls_cfg)
    pbk, sid = _get_reality(tls_cfg)
    transport = _get_transport(ob)
    net_type = _clean_str(transport.get("type") or "tcp").strip().lower()

    if proto == "vless":
        uid = _clean_str(ob.get("uuid")).strip()
        if not uid:
            return None
        entry: dict[str, Any] = {
            "name": name,
            "type": "vless",
            "server": server,
            "port": port,
            "uuid": uid,
            "network": net_type or "tcp",
            "tls": tls_enabled,
            "udp": True,
        }
        flow = _clean_str(ob.get("flow")).strip()
        if flow:
            entry["flow"] = flow
        if sni:
            entry["servername"] = sni
        if fp:
            entry["client-fingerprint"] = fp
        if alpn:
            entry["alpn"] = alpn
        if tls_cfg.get("insecure"):
            entry["skip-cert-verify"] = True
        if pbk:
            reality_opts: dict[str, str] = {"public-key": pbk}
            if sid:
                reality_opts["short-id"] = sid
            entry["reality-opts"] = reality_opts
        if net_type == "ws":
            ws_opts: dict[str, Any] = {"path": _clean_str(transport.get("path") or "/")}
            ws_host = _get_ws_host(transport, sni or server)
            if ws_host:
                ws_opts["headers"] = {"Host": ws_host}
            entry["ws-opts"] = ws_opts
        elif net_type == "grpc":
            svc = _clean_str(transport.get("service_name")).strip()
            if svc:
                entry["grpc-opts"] = {"grpc-service-name": svc}
        elif net_type in {"http", "h2"}:
            entry["h2-opts"] = {
                "path": _clean_str(transport.get("path") or "/"),
                "host": transport.get("host") or ([sni] if sni else []),
            }
        return entry

    if proto == "hysteria2":
        pw = _clean_str(ob.get("password")).strip()
        if not pw:
            return None
        entry = {
            "name": name,
            "type": "hysteria2",
            "server": server,
            "port": port,
            "password": pw,
            "udp": True,
        }
        if sni:
            entry["sni"] = sni
        if alpn:
            entry["alpn"] = alpn
        if tls_cfg.get("insecure"):
            entry["skip-cert-verify"] = True
        obfs = ob.get("obfs")
        if isinstance(obfs, dict) and obfs.get("type"):
            entry["obfs"] = _clean_str(obfs["type"]).strip()
            if obfs.get("password"):
                entry["obfs-password"] = _clean_str(obfs["password"]).strip()
        if ob.get("up_mbps"):
            entry["up"] = f"{int(ob['up_mbps'])} Mbps"
        if ob.get("down_mbps"):
            entry["down"] = f"{int(ob['down_mbps'])} Mbps"
        mport = _extract_hy2_mport(ob)
        if mport is not None:
            start, end, interval = mport
            entry["ports"] = _QuotedStr(f"{start}-{end}")
            entry["hop-interval"] = interval
        return entry

    if proto == "anytls":
        pw = _clean_str(ob.get("password")).strip()
        if not pw:
            return None
        entry = {
            "name": name,
            "type": "anytls",
            "server": server,
            "port": port,
            "password": pw,
            "udp": True,
        }
        if sni:
            entry["sni"] = sni
        if alpn:
            entry["alpn"] = alpn
        if fp:
            entry["client-fingerprint"] = fp
        if tls_cfg.get("insecure"):
            entry["skip-cert-verify"] = True
        return entry

    if proto == "tuic":
        uid = _clean_str(ob.get("uuid")).strip()
        pw = _clean_str(ob.get("password")).strip()
        if not uid or not pw:
            return None
        entry = {
            "name": name,
            "type": "tuic",
            "server": server,
            "port": port,
            "uuid": uid,
            "password": pw,
            "udp": True,
        }
        cc = _clean_str(ob.get("congestion_control")).strip()
        if cc:
            entry["congestion-controller"] = cc
        if alpn:
            entry["alpn"] = alpn
        if sni:
            entry["sni"] = sni
        udp_mode = _clean_str(ob.get("udp_relay_mode")).strip()
        if udp_mode:
            entry["udp-relay-mode"] = udp_mode
        if tls_cfg.get("insecure"):
            entry["skip-cert-verify"] = True
        return entry

    if proto == "trojan":
        pw = _clean_str(ob.get("password")).strip()
        if not pw:
            return None
        entry = {
            "name": name,
            "type": "trojan",
            "server": server,
            "port": port,
            "password": pw,
            "udp": True,
        }
        if sni:
            entry["sni"] = sni
        if alpn:
            entry["alpn"] = alpn
        if fp:
            entry["client-fingerprint"] = fp
        if tls_cfg.get("insecure"):
            entry["skip-cert-verify"] = True
        if net_type == "ws":
            entry["network"] = "ws"
            ws_opts = {"path": _clean_str(transport.get("path") or "/")}
            ws_host = _get_ws_host(transport, "")
            if ws_host:
                ws_opts["headers"] = {"Host": ws_host}
            entry["ws-opts"] = ws_opts
        elif net_type == "grpc":
            entry["network"] = "grpc"
            svc = _clean_str(transport.get("service_name")).strip()
            if svc:
                entry["grpc-opts"] = {"grpc-service-name": svc}
        return entry

    if proto == "vmess":
        uid = _clean_str(ob.get("uuid")).strip()
        if not uid:
            return None
        entry = {
            "name": name,
            "type": "vmess",
            "server": server,
            "port": port,
            "uuid": uid,
            "alterId": int(ob.get("alter_id") or 0),
            "cipher": _clean_str(ob.get("security") or "auto").strip(),
            "tls": tls_enabled,
            "udp": True,
        }
        if sni:
            entry["servername"] = sni
        if fp:
            entry["client-fingerprint"] = fp
        if alpn:
            entry["alpn"] = alpn
        if tls_cfg.get("insecure"):
            entry["skip-cert-verify"] = True
        if net_type == "ws":
            entry["network"] = "ws"
            ws_opts = {"path": _clean_str(transport.get("path") or "/")}
            ws_host = _get_ws_host(transport, "")
            if ws_host:
                ws_opts["headers"] = {"Host": ws_host}
            entry["ws-opts"] = ws_opts
        elif net_type == "grpc":
            entry["network"] = "grpc"
            svc = _clean_str(transport.get("service_name")).strip()
            if svc:
                entry["grpc-opts"] = {"grpc-service-name": svc}
        elif net_type in {"http", "h2"}:
            entry["network"] = "h2"
            entry["h2-opts"] = {
                "path": _clean_str(transport.get("path") or "/"),
                "host": transport.get("host") or [],
            }
        return entry

    if proto == "shadowsocks":
        method = _clean_str(ob.get("method")).strip()
        pw = _clean_str(ob.get("password")).strip()
        if not method or not pw:
            return None
        entry = {
            "name": name,
            "type": "ss",
            "server": server,
            "port": port,
            "cipher": method,
            "password": pw,
            "udp": True,
        }
        plugin = _clean_str(ob.get("plugin")).strip()
        if plugin:
            if plugin.lower() == "obfs-local":
                entry["plugin"] = "obfs"
            else:
                entry["plugin"] = plugin
            raw_opts = _clean_str(ob.get("plugin_opts")).strip()
            if raw_opts:
                opts_dict: dict[str, Any] = {}
                for part in raw_opts.split(";"):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        k = k.strip()
                        v = v.strip()
                        if k == "obfs":
                            opts_dict["mode"] = v
                        elif k == "obfs-host":
                            opts_dict["host"] = v
                        elif k == "tls":
                            opts_dict["tls"] = True
                        elif k:
                            opts_dict[k] = v
                    elif part.strip().lower() == "tls":
                        opts_dict["tls"] = True
                if opts_dict:
                    entry["plugin-opts"] = opts_dict
        return entry

    return None


def build_clash_yaml_from_nodes(
    nodes: list[ParsedNode],
    *,
    rule_template: str = "minimal",
    custom_rules: list[dict[str, Any]] | None = None,
) -> str:
    """Build a Clash / Mihomo YAML subscription profile from normalized ParsedNodes."""
    import yaml

    deduped = deduplicate_nodes(nodes)
    validated_custom = _validate_custom_rules(custom_rules)
    proxies: list[dict[str, Any]] = []
    proxy_names: list[str] = []
    for node in deduped:
        entry = _node_to_clash_proxy(node)
        if entry is not None:
            proxies.append(entry)
            proxy_names.append(str(entry["name"]))

    tpl = (rule_template or "minimal").strip().lower()
    clash_rules = ["GEOIP,PRIVATE,DIRECT,no-resolve"]
    clash_rules.extend(_format_rule_lines(validated_custom))
    if tpl == "cn_direct":
        clash_rules.extend(f"DOMAIN-SUFFIX,{suffix},DIRECT" for suffix in CN_DIRECT_SUFFIXES)
    clash_rules.append("MATCH,RELAY")

    doc: dict[str, Any] = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "RELAY",
                "type": "select",
                "proxies": [*proxy_names, "DIRECT"],
            }
        ],
        "rules": clash_rules,
    }
    base_dumper: type[Any] = getattr(yaml, "CSafeDumper", yaml.SafeDumper)

    class _QuotedYamlDumper(base_dumper):
        pass

    _QuotedYamlDumper.add_representer(
        _QuotedStr,
        lambda dumper, data: dumper.represent_scalar("tag:yaml.org,2002:str", str(data), style='"'),
    )
    return str(yaml.dump(doc, Dumper=_QuotedYamlDumper, allow_unicode=True, sort_keys=False))


def build_singbox_json_from_nodes(
    nodes: list[ParsedNode],
    *,
    rule_template: str = "minimal",
    custom_rules: list[dict[str, Any]] | None = None,
) -> str:
    """Build a sing-box 1.14 client JSON subscription profile from normalized ParsedNodes."""
    deduped = deduplicate_nodes(nodes)
    validated_custom = _validate_custom_rules(custom_rules)
    node_outbounds: list[dict[str, Any]] = []
    node_tags: list[str] = []
    for node in deduped:
        ob = copy.deepcopy(node.outbound)
        server = _clean_str(ob.get("server")).strip()
        port = int(ob.get("server_port") or 0)
        if not server or not (1 <= port <= 65535):
            continue
        proto = normalize_protocol_name(_clean_str(node.protocol or ob.get("type")))
        ob["type"] = proto
        ob["tag"] = node.remark
        ob.pop("detour", None)
        if proto == "hysteria2":
            mport = _extract_hy2_mport(ob)
            if mport is not None:
                start, end, interval = mport
                ob["server_ports"] = [f"{start}:{end}"]
                ob["hop_interval"] = f"{interval}s"
                ob.pop("server_port", None)
            else:
                ob.pop("server_ports", None)
                ob.pop("hop_interval", None)
        node_outbounds.append(ob)
        node_tags.append(node.remark)

    tpl = (rule_template or "minimal").strip().lower()
    sb_rules: list[dict[str, Any]] = [
        {"action": "sniff"},
        {"ip_is_private": True, "outbound": "direct"},
    ]
    for rtype, val, policy in validated_custom:
        if policy == "reject":
            sb_rules.append({rtype: [val], "action": "reject"})
        else:
            sb_rules.append({rtype: [val], "outbound": policy})
    if tpl == "cn_direct":
        sb_rules.append(
            {
                "domain_suffix": [f".{s}" if "." not in s else s for s in CN_DIRECT_SUFFIXES],
                "outbound": "direct",
            }
        )

    doc: dict[str, Any] = {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [{"type": "local", "tag": "local-dns"}],
            "final": "local-dns",
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 2080,
            }
        ],
        "outbounds": [
            {
                "type": "selector",
                "tag": "proxy",
                "outbounds": [*node_tags, "direct"],
                "default": node_tags[0] if node_tags else "direct",
            },
            *node_outbounds,
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "default_domain_resolver": "local-dns",
            "rules": sb_rules,
            "final": "proxy",
        },
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def _dedupe_ini_name(raw_name: str, used_lower: set[str], fallback: str = "relay-node") -> str:
    base = sanitize_ini_value(raw_name, fallback=fallback)
    counter = 1
    candidate = base
    while candidate.lower() in used_lower or candidate.lower() in _RESERVED_NODE_NAMES:
        counter += 1
        candidate = f"{base} #{counter}"
    used_lower.add(candidate.lower())
    return candidate


def build_surge_from_nodes(
    nodes: list[ParsedNode],
    *,
    rule_template: str = "minimal",
    custom_rules: list[dict[str, Any]] | None = None,
) -> str:
    """Build a Surge 5+ INI profile from normalized ParsedNodes with strict INI sanitization."""
    deduped = deduplicate_nodes(nodes)
    validated_custom = _validate_custom_rules(custom_rules)
    proxy_lines: list[str] = []
    proxy_names: list[str] = []
    used_ini_lower: set[str] = set()

    for node in deduped:
        ob = node.outbound
        proto = normalize_protocol_name(_clean_str(node.protocol or ob.get("type")))
        server = sanitize_ini_value(ob.get("server"))
        port = int(ob.get("server_port") or 0)
        if not server or not (1 <= port <= 65535):
            continue
        tls_cfg = _get_tls(ob)
        sni = sanitize_ini_value(tls_cfg.get("server_name") or server)
        transport = _get_transport(ob)
        net_type = _clean_str(transport.get("type") or "tcp").strip().lower()

        if proto == "hysteria2":
            pw = sanitize_ini_value(ob.get("password"))
            if not pw:
                continue
            disp = _dedupe_ini_name(node.remark, used_ini_lower)
            proxy_names.append(disp)
            hy2_line = f"{disp} = hysteria2, {server}, {port}, password={pw}, sni={sni}"
            mport = _extract_hy2_mport(ob)
            if mport is not None:
                start, end, interval = mport
                hy2_line += f", port-hopping={start}-{end}, port-hopping-interval={interval}"
            proxy_lines.append(hy2_line)
        elif proto == "tuic":
            uid = sanitize_ini_value(ob.get("uuid"))
            pw = sanitize_ini_value(ob.get("password"))
            if not uid or not pw:
                continue
            disp = _dedupe_ini_name(node.remark, used_ini_lower)
            proxy_names.append(disp)
            proxy_lines.append(f"{disp} = tuic-v5, {server}, {port}, password={pw}, uuid={uid}, sni={sni}")
        elif proto == "trojan":
            pw = sanitize_ini_value(ob.get("password"))
            if not pw:
                continue
            disp = _dedupe_ini_name(node.remark, used_ini_lower)
            parts = [f"trojan, {server}, {port}, password={pw}", f"sni={sni}"]
            if net_type == "ws":
                ws_path = sanitize_ini_value(transport.get("path") or "/", fallback="/")
                ws_host = sanitize_ini_value(_get_ws_host(transport, sni))
                parts.extend(["ws=true", f"ws-path={ws_path}"])
                if ws_host:
                    parts.append(f"ws-headers=Host:{ws_host}")
            proxy_names.append(disp)
            proxy_lines.append(f"{disp} = {', '.join(parts)}")
        elif proto == "vmess":
            uid = sanitize_ini_value(ob.get("uuid"))
            if not uid:
                continue
            disp = _dedupe_ini_name(node.remark, used_ini_lower)
            tls_enabled = bool(tls_cfg.get("enabled", False))
            parts = [f"vmess, {server}, {port}, username={uid}"]
            if tls_enabled:
                parts.extend(["tls=true", f"sni={sni}"])
            if net_type == "ws":
                ws_path = sanitize_ini_value(transport.get("path") or "/", fallback="/")
                ws_host = sanitize_ini_value(_get_ws_host(transport, sni))
                parts.extend(["ws=true", f"ws-path={ws_path}"])
                if ws_host:
                    parts.append(f"ws-headers=Host:{ws_host}")
            proxy_names.append(disp)
            proxy_lines.append(f"{disp} = {', '.join(parts)}")
        elif proto == "shadowsocks":
            method = sanitize_ini_value(ob.get("method"))
            pw = sanitize_ini_value(ob.get("password"))
            if not method or not pw:
                continue
            disp = _dedupe_ini_name(node.remark, used_ini_lower)
            proxy_names.append(disp)
            proxy_lines.append(f"{disp} = ss, {server}, {port}, encrypt-method={method}, password={pw}, udp-relay=true")

    if not proxy_lines:
        proxy_lines.append(
            "# Tip: Enable Public Hysteria2 or TUIC v5 in relay-box for native Surge 5+ proxy nodes"
        )

    group_members = ", ".join([*proxy_names, "DIRECT"]) if proxy_names else "DIRECT"
    tpl = (rule_template or "minimal").strip().lower()
    rules = ["GEOIP,PRIVATE,DIRECT,no-resolve"]
    rules.extend(_format_rule_lines(validated_custom, ini_strict=True))
    if tpl == "cn_direct":
        rules.extend(f"DOMAIN-SUFFIX,{suffix},DIRECT" for suffix in CN_DIRECT_SUFFIXES)
    rules.append("FINAL,RELAY")

    sections = [
        "[General]",
        "loglevel = notify",
        "",
        "[Proxy]",
        *proxy_lines,
        "",
        "[Proxy Group]",
        f"RELAY = select, {group_members}",
        "",
        "[Rule]",
        *rules,
    ]
    return "\n".join(sections) + "\n"


def build_loon_from_nodes(
    nodes: list[ParsedNode],
    *,
    rule_template: str = "minimal",
    custom_rules: list[dict[str, Any]] | None = None,
) -> str:
    """Build a Loon INI profile from normalized ParsedNodes with strict INI sanitization."""
    deduped = deduplicate_nodes(nodes)
    validated_custom = _validate_custom_rules(custom_rules)
    proxy_lines: list[str] = []
    proxy_names: list[str] = []
    used_ini_lower: set[str] = set()

    for node in deduped:
        ob = node.outbound
        proto = normalize_protocol_name(_clean_str(node.protocol or ob.get("type")))
        server = sanitize_ini_value(ob.get("server"))
        port = int(ob.get("server_port") or 0)
        if not server or not (1 <= port <= 65535):
            continue
        tls_cfg = _get_tls(ob)
        tls_enabled = bool(tls_cfg.get("enabled", False))
        sni = sanitize_ini_value(tls_cfg.get("server_name") or server)
        pbk, sid = _get_reality(tls_cfg)
        transport = _get_transport(ob)
        net_type = _clean_str(transport.get("type") or "tcp").strip().lower()

        if proto == "vless":
            uid = sanitize_ini_value(ob.get("uuid"))
            if not uid:
                continue
            disp = _dedupe_ini_name(node.remark, used_ini_lower)
            if pbk:
                safe_pbk = sanitize_ini_value(pbk)
                safe_sid = sanitize_ini_value(sid)
                flow = sanitize_ini_value(ob.get("flow") or "xtls-rprx-vision", fallback="xtls-rprx-vision")
                proxy_names.append(disp)
                proxy_lines.append(
                    f'{disp} = VLESS, {server}, {port}, "{uid}", flow={flow}, '
                    f"transport=tcp, over-tls=true, tls-name={sni}, "
                    f"reality-base64-pubkey={safe_pbk}, reality-short-id={safe_sid}, udp=true"
                )
            elif net_type == "ws":
                ws_path = sanitize_ini_value(transport.get("path") or "/ws", fallback="/ws")
                ws_host = sanitize_ini_value(_get_ws_host(transport, server), fallback=server)
                proxy_names.append(disp)
                proxy_lines.append(
                    f'{disp} = VLESS, {server}, {port}, "{uid}", '
                    f"transport=ws, path={ws_path}, host={ws_host}, over-tls={'true' if tls_enabled else 'false'}, "
                    f"tls-name={sni}, udp=true"
                )
            else:
                proxy_names.append(disp)
                proxy_lines.append(
                    f'{disp} = VLESS, {server}, {port}, "{uid}", '
                    f"transport=tcp, over-tls={'true' if tls_enabled else 'false'}, tls-name={sni}, udp=true"
                )
        elif proto == "hysteria2":
            pw = sanitize_ini_value(ob.get("password"))
            if not pw:
                continue
            disp = _dedupe_ini_name(node.remark, used_ini_lower)
            proxy_names.append(disp)
            proxy_lines.append(
                f'{disp} = Hysteria2, {server}, {port}, "{pw}", tls-name={sni}, udp=true'
            )
        elif proto == "tuic":
            uid = sanitize_ini_value(ob.get("uuid"))
            pw = sanitize_ini_value(ob.get("password"))
            if not uid or not pw:
                continue
            cc = sanitize_ini_value(ob.get("congestion_control") or "bbr", fallback="bbr")
            disp = _dedupe_ini_name(node.remark, used_ini_lower)
            proxy_names.append(disp)
            proxy_lines.append(
                f'{disp} = TUIC, {server}, {port}, "{pw}", uuid="{uid}", '
                f"version=5, congestion-control={cc}, sni={sni}"
            )
        elif proto == "trojan":
            pw = sanitize_ini_value(ob.get("password"))
            if not pw:
                continue
            disp = _dedupe_ini_name(node.remark, used_ini_lower)
            parts = [f'trojan, {server}, {port}, "{pw}"', f"tls-name={sni}"]
            if net_type == "ws":
                ws_path = sanitize_ini_value(transport.get("path") or "/", fallback="/")
                ws_host = sanitize_ini_value(_get_ws_host(transport, sni))
                parts.extend(["transport=ws", f"path={ws_path}"])
                if ws_host:
                    parts.append(f"host={ws_host}")
            proxy_names.append(disp)
            proxy_lines.append(f"{disp} = {', '.join(parts)}")
        elif proto == "vmess":
            uid = sanitize_ini_value(ob.get("uuid"))
            if not uid:
                continue
            cipher = sanitize_ini_value(ob.get("security") or "auto", fallback="auto")
            disp = _dedupe_ini_name(node.remark, used_ini_lower)
            parts = [f'vmess, {server}, {port}, {cipher}, "{uid}"', f"over-tls={'true' if tls_enabled else 'false'}"]
            if tls_enabled:
                parts.append(f"tls-name={sni}")
            if net_type == "ws":
                ws_path = sanitize_ini_value(transport.get("path") or "/", fallback="/")
                ws_host = sanitize_ini_value(_get_ws_host(transport, sni))
                parts.extend(["transport=ws", f"path={ws_path}"])
                if ws_host:
                    parts.append(f"host={ws_host}")
            proxy_names.append(disp)
            proxy_lines.append(f"{disp} = {', '.join(parts)}")
        elif proto == "shadowsocks":
            method = sanitize_ini_value(ob.get("method"))
            pw = sanitize_ini_value(ob.get("password"))
            if not method or not pw:
                continue
            disp = _dedupe_ini_name(node.remark, used_ini_lower)
            proxy_names.append(disp)
            proxy_lines.append(f'{disp} = Shadowsocks, {server}, {port}, {method}, "{pw}", udp=true')

    group_members = ", ".join([*proxy_names, "DIRECT"]) if proxy_names else "DIRECT"
    tpl = (rule_template or "minimal").strip().lower()
    rules = ["GEOIP,PRIVATE,DIRECT,no-resolve"]
    rules.extend(_format_rule_lines(validated_custom, ini_strict=True))
    if tpl == "cn_direct":
        rules.extend(f"DOMAIN-SUFFIX,{suffix},DIRECT" for suffix in CN_DIRECT_SUFFIXES)
    rules.append("FINAL,RELAY")

    sections = [
        "[Proxy]",
        *proxy_lines,
        "",
        "[Proxy Group]",
        f"RELAY = select, {group_members}",
        "",
        "[Rule]",
        *rules,
    ]
    return "\n".join(sections) + "\n"


def write_subscription_bundle_from_nodes(
    target_dir: Path,
    nodes: list[ParsedNode],
    *,
    rule_template: str = "minimal",
    custom_rules: list[dict[str, Any]] | None = None,
) -> tuple[Path, Path, Path, Path]:
    """Write all 6 client subscription formats from normalized nodes, returning a 4-tuple of core paths."""
    target_dir.mkdir(parents=True, exist_ok=True)
    deduped = deduplicate_nodes(nodes)
    validated_custom = _validate_custom_rules(custom_rules)
    links = [link for node in deduped if (link := build_uri_from_node(node))]
    plain_text = ("\n".join(links) + "\n") if links else ""
    b64_text = (base64.b64encode(plain_text.encode("utf-8")).decode("ascii") + "\n") if plain_text else ""

    share_links_path = target_dir / "share_links.txt"
    sub_path = target_dir / "sub.txt"
    sub_clash_path = target_dir / "sub_clash.yaml"
    sub_singbox_path = target_dir / "sub_singbox.json"

    _write_secure_file_if_changed(share_links_path, plain_text)
    _write_secure_file_if_changed(sub_path, b64_text)
    _write_secure_file_if_changed(
        sub_clash_path,
        build_clash_yaml_from_nodes(
            deduped, rule_template=rule_template, custom_rules=custom_rules if validated_custom else None
        ),
    )
    _write_secure_file_if_changed(
        sub_singbox_path,
        build_singbox_json_from_nodes(
            deduped, rule_template=rule_template, custom_rules=custom_rules if validated_custom else None
        ),
    )
    _write_secure_file_if_changed(
        target_dir / "sub_surge.conf",
        build_surge_from_nodes(
            deduped, rule_template=rule_template, custom_rules=custom_rules if validated_custom else None
        ),
    )
    _write_secure_file_if_changed(
        target_dir / "sub_loon.conf",
        build_loon_from_nodes(
            deduped, rule_template=rule_template, custom_rules=custom_rules if validated_custom else None
        ),
    )
    return sub_path, share_links_path, sub_clash_path, sub_singbox_path


__all__ = [
    "CN_DIRECT_SUFFIXES",
    "build_clash_yaml_from_nodes",
    "build_loon_from_nodes",
    "build_singbox_json_from_nodes",
    "build_surge_from_nodes",
    "build_uri_from_node",
    "deduplicate_nodes",
    "sanitize_ini_value",
    "write_subscription_bundle_from_nodes",
]
