"""Build and validate sing-box 1.14 relay configuration and client subscription files."""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import copy
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import string
import subprocess
import tempfile
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from app.fetcher import fetch_region_nodes, fetch_text
from app.parsers import parse_subscription
from app.parsers.models import ParsedNode
from app.settings import format_url_host, load_settings

PUBLIC_INBOUND_TAG = "in-vless-public"
PUBLIC_HY2_INBOUND_TAG = "in-hy2-public"
PUBLIC_WS_INBOUND_TAG = "in-vless-ws-public"
PUBLIC_ANYTLS_INBOUND_TAG = "in-anytls-public"
PUBLIC_TUIC_INBOUND_TAG = "in-tuic-public"
SUB_ID_RE = re.compile(r"^sub_[a-f0-9]{8}$")
_TOKEN_ALPHABET = string.ascii_letters + string.digits
SYNC_LOCK_FILENAME = ".sync.lock"
CLASH_API_FILENAME = "clash_api.json"


def generate_hy2_password() -> str:
    """Generate a strong 24-character random password for Hysteria2 authentication."""
    return "".join(secrets.choice(_TOKEN_ALPHABET) for _ in range(24))
_CN_DIRECT_SUFFIXES = (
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
_sync_tls = threading.local()
_validated_cfg_lock = threading.Lock()
_validated_cfg_cache: dict[
    tuple[
        str,
        str,
        tuple[int, int, int] | None,
        tuple[tuple[str, tuple[int, int, int] | None], ...],
    ],
    bool,
] = {}


@contextlib.contextmanager
def sync_lock(data_dir: Path):
    """Cross-process exclusive lock (reentrant per thread) guarding config & subscription mutations."""
    key = str(data_dir.resolve())
    depths: dict[str, int] = getattr(_sync_tls, "depths", {})
    if depths.get(key, 0) > 0:
        depths[key] += 1
        _sync_tls.depths = depths
        try:
            yield
        finally:
            depths[key] -= 1
        return

    data_dir.mkdir(parents=True, exist_ok=True)
    lock_path = data_dir / SYNC_LOCK_FILENAME
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        depths[key] = 1
        _sync_tls.depths = depths
        try:
            yield
        finally:
            depths[key] -= 1
            if depths[key] <= 0:
                depths.pop(key, None)
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        os.close(fd)


def generate_sub_token(length: int = 32) -> str:
    return "".join(secrets.choice(_TOKEN_ALPHABET) for _ in range(length))


def normalize_public_subscriptions(raw_subs: Any) -> tuple[list[dict[str, Any]], bool]:
    """Normalize custom downstream subscriptions in public_inbound.json, backfilling missing UUIDs."""
    if not isinstance(raw_subs, list):
        return [], raw_subs is not None
    normalized: list[dict[str, Any]] = []
    changed = False
    seen_ids: set[str] = set()
    seen_tokens: set[str] = set()
    for item in raw_subs:
        if not isinstance(item, dict):
            changed = True
            continue
        sub_id = str(item.get("id") or "").strip().lower()
        if not SUB_ID_RE.match(sub_id) or sub_id in seen_ids:
            changed = True
            continue
        seen_ids.add(sub_id)

        name = str(item.get("name") or sub_id).strip()[:60] or sub_id
        token = str(item.get("token") or "").strip()
        if not token or token in seen_tokens:
            token = generate_sub_token()
            changed = True
        seen_tokens.add(token)

        enabled = item.get("enabled", True)
        if not isinstance(enabled, bool):
            enabled = bool(enabled)
            changed = True

        include_auto = item.get("include_auto", False)
        if not isinstance(include_auto, bool):
            include_auto = bool(include_auto)
            changed = True

        raw_regions = item.get("regions")
        regions: list[str] = []
        seen_r: set[str] = set()
        if isinstance(raw_regions, list):
            for tag in raw_regions:
                clean = str(tag or "").strip().lower()
                if clean and clean != "auto" and clean not in seen_r:
                    seen_r.add(clean)
                    regions.append(clean)
        else:
            changed = True

        raw_users = item.get("users")
        users: dict[str, str] = {}
        if isinstance(raw_users, dict):
            for k, v in raw_users.items():
                if isinstance(k, str) and isinstance(v, str) and v:
                    users[k] = v
        else:
            changed = True

        raw_hy2_users = item.get("hy2_users")
        hy2_users: dict[str, str] = {}
        if isinstance(raw_hy2_users, dict):
            for k, v in raw_hy2_users.items():
                if isinstance(k, str) and isinstance(v, str) and v:
                    hy2_users[k] = v
        else:
            changed = True

        raw_anytls_users = item.get("anytls_users")
        anytls_users: dict[str, str] = {}
        if isinstance(raw_anytls_users, dict):
            for k, v in raw_anytls_users.items():
                if isinstance(k, str) and isinstance(v, str) and v:
                    anytls_users[k] = v
        else:
            changed = True

        raw_tuic_users = item.get("tuic_users")
        tuic_users: dict[str, str] = {}
        if isinstance(raw_tuic_users, dict):
            for k, v in raw_tuic_users.items():
                if isinstance(k, str) and isinstance(v, str) and v:
                    tuic_users[k] = v
        else:
            changed = True

        targets = (["auto"] if include_auto else []) + regions
        for t in targets:
            if t not in users or not users[t]:
                users[t] = str(uuid.uuid4())
                changed = True
            if t not in hy2_users or not hy2_users[t]:
                hy2_users[t] = generate_hy2_password()
                changed = True
            if t not in anytls_users or not anytls_users[t]:
                anytls_users[t] = generate_hy2_password()
                changed = True
            if t not in tuic_users or not tuic_users[t]:
                tuic_users[t] = generate_hy2_password()
                changed = True

        raw_max_ips = item.get("max_online_ips", 0)
        if isinstance(raw_max_ips, int) and not isinstance(raw_max_ips, bool):
            max_online_ips = max(0, min(100, raw_max_ips))
        else:
            max_online_ips = 0
            changed = True

        normalized.append(
            {
                "id": sub_id,
                "name": name,
                "token": token,
                "enabled": enabled,
                "include_auto": include_auto,
                "regions": regions,
                "users": users,
                "hy2_users": hy2_users,
                "anytls_users": anytls_users,
                "tuic_users": tuic_users,
                "expires_at": str(item.get("expires_at") or "").strip(),
                "traffic_limit_gb": float(item.get("traffic_limit_gb") or 0.0)
                if isinstance(item.get("traffic_limit_gb"), (int, float))
                and not isinstance(item.get("traffic_limit_gb"), bool)
                else 0.0,
                "max_online_ips": max_online_ips,
                "disabled_reason": str(item.get("disabled_reason") or "").strip(),
            }
        )
    return normalized, changed


@dataclass
class SyncResult:
    """Summary returned by sync_once()."""

    changed: bool
    config_path: Path
    sub_path: Path
    share_links_path: Path
    users: list[dict[str, str]]
    selected_nodes: dict[str, ParsedNode]
    cache_fallback_tags: list[str]
    public_cfg: dict[str, Any]
    regions: list[dict[str, Any]]
    settings: dict[str, Any]
    user_order: list[str]
    sub_clash_path: Path | None = None
    sub_singbox_path: Path | None = None


def write_secure_file(path: Path, data: str) -> None:
    """Write text atomically to path with 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def write_secure_file_if_changed(path: Path, data: str) -> bool:
    """Write text atomically with 0600 perms only when contents differ from disk."""
    encoded = data.encode("utf-8")
    if path.is_file():
        try:
            if path.read_bytes() == encoded:
                if (path.stat().st_mode & 0o777) != 0o600:
                    os.chmod(path, 0o600)
                return False
        except OSError:
            pass
    write_secure_file(path, data)
    return True


def load_or_create_auth(auth_path: Path) -> list[dict[str, str]]:
    """Load inbound auth users from auth.json, or generate default credentials."""
    if not auth_path.exists():
        alphabet = string.ascii_letters + string.digits
        password = "".join(secrets.choice(alphabet) for _ in range(20))
        payload = {"users": [{"username": "relay", "password": password}]}
        write_secure_file(auth_path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        os.chmod(auth_path, 0o600)
        payload = json.loads(auth_path.read_text(encoding="utf-8"))

    users = payload.get("users")
    if not isinstance(users, list) or not users:
        raise ValueError(f"{auth_path} must contain a non-empty 'users' list")

    validated: list[dict[str, str]] = []
    for idx, entry in enumerate(users):
        if not isinstance(entry, dict):
            raise ValueError(f"{auth_path} users[{idx}] must be an object")
        username = entry.get("username")
        password = entry.get("password")
        if not isinstance(username, str) or not username or not isinstance(password, str) or not password:
            raise ValueError(f"{auth_path} users[{idx}] must have non-empty string 'username' and 'password'")
        validated.append({"username": username, "password": password})
    return validated


def generate_reality_keypair(sing_box_bin: Path) -> tuple[str, str]:
    """Generate a Reality X25519 keypair via sing-box CLI."""
    if not sing_box_bin.exists():
        raise FileNotFoundError(f"sing-box binary not found: {sing_box_bin}")
    try:
        proc = subprocess.run(
            [str(sing_box_bin), "generate", "reality-keypair"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("sing-box generate reality-keypair timed out after 15s") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"sing-box generate reality-keypair failed: {proc.stderr}")

    priv = ""
    pub = ""
    for line in proc.stdout.splitlines():
        if line.startswith("PrivateKey:"):
            priv = line.split(":", 1)[1].strip()
        elif line.startswith("PublicKey:"):
            pub = line.split(":", 1)[1].strip()
    if not priv or not pub:
        raise RuntimeError(f"Unexpected reality-keypair output: {proc.stdout!r}")
    return priv, pub


def load_or_create_public_inbound(
    path: Path,
    sing_box_bin: Path,
    settings: dict[str, Any],
    user_order: list[str],
) -> dict[str, Any]:
    """Load persistent VLESS-Reality settings while syncing non-secret settings and new region UUIDs."""
    domain = str(settings["domain"])
    vless_port = int(settings["public_vless_port"])
    sub_port = int(settings["sub_port"])
    sni = str(settings["sni"])
    portal_enabled = bool(settings.get("portal_enabled", False))

    if not path.exists():
        priv, pub = generate_reality_keypair(sing_box_bin)
        payload: dict[str, Any] = {
            "domain": domain,
            "vless_port": vless_port,
            "sub_port": sub_port,
            "portal_enabled": portal_enabled,
            "sub_token": generate_sub_token(),
            "sni": sni,
            "private_key": priv,
            "public_key": pub,
            "short_id": secrets.token_hex(4),
            "users": {name: str(uuid.uuid4()) for name in user_order},
            "hy2_users": {name: generate_hy2_password() for name in user_order},
            "anytls_users": {name: generate_hy2_password() for name in user_order},
            "tuic_users": {name: generate_hy2_password() for name in user_order},
            "subscriptions": [],
        }
        write_secure_file(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return payload

    os.chmod(path, 0o600)
    payload = json.loads(path.read_text(encoding="utf-8"))
    for key in ("sub_token", "private_key", "public_key", "short_id", "users"):
        if key not in payload or not payload[key]:
            raise ValueError(f"{path} missing required field: {key}")

    users = payload["users"]
    if not isinstance(users, dict):
        raise ValueError(f"{path} 'users' must be an object")

    changed = False
    for key, val in (
        ("domain", domain),
        ("vless_port", vless_port),
        ("sub_port", sub_port),
        ("sni", sni),
        ("portal_enabled", portal_enabled),
    ):
        if payload.get(key) != val:
            payload[key] = val
            changed = True

    for name in user_order:
        if not isinstance(users.get(name), str) or not users[name]:
            users[name] = str(uuid.uuid4())
            changed = True

    hy2_users = payload.get("hy2_users")
    if not isinstance(hy2_users, dict):
        hy2_users = {}
        payload["hy2_users"] = hy2_users
        changed = True
    for name in user_order:
        if not isinstance(hy2_users.get(name), str) or not hy2_users[name]:
            hy2_users[name] = generate_hy2_password()
            changed = True

    for map_key in ("anytls_users", "tuic_users"):
        pw_map = payload.get(map_key)
        if not isinstance(pw_map, dict):
            pw_map = {}
            payload[map_key] = pw_map
            changed = True
        for name in user_order:
            if not isinstance(pw_map.get(name), str) or not pw_map[name]:
                pw_map[name] = generate_hy2_password()
                changed = True

    if "subscriptions" not in payload:
        payload["subscriptions"] = []
        changed = True
    else:
        norm_subs, subs_changed = normalize_public_subscriptions(payload.get("subscriptions"))
        if subs_changed:
            payload["subscriptions"] = norm_subs
            changed = True

    if changed:
        write_secure_file(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    return payload


def load_or_create_clash_api_secret(data_dir: Path) -> str:
    """Load or generate a 64-hex random secret for the loopback-only clash_api."""
    path = data_dir / CLASH_API_FILENAME
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            secret = str(raw.get("secret") or "").strip() if isinstance(raw, dict) else ""
            if len(secret) >= 32:
                return secret
        except (OSError, json.JSONDecodeError):
            pass
    secret = secrets.token_hex(32)
    write_secure_file(path, json.dumps({"secret": secret}, indent=2) + "\n")
    return secret


def _clean_node_remarks(raw_list: Any) -> list[str]:
    if not isinstance(raw_list, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_list:
        val = str(item or "").strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


def select_nodes_for_region(
    nodes: list[ParsedNode],
    region: dict[str, Any],
    limit: int | None = None,
) -> list[ParsedNode]:
    """Filter nodes honoring manual block/pin overrides and protocol priority."""
    exclude_pattern = str(region.get("exclude_regex") or "")
    include_pattern = str(region.get("node_regex") or "")
    exclude_re = re.compile(exclude_pattern) if exclude_pattern else None
    include_re = re.compile(include_pattern) if include_pattern else None
    pinned_order = _clean_node_remarks(region.get("pinned_nodes"))
    blocked_set = set(_clean_node_remarks(region.get("blocked_nodes")))

    max_count = max(1, min(5, int(limit if limit is not None else region.get("top_n", 1))))
    protocols = [str(p).lower() for p in region.get("protocols", [])]
    selected: list[ParsedNode] = []
    seen_idx: set[int] = set()

    # 1. Promote non-blocked pinned nodes in explicit pin order.
    for pinned_name in pinned_order:
        if pinned_name in blocked_set:
            continue
        for idx, node in enumerate(nodes):
            if idx in seen_idx:
                continue
            if node.remark.strip() == pinned_name:
                selected.append(node)
                seen_idx.add(idx)
                if len(selected) >= max_count:
                    return selected
                break

    # 2. Fill remaining slots via exclude/include regex + protocol priority.
    filtered: list[tuple[int, ParsedNode]] = []
    for idx, node in enumerate(nodes):
        if idx in seen_idx:
            continue
        if node.remark.strip() in blocked_set:
            continue
        if exclude_re and exclude_re.search(node.remark):
            continue
        if include_re and not include_re.search(node.remark):
            continue
        filtered.append((idx, node))

    for proto in protocols:
        for idx, node in filtered:
            if idx in seen_idx:
                continue
            if node.protocol.lower() == proto:
                selected.append(node)
                seen_idx.add(idx)
                if len(selected) >= max_count:
                    return selected

    if not selected:
        raise RuntimeError(
            f"No nodes matched filters for region '{region['tag']}' "
            f"(total={len(nodes)}, node_regex={include_pattern!r}, exclude_regex={exclude_pattern!r})"
        )
    return selected


def inspect_region_nodes(
    nodes: list[ParsedNode],
    region: dict[str, Any],
) -> list[dict[str, Any]]:
    """Return all upstream nodes annotated with pin/block/regex/selection status."""
    exclude_pattern = str(region.get("exclude_regex") or "")
    include_pattern = str(region.get("node_regex") or "")
    exclude_re = re.compile(exclude_pattern) if exclude_pattern else None
    include_re = re.compile(include_pattern) if include_pattern else None
    pinned_set = set(_clean_node_remarks(region.get("pinned_nodes")))
    blocked_set = set(_clean_node_remarks(region.get("blocked_nodes")))
    allowed_protos = {str(p).lower() for p in region.get("protocols", [])}

    try:
        selected_objs = select_nodes_for_region(nodes, region)
        selected_ids = {id(n) for n in selected_objs}
    except RuntimeError:
        selected_ids = set()

    items: list[dict[str, Any]] = []
    for node in nodes:
        remark = node.remark.strip()
        is_blocked = remark in blocked_set
        is_pinned = remark in pinned_set
        is_selected = id(node) in selected_ids
        if is_selected:
            status = "selected"
        elif is_blocked:
            status = "blocked"
        elif (exclude_re and exclude_re.search(node.remark)) or (include_re and not include_re.search(node.remark)):
            status = "excluded_regex"
        elif node.protocol.lower() not in allowed_protos:
            status = "excluded_protocol"
        else:
            status = "eligible"
        items.append(
            {
                "remark": node.remark,
                "protocol": node.protocol,
                "server": str(node.outbound.get("server") or ""),
                "server_port": int(node.outbound.get("server_port") or 0),
                "pinned": is_pinned,
                "blocked": is_blocked,
                "selected": is_selected,
                "status": status,
            }
        )
    return items


def select_node_for_region(nodes: list[ParsedNode], region: dict[str, Any]) -> ParsedNode:
    """Filter out unwanted/non-matching nodes and pick the first node matching protocol priority."""
    return select_nodes_for_region(nodes, region, limit=1)[0]


def build_config(
    users: list[dict[str, str]],
    selected_nodes: dict[str, ParsedNode],
    public_cfg: dict[str, Any],
    regions: list[dict[str, Any]],
    settings: dict[str, Any],
    user_order: list[str],
    *,
    candidate_nodes: dict[str, list[ParsedNode]] | None = None,
    clash_api_secret: str = "",
    cert_dir: Path | None = None,
    cache_file_path: Path | None = None,
) -> dict[str, Any]:
    """Build a sing-box 1.14 multi-port LAN + VLESS-Reality + optional Hysteria2 relay config."""
    auto_port = int(settings["lan_auto_port"])
    lan_listen = str(settings.get("lan_listen") or "0.0.0.0").strip() or "0.0.0.0"
    auto_inbound_tag = "in-auto"
    hy2_enabled = bool(settings.get("public_hy2_enabled", False))
    ws_enabled = bool(settings.get("public_ws_enabled", False))
    ws_mode = str(settings.get("public_ws_mode") or "tls").strip().lower()
    ws_path = str(settings.get("public_ws_path") or "/ws").strip()
    ws_port = int(settings.get("public_ws_port", 20822))
    anytls_enabled = bool(settings.get("public_anytls_enabled", False))
    tuic_enabled = bool(settings.get("public_tuic_enabled", False))
    public_inbounds = [PUBLIC_INBOUND_TAG]
    if hy2_enabled:
        public_inbounds.append(PUBLIC_HY2_INBOUND_TAG)
    if ws_enabled:
        public_inbounds.append(PUBLIC_WS_INBOUND_TAG)
    if anytls_enabled:
        public_inbounds.append(PUBLIC_ANYTLS_INBOUND_TAG)
    if tuic_enabled:
        public_inbounds.append(PUBLIC_TUIC_INBOUND_TAG)

    inbounds: list[dict[str, Any]] = [
        {
            "type": "mixed",
            "tag": auto_inbound_tag,
            "listen": lan_listen,
            "listen_port": auto_port,
            "reuse_addr": True,
            "users": users,
        }
    ]
    outbounds: list[dict[str, Any]] = []
    endpoints: list[dict[str, Any]] = []
    route_rules: list[dict[str, Any]] = [
        {"action": "sniff", "timeout": "300ms"},
        {"inbound": list(public_inbounds), "ip_is_private": True, "action": "reject"},
        {
            "inbound": list(public_inbounds),
            "ip_cidr": ["169.254.0.0/16", "fe80::/10", "100.64.0.0/10"],
            "action": "reject",
        },
        {"ip_is_private": True, "outbound": "direct"},
    ]

    exit_nodes_map = {
        str(e["id"]): e
        for e in (settings.get("exit_nodes") or [])
        if isinstance(e, dict) and e.get("id")
    }

    for region in regions:
        tag = str(region["tag"])
        inbound_tag = str(region["inbound_tag"])
        cands = (candidate_nodes or {}).get(tag) or [selected_nodes[tag]]
        detour_exit_id = str(region.get("detour_exit") or "").strip().lower()
        exit_spec = exit_nodes_map.get(detour_exit_id) if detour_exit_id else None

        inbounds.append(
            {
                "type": "mixed",
                "tag": inbound_tag,
                "listen": lan_listen,
                "listen_port": int(region["lan_port"]),
                "reuse_addr": True,
                "users": users,
            }
        )
        hop_tag = f"{tag}-hop" if exit_spec is not None else tag
        if len(cands) > 1:
            cand_tags: list[str] = []
            for idx, cand in enumerate(cands, start=1):
                c_tag = f"{hop_tag}#{idx}"
                outbound = copy.deepcopy(cand.outbound)
                outbound["tag"] = c_tag
                outbound.pop("detour", None)
                outbounds.append(outbound)
                cand_tags.append(c_tag)
            outbounds.append(
                {
                    "type": "selector",
                    "tag": hop_tag,
                    "outbounds": cand_tags,
                    "default": cand_tags[0],
                }
            )
        else:
            outbound = copy.deepcopy(cands[0].outbound)
            outbound["tag"] = hop_tag
            outbound.pop("detour", None)
            outbounds.append(outbound)

        if exit_spec is not None:
            e_type = str(exit_spec["type"]).lower()
            if e_type == "wireguard":
                peer_doc: dict[str, Any] = {
                    "address": str(exit_spec["server"]),
                    "port": int(exit_spec["server_port"]),
                    "public_key": str(exit_spec["peer_public_key"]),
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                }
                if exit_spec.get("pre_shared_key"):
                    peer_doc["pre_shared_key"] = str(exit_spec["pre_shared_key"])
                if exit_spec.get("reserved"):
                    peer_doc["reserved"] = [int(x) for x in exit_spec["reserved"]]
                endpoints.append(
                    {
                        "type": "wireguard",
                        "tag": tag,
                        "address": list(exit_spec["local_address"]),
                        "private_key": str(exit_spec["private_key"]),
                        "mtu": int(exit_spec.get("mtu", 1280)),
                        "detour": hop_tag,
                        "peers": [peer_doc],
                    }
                )
            elif e_type == "uri":
                parsed_exit_nodes = parse_subscription(str(exit_spec["uri"]))
                if len(parsed_exit_nodes) != 1:
                    raise ValueError(
                        f"exit_node {exit_spec['id']!r} URI must parse to exactly 1 proxy node"
                    )
                exit_ob = copy.deepcopy(parsed_exit_nodes[0].outbound)
                exit_ob["tag"] = tag
                exit_ob["detour"] = hop_tag
                outbounds.append(exit_ob)
            else:
                exit_ob = {
                    "type": e_type,
                    "tag": tag,
                    "server": str(exit_spec["server"]),
                    "server_port": int(exit_spec["server_port"]),
                    "detour": hop_tag,
                }
                if exit_spec.get("username"):
                    exit_ob["username"] = str(exit_spec["username"])
                if exit_spec.get("password"):
                    exit_ob["password"] = str(exit_spec["password"])
                if e_type == "http" and exit_spec.get("tls"):
                    exit_ob["tls"] = {"enabled": True}
                outbounds.append(exit_ob)

        route_rules.append({"inbound": [inbound_tag], "outbound": tag})

    public_users_map = public_cfg["users"]
    assert isinstance(public_users_map, dict)
    public_hy2_map = public_cfg.get("hy2_users") if isinstance(public_cfg.get("hy2_users"), dict) else {}
    public_anytls_map = public_cfg.get("anytls_users") if isinstance(public_cfg.get("anytls_users"), dict) else {}
    public_tuic_map = public_cfg.get("tuic_users") if isinstance(public_cfg.get("tuic_users"), dict) else {}
    public_sni = str(public_cfg["sni"])
    active_tags = {str(r["tag"]) for r in regions}

    vless_users: list[dict[str, str]] = [
        {
            "name": name,
            "uuid": str(public_users_map[name]),
            "flow": "xtls-rprx-vision",
        }
        for name in user_order
    ]
    vless_ws_users: list[dict[str, str]] = [
        {
            "name": name,
            "uuid": str(public_users_map[name]),
        }
        for name in user_order
    ]
    hy2_users_list: list[dict[str, str]] = [
        {
            "name": name,
            "password": str(public_hy2_map[name]),
        }
        for name in user_order
        if public_hy2_map.get(name)
    ]
    anytls_users_list: list[dict[str, str]] = [
        {
            "name": name,
            "password": str(public_anytls_map[name]),
        }
        for name in user_order
        if public_anytls_map.get(name)
    ]
    tuic_users_list: list[dict[str, str]] = [
        {
            "name": name,
            "uuid": str(public_users_map[name]),
            "password": str(public_tuic_map[name]),
        }
        for name in user_order
        if public_users_map.get(name) and public_tuic_map.get(name)
    ]
    auto_auth_users: list[str] = ["auto"]
    users_by_outbound: dict[str, list[str]] = {
        str(r["tag"]): [str(r["tag"])] for r in regions
    }
    users_by_outbound["auto"] = auto_auth_users
    for sub in public_cfg.get("subscriptions") or []:
        if not isinstance(sub, dict) or not sub.get("enabled", True):
            continue
        sub_id = str(sub.get("id") or "")
        sub_users = sub.get("users") if isinstance(sub.get("users"), dict) else {}
        sub_hy2 = sub.get("hy2_users") if isinstance(sub.get("hy2_users"), dict) else {}
        sub_anytls = sub.get("anytls_users") if isinstance(sub.get("anytls_users"), dict) else {}
        sub_tuic = sub.get("tuic_users") if isinstance(sub.get("tuic_users"), dict) else {}
        if not sub_id:
            continue
        targets: list[str] = []
        if sub.get("include_auto"):
            targets.append("auto")
        for rtag in sub.get("regions") or []:
            clean_tag = str(rtag)
            if clean_tag in active_tags and clean_tag not in targets:
                targets.append(clean_tag)
        for target in targets:
            auth_name = f"{sub_id}:{target}"
            uid = str(sub_users.get(target) or "")
            if uid:
                vless_users.append(
                    {
                        "name": auth_name,
                        "uuid": uid,
                        "flow": "xtls-rprx-vision",
                    }
                )
                vless_ws_users.append({"name": auth_name, "uuid": uid})
            hy2_pw = str(sub_hy2.get(target) or "")
            if hy2_enabled and hy2_pw:
                hy2_users_list.append({"name": auth_name, "password": hy2_pw})
            anytls_pw = str(sub_anytls.get(target) or "")
            if anytls_enabled and anytls_pw:
                anytls_users_list.append({"name": auth_name, "password": anytls_pw})
            tuic_pw = str(sub_tuic.get(target) or "")
            if tuic_enabled and uid and tuic_pw:
                tuic_users_list.append({"name": auth_name, "uuid": uid, "password": tuic_pw})
            users_by_outbound.setdefault(target, []).append(auth_name)

    inbounds.append(
        {
            "type": "vless",
            "tag": PUBLIC_INBOUND_TAG,
            "listen": "0.0.0.0",
            "listen_port": int(public_cfg["vless_port"]),
            "reuse_addr": True,
            "users": vless_users,
            "tls": {
                "enabled": True,
                "server_name": public_sni,
                "reality": {
                    "enabled": True,
                    "handshake": {"server": public_sni, "server_port": 443},
                    "private_key": str(public_cfg["private_key"]),
                    "short_id": [str(public_cfg["short_id"])],
                },
            },
        }
    )

    if hy2_enabled:
        if cert_dir is None:
            raise ValueError("Cannot enable Hysteria2 public inbound without certificate directory")
        fullchain_path = cert_dir / "fullchain.pem"
        privkey_path = cert_dir / "privkey.pem"
        if (
            not fullchain_path.is_file()
            or not privkey_path.is_file()
            or fullchain_path.stat().st_size == 0
            or privkey_path.stat().st_size == 0
        ):
            raise ValueError(
                "Cannot enable Hysteria2 public inbound before a valid TLS certificate is installed"
            )
        hy2_inbound: dict[str, Any] = {
            "type": "hysteria2",
            "tag": PUBLIC_HY2_INBOUND_TAG,
            "listen": "::",
            "listen_port": int(settings.get("public_hy2_port", 20821)),
            "reuse_addr": True,
            "up_mbps": int(settings.get("public_hy2_up_mbps", 100)),
            "down_mbps": int(settings.get("public_hy2_down_mbps", 100)),
            "users": hy2_users_list,
            "tls": {
                "enabled": True,
                "alpn": ["h3"],
                "certificate_path": str(fullchain_path.resolve()),
                "key_path": str(privkey_path.resolve()),
            },
        }
        masquerade = str(settings.get("public_hy2_masquerade") or "").strip()
        if masquerade:
            hy2_inbound["masquerade"] = masquerade
        inbounds.append(hy2_inbound)

    if ws_enabled:
        ws_inbound: dict[str, Any] = {
            "type": "vless",
            "tag": PUBLIC_WS_INBOUND_TAG,
            "listen": "0.0.0.0" if ws_mode == "tls" else "127.0.0.1",
            "listen_port": ws_port,
            "reuse_addr": True,
            "users": vless_ws_users,
            "transport": {
                "type": "ws",
                "path": ws_path,
                "max_early_data": 2048,
                "early_data_header_name": "Sec-WebSocket-Protocol",
            },
        }
        if ws_mode == "tls":
            if cert_dir is None:
                raise ValueError("Cannot enable VLESS+WS TLS inbound without certificate directory")
            fullchain_path = cert_dir / "fullchain.pem"
            privkey_path = cert_dir / "privkey.pem"
            if (
                not fullchain_path.is_file()
                or not privkey_path.is_file()
                or fullchain_path.stat().st_size == 0
                or privkey_path.stat().st_size == 0
            ):
                raise ValueError(
                    "Cannot enable VLESS+WS TLS inbound before a valid TLS certificate is installed"
                )
            ws_inbound["tls"] = {
                "enabled": True,
                "alpn": ["http/1.1"],
                "certificate_path": str(fullchain_path.resolve()),
                "key_path": str(privkey_path.resolve()),
            }
        inbounds.append(ws_inbound)

    if anytls_enabled:
        if cert_dir is None:
            raise ValueError("Cannot enable AnyTLS public inbound without certificate directory")
        fullchain_path = cert_dir / "fullchain.pem"
        privkey_path = cert_dir / "privkey.pem"
        if (
            not fullchain_path.is_file()
            or not privkey_path.is_file()
            or fullchain_path.stat().st_size == 0
            or privkey_path.stat().st_size == 0
        ):
            raise ValueError(
                "Cannot enable AnyTLS public inbound before a valid TLS certificate is installed"
            )
        inbounds.append(
            {
                "type": "anytls",
                "tag": PUBLIC_ANYTLS_INBOUND_TAG,
                "listen": "::",
                "listen_port": int(settings.get("public_anytls_port", 20823)),
                "reuse_addr": True,
                "users": anytls_users_list,
                "tls": {
                    "enabled": True,
                    "server_name": str(public_cfg["domain"]),
                    "certificate_path": str(fullchain_path.resolve()),
                    "key_path": str(privkey_path.resolve()),
                },
            }
        )

    if tuic_enabled:
        if cert_dir is None:
            raise ValueError("Cannot enable TUIC v5 public inbound without certificate directory")
        fullchain_path = cert_dir / "fullchain.pem"
        privkey_path = cert_dir / "privkey.pem"
        if (
            not fullchain_path.is_file()
            or not privkey_path.is_file()
            or fullchain_path.stat().st_size == 0
            or privkey_path.stat().st_size == 0
        ):
            raise ValueError(
                "Cannot enable TUIC v5 public inbound before a valid TLS certificate is installed"
            )
        inbounds.append(
            {
                "type": "tuic",
                "tag": PUBLIC_TUIC_INBOUND_TAG,
                "listen": "::",
                "listen_port": int(settings.get("public_tuic_port", 20824)),
                "reuse_addr": True,
                "congestion_control": str(settings.get("public_tuic_congestion") or "bbr"),
                "users": tuic_users_list,
                "tls": {
                    "enabled": True,
                    "server_name": str(public_cfg["domain"]),
                    "alpn": ["h3"],
                    "certificate_path": str(fullchain_path.resolve()),
                    "key_path": str(privkey_path.resolve()),
                },
            }
        )

    outbounds.extend(
        [
            {
                "type": "urltest",
                "tag": "auto",
                "outbounds": [str(r["tag"]) for r in regions],
                "url": "https://www.gstatic.com/generate_204",
                "interval": "3m",
                "tolerance": 50,
                "idle_timeout": "30m",
            },
            {"type": "direct", "tag": "direct"},
        ]
    )

    # Smart domain & .srs rule-set routing rules apply ONLY to auto traffic (in-auto + public auto users).
    from app.rulesets import build_singbox_rule_sets

    enabled_route_rules = [
        r for r in (settings.get("route_rules") or []) if isinstance(r, dict) and r.get("enabled", True)
    ]
    sb_rule_sets = build_singbox_rule_sets(
        enabled_route_rules,
        settings.get("rule_sets"),
        active_tags,
    )
    for rule in enabled_route_rules:
        r_out = str(rule.get("outbound") or "").strip().lower()
        r_domains = [str(d).strip().lower() for d in (rule.get("domains") or []) if str(d).strip()]
        r_sets = [str(s).strip().lower() for s in (rule.get("rule_sets") or []) if str(s).strip()]
        if (not r_domains and not r_sets) or (
            r_out not in {"direct", "auto", "block"} and r_out not in active_tags
        ):
            continue
        match_fields: dict[str, Any] = {}
        if r_domains:
            match_fields["domain_suffix"] = r_domains
        if r_sets:
            match_fields["rule_set"] = r_sets
        target_spec: dict[str, Any] = (
            {"action": "reject"} if r_out == "block" else {"outbound": r_out}
        )
        route_rules.append({"inbound": [auto_inbound_tag], **match_fields, **target_spec})
        route_rules.append(
            {
                "inbound": list(public_inbounds),
                "auth_user": list(auto_auth_users),
                **match_fields,
                **target_spec,
            }
        )

    route_rules.append({"inbound": [auto_inbound_tag], "outbound": "auto"})
    for region in regions:
        tag = str(region["tag"])
        route_rules.append(
            {
                "inbound": list(public_inbounds),
                "auth_user": users_by_outbound[tag],
                "outbound": tag,
            }
        )
    route_rules.append(
        {
            "inbound": list(public_inbounds),
            "auth_user": auto_auth_users,
            "outbound": "auto",
        }
    )

    route_doc: dict[str, Any] = {
        "default_domain_resolver": "local-dns",
        "rules": route_rules,
        "final": "auto",
    }
    if sb_rule_sets:
        route_doc["rule_set"] = sb_rule_sets

    cfg_doc: dict[str, Any] = {
        "log": {"level": "info", "timestamp": True},
        "dns": _build_dns_config(settings),
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route_doc,
    }
    if endpoints:
        cfg_doc["endpoints"] = endpoints
    experimental: dict[str, Any] = {}
    if cache_file_path is not None:
        experimental["cache_file"] = {
            "enabled": True,
            "path": str(cache_file_path),
        }
    clash_api_port = int(settings.get("clash_api_port", 0) or 0)
    if clash_api_port > 0 and clash_api_secret:
        experimental["clash_api"] = {
            "external_controller": f"127.0.0.1:{clash_api_port}",
            "secret": clash_api_secret,
        }
    if experimental:
        cfg_doc["experimental"] = experimental
    return cfg_doc


def generate_subscription_files(
    data_dir: Path,
    public_cfg: dict[str, Any],
    regions: list[dict[str, Any]],
    settings: dict[str, Any],
    user_order: list[str],
) -> tuple[Path, Path]:
    """Write v2rayN VLESS-Reality share links and Base64 subscription file."""
    domain = str(public_cfg["domain"])
    port = int(public_cfg["vless_port"])
    sni = str(public_cfg["sni"])
    pbk = str(public_cfg["public_key"])
    sid = str(public_cfg["short_id"])
    users_map = public_cfg["users"]
    assert isinstance(users_map, dict)

    remark_map = {"auto": str(settings["lan_auto_remark"])}
    for region in regions:
        remark_map[str(region["tag"])] = str(region["remark"])

    query = urlencode(
        {
            "encryption": "none",
            "flow": "xtls-rprx-vision",
            "security": "reality",
            "sni": sni,
            "fp": "chrome",
            "pbk": pbk,
            "sid": sid,
            "type": "tcp",
        }
    )

    url_host = format_url_host(domain)
    links = [
        f"vless://{users_map[name]}@{url_host}:{port}?{query}#{quote(remark_map[name])}"
        for name in user_order
    ]
    plain_text = "\n".join(links) + "\n"
    b64_text = base64.b64encode(plain_text.encode("utf-8")).decode("ascii") + "\n"

    sub_path = data_dir / "sub.txt"
    share_links_path = data_dir / "share_links.txt"
    write_secure_file(share_links_path, plain_text)
    write_secure_file(sub_path, b64_text)
    return sub_path, share_links_path


def _parse_dns_server_entry(raw_url: str, tag: str) -> dict[str, Any]:
    """Convert a validated https://, tls://, or udp:// DNS URL into a sing-box 1.14 DNS server entry."""
    import ipaddress
    from urllib.parse import urlsplit

    parsed = urlsplit(str(raw_url).strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().rstrip(".")
    default_port = 443 if scheme == "https" else (853 if scheme == "tls" else 53)
    port = int(parsed.port or default_port)
    entry: dict[str, Any] = {
        "type": scheme,
        "tag": tag,
        "server": host,
        "server_port": port,
    }
    if scheme == "https":
        entry["path"] = parsed.path or "/dns-query"
    try:
        ipaddress.ip_address(host)
    except ValueError:
        entry["domain_resolver"] = "local-dns"
    return entry


def _build_dns_config(settings: dict[str, Any]) -> dict[str, Any]:
    """Build sing-box 1.14 DNS configuration supporting local or custom split DoH/DoT/UDP."""
    dns_mode = str(settings.get("dns_mode") or "local").strip().lower()
    dns_strategy = str(settings.get("dns_strategy") or "").strip().lower()
    if dns_mode != "custom":
        doc: dict[str, Any] = {
            "servers": [{"type": "local", "tag": "local-dns"}],
            "final": "local-dns",
            "cache_capacity": 8192,
        }
        if dns_strategy:
            doc["strategy"] = dns_strategy
        return doc

    servers: list[dict[str, Any]] = [{"type": "local", "tag": "local-dns"}]
    raw_remote = str(settings.get("dns_remote") or "").strip()
    raw_direct = str(settings.get("dns_direct") or "").strip()
    if raw_remote:
        servers.append(_parse_dns_server_entry(raw_remote, "remote-dns"))
    rules: list[dict[str, Any]] = []
    if raw_direct:
        servers.append(_parse_dns_server_entry(raw_direct, "direct-dns"))
        rules.append(
            {
                "domain_suffix": [f".{s}" if "." not in s else s for s in _CN_DIRECT_SUFFIXES],
                "server": "direct-dns",
            }
        )
    doc = {
        "servers": servers,
        "final": "remote-dns" if raw_remote else "local-dns",
        "cache_capacity": 8192,
    }
    if rules:
        doc["rules"] = rules
    if dns_strategy:
        doc["strategy"] = dns_strategy
    return doc


def _node_order_and_remarks(
    regions: list[dict[str, Any]],
    settings: dict[str, Any],
    *,
    include_auto: bool = True,
) -> tuple[list[str], dict[str, str]]:
    user_order = (["auto"] if include_auto else []) + [str(r["tag"]) for r in regions]
    remark_map: dict[str, str] = {}
    if include_auto:
        remark_map["auto"] = str(settings["lan_auto_remark"])
    for region in regions:
        remark_map[str(region["tag"])] = str(region["remark"])
    return user_order, remark_map


def build_clash_yaml_subscription(
    public_cfg: dict[str, Any],
    settings: dict[str, Any],
    regions: list[dict[str, Any]],
    *,
    include_auto: bool = True,
    users_override: dict[str, str] | None = None,
    hy2_users_override: dict[str, str] | None = None,
    anytls_users_override: dict[str, str] | None = None,
    tuic_users_override: dict[str, str] | None = None,
    rule_template: str | None = None,
) -> str:
    """Build a Clash / Mihomo YAML subscription profile for relay nodes."""
    import yaml

    domain = str(public_cfg["domain"])
    port = int(public_cfg["vless_port"])
    sni = str(public_cfg["sni"])
    pbk = str(public_cfg["public_key"])
    sid = str(public_cfg["short_id"])
    users_map = users_override if users_override is not None else public_cfg["users"]
    hy2_enabled = bool(settings.get("public_hy2_enabled", False))
    hy2_map = hy2_users_override if hy2_users_override is not None else (public_cfg.get("hy2_users") or {})
    hy2_port = int(settings.get("public_hy2_port", 20821))
    anytls_enabled = bool(settings.get("public_anytls_enabled", False))
    anytls_map = anytls_users_override if anytls_users_override is not None else (public_cfg.get("anytls_users") or {})
    anytls_port = int(settings.get("public_anytls_port", 20823))
    tuic_enabled = bool(settings.get("public_tuic_enabled", False))
    tuic_map = tuic_users_override if tuic_users_override is not None else (public_cfg.get("tuic_users") or {})
    tuic_port = int(settings.get("public_tuic_port", 20824))
    tuic_cc = str(settings.get("public_tuic_congestion") or "bbr")
    ws_enabled = bool(settings.get("public_ws_enabled", False))
    ws_mode = str(settings.get("public_ws_mode") or "tls").strip().lower()
    ws_host = str(settings.get("public_ws_host") or "").strip() or domain
    ws_port = (
        int(settings.get("public_ws_port", 20822))
        if ws_mode == "tls"
        else int(settings.get("public_ws_public_port", 443))
    )
    ws_path = str(settings.get("public_ws_path") or "/ws").strip()
    assert isinstance(users_map, dict)

    user_order, remark_map = _node_order_and_remarks(regions, settings, include_auto=include_auto)
    proxies: list[dict[str, Any]] = []
    proxy_names: list[str] = []
    for name in user_order:
        if name not in users_map or not users_map[name]:
            continue
        display_name = remark_map[name]
        proxy_names.append(display_name)
        proxies.append(
            {
                "name": display_name,
                "type": "vless",
                "server": domain,
                "port": port,
                "uuid": str(users_map[name]),
                "network": "tcp",
                "tls": True,
                "udp": True,
                "flow": "xtls-rprx-vision",
                "servername": sni,
                "client-fingerprint": "chrome",
                "reality-opts": {
                    "public-key": pbk,
                    "short-id": sid,
                },
            }
        )
        if hy2_enabled and isinstance(hy2_map, dict) and hy2_map.get(name):
            hy2_name = f"{display_name} [Hy2]"
            proxy_names.append(hy2_name)
            proxies.append(
                {
                    "name": hy2_name,
                    "type": "hysteria2",
                    "server": domain,
                    "port": hy2_port,
                    "password": str(hy2_map[name]),
                    "sni": domain,
                    "alpn": ["h3"],
                    "udp": True,
                }
            )
        if ws_enabled:
            ws_name = f"{display_name} [WS]"
            proxy_names.append(ws_name)
            proxies.append(
                {
                    "name": ws_name,
                    "type": "vless",
                    "server": ws_host,
                    "port": ws_port,
                    "uuid": str(users_map[name]),
                    "network": "ws",
                    "tls": True,
                    "udp": True,
                    "servername": ws_host,
                    "client-fingerprint": "chrome",
                    "ws-opts": {
                        "path": ws_path,
                        "headers": {"Host": ws_host},
                    },
                }
            )
        if anytls_enabled and isinstance(anytls_map, dict) and anytls_map.get(name):
            at_name = f"{display_name} [AnyTLS]"
            proxy_names.append(at_name)
            proxies.append(
                {
                    "name": at_name,
                    "type": "anytls",
                    "server": domain,
                    "port": anytls_port,
                    "password": str(anytls_map[name]),
                    "sni": domain,
                    "udp": True,
                }
            )
        if tuic_enabled and isinstance(tuic_map, dict) and tuic_map.get(name):
            tu_name = f"{display_name} [TUIC]"
            proxy_names.append(tu_name)
            proxies.append(
                {
                    "name": tu_name,
                    "type": "tuic",
                    "server": domain,
                    "port": tuic_port,
                    "uuid": str(users_map[name]),
                    "password": str(tuic_map[name]),
                    "congestion-controller": tuic_cc,
                    "alpn": ["h3"],
                    "sni": domain,
                    "udp-relay-mode": "native",
                    "udp": True,
                }
            )

    tpl = (rule_template or str(settings.get("sub_rule_template") or "minimal")).strip().lower()
    clash_rules = ["GEOIP,PRIVATE,DIRECT,no-resolve"]
    if tpl == "cn_direct":
        clash_rules.extend(f"DOMAIN-SUFFIX,{suffix},DIRECT" for suffix in _CN_DIRECT_SUFFIXES)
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
    dumper = getattr(yaml, "CSafeDumper", yaml.SafeDumper)
    return yaml.dump(doc, Dumper=dumper, allow_unicode=True, sort_keys=False)


def build_singbox_json_subscription(
    public_cfg: dict[str, Any],
    settings: dict[str, Any],
    regions: list[dict[str, Any]],
    *,
    include_auto: bool = True,
    users_override: dict[str, str] | None = None,
    hy2_users_override: dict[str, str] | None = None,
    anytls_users_override: dict[str, str] | None = None,
    tuic_users_override: dict[str, str] | None = None,
    rule_template: str | None = None,
) -> str:
    """Build a sing-box 1.14 client JSON subscription profile for relay nodes."""
    domain = str(public_cfg["domain"])
    port = int(public_cfg["vless_port"])
    sni = str(public_cfg["sni"])
    pbk = str(public_cfg["public_key"])
    sid = str(public_cfg["short_id"])
    users_map = users_override if users_override is not None else public_cfg["users"]
    hy2_enabled = bool(settings.get("public_hy2_enabled", False))
    hy2_map = hy2_users_override if hy2_users_override is not None else (public_cfg.get("hy2_users") or {})
    hy2_port = int(settings.get("public_hy2_port", 20821))
    anytls_enabled = bool(settings.get("public_anytls_enabled", False))
    anytls_map = anytls_users_override if anytls_users_override is not None else (public_cfg.get("anytls_users") or {})
    anytls_port = int(settings.get("public_anytls_port", 20823))
    tuic_enabled = bool(settings.get("public_tuic_enabled", False))
    tuic_map = tuic_users_override if tuic_users_override is not None else (public_cfg.get("tuic_users") or {})
    tuic_port = int(settings.get("public_tuic_port", 20824))
    tuic_cc = str(settings.get("public_tuic_congestion") or "bbr")
    ws_enabled = bool(settings.get("public_ws_enabled", False))
    ws_mode = str(settings.get("public_ws_mode") or "tls").strip().lower()
    ws_host = str(settings.get("public_ws_host") or "").strip() or domain
    ws_port = (
        int(settings.get("public_ws_port", 20822))
        if ws_mode == "tls"
        else int(settings.get("public_ws_public_port", 443))
    )
    ws_path = str(settings.get("public_ws_path") or "/ws").strip()
    assert isinstance(users_map, dict)

    user_order, remark_map = _node_order_and_remarks(regions, settings, include_auto=include_auto)
    node_outbounds: list[dict[str, Any]] = []
    node_tags: list[str] = []
    for name in user_order:
        if name not in users_map or not users_map[name]:
            continue
        tag = remark_map[name]
        node_tags.append(tag)
        node_outbounds.append(
            {
                "type": "vless",
                "tag": tag,
                "server": domain,
                "server_port": port,
                "uuid": str(users_map[name]),
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "utls": {
                        "enabled": True,
                        "fingerprint": "chrome",
                    },
                    "reality": {
                        "enabled": True,
                        "public_key": pbk,
                        "short_id": sid,
                    },
                },
            }
        )
        if hy2_enabled and isinstance(hy2_map, dict) and hy2_map.get(name):
            hy2_tag = f"{tag} [Hy2]"
            node_tags.append(hy2_tag)
            node_outbounds.append(
                {
                    "type": "hysteria2",
                    "tag": hy2_tag,
                    "server": domain,
                    "server_port": hy2_port,
                    "password": str(hy2_map[name]),
                    "tls": {
                        "enabled": True,
                        "server_name": domain,
                        "alpn": ["h3"],
                    },
                }
            )
        if ws_enabled:
            ws_tag = f"{tag} [WS]"
            node_tags.append(ws_tag)
            node_outbounds.append(
                {
                    "type": "vless",
                    "tag": ws_tag,
                    "server": ws_host,
                    "server_port": ws_port,
                    "uuid": str(users_map[name]),
                    "tls": {
                        "enabled": True,
                        "server_name": ws_host,
                        "utls": {
                            "enabled": True,
                            "fingerprint": "chrome",
                        },
                    },
                    "transport": {
                        "type": "ws",
                        "path": ws_path,
                        "headers": {"Host": ws_host},
                        "max_early_data": 2048,
                        "early_data_header_name": "Sec-WebSocket-Protocol",
                    },
                }
            )
        if anytls_enabled and isinstance(anytls_map, dict) and anytls_map.get(name):
            at_tag = f"{tag} [AnyTLS]"
            node_tags.append(at_tag)
            node_outbounds.append(
                {
                    "type": "anytls",
                    "tag": at_tag,
                    "server": domain,
                    "server_port": anytls_port,
                    "password": str(anytls_map[name]),
                    "tls": {
                        "enabled": True,
                        "server_name": domain,
                    },
                }
            )
        if tuic_enabled and isinstance(tuic_map, dict) and tuic_map.get(name):
            tu_tag = f"{tag} [TUIC]"
            node_tags.append(tu_tag)
            node_outbounds.append(
                {
                    "type": "tuic",
                    "tag": tu_tag,
                    "server": domain,
                    "server_port": tuic_port,
                    "uuid": str(users_map[name]),
                    "password": str(tuic_map[name]),
                    "congestion_control": tuic_cc,
                    "tls": {
                        "enabled": True,
                        "server_name": domain,
                        "alpn": ["h3"],
                    },
                }
            )

    tpl = (rule_template or str(settings.get("sub_rule_template") or "minimal")).strip().lower()
    sb_rules: list[dict[str, Any]] = [
        {"action": "sniff"},
        {"ip_is_private": True, "outbound": "direct"},
    ]
    if tpl == "cn_direct":
        sb_rules.append(
            {
                "domain_suffix": [f".{s}" if "." not in s else s for s in _CN_DIRECT_SUFFIXES],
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


def _sanitize_ini_name(name: str) -> str:
    """Strip characters that can break or inject directives in Surge/Loon INI configs."""
    cleaned = re.sub(r"[\r\n,=;\[\]]+", " ", str(name or "")).strip()
    return cleaned or "relay-node"


def build_surge_subscription(
    public_cfg: dict[str, Any],
    settings: dict[str, Any],
    regions: list[dict[str, Any]],
    *,
    include_auto: bool = True,
    users_override: dict[str, str] | None = None,
    hy2_users_override: dict[str, str] | None = None,
    anytls_users_override: dict[str, str] | None = None,
    tuic_users_override: dict[str, str] | None = None,
    rule_template: str | None = None,
) -> str:
    """Build a Surge 5+ INI subscription profile (supports native Hysteria2 and TUIC v5)."""
    domain = _sanitize_ini_name(str(public_cfg["domain"]))
    users_map = users_override if users_override is not None else public_cfg["users"]
    hy2_enabled = bool(settings.get("public_hy2_enabled", False))
    hy2_map = hy2_users_override if hy2_users_override is not None else (public_cfg.get("hy2_users") or {})
    hy2_port = int(settings.get("public_hy2_port", 20821))
    tuic_enabled = bool(settings.get("public_tuic_enabled", False))
    tuic_map = tuic_users_override if tuic_users_override is not None else (public_cfg.get("tuic_users") or {})
    tuic_port = int(settings.get("public_tuic_port", 20824))
    user_order, remark_map = _node_order_and_remarks(regions, settings, include_auto=include_auto)

    proxy_lines: list[str] = []
    proxy_names: list[str] = []
    for name in user_order:
        if hy2_enabled and isinstance(hy2_map, dict) and hy2_map.get(name):
            disp = _sanitize_ini_name(f"{remark_map[name]} [Hy2]")
            safe_pw = _sanitize_ini_name(str(hy2_map[name]))
            proxy_names.append(disp)
            proxy_lines.append(
                f"{disp} = hysteria2, {domain}, {hy2_port}, password={safe_pw}, sni={domain}"
            )
        if (
            tuic_enabled
            and isinstance(users_map, dict)
            and users_map.get(name)
            and isinstance(tuic_map, dict)
            and tuic_map.get(name)
        ):
            disp = _sanitize_ini_name(f"{remark_map[name]} [TUIC]")
            safe_pw = _sanitize_ini_name(str(tuic_map[name]))
            proxy_names.append(disp)
            proxy_lines.append(
                f"{disp} = tuic-v5, {domain}, {tuic_port}, password={safe_pw}, uuid={users_map[name]}, sni={domain}"
            )
    if not proxy_lines:
        proxy_lines.append(
            "# Tip: Enable Public Hysteria2 or TUIC v5 in relay-box for native Surge 5+ proxy nodes"
        )

    group_members = ", ".join([*proxy_names, "DIRECT"]) if proxy_names else "DIRECT"
    tpl = (rule_template or str(settings.get("sub_rule_template") or "minimal")).strip().lower()
    rules = ["GEOIP,PRIVATE,DIRECT,no-resolve"]
    if tpl == "cn_direct":
        rules.extend(f"DOMAIN-SUFFIX,{suffix},DIRECT" for suffix in _CN_DIRECT_SUFFIXES)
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


def build_loon_subscription(
    public_cfg: dict[str, Any],
    settings: dict[str, Any],
    regions: list[dict[str, Any]],
    *,
    include_auto: bool = True,
    users_override: dict[str, str] | None = None,
    hy2_users_override: dict[str, str] | None = None,
    anytls_users_override: dict[str, str] | None = None,
    tuic_users_override: dict[str, str] | None = None,
    rule_template: str | None = None,
) -> str:
    """Build a Loon INI subscription profile (supports VLESS-Reality, Hysteria2, VLESS+WS, and TUIC v5)."""
    domain = _sanitize_ini_name(str(public_cfg["domain"]))
    port = int(public_cfg["vless_port"])
    sni = _sanitize_ini_name(str(public_cfg["sni"]))
    pbk = _sanitize_ini_name(str(public_cfg["public_key"]))
    sid = _sanitize_ini_name(str(public_cfg["short_id"]))
    users_map = users_override if users_override is not None else public_cfg["users"]
    hy2_enabled = bool(settings.get("public_hy2_enabled", False))
    hy2_map = hy2_users_override if hy2_users_override is not None else (public_cfg.get("hy2_users") or {})
    hy2_port = int(settings.get("public_hy2_port", 20821))
    tuic_enabled = bool(settings.get("public_tuic_enabled", False))
    tuic_map = tuic_users_override if tuic_users_override is not None else (public_cfg.get("tuic_users") or {})
    tuic_port = int(settings.get("public_tuic_port", 20824))
    tuic_cc = str(settings.get("public_tuic_congestion") or "bbr")
    ws_enabled = bool(settings.get("public_ws_enabled", False))
    ws_mode = str(settings.get("public_ws_mode") or "tls").strip().lower()
    ws_host = _sanitize_ini_name(str(settings.get("public_ws_host") or "").strip() or domain)
    ws_port = (
        int(settings.get("public_ws_port", 20822))
        if ws_mode == "tls"
        else int(settings.get("public_ws_public_port", 443))
    )
    ws_path = str(settings.get("public_ws_path") or "/ws").strip().replace("\r", "").replace("\n", "")
    assert isinstance(users_map, dict)

    user_order, remark_map = _node_order_and_remarks(regions, settings, include_auto=include_auto)
    proxy_lines: list[str] = []
    proxy_names: list[str] = []
    for name in user_order:
        uid = users_map.get(name)
        if not uid:
            continue
        disp = _sanitize_ini_name(remark_map[name])
        proxy_names.append(disp)
        proxy_lines.append(
            f'{disp} = VLESS, {domain}, {port}, "{uid}", flow=xtls-rprx-vision, '
            f"transport=tcp, over-tls=true, tls-name={sni}, "
            f"reality-base64-pubkey={pbk}, reality-short-id={sid}, udp=true"
        )
        if hy2_enabled and isinstance(hy2_map, dict) and hy2_map.get(name):
            hy2_name = _sanitize_ini_name(f"{remark_map[name]} [Hy2]")
            safe_pw = str(hy2_map[name]).replace('"', "").replace("\r", "").replace("\n", "")
            proxy_names.append(hy2_name)
            proxy_lines.append(
                f'{hy2_name} = Hysteria2, {domain}, {hy2_port}, "{safe_pw}", tls-name={domain}, udp=true'
            )
        if ws_enabled:
            ws_name = _sanitize_ini_name(f"{remark_map[name]} [WS]")
            proxy_names.append(ws_name)
            proxy_lines.append(
                f'{ws_name} = VLESS, {ws_host}, {ws_port}, "{uid}", '
                f"transport=ws, path={ws_path}, host={ws_host}, over-tls=true, tls-name={ws_host}, udp=true"
            )
        if tuic_enabled and isinstance(tuic_map, dict) and tuic_map.get(name):
            tu_name = _sanitize_ini_name(f"{remark_map[name]} [TUIC]")
            safe_pw = str(tuic_map[name]).replace('"', "").replace("\r", "").replace("\n", "")
            proxy_names.append(tu_name)
            proxy_lines.append(
                f'{tu_name} = TUIC, {domain}, {tuic_port}, "{safe_pw}", uuid="{uid}", '
                f"version=5, congestion-control={tuic_cc}, sni={domain}"
            )

    group_members = ", ".join([*proxy_names, "DIRECT"]) if proxy_names else "DIRECT"
    tpl = (rule_template or str(settings.get("sub_rule_template") or "minimal")).strip().lower()
    rules = ["GEOIP,PRIVATE,DIRECT,no-resolve"]
    if tpl == "cn_direct":
        rules.extend(f"DOMAIN-SUFFIX,{suffix},DIRECT" for suffix in _CN_DIRECT_SUFFIXES)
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


def write_subscription_bundle(
    target_dir: Path,
    public_cfg: dict[str, Any],
    regions: list[dict[str, Any]],
    settings: dict[str, Any],
    *,
    include_auto: bool = True,
    users_override: dict[str, str] | None = None,
    hy2_users_override: dict[str, str] | None = None,
    anytls_users_override: dict[str, str] | None = None,
    tuic_users_override: dict[str, str] | None = None,
) -> tuple[Path, Path, Path, Path]:
    """Write v2rayN, share_links, Clash YAML, and sing-box JSON subscription files into target_dir."""
    target_dir.mkdir(parents=True, exist_ok=True)
    domain = str(public_cfg["domain"])
    port = int(public_cfg["vless_port"])
    sni = str(public_cfg["sni"])
    pbk = str(public_cfg["public_key"])
    sid = str(public_cfg["short_id"])
    users_map = users_override if users_override is not None else public_cfg["users"]
    hy2_enabled = bool(settings.get("public_hy2_enabled", False))
    hy2_map = hy2_users_override if hy2_users_override is not None else (public_cfg.get("hy2_users") or {})
    hy2_port = int(settings.get("public_hy2_port", 20821))
    anytls_enabled = bool(settings.get("public_anytls_enabled", False))
    anytls_map = anytls_users_override if anytls_users_override is not None else (public_cfg.get("anytls_users") or {})
    anytls_port = int(settings.get("public_anytls_port", 20823))
    tuic_enabled = bool(settings.get("public_tuic_enabled", False))
    tuic_map = tuic_users_override if tuic_users_override is not None else (public_cfg.get("tuic_users") or {})
    tuic_port = int(settings.get("public_tuic_port", 20824))
    tuic_cc = str(settings.get("public_tuic_congestion") or "bbr")
    ws_enabled = bool(settings.get("public_ws_enabled", False))
    ws_mode = str(settings.get("public_ws_mode") or "tls").strip().lower()
    ws_host = str(settings.get("public_ws_host") or "").strip() or domain
    ws_port = (
        int(settings.get("public_ws_port", 20822))
        if ws_mode == "tls"
        else int(settings.get("public_ws_public_port", 443))
    )
    ws_path = str(settings.get("public_ws_path") or "/ws").strip()
    ws_url_host = format_url_host(ws_host)
    assert isinstance(users_map, dict)
    user_order, remark_map = _node_order_and_remarks(regions, settings, include_auto=include_auto)
    filtered_order = [name for name in user_order if users_map.get(name)]
    query = urlencode(
        {
            "encryption": "none",
            "flow": "xtls-rprx-vision",
            "security": "reality",
            "sni": sni,
            "fp": "chrome",
            "pbk": pbk,
            "sid": sid,
            "type": "tcp",
        }
    )
    ws_query = urlencode(
        {
            "encryption": "none",
            "security": "tls",
            "sni": ws_host,
            "fp": "chrome",
            "type": "ws",
            "host": ws_host,
            "path": ws_path,
        }
    )
    url_host = format_url_host(domain)
    links: list[str] = []
    for name in filtered_order:
        links.append(f"vless://{users_map[name]}@{url_host}:{port}?{query}#{quote(remark_map[name])}")
        if hy2_enabled and isinstance(hy2_map, dict) and hy2_map.get(name):
            hy2_q = urlencode({"sni": domain, "alpn": "h3"})
            links.append(
                f"hysteria2://{quote(str(hy2_map[name]), safe='')}@{url_host}:{hy2_port}?{hy2_q}#{quote(remark_map[name] + ' [Hy2]')}"
            )
        if ws_enabled:
            links.append(
                f"vless://{users_map[name]}@{ws_url_host}:{ws_port}?{ws_query}#{quote(remark_map[name] + ' [WS]')}"
            )
        if anytls_enabled and isinstance(anytls_map, dict) and anytls_map.get(name):
            at_q = urlencode({"sni": domain})
            links.append(
                f"anytls://{quote(str(anytls_map[name]), safe='')}@{url_host}:{anytls_port}?{at_q}#{quote(remark_map[name] + ' [AnyTLS]')}"
            )
        if tuic_enabled and isinstance(tuic_map, dict) and tuic_map.get(name):
            tu_q = urlencode(
                {
                    "congestion_control": tuic_cc,
                    "alpn": "h3",
                    "sni": domain,
                    "udp_relay_mode": "native",
                }
            )
            links.append(
                f"tuic://{users_map[name]}:{quote(str(tuic_map[name]), safe='')}@{url_host}:{tuic_port}?{tu_q}#{quote(remark_map[name] + ' [TUIC]')}"
            )
    plain_text = ("\n".join(links) + "\n") if links else ""
    b64_text = (base64.b64encode(plain_text.encode("utf-8")).decode("ascii") + "\n") if plain_text else ""

    share_links_path = target_dir / "share_links.txt"
    sub_path = target_dir / "sub.txt"
    sub_clash_path = target_dir / "sub_clash.yaml"
    sub_singbox_path = target_dir / "sub_singbox.json"
    write_secure_file_if_changed(share_links_path, plain_text)
    write_secure_file_if_changed(sub_path, b64_text)
    write_secure_file_if_changed(
        sub_clash_path,
        build_clash_yaml_subscription(
            public_cfg,
            settings,
            regions,
            include_auto=include_auto,
            users_override=users_override,
            hy2_users_override=hy2_users_override,
            anytls_users_override=anytls_users_override,
            tuic_users_override=tuic_users_override,
        ),
    )
    write_secure_file_if_changed(
        sub_singbox_path,
        build_singbox_json_subscription(
            public_cfg,
            settings,
            regions,
            include_auto=include_auto,
            users_override=users_override,
            hy2_users_override=hy2_users_override,
            anytls_users_override=anytls_users_override,
            tuic_users_override=tuic_users_override,
        ),
    )
    write_secure_file_if_changed(
        target_dir / "sub_surge.conf",
        build_surge_subscription(
            public_cfg,
            settings,
            regions,
            include_auto=include_auto,
            users_override=users_override,
            hy2_users_override=hy2_users_override,
            anytls_users_override=anytls_users_override,
            tuic_users_override=tuic_users_override,
        ),
    )
    write_secure_file_if_changed(
        target_dir / "sub_loon.conf",
        build_loon_subscription(
            public_cfg,
            settings,
            regions,
            include_auto=include_auto,
            users_override=users_override,
            hy2_users_override=hy2_users_override,
            anytls_users_override=anytls_users_override,
            tuic_users_override=tuic_users_override,
        ),
    )
    return sub_path, share_links_path, sub_clash_path, sub_singbox_path


def _stat_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = path.stat()
        return (int(st.st_mtime_ns), int(st.st_size), int(st.st_ino))
    except OSError:
        return None


def _referenced_tls_sigs(config: dict[str, Any]) -> tuple[tuple[str, tuple[int, int, int] | None], ...]:
    paths: set[str] = set()
    for ib in config.get("inbounds") or []:
        if not isinstance(ib, dict):
            continue
        tls_cfg = ib.get("tls")
        if not isinstance(tls_cfg, dict):
            continue
        for key in ("certificate_path", "key_path"):
            val = tls_cfg.get(key)
            if isinstance(val, str) and val:
                paths.add(val)
    return tuple((p, _stat_sig(Path(p))) for p in sorted(paths))


def validate_and_write_config(
    config: dict[str, Any],
    config_path: Path,
    sing_box_bin: Path,
) -> bool:
    """Validate config via `sing-box check`, compare SHA-256, and atomically write if changed."""
    if not sing_box_bin.exists():
        raise FileNotFoundError(f"sing-box binary not found: {sing_box_bin}")

    serialized = json.dumps(config, indent=2, ensure_ascii=False) + "\n"
    new_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    old_hash = (
        hashlib.sha256(config_path.read_bytes()).hexdigest()
        if config_path.is_file()
        else ""
    )
    cache_key = (
        new_hash,
        str(sing_box_bin.resolve()),
        _stat_sig(sing_box_bin),
        _referenced_tls_sigs(config),
    )
    if new_hash == old_hash and config_path.is_file():
        with _validated_cfg_lock:
            if cache_key in _validated_cfg_cache:
                if (config_path.stat().st_mode & 0o777) != 0o600:
                    os.chmod(config_path, 0o600)
                return False

    config_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".config.", suffix=".json", dir=str(config_path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(serialized)
        try:
            proc = subprocess.run(
                [str(sing_box_bin), "check", "-c", str(tmp_path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("sing-box check timed out after 30s") from exc
        if proc.returncode != 0:
            raise RuntimeError(
                f"sing-box check failed (exit {proc.returncode}):\n{proc.stdout}{proc.stderr}"
            )
        with _validated_cfg_lock:
            if len(_validated_cfg_cache) >= 16:
                _validated_cfg_cache.clear()
            _validated_cfg_cache[cache_key] = True
        if new_hash == old_hash:
            tmp_path.unlink(missing_ok=True)
            os.chmod(config_path, 0o600)
            return False
        os.replace(tmp_path, config_path)
        os.chmod(config_path, 0o600)
        return True
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def sync_once(
    data_dir: Path,
    sing_box_bin: Path,
    *,
    strict_tags: set[str] | None = None,
) -> SyncResult:
    """Fetch subscriptions for all configured regions, build/validate config.json, and write sub files.

    If `strict_tags` is provided, falling back to cache for any tag in that set raises RuntimeError.
    """
    settings_path = data_dir / "settings.json"
    auth_path = data_dir / "auth.json"
    public_path = data_dir / "public_inbound.json"
    config_path = data_dir / "config.json"
    cache_dir = data_dir / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(cache_dir, 0o700)
    except OSError:
        pass

    with sync_lock(data_dir):
        settings = load_settings(settings_path)
        all_regions: list[dict[str, Any]] = settings["regions"]
        regions = [r for r in all_regions if r.get("enabled", True)]
        if not regions:
            raise ValueError("settings.json must have at least one enabled region")
        user_order = ["auto", *(str(r["tag"]) for r in regions)]

        users = load_or_create_auth(auth_path)

        selected_nodes: dict[str, ParsedNode] = {}
        candidate_nodes: dict[str, list[ParsedNode]] = {}
        cache_fallback_tags: list[str] = []
        url_memo: dict[str, list[ParsedNode]] = {}
        encoded_memo: dict[str, bytes] = {}

        # Prefetch distinct upstream subscription URLs concurrently (bounded to 4 workers).
        timeout_sec = int(settings["fetch_timeout_seconds"])
        user_agent = str(settings["fetch_user_agent"])
        proxy_url = str(settings["fetch_proxy"])
        unique_urls: list[str] = []
        for region in regions:
            u = str(region["sub_url"]).strip()
            if u and u not in unique_urls:
                unique_urls.append(u)

        if len(unique_urls) > 1:
            def _prefetch(url: str) -> tuple[str, list[ParsedNode] | None]:
                try:
                    raw_text = fetch_text(
                        url,
                        timeout=timeout_sec,
                        user_agent=user_agent,
                        proxy_url=proxy_url,
                        allowed_file_root=data_dir,
                    )
                    nodes = parse_subscription(raw_text, source_url=url)
                    return (url, nodes or None)
                except Exception:
                    return (url, None)

            with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(4, len(unique_urls))
            ) as pool:
                for url, nodes in pool.map(_prefetch, unique_urls):
                    if nodes:
                        url_memo[url] = nodes

        for region in regions:
            tag = str(region["tag"])
            nodes, used_cache = fetch_region_nodes(
                tag=tag,
                sub_url=str(region["sub_url"]),
                cache_dir=cache_dir,
                timeout=timeout_sec,
                user_agent=user_agent,
                proxy_url=proxy_url,
                url_memo=url_memo,
                encoded_memo=encoded_memo,
            )
            if used_cache:
                if strict_tags and tag in strict_tags:
                    raise RuntimeError(
                        f"无法拉取地区 '{tag}' 的新订阅链接，请先检查链接有效性后再保存"
                    )
                cache_fallback_tags.append(tag)
            cands = select_nodes_for_region(nodes, region)
            candidate_nodes[tag] = cands
            selected_nodes[tag] = cands[0]

        # Only mutate/create public_inbound.json after all subscriptions fetch and select cleanly.
        public_cfg = load_or_create_public_inbound(public_path, sing_box_bin, settings, user_order)
        clash_api_port = int(settings.get("clash_api_port", 0) or 0)
        clash_secret = load_or_create_clash_api_secret(data_dir) if clash_api_port > 0 else ""
        config = build_config(
            users,
            selected_nodes,
            public_cfg,
            regions,
            settings,
            user_order,
            candidate_nodes=candidate_nodes,
            clash_api_secret=clash_secret,
            cert_dir=data_dir / "certs",
            cache_file_path=cache_dir / "sing-box-cache.db",
        )
        changed = validate_and_write_config(config, config_path, sing_box_bin)
        sub_path, share_links_path, sub_clash_path, sub_singbox_path = write_subscription_bundle(
            data_dir, public_cfg, regions, settings, include_auto=True
        )

        # Render custom downstream subscriptions and prune disabled/orphan directories.
        subs_root = data_dir / "subs"
        regions_by_tag = {str(r["tag"]): r for r in regions}
        active_sub_ids: set[str] = set()
        for sub in public_cfg.get("subscriptions") or []:
            if not isinstance(sub, dict) or not sub.get("enabled", True):
                continue
            sub_id = str(sub.get("id") or "")
            if not SUB_ID_RE.match(sub_id):
                continue
            include_auto = bool(sub.get("include_auto", False))
            sub_regions = [
                regions_by_tag[str(t)]
                for t in (sub.get("regions") or [])
                if str(t) in regions_by_tag
            ]
            if not include_auto and not sub_regions:
                shutil.rmtree(subs_root / sub_id, ignore_errors=True)
                continue
            subs_root.mkdir(parents=True, exist_ok=True)
            os.chmod(subs_root, 0o700)
            sub_dir = subs_root / sub_id
            sub_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(sub_dir, 0o700)
            write_subscription_bundle(
                sub_dir,
                public_cfg,
                sub_regions,
                settings,
                include_auto=include_auto,
                users_override=sub.get("users") if isinstance(sub.get("users"), dict) else {},
                hy2_users_override=sub.get("hy2_users") if isinstance(sub.get("hy2_users"), dict) else {},
                anytls_users_override=sub.get("anytls_users") if isinstance(sub.get("anytls_users"), dict) else {},
                tuic_users_override=sub.get("tuic_users") if isinstance(sub.get("tuic_users"), dict) else {},
            )
            active_sub_ids.add(sub_id)
        if subs_root.is_dir():
            for entry in subs_root.iterdir():
                if entry.is_dir() and entry.name not in active_sub_ids:
                    shutil.rmtree(entry, ignore_errors=True)

        return SyncResult(
            changed=changed,
            config_path=config_path,
            sub_path=sub_path,
            share_links_path=share_links_path,
            users=users,
            selected_nodes=selected_nodes,
            cache_fallback_tags=cache_fallback_tags,
            public_cfg=public_cfg,
            regions=regions,
            settings=settings,
            user_order=user_order,
            sub_clash_path=sub_clash_path,
            sub_singbox_path=sub_singbox_path,
        )


def print_summary(result: SyncResult) -> None:
    """Print non-secret summary of generated inbound/outbound mapping."""
    usernames = ", ".join(u["username"] for u in result.users)
    auto_port = int(result.settings["lan_auto_port"])
    state_label = "updated" if result.changed else "unchanged"
    print(f"Synced {result.config_path} ({state_label}, LAN auth users: {len(result.users)} [{usernames}])")
    print(f"{'Port':<8} {'Inbound':<15} {'Outbound':<12} {'Protocol':<12} {'Upstream':<26} {'Remarks'}")
    print("-" * 96)
    print(
        f"{auto_port:<8} {'in-auto':<15} {'auto':<12} {'urltest':<12} "
        f"{f'urltest({len(result.regions)} regions)':<26} Auto fastest"
    )
    for region in result.regions:
        tag = str(region["tag"])
        node = result.selected_nodes[tag]
        upstream = f"{node.outbound['server']}:{node.outbound['server_port']}"
        cache_mark = " [cached]" if tag in result.cache_fallback_tags else ""
        print(
            f"{region['lan_port']:<8} {region['inbound_tag']:<15} {tag:<12} "
            f"{node.protocol:<12} {upstream:<26} {node.remark}{cache_mark}"
        )
    print("-" * 96)
    pub = result.public_cfg
    print(
        f"Public VLESS-Reality inbound: 0.0.0.0:{pub['vless_port']} "
        f"(domain={pub['domain']}, sni={pub['sni']}, users={','.join(result.user_order)})"
    )
    print(f"Generated subscription files: {result.sub_path}, {result.share_links_path}")
