#!/usr/bin/env python3
"""Sync anytls nodes from v2rayN's SQLite DB into an independent sing-box relay config and v2rayN subscription."""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import re
import secrets
import sqlite3
import string
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from urllib.parse import quote, urlencode

BASE_DIR = Path(__file__).resolve().parent
SETTINGS_PATH = BASE_DIR / "settings.json"
SING_BOX_BIN = BASE_DIR / "bin" / "sing-box"
CONFIG_PATH = BASE_DIR / "config.json"
AUTH_PATH = BASE_DIR / "auth.json"
PUBLIC_INBOUND_PATH = BASE_DIR / "public_inbound.json"
SUB_PATH = BASE_DIR / "sub.txt"
SHARE_LINKS_PATH = BASE_DIR / "share_links.txt"

PUBLIC_INBOUND_TAG = "in-vless-public"
ANYTLS_CONFIG_TYPE = 11


def write_secure_file(path: Path, data: str) -> None:
    """Write text atomically to path with 0600 permissions."""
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


def load_settings(settings_path: Path) -> dict[str, object]:
    """Load portable project settings from settings.json."""
    if not settings_path.exists():
        raise FileNotFoundError(
            f"{settings_path} not found. Run `./relay.sh init` first and edit settings.json."
        )
    cfg = json.loads(settings_path.read_text(encoding="utf-8"))
    required = ("domain", "sni", "public_vless_port", "sub_port", "lan_auto_port", "lan_auto_remark", "v2rayn_db_path")
    for key in required:
        if key not in cfg or cfg[key] in (None, ""):
            raise ValueError(f"{settings_path} missing required field: {key}")
    return cfg


def resolve_launchd_prefix(settings: dict[str, object]) -> str:
    """Resolve LaunchAgent label prefix from settings.json or current OS user."""
    raw = str(settings.get("launchd_prefix") or "").strip()
    return raw if raw else f"com.{getpass.getuser()}"


def resolve_regions(settings: dict[str, object], db_path: Path) -> list[dict[str, object]]:
    """Return configured regions or auto-discover enabled anytls subscriptions from v2rayN DB."""
    raw_regions = settings.get("regions")
    if isinstance(raw_regions, list) and len(raw_regions) > 0:
        resolved: list[dict[str, object]] = []
        for idx, item in enumerate(raw_regions):
            if not isinstance(item, dict):
                raise ValueError(f"settings.json regions[{idx}] must be an object")
            sub_name = str(item.get("sub_name") or "").strip()
            tag = str(item.get("tag") or "").strip()
            remark = str(item.get("remark") or sub_name).strip()
            lan_port = int(item["lan_port"])
            if not sub_name or not tag:
                raise ValueError(f"settings.json regions[{idx}] requires non-empty sub_name and tag")
            resolved.append(
                {
                    "sub_name": sub_name,
                    "tag": tag,
                    "inbound_tag": f"in-{tag}",
                    "port": lan_port,
                    "remark": remark,
                }
            )
        return resolved

    if not db_path.exists():
        raise FileNotFoundError(f"v2rayN database not found: {db_path}")

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT DISTINCT s.Remarks AS SubRemarks
            FROM SubItem s
            INNER JOIN ProfileItem p ON p.Subid = s.Id
            WHERE s.Enabled = 1 AND p.ConfigType = ?
            ORDER BY s.Sort ASC, s.Remarks ASC
            """,
            (ANYTLS_CONFIG_TYPE,),
        )
        sub_names = [row["SubRemarks"] for row in cur.fetchall() if row["SubRemarks"]]
    finally:
        conn.close()

    if not sub_names:
        raise RuntimeError(f"No enabled subscriptions with anytls nodes found in {db_path}")

    base_port = int(settings["lan_auto_port"])
    auto_remark = str(settings["lan_auto_remark"])
    prefix = auto_remark.split("-", 1)[0] if "-" in auto_remark else "relay"
    used_tags: set[str] = set()
    discovered: list[dict[str, object]] = []
    for idx, sub_name in enumerate(sub_names, start=1):
        slug = re.sub(r"[^a-z0-9]+", "-", sub_name.lower()).strip("-")
        if not slug:
            slug = f"region-{idx}"
        candidate = slug
        suffix = 2
        while candidate in used_tags or candidate == "auto":
            candidate = f"{slug}-{suffix}"
            suffix += 1
        used_tags.add(candidate)
        discovered.append(
            {
                "sub_name": sub_name,
                "tag": candidate,
                "inbound_tag": f"in-{candidate}",
                "port": base_port + idx,
                "remark": f"{prefix}-{sub_name}",
            }
        )
    return discovered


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
    proc = subprocess.run(
        [str(sing_box_bin), "generate", "reality-keypair"],
        capture_output=True,
        text=True,
        check=False,
    )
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
    settings: dict[str, object],
    user_order: list[str],
) -> dict[str, object]:
    """Load persistent VLESS-Reality settings while syncing non-secret settings and new region UUIDs."""
    domain = str(settings["domain"])
    vless_port = int(settings["public_vless_port"])
    sub_port = int(settings["sub_port"])
    sni = str(settings["sni"])

    if not path.exists():
        priv, pub = generate_reality_keypair(sing_box_bin)
        alphabet = string.ascii_letters + string.digits
        payload: dict[str, object] = {
            "domain": domain,
            "vless_port": vless_port,
            "sub_port": sub_port,
            "sub_token": "".join(secrets.choice(alphabet) for _ in range(32)),
            "sni": sni,
            "private_key": priv,
            "public_key": pub,
            "short_id": secrets.token_hex(4),
            "users": {name: str(uuid.uuid4()) for name in user_order},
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
    for key, val in (("domain", domain), ("vless_port", vless_port), ("sub_port", sub_port), ("sni", sni)):
        if payload.get(key) != val:
            payload[key] = val
            changed = True

    for name in user_order:
        if not isinstance(users.get(name), str) or not users[name]:
            users[name] = str(uuid.uuid4())
            changed = True

    if changed:
        write_secure_file(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    return payload


def fetch_anytls_nodes(db_path: Path, regions: list[dict[str, object]]) -> dict[str, dict[str, object]]:
    """Query one anytls node per configured subscription from v2rayN DB read-only."""
    if not db_path.exists():
        raise FileNotFoundError(f"v2rayN database not found: {db_path}")

    sub_names = [str(r["sub_name"]) for r in regions]
    placeholders = ", ".join("?" for _ in sub_names)
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()
        cur.execute(
            f"""
            SELECT
                s.Remarks AS SubRemarks,
                p.Remarks AS Remarks,
                p.Address AS Address,
                p.Port AS Port,
                p.Password AS Password,
                p.Sni AS Sni,
                p.AllowInsecure AS AllowInsecure
            FROM ProfileItem p
            INNER JOIN SubItem s ON p.Subid = s.Id
            WHERE p.ConfigType = ?
              AND s.Remarks IN ({placeholders})
            ORDER BY p.IndexId ASC
            """,
            (ANYTLS_CONFIG_TYPE, *sub_names),
        )
        rows = cur.fetchall()
    finally:
        conn.close()

    by_sub: dict[str, dict[str, object]] = {}
    for row in rows:
        sub_name = row["SubRemarks"]
        if sub_name not in by_sub:
            by_sub[sub_name] = dict(row)

    missing = [name for name in sub_names if name not in by_sub]
    if missing:
        raise RuntimeError(f"Missing anytls nodes in v2rayN DB for subscriptions: {', '.join(missing)}")
    return by_sub


def build_config(
    users: list[dict[str, str]],
    nodes_by_sub: dict[str, dict[str, object]],
    public_cfg: dict[str, object],
    regions: list[dict[str, object]],
    settings: dict[str, object],
    user_order: list[str],
) -> dict[str, object]:
    """Build a sing-box multi-port LAN + single-port VLESS-Reality relay configuration."""
    auto_port = int(settings["lan_auto_port"])
    auto_inbound_tag = "in-auto"
    inbounds: list[dict[str, object]] = [
        {
            "type": "mixed",
            "tag": auto_inbound_tag,
            "listen": "0.0.0.0",
            "listen_port": auto_port,
            "users": users,
        }
    ]
    outbounds: list[dict[str, object]] = []
    route_rules: list[dict[str, object]] = [
        {"action": "sniff"},
        {"ip_is_private": True, "outbound": "direct"},
    ]

    for region in regions:
        sub_name = str(region["sub_name"])
        tag = str(region["tag"])
        inbound_tag = str(region["inbound_tag"])
        node = nodes_by_sub[sub_name]

        tls_cfg: dict[str, object] = {
            "enabled": True,
            "insecure": str(node.get("AllowInsecure") or "").lower() == "true",
        }
        sni = str(node.get("Sni") or "").strip()
        if sni:
            tls_cfg["server_name"] = sni

        inbounds.append(
            {
                "type": "mixed",
                "tag": inbound_tag,
                "listen": "0.0.0.0",
                "listen_port": int(region["port"]),
                "users": users,
            }
        )
        outbounds.append(
            {
                "type": "anytls",
                "tag": tag,
                "server": str(node["Address"]),
                "server_port": int(node["Port"]),
                "password": str(node["Password"]),
                "tls": tls_cfg,
            }
        )
        route_rules.append({"inbound": [inbound_tag], "outbound": tag})

    public_users_map = public_cfg["users"]
    assert isinstance(public_users_map, dict)
    public_sni = str(public_cfg["sni"])
    inbounds.append(
        {
            "type": "vless",
            "tag": PUBLIC_INBOUND_TAG,
            "listen": "0.0.0.0",
            "listen_port": int(public_cfg["vless_port"]),
            "users": [
                {
                    "name": name,
                    "uuid": str(public_users_map[name]),
                    "flow": "xtls-rprx-vision",
                }
                for name in user_order
            ],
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

    outbounds.extend(
        [
            {
                "type": "urltest",
                "tag": "auto",
                "outbounds": [str(r["tag"]) for r in regions],
                "url": "https://www.gstatic.com/generate_204",
                "interval": "3m",
                "tolerance": 50,
            },
            {"type": "direct", "tag": "direct"},
        ]
    )

    route_rules.append({"inbound": [auto_inbound_tag], "outbound": "auto"})
    for region in regions:
        tag = str(region["tag"])
        route_rules.append({"inbound": [PUBLIC_INBOUND_TAG], "auth_user": [tag], "outbound": tag})
    route_rules.append({"inbound": [PUBLIC_INBOUND_TAG], "auth_user": ["auto"], "outbound": "auto"})

    return {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [{"type": "local", "tag": "local-dns"}],
            "final": "local-dns",
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "default_domain_resolver": "local-dns",
            "rules": route_rules,
            "final": "auto",
        },
    }


def generate_subscription_files(
    public_cfg: dict[str, object],
    regions: list[dict[str, object]],
    settings: dict[str, object],
    user_order: list[str],
) -> None:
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

    links = [
        f"vless://{users_map[name]}@{domain}:{port}?{query}#{quote(remark_map[name])}"
        for name in user_order
    ]
    plain_text = "\n".join(links) + "\n"
    b64_text = base64.b64encode(plain_text.encode("utf-8")).decode("ascii") + "\n"

    write_secure_file(SHARE_LINKS_PATH, plain_text)
    write_secure_file(SUB_PATH, b64_text)


def validate_and_write_config(config: dict[str, object], config_path: Path, sing_box_bin: Path) -> None:
    """Validate config via `sing-box check` in a 0600 temp file, then atomically replace config.json."""
    if not sing_box_bin.exists():
        raise FileNotFoundError(f"sing-box binary not found: {sing_box_bin}. Run `./relay.sh install-sing-box` first.")

    serialized = json.dumps(config, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".config.", suffix=".json", dir=str(config_path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(serialized)
        proc = subprocess.run(
            [str(sing_box_bin), "check", "-c", str(tmp_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"sing-box check failed (exit {proc.returncode}):\n{proc.stdout}{proc.stderr}"
            )
        os.replace(tmp_path, config_path)
        os.chmod(config_path, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def reload_launchd_service(launchd_label: str) -> None:
    """Restart the launchd relay service if it is currently loaded."""
    target = f"gui/{os.getuid()}/{launchd_label}"
    probe = subprocess.run(["launchctl", "print", target], capture_output=True, text=True, check=False)
    if probe.returncode != 0:
        print(f"LaunchAgent {launchd_label} is not currently loaded; skipping reload.")
        return
    res = subprocess.run(["launchctl", "kickstart", "-k", target], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"launchctl kickstart failed: {res.stderr.strip()}")
    print(f"Reloaded LaunchAgent: {target}")


def print_summary(
    users: list[dict[str, str]],
    nodes_by_sub: dict[str, dict[str, object]],
    public_cfg: dict[str, object],
    regions: list[dict[str, object]],
    settings: dict[str, object],
    user_order: list[str],
) -> None:
    """Print non-secret summary of generated inbound/outbound mapping and subscription files."""
    usernames = ", ".join(u["username"] for u in users)
    auto_port = int(settings["lan_auto_port"])
    print(f"Synced {CONFIG_PATH} (LAN auth users: {len(users)} [{usernames}])")
    print(f"{'Port':<8} {'Inbound':<15} {'Outbound':<12} {'Upstream':<24} {'Remarks'}")
    print("-" * 82)
    print(f"{auto_port:<8} {'in-auto':<15} {'auto':<12} {f'urltest({len(regions)} regions)':<24} {'Auto fastest'}")
    for region in regions:
        node = nodes_by_sub[str(region["sub_name"])]
        upstream = f"{node['Address']}:{node['Port']}"
        print(
            f"{region['port']:<8} {region['inbound_tag']:<15} {region['tag']:<12} "
            f"{upstream:<24} {node['Remarks']} ({region['sub_name']})"
        )
    print("-" * 82)
    print(
        f"Public VLESS-Reality inbound: 0.0.0.0:{public_cfg['vless_port']} "
        f"(domain={public_cfg['domain']}, sni={public_cfg['sni']}, users={','.join(user_order)})"
    )
    print(f"Generated v2rayN subscription files: {SUB_PATH}, {SHARE_LINKS_PATH}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync v2rayN anytls nodes to sing-box relay config.")
    parser.add_argument("--reload", action="store_true", help="Restart LaunchAgent after updating config.json")
    args = parser.parse_args()

    settings = load_settings(SETTINGS_PATH)
    db_path = Path(str(settings["v2rayn_db_path"])).expanduser()
    regions = resolve_regions(settings, db_path)
    user_order = ["auto", *(str(r["tag"]) for r in regions)]
    launchd_label = f"{resolve_launchd_prefix(settings)}.sing-box-relay"

    users = load_or_create_auth(AUTH_PATH)
    public_cfg = load_or_create_public_inbound(PUBLIC_INBOUND_PATH, SING_BOX_BIN, settings, user_order)
    nodes_by_sub = fetch_anytls_nodes(db_path, regions)
    config = build_config(users, nodes_by_sub, public_cfg, regions, settings, user_order)
    validate_and_write_config(config, CONFIG_PATH, SING_BOX_BIN)
    generate_subscription_files(public_cfg, regions, settings, user_order)
    print_summary(users, nodes_by_sub, public_cfg, regions, settings, user_order)
    if args.reload:
        reload_launchd_service(launchd_label)
    return 0


if __name__ == "__main__":
    sys.exit(main())
