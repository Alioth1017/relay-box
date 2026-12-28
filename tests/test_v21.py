"""Comprehensive unit, API, concurrency, and security regression tests for relay-box v2.1.0."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import stat
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from app.admin_auth import (
    MAX_REVOKED_SESSIONS,
    MAX_REVOKED_SESSIONS_BYTES,
    REVOKED_SESSIONS_FILE,
    SESSION_TTL_SECONDS,
    change_admin_password,
    ensure_admin_credentials,
    hash_session_token,
    issue_session,
    load_revoked_sessions,
    rotate_session_secret,
    save_revoked_sessions,
    verify_session_claims,
)
from app.admin_server import AdminState, create_server
from app.audit_log import list_audit_events
from app.backup_sync import (
    MAX_BACKUP_ENVELOPE_BYTES,
    MAX_REMOTE_XML_BYTES,
    MAX_REMOTE_XML_DEPTH,
    MAX_REMOTE_XML_ELEMENTS,
    _build_s3_url,
    _extract_webdav_filename,
    _load_libcrypto,
    _parse_safe_xml,
    _pinned_http_request,
    _sigv4_sign_request,
    _validate_backup_url,
    _validate_s3_bucket,
    _validate_s3_prefix,
    _validate_s3_region,
    build_backup_snapshot,
    download_remote_backup,
    encrypt_backup_bytes,
    list_remote_backups,
    push_encrypted_backup,
    save_backup_sync_config,
    validate_remote_backup_filename,
)
from app.builder import build_config, load_or_create_public_inbound
from app.clash_client import _normalize_src_ip, summarize_subscription_ips
from app.config_history import list_settings_history
from app.federation import (
    FEDERATION_DIR,
    FEDERATION_LOCK_FILE,
    MAX_TOTAL_NODES,
    load_federation_config,
    load_federation_state,
    save_federation_config,
    start_federation_sync_async,
    sync_federation,
)
from app.fetcher import fetch_text, save_region_cache
from app.health_guard import FAILOVER_STATE_FILENAME, HealthGuard, load_failover_state
from app.parsers.models import ParsedNode
from app.quota_store import _connect_db
from app.settings import default_settings_template, validate_settings_dict

REPO_ROOT = Path(__file__).resolve().parent.parent
SING_BOX_BIN = Path("/usr/local/bin/sing-box")
ADMIN_PW = "TestV21Pass!"
REALITY_SAMPLE_UP = "anytls://pw1@198.51.100.10:443?sni=a.example.com#US-1\n"


def _make_sample_settings(domain: str = "relay.example.org") -> dict:
    s = default_settings_template()
    s["domain"] = domain
    s["regions"] = [
        {
            "tag": "us",
            "enabled": True,
            "remark": "relay-US",
            "lan_port": 20811,
            "sub_url": "file:///data/up.txt",
            "protocols": ["anytls", "vless", "hysteria2", "tuic", "trojan", "vmess", "shadowsocks"],
        },
        {
            "tag": "jp",
            "enabled": True,
            "remark": "relay-JP",
            "lan_port": 20812,
            "sub_url": "file:///data/up.txt",
            "protocols": ["anytls", "vless", "hysteria2", "tuic", "trojan", "vmess", "shadowsocks"],
        },
    ]
    return s


def _start_admin_server(data_dir: Path, *, sso_env: dict[str, str] | None = None):
    os.environ["ADMIN_PASSWORD"] = ADMIN_PW
    ensure_admin_credentials(data_dir)
    if sso_env is not None:
        with mock.patch.dict(os.environ, sso_env, clear=False):
            server = create_server(data_dir, SING_BOX_BIN, host="127.0.0.1", port=0)
    else:
        server = create_server(data_dir, SING_BOX_BIN, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, thread


def _http_req(
    port: int,
    method: str,
    path: str,
    *,
    body: str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return int(resp.status), raw, hdrs
    finally:
        conn.close()


def _login_local(port: int) -> tuple[str, str]:
    st, raw, hdrs = _http_req(
        port,
        "POST",
        "/api/login",
        body=json.dumps({"password": ADMIN_PW}),
        headers={"Content-Type": "application/json"},
    )
    assert st == 200, (st, raw)
    cookie = hdrs["set-cookie"].split(";", 1)[0]
    csrf = json.loads(raw.decode("utf-8"))["csrf_token"]
    return cookie, csrf


class TestV21HardeningAndSessions(unittest.TestCase):
    def test_01_dockerfile_and_libcrypto_hardening(self) -> None:
        dockerfile_path = REPO_ROOT / "Dockerfile"
        if not dockerfile_path.is_file():
            self.skipTest("Dockerfile not mounted")
        text = dockerfile_path.read_text(encoding="utf-8")
        self.assertIn("addgroup -g 10001 -S relay", text)
        self.assertIn("adduser -u 10001 -S -G relay", text)
        self.assertIn("HOME=/tmp", text)
        self.assertIn("chmod -R a+rX /opt/relay-box /opt/acme.sh", text)
        # Default runtime MUST remain root for zero-breaking upgrades on existing 0:0 ./data dirs
        user_lines = [ln.strip() for ln in text.splitlines() if ln.strip().upper().startswith("USER ")]
        self.assertEqual(user_lines, [], f"Dockerfile must keep default root USER, found: {user_lines}")
        # In Linux container runtime, libcrypto MUST be available so AES keys never leak to argv
        if os.name == "posix" and Path("/usr/lib/libcrypto.so.3").exists():
            self.assertIsNotNone(_load_libcrypto(), "libcrypto must load cleanly inside container")

    def test_02_persistent_session_revocation_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            server, port, _ = _start_admin_server(data_dir)
            try:
                cookie, csrf = _login_local(port)
                tok = cookie.split("=", 1)[1]
                # Logout writes revoked_sessions.json with 0600 permissions
                st_out, _, _ = _http_req(
                    port,
                    "POST",
                    "/api/logout",
                    body="{}",
                    headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"},
                )
                self.assertEqual(st_out, 200)
                rev_path = data_dir / REVOKED_SESSIONS_FILE
                self.assertTrue(rev_path.is_file())
                if os.name != "nt":
                    mode = stat.S_IMODE(rev_path.stat().st_mode)
                    self.assertEqual(mode, 0o600, f"Expected 0600 on {REVOKED_SESSIONS_FILE}, got {oct(mode)}")

                stored = json.loads(rev_path.read_text(encoding="utf-8"))
                digest = hash_session_token(tok)
                self.assertIn(digest, stored)
                claims = verify_session_claims(server.RequestHandlerClass.admin_state.session_secret, tok)
                self.assertIsNotNone(claims)
                # Clamped to real cookie expiry (<= claims["exp"] and <= now + SESSION_TTL_SECONDS)
                self.assertLessEqual(stored[digest], int(claims["exp"]))
                self.assertLessEqual(stored[digest], int(time.time()) + SESSION_TTL_SECONDS)

                # Restart AdminState -> cookie still rejected with 401
                server.shutdown()
                server.server_close()
                server2, port2, _ = _start_admin_server(data_dir)
                try:
                    st_rep, _, _ = _http_req(port2, "GET", "/api/settings", headers={"Cookie": cookie})
                    self.assertEqual(st_rep, 401)
                finally:
                    server2.shutdown()
                    server2.server_close()

                # Expired pruning & empty file unlinking
                now = int(time.time())
                save_revoked_sessions(data_dir, {hash_session_token("old"): now - 10}, now=now)
                self.assertFalse(rev_path.exists(), "Empty/all-expired revocation file should be unlinked")

                # Serialized MAX_REVOKED_SESSIONS entries must survive restart without hitting MAX_REVOKED_SESSIONS_BYTES
                future_exp = now + 3600
                full_seed = {f"{i:064x}": future_exp for i in range(MAX_REVOKED_SESSIONS)}
                save_revoked_sessions(data_dir, full_seed, now=now)
                reloaded_full = load_revoked_sessions(data_dir, now=now)
                self.assertEqual(
                    len(reloaded_full),
                    MAX_REVOKED_SESSIONS,
                    f"Full {MAX_REVOKED_SESSIONS}-entry revocation store ({rev_path.stat().st_size} bytes) must survive reload (limit={MAX_REVOKED_SESSIONS_BYTES})",
                )

                # Overflow >= MAX_REVOKED_SESSIONS rotates session_secret instead of evicting valid revocations
                state = AdminState(data_dir, SING_BOX_BIN)
                orig_secret = state.session_secret
                valid_revoked_tok, _ = issue_session(orig_secret, SESSION_TTL_SECONDS)
                seed = {f"{i:064x}": future_exp for i in range(MAX_REVOKED_SESSIONS - 1)}
                seed[hash_session_token(valid_revoked_tok)] = future_exp
                state.revoked_sessions = dict(seed)
                save_revoked_sessions(data_dir, seed, now=now)
                extra_tok, _ = issue_session(orig_secret, SESSION_TTL_SECONDS)
                state.revoke_session_token(extra_tok, exp=future_exp)
                self.assertNotEqual(state.session_secret, orig_secret, "Overflow must rotate session_secret")
                # Previously revoked valid cookie must NOT verify against the rotated secret
                self.assertIsNone(verify_session_claims(state.session_secret, valid_revoked_tok))
                self.assertIsNone(verify_session_claims(state.session_secret, extra_tok))

                # Overflow double-check: if an entry expires before re-check (not still_full), token must still be revoked & persisted
                state_nf = AdminState(data_dir, SING_BOX_BIN)
                nf_tok, _ = issue_session(state_nf.session_secret, SESSION_TTL_SECONDS)
                expiring_key = f"{0xabc:064x}"
                nf_seed = {f"{i:064x}": future_exp for i in range(MAX_REVOKED_SESSIONS - 1)}
                nf_seed[expiring_key] = now + 2
                state_nf.revoked_sessions = dict(nf_seed)
                with mock.patch("app.admin_server.time.time", side_effect=[now, now + 5, now + 5]):
                    state_nf.revoke_session_token(nf_tok, exp=now + 3600)
                self.assertTrue(state_nf.is_session_revoked(nf_tok))
                self.assertIn(hash_session_token(nf_tok), load_revoked_sessions(data_dir, now=now + 5))

                # rotate_session_secret refuses to wipe a corrupt admin.json
                admin_path = data_dir / "admin.json"
                orig_admin_bytes = admin_path.read_text(encoding="utf-8")
                admin_path.write_text("{corrupt", encoding="utf-8")
                with self.assertRaises(RuntimeError):
                    rotate_session_secret(data_dir)
                self.assertEqual(admin_path.read_text(encoding="utf-8"), "{corrupt")
                admin_path.write_text(orig_admin_bytes, encoding="utf-8")

                # change_admin_password clears revoked_sessions.json (file-managed password mode)
                with tempfile.TemporaryDirectory() as pw_tmp:
                    pw_dir = Path(pw_tmp)
                    with mock.patch.dict(os.environ, {}, clear=False):
                        os.environ.pop("ADMIN_PASSWORD", None)
                        ensure_admin_credentials(pw_dir)
                        file_pw = (pw_dir / "admin_password.txt").read_text(encoding="utf-8").strip()
                        save_revoked_sessions(pw_dir, {hash_session_token("abc"): now + 600}, now=now)
                        self.assertTrue((pw_dir / REVOKED_SESSIONS_FILE).is_file())
                        change_admin_password(pw_dir, file_pw, "NewStrongPass456!")
                        self.assertFalse((pw_dir / REVOKED_SESSIONS_FILE).exists())

                # fetcher.py blocks file:///data/revoked_sessions.json
                save_revoked_sessions(data_dir, {hash_session_token("xyz"): now + 600}, now=now)
                with self.assertRaises(ValueError):
                    fetch_text(f"file://{rev_path}", allowed_file_root=data_dir)

                # Fail-safe on corrupt, oversized, and symlinked revoked_sessions.json
                rev_path.write_text("{not valid json", encoding="utf-8")
                self.assertEqual(load_revoked_sessions(data_dir, now=now), {})

                rev_path.write_text("x" * (MAX_REVOKED_SESSIONS_BYTES + 10), encoding="utf-8")
                self.assertEqual(load_revoked_sessions(data_dir, now=now), {})

                target = data_dir / "other.json"
                target.write_text(json.dumps({hash_session_token("s"): now + 600}), encoding="utf-8")
                rev_path.unlink()
                rev_path.symlink_to(target)
                self.assertEqual(load_revoked_sessions(data_dir, now=now), {})
            finally:
                try:
                    server.shutdown()
                    server.server_close()
                except Exception:
                    pass

    def test_15_docker_compose_hardened_invariants(self) -> None:
        compose_path = REPO_ROOT / "docker-compose.hardened.yml"
        if not compose_path.is_file():
            self.skipTest("docker-compose.hardened.yml not mounted")
        import yaml

        doc = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        relay = doc["services"]["relay"]
        self.assertEqual(str(relay["user"]), "10001:10001")
        self.assertTrue(relay["read_only"])
        self.assertIn("ALL", relay["cap_drop"])
        self.assertIn("no-new-privileges:true", relay["security_opt"])
        tmpfs_list = [str(x) for x in relay.get("tmpfs", [])]
        self.assertTrue(any(x.startswith("/tmp:") and "noexec" in x and "nosuid" in x for x in tmpfs_list))
        env_list = [str(x) for x in relay.get("environment", [])]
        self.assertTrue(any(x == "HOME=/tmp" for x in env_list))
        self.assertFalse(relay.get("privileged", False))
        self.assertNotIn("cap_add", relay)


class TestV21RoutingAndTelemetry(unittest.TestCase):
    def _build_with_rules(self, data_dir: Path, settings: dict, pub: dict) -> dict:
        regions = [
            {**r, "inbound_tag": f"in-{r['tag']}"}
            for r in settings["regions"]
        ]
        selected = {
            r["tag"]: ParsedNode(
                protocol="anytls",
                remark=f"{r['tag']}-1",
                outbound={
                    "type": "anytls",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "password": "pw",
                    "tls": {"enabled": True, "server_name": "a.example.com"},
                },
            )
            for r in regions
        }
        return build_config(
            [{"username": "lan", "password": "lanpassword123"}],
            selected,
            pub,
            regions,
            settings,
            ["auto", *[r["tag"] for r in regions]],
            cache_file_path=data_dir / "cache.db",
        )

    def test_03_public_direct_rule_dns_guard_and_opt_in_global_resolve(self) -> None:
        if not SING_BOX_BIN.exists():
            self.skipTest("sing-box binary not found")
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            # A) Direct rule -> scoped resolve + private/link-local/CGNAT reject before direct
            s_direct = _make_sample_settings()
            pub = load_or_create_public_inbound(
                data_dir / "public_inbound.json", SING_BOX_BIN, s_direct, ["auto", "us", "jp"]
            )
            s_direct["route_rules"] = [
                {"id": "cndirect", "name": "CN Direct", "enabled": True, "domains": ["example.cn"], "outbound": "direct"}
            ]
            cfg_direct = self._build_with_rules(data_dir, s_direct, pub)
            rules = cfg_direct["route"]["rules"]
            # No global public resolve rule (rule before domain-scoped resolve)
            global_resolves = [
                r for r in rules if r.get("action") == "resolve" and "domain_suffix" not in r
            ]
            self.assertEqual(global_resolves, [], "Should NOT emit global resolve without opt-in")

            idx_res = next(
                i for i, r in enumerate(rules)
                if r.get("action") == "resolve" and r.get("domain_suffix") == ["example.cn"]
            )
            idx_priv = next(
                i for i, r in enumerate(rules)
                if r.get("action") == "reject" and r.get("ip_is_private") is True and r.get("domain_suffix") == ["example.cn"]
            )
            idx_cgnat = next(
                i for i, r in enumerate(rules)
                if r.get("action") == "reject"
                and r.get("ip_cidr") == ["169.254.0.0/16", "fe80::/10", "100.64.0.0/10", "64:ff9b::/96"]
                and r.get("domain_suffix") == ["example.cn"]
            )
            idx_dir = next(
                i for i, r in enumerate(rules)
                if r.get("outbound") == "direct" and r.get("domain_suffix") == ["example.cn"] and "auth_user" in r
            )
            self.assertTrue(idx_res < idx_priv < idx_cgnat < idx_dir)

            # B) Non-direct rule only -> NO action: resolve anywhere
            s_proxy = _make_sample_settings()
            s_proxy["route_rules"] = [
                {"id": "ai", "name": "AI", "enabled": True, "domains": ["openai.com"], "outbound": "us"}
            ]
            cfg_proxy = self._build_with_rules(data_dir, s_proxy, pub)
            self.assertFalse(any(r.get("action") == "resolve" for r in cfg_proxy["route"]["rules"]))

            # C) Global opt-in public_resolve_private_block=True -> emits global resolve before reject
            s_global = _make_sample_settings()
            s_global["public_resolve_private_block"] = True
            cfg_global = self._build_with_rules(data_dir, s_global, pub)
            g_rules = cfg_global["route"]["rules"]
            g_res_idx = next(
                i for i, r in enumerate(g_rules)
                if r.get("action") == "resolve" and "domain_suffix" not in r
            )
            g_rej_idx = next(
                i for i, r in enumerate(g_rules)
                if r.get("action") == "reject" and r.get("ip_is_private") is True and "domain_suffix" not in r
            )
            self.assertLess(g_res_idx, g_rej_idx)

            if SING_BOX_BIN.is_file():
                for label, cfg in (("direct", cfg_direct), ("proxy", cfg_proxy), ("global", cfg_global)):
                    cfg_path = data_dir / f"cfg_{label}.json"
                    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
                    pr = subprocess.run(
                        [str(SING_BOX_BIN), "check", "-c", str(cfg_path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(pr.returncode, 0, msg=f"{label}: {pr.stdout}{pr.stderr}")

    def test_04_per_subscription_route_rule_ids_and_backup_preserve(self) -> None:
        if not SING_BOX_BIN.exists():
            self.skipTest("sing-box binary not found")
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            settings = _make_sample_settings()
            # 50 rules: mix of block, proxy, and direct
            settings["route_rules"] = [
                {
                    "id": f"r{i:02d}",
                    "name": f"Rule {i}",
                    "enabled": True,
                    "domains": [f"d{i}.example.com"],
                    "outbound": "block" if i == 0 else ("us" if i == 1 else "jp"),
                }
                for i in range(50)
            ]
            pub = load_or_create_public_inbound(
                data_dir / "public_inbound.json", SING_BOX_BIN, settings, ["auto", "us", "jp"]
            )
            # 50 custom subscriptions:
            # - sub_inherit: route_rule_ids=None (inherits all)
            # - sub_none: route_rule_ids=[] (applies none)
            # - sub_custom: route_rule_ids=["r00", "r01", "orphan99"] (block + proxy + orphaned ID)
            subs = []
            for i in range(50):
                sid = f"sub_{i:08x}"
                rr_ids: list[str] | None
                if i == 0:
                    rr_ids = None
                elif i == 1:
                    rr_ids = []
                elif i == 2:
                    rr_ids = ["r00", "r01", "orphan99"]
                else:
                    rr_ids = ["r01", "r02"] if i % 2 == 0 else None
                subs.append(
                    {
                        "id": sid,
                        "name": f"Sub {i}",
                        "enabled": True,
                        "include_auto": True,
                        "regions": ["us", "jp"],
                        "token": f"{i:032x}",
                        "users": {
                            "auto": str(uuid.uuid4()),
                            "us": str(uuid.uuid4()),
                            "jp": str(uuid.uuid4()),
                        },
                        "route_rule_ids": rr_ids,
                    }
                )
            pub["subscriptions"] = subs
            cfg = self._build_with_rules(data_dir, settings, pub)
            smart_public_rules = [
                r for r in cfg["route"]["rules"]
                if "domain_suffix" in r and "auth_user" in r
            ]
            self.assertLessEqual(len(smart_public_rules), 50, "Inverted loop must bound smart rules to <= 50")

            # Block rule (r00 / d0.example.com) covers sub_0:auto/us/jp AND sub_2:auto/us/jp, NOT sub_1
            r0 = next(r for r in smart_public_rules if r.get("domain_suffix") == ["d0.example.com"])
            self.assertEqual(r0.get("action"), "reject")
            auth0 = set(r0["auth_user"])
            for target in ("auto", "us", "jp"):
                self.assertIn(f"sub_00000000:{target}", auth0)
                self.assertIn(f"sub_00000002:{target}", auth0)
                self.assertNotIn(f"sub_00000001:{target}", auth0)

            # Non-block rule (r01 / d1.example.com) covers auto ONLY for sub_0 and sub_2, NOT sub_1 or region users
            r1 = next(r for r in smart_public_rules if r.get("domain_suffix") == ["d1.example.com"])
            auth1 = set(r1["auth_user"])
            self.assertIn("sub_00000000:auto", auth1)
            self.assertIn("sub_00000002:auto", auth1)
            self.assertNotIn("sub_00000001:auto", auth1)
            self.assertNotIn("sub_00000002:us", auth1)
            self.assertNotIn("sub_00000002:jp", auth1)

            # Disabled/deleted rule IDs do not break build_config()
            settings["route_rules"] = [settings["route_rules"][0]]
            cfg_after = self._build_with_rules(data_dir, settings, pub)
            self.assertIn("route", cfg_after)

            # Backup restore preserves route_rule_ids (None, [], and list)
            up_file = data_dir / "up.txt"
            up_file.write_text(REALITY_SAMPLE_UP, encoding="utf-8")
            settings_min = _make_sample_settings()
            for r in settings_min["regions"]:
                r["sub_url"] = f"file://{up_file}"
            pub_min = load_or_create_public_inbound(
                data_dir / "pub_min.json", SING_BOX_BIN, settings_min, ["auto", "us", "jp"]
            )
            pub_min["subscriptions"] = subs[:3]
            snap = {
                "schema_version": 1,
                "exported_at": "2026-12-28T00:00:00Z",
                "settings": settings_min,
                "auth": None,
                "public_inbound": pub_min,
                "tls_prefs": {},
            }
            server, port, _ = _start_admin_server(data_dir)
            try:
                cookie, csrf = _login_local(port)
                st, raw, _ = _http_req(
                    port,
                    "POST",
                    "/api/backup/restore",
                    body=json.dumps({"backup": snap}),
                    headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"},
                )
                self.assertEqual(st, 200, (st, raw))
                restored_pub = json.loads((data_dir / "public_inbound.json").read_text(encoding="utf-8"))
                by_id = {s["id"]: s.get("route_rule_ids") for s in restored_pub["subscriptions"]}
                self.assertIsNone(by_id["sub_00000000"])
                self.assertEqual(by_id["sub_00000001"], [])
                self.assertEqual(by_id["sub_00000002"], ["r00", "r01", "orphan99"])
            finally:
                server.shutdown()
                server.server_close()

    def test_05_ipv6_prefix_64_normalization(self) -> None:
        self.assertEqual(_normalize_src_ip("2001:db8:abcd:1::1234"), "2001:db8:abcd:1::/64")
        self.assertEqual(_normalize_src_ip("2001:db8:abcd:1:9999:8888:7777:6666"), "2001:db8:abcd:1::/64")
        self.assertEqual(_normalize_src_ip("2001:db8:abcd:2::1"), "2001:db8:abcd:2::/64")
        self.assertEqual(_normalize_src_ip("::ffff:203.0.113.5"), "203.0.113.5")
        self.assertEqual(_normalize_src_ip("[::ffff:198.51.100.7]"), "198.51.100.7")

        payload = {
            "connections": [
                {"metadata": {"user": "sub_11111111:auto", "sourceIP": "2001:db8:1:2::aaa1"}},
                {"metadata": {"user": "sub_11111111:auto", "sourceIP": "2001:db8:1:2:dead:beef:0:2"}},
                {"metadata": {"user": "sub_11111111:us", "sourceIP": "::ffff:203.0.113.9"}},
                {"metadata": {"user": "sub_11111111:jp", "sourceIP": "203.0.113.9"}},
            ]
        }
        summary = summarize_subscription_ips(payload)
        self.assertEqual(summary["sub_11111111"]["online_ip_count"], 2)
        self.assertEqual(set(summary["sub_11111111"]["online_ips"]), {"2001:db8:1:2::/64", "203.0.113.9"})

    def test_06_daily_traffic_sub_id_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            today = datetime.now(UTC).strftime("%Y-%m-%d")
            conn = _connect_db(data_dir)
            try:
                with conn:
                    conn.execute(
                        "INSERT INTO sub_daily_usage (sub_id, day_key, upload_bytes, download_bytes) VALUES (?, ?, ?, ?)",
                        ("default", today, 100, 200),
                    )
                    conn.execute(
                        "INSERT INTO sub_daily_usage (sub_id, day_key, upload_bytes, download_bytes) VALUES (?, ?, ?, ?)",
                        ("sub_a1b2c3d4", today, 300, 400),
                    )
            finally:
                conn.close()
            pub = {
                "domain": "relay.example.org",
                "sub_port": 20880,
                "sub_token": "tok1234567890abcdef",
                "subscriptions": [{"id": "sub_a1b2c3d4", "name": "Alice"}],
            }
            (data_dir / "public_inbound.json").write_text(json.dumps(pub), encoding="utf-8")
            server, port, _ = _start_admin_server(data_dir)
            try:
                cookie, _ = _login_local(port)
                for q in ("", "default", "sub_a1b2c3d4"):
                    st, raw, _ = _http_req(
                        port,
                        "GET",
                        f"/api/telemetry/daily?sub_id={q}",
                        headers={"Cookie": cookie},
                    )
                    self.assertEqual(st, 200, (q, st, raw))
                    doc = json.loads(raw.decode("utf-8"))
                    self.assertIn("subscriptions", doc)
                    ids = [item["id"] for item in doc["subscriptions"]]
                    self.assertIn("default", ids)
                    self.assertIn("sub_a1b2c3d4", ids)
                    # Lightweight: must not embed QR SVGs or tokens
                    self.assertNotIn("qr_svgs", json.dumps(doc))
                    self.assertNotIn("tok1234567890abcdef", json.dumps(doc))

                for bad_id in ("../etc", "sub_bad", "default' OR 1=1--", "sub_ZZZZZZZZ"):
                    st_bad, _, _ = _http_req(
                        port,
                        "GET",
                        f"/api/telemetry/daily?sub_id={bad_id.replace(' ', '%20')}",
                        headers={"Cookie": cookie},
                    )
                    self.assertEqual(st_bad, 400, f"Expected 400 for invalid sub_id {bad_id!r}, got {st_bad}")
            finally:
                server.shutdown()
                server.server_close()


class TestV21InspectorAndFederation(unittest.TestCase):
    def test_07_node_inspector_cache_failover_remarks_and_candidate_delay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            cached_nodes = [
                ParsedNode(
                    protocol="anytls",
                    remark="US-Fast-1",
                    outbound={"type": "anytls", "server": "198.51.100.1", "server_port": 443, "password": "p1"},
                ),
                ParsedNode(
                    protocol="anytls",
                    remark="US-Fast-2",
                    outbound={"type": "anytls", "server": "198.51.100.2", "server_port": 443, "password": "p2"},
                ),
            ]
            save_region_cache(data_dir / "cache", "us", cached_nodes)
            settings = _make_sample_settings()
            settings["regions"] = [
                {
                    "tag": "us",
                    "enabled": True,
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": "https://unreachable.invalid/sub",
                    "protocols": ["anytls"],
                    "top_n": 2,
                }
            ]
            settings["failover_enabled"] = True
            settings["failover_threshold"] = 1
            settings["clash_api_port"] = 20891
            (data_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
            (data_dir / "clash_api.json").write_text(
                json.dumps({"port": 20891, "secret": "s" * 32}), encoding="utf-8"
            )

            # Backward-compat with old failover_state.json missing remark keys
            (data_dir / FAILOVER_STATE_FILENAME).write_text(
                json.dumps(
                    {
                        "last_check_at": "2026-12-27T00:00:00Z",
                        "groups": {"us": {"region": "us", "group": "us", "active_candidate": "us#1"}},
                        "recent_events": [
                            {"ts": "2026-12-27T00:00:00Z", "region": "us", "group": "us", "from_candidate": "us#1", "to_candidate": "us#2"}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            loaded_old = load_failover_state(data_dir)
            self.assertEqual(loaded_old["recent_events"][0]["to_candidate"], "us#2")

            # HealthGuard persists candidate_remarks, from_remark, to_remark on failover
            fake_proxies = {
                "proxies": {
                    "us": {"type": "Selector", "now": "us#1", "all": ["us#1", "us#2"]},
                    "us#1": {"type": "AnyTLS", "history": []},
                    "us#2": {"type": "AnyTLS", "history": [{"delay": 42}]},
                }
            }
            guard = HealthGuard()
            with (
                mock.patch("app.health_guard.clash_get_proxies", return_value=fake_proxies),
                mock.patch("app.health_guard.clash_measure_delay", side_effect=[None, 42]),
                mock.patch("app.health_guard.clash_select_proxy") as sel_mock,
            ):
                res = guard.check_once(data_dir, settings, "s" * 32)
            sel_mock.assert_called_once_with(20891, "s" * 32, "us", "us#2")
            g_us = res["groups"]["us"]
            self.assertEqual(g_us["candidate_remarks"], {"us#1": "US-Fast-1", "us#2": "US-Fast-2"})
            ev = res["recent_events"][0]
            self.assertEqual(ev["from_remark"], "US-Fast-1")
            self.assertEqual(ev["to_remark"], "US-Fast-2")

            # Node Inspector hits cache/<tag>.json without live fetch & exposes failover history
            server, port, _ = _start_admin_server(data_dir)
            try:
                cookie, csrf = _login_local(port)
                with (
                    mock.patch("app.routes.settings.fetch_text", side_effect=AssertionError("Must use cache!")),
                    mock.patch("app.routes.settings.clash_get_proxies", return_value=fake_proxies),
                ):
                    st_n, raw_n, _ = _http_req(port, "GET", "/api/regions/us/nodes", headers={"Cookie": cookie})
                self.assertEqual(st_n, 200, (st_n, raw_n))
                nd = json.loads(raw_n.decode("utf-8"))
                self.assertTrue(nd["from_cache"])
                self.assertEqual(nd["total"], 2)
                self.assertEqual(nd["failover"]["recent_events"][0]["from_remark"], "US-Fast-1")
                self.assertEqual(nd["failover"]["recent_events"][0]["to_remark"], "US-Fast-2")

                # POST /api/proxies/delay candidate allowlist
                with (
                    mock.patch("app.admin_server.clash_get_proxies", return_value=fake_proxies),
                    mock.patch("app.admin_server.clash_measure_delay", return_value=55) as md_mock,
                ):
                    st_d, raw_d, _ = _http_req(
                        port,
                        "POST",
                        "/api/proxies/delay",
                        body=json.dumps({"tag": "us", "candidate": "us#2"}),
                        headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    )
                    self.assertEqual(st_d, 200, (st_d, raw_d))
                    self.assertEqual(json.loads(raw_d.decode("utf-8"))["delay_ms"], 55)
                    md_mock.assert_called_once_with(20891, "s" * 32, "us#2")

                    # Invalid candidate rejected with 400
                    st_bad, _, _ = _http_req(
                        port,
                        "POST",
                        "/api/proxies/delay",
                        body=json.dumps({"tag": "us", "candidate": "evil#99"}),
                        headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    )
                    self.assertEqual(st_bad, 400)
            finally:
                server.shutdown()
                server.server_close()

    def test_08_async_federation_sync_anti_resurrection_and_contracts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            cfg = save_federation_config(
                data_dir,
                {
                    "enabled": True,
                    "merge_local": False,
                    "peers": [
                        {
                            "name": "Peer A",
                            "prefix": "A",
                            "sub_url": "https://peer-a.example.org:20880/sub/tok_a",
                            "status_url": "https://peer-a.example.org:20880/fed-status",
                            "metrics_token": "secret-tok-a",
                            "enabled": True,
                        },
                        {
                            "name": "Peer B",
                            "prefix": "B",
                            "sub_url": "https://peer-b.example.org:20880/sub/tok_b",
                            "enabled": True,
                        },
                    ],
                },
            )
            pid_a = cfg["peers"][0]["id"]
            pid_b = cfg["peers"][1]["id"]

            # 1) clear_metrics_token contract
            cfg_cleared = save_federation_config(
                data_dir,
                {
                    "enabled": True,
                    "merge_local": False,
                    "peers": [
                        {**cfg["peers"][0], "clear_metrics_token": True},
                        cfg["peers"][1],
                    ],
                },
            )
            self.assertEqual(cfg_cleared["peers"][0]["metrics_token"], "")

            # 2) Anti-resurrection: delete Peer A and disable Peer B mid-flight
            entered = threading.Event()
            release = threading.Event()

            def slow_fetcher(url, **_kwargs):
                entered.set()
                release.wait(timeout=5.0)
                return 200, "anytls://p@93.184.216.10:443?sni=a.example.com#Node1\n", {}

            res1 = start_federation_sync_async(data_dir, _fetcher=slow_fetcher)
            self.assertTrue(res1["started"])
            self.assertTrue(res1["sync_running"])
            self.assertTrue(entered.wait(timeout=3.0))

            # Concurrent call coalesces
            res2 = start_federation_sync_async(data_dir, _fetcher=slow_fetcher)
            self.assertFalse(res2["started"])
            self.assertTrue(res2["sync_running"])

            # Delete Peer A and disable Peer B while sync is in flight
            save_federation_config(
                data_dir,
                {
                    "enabled": True,
                    "merge_local": False,
                    "peers": [{**cfg_cleared["peers"][1], "enabled": False}],
                },
            )
            release.set()
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                cur_cfg = load_federation_config(data_dir)
                st_cur = load_federation_state(data_dir)
                if cur_cfg["peers"] and st_cur.get("last_sync_at"):
                    # Wait briefly until lock is released
                    lock_check = start_federation_sync_async(
                        data_dir,
                        _fetcher=lambda *_a, **_k: (200, "", {}),
                    )
                    if lock_check["started"]:
                        break
                time.sleep(0.05)

            # Wait for second quick sync to finish too
            time.sleep(0.15)
            final_state = load_federation_state(data_dir)
            self.assertNotIn(pid_a, final_state["peers"], "Deleted peer must NOT be resurrected")
            self.assertFalse(final_state["peers"][pid_b]["enabled"])
            self.assertEqual(final_state["peers"][pid_b]["node_count"], 0)
            self.assertFalse((data_dir / "cache" / f"fed_{pid_a}.json").exists())

            # .fed_sync.lock exists with 0600 mode
            lock_path = data_dir / FEDERATION_DIR / FEDERATION_LOCK_FILE
            self.assertTrue(lock_path.is_file())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)

            # 3) Truncated contract (> MAX_TOTAL_NODES; 9 peers x 64 nodes/peer = 576 > 512)
            big_sub = "\n".join(
                f"anytls://p@93.184.216.{(i % 200) + 1}:{443 + (i // 200)}?sni=a.example.com#N{i}"
                for i in range(80)
            )
            save_federation_config(
                data_dir,
                {
                    "enabled": True,
                    "merge_local": False,
                    "peers": [
                        {
                            "name": f"Big{p}",
                            "prefix": f"B{p}",
                            "sub_url": f"https://big{p}.example.org/sub/tok{p}",
                            "enabled": True,
                        }
                        for p in range(9)
                    ],
                },
            )
            trunc_state = sync_federation(data_dir, _fetcher=lambda *_a, **_k: (200, big_sub, {}))
            self.assertTrue(trunc_state["truncated"])
            self.assertEqual(trunc_state["total_nodes"], MAX_TOTAL_NODES)

            # 4) HTTP POST /api/federation/sync returns 202
            server, port, _ = _start_admin_server(data_dir)
            try:
                cookie, csrf = _login_local(port)
                with mock.patch(
                    "app.routes.federation.start_federation_sync_async",
                    return_value={"ok": True, "started": True, "sync_running": True},
                ):
                    st_sync, raw_sync, _ = _http_req(
                        port,
                        "POST",
                        "/api/federation/sync",
                        body="{}",
                        headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    )
                self.assertEqual(st_sync, 202, (st_sync, raw_sync))
                self.assertTrue(json.loads(raw_sync.decode("utf-8"))["sync_running"])
            finally:
                server.shutdown()
                server.server_close()

    def test_09_sensitive_file_blacklist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            fed_dir = data_dir / "federation"
            fed_dir.mkdir()
            blocked = (
                fed_dir / "sub.txt",
                data_dir / "revoked_sessions.json",
                data_dir / "sub_surge.conf",
                data_dir / "sub_loon.conf",
            )
            for path in blocked:
                path.write_text("secret-data", encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"fetcher must block {path}"):
                    fetch_text(f"file://{path}", allowed_file_root=data_dir)


class TestV21RemoteBackupSecurity(unittest.TestCase):
    def test_10_xml_bombs_and_encoding_bypasses_rejected(self) -> None:
        bad_payloads = [
            b'<!DOCTYPE foo [<!ENTITY xxe "boom">]><r>&xxe;</r>',
            b'<!ENTITY foo "bar"><r/>',
            b'<!doctype html><html></html>',
            b"\xff\xfe" + '<?xml version="1.0"?><!DOCTYPE x><r/>'.encode("utf-16-le"),
            b"\xfe\xff" + '<?xml version="1.0"?><!DOCTYPE x><r/>'.encode("utf-16-be"),
            b"\xff\xfe\x00\x00" + "<r/>".encode("utf-32-le"),
            b"\x00\x00\xfe\xff" + "<r/>".encode("utf-32-be"),
            b"<r>\x00</r>",
            ("<a>" * (MAX_REMOTE_XML_DEPTH + 1) + "</a>" * (MAX_REMOTE_XML_DEPTH + 1)).encode("utf-8"),
            ("<r>" + "<i/>" * (MAX_REMOTE_XML_ELEMENTS + 1) + "</r>").encode("utf-8"),
            b"<r>" + b"a" * (MAX_REMOTE_XML_BYTES + 1) + b"</r>",
        ]
        for idx, payload in enumerate(bad_payloads):
            with self.assertRaises(ValueError, msg=f"Payload #{idx} must be rejected"):
                _parse_safe_xml(payload)

        # Valid UTF-8 XML succeeds
        root = _parse_safe_xml(b'<?xml version="1.0" encoding="utf-8"?><r><item>ok</item></r>')
        self.assertEqual(root.tag, "r")

    def test_11_webdav_href_ssrf_redirects_dns_rebinding_and_ports(self) -> None:
        base_url = "https://dav.example.org/backups/"
        self.assertEqual(
            _extract_webdav_filename("https://dav.example.org/backups/relay-box-backup-20261228T000000Z.enc.json", base_url),
            "relay-box-backup-20261228T000000Z.enc.json",
        )
        self.assertEqual(
            _extract_webdav_filename("/backups/a.enc.json", base_url),
            "a.enc.json",
        )
        # Rejected <D:href> values
        for bad_href in (
            "https://evil.example.org/backups/a.enc.json",
            "//169.254.169.254/latest/meta-data/a.enc.json",
            "/backups/../other/a.enc.json",
            "/other/a.enc.json",
            "/backups/sub/a.enc.json",
            "/backups/a%2f..%2fb.enc.json",
            "https://user:pass@dav.example.org/backups/a.enc.json",
        ):
            self.assertIsNone(_extract_webdav_filename(bad_href, base_url), f"Must reject href={bad_href!r}")

        # Filename traversal rejected
        for bad_name in ("../a.enc.json", "a/b.enc.json", "a.json", "bad name.enc.json", "a\n.enc.json"):
            with self.assertRaises(ValueError):
                validate_remote_backup_filename(bad_name)

        # Unencrypted public http:// rejected even with ALLOW_PRIVATE_BACKUP=true
        with self.assertRaises(ValueError):
            _validate_backup_url("http://93.184.216.34/backups/", allow_private=True)

        # clash_api_port and ADMIN_PORT blocked
        with tempfile.TemporaryDirectory() as tmp:
            dd = Path(tmp)
            s = _make_sample_settings()
            s["clash_api_port"] = 20891
            (dd / "settings.json").write_text(json.dumps(s), encoding="utf-8")
            with mock.patch.dict(os.environ, {"ADMIN_PORT": "20890"}, clear=False):
                with self.assertRaises(ValueError):
                    _validate_backup_url("https://example.org:20890/dav/", data_dir=dd)
                with self.assertRaises(ValueError):
                    _validate_backup_url("https://example.org:20891/dav/", data_dir=dd)

        # Mixed DNS (public + metadata/private) rejected
        with (
            mock.patch(
                "app.backup_sync.socket.getaddrinfo",
                return_value=[
                    (0, 0, 0, "", ("93.184.216.34", 443)),
                    (0, 0, 0, "", ("169.254.169.254", 443)),
                ],
            ),
            self.assertRaises(ValueError),
        ):
            _pinned_http_request("GET", "https://rebind.example.org/backups/", allow_private=False)

        # 302 redirect blocked against loopback mock server (Basic Auth never leaks)
        class _RedirectHandler(BaseHTTPRequestHandler):
            def do_PROPFIND(self) -> None:
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/steal")
                self.end_headers()

            def log_message(self, *_args) -> None:
                pass

        srv = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with self.assertRaisesRegex(RuntimeError, "Redirects are blocked"):
                _pinned_http_request(
                    "PROPFIND",
                    f"http://127.0.0.1:{port}/dav/",
                    headers={"Authorization": "Basic dXNlcjpwYXNz"},
                    allow_private=True,
                    _allow_loopback_for_test=True,
                )
        finally:
            srv.shutdown()
            srv.server_close()

    def test_12_s3_sigv4_get_canonicalization_and_injection_guards(self) -> None:
        url = _build_s3_url(
            "https://s3.example.org:443/minio/v1",
            "my-bucket",
            "",
            query_params={
                "prefix": "relay box/a/",
                "list-type": "2",
                "delimiter": "/",
                "max-keys": "100",
            },
        )
        # Default :443 stripped, base path preserved, sorted RFC 3986 query string
        self.assertTrue(url.startswith("https://s3.example.org/minio/v1/my-bucket?"))
        self.assertIn("delimiter=%2F&list-type=2&max-keys=100&prefix=relay%20box%2Fa%2F", url)

        fixed_dt = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
        signed_url, hdrs = _sigv4_sign_request(
            "GET",
            url,
            region="us-west-2",
            access_key="AKIAEXAMPLE",
            secret_key="SECRETEXAMPLE",
            body=b"ignored-for-get",
            now_dt=fixed_dt,
        )
        self.assertEqual(signed_url, url)
        empty_sha = hashlib.sha256(b"").hexdigest()
        self.assertEqual(hdrs["x-amz-content-sha256"], empty_sha)
        self.assertEqual(hdrs["x-amz-date"], "20261228T120000Z")
        self.assertIn("Credential=AKIAEXAMPLE/20261228/us-west-2/s3/aws4_request", hdrs["Authorization"])

        # Bucket/region/prefix injection guards
        for bad_b in ("BadBucket", "ab", "a..b", "foo/bar", "abc\r\n"):
            with self.assertRaises(ValueError):
                _validate_s3_bucket(bad_b)
        for bad_r in ("US-EAST-1", "us_east_1", "us..1", "us-east-1\n"):
            with self.assertRaises(ValueError):
                _validate_s3_region(bad_r)
        for bad_p in ("/abs/", "a/../b", "a//b", "pref\r\n"):
            with self.assertRaises(ValueError):
                _validate_s3_prefix(bad_p)

    def test_13_remote_restore_shared_gates_and_telegram_unsupported(self) -> None:
        if not SING_BOX_BIN.exists():
            self.skipTest(f"sing-box binary not found at {SING_BOX_BIN}")
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            # 1) Telegram returns supported: false
            save_backup_sync_config(
                data_dir,
                {
                    "enabled": False,
                    "target": "telegram",
                    "passphrase": "SavedPassphrase123!",
                    "telegram": {"bot_token": "123456:AAAAAAAAAAAAAAAAAAAA", "chat_id": "999"},
                },
            )
            self.assertEqual(
                list_remote_backups(data_dir),
                {"ok": True, "supported": False, "target": "telegram", "items": []},
            )

            # 2) Build encrypted & plaintext backup payloads
            up_file = data_dir / "up.txt"
            up_file.write_text(REALITY_SAMPLE_UP, encoding="utf-8")
            settings = _make_sample_settings("restored.example.org")
            for r in settings["regions"]:
                r["sub_url"] = f"file://{up_file}"
            snap = {
                "schema_version": 1,
                "exported_at": "2026-12-28T00:00:00Z",
                "settings": settings,
                "auth": None,
                "public_inbound": None,
                "tls_prefs": {"auto_renew": True},
            }
            pw = "ExplicitRestorePw99!"
            enc_bytes = encrypt_backup_bytes(json.dumps(snap).encode("utf-8"), pw)
            plain_bytes = json.dumps(snap).encode("utf-8")

            # TUN-enabled snapshot for gate test
            tun_settings = validate_settings_dict(
                {**settings, "tun_enabled": True, "dns_mode": "custom", "dns_remote": "https://1.1.1.1/dns-query"}
            )
            tun_bytes = encrypt_backup_bytes(json.dumps({**snap, "settings": tun_settings}).encode("utf-8"), pw)

            server, port, _ = _start_admin_server(data_dir)
            try:
                cookie, csrf = _login_local(port)
                hdrs = {"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"}

                # GET /api/backup/sync/remote for Telegram
                st_tg, raw_tg, _ = _http_req(port, "GET", "/api/backup/sync/remote", headers={"Cookie": cookie})
                self.assertEqual(st_tg, 200)
                self.assertFalse(json.loads(raw_tg.decode("utf-8"))["supported"])

                # Explicit passphrase required (must NOT reuse saved passphrase)
                with mock.patch("app.routes.backup.download_remote_backup", return_value=enc_bytes):
                    st_np, _, _ = _http_req(
                        port,
                        "POST",
                        "/api/backup/sync/restore",
                        body=json.dumps({"filename": "b1.enc.json", "dry_run": True}),
                        headers=hdrs,
                    )
                    self.assertEqual(st_np, 400)

                    # Wrong passphrase -> 400
                    st_wp, _, _ = _http_req(
                        port,
                        "POST",
                        "/api/backup/sync/restore",
                        body=json.dumps({"filename": "b1.enc.json", "passphrase": "WrongPassword!", "dry_run": True}),
                        headers=hdrs,
                    )
                    self.assertEqual(st_wp, 400)

                    # dry_run: true -> 200, zero disk writes
                    st_dry, raw_dry, _ = _http_req(
                        port,
                        "POST",
                        "/api/backup/sync/restore",
                        body=json.dumps({"filename": "b1.enc.json", "passphrase": pw, "dry_run": True}),
                        headers=hdrs,
                    )
                    self.assertEqual(st_dry, 200, (st_dry, raw_dry))
                    self.assertTrue(json.loads(raw_dry.decode("utf-8"))["dry_run"])
                    self.assertFalse((data_dir / "settings.json").exists())

                # Plaintext envelope rejected
                with mock.patch("app.routes.backup.download_remote_backup", return_value=plain_bytes):
                    st_plain, _, _ = _http_req(
                        port,
                        "POST",
                        "/api/backup/sync/restore",
                        body=json.dumps({"filename": "b1.enc.json", "passphrase": pw, "dry_run": True}),
                        headers=hdrs,
                    )
                    self.assertEqual(st_plain, 400)

                # Oversized > 10 MiB rejected
                with mock.patch(
                    "app.routes.backup.download_remote_backup",
                    return_value=b"x" * (MAX_BACKUP_ENVELOPE_BYTES + 1),
                ):
                    st_big, _, _ = _http_req(
                        port,
                        "POST",
                        "/api/backup/sync/restore",
                        body=json.dumps({"filename": "b1.enc.json", "passphrase": pw, "dry_run": True}),
                        headers=hdrs,
                    )
                    self.assertEqual(st_big, 400)

                # TUN gate blocks ADMIN_HOST=0.0.0.0
                with (
                    mock.patch("app.routes.backup.download_remote_backup", return_value=tun_bytes),
                    mock.patch.dict(os.environ, {"ADMIN_HOST": "0.0.0.0", "ALLOW_PUBLIC_ADMIN_IN_TUN_MODE": "false"}, clear=False),
                ):
                    st_tun, _, _ = _http_req(
                        port,
                        "POST",
                        "/api/backup/sync/restore",
                        body=json.dumps({"filename": "b1.enc.json", "passphrase": pw, "dry_run": False}),
                        headers=hdrs,
                    )
                    self.assertEqual(st_tun, 400)

                # Atomic rollback when sync fails during full restore
                orig_settings = {**settings, "domain": "orig.example.org"}
                (data_dir / "settings.json").write_text(json.dumps(orig_settings), encoding="utf-8")
                with (
                    mock.patch("app.routes.backup.download_remote_backup", return_value=enc_bytes),
                    mock.patch("app.routes.backup.sync_once", side_effect=RuntimeError("boom")),
                ):
                    st_rb, _, _ = _http_req(
                        port,
                        "POST",
                        "/api/backup/sync/restore",
                        body=json.dumps({"filename": "b1.enc.json", "passphrase": pw, "dry_run": False}),
                        headers=hdrs,
                    )
                    self.assertEqual(st_rb, 400)
                self.assertEqual(
                    json.loads((data_dir / "settings.json").read_text(encoding="utf-8"))["domain"],
                    "orig.example.org",
                )

                # Successful full restore writes audit event
                with mock.patch("app.routes.backup.download_remote_backup", return_value=enc_bytes):
                    st_ok, raw_ok, _ = _http_req(
                        port,
                        "POST",
                        "/api/backup/sync/restore",
                        body=json.dumps({"filename": "b1.enc.json", "passphrase": pw, "dry_run": False}),
                        headers=hdrs,
                    )
                self.assertEqual(st_ok, 200, (st_ok, raw_ok))
                events = list_audit_events(data_dir)
                self.assertTrue(any(e["action"] == "remote_backup" for e in events), events)

                # push_encrypted_backup blocks clash_api_port from data_dir/settings.json
                with mock.patch.dict(os.environ, {"ALLOW_PRIVATE_BACKUP": "true"}, clear=False):
                    save_backup_sync_config(
                        data_dir,
                        {
                            "enabled": True,
                            "target": "webdav",
                            "passphrase": pw,
                            "webdav": {"url": "https://10.0.0.5:19099/dav", "username": "u", "password": "p"},
                        },
                    )
                    push_settings = _make_sample_settings()
                    push_settings["clash_api_port"] = 19099
                    (data_dir / "settings.json").write_text(json.dumps(push_settings), encoding="utf-8")
                    with self.assertRaisesRegex(RuntimeError, "Blocked backup target port: 19099"):
                        push_encrypted_backup(data_dir, {"settings": push_settings})
            finally:
                server.shutdown()
                server.server_close()

        # Quick loopback test of download_remote_backup helper (WebDAV GET)
        with tempfile.TemporaryDirectory() as tmp:
            dd = Path(tmp)
            save_backup_sync_config(
                dd,
                {
                    "enabled": False,
                    "target": "webdav",
                    "passphrase": "Passphrase123!",
                    "webdav": {"url": "https://93.184.216.34/backups/", "username": "", "password": ""},
                },
            )
            fake_resp = b'{"v":1,"alg":"aes-256-cbc+hmac-sha256","ct":""}'
            with mock.patch("app.backup_sync._pinned_http_request", return_value=(200, {}, fake_resp)) as req_mock:
                got = download_remote_backup(dd, "backup-1.enc.json")
            self.assertEqual(got, fake_resp)
            self.assertEqual(req_mock.call_args.args[1], "https://93.184.216.34/backups/backup-1.enc.json")

    def test_14_unified_audit_actor_sso_and_xff(self) -> None:
        if not SING_BOX_BIN.exists():
            self.skipTest(f"sing-box binary not found at {SING_BOX_BIN}")
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            up_file = data_dir / "up.txt"
            up_file.write_text(REALITY_SAMPLE_UP, encoding="utf-8")
            settings = _make_sample_settings("audit.example.org")
            for r in settings["regions"]:
                r["sub_url"] = f"file://{up_file}"

            sso_env = {
                "ADMIN_TRUSTED_PROXIES": "127.0.0.1/32",
                "ADMIN_SSO_USER_HEADER": "Remote-User",
                "ADMIN_SSO_ALLOWED_USERS": "alice",
                "ADMIN_SSO_TRUST_PROTO": "true",
            }
            server, port, _ = _start_admin_server(data_dir, sso_env=sso_env)
            try:
                st_me, raw_me, h_me = _http_req(
                    port,
                    "GET",
                    "/api/me",
                    headers={"Remote-User": "alice", "X-Forwarded-For": "203.0.113.42"},
                )
                self.assertEqual(st_me, 200)
                cookie = h_me["set-cookie"].split(";", 1)[0]
                csrf = json.loads(raw_me.decode("utf-8"))["csrf_token"]
                hdrs = {
                    "Cookie": cookie,
                    "X-CSRF-Token": csrf,
                    "Remote-User": "alice",
                    "X-Forwarded-For": "203.0.113.42",
                    "Content-Type": "application/json",
                }
                snap = build_backup_snapshot(data_dir)
                snap["settings"] = settings
                st_r, raw_r, _ = _http_req(
                    port,
                    "POST",
                    "/api/backup/restore",
                    body=json.dumps({"backup": snap}),
                    headers=hdrs,
                )
                self.assertEqual(st_r, 200, (st_r, raw_r))
                events = list_audit_events(data_dir)
                restore_ev = next(e for e in events if e["action"] == "backup_restore")
                self.assertEqual(restore_ev["actor"], "sso:alice@203.0.113.42")

                # Settings PUT records sso:<user>@<xff_ip> in config_history
                settings2 = {**settings, "domain": "audit2.example.org"}
                st_p, raw_p, _ = _http_req(
                    port,
                    "PUT",
                    "/api/settings",
                    body=json.dumps({"settings": settings2}),
                    headers=hdrs,
                )
                self.assertEqual(st_p, 200, (st_p, raw_p))
                hist = list_settings_history(data_dir)
                put_snap = next(h for h in hist if h["source"] == "put_settings")
                self.assertEqual(put_snap["actor_ip"], "sso:alice@203.0.113.42")

                # PUT /api/regions/us/nodes also records sso:<user>@<xff_ip> in audit_log
                st_rn, raw_rn, _ = _http_req(
                    port,
                    "PUT",
                    "/api/regions/us/nodes",
                    body=json.dumps({"pinned_nodes": [], "blocked_nodes": []}),
                    headers=hdrs,
                )
                self.assertEqual(st_rn, 200, (st_rn, raw_rn))
                events2 = list_audit_events(data_dir)
                rn_ev = next(e for e in events2 if e["action"] == "region_nodes_update")
                self.assertEqual(rn_ev["actor"], "sso:alice@203.0.113.42")
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
