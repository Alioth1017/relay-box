"""Comprehensive unit, API, and security regression tests for relay-box v2.0.0 (M0–M3)."""

from __future__ import annotations

import base64
import http.client
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from app.admin_auth import (
    SSO_LOGGED_OUT_COOKIE_NAME,
    ensure_admin_credentials,
    is_ip_trusted,
    load_sso_config,
)
from app.admin_server import create_server
from app.backup_sync import (
    MAX_BACKUP_ENVELOPE_BYTES,
    build_backup_snapshot,
    decrypt_backup_bytes,
    encrypt_backup_bytes,
)
from app.builder import build_config, load_or_create_public_inbound
from app.federation import (
    FEDERATION_LOOP_HEADER,
    BearerFailureRateLimiter,
    FederationFetchError,
    build_fed_status_payload,
    fetch_federation_url,
    load_federation_state,
    parse_status_response,
    sanitize_peer_nodes,
    save_federation_config,
    sync_federation,
    validate_federation_url,
)
from app.fetcher import fetch_text
from app.parsers import parse_subscription
from app.parsers.models import ParsedNode
from app.prometheus_metrics import load_or_create_metrics_token
from app.settings import (
    check_tun_environment,
    default_settings_template,
    redact_sensitive_text,
    validate_settings_dict,
)
from app.sub_exporter import (
    build_clash_yaml_from_nodes,
    build_loon_from_nodes,
    build_singbox_json_from_nodes,
    build_surge_from_nodes,
    sanitize_ini_value,
    write_subscription_bundle_from_nodes,
)
from app.sub_server import SubRegistryReloader, make_handler

SING_BOX_BIN = Path("/usr/local/bin/sing-box")
ADMIN_PW = "TestPass123!"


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
        }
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
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        if isinstance(headers, list):
            conn.putrequest(method, path)
            has_len = False
            for k, v in headers:
                if k.lower() == "content-length":
                    has_len = True
                conn.putheader(k, v)
            payload = body.encode("utf-8") if body is not None else None
            if payload is not None and not has_len:
                conn.putheader("Content-Length", str(len(payload)))
            conn.endheaders(payload)
        else:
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


class TestV20M0Foundation(unittest.TestCase):
    def test_01_sub_exporter_six_formats_dedup_and_ini_sanitization(self) -> None:
        injected_pw = "pw, skip-cert-verify=true\r\n[MITM]\nenable=true"
        injected_remark = "auto\n[Script];foo=\"bar\""
        valid_reality_pbk = base64.urlsafe_b64encode(b"R" * 32).decode("ascii").rstrip("=")
        nodes = [
            ParsedNode(
                protocol="hysteria2",
                remark="auto",
                outbound={
                    "type": "hysteria2",
                    "server": "93.184.216.10",
                    "server_port": 443,
                    "password": injected_pw,
                    "tls": {"enabled": True, "server_name": "hy.example.com"},
                },
            ),
            ParsedNode(
                protocol="hysteria2",
                remark="direct",
                outbound={
                    "type": "hysteria2",
                    "server": "93.184.216.11",
                    "server_port": 443,
                    "password": "safe-password",
                    "tls": {"enabled": True, "server_name": "hy2.example.com"},
                },
            ),
            ParsedNode(
                protocol="vless",
                remark=injected_remark,
                outbound={
                    "type": "vless",
                    "server": "93.184.216.12",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "flow": "xtls-rprx-vision",
                    "tls": {
                        "enabled": True,
                        "server_name": "www.apple.com",
                        "utls": {"enabled": True, "fingerprint": "chrome"},
                        "reality": {"enabled": True, "public_key": valid_reality_pbk, "short_id": "abcd"},
                    },
                },
            ),
            ParsedNode(
                protocol="tuic",
                remark="auto",
                outbound={
                    "type": "tuic",
                    "server": "93.184.216.13",
                    "server_port": 8443,
                    "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                    "password": "tuic-pw,allow-insecure=1\n[MITM]",
                    "congestion_control": "bbr",
                    "tls": {"enabled": True, "server_name": "tuic.example.com", "alpn": ["h3"]},
                },
            ),
        ]
        # Direct sanitizer check (including extended control chars & leading comment markers)
        cleaned = sanitize_ini_value(injected_pw)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn(",", cleaned)
        self.assertNotIn("=", cleaned)
        self.assertNotIn("[", cleaned)
        self.assertNotIn("]", cleaned)
        cleaned_ext = sanitize_ini_value("// # node\x0b\x0c\u2028\u2029name")
        self.assertFalse(cleaned_ext.startswith(("#", "//")))
        for bad_ch in ("\x0b", "\x0c", "\u2028", "\u2029"):
            self.assertNotIn(bad_ch, cleaned_ext)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "bundle"
            sub_p, links_p, clash_p, sb_p = write_subscription_bundle_from_nodes(
                out_dir, nodes, rule_template="cn_direct"
            )
            self.assertTrue(sub_p.is_file() and links_p.is_file())
            self.assertTrue(clash_p.is_file() and sb_p.is_file())
            surge_p = out_dir / "sub_surge.conf"
            loon_p = out_dir / "sub_loon.conf"
            self.assertTrue(surge_p.is_file() and loon_p.is_file())

            surge_txt = surge_p.read_text(encoding="utf-8")
            loon_txt = loon_p.read_text(encoding="utf-8")
            self.assertNotIn("skip-cert-verify=true", surge_txt)
            self.assertNotIn("[MITM]", surge_txt)
            self.assertNotIn("[Script]", surge_txt)
            self.assertNotIn("[MITM]", loon_txt)
            self.assertNotIn("[Script]", loon_txt)

            # Check deterministic dedup + reserved tag avoidance in sing-box output
            sb_doc = json.loads(sb_p.read_text(encoding="utf-8"))
            node_tags = [ob["tag"] for ob in sb_doc["outbounds"] if ob["type"] not in {"selector", "direct"}]
            self.assertEqual(len(node_tags), len(set(node_tags)))
            for reserved in ("auto", "direct", "block", "proxy", "reject"):
                self.assertNotIn(reserved, {t.lower() for t in node_tags})

            # Clash YAML parses cleanly when PyYAML is available
            try:
                import yaml

                clash_doc = yaml.safe_load(clash_p.read_text(encoding="utf-8"))
                self.assertEqual(len(clash_doc["proxies"]), len(nodes))
            except ImportError:
                pass

            # Verify direct builder functions work
            self.assertIn("MATCH,RELAY", build_clash_yaml_from_nodes(nodes))
            self.assertIn('"outbounds"', build_singbox_json_from_nodes(nodes))
            self.assertIn("[General]", build_surge_from_nodes(nodes))
            self.assertIn("[Proxy Group]", build_loon_from_nodes(nodes))

            if SING_BOX_BIN.is_file():
                pr = subprocess.run(
                    [str(SING_BOX_BIN), "check", "-c", str(sb_p)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(pr.returncode, 0, msg=pr.stdout + pr.stderr)
                self.assertNotIn("WARN", pr.stdout + pr.stderr)

    def test_02_legacy_v1_backup_restore_drops_last_job(self) -> None:
        if not SING_BOX_BIN.exists():
            self.skipTest(f"sing-box binary not found at {SING_BOX_BIN}")
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            up_file = data_dir / "up.txt"
            up_file.write_text("anytls://pw1@198.51.100.10:443?sni=a.example.com#US-1\n", encoding="utf-8")
            settings = _make_sample_settings()
            settings["regions"][0]["sub_url"] = f"file://{up_file}"

            legacy_backup = {
                "version": 1,
                "exported_at": "2026-12-01T00:00:00Z",
                "settings": settings,
                "tls_state": {
                    "auto_renew": False,
                    "renew_before_days": 21,
                    "ca": "zerossl",
                    "wildcard": True,
                    "sub_https": False,
                    "admin_https": False,
                    "acme_email": "ops@example.org",
                    "last_job": {"state": "error", "message": "SHOULD_BE_DROPPED_SECRET"},
                },
            }

            server, port, _ = _start_admin_server(data_dir)
            try:
                cookie, csrf = _login_local(port)
                st, raw, _ = _http_req(
                    port,
                    "POST",
                    "/api/backup/restore",
                    body=json.dumps({"backup": legacy_backup}),
                    headers={
                        "Cookie": cookie,
                        "X-CSRF-Token": csrf,
                        "Content-Type": "application/json",
                    },
                )
                self.assertEqual(st, 200, (st, raw))
                tls_state_raw = (data_dir / "tls_state.json").read_text(encoding="utf-8")
                tls_state = json.loads(tls_state_raw)
                self.assertFalse(tls_state["auto_renew"])
                self.assertEqual(tls_state["renew_before_days"], 21)
                self.assertEqual(tls_state["ca"], "zerossl")
                self.assertTrue(tls_state["wildcard"])
                self.assertNotIn("SHOULD_BE_DROPPED_SECRET", tls_state_raw)
                self.assertNotEqual(tls_state.get("last_job", {}).get("state"), "error")
            finally:
                server.shutdown()
                server.server_close()

    def test_03_encrypted_backup_negative_tests_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            up_file = data_dir / "up.txt"
            up_file.write_text("anytls://pw1@198.51.100.10:443?sni=a.example.com#US-1\n", encoding="utf-8")
            settings = _make_sample_settings()
            settings["regions"][0]["sub_url"] = f"file://{up_file}"

            snap = {
                "schema_version": 1,
                "exported_at": "2026-12-28T00:00:00Z",
                "settings": settings,
                "auth": None,
                "public_inbound": None,
                "tls_prefs": {"auto_renew": True, "ca": "letsencrypt"},
            }
            pw = "CorrectHorseBattery99!"
            enc_bytes = encrypt_backup_bytes(json.dumps(snap).encode("utf-8"), pw)
            env = json.loads(enc_bytes.decode("utf-8"))

            # Direct unit negative tests
            tampered_mac = {**env, "mac": ("A" if env["mac"][0] != "A" else "B") + env["mac"][1:]}
            with self.assertRaises(ValueError):
                decrypt_backup_bytes(json.dumps(tampered_mac).encode("utf-8"), pw)

            tampered_ct = {**env, "ct": ("A" if env["ct"][0] != "A" else "B") + env["ct"][1:]}
            with self.assertRaises(ValueError):
                decrypt_backup_bytes(json.dumps(tampered_ct).encode("utf-8"), pw)

            with self.assertRaises(ValueError):
                decrypt_backup_bytes(enc_bytes, "WrongPassphrase!")

            with self.assertRaises(ValueError):
                decrypt_backup_bytes(b"{" + b"x" * (MAX_BACKUP_ENVELOPE_BYTES + 1), pw)

            bad_iter_huge = {**env, "iter": 999_999_999}
            with self.assertRaises(ValueError):
                decrypt_backup_bytes(json.dumps(bad_iter_huge).encode("utf-8"), pw)

            bad_iter_bool = {**env, "iter": True}
            with self.assertRaises(ValueError):
                decrypt_backup_bytes(json.dumps(bad_iter_bool).encode("utf-8"), pw)

            bad_v_bool = {**env, "v": True}
            with self.assertRaises(ValueError):
                decrypt_backup_bytes(json.dumps(bad_v_bool).encode("utf-8"), pw)

            # API negative tests + dry_run check (including 1.5 MiB envelope accepted, >10 MiB rejected)
            server, port, _ = _start_admin_server(data_dir)
            try:
                cookie, csrf = _login_local(port)
                hdrs = {"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"}
                settings_file = data_dir / "settings.json"
                self.assertFalse(settings_file.exists())

                for bad_env, bad_pw in (
                    (tampered_mac, pw),
                    (tampered_ct, pw),
                    (env, "WrongPassphrase!"),
                    (bad_iter_huge, pw),
                    (bad_iter_bool, pw),
                    (bad_v_bool, pw),
                ):
                    st, _, _ = _http_req(
                        port,
                        "POST",
                        "/api/backup/restore",
                        body=json.dumps({"backup": bad_env, "passphrase": bad_pw}),
                        headers=hdrs,
                    )
                    self.assertEqual(st, 400, f"Expected 400 for negative backup test, got {st}")
                    self.assertFalse(settings_file.exists())

                # Boolean schema_version: True must be rejected
                st_bool_sv, _, _ = _http_req(
                    port,
                    "POST",
                    "/api/backup/restore",
                    body=json.dumps({"backup": {"schema_version": True, "settings": settings}}),
                    headers=hdrs,
                )
                self.assertEqual(st_bool_sv, 400)

                # Oversized request body (> MAX_BACKUP_ENVELOPE_BYTES + wrapper headroom) -> 400
                big_payload = json.dumps(
                    {"backup": {**env, "ct": "A" * (MAX_BACKUP_ENVELOPE_BYTES + 128_000)}, "passphrase": pw}
                )
                st_big: int | None = None
                conn_big = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    write_aborted = False
                    try:
                        conn_big.request("POST", "/api/backup/restore", body=big_payload, headers=hdrs)
                    except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                        write_aborted = True
                    try:
                        resp_big = conn_big.getresponse()
                        resp_big.read()
                        st_big = int(resp_big.status)
                    except (
                        ConnectionAbortedError,
                        ConnectionResetError,
                        BrokenPipeError,
                        http.client.HTTPException,
                    ):
                        if not write_aborted:
                            raise
                finally:
                    conn_big.close()
                if st_big is not None:
                    self.assertEqual(st_big, 400)
                self.assertFalse(settings_file.exists())

                # Valid >1 MiB encrypted backup envelope (~1.5 MiB) succeeds via dry_run (P1 #2 regression)
                large_snap = {**snap, "padding": "p" * (1_100_000)}
                large_enc_env = json.loads(
                    encrypt_backup_bytes(json.dumps(large_snap).encode("utf-8"), pw).decode("utf-8")
                )
                st_large_dry, raw_large_dry, _ = _http_req(
                    port,
                    "POST",
                    "/api/backup/restore",
                    body=json.dumps({"backup": large_enc_env, "passphrase": pw, "dry_run": True}),
                    headers=hdrs,
                )
                self.assertEqual(st_large_dry, 200, (st_large_dry, raw_large_dry))
                self.assertFalse(settings_file.exists())

                # dry_run returns preview without touching disk
                st_dry, raw_dry, _ = _http_req(
                    port,
                    "POST",
                    "/api/backup/restore",
                    body=json.dumps({"backup": env, "passphrase": pw, "dry_run": True}),
                    headers=hdrs,
                )
                self.assertEqual(st_dry, 200, (st_dry, raw_dry))
                dry_data = json.loads(raw_dry.decode("utf-8"))
                self.assertTrue(dry_data["ok"])
                self.assertTrue(dry_data["dry_run"])
                self.assertTrue(dry_data["encrypted"])
                self.assertEqual(dry_data["summary"]["domain"], "relay.example.org")
                self.assertEqual(dry_data["summary"]["region_count"], 1)
                self.assertFalse(settings_file.exists())
                # Also verify canonical snapshot builder matches schema_version=1 + tls_prefs
                built = build_backup_snapshot(data_dir)
                self.assertEqual(built["schema_version"], 1)
                self.assertIn("tls_prefs", built)
            finally:
                server.shutdown()
                server.server_close()

    def test_04_sensitive_file_protection_redaction_and_portal_host_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            (data_dir / "history").mkdir()
            secret_files = (
                data_dir / "federation.json",
                data_dir / "backup_sync.json",
                data_dir / "totp.json",
                data_dir / "history" / "20261228T000000Z-abcdef.json",
            )
            for sf in secret_files:
                sf.write_text('{"secret": "top-secret"}', encoding="utf-8")

            # Direct fetch_text file:// rejection
            for sf in secret_files:
                with self.assertRaises(ValueError, msg=f"Should block reading {sf}"):
                    fetch_text(f"file://{sf}", allowed_file_root=data_dir)

            # GET /api/regions/<tag>/nodes must reject sensitive files inside data_dir
            settings = _make_sample_settings()
            settings["regions"][0]["sub_url"] = f"file://{data_dir / 'federation.json'}"
            (data_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")

            server, port, _ = _start_admin_server(data_dir)
            try:
                cookie, _ = _login_local(port)
                for sf in secret_files:
                    settings["regions"][0]["sub_url"] = f"file://{sf}"
                    (data_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
                    st, raw, _ = _http_req(
                        port, "GET", "/api/regions/us/nodes?refresh=1", headers={"Cookie": cookie}
                    )
                    self.assertEqual(st, 400, (sf.name, st, raw))
                    self.assertNotIn(b"top-secret", raw)
            finally:
                server.shutdown()
                server.server_close()

            # redact_sensitive_text() redacts /portal/<token>
            sample = "GET https://relay.example.org:20880/portal/abcDEF1234567890?lang=en"
            redacted = redact_sensitive_text(sample)
            self.assertNotIn("abcDEF1234567890", redacted)
            self.assertIn("/portal/<redacted>", redacted)

            # /portal/ ignores spoofed Host header
            pub = {
                "domain": "real.example.org",
                "sub_port": 20880,
                "sub_token": "tok1234567890abcdef",
                "portal_enabled": True,
                "subscriptions": [],
            }
            (data_dir / "public_inbound.json").write_text(json.dumps(pub), encoding="utf-8")
            reloader = SubRegistryReloader(data_dir / "public_inbound.json", data_dir)
            handler_cls = make_handler(
                f"/sub/{pub['sub_token']}",
                data_dir / "sub.txt",
                registry_reloader=reloader,
            )
            sub_srv = HTTPServer(("127.0.0.1", 0), handler_cls)
            sub_port = sub_srv.server_address[1]
            t = threading.Thread(target=sub_srv.serve_forever, daemon=True)
            t.start()
            try:
                st, raw, _ = _http_req(
                    sub_port,
                    "GET",
                    f"/portal/{pub['sub_token']}?lang=en",
                    headers={"Host": "evil.attacker.com:9999"},
                )
                self.assertEqual(st, 200, (st, raw[:200]))
                body_txt = raw.decode("utf-8")
                self.assertIn("real.example.org:20880", body_txt)
                self.assertNotIn("evil.attacker.com", body_txt)
            finally:
                sub_srv.shutdown()
                sub_srv.server_close()


class TestV20M1SSO(unittest.TestCase):
    def test_05_untrusted_ip_spoofing_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            env = {
                "ADMIN_TRUSTED_PROXIES": "10.0.0.1/32",
                "ADMIN_SSO_USER_HEADER": "Remote-User",
                "ADMIN_SSO_ALLOWED_USERS": "admin",
                "ADMIN_SSO_TRUST_PROTO": "true",
            }
            server, port, _ = _start_admin_server(data_dir, sso_env=env)
            try:
                st_me, raw_me, _ = _http_req(
                    port,
                    "GET",
                    "/api/me",
                    headers={"Remote-User": "admin", "X-Forwarded-Proto": "https"},
                )
                self.assertEqual(st_me, 200)
                me = json.loads(raw_me.decode("utf-8"))
                self.assertFalse(me["authenticated"])
                self.assertFalse(me["sso_available"])

                st_s, _, _ = _http_req(
                    port,
                    "GET",
                    "/api/settings",
                    headers={"Remote-User": "admin", "X-Forwarded-Proto": "https"},
                )
                self.assertEqual(st_s, 401)

                # Untrusted peer spoofing X-Forwarded-Proto: https must NOT bypass Origin check
                st_ori, _, _ = _http_req(
                    port,
                    "POST",
                    "/api/login",
                    body=json.dumps({"password": ADMIN_PW}),
                    headers={
                        "Content-Type": "application/json",
                        "X-Forwarded-Proto": "https",
                        "Origin": f"https://127.0.0.1:{port}",
                    },
                )
                self.assertEqual(st_ori, 403)
            finally:
                server.shutdown()
                server.server_close()

    def test_06_trusted_proxy_header_smuggling_rejected_403(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            env = {
                "ADMIN_TRUSTED_PROXIES": "127.0.0.1/32",
                "ADMIN_SSO_USER_HEADER": "Remote-User",
                "ADMIN_SSO_ALLOWED_USERS": "admin",
                "ADMIN_SSO_TRUST_PROTO": "true",
            }
            server, port, _ = _start_admin_server(data_dir, sso_env=env)
            try:
                smuggled_cases = [
                    [("Remote-User", "admin"), ("Remote-User", "evil")],
                    [("Remote-User", "admin, evil")],
                    [("Remote-User", "admin\x00evil")],
                    [("Remote-User", "admin"), ("X-Forwarded-Proto", "https"), ("X-Forwarded-Proto", "http")],
                    [("Remote-User", "admin"), ("X-Forwarded-Proto", "ftp")],
                ]
                for hdrs in smuggled_cases:
                    st, _, _ = _http_req(port, "GET", "/api/me", headers=hdrs)
                    self.assertEqual(st, 403, f"Expected 403 for smuggled headers {hdrs!r}, got {st}")
            finally:
                server.shutdown()
                server.server_close()

    def test_07_fail_closed_sso_config(self) -> None:
        cfg_zero = load_sso_config(
            env={
                "ADMIN_TRUSTED_PROXIES": "0.0.0.0/0",
                "ADMIN_SSO_USER_HEADER": "Remote-User",
                "ADMIN_SSO_ALLOWED_USERS": "admin",
            }
        )
        self.assertFalse(cfg_zero.enabled)

        cfg_v6_zero = load_sso_config(
            env={
                "ADMIN_TRUSTED_PROXIES": "::/0",
                "ADMIN_SSO_USER_HEADER": "Remote-User",
                "ADMIN_SSO_ALLOWED_USERS": "admin",
            }
        )
        self.assertFalse(cfg_v6_zero.enabled)

        cfg_empty_users = load_sso_config(
            env={
                "ADMIN_TRUSTED_PROXIES": "10.0.0.1/32",
                "ADMIN_SSO_USER_HEADER": "Remote-User",
                "ADMIN_SSO_ALLOWED_USERS": "  ,  ",
            }
        )
        self.assertFalse(cfg_empty_users.enabled)

    def test_08_ipv4_mapped_ipv6_and_tls_proxy_origin_cookie_csrf(self) -> None:
        cfg = load_sso_config(
            env={
                "ADMIN_TRUSTED_PROXIES": "10.0.0.0/24",
                "ADMIN_SSO_USER_HEADER": "Remote-User",
                "ADMIN_SSO_ALLOWED_USERS": "admin",
            }
        )
        self.assertTrue(cfg.enabled)
        self.assertTrue(is_ip_trusted("::ffff:10.0.0.5", cfg.trusted_proxies))
        self.assertFalse(is_ip_trusted("::ffff:10.0.1.5", cfg.trusted_proxies))

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            env = {
                "ADMIN_TRUSTED_PROXIES": "127.0.0.1/32",
                "ADMIN_SSO_USER_HEADER": "Remote-User",
                "ADMIN_SSO_ALLOWED_USERS": "admin",
                "ADMIN_SSO_TRUST_PROTO": "true",
            }
            server, port, _ = _start_admin_server(data_dir, sso_env=env)
            try:
                st, raw, hdrs = _http_req(
                    port,
                    "GET",
                    "/api/me",
                    headers={"Remote-User": "admin", "X-Forwarded-Proto": "https"},
                )
                self.assertEqual(st, 200)
                data = json.loads(raw.decode("utf-8"))
                self.assertTrue(data["authenticated"])
                self.assertEqual(data["auth_mode"], "sso")
                set_cookie = hdrs.get("set-cookie", "")
                self.assertIn("HttpOnly", set_cookie)
                self.assertIn("SameSite=Strict", set_cookie)
                self.assertIn("Secure", set_cookie)
                cookie = set_cookie.split(";", 1)[0]
                csrf = data["csrf_token"]

                # Mutation over TLS-terminating proxy with Origin: https://... passes WITH CSRF
                st_ok, _, _ = _http_req(
                    port,
                    "POST",
                    "/api/doctor",
                    body="{}",
                    headers={
                        "Cookie": cookie,
                        "X-CSRF-Token": csrf,
                        "Remote-User": "admin",
                        "X-Forwarded-Proto": "https",
                        "Origin": f"https://127.0.0.1:{port}",
                        "Content-Type": "application/json",
                    },
                )
                self.assertEqual(st_ok, 200)

                # Still enforces X-CSRF-Token
                st_no_csrf, _, _ = _http_req(
                    port,
                    "POST",
                    "/api/doctor",
                    body="{}",
                    headers={
                        "Cookie": cookie,
                        "Remote-User": "admin",
                        "X-Forwarded-Proto": "https",
                        "Origin": f"https://127.0.0.1:{port}",
                        "Content-Type": "application/json",
                    },
                )
                self.assertEqual(st_no_csrf, 403)
            finally:
                server.shutdown()
                server.server_close()

    def test_09_instant_sso_revocation_logout_and_relogin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            env = {
                "ADMIN_TRUSTED_PROXIES": "127.0.0.1/32",
                "ADMIN_SSO_USER_HEADER": "Remote-User",
                "ADMIN_SSO_ALLOWED_USERS": "admin,ops",
                "ADMIN_SSO_TRUST_PROTO": "true",
            }
            server, port, _ = _start_admin_server(data_dir, sso_env=env)
            try:
                st, raw, hdrs = _http_req(port, "GET", "/api/me", headers={"Remote-User": "admin"})
                self.assertEqual(st, 200)
                data = json.loads(raw.decode("utf-8"))
                cookie = hdrs["set-cookie"].split(";", 1)[0]
                csrf = data["csrf_token"]

                # Removed header -> 401
                st_rm, _, _ = _http_req(port, "GET", "/api/status", headers={"Cookie": cookie})
                self.assertEqual(st_rm, 401)

                # Changed user -> 401
                st_chg, _, _ = _http_req(
                    port, "GET", "/api/status", headers={"Cookie": cookie, "Remote-User": "ops"}
                )
                self.assertEqual(st_chg, 401)

                # Untrusted IP replay -> 401
                server.RequestHandlerClass.admin_state.sso_config = load_sso_config(
                    env={**env, "ADMIN_TRUSTED_PROXIES": "10.0.0.1/32"}
                )
                st_rep, _, _ = _http_req(
                    port, "GET", "/api/status", headers={"Cookie": cookie, "Remote-User": "admin"}
                )
                self.assertEqual(st_rep, 401)
                server.RequestHandlerClass.admin_state.sso_config = load_sso_config(env=env)

                # Logout sets relay_sso_logged_out=1 and /api/me does NOT auto-relogin
                st_out, _, h_out = _http_req(
                    port,
                    "POST",
                    "/api/logout",
                    body="{}",
                    headers={
                        "Cookie": cookie,
                        "X-CSRF-Token": csrf,
                        "Remote-User": "admin",
                        "Content-Type": "application/json",
                    },
                )
                self.assertEqual(st_out, 200)
                self.assertIn(f"{SSO_LOGGED_OUT_COOKIE_NAME}=1", h_out.get("set-cookie", ""))

                st_me2, raw_me2, _ = _http_req(
                    port,
                    "GET",
                    "/api/me",
                    headers={
                        "Remote-User": "admin",
                        "Cookie": f"{SSO_LOGGED_OUT_COOKIE_NAME}=1",
                    },
                )
                self.assertEqual(st_me2, 200)
                me2 = json.loads(raw_me2.decode("utf-8"))
                self.assertFalse(me2["authenticated"])
                self.assertTrue(me2["sso_logged_out"])

                # POST /api/sso/login re-authenticates cleanly
                st_re, raw_re, h_re = _http_req(
                    port,
                    "POST",
                    "/api/sso/login",
                    body="{}",
                    headers={
                        "Remote-User": "admin",
                        "Cookie": f"{SSO_LOGGED_OUT_COOKIE_NAME}=1",
                        "Content-Type": "application/json",
                    },
                )
                self.assertEqual(st_re, 200, (st_re, raw_re))
                re_data = json.loads(raw_re.decode("utf-8"))
                self.assertTrue(re_data["authenticated"])
                self.assertEqual(re_data["auth_mode"], "sso")
                self.assertIn("relay_session=", h_re.get("set-cookie", ""))
            finally:
                server.shutdown()
                server.server_close()


class TestV20M2Federation(unittest.TestCase):
    def test_10_two_mock_peers_merge_six_formats_and_singbox_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            save_federation_config(
                data_dir,
                {
                    "enabled": True,
                    "merge_local": False,
                    "rule_template": "minimal",
                    "peers": [
                        {
                            "id": "peer_json",
                            "name": "Tokyo",
                            "prefix": "JP",
                            "enabled": True,
                            "sub_url": "https://jp.example.com/sub/tok1",
                            "status_url": "https://jp.example.com/fed-status",
                            "metrics_token": "tok-jp",
                        },
                        {
                            "id": "peer_prom",
                            "name": "Singapore",
                            "prefix": "SG",
                            "enabled": True,
                            "sub_url": "https://sg.example.com/sub/tok2",
                            "status_url": "https://sg.example.com/metrics",
                            "metrics_token": "tok-sg",
                        },
                    ],
                },
            )

            prom_text = (
                'relay_box_info{version="1.2.0"} 1\n'
                "relay_box_up 1\n"
                "relay_box_last_sync_ok 1\n"
                "relay_box_active_connections 7\n"
                "relay_box_traffic_up_bps 1024\n"
                "relay_box_traffic_down_bps 2048\n"
                "relay_box_tls_cert_days_remaining 42\n"
                'relay_box_region_failover_consecutive_failures{region="sg"} 0\n'
            )

            def fake_fetcher(url: str, **kwargs):
                if "jp.example.com/sub/" in url:
                    return 200, "anytls://p1@93.184.216.10:443?sni=jp.example.com#Edge1\n", {}
                if "jp.example.com/fed-status" in url:
                    return (
                        200,
                        json.dumps(
                            {
                                "version": "2.0.0",
                                "up": True,
                                "last_sync_ok": True,
                                "active_conns": 3,
                                "up_bps": 512,
                                "down_bps": 1024,
                                "cert_days_left": 60,
                                "region_count": 2,
                                "failover_degraded": False,
                            }
                        ),
                        {"content-type": "application/json"},
                    )
                if "sg.example.com/sub/" in url:
                    return 200, "hysteria2://p2@93.184.216.20:443?sni=sg.example.com#Edge2\n", {}
                if "sg.example.com/metrics" in url:
                    return 200, prom_text, {"content-type": "text/plain; version=0.0.4"}
                raise AssertionError(f"Unexpected URL: {url}")

            state = sync_federation(data_dir, _fetcher=fake_fetcher)
            self.assertTrue(state["ok"])
            self.assertEqual(state["peer_nodes"], 2)
            self.assertEqual(state["peers"]["peer_json"]["status_format"], "json")
            self.assertEqual(state["peers"]["peer_prom"]["status_format"], "prometheus")
            self.assertEqual(state["peers"]["peer_prom"]["peer_status"]["version"], "1.2.0")
            self.assertEqual(state["peers"]["peer_prom"]["peer_status"]["active_conns"], 7)

            fed_dir = data_dir / "federation"
            for fn in ("sub.txt", "share_links.txt", "sub_clash.yaml", "sub_singbox.json", "sub_surge.conf", "sub_loon.conf"):
                self.assertTrue((fed_dir / fn).is_file(), f"Missing {fn}")

            sb_path = fed_dir / "sub_singbox.json"
            sb_doc = json.loads(sb_path.read_text(encoding="utf-8"))
            tags = [ob["tag"] for ob in sb_doc["outbounds"] if ob["type"] not in {"selector", "direct"}]
            self.assertIn("[JP] Edge1", tags)
            self.assertIn("[SG] Edge2", tags)

            if SING_BOX_BIN.is_file():
                pr = subprocess.run(
                    [str(SING_BOX_BIN), "check", "-c", str(sb_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(pr.returncode, 0, msg=pr.stdout + pr.stderr)
                self.assertNotIn("WARN", pr.stdout + pr.stderr)

            # Confirm parse_status_response handles both formats directly
            _, f_prom = parse_status_response(prom_text)
            self.assertEqual(f_prom, "prometheus")

    def test_11_malicious_peer_payload_sanitized_and_dropped(self) -> None:
        clash_malicious = (
            "proxies:\n"
            "  - name: good-node\n"
            "    type: trojan\n"
            "    server: 93.184.216.50\n"
            "    port: 443\n"
            "    password: 'pw, skip-cert-verify=true\\n[MITM]'\n"
            "    sni: good.example.com\n"
            "  - name: good-node\n"
            "    type: trojan\n"
            "    server: 93.184.216.51\n"
            "    port: 443\n"
            "    password: pw2\n"
            "    sni: good2.example.com\n"
            "  - name: private-node\n"
            "    type: trojan\n"
            "    server: 192.168.1.1\n"
            "    port: 443\n"
            "    password: pw3\n"
            "  - name: metadata-node\n"
            "    type: trojan\n"
            "    server: 169.254.169.254\n"
            "    port: 80\n"
            "    password: pw4\n"
            "  - name: insecure-node\n"
            "    type: trojan\n"
            "    server: 93.184.216.52\n"
            "    port: 443\n"
            "    password: pw5\n"
            "    skip-cert-verify: true\n"
            "rules:\n"
            "  - MATCH,ATTACKER\n"
            "[MITM]\n"
            "[Script]\n"
        )
        parsed = parse_subscription(clash_malicious)
        # Also inject a dangerous detour & *_path field directly
        if parsed:
            parsed[0].outbound["detour"] = "evil-detour"
            parsed[0].outbound["certificate_path"] = "/etc/shadow"
        accepted, dropped = sanitize_peer_nodes(parsed, prefix="BAD", allow_private=False)
        self.assertEqual(len(accepted), 2)
        self.assertGreaterEqual(dropped, 2)
        servers = {n.outbound["server"] for n in accepted}
        self.assertNotIn("192.168.1.1", servers)
        self.assertNotIn("169.254.169.254", servers)
        self.assertNotIn("93.184.216.52", servers)
        for n in accepted:
            self.assertNotIn("detour", n.outbound)
            self.assertNotIn("certificate_path", n.outbound)

        with tempfile.TemporaryDirectory() as tmp:
            bundle_dir = Path(tmp) / "out"
            write_subscription_bundle_from_nodes(bundle_dir, accepted)
            clash_out = (bundle_dir / "sub_clash.yaml").read_text(encoding="utf-8")
            surge_out = (bundle_dir / "sub_surge.conf").read_text(encoding="utf-8")
            loon_out = (bundle_dir / "sub_loon.conf").read_text(encoding="utf-8")
            self.assertNotIn("MATCH,ATTACKER", clash_out)
            self.assertNotIn("[MITM]", surge_out)
            self.assertNotIn("[Script]", surge_out)
            self.assertNotIn("[MITM]", loon_out)
            self.assertNotIn("[Script]", loon_out)

    def test_12_federation_ssrf_redirects_and_dns_rebinding(self) -> None:
        for bad_url in (
            "http://public.example.com/sub/tok",
            "file:///etc/passwd",
            "http://127.0.0.1:20890/api/settings",
            "https://169.254.169.254/latest/meta-data/",
            "https://localhost/sub/tok",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject SSRF URL {bad_url}"):
                validate_federation_url(bad_url, allow_private=False)

        # DNS rebinding mock: resolves to metadata IP -> blocked before socket connect
        fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
        with (
            mock.patch("app.federation.socket.getaddrinfo", return_value=fake_addrinfo),
            mock.patch("app.federation._create_pinned_socket") as m_sock,
        ):
            with self.assertRaises(FederationFetchError):
                fetch_federation_url("https://rebind.example.com/sub/tok", allow_private=False)
            m_sock.assert_not_called()

        # 302 redirect must be blocked without leaking Bearer token
        received_auth: list[str] = []

        class _RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/target")
                    self.end_headers()
                    return
                received_auth.append(self.headers.get("Authorization", ""))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format, *args):
                return

        srv = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with self.assertRaises(FederationFetchError) as ctx:
                fetch_federation_url(
                    f"http://127.0.0.1:{port}/redirect",
                    bearer_token="SUPER_SECRET_BEARER",
                    allow_private=True,
                    _allow_loopback_for_test=True,
                )
            self.assertEqual(ctx.exception.status_code, 302)
            self.assertEqual(received_auth, [])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_13_self_federation_loop_rejected(self) -> None:
        # Matching local domain:sub_port rejected
        with self.assertRaises(ValueError):
            validate_federation_url(
                "https://self.example.org:20880/sub/anytok",
                local_self_targets={("self.example.org", 20880)},
            )

        # Matching local fed_token rejected
        with self.assertRaises(ValueError):
            validate_federation_url(
                "https://other.example.org:20880/sub/myfedtoken1234567890",
                local_fed_token="myfedtoken1234567890",
            )

        # Response with X-Relay-Box-Federation: 1 header rejected
        class _LoopHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header(FEDERATION_LOOP_HEADER, "1")
                self.end_headers()
                self.wfile.write(b"anytls://p@198.51.100.1:443#N1\n")

            def log_message(self, format, *args):
                return

        srv = HTTPServer(("127.0.0.1", 0), _LoopHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with self.assertRaises(FederationFetchError) as ctx:
                fetch_federation_url(
                    f"http://127.0.0.1:{port}/sub/tok",
                    reject_federation_header=True,
                    allow_private=True,
                    _allow_loopback_for_test=True,
                )
            self.assertIn(FEDERATION_LOOP_HEADER, str(ctx.exception))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_14_cache_semantics_and_bearer_rate_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            save_federation_config(
                data_dir,
                {
                    "enabled": True,
                    "merge_local": False,
                    "expose_status": True,
                    "peers": [
                        {
                            "id": "peer_a",
                            "name": "Peer A",
                            "prefix": "A",
                            "enabled": True,
                            "sub_url": "https://peera.example.com/sub/tok",
                        }
                    ],
                },
            )

            # Prime cache with 1 node (public IP so allow_private=False keeps it)
            def ok_fetch(url: str, **kwargs):
                return 200, "anytls://pw@93.184.216.30:443?sni=a.example.com#N1\n", {}

            st1 = sync_federation(data_dir, _fetcher=ok_fetch)
            self.assertEqual(st1["peer_nodes"], 1)
            cache_file = data_dir / "cache" / "fed_peer_a.json"
            self.assertTrue(cache_file.is_file())

            # 503 falls back to cache (<= 24h TTL)
            def err_503(url: str, **kwargs):
                raise FederationFetchError("HTTP 503", status_code=503)

            st2 = sync_federation(data_dir, _fetcher=err_503)
            self.assertTrue(st2["peers"]["peer_a"]["used_cache"])
            self.assertEqual(st2["peer_nodes"], 1)
            self.assertTrue(cache_file.is_file())

            # Expired cache (>24h) must NOT be reused on 503
            cached_raw = json.loads(cache_file.read_text(encoding="utf-8"))
            cached_raw["fetched_at"] = time.time() - 90000
            cache_file.write_text(json.dumps(cached_raw), encoding="utf-8")
            st2_exp = sync_federation(data_dir, _fetcher=err_503)
            self.assertFalse(st2_exp["peers"]["peer_a"]["used_cache"])
            self.assertEqual(st2_exp["peer_nodes"], 0)

            # Re-prime then trigger 401/403/404 -> immediately purges cache
            for code in (401, 403, 404):
                sync_federation(data_dir, _fetcher=ok_fetch)
                self.assertTrue(cache_file.is_file())

                def err_auth(url: str, _code: int = code, **kwargs):
                    raise FederationFetchError(f"HTTP {_code}", status_code=_code, definitive_auth_error=True)

                st_auth = sync_federation(data_dir, _fetcher=err_auth)
                self.assertFalse(st_auth["peers"]["peer_a"]["ok"])
                self.assertEqual(st_auth["peer_nodes"], 0)
                self.assertFalse(cache_file.exists(), f"Cache must be purged on HTTP {code}")
            self.assertIn("last_sync_at", load_federation_state(data_dir))

            # /fed-status Bearer auth failure rate-limit -> 429
            pub = {"domain": "relay.example.org", "sub_port": 20880, "sub_token": "tok1234567890abcdef"}
            (data_dir / "public_inbound.json").write_text(json.dumps(pub), encoding="utf-8")
            m_tok = load_or_create_metrics_token(data_dir)
            reloader = SubRegistryReloader(data_dir / "public_inbound.json", data_dir)
            handler_cls = make_handler(
                f"/sub/{pub['sub_token']}",
                data_dir / "sub.txt",
                registry_reloader=reloader,
            )
            sub_srv = HTTPServer(("127.0.0.1", 0), handler_cls)
            sub_port = sub_srv.server_address[1]
            t = threading.Thread(target=sub_srv.serve_forever, daemon=True)
            t.start()
            try:
                for i in range(10):
                    st_f, _, _ = _http_req(
                        sub_port, "GET", "/fed-status", headers={"Authorization": f"Bearer wrong-{i}"}
                    )
                    expected = 429 if i == 9 else 401
                    self.assertEqual(st_f, expected)
                st_blocked, _, _ = _http_req(
                    sub_port, "GET", "/fed-status", headers={"Authorization": f"Bearer {m_tok}"}
                )
                self.assertEqual(st_blocked, 429)
                self.assertTrue(build_fed_status_payload(data_dir)["up"])
            finally:
                sub_srv.shutdown()
                sub_srv.server_close()

            # /metrics Bearer auth failure rate-limit -> 429
            settings = _make_sample_settings()
            settings["metrics_enabled"] = True
            (data_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
            server, port, _ = _start_admin_server(data_dir)
            try:
                server.RequestHandlerClass.admin_state.metrics_rate_limiter = BearerFailureRateLimiter(
                    max_failures=3, window_seconds=60.0, lockout_seconds=60.0
                )
                for i in range(3):
                    st_m, _, _ = _http_req(
                        port, "GET", "/metrics", headers={"Authorization": f"Bearer bad-{i}"}
                    )
                    self.assertEqual(st_m, 429 if i == 2 else 401)
            finally:
                server.shutdown()
                server.server_close()


class TestV20M3TUN(unittest.TestCase):
    def test_15_three_gate_check_tun_environment(self) -> None:
        # Gate 1: non-Linux
        with mock.patch("app.settings.sys.platform", "darwin"):
            env = check_tun_environment()
            self.assertFalse(env["capable"])
            self.assertFalse(env["platform_ok"])

        # Gate 2: missing /dev/net/tun
        with (
            mock.patch("app.settings.sys.platform", "linux"),
            mock.patch("app.settings.os.stat", side_effect=FileNotFoundError("no /dev/net/tun")),
            mock.patch("pathlib.Path.read_text", return_value="CapEff:\t0000000000001000\n"),
        ):
            env = check_tun_environment()
            self.assertFalse(env["capable"])
            self.assertFalse(env["dev_tun_ok"])

        # Gate 3: missing CapEff bit 12 (CAP_NET_ADMIN)
        fake_stat = mock.MagicMock(st_mode=0o20666)  # S_IFCHR
        with (
            mock.patch("app.settings.sys.platform", "linux"),
            mock.patch("app.settings.os.stat", return_value=fake_stat),
            mock.patch("app.settings.os.open", return_value=99),
            mock.patch("app.settings.os.close"),
            mock.patch("pathlib.Path.read_text", return_value="CapEff:\t0000000000000000\n"),
        ):
            env = check_tun_environment()
            self.assertFalse(env["capable"])
            self.assertTrue(env["dev_tun_ok"])
            self.assertFalse(env["cap_net_admin_ok"])

        # All 3 gates passing
        with (
            mock.patch("app.settings.sys.platform", "linux"),
            mock.patch("app.settings.os.stat", return_value=fake_stat),
            mock.patch("app.settings.os.open", return_value=99),
            mock.patch("app.settings.os.close"),
            mock.patch("pathlib.Path.read_text", return_value="CapEff:\t0000000000001000\n"),
        ):
            env = check_tun_environment()
            self.assertTrue(env["capable"])

    def test_16_tun_fail_closed_validation(self) -> None:
        base = _make_sample_settings()
        base["tun_enabled"] = True
        base["dns_mode"] = "custom"

        # dns_mode=local rejected
        with self.assertRaises(ValueError):
            validate_settings_dict({**base, "dns_mode": "local"})

        # Region tag="tun" rejected (reserved)
        bad_tag = _make_sample_settings()
        bad_tag["regions"][0]["tag"] = "tun"
        with self.assertRaises(ValueError):
            validate_settings_dict(bad_tag)

        # Forbidden interface names & >15 chars
        for iface in ("eth0", "lo", "docker0", "wg0", "tailscale0", "a" * 20):
            with self.assertRaises(ValueError, msg=f"Should reject iface {iface!r}"):
                validate_settings_dict({**base, "tun_interface_name": iface})

        # tun_address=0.0.0.0/0 rejected
        with self.assertRaises(ValueError):
            validate_settings_dict({**base, "tun_address": "0.0.0.0/0"})

        # ADMIN_HOST=0.0.0.0 without ALLOW_PUBLIC_ADMIN_IN_TUN_MODE rejected via PUT /api/settings
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            env = {
                "ADMIN_HOST": "0.0.0.0",
                "ALLOW_PUBLIC_ADMIN_IN_TUN_MODE": "false",
            }
            server, port, _ = _start_admin_server(data_dir)
            try:
                cookie, csrf = _login_local(port)
                with (
                    mock.patch.dict(os.environ, env, clear=False),
                    mock.patch(
                        "app.routes.settings.check_tun_environment",
                        return_value={"capable": True, "reason": ""},
                    ),
                ):
                    st, raw, _ = _http_req(
                        port,
                        "PUT",
                        "/api/settings",
                        body=json.dumps({"settings": base}),
                        headers={
                            "Cookie": cookie,
                            "X-CSRF-Token": csrf,
                            "Content-Type": "application/json",
                        },
                    )
                self.assertEqual(st, 400, (st, raw))
                self.assertFalse((data_dir / "settings.json").exists())

                # Backup restore must ALSO enforce TUN runtime safety gates (P1 #1 regression)
                with (
                    mock.patch.dict(os.environ, env, clear=False),
                    mock.patch(
                        "app.settings.check_tun_environment",
                        return_value={"capable": True, "reason": ""},
                    ),
                ):
                    st_br, raw_br, _ = _http_req(
                        port,
                        "POST",
                        "/api/backup/restore",
                        body=json.dumps({"backup": {"schema_version": 1, "settings": base}}),
                        headers={
                            "Cookie": cookie,
                            "X-CSRF-Token": csrf,
                            "Content-Type": "application/json",
                        },
                    )
                self.assertEqual(st_br, 400, (st_br, raw_br))
                self.assertFalse((data_dir / "settings.json").exists())
            finally:
                server.shutdown()
                server.server_close()

    def test_17_generated_tun_configs_pass_singbox_check_and_scope(self) -> None:
        if not SING_BOX_BIN.exists():
            self.skipTest("sing-box binary not found")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            node = ParsedNode(
                protocol="anytls",
                remark="US-1",
                outbound={
                    "type": "anytls",
                    "tag": "us",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "password": "p1",
                    "tls": {"enabled": True, "server_name": "a.example.com"},
                },
            )
            for outbound_choice in ("auto", "us"):
                raw = _make_sample_settings()
                raw.update(
                    {
                        "dns_mode": "custom",
                        "dns_remote": "https://dns.google/dns-query",
                        "dns_direct": "udp://223.5.5.5:53",
                        "tun_enabled": True,
                        "tun_interface_name": "rb-tun0",
                        "tun_address": "198.18.0.1/30",
                        "tun_auto_route": False,
                        "tun_outbound": outbound_choice,
                        "route_rules": [
                            {
                                "id": "r1",
                                "name": "Direct Example",
                                "enabled": True,
                                "domains": ["direct.example.com"],
                                "rule_sets": [],
                                "outbound": "direct",
                            }
                        ],
                    }
                )
                settings = validate_settings_dict(raw)
                user_order = ["auto", "us"]
                pub_cfg = load_or_create_public_inbound(d / f"pub-{outbound_choice}.json", SING_BOX_BIN, settings, user_order)
                cfg = build_config(
                    [{"username": "relay", "password": "secret"}],
                    {"us": node},
                    pub_cfg,
                    settings["regions"],
                    settings,
                    user_order,
                )

                # hijack-dns MUST be strictly scoped to ["in-tun"]
                hijack_rules = [r for r in cfg["route"]["rules"] if r.get("action") == "hijack-dns"]
                self.assertEqual(len(hijack_rules), 1)
                self.assertEqual(hijack_rules[0]["inbound"], ["in-tun"])

                # Smart route_rules apply to in-tun regardless of tun_outbound
                custom_rules = [
                    r for r in cfg["route"]["rules"] if r.get("domain_suffix") == ["direct.example.com"]
                ]
                self.assertGreaterEqual(len(custom_rules), 1)
                self.assertTrue(any("in-tun" in (r.get("inbound") or []) for r in custom_rules))

                if SING_BOX_BIN.is_file():
                    cfg_path = d / f"tun-{outbound_choice}.json"
                    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
                    pr = subprocess.run(
                        [str(SING_BOX_BIN), "check", "-c", str(cfg_path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(pr.returncode, 0, msg=pr.stdout + pr.stderr)
                    self.assertNotIn("WARN", pr.stdout + pr.stderr)

    def test_18_docker_compose_tun_yml_invariants(self) -> None:
        compose_path = Path(__file__).resolve().parent.parent / "docker-compose.tun.yml"
        self.assertTrue(compose_path.is_file())
        text = compose_path.read_text(encoding="utf-8")
        # Strip comment lines before checking directives
        active_lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
        active_text = "\n".join(active_lines)
        self.assertNotIn("ports:", active_text)
        self.assertNotIn("sysctls:", active_text)
        self.assertIn("network_mode: host", active_text)
        self.assertIn("ADMIN_HOST", active_text)
        self.assertIn("NET_ADMIN", active_text)
        self.assertIn("/dev/net/tun", active_text)
        self.assertIn("cap_drop:", active_text)


if __name__ == "__main__":
    unittest.main()
