"""Unit and HTTP integration tests for Phase 2 (v0.10.0) features."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from app.admin_auth import ensure_admin_credentials
from app.admin_server import create_server
from app.audit_log import list_audit_events, record_audit_event
from app.backup_sync import (
    _sigv4_sign_put,
    decrypt_backup_bytes,
    encrypt_backup_bytes,
    push_encrypted_backup,
    save_backup_sync_config,
)
from app.clash_client import close_connection, summarize_connections
from app.portal import render_portal_html
from app.prometheus_metrics import (
    load_or_create_metrics_token,
    render_prometheus_metrics,
    rotate_metrics_token,
    verify_metrics_token,
)
from app.quota_store import TrafficCollector, get_sub_daily_usage
from app.settings import get_sing_box_bin
from app.sub_server import CertReloader, ReusableThreadingHTTPServer, SubRegistryReloader, make_handler
from app.totp import (
    enable_totp,
    get_totp_status,
    reset_totp,
    start_totp_setup,
    totp_code,
    verify_totp_code,
    verify_totp_or_recovery,
)


class TestV010Core(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_daily_usage_and_connection_summary_and_close_validation(self) -> None:
        import time

        collector = TrafficCollector()
        now_ts = time.time()
        snap = {
            "uploadTotal": 1000,
            "downloadTotal": 5000,
            "connections": [
                {
                    "id": "conn-1",
                    "upload": 400,
                    "download": 2600,
                    "start": "2026-12-25T00:00:00Z",
                    "rule": "domain_suffix",
                    "chains": ["us"],
                    "metadata": {"user": "sub_12345678:us", "host": "example.com", "destinationPort": "443", "network": "tcp"},
                },
                {
                    "id": "conn-2",
                    "upload": 100,
                    "download": 200,
                    "metadata": {"host": "other.org", "destinationPort": "80", "network": "udp"},
                },
            ],
        }
        collector.record_connections_snapshot(self.data_dir, snap, now_ts=now_ts)
        daily_all = get_sub_daily_usage(self.data_dir, days=30)
        self.assertEqual(len(daily_all), 1)
        self.assertEqual(daily_all[0]["upload_bytes"], 500)
        self.assertEqual(daily_all[0]["download_bytes"], 2800)

        daily_sub = get_sub_daily_usage(self.data_dir, sub_id="sub_12345678", days=7)
        self.assertEqual(len(daily_sub), 1)
        self.assertEqual(daily_sub[0]["upload_bytes"], 400)

        rows = summarize_connections(snap)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["id"], "conn-1")
        self.assertEqual(rows[0]["sub_id"], "sub_12345678")
        self.assertEqual(rows[1]["sub_id"], "default")

        for bad_id in ("", "bad/id", "has space", "x" * 129):
            with self.assertRaises(ValueError):
                close_connection(20891, "sec", bad_id)

    def test_audit_log_records_and_redacts_secrets(self) -> None:
        record_audit_event(
            self.data_dir,
            "settings_update",
            "127.0.0.1",
            "Updated proxy socks5://user:supersecret@1.2.3.4:1080",
        )
        events = list_audit_events(self.data_dir, action="settings_update")
        self.assertEqual(len(events), 1)
        self.assertNotIn("supersecret", events[0]["detail"])
        self.assertEqual(events[0]["action"], "settings_update")

    def test_totp_rfc6238_replay_recovery_and_reset(self) -> None:
        # RFC 6238 test secret: "12345678901234567890" -> Base32
        rfc_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(totp_code(rfc_secret, for_time=59), "287082")
        ok, step = verify_totp_code(rfc_secret, "287082", for_time=59, window=0)
        self.assertTrue(ok)
        # Replay of same step blocked
        ok2, _ = verify_totp_code(rfc_secret, "287082", for_time=59, window=0, last_used_step=step)
        self.assertFalse(ok2)

        setup = start_totp_setup(self.data_dir)
        self.assertIn("otpauth://totp/", setup["otpauth_uri"])
        t0 = 1_700_000_000.0
        code0 = totp_code(setup["secret"], for_time=t0)
        recovery = enable_totp(self.data_dir, code0, for_time=t0)
        self.assertEqual(len(recovery), 8)
        self.assertTrue(get_totp_status(self.data_dir)["enabled"])

        # Same time-step rejected (replay protection)
        self.assertFalse(verify_totp_or_recovery(self.data_dir, code0, for_time=t0))
        # Recovery code works once, then rejected on second use
        self.assertTrue(verify_totp_or_recovery(self.data_dir, recovery[0], for_time=t0))
        self.assertFalse(verify_totp_or_recovery(self.data_dir, recovery[0], for_time=t0))
        self.assertEqual(get_totp_status(self.data_dir)["recovery_codes_remaining"], 7)
        # CLI reset helper removes state
        self.assertTrue(reset_totp(self.data_dir))
        self.assertFalse(get_totp_status(self.data_dir)["enabled"])

    def test_prometheus_token_and_exposition(self) -> None:
        tok = load_or_create_metrics_token(self.data_dir)
        self.assertTrue(verify_metrics_token(self.data_dir, f"Bearer {tok}"))
        self.assertFalse(verify_metrics_token(self.data_dir, "Bearer wrong"))
        new_tok = rotate_metrics_token(self.data_dir)
        self.assertNotEqual(tok, new_tok)
        self.assertFalse(verify_metrics_token(self.data_dir, f"Bearer {tok}"))

        text = render_prometheus_metrics(
            self.data_dir,
            clash_state={"active_conns": 5, "up_bps": 100, "down_bps": 200},
        )
        self.assertIn("relay_box_info{", text)
        self.assertIn("relay_box_active_connections 5", text)
        self.assertIn("relay_box_traffic_down_bps 200", text)

    def test_guest_portal_escaping_and_sub_server_route(self) -> None:
        html_out = render_portal_html(
            name="<script>alert(1)</script>VIP",
            enabled=True,
            disabled_reason="",
            upload_bytes=1024,
            download_bytes=2048,
            limit_bytes=10 * 1024 * 1024,
            expires_at="2030-01-01T00:00:00Z",
            base_sub_url="https://relay.example.com:20880/sub/tok1234567890",
            lang="zh",
        )
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertIn("https://relay.example.com:20880/sub/tok1234567890?format=clash", html_out)

        pub_path = self.data_dir / "public_inbound.json"
        sub_path = self.data_dir / "sub.txt"
        sub_path.write_text("YWJj\n", encoding="utf-8")
        pub_path.write_text(
            json.dumps(
                {
                    "sub_token": "tok_portal_test_12345678",
                    "portal_enabled": False,
                    "subscriptions": [],
                }
            ),
            encoding="utf-8",
        )
        rel_reg = SubRegistryReloader(pub_path, self.data_dir, check_interval=0.0)
        reloader = CertReloader(self.data_dir / "missing.pem", self.data_dir / "missing.key")
        srv = ReusableThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_handler("/sub/tok_portal_test_12345678", sub_path, registry_reloader=rel_reg),
            reloader,
        )
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # Disabled -> 404
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/portal/tok_portal_test_12345678", timeout=5)
            self.assertEqual(ctx.exception.code, 404)
            ctx.exception.close()

            # Enabled -> 200 HTML with strict CSP
            pub_path.write_text(
                json.dumps(
                    {
                        "sub_token": "tok_portal_test_12345678",
                        "portal_enabled": True,
                        "subscriptions": [],
                    }
                ),
                encoding="utf-8",
            )
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/portal/tok_portal_test_12345678?lang=en", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("default-src 'none'", resp.headers.get("Content-Security-Policy", ""))
                body = resp.read().decode("utf-8")
                self.assertIn("Subscription Feeds", body)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_backup_sync_encrypt_decrypt_sigv4_and_ssrf(self) -> None:
        plaintext = json.dumps({"hello": "relay-box", "secret": "s3cr3t"}).encode("utf-8")
        enc = encrypt_backup_bytes(plaintext, "StrongPassphrase123!")
        self.assertNotIn(b"s3cr3t", enc)
        self.assertEqual(decrypt_backup_bytes(enc, "StrongPassphrase123!"), plaintext)
        with self.assertRaises(ValueError):
            decrypt_backup_bytes(enc, "WrongPassphrase123!")

        # Tampering fails HMAC check before decryption
        env = json.loads(enc.decode("utf-8"))
        env["ct"] = env["ct"][:-4] + ("AAAA" if not env["ct"].endswith("AAAA") else "BBBB")
        with self.assertRaises(ValueError):
            decrypt_backup_bytes(json.dumps(env).encode("utf-8"), "StrongPassphrase123!")

        # SSRF blocked on WebDAV URL
        with self.assertRaises(ValueError):
            save_backup_sync_config(
                self.data_dir,
                {
                    "enabled": True,
                    "target": "webdav",
                    "passphrase": "StrongPassphrase123!",
                    "webdav": {"url": "https://127.0.0.1/dav"},
                },
            )

        # Pure-stdlib SigV4 signing produces expected Authorization header
        dt = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
        url, hdrs = _sigv4_sign_put(
            endpoint="https://s3.example.com",
            region="us-east-1",
            bucket="my-bucket",
            object_key="relay-box/test.enc.json",
            access_key="AKIAIOSFODNN7EXAMPLE",
            secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            body=enc,
            now_dt=dt,
        )
        self.assertEqual(url, "https://s3.example.com/my-bucket/relay-box/test.enc.json")
        self.assertTrue(hdrs["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261225/us-east-1/s3/aws4_request"))
        self.assertEqual(hdrs["x-amz-content-sha256"], hashlib.sha256(enc).hexdigest())

        # Mocked WebDAV push records success
        with (
            mock.patch("app.backup_sync.validate_webhook_url", return_value="https://dav.example.com/relay"),
            mock.patch("app.backup_sync._http_send") as mock_send,
        ):
            save_backup_sync_config(
                self.data_dir,
                {
                    "enabled": True,
                    "target": "webdav",
                    "passphrase": "StrongPassphrase123!",
                    "webdav": {"url": "https://dav.example.com/relay", "username": "u", "password": "p"},
                },
            )
            res = push_encrypted_backup(self.data_dir, {"settings": {}})
            self.assertTrue(res["ok"])
            mock_send.assert_called_once()


class TestV010AdminAPIs(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name)
        self.sb_bin = get_sing_box_bin()
        self._old_pw = os.environ.pop("ADMIN_PASSWORD", None)
        ensure_admin_credentials(self.data_dir)
        self.pw = (self.data_dir / "admin_password.txt").read_text(encoding="utf-8").strip()
        self.server = create_server(self.data_dir, self.sb_bin, host="127.0.0.1", port=0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.cookie = ""
        self.csrf = ""

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        if self._old_pw is not None:
            os.environ["ADMIN_PASSWORD"] = self._old_pw
        self.tmp.cleanup()

    def _req(self, method: str, path: str, body: dict | None = None, headers_extra: dict | None = None) -> tuple[int, dict | str, dict]:
        headers: dict[str, str] = dict(headers_extra or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.cookie and "Cookie" not in headers:
            headers["Cookie"] = self.cookie
        if method != "GET" and self.csrf and "X-CSRF-Token" not in headers:
            headers["X-CSRF-Token"] = self.csrf
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                sc = resp.headers.get("Set-Cookie", "")
                if sc:
                    self.cookie = sc.split(";", 1)[0]
                raw = resp.read().decode("utf-8")
                ctype = resp.headers.get("Content-Type", "")
                return int(resp.status), (json.loads(raw) if "json" in ctype else raw), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            hdrs = dict(exc.headers)
            exc.close()
            try:
                return int(exc.code), json.loads(raw), hdrs
            except Exception:
                return int(exc.code), raw, hdrs

    def test_v010_metrics_2fa_login_audit_and_daily_api(self) -> None:
        code, login, _ = self._req("POST", "/api/login", {"password": self.pw})
        self.assertEqual(code, 200)
        self.csrf = login["csrf_token"]

        # /metrics returns 404 when disabled
        code, _, _ = self._req("GET", "/metrics")
        self.assertEqual(code, 404)

        # Enable metrics_enabled in settings.json directly for endpoint auth test
        us_file = self.data_dir / "us_v010.txt"
        us_file.write_text("anytls://p1@192.0.2.11:443?sni=a.example.com#US-1\n", encoding="utf-8")
        if self.sb_bin.exists():
            code, put_r, _ = self._req(
                "PUT",
                "/api/settings",
                {
                    "settings": {
                        "domain": "relay.example.com",
                        "sni": "www.apple.com",
                        "public_vless_port": 20820,
                        "sub_port": 20880,
                        "lan_auto_port": 20810,
                        "lan_auto_remark": "relay-auto",
                        "metrics_enabled": True,
                        "portal_enabled": True,
                        "regions": [
                            {
                                "tag": "us",
                                "enabled": True,
                                "remark": "relay-US",
                                "lan_port": 20811,
                                "sub_url": us_file.as_uri(),
                                "protocols": ["anytls"],
                            }
                        ],
                    }
                },
            )
            self.assertEqual(code, 200, msg=put_r)
            code, m_cfg, m_hdrs = self._req("GET", "/api/metrics/config")
            self.assertEqual(code, 200)
            self.assertIsNone(m_hdrs.get("Content-Encoding"))
            tok = m_cfg["token"]

            code, _, _ = self._req("GET", "/metrics")
            self.assertEqual(code, 401)
            code, body_m, _ = self._req("GET", "/metrics", headers_extra={"Authorization": f"Bearer {tok}"})
            self.assertEqual(code, 200)
            self.assertIn("relay_box_up 1", body_m)

            code, exp, _ = self._req("GET", "/api/export")
            self.assertEqual(code, 200)
            self.assertIn("/portal/", exp["subscriptions"][0]["portal_url"])

        # Enable 2FA and verify 2-step login flow
        code, setup, _ = self._req("POST", "/api/2fa/setup", {})
        self.assertEqual(code, 200)
        t_code = totp_code(setup["secret"])
        code, en, _ = self._req("POST", "/api/2fa/enable", {"code": t_code})
        self.assertEqual(code, 200, msg=en)
        recovery = en["recovery_codes"]
        self.assertEqual(len(recovery), 8)

        # Logout and test password-only login prompts for totp_required
        self._req("POST", "/api/logout", {})
        self.cookie = ""
        self.csrf = ""
        code, step1, _ = self._req("POST", "/api/login", {"password": self.pw})
        self.assertEqual(code, 200)
        self.assertFalse(step1["authenticated"])
        self.assertTrue(step1["totp_required"])

        # Complete login using recovery code (avoids same-step replay clash)
        code, step2, _ = self._req("POST", "/api/login", {"password": self.pw, "totp_code": recovery[0]})
        self.assertEqual(code, 200, msg=step2)
        self.assertTrue(step2["authenticated"])
        self.csrf = step2["csrf_token"]

        # Daily telemetry & audit log APIs respond cleanly
        code, daily, _ = self._req("GET", "/api/telemetry/daily?days=7")
        self.assertEqual(code, 200)
        self.assertEqual(daily["days"], 7)
        code, audit, _ = self._req("GET", "/api/audit?limit=20")
        self.assertEqual(code, 200)
        self.assertTrue(any(e["action"] == "2fa_enable" for e in audit["events"]))


if __name__ == "__main__":
    unittest.main()
