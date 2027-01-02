"""Unit and HTTP integration tests for the Web Admin authentication and REST API."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import app.acme_manager as acme_mod
import app.cli as cli_mod
import app.version as version_mod
from app.admin_auth import LoginRateLimiter, ensure_admin_credentials
from app.admin_server import create_server
from app.settings import get_sing_box_bin

HAS_SEGNO = importlib.util.find_spec("segno") is not None


class _AdminClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.cookie = ""
        self.csrf = ""

    def request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        csrf_override: str | None = None,
        include_cookie: bool = True,
        lang: str | None = None,
    ) -> tuple[int, dict, dict[str, str]]:
        headers: dict[str, str] = {}
        if lang is not None:
            headers["Accept-Language"] = lang
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if include_cookie and self.cookie:
            headers["Cookie"] = self.cookie
        if method != "GET":
            token = self.csrf if csrf_override is None else csrf_override
            if token:
                headers["X-CSRF-Token"] = token
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=headers, method=method
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=10) as resp:
                raw = resp.read().decode("utf-8")
                set_cookie = resp.headers.get("Set-Cookie", "")
                if set_cookie:
                    self.cookie = set_cookie.split(";", 1)[0]
                return int(resp.status), (json.loads(raw) if raw.startswith("{") else {"_raw": raw}), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read().decode("utf-8", errors="replace")
                hdrs = dict(exc.headers)
            finally:
                exc.close()
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = {"_raw": raw}
            return int(exc.code), parsed, hdrs


class TestAdminServer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name)
        self.sb_bin = get_sing_box_bin()
        self._old_pw = os.environ.pop("ADMIN_PASSWORD", None)
        ensure_admin_credentials(self.data_dir)
        self.initial_pw = (self.data_dir / "admin_password.txt").read_text(encoding="utf-8").strip()

        self.server = create_server(self.data_dir, self.sb_bin, host="127.0.0.1", port=0)
        port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.client = _AdminClient(f"http://127.0.0.1:{port}")

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        if self._old_pw is not None:
            os.environ["ADMIN_PASSWORD"] = self._old_pw
        else:
            os.environ.pop("ADMIN_PASSWORD", None)
        self.tmp.cleanup()

    def _login(self) -> None:
        code, data, _ = self.client.request("POST", "/api/login", {"password": self.initial_pw})
        self.assertEqual(code, 200, msg=data)
        self.assertTrue(data["authenticated"])
        self.client.csrf = data["csrf_token"]

    def test_auth_csrf_and_static(self) -> None:
        # Static HTML served
        code, data, headers = self.client.request("GET", "/", include_cookie=False)
        self.assertEqual(code, 200)
        self.assertIn("relay-box", data["_raw"])
        self.assertIn("/i18n.js", data["_raw"])
        self.assertIn("btn-lang-toggle", data["_raw"])
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")

        # Static i18n bundle served
        code, i18n_data, i18n_headers = self.client.request("GET", "/i18n.js", include_cookie=False)
        self.assertEqual(code, 200)
        self.assertIn("application/javascript", i18n_headers.get("Content-Type", ""))
        self.assertIn("RELAY_I18N", i18n_data["_raw"])

        # Static CSS enforces [hidden] over author display rules
        code, css_data, css_headers = self.client.request("GET", "/app.css", include_cookie=False)
        self.assertEqual(code, 200)
        self.assertIn("text/css", css_headers.get("Content-Type", ""))
        self.assertIn("[hidden]", css_data["_raw"])
        self.assertIn("display: none !important;", css_data["_raw"])

        # Brand icon & favicon assets served
        code, svg_data, svg_headers = self.client.request("GET", "/favicon.svg", include_cookie=False)
        self.assertEqual(code, 200)
        self.assertIn("image/svg+xml", svg_headers.get("Content-Type", ""))
        self.assertIn("<svg", svg_data["_raw"])

        bin_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with bin_opener.open(f"{self.client.base_url}/favicon.ico", timeout=10) as resp:
            self.assertEqual(int(resp.status), 200)
            self.assertIn("image/x-icon", resp.headers.get("Content-Type", ""))
            self.assertGreater(len(resp.read()), 0)

        with bin_opener.open(f"{self.client.base_url}/apple-touch-icon.png", timeout=10) as resp:
            self.assertEqual(int(resp.status), 200)
            self.assertIn("image/png", resp.headers.get("Content-Type", ""))
            self.assertTrue(resp.read().startswith(b"\x89PNG"))

        # Setup mode reported on /api/me before login
        code, me, _ = self.client.request("GET", "/api/me")
        self.assertEqual(code, 200)
        self.assertFalse(me["authenticated"])
        self.assertTrue(me["setup_mode"])

        # Unauthenticated API denied
        code, _, _ = self.client.request("GET", "/api/settings")
        self.assertEqual(code, 401)

        # Wrong password denied
        code, _, _ = self.client.request("POST", "/api/login", {"password": "wrong"})
        self.assertEqual(code, 401)

        # Login succeeds with generated password
        self._login()
        self.assertIn("relay_session=", self.client.cookie)

        # Missing CSRF rejected on mutating request
        code, _, _ = self.client.request("POST", "/api/sync", {}, csrf_override="")
        self.assertEqual(code, 403)

        # Logout also requires CSRF when authenticated
        code, _, _ = self.client.request("POST", "/api/logout", {}, csrf_override="")
        self.assertEqual(code, 403)

        # Logout clears session with valid CSRF
        code, _, _ = self.client.request("POST", "/api/logout", {})
        self.assertEqual(code, 200)
        self.assertTrue(self.client.cookie.endswith("="))

    def test_env_password_override(self) -> None:
        os.environ["ADMIN_PASSWORD"] = "EnvSecret123!"
        code, _, _ = self.client.request("POST", "/api/login", {"password": self.initial_pw})
        self.assertEqual(code, 401)
        code, data, _ = self.client.request("POST", "/api/login", {"password": "EnvSecret123!"})
        self.assertEqual(code, 200, msg=data)

    def test_rate_limit(self) -> None:
        for i in range(5):
            code, data, hdrs = self.client.request("POST", "/api/login", {"password": "bad"})
            self.assertEqual(code, 401)
            self.assertEqual(data.get("remaining_attempts"), 4 - i)
            if i == 4:
                self.assertGreater(data.get("retry_after", 0), 0)
                self.assertIn("Retry-After", hdrs)
                self.assertGreater(int(hdrs["Retry-After"]), 0)
        code, data, hdrs = self.client.request("POST", "/api/login", {"password": self.initial_pw})
        self.assertEqual(code, 429)
        self.assertGreater(data.get("retry_after", 0), 0)
        self.assertEqual(data.get("locked_scope"), "ip")
        self.assertIn("Retry-After", hdrs)
        self.assertGreater(int(hdrs["Retry-After"]), 0)

    def test_brute_force_progressive_global_persistence_and_unlock(self) -> None:
        import stat

        from app.admin_auth import ADMIN_LOCKOUT_FILE, change_admin_password, clear_admin_lockout

        now = [1_700_000_000.0]

        def fake_clock() -> float:
            return now[0]

        lockout_path = self.data_dir / ADMIN_LOCKOUT_FILE
        limiter = LoginRateLimiter(
            max_failures=2,
            window_seconds=300.0,
            global_max_failures=15,
            failure_delay_base=0.0,
            state_path=lockout_path,
            clock=fake_clock,
        )

        # Progressive lockout ladder: 300s -> 900s -> 1800s -> 3600s
        for expected_wait in (300, 900, 1800, 3600):
            r1 = limiter.record_failure("203.0.113.10")
            self.assertFalse(r1["locked"])
            r2 = limiter.record_failure("203.0.113.10")
            self.assertTrue(r2["locked"])
            self.assertEqual(r2["scope"], "ip")
            self.assertEqual(r2["retry_after"], expected_wait)
            blocked, wait_sec, scope = limiter.check_block("203.0.113.10")
            self.assertTrue(blocked)
            self.assertEqual(wait_sec, expected_wait)
            self.assertEqual(scope, "ip")
            now[0] += expected_wait + 1

        # Persistence with 0600 permissions survives reload
        limiter.record_failure("203.0.113.20")
        limiter.record_failure("203.0.113.20")
        self.assertTrue(lockout_path.is_file())
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(lockout_path.stat().st_mode), 0o600)

        reloaded = LoginRateLimiter(
            max_failures=2,
            window_seconds=300.0,
            global_max_failures=15,
            failure_delay_base=0.0,
            state_path=lockout_path,
            clock=fake_clock,
        )
        blocked, wait_sec, scope = reloaded.check_block("203.0.113.20")
        self.assertTrue(blocked)
        self.assertEqual(scope, "ip")
        self.assertGreater(wait_sec, 0)

        # CLI emergency unlock immediately clears active in-memory lockout without restart
        self.assertEqual(cli_mod.cmd_unlock_admin(mock.Mock(data_dir=self.data_dir)), 0)
        self.assertFalse(lockout_path.exists())
        self.assertFalse(reloaded.is_blocked("203.0.113.20"))
        self.assertFalse(clear_admin_lockout(self.data_dir))

        # Global distributed lockout after 15 failures from 15 distinct IPs
        for idx in range(15):
            ip = f"198.51.100.{idx + 1}"
            res = reloaded.record_failure(ip)
            if idx < 14:
                self.assertFalse(res["locked"])
            else:
                self.assertTrue(res["locked"])
                self.assertEqual(res["scope"], "global")
                self.assertEqual(res["retry_after"], 300)
        blocked, wait_sec, scope = reloaded.check_block("198.51.100.99")
        self.assertTrue(blocked)
        self.assertEqual(scope, "global")
        self.assertEqual(wait_sec, 300)

        # Successful login resets the caller IP and global state (other attacker IPs remain tracked)
        reloaded.record_success("198.51.100.1")
        self.assertFalse(reloaded.is_blocked("198.51.100.99"))
        saved_state = json.loads(lockout_path.read_text(encoding="utf-8"))
        self.assertEqual(saved_state["global_locked_until"], 0.0)
        self.assertEqual(saved_state["global_failures"], [])
        self.assertNotIn("198.51.100.1", saved_state["failures"])
        self.assertIn("198.51.100.2", saved_state["failures"])

        # change_admin_password rejects control characters
        for bad_pw in ("goodPass\r123", "goodPass\n123", "goodPass\x00123"):
            with self.assertRaises(ValueError):
                change_admin_password(self.data_dir, self.initial_pw, bad_pw)

    def test_concurrent_login_burst_and_me_lockout_and_active_lock_retention(self) -> None:
        # Active lock retention under eviction from many unlocked single-failure IPs
        ev_limiter = LoginRateLimiter(
            max_failures=2,
            max_tracked_ips=3,
            global_max_failures=100,
            failure_delay_base=0.0,
        )
        ev_limiter.record_failure("192.0.2.1")
        ev_limiter.record_failure("192.0.2.1")
        self.assertTrue(ev_limiter.is_blocked("192.0.2.1"))
        for idx in range(10):
            ev_limiter.record_failure(f"192.0.2.{10 + idx}")
        self.assertTrue(ev_limiter.is_blocked("192.0.2.1"))

        # Concurrent login burst: strictly 5 x 401 and 7 x 429 (no TOCTOU bypass)
        barrier = threading.Barrier(12)
        statuses: list[int] = []
        lock = threading.Lock()

        def worker() -> None:
            client = _AdminClient(self.client.base_url)
            barrier.wait(timeout=5.0)
            code, _, _ = client.request("POST", "/api/login", {"password": "wrong-burst-password"})
            with lock:
                statuses.append(code)

        threads = [threading.Thread(target=worker) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)

        self.assertEqual(len(statuses), 12)
        self.assertEqual(statuses.count(401), 5, msg=f"Unexpected statuses: {statuses}")
        self.assertEqual(statuses.count(429), 7, msg=f"Unexpected statuses: {statuses}")

        # GET /api/me reports active lockout so page refresh keeps countdown UI
        code, me, _ = self.client.request("GET", "/api/me", include_cookie=False)
        self.assertEqual(code, 200)
        self.assertFalse(me["authenticated"])
        self.assertGreater(me.get("retry_after", 0), 0)
        self.assertEqual(me.get("locked_scope"), "ip")

    def test_rate_limiter_eviction(self) -> None:
        limiter = LoginRateLimiter(max_failures=2, window_seconds=300.0, max_tracked_ips=3)
        limiter.record_failure("192.0.2.1")
        limiter.record_failure("192.0.2.2")
        limiter.record_failure("192.0.2.3")
        limiter.record_failure("192.0.2.4")
        self.assertLessEqual(len(limiter._failures), 3)
        self.assertNotIn("192.0.2.1", limiter._failures)
        self.assertIn("192.0.2.4", limiter._failures)

    def test_healthcheck_setup_mode_without_config(self) -> None:
        (self.data_dir / "settings.json").write_text("{}", encoding="utf-8")
        # config.json intentionally absent -> Setup Mode -> healthy when supervisor & admin UI up
        port = self.server.server_address[1]
        args = mock.Mock(data_dir=self.data_dir)
        with (
            mock.patch.object(cli_mod, "_read_supervisor_pid", return_value=os.getpid()),
            mock.patch.object(cli_mod, "get_admin_enabled", return_value=True),
            mock.patch.object(cli_mod, "get_admin_port", return_value=port),
        ):
            self.assertEqual(cli_mod.cmd_healthcheck(args), 0)

    def test_preview_settings_rollback_export_rotate_and_tls(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")

        self._login()
        sub_file = self.data_dir / "us.txt"
        sub_file.write_text(
            "anytls://testpw@192.0.2.20:8443?sni=us.example.com&insecure=1#剩余流量：10GB\n"
            "anytls://realpw@192.0.2.21:8443?sni=us.example.com&insecure=1#US-Main\n",
            encoding="utf-8",
        )

        # Preview selects US-Main and skips banner node without creating settings.json
        code, prev, _ = self.client.request(
            "POST",
            "/api/subscriptions/preview",
            {"sub_url": sub_file.as_uri(), "protocols": ["anytls"]},
        )
        self.assertEqual(code, 200, msg=prev)
        self.assertEqual(prev["format"], "uri-plain")
        self.assertEqual(prev["selected_node"]["remark"], "US-Main")
        self.assertFalse((self.data_dir / "settings.json").exists())

        # Valid initial save exits setup mode
        good_settings = {
            "domain": "relay.example.com",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "regions": [
                {
                    "tag": "us",
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": sub_file.as_uri(),
                    "protocols": ["anytls"],
                }
            ],
        }
        code, saved, _ = self.client.request("PUT", "/api/settings", {"settings": good_settings})
        self.assertEqual(code, 200, msg=saved)
        self.assertTrue(saved["exited_setup_mode"])
        self.assertTrue((self.data_dir / "config.json").is_file())

        # Invalid update rolls back BOTH settings.json and public_inbound.json
        bad_settings = json.loads(json.dumps(good_settings))
        bad_settings["regions"][0]["sub_url"] = (self.data_dir / "missing.txt").as_uri()
        bad_settings["domain"] = "broken.example.com"
        bad_settings["sub_port"] = 29999
        code, err_resp, _ = self.client.request("PUT", "/api/settings", {"settings": bad_settings})
        self.assertEqual(code, 400, msg=err_resp)
        persisted = json.loads((self.data_dir / "settings.json").read_text(encoding="utf-8"))
        self.assertEqual(persisted["domain"], "relay.example.com")
        persisted_pub = json.loads((self.data_dir / "public_inbound.json").read_text(encoding="utf-8"))
        self.assertEqual(persisted_pub["domain"], "relay.example.com")
        self.assertEqual(persisted_pub["sub_port"], 20880)

        # Adding then removing a region hides stale UUID from /api/export public_info.users
        two_regions = json.loads(json.dumps(good_settings))
        two_regions["regions"].append(
            {
                "tag": "jp",
                "remark": "relay-JP",
                "lan_port": 20812,
                "sub_url": sub_file.as_uri(),
                "protocols": ["anytls"],
            }
        )
        code, _, _ = self.client.request("PUT", "/api/settings", {"settings": two_regions})
        self.assertEqual(code, 200)
        code, _, _ = self.client.request("PUT", "/api/settings", {"settings": good_settings})
        self.assertEqual(code, 200)
        code, exp_after_rm, _ = self.client.request("GET", "/api/export")
        self.assertEqual(code, 200)
        self.assertEqual(exp_after_rm["public_info"]["users"], ["auto", "us"])

        # Update LAN auth
        code, auth_res, _ = self.client.request(
            "PUT", "/api/auth", {"users": [{"username": "alice", "password": "strongpassword123"}]}
        )
        self.assertEqual(code, 200, msg=auth_res)

        # Export must NEVER expose private_key
        code, export_data, _ = self.client.request("GET", "/api/export")
        self.assertEqual(code, 200, msg=export_data)
        self.assertTrue(export_data["ready"])
        self.assertNotIn("private_key", json.dumps(export_data))
        if HAS_SEGNO:
            self.assertIn("<svg", export_data["public_sub_qr_svg"] or "")
        old_sub_url = export_data["public_sub_url"]

        # Rotate sub_token changes exported URL
        code, rot, _ = self.client.request("POST", "/api/public-inbound/rotate", {"target": "sub_token"})
        self.assertEqual(code, 200, msg=rot)
        code, export_data2, _ = self.client.request("GET", "/api/export")
        self.assertEqual(code, 200)
        self.assertNotEqual(export_data2["public_sub_url"], old_sub_url)

        # Shell metacharacters in AliDNS creds must be rejected
        for bad_key in ("$(whoami)", "abc;id", "bad key", "foo'bar"):
            code, _, _ = self.client.request(
                "PUT", "/api/tls/alidns", {"ali_key": bad_key, "ali_secret": "valid_secret-1"}
            )
            self.assertEqual(code, 400, msg=f"Expected 400 for ali_key={bad_key!r}")

        # AliDNS creds saved 0600 and masked on GET
        code, ali, _ = self.client.request(
            "PUT", "/api/tls/alidns", {"ali_key": "DUMMY_ALI_KEY_001", "ali_secret": "DUMMY_ALI_SECRET_001"}
        )
        self.assertEqual(code, 200, msg=ali)
        if os.name != "nt":
            self.assertEqual(oct((self.data_dir / "alidns.env").stat().st_mode & 0o777), "0o600")
        code, tls_info, _ = self.client.request("GET", "/api/tls")
        self.assertEqual(code, 200)
        self.assertTrue(tls_info["alidns"]["configured"])
        self.assertNotIn("DUMMY_ALI_KEY_001", json.dumps(tls_info))

        # Invalid TLS upload rejected
        code, _, _ = self.client.request(
            "PUT",
            "/api/tls/upload",
            {"fullchain_pem": "-----BEGIN CERTIFICATE-----\nbad\n", "privkey_pem": "-----BEGIN PRIVATE KEY-----\nbad\n"},
        )
        self.assertEqual(code, 400)

        # Valid self-signed cert pair accepted with proper permissions
        cert_file = self.data_dir / "tmp_fullchain.pem"
        key_file = self.data_dir / "tmp_privkey.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_file),
                "-out",
                str(cert_file),
                "-days",
                "1",
                "-subj",
                "/CN=relay.example.com",
            ],
            check=True,
            capture_output=True,
        )
        code, up_res, _ = self.client.request(
            "PUT",
            "/api/tls/upload",
            {
                "fullchain_pem": cert_file.read_text(encoding="utf-8"),
                "privkey_pem": key_file.read_text(encoding="utf-8"),
            },
        )
        self.assertEqual(code, 200, msg=up_res)
        self.assertTrue(up_res["cert"]["installed"])
        if os.name != "nt":
            self.assertEqual(oct((self.data_dir / "certs" / "fullchain.pem").stat().st_mode & 0o777), "0o644")
            self.assertEqual(oct((self.data_dir / "certs" / "privkey.pem").stat().st_mode & 0o777), "0o600")

    def test_setup_mode_when_settings_exists_without_config(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")

        sub_file = self.data_dir / "us.txt"
        sub_file.write_text(
            "anytls://realpw@192.0.2.21:8443?sni=us.example.com&insecure=1#US-Main\n",
            encoding="utf-8",
        )
        initial_settings = {
            "domain": "relay.example.com",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "regions": [
                {
                    "tag": "us",
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": sub_file.as_uri(),
                    "protocols": ["anytls"],
                }
            ],
        }
        (self.data_dir / "settings.json").write_text(json.dumps(initial_settings), encoding="utf-8")
        # config.json intentionally missing -> must still report setup_mode=True
        code, me, _ = self.client.request("GET", "/api/me")
        self.assertEqual(code, 200)
        self.assertTrue(me["setup_mode"])

        self._login()
        code, saved, _ = self.client.request("PUT", "/api/settings", {"settings": initial_settings})
        self.assertEqual(code, 200, msg=saved)
        self.assertTrue(saved["exited_setup_mode"])
        self.assertTrue((self.data_dir / "config.json").is_file())

    def test_api_i18n_accept_language(self) -> None:
        # Wrong password error in English
        code, data, _ = self.client.request(
            "POST", "/api/login", {"password": "wrong"}, lang="en-US,en;q=0.9"
        )
        self.assertEqual(code, 401)
        self.assertEqual(data["error"], "Incorrect password (4 attempt(s) remaining)")

        # Wrong password error defaults to zh-CN
        code, data_zh, _ = self.client.request("POST", "/api/login", {"password": "wrong"})
        self.assertEqual(code, 401)
        self.assertEqual(data_zh["error"], "密码错误（还可尝试 3 次）")

        self._login()

        # Setup Mode default template returns English lan_auto_remark
        code, settings_en, _ = self.client.request("GET", "/api/settings", lang="en")
        self.assertEqual(code, 200)
        self.assertEqual(settings_en["settings"]["lan_auto_remark"], "relay-auto")

        # Setup Mode Doctor check returns English name & detail
        code, doctor_en, _ = self.client.request("POST", "/api/doctor", {}, lang="en")
        self.assertEqual(code, 200)
        self.assertEqual(doctor_en["checks"][0]["name"], "settings.json configuration")
        self.assertIn("Web Setup Mode", doctor_en["checks"][0]["detail"])

        # TLS validation error in English
        code, tls_err, _ = self.client.request(
            "PUT",
            "/api/tls/upload",
            {"fullchain_pem": "bad", "privkey_pem": "bad"},
            lang="en",
        )
        self.assertEqual(code, 400)
        self.assertIn("Invalid fullchain.pem", tls_err["error"])

    def test_version_api_endpoint(self) -> None:
        version_mod.clear_version_cache()
        self.addCleanup(version_mod.clear_version_cache)

        # Unauthenticated request rejected
        code, _, _ = self.client.request("GET", "/api/version")
        self.assertEqual(code, 401)

        self._login()

        payload = {
            "tag_name": "v0.2.0",
            "html_url": "https://github.com/Alioth1017/relay-box/releases/tag/v0.2.0",
            "body": "Added update notifications.",
            "published_at": "2026-12-20T01:00:00Z",
        }
        with mock.patch.dict(
            os.environ,
            {"RELAY_VERSION": "v0.1.0", "UPDATE_CHECK_ENABLED": "true"},
            clear=False,
        ):
            with mock.patch.object(version_mod, "_fetch_latest_release_json", return_value=payload) as m_fetch:
                code, v1, _ = self.client.request("GET", "/api/version")
                self.assertEqual(code, 200, msg=v1)
                self.assertEqual(v1["current_version"], "v0.1.0")
                self.assertEqual(v1["latest_version"], "v0.2.0")
                self.assertTrue(v1["has_update"])
                self.assertTrue(v1["update_check_enabled"])
                self.assertEqual(v1["release_notes"], "Added update notifications.")
                self.assertIn(v1["deploy_mode"], {"docker", "baremetal"})
                self.assertFalse(v1["cached"])

                code, v2, _ = self.client.request("GET", "/api/version")
                self.assertEqual(code, 200)
                self.assertTrue(v2["cached"])

                code, v3, _ = self.client.request("GET", "/api/version?force=1")
                self.assertEqual(code, 200)
                self.assertFalse(v3["cached"])

            self.assertEqual(m_fetch.call_count, 2)

    @unittest.skipIf(os.name == "nt", "acme.sh shell runner is POSIX-only")
    def test_tls_issue_and_auto_renew_api(self) -> None:
        import time

        self._login()

        # Setup mode / missing AliDNS & placeholder domain
        code, tls0, _ = self.client.request("GET", "/api/tls")
        self.assertEqual(code, 200)
        self.assertIn("auto_renew", tls0)
        self.assertIn("supported_cas", tls0)
        self.assertEqual(tls0["supported_cas"], ["letsencrypt", "zerossl"])
        self.assertFalse(tls0["domain_issuable"])
        self.assertIn("acme_email_placeholder", tls0)
        self.assertTrue(tls0["acme_email_placeholder"])
        self.assertEqual(tls0["effective_acme_email"], "")

        # Reject invalid CA / missing creds
        code, _, _ = self.client.request("PUT", "/api/tls/auto-renew", {"ca": "badca"})
        self.assertEqual(code, 400)
        code, _, _ = self.client.request("PUT", "/api/tls/auto-renew", {"renew_before_days": 2})
        self.assertEqual(code, 400)

        code, pref, _ = self.client.request(
            "PUT",
            "/api/tls/auto-renew",
            {"auto_renew": True, "renew_before_days": 25, "ca": "zerossl", "wildcard": True},
        )
        self.assertEqual(code, 200, msg=pref)
        self.assertEqual(pref["ca"], "zerossl")
        self.assertEqual(pref["renew_before_days"], 25)
        self.assertTrue(pref["wildcard"])

        # Issue without AliDNS creds must return 400
        mock_acme = self.data_dir / "mock_acme.sh"
        mock_acme.write_text(
            """#!/usr/bin/env python3
import subprocess, sys
args = sys.argv[1:]
if "--install-cert" in args:
    fc = args[args.index("--fullchain-file") + 1]
    kf = args[args.index("--key-file") + 1]
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", kf, "-out", fc, "-days", "15", "-subj", "/CN=relay.mydomain.org",
    ], check=True, capture_output=True)
sys.exit(0)
""",
            encoding="utf-8",
        )
        mock_acme.chmod(0o755)

        with mock.patch.object(acme_mod, "find_acme_sh", return_value=mock_acme):
            code, _, _ = self.client.request("POST", "/api/tls/issue", {"ca": "letsencrypt"})
            self.assertEqual(code, 400)

            # Configure AliDNS and valid public domain
            code, _, _ = self.client.request(
                "PUT",
                "/api/tls/alidns",
                {"ali_key": "API_TEST_KEY_01", "ali_secret": "API_TEST_SECRET_01"},
            )
            self.assertEqual(code, 200)
            (self.data_dir / "settings.json").write_text(
                json.dumps(
                    {
                        "domain": "relay.mydomain.org",
                        "acme_email": "ops@mydomain.org",
                        "sni": "www.apple.com",
                        "public_vless_port": 20820,
                        "sub_port": 20880,
                        "lan_auto_port": 20810,
                        "lan_auto_remark": "relay-auto",
                        "regions": [
                            {
                                "tag": "us",
                                "remark": "relay-US",
                                "lan_port": 20811,
                                "sub_url": "https://sub.mydomain.org/feed",
                                "protocols": ["anytls"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # Invalid CA rejected even after creds & domain are ready
            code, _, _ = self.client.request("POST", "/api/tls/issue", {"ca": "invalid"})
            self.assertEqual(code, 400)

            # Valid async issue returns 202 and completes cleanly
            code, issued, _ = self.client.request(
                "POST", "/api/tls/issue", {"ca": "letsencrypt", "wildcard": False, "force": True}
            )
            self.assertEqual(code, 202, msg=issued)
            self.assertEqual(issued["job"]["state"], "running")

            final_state = ""
            for _ in range(50):
                code, polled, _ = self.client.request("GET", "/api/tls")
                self.assertEqual(code, 200)
                final_state = polled["job"]["state"]
                if final_state != "running":
                    break
                time.sleep(0.1)

            self.assertEqual(final_state, "succeeded", msg=polled["job"])
            self.assertTrue(polled["cert"]["installed"])
            if os.name != "nt":
                self.assertEqual(oct((self.data_dir / "certs" / "privkey.pem").stat().st_mode & 0o777), "0o600")

    def test_admin_https_toggle_and_redirect(self) -> None:
        import http.client
        import ssl

        self._login()

        # Cannot enable Admin HTTPS before cert exists
        code, _, _ = self.client.request("PUT", "/api/tls/auto-renew", {"admin_https": True})
        self.assertEqual(code, 400)

        # Generate and upload valid self-signed cert
        cert_file = self.data_dir / "adm_fullchain.pem"
        key_file = self.data_dir / "adm_privkey.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_file),
                "-out",
                str(cert_file),
                "-days",
                "2",
                "-subj",
                "/CN=127.0.0.1",
            ],
            check=True,
            capture_output=True,
        )
        code, up, _ = self.client.request(
            "PUT",
            "/api/tls/upload",
            {
                "fullchain_pem": cert_file.read_text(encoding="utf-8"),
                "privkey_pem": key_file.read_text(encoding="utf-8"),
            },
        )
        self.assertEqual(code, 200, msg=up)

        # Enable Admin HTTPS dynamically on the same port
        code, enabled, _ = self.client.request("PUT", "/api/tls/auto-renew", {"admin_https": True})
        self.assertEqual(code, 200, msg=enabled)
        self.assertTrue(enabled["admin_https"])
        self.assertTrue(enabled["admin_https_active"])

        # HTTPS request succeeds
        port = self.server.server_address[1]
        self.assertEqual(cli_mod._http_status(f"https://127.0.0.1:{port}/api/me", insecure=True), 200)

        # Plaintext HTTP request redirects 307 -> https://
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/#tls")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 307)
            self.assertEqual(resp.getheader("Location"), f"https://127.0.0.1:{port}/#tls")
            self.assertIsNone(resp.getheader("Strict-Transport-Security"))
        finally:
            conn.close()

        # Disable Admin HTTPS over HTTPS and verify plaintext HTTP works again
        ctx = ssl._create_unverified_context()
        hconn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
        try:
            hconn.request(
                "PUT",
                "/api/tls/auto-renew",
                body=json.dumps({"admin_https": False}),
                headers={
                    "Content-Type": "application/json",
                    "Cookie": self.client.cookie,
                    "X-CSRF-Token": self.client.csrf,
                },
            )
            hresp = hconn.getresponse()
            data = json.loads(hresp.read().decode("utf-8"))
            self.assertEqual(hresp.status, 200, msg=data)
            self.assertFalse(data["admin_https"])
            self.assertFalse(data["admin_https_active"])
        finally:
            hconn.close()

        self.assertEqual(cli_mod._http_status(f"http://127.0.0.1:{port}/api/me"), 200)

    def test_admin_password_change_api(self) -> None:
        self._login()
        old_cookie = self.client.cookie
        old_csrf = self.client.csrf

        code, _, _ = self.client.request(
            "POST",
            "/api/admin/password",
            {"current_password": "wrong-password", "new_password": "newPassword123"},
        )
        self.assertEqual(code, 403)

        code, _, _ = self.client.request(
            "POST",
            "/api/admin/password",
            {"current_password": self.initial_pw, "new_password": "short"},
        )
        self.assertEqual(code, 400)

        code, resp, headers = self.client.request(
            "POST",
            "/api/admin/password",
            {"current_password": self.initial_pw, "new_password": "newPassword123"},
        )
        self.assertEqual(code, 200, msg=resp)
        self.assertTrue(resp["ok"])
        self.assertTrue(resp.get("csrf_token"))
        self.assertNotEqual(headers.get("Set-Cookie", ""), "")

        # Old session cookie is invalidated
        old_req = urllib.request.Request(
            f"{self.client.base_url}/api/status",
            headers={"Cookie": old_cookie, "X-CSRF-Token": old_csrf},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(old_req, timeout=5)
        self.assertEqual(ctx.exception.code, 401)
        ctx.exception.close()

        # New session works; old password rejected; new password accepted
        code, _, _ = self.client.request("GET", "/api/status")
        self.assertEqual(code, 200)
        code, _, _ = self.client.request("POST", "/api/login", {"password": self.initial_pw})
        self.assertEqual(code, 401)
        code, _, _ = self.client.request("POST", "/api/login", {"password": "newPassword123"})
        self.assertEqual(code, 200)

    def test_config_preview_reload_probe_and_multiformat_export(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")
        import http.client

        import app.admin_server as admin_srv_mod
        import app.sub_server as sub_srv_mod

        self._login()
        sub_file = self.data_dir / "multi.txt"
        sub_file.write_text(
            "anytls://supersecretpw@192.0.2.21:8443?sni=us.example.com&insecure=1#US-Main\n",
            encoding="utf-8",
        )
        settings_payload = {
            "domain": "relay.mydomain.org",
            "acme_email": "ops@mydomain.org",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "sync_interval_minutes": 30,
            "regions": [
                {
                    "tag": "us",
                    "enabled": True,
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": sub_file.as_uri(),
                    "protocols": ["anytls"],
                },
                {
                    "tag": "jp",
                    "enabled": False,
                    "remark": "relay-JP",
                    "lan_port": 20812,
                    "sub_url": sub_file.as_uri(),
                    "protocols": ["anytls"],
                },
            ],
        }
        code, saved, _ = self.client.request("PUT", "/api/settings", {"settings": settings_payload})
        self.assertEqual(code, 200, msg=saved)
        self.assertEqual([r["tag"] for r in saved["regions_synced"]], ["us"])

        # Status includes new metadata and enabled_region_count == 1
        code, status, _ = self.client.request("GET", "/api/status")
        self.assertEqual(code, 200)
        self.assertEqual(status["region_count"], 2)
        self.assertEqual(status["enabled_region_count"], 1)
        self.assertEqual(status["sync_interval_minutes"], 30)
        self.assertIn("cert_warning", status)
        self.assertIn("tls_auto_renew", status)

        # Config preview redacts all secrets
        code, preview, _ = self.client.request("GET", "/api/config/preview")
        self.assertEqual(code, 200, msg=preview)
        self.assertTrue(preview["ready"])
        cfg_text = preview["config_json"]
        self.assertIn("<redacted>", cfg_text)
        self.assertNotIn("supersecretpw", cfg_text)
        pub = json.loads((self.data_dir / "public_inbound.json").read_text(encoding="utf-8"))
        self.assertNotIn(pub["private_key"], cfg_text)
        self.assertNotIn(pub["short_id"], cfg_text)

        # Reload signals supervisor
        with mock.patch.object(admin_srv_mod, "_signal_supervisor", return_value=True) as sig_mock:
            code, rel, _ = self.client.request("POST", "/api/reload", {"full": False})
            self.assertEqual(code, 200)
            self.assertTrue(rel["signaled"])
            sig_mock.assert_called_once()

        # Probe passes credentials via stdin (not argv) and parses latency/egress IP
        import app.admin_helpers as admin_helpers_mod

        mock_proc = mock.Mock(returncode=0, stdout="198.51.100.42\n", stderr="")
        with mock.patch.object(admin_helpers_mod.subprocess, "run", return_value=mock_proc) as run_mock:
            code, probed, _ = self.client.request("POST", "/api/probe", {"tags": ["us"]})
            self.assertEqual(code, 200, msg=probed)
            self.assertTrue(probed["results"]["us"]["ok"])
            self.assertEqual(probed["results"]["us"]["egress_ip"], "198.51.100.42")
            argv = run_mock.call_args[0][0]
            self.assertEqual(argv, ["curl", "-K", "-"])
            stdin_cfg = run_mock.call_args.kwargs.get("input", "")
            self.assertIn("proxy-user =", stdin_cfg)

        # Export includes multi-format URLs and excludes paused jp region
        code, exp, _ = self.client.request("GET", "/api/export")
        self.assertEqual(code, 200, msg=exp)
        self.assertEqual(
            set(exp["public_sub_urls"].keys()),
            {"v2rayn", "shadowrocket", "clash", "singbox", "surge", "loon", "relaybox"},
        )
        self.assertTrue(exp["public_sub_urls"]["shadowrocket"].endswith("?format=shadowrocket"))
        self.assertTrue(exp["public_sub_urls"]["surge"].endswith("?format=surge"))
        self.assertTrue(exp["public_sub_urls"]["loon"].endswith("?format=loon"))
        self.assertTrue(exp["public_sub_urls"]["clash"].endswith("?format=clash"))
        self.assertTrue(exp["public_sub_urls"]["singbox"].endswith("?format=singbox"))
        self.assertTrue(exp["public_sub_urls"]["relaybox"].startswith("relaybox://import?url="))
        self.assertEqual([p["tag"] for p in exp["lan_proxies"]], ["auto", "us"])

        # sub_server serves ?format=clash, ?format=singbox, default, and 400 on unknown format
        sub_handler = sub_srv_mod.make_handler("/sub/testtok", self.data_dir / "sub.txt")
        reloader = sub_srv_mod.CertReloader(
            self.data_dir / "certs" / "fullchain.pem",
            self.data_dir / "certs" / "privkey.pem",
        )
        sub_srv = sub_srv_mod.ReusableThreadingHTTPServer(("127.0.0.1", 0), sub_handler, reloader)
        sub_port = sub_srv.server_address[1]
        t = threading.Thread(target=sub_srv.serve_forever, daemon=True)
        t.start()
        try:
            for query, expect_code, expect_ct in (
                ("", 200, "text/plain"),
                ("?format=clash", 200, "text/yaml"),
                ("?format=singbox", 200, "application/json"),
                ("?format=unknown", 400, ""),
            ):
                conn = http.client.HTTPConnection("127.0.0.1", sub_port, timeout=5)
                try:
                    conn.request("GET", f"/sub/testtok{query}")
                    r = conn.getresponse()
                    r.read()
                    self.assertEqual(r.status, expect_code, msg=query)
                    if expect_ct:
                        self.assertIn(expect_ct, r.getheader("Content-Type", ""))
                finally:
                    conn.close()
        finally:
            sub_srv.shutdown()
            sub_srv.server_close()

    def test_backup_restore_rollback_and_acme_email_persistence(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")

        self._login()
        sub_file = self.data_dir / "bk.txt"
        sub_file.write_text(
            "anytls://bkpw@192.0.2.30:8443?sni=us.example.com&insecure=1#US-BK\n",
            encoding="utf-8",
        )
        orig_settings = {
            "domain": "relay.mydomain.org",
            "acme_email": "persist@mydomain.org",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "regions": [
                {
                    "tag": "us",
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": sub_file.as_uri(),
                    "protocols": ["anytls"],
                }
            ],
        }
        code, _, _ = self.client.request("PUT", "/api/settings", {"settings": orig_settings})
        self.assertEqual(code, 200)
        self.assertEqual(acme_mod.load_tls_state(self.data_dir)["acme_email"], "persist@mydomain.org")

        # Export backup
        code, backup, headers = self.client.request("GET", "/api/backup")
        self.assertEqual(code, 200, msg=backup)
        self.assertEqual(backup["schema_version"], 1)
        self.assertIn("relay-box-backup.json", headers.get("Content-Disposition", ""))
        self.assertEqual(backup["tls_prefs"]["acme_email"], "persist@mydomain.org")

        # Restore invalid backup (missing sub file) rolls back cleanly
        bad_backup = json.loads(json.dumps(backup))
        bad_backup["settings"]["domain"] = "broken.mydomain.org"
        bad_backup["settings"]["regions"][0]["sub_url"] = (self.data_dir / "nope.txt").as_uri()
        code, _, _ = self.client.request("POST", "/api/backup/restore", {"backup": bad_backup})
        self.assertEqual(code, 400)
        persisted = json.loads((self.data_dir / "settings.json").read_text(encoding="utf-8"))
        self.assertEqual(persisted["domain"], "relay.mydomain.org")

        # Restore valid backup succeeds
        code, restored, _ = self.client.request("POST", "/api/backup/restore", {"backup": backup})
        self.assertEqual(code, 200, msg=restored)
        self.assertTrue(restored["ok"])

        # Simulate settings.json losing acme_email -> fresh server still returns mirrored email
        reset_settings = json.loads((self.data_dir / "settings.json").read_text(encoding="utf-8"))
        reset_settings["acme_email"] = "admin@example.com"
        (self.data_dir / "settings.json").write_text(json.dumps(reset_settings), encoding="utf-8")

        srv2 = create_server(self.data_dir, self.sb_bin, host="127.0.0.1", port=0)
        t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        t2.start()
        try:
            c2 = _AdminClient(f"http://127.0.0.1:{srv2.server_address[1]}")
            code, login2, _ = c2.request("POST", "/api/login", {"password": self.initial_pw})
            self.assertEqual(code, 200, msg=login2)
            code, tls2, _ = c2.request("GET", "/api/tls")
            self.assertEqual(code, 200, msg=tls2)
            self.assertEqual(tls2["acme_email"], "persist@mydomain.org")
        finally:
            srv2.shutdown()
            srv2.server_close()

    def test_custom_downstream_subscriptions_crud_isolation_and_hot_reload(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")
        import base64
        import http.client

        import app.sub_server as sub_srv_mod

        self._login()
        us_file = self.data_dir / "us_sub.txt"
        jp_file = self.data_dir / "jp_sub.txt"
        us_file.write_text("anytls://pwus@192.0.2.41:8443?sni=us.example.com&insecure=1#US-Node\n", encoding="utf-8")
        jp_file.write_text("anytls://pwjp@192.0.2.42:8443?sni=jp.example.com&insecure=1#JP-Node\n", encoding="utf-8")

        settings = {
            "domain": "relay.mydomain.org",
            "acme_email": "ops@mydomain.org",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "regions": [
                {"tag": "us", "remark": "relay-US", "lan_port": 20811, "sub_url": us_file.as_uri(), "protocols": ["anytls"]},
                {"tag": "jp", "remark": "relay-JP", "lan_port": 20812, "sub_url": jp_file.as_uri(), "protocols": ["anytls"]},
            ],
        }
        code, _, _ = self.client.request("PUT", "/api/settings", {"settings": settings})
        self.assertEqual(code, 200)

        # Reject deleting/editing default
        code, _, _ = self.client.request("DELETE", "/api/subscriptions/default")
        self.assertEqual(code, 400)
        code, _, _ = self.client.request("PUT", "/api/subscriptions/default", {"name": "hack"})
        self.assertEqual(code, 400)

        # Reject empty selection
        code, _, _ = self.client.request(
            "POST", "/api/subscriptions", {"name": "Empty", "include_auto": False, "regions": []}
        )
        self.assertEqual(code, 400)

        # Create sub1 (us only, no auto) and sub2 (jp + auto)
        code, c1, _ = self.client.request(
            "POST", "/api/subscriptions", {"name": "US Only", "include_auto": False, "regions": ["us"], "enabled": True}
        )
        self.assertEqual(code, 201, msg=c1)
        sub1_id = c1["subscription"]["id"]

        code, c2, _ = self.client.request(
            "POST", "/api/subscriptions", {"name": "JP Auto", "include_auto": True, "regions": ["jp"], "enabled": True}
        )
        self.assertEqual(code, 201, msg=c2)
        sub2_id = c2["subscription"]["id"]

        # Verify distinct UUIDs in config.json and no raw UUIDs leaked in /api/export
        cfg = json.loads((self.data_dir / "config.json").read_text(encoding="utf-8"))
        vless_users = next(i for i in cfg["inbounds"] if i["tag"] == "in-vless-public")["users"]
        by_name = {u["name"]: u["uuid"] for u in vless_users}
        self.assertIn(f"{sub1_id}:us", by_name)
        self.assertNotIn(f"{sub1_id}:auto", by_name)
        self.assertNotEqual(by_name[f"{sub1_id}:us"], by_name["us"])
        self.assertIn(f"{sub2_id}:auto", by_name)
        self.assertIn(f"{sub2_id}:jp", by_name)
        self.assertNotEqual(by_name[f"{sub2_id}:auto"], by_name["auto"])

        code, exp, _ = self.client.request("GET", "/api/export")
        self.assertEqual(code, 200)
        self.assertEqual(len(exp["subscriptions"]), 3)
        self.assertNotIn(by_name[f"{sub1_id}:us"], json.dumps(exp))

        # Live sub_server with SubRegistryReloader
        pub_path = self.data_dir / "public_inbound.json"
        reloader = sub_srv_mod.SubRegistryReloader(pub_path, self.data_dir, check_interval=0.0)
        cert_reloader = sub_srv_mod.CertReloader(
            self.data_dir / "certs" / "fullchain.pem", self.data_dir / "certs" / "privkey.pem"
        )
        sub_srv = sub_srv_mod.ReusableThreadingHTTPServer(
            ("127.0.0.1", 0),
            sub_srv_mod.make_handler("", self.data_dir / "sub.txt", registry_reloader=reloader),
            cert_reloader,
        )
        port = sub_srv.server_address[1]
        t = threading.Thread(target=sub_srv.serve_forever, daemon=True)
        t.start()

        def _get(path: str) -> tuple[int, str]:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", path)
                r = conn.getresponse()
                return r.status, r.read().decode("utf-8")
            finally:
                conn.close()

        try:
            pub = json.loads(pub_path.read_text(encoding="utf-8"))
            tok1 = next(s["token"] for s in pub["subscriptions"] if s["id"] == sub1_id)
            tok2 = next(s["token"] for s in pub["subscriptions"] if s["id"] == sub2_id)

            st, body_def = _get(f"/sub/{pub['sub_token']}")
            self.assertEqual(st, 200)
            self.assertEqual(len(base64.b64decode(body_def).decode("utf-8").strip().splitlines()), 3)

            st, body1 = _get(f"/sub/{tok1}")
            self.assertEqual(st, 200)
            lines1 = base64.b64decode(body1).decode("utf-8").strip().splitlines()
            self.assertEqual(len(lines1), 1)
            self.assertIn(by_name[f"{sub1_id}:us"], lines1[0])

            st, body2_clash = _get(f"/sub/{tok2}?format=clash")
            self.assertEqual(st, 200)
            self.assertIn("relay-auto", body2_clash)
            self.assertIn("relay-JP", body2_clash)
            self.assertNotIn("relay-US", body2_clash)

            # Edit sub1 -> switch from us to jp
            code, _, _ = self.client.request("PUT", f"/api/subscriptions/{sub1_id}", {"regions": ["jp"]})
            self.assertEqual(code, 200)
            cfg_after_edit = json.loads((self.data_dir / "config.json").read_text(encoding="utf-8"))
            names_edit = {u["name"] for u in next(i for i in cfg_after_edit["inbounds"] if i["tag"] == "in-vless-public")["users"]}
            self.assertNotIn(f"{sub1_id}:us", names_edit)
            self.assertIn(f"{sub1_id}:jp", names_edit)

            # Pause sub1 -> VLESS user gone & sub_server returns 404 immediately
            code, _, _ = self.client.request("PUT", f"/api/subscriptions/{sub1_id}", {"enabled": False})
            self.assertEqual(code, 200)
            cfg_paused = json.loads((self.data_dir / "config.json").read_text(encoding="utf-8"))
            names_paused = {u["name"] for u in next(i for i in cfg_paused["inbounds"] if i["tag"] == "in-vless-public")["users"]}
            self.assertNotIn(f"{sub1_id}:jp", names_paused)
            st, _ = _get(f"/sub/{tok1}")
            self.assertEqual(st, 404)

            # Re-enable, rotate token & UUIDs
            code, _, _ = self.client.request("PUT", f"/api/subscriptions/{sub1_id}", {"enabled": True})
            self.assertEqual(code, 200)
            old_uuid_jp = {
                u["name"]: u["uuid"]
                for u in next(
                    i for i in json.loads((self.data_dir / "config.json").read_text(encoding="utf-8"))["inbounds"]
                    if i["tag"] == "in-vless-public"
                )["users"]
            }[f"{sub1_id}:jp"]

            code, _, _ = self.client.request("POST", f"/api/subscriptions/{sub1_id}/rotate", {"target": "both"})
            self.assertEqual(code, 200)
            st, _ = _get(f"/sub/{tok1}")
            self.assertEqual(st, 404)
            pub_rot = json.loads(pub_path.read_text(encoding="utf-8"))
            new_tok1 = next(s["token"] for s in pub_rot["subscriptions"] if s["id"] == sub1_id)
            st, _ = _get(f"/sub/{new_tok1}")
            self.assertEqual(st, 200)
            new_uuid_jp = {
                u["name"]: u["uuid"]
                for u in next(
                    i for i in json.loads((self.data_dir / "config.json").read_text(encoding="utf-8"))["inbounds"]
                    if i["tag"] == "in-vless-public"
                )["users"]
            }[f"{sub1_id}:jp"]
            self.assertNotEqual(new_uuid_jp, old_uuid_jp)

            # Backup & restore preserves custom subscriptions
            code, bk, _ = self.client.request("GET", "/api/backup")
            self.assertEqual(code, 200)
            self.assertEqual(len(bk["public_inbound"]["subscriptions"]), 2)

            # Delete sub1 -> directory removed & VLESS user removed
            code, _, _ = self.client.request("DELETE", f"/api/subscriptions/{sub1_id}")
            self.assertEqual(code, 200)
            self.assertFalse((self.data_dir / "subs" / sub1_id).exists())
            st, _ = _get(f"/sub/{new_tok1}")
            self.assertEqual(st, 404)

            # Restoring backup brings sub1 back
            code, _, _ = self.client.request("POST", "/api/backup/restore", {"backup": bk})
            self.assertEqual(code, 200)
            self.assertTrue((self.data_dir / "subs" / sub1_id).is_dir())
            st, _ = _get(f"/sub/{new_tok1}")
            self.assertEqual(st, 200)
        finally:
            sub_srv.shutdown()
            sub_srv.server_close()

    def test_sub_https_toggle_export_scheme_and_live_sub_server(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")
        import app.sub_server as sub_srv_mod

        self._login()
        us_file = self.data_dir / "us_https.txt"
        us_file.write_text("anytls://pwus@192.0.2.50:8443?sni=us.example.com&insecure=1#US-TLS\n", encoding="utf-8")
        settings = {
            "domain": "relay.mydomain.org",
            "acme_email": "ops@mydomain.org",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "regions": [
                {"tag": "us", "remark": "relay-US", "lan_port": 20811, "sub_url": us_file.as_uri(), "protocols": ["anytls"]},
            ],
        }
        code, _, _ = self.client.request("PUT", "/api/settings", {"settings": settings})
        self.assertEqual(code, 200)

        # Cannot enable sub_https before cert exists
        code, _, _ = self.client.request("PUT", "/api/tls/auto-renew", {"sub_https": True})
        self.assertEqual(code, 400)

        # Upload valid cert -> sub_https remains OFF and export remains http://
        cert_file = self.data_dir / "sub_fullchain.pem"
        key_file = self.data_dir / "sub_privkey.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_file),
                "-out",
                str(cert_file),
                "-days",
                "2",
                "-subj",
                "/CN=127.0.0.1",
            ],
            check=True,
            capture_output=True,
        )
        code, _, _ = self.client.request(
            "PUT",
            "/api/tls/upload",
            {
                "fullchain_pem": cert_file.read_text(encoding="utf-8"),
                "privkey_pem": key_file.read_text(encoding="utf-8"),
            },
        )
        self.assertEqual(code, 200)

        code, tls0, _ = self.client.request("GET", "/api/tls")
        self.assertEqual(code, 200)
        self.assertFalse(tls0["sub_https"])
        self.assertFalse(tls0["sub_https_active"])

        code, exp0, _ = self.client.request("GET", "/api/export")
        self.assertEqual(code, 200)
        self.assertTrue(exp0["public_sub_url"].startswith("http://"))

        pub = json.loads((self.data_dir / "public_inbound.json").read_text(encoding="utf-8"))
        tok = pub["sub_token"]
        cert_reloader = sub_srv_mod.CertReloader(
            self.data_dir / "certs" / "fullchain.pem",
            self.data_dir / "certs" / "privkey.pem",
            check_interval=0.0,
            tls_state_path=self.data_dir / "tls_state.json",
        )
        reg_reloader = sub_srv_mod.SubRegistryReloader(
            self.data_dir / "public_inbound.json",
            self.data_dir,
            check_interval=0.0,
        )
        sub_srv = sub_srv_mod.ReusableThreadingHTTPServer(
            ("127.0.0.1", 0),
            sub_srv_mod.make_handler("", self.data_dir / "sub.txt", registry_reloader=reg_reloader),
            cert_reloader,
        )
        port = sub_srv.server_address[1]
        t = threading.Thread(target=sub_srv.serve_forever, daemon=True)
        t.start()
        try:
            # Plaintext HTTP works while sub_https is OFF
            self.assertEqual(cli_mod._http_status(f"http://127.0.0.1:{port}/sub/{tok}"), 200)

            # Enable sub_https -> export switches to https:// and live sub_server serves HTTPS
            code, on_resp, _ = self.client.request("PUT", "/api/tls/auto-renew", {"sub_https": True})
            self.assertEqual(code, 200, msg=on_resp)
            self.assertTrue(on_resp["sub_https"])
            self.assertTrue(on_resp["sub_https_active"])
            code, exp1, _ = self.client.request("GET", "/api/export")
            self.assertTrue(exp1["public_sub_url"].startswith("https://"))
            self.assertEqual(cli_mod._http_status(f"https://127.0.0.1:{port}/sub/{tok}", insecure=True), 200)

            # Backup includes tls_prefs.sub_https
            code, bk, _ = self.client.request("GET", "/api/backup")
            self.assertEqual(code, 200)
            self.assertTrue(bk["tls_prefs"]["sub_https"])

            # Disable sub_https -> export & live sub_server switch back to HTTP
            code, off_resp, _ = self.client.request("PUT", "/api/tls/auto-renew", {"sub_https": False})
            self.assertEqual(code, 200, msg=off_resp)
            self.assertFalse(off_resp["sub_https"])
            self.assertFalse(off_resp["sub_https_active"])
            code, exp2, _ = self.client.request("GET", "/api/export")
            self.assertTrue(exp2["public_sub_url"].startswith("http://"))
            self.assertEqual(cli_mod._http_status(f"http://127.0.0.1:{port}/sub/{tok}"), 200)
        finally:
            sub_srv.shutdown()
            sub_srv.server_close()

    def test_security_hardening_redirects_ratelimit_backup_and_nosniff(self) -> None:
        import http.client
        import ssl

        from app.sub_server import CertReloader, make_handler
        from app.sub_server import ReusableThreadingHTTPServer as SubHTTPServer

        self._login()

        # Generate and upload valid cert so Admin HTTPS can be enabled
        cert_file = self.data_dir / "sec_fullchain.pem"
        key_file = self.data_dir / "sec_privkey.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_file),
                "-out",
                str(cert_file),
                "-days",
                "2",
                "-subj",
                "/CN=127.0.0.1",
            ],
            check=True,
            capture_output=True,
        )
        code, _, _ = self.client.request(
            "PUT",
            "/api/tls/upload",
            {
                "fullchain_pem": cert_file.read_text(encoding="utf-8"),
                "privkey_pem": key_file.read_text(encoding="utf-8"),
            },
        )
        self.assertEqual(code, 200)
        code, _, _ = self.client.request("PUT", "/api/tls/auto-renew", {"admin_https": True})
        self.assertEqual(code, 200)

        port = self.server.server_address[1]
        # Evil Host header must NOT cause open redirect; falls back to bind address
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/#dashboard", headers={"Host": "evil.example.net"})
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 307)
            self.assertEqual(resp.getheader("Location"), f"https://127.0.0.1:{port}/#dashboard")
        finally:
            conn.close()

        # Plaintext POST must be rejected with 426 Upgrade Required
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("POST", "/api/login", body="{}")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 426)
        finally:
            conn.close()

        # Disable Admin HTTPS to continue API tests over HTTP
        ctx = ssl._create_unverified_context()
        hconn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
        try:
            # Verify /api/me over HTTPS upgrades session cookie with Secure flag
            hconn.request("GET", "/api/me", headers={"Cookie": self.client.cookie})
            me_resp = hconn.getresponse()
            me_resp.read()
            self.assertEqual(me_resp.status, 200)
            self.assertIn("; Secure", me_resp.getheader("Set-Cookie", ""))

            hconn.request(
                "PUT",
                "/api/tls/auto-renew",
                body=json.dumps({"admin_https": False}),
                headers={
                    "Content-Type": "application/json",
                    "Cookie": self.client.cookie,
                    "X-CSRF-Token": self.client.csrf,
                },
            )
            hresp = hconn.getresponse()
            hresp.read()
            self.assertEqual(hresp.status, 200)
        finally:
            hconn.close()

        # /api/subscriptions/preview validates proxy scheme & regex length
        code, _, _ = self.client.request(
            "POST",
            "/api/subscriptions/preview",
            {"sub_url": "https://example.invalid/sub", "fetch_proxy": "ftp://127.0.0.1:21"},
        )
        self.assertEqual(code, 400)
        code, _, _ = self.client.request(
            "POST",
            "/api/subscriptions/preview",
            {"sub_url": "https://example.invalid/sub", "node_regex": "a" * 600},
        )
        self.assertEqual(code, 400)

        # /api/backup/restore rejects invalid tokens & excessive custom subscriptions
        good_settings = {
            "domain": "127.0.0.1",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "auto",
            "regions": [
                {
                    "tag": "us",
                    "lan_port": 20811,
                    "remark": "us",
                    "sub_url": "https://example.invalid/sub",
                }
            ],
        }
        code, _, _ = self.client.request(
            "POST",
            "/api/backup/restore",
            {
                "schema_version": 1,
                "settings": good_settings,
                "public_inbound": {
                    "sub_token": "bad/../token",
                    "private_key": "priv",
                    "public_key": "pub",
                    "short_id": "abcd1234",
                    "users": {"us": "11111111-1111-4111-8111-111111111111"},
                },
            },
        )
        self.assertEqual(code, 400)

        many_subs = [
            {
                "id": f"sub_{i:08x}",
                "name": f"S{i}",
                "token": f"tok{i:029d}",
                "regions": ["us"],
                "users": {"us": "11111111-1111-4111-8111-111111111111"},
            }
            for i in range(51)
        ]
        code, _, _ = self.client.request(
            "POST",
            "/api/backup/restore",
            {
                "schema_version": 1,
                "settings": good_settings,
                "public_inbound": {
                    "sub_token": "validtoken1234567890",
                    "private_key": "priv",
                    "public_key": "pub",
                    "short_id": "abcd1234",
                    "users": {"us": "11111111-1111-4111-8111-111111111111"},
                    "subscriptions": many_subs,
                },
            },
        )
        self.assertEqual(code, 400)

        # /api/admin/password enforces rate limiting after repeated wrong current passwords
        for i in range(5):
            c, d, h = self.client.request(
                "POST",
                "/api/admin/password",
                {"current_password": "wrong-current-password", "new_password": "NewValidPassword123"},
            )
            self.assertEqual(c, 403)
            self.assertEqual(d.get("remaining_attempts"), 4 - i)
            if i == 4:
                self.assertIn("Retry-After", h)
                self.assertGreater(d.get("retry_after", 0), 0)
        c_blocked, d_blocked, h_blocked = self.client.request(
            "POST",
            "/api/admin/password",
            {"current_password": "wrong-current-password", "new_password": "NewValidPassword123"},
        )
        self.assertEqual(c_blocked, 429)
        self.assertIn("Retry-After", h_blocked)
        self.assertGreater(d_blocked.get("retry_after", 0), 0)

        # sub_server emits X-Content-Type-Options: nosniff
        sub_file = self.data_dir / "sub.txt"
        sub_file.write_text("dummy\n", encoding="utf-8")
        reloader = CertReloader(self.data_dir / "missing.pem", self.data_dir / "missing.key", check_interval=60.0)
        sub_srv = SubHTTPServer(
            ("127.0.0.1", 0),
            make_handler("/sub/testtoken1234567890", sub_file),
            cert_reloader=reloader,
        )
        sub_thread = threading.Thread(target=sub_srv.serve_forever, daemon=True)
        sub_thread.start()
        try:
            sconn = http.client.HTTPConnection("127.0.0.1", sub_srv.server_address[1], timeout=5)
            try:
                sconn.request("GET", "/sub/testtoken1234567890")
                sresp = sconn.getresponse()
                sresp.read()
                self.assertEqual(sresp.status, 200)
                self.assertEqual(sresp.getheader("X-Content-Type-Options"), "nosniff")
            finally:
                sconn.close()
        finally:
            sub_srv.shutdown()
            sub_srv.server_close()

    def test_security_pass2_redirects_auth_and_backup(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")

        import http.client
        import ssl

        self._login()

        # Generate and upload valid cert so Admin HTTPS can be enabled
        cert_file = self.data_dir / "sec2_fullchain.pem"
        key_file = self.data_dir / "sec2_privkey.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_file),
                "-out",
                str(cert_file),
                "-days",
                "2",
                "-subj",
                "/CN=127.0.0.1",
            ],
            check=True,
            capture_output=True,
        )
        code, _, _ = self.client.request(
            "PUT",
            "/api/tls/upload",
            {
                "fullchain_pem": cert_file.read_text(encoding="utf-8"),
                "privkey_pem": key_file.read_text(encoding="utf-8"),
            },
        )
        self.assertEqual(code, 200)
        code, _, _ = self.client.request("PUT", "/api/tls/auto-renew", {"admin_https": True})
        self.assertEqual(code, 200)

        port = self.server.server_address[1]
        # Backslash path /\evil.com must normalize to "/" and Host 0.0.0.0:<port> must fall back
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/\\evil.com", headers={"Host": f"0.0.0.0:{port}"})
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 307)
            self.assertEqual(resp.getheader("Location"), f"https://127.0.0.1:{port}/")
        finally:
            conn.close()

        # Disable Admin HTTPS to continue API tests over HTTP
        ctx = ssl._create_unverified_context()
        hconn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
        try:
            hconn.request(
                "PUT",
                "/api/tls/auto-renew",
                body=json.dumps({"admin_https": False}),
                headers={
                    "Content-Type": "application/json",
                    "Cookie": self.client.cookie,
                    "X-CSRF-Token": self.client.csrf,
                },
            )
            hresp = hconn.getresponse()
            hresp.read()
            self.assertEqual(hresp.status, 200)
        finally:
            hconn.close()

        # PUT /api/auth rejects username containing ':' or CR/LF and password containing CR/LF
        for bad_users in (
            [{"username": "alice:bob", "password": "validpassword"}],
            [{"username": "alice\r\n", "password": "validpassword"}],
            [{"username": "ali\r\nce", "password": "validpassword"}],
            [{"username": "alice", "password": "bad\r\npassword"}],
        ):
            code, _, _ = self.client.request("PUT", "/api/auth", {"users": bad_users})
            self.assertEqual(code, 400, msg=f"Should reject {bad_users}")

        # POST /api/backup/restore rejects invalid short_id, user UUID, and domain
        good_settings = {
            "domain": "127.0.0.1",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "auto",
            "regions": [
                {
                    "tag": "us",
                    "lan_port": 20811,
                    "remark": "us",
                    "sub_url": "https://example.invalid/sub",
                }
            ],
        }
        base_pub = {
            "domain": "127.0.0.1",
            "sni": "www.apple.com",
            "vless_port": 20820,
            "sub_port": 20880,
            "sub_token": "validtoken1234567890",
            "private_key": "privkey_value",
            "public_key": "pubkey_value",
            "short_id": "abcd1234",
            "users": {"us": "11111111-1111-4111-8111-111111111111"},
        }
        for overrides in (
            {"short_id": "not-hex!"},
            {"users": {"us": "not-a-uuid"}},
            {"domain": "bad host name"},
        ):
            bad_pub = {**base_pub, **overrides}
            code, _, _ = self.client.request(
                "POST",
                "/api/backup/restore",
                {
                    "schema_version": 1,
                    "settings": good_settings,
                    "public_inbound": bad_pub,
                },
            )
            self.assertEqual(code, 400, msg=f"Should reject public_inbound override {overrides}")

        # Backup restore with tls_prefs.admin_https=True immediately syncs live server TLS state
        self.assertFalse(self.server.is_tls_active())
        sub_file = self.data_dir / "us_restore.txt"
        sub_file.write_text("anytls://pw@192.0.2.10:443?sni=a.example.com#US\n", encoding="utf-8")
        restore_settings = {
            **good_settings,
            "regions": [
                {
                    "tag": "us",
                    "lan_port": 20811,
                    "remark": "us",
                    "sub_url": sub_file.as_uri(),
                }
            ],
        }
        code, res, _ = self.client.request(
            "POST",
            "/api/backup/restore",
            {
                "schema_version": 1,
                "settings": restore_settings,
                "tls_prefs": {"admin_https": True},
            },
        )
        self.assertEqual(code, 200, msg=res)
        self.assertTrue(res.get("admin_https_active"))
        self.assertTrue(self.server.is_tls_active())
        # Turn off via server helper so tearDown stays tidy
        self.server.set_admin_https(False)

    def test_v06_dns_providers_and_notifications_apis(self) -> None:
        from unittest import mock

        self._login()

        # Unknown DNS provider rejected
        code, _, _ = self.client.request(
            "PUT", "/api/tls/dns", {"provider": "unknown_dns", "credentials": {"a": "b"}}
        )
        self.assertEqual(code, 400)

        # Save Cloudflare credentials via /api/tls/dns and verify masked GET /api/tls
        code, res, _ = self.client.request(
            "PUT",
            "/api/tls/dns",
            {"provider": "cloudflare", "credentials": {"CF_Token": "cf_api_token_abcdef1234"}},
        )
        self.assertEqual(code, 200, msg=res)
        self.assertEqual(res["dns"]["provider"], "cloudflare")
        self.assertTrue(res["dns"]["configured"])
        self.assertNotIn("cf_api_token_abcdef1234", json.dumps(res))

        code, tls_data, _ = self.client.request("GET", "/api/tls")
        self.assertEqual(code, 200)
        self.assertEqual(tls_data["dns"]["provider"], "cloudflare")
        self.assertNotIn("cf_api_token_abcdef1234", json.dumps(tls_data))

        # Legacy /api/tls/alidns still works and mirrors alidns.env
        code, ali_res, _ = self.client.request(
            "PUT",
            "/api/tls/alidns",
            {"ali_key": "LTAI_COMPAT_1111", "ali_secret": "SECRET_COMPAT_2222"},
        )
        self.assertEqual(code, 200, msg=ali_res)
        self.assertTrue((self.data_dir / "alidns.env").is_file())
        self.assertEqual(ali_res["dns"]["provider"], "alidns")

        # Notifications API: reject SSRF target, accept HTTPS public target, mask secrets, test dispatch
        code, _, _ = self.client.request(
            "PUT",
            "/api/notifications",
            {
                "enabled": True,
                "cooldown_minutes": 30,
                "channels": {"webhook": {"enabled": True, "url": "http://127.0.0.1:8080/hook"}},
            },
        )
        self.assertEqual(code, 400)

        import socket
        orig_getaddrinfo = socket.getaddrinfo

        def _fake_gai(host, port, *args, **kwargs):
            if host == "hooks.example.com":
                return [(2, 1, 6, "", ("93.184.216.34", 443))]
            return orig_getaddrinfo(host, port, *args, **kwargs)

        with mock.patch("app.notifier.socket.getaddrinfo", side_effect=_fake_gai):
            code, saved_n, _ = self.client.request(
                "PUT",
                "/api/notifications",
                {
                    "enabled": True,
                    "cooldown_minutes": 30,
                    "events": {"sync_fallback": True, "admin_lockout": True},
                    "channels": {
                        "webhook": {
                            "enabled": True,
                            "url": "https://hooks.example.com/relay-alert",
                            "bearer_token": "bearer_secret_xyz",
                        }
                    },
                },
            )
        self.assertEqual(code, 200, msg=saved_n)
        self.assertNotIn("bearer_secret_xyz", json.dumps(saved_n))
        self.assertNotIn("relay-alert", json.dumps(saved_n))

        code, got_n, _ = self.client.request("GET", "/api/notifications")
        self.assertEqual(code, 200)
        self.assertTrue(got_n["enabled"])
        self.assertTrue(got_n["channels"]["webhook"]["has_bearer_token"])

        with mock.patch("app.notifier._post_json", return_value=(True, "")):
            code, test_n, _ = self.client.request("POST", "/api/notifications/test", {})
        self.assertEqual(code, 200, msg=test_n)
        self.assertTrue(test_n["ok"])
        self.assertTrue(test_n["results"]["webhook"]["ok"])

    def test_v07_telemetry_proxy_switch_and_subscription_governance(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")
        from unittest import mock

        self._login()
        us_file = self.data_dir / "us_v07.txt"
        us_file.write_text(
            "anytls://p1@192.0.2.61:443?sni=a.example.com#US-1\n"
            "anytls://p2@192.0.2.62:443?sni=b.example.com#US-2\n",
            encoding="utf-8",
        )
        settings = {
            "domain": "relay.mydomain.org",
            "acme_email": "ops@mydomain.org",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "clash_api_port": 20891,
            "regions": [
                {
                    "tag": "us",
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": us_file.as_uri(),
                    "protocols": ["anytls"],
                    "top_n": 2,
                }
            ],
        }
        code, _, _ = self.client.request("PUT", "/api/settings", {"settings": settings})
        self.assertEqual(code, 200)

        # Config preview must redact experimental.clash_api.secret
        code, prev, _ = self.client.request("GET", "/api/config/preview")
        self.assertEqual(code, 200)
        prev_cfg = json.loads(prev["config_json"])
        self.assertEqual(prev_cfg["experimental"]["clash_api"]["secret"], "<redacted>")

        # Create custom subscription with expiry + traffic limit
        code, created, _ = self.client.request(
            "POST",
            "/api/subscriptions",
            {
                "name": "Friend",
                "include_auto": False,
                "regions": ["us"],
                "enabled": True,
                "expires_at": "2030-01-01",
                "traffic_limit_gb": 50.5,
            },
        )
        self.assertEqual(code, 201, msg=created)
        sub = created["subscription"]
        self.assertEqual(sub["expires_at"], "2030-01-01T23:59:59Z")
        self.assertEqual(sub["traffic_limit_gb"], 50.5)

        # Mock clash_api calls for /api/telemetry, /api/proxies/delay, /api/proxies/select
        with (
            mock.patch(
                "app.admin_server.clash_get_connections",
                return_value={"uploadTotal": 1024, "downloadTotal": 4096, "connections": []},
            ),
            mock.patch(
                "app.admin_server.clash_get_proxies",
                return_value={
                    "proxies": {
                        "us": {"type": "Selector", "now": "us#1", "all": ["us#1", "us#2"]},
                        "us#1": {"type": "AnyTLS", "history": [{"delay": 120}]},
                        "us#2": {"type": "AnyTLS", "history": [{"delay": 75}]},
                    }
                },
            ),
        ):
            code, tel, _ = self.client.request("GET", "/api/telemetry")
            self.assertEqual(code, 200)
            self.assertTrue(tel["available"])
            self.assertTrue(tel["regions"]["us"]["selectable"])

        with mock.patch("app.admin_server.clash_measure_delay", return_value=88):
            code, del_res, _ = self.client.request("POST", "/api/proxies/delay", {"tag": "us"})
            self.assertEqual(code, 200)
            self.assertEqual(del_res["delays"]["us"], 88)

        with mock.patch("app.admin_server.clash_select_proxy") as mock_sel:
            code, sel_res, _ = self.client.request(
                "PUT", "/api/proxies/select", {"group": "us", "candidate": "us#2"}
            )
            self.assertEqual(code, 200, msg=sel_res)
            mock_sel.assert_called_once()

    def test_v08_detour_hy2_and_domain_rules_apis(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")
        from unittest import mock
        self._login()

        # Generate and upload valid cert so public_hy2_enabled can turn on
        cert_file = self.data_dir / "hy2_full.pem"
        key_file = self.data_dir / "hy2_key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_file),
                "-out",
                str(cert_file),
                "-days",
                "1",
                "-subj",
                "/CN=relay.mydomain.org",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        code, _, _ = self.client.request(
            "PUT",
            "/api/tls/upload",
            {
                "fullchain_pem": cert_file.read_text(encoding="utf-8"),
                "privkey_pem": key_file.read_text(encoding="utf-8"),
            },
        )
        self.assertEqual(code, 200)

        us_file = self.data_dir / "us_v08.txt"
        us_file.write_text("anytls://p1@192.0.2.71:443?sni=a.example.com#US-1\n", encoding="utf-8")
        settings = {
            "domain": "relay.mydomain.org",
            "acme_email": "ops@mydomain.org",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "public_hy2_enabled": True,
            "public_hy2_port": 20821,
            "public_hy2_up_mbps": 100,
            "public_hy2_down_mbps": 100,
            "exit_nodes": [
                {
                    "id": "res-us",
                    "remark": "US Exit",
                    "type": "socks",
                    "server": "203.0.113.88",
                    "server_port": 1080,
                    "username": "eu",
                    "password": "exit_secret_password",
                }
            ],
            "route_rules": [
                {
                    "id": "ai",
                    "name": "AI",
                    "enabled": True,
                    "domains": ["openai.com"],
                    "outbound": "us",
                }
            ],
            "regions": [
                {
                    "tag": "us",
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": us_file.as_uri(),
                    "protocols": ["anytls"],
                    "detour_exit": "res-us",
                }
            ],
        }
        code, res, _ = self.client.request("PUT", "/api/settings", {"settings": settings})
        self.assertEqual(code, 200, msg=res)

        # /api/config/preview redacts exit node & Hy2 passwords
        code, prev, _ = self.client.request("GET", "/api/config/preview")
        self.assertEqual(code, 200)
        self.assertNotIn("exit_secret_password", prev["config_json"])

        # /api/export reports hy2_enabled without leaking raw hy2 passwords
        code, exp, _ = self.client.request("GET", "/api/export")
        self.assertEqual(code, 200)
        self.assertTrue(exp["public_info"]["hy2_enabled"])
        self.assertEqual(exp["public_info"]["hy2_port"], 20821)
        self.assertNotIn("hy2_users", json.dumps(exp["public_info"]))

        # /api/proxies/select allows us-hop group (rejects arbitrary group)
        with mock.patch("app.admin_server.clash_select_proxy") as mock_sel:
            code, _, _ = self.client.request(
                "PUT", "/api/proxies/select", {"group": "us-hop", "candidate": "us-hop#1"}
            )
            self.assertEqual(code, 200)
            mock_sel.assert_called_once()
        code, _, _ = self.client.request(
            "PUT", "/api/proxies/select", {"group": "bad-group", "candidate": "x"}
        )
        self.assertEqual(code, 400)

    def test_phase23_telemetry_no_double_count_status_selector_backup_hy2_and_gzip(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")
        import gzip
        import http.client
        from unittest import mock

        from app.quota_store import get_sub_month_usage

        self._login()

        # Upload self-signed cert so public_hy2_enabled can be enabled
        cert_file = self.data_dir / "p23_full.pem"
        key_file = self.data_dir / "p23_key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_file),
                "-out",
                str(cert_file),
                "-days",
                "1",
                "-subj",
                "/CN=relay.mydomain.org",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        code, _, _ = self.client.request(
            "PUT",
            "/api/tls/upload",
            {
                "fullchain_pem": cert_file.read_text(encoding="utf-8"),
                "privkey_pem": key_file.read_text(encoding="utf-8"),
            },
        )
        self.assertEqual(code, 200)

        us_file = self.data_dir / "us_p23.txt"
        us_file.write_text(
            "anytls://p1@192.0.2.81:443?sni=a.example.com#US-1\n"
            "anytls://p2@192.0.2.82:443?sni=b.example.com#US-2\n",
            encoding="utf-8",
        )
        settings = {
            "domain": "relay.mydomain.org",
            "acme_email": "ops@mydomain.org",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "public_hy2_enabled": True,
            "public_hy2_port": 20821,
            "regions": [
                {
                    "tag": "us",
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": us_file.as_uri(),
                    "protocols": ["anytls"],
                    "top_n": 2,
                }
            ],
        }
        code, res, _ = self.client.request("PUT", "/api/settings", {"settings": settings})
        self.assertEqual(code, 200, msg=res)

        # GET /api/status resolves selector upstream server/port
        code, st, _ = self.client.request("GET", "/api/status")
        self.assertEqual(code, 200)
        us_up = next(u for u in st["upstreams"] if u["tag"] == "us")
        self.assertEqual(us_up["server"], "192.0.2.81")
        self.assertEqual(us_up["server_port"], 443)
        self.assertIn("selector", us_up["protocol"])

        # GET /api/export labels interleaved VLESS + Hysteria2 share links accurately
        code, exp, _ = self.client.request("GET", "/api/export")
        self.assertEqual(code, 200)
        links = exp["share_links"]
        self.assertEqual(len(links), 4)
        self.assertEqual(
            [(x["tag"], x["protocol"]) for x in links],
            [
                ("auto", "vless"),
                ("auto", "hysteria2"),
                ("us", "vless"),
                ("us", "hysteria2"),
            ],
        )

        # GET /api/telemetry must NOT write or double-count sub_usage in metrics.db
        with (
            mock.patch(
                "app.admin_server.clash_get_connections",
                return_value={
                    "uploadTotal": 5000,
                    "downloadTotal": 9000,
                    "connections": [
                        {"id": "c1", "upload": 1234, "download": 5678, "metadata": {"user": "sub_12345678:us"}},
                    ],
                },
            ),
            mock.patch("app.admin_server.clash_get_proxies", return_value={"proxies": {}}),
        ):
            code, tel, _ = self.client.request("GET", "/api/telemetry")
            self.assertEqual(code, 200)
            self.assertTrue(tel["available"])
        self.assertEqual(get_sub_month_usage(self.data_dir, "sub_12345678"), (0, 0))

        # Backup & restore preserves hy2_users, expires_at, traffic_limit_gb, disabled_reason
        code, created, _ = self.client.request(
            "POST",
            "/api/subscriptions",
            {
                "name": "QuotaSub",
                "include_auto": False,
                "regions": ["us"],
                "enabled": True,
                "expires_at": "2031-06-15",
                "traffic_limit_gb": 12.5,
            },
        )
        self.assertEqual(code, 201, msg=created)
        code, backup, _ = self.client.request("GET", "/api/backup")
        self.assertEqual(code, 200)
        orig_pub = backup["public_inbound"]
        orig_sub = orig_pub["subscriptions"][0]
        orig_sub["disabled_reason"] = "quota_exceeded"
        orig_sub["enabled"] = False
        code, r_res, _ = self.client.request("POST", "/api/backup/restore", {"backup": backup})
        self.assertEqual(code, 200, msg=r_res)
        restored_pub = json.loads((self.data_dir / "public_inbound.json").read_text(encoding="utf-8"))
        self.assertEqual(restored_pub["hy2_users"], orig_pub["hy2_users"])
        restored_sub = restored_pub["subscriptions"][0]
        self.assertEqual(restored_sub["hy2_users"], orig_sub["hy2_users"])
        self.assertEqual(restored_sub["expires_at"], "2031-06-15T23:59:59Z")
        self.assertEqual(restored_sub["traffic_limit_gb"], 12.5)
        self.assertEqual(restored_sub["disabled_reason"], "quota_exceeded")

        # Static ETag / 304 + gzip and JSON gzip
        port = self.server.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/app.js", headers={"Accept-Encoding": "gzip"})
            r_js = conn.getresponse()
            js_gz = r_js.read()
            self.assertEqual(r_js.status, 200)
            self.assertEqual(r_js.getheader("Content-Encoding"), "gzip")
            etag = r_js.getheader("ETag")
            self.assertTrue(etag)
            self.assertIn("switchTab", gzip.decompress(js_gz).decode("utf-8"))

            conn.request("GET", "/app.js", headers={"If-None-Match": etag, "Accept-Encoding": "gzip"})
            r_304 = conn.getresponse()
            r_304.read()
            self.assertEqual(r_304.status, 304)
            self.assertIsNone(r_304.getheader("Content-Length"))

            # Weak W/<etag> match also returns 304 without Content-Length
            conn.request("GET", "/app.js", headers={"If-None-Match": f"W/{etag}", "Accept-Encoding": "gzip"})
            r_304w = conn.getresponse()
            r_304w.read()
            self.assertEqual(r_304w.status, 304)
            self.assertIsNone(r_304w.getheader("Content-Length"))

            # Accept-Encoding: gzip;q=0 must NOT return gzip
            conn.request("GET", "/app.js", headers={"Accept-Encoding": "gzip;q=0"})
            r_q0 = conn.getresponse()
            raw_q0 = r_q0.read()
            self.assertEqual(r_q0.status, 200)
            self.assertIsNone(r_q0.getheader("Content-Encoding"))
            self.assertIn(b"switchTab", raw_q0)

            conn.request(
                "GET",
                "/api/export",
                headers={
                    "Cookie": self.client.cookie,
                    "Accept-Encoding": "gzip",
                },
            )
            r_exp = conn.getresponse()
            exp_gz = r_exp.read()
            self.assertEqual(r_exp.status, 200)
            self.assertEqual(r_exp.getheader("Content-Encoding"), "gzip")
            self.assertTrue(json.loads(gzip.decompress(exp_gz).decode("utf-8"))["ready"])

            # Reusing a plain HTTP/1.1 keep-alive connection after TLS activates returns 426
            self.server.set_admin_https(True)
            try:
                conn.request("GET", "/api/me", headers={"Cookie": self.client.cookie})
                r_426 = conn.getresponse()
                r_426.read()
                self.assertEqual(r_426.status, 426)
            finally:
                self.server.set_admin_https(False)
        finally:
            conn.close()

    def test_perf_caches_invalidation_and_selector_probe(self) -> None:
        import gzip
        import http.client
        import socket

        from app.admin_helpers import tcp_open_many
        from app.cli import _http_status

        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")

        # Seed a minimal config via /api/settings
        sub_file = self.data_dir / "perf_up.txt"
        sub_file.write_text(
            "anytls://pw@192.0.2.30:8443?sni=perf.example.com&insecure=1#Perf-US\n",
            encoding="utf-8",
        )
        self._login()
        code, resp, _ = self.client.request(
            "PUT",
            "/api/settings",
            {
                "domain": "relay.example.com",
                "sni": "www.apple.com",
                "public_vless_port": 20820,
                "sub_port": 20880,
                "lan_auto_port": 20810,
                "lan_auto_remark": "relay-auto",
                "regions": [
                    {
                        "tag": "us",
                        "enabled": True,
                        "remark": "relay-US",
                        "lan_port": 20811,
                        "sub_url": sub_file.as_uri(),
                        "protocols": ["anytls"],
                    }
                ],
            },
        )
        self.assertEqual(code, 200, msg=resp)

        port = self.server.server_address[1]
        # tcp_open_many accurately detects open admin port and closed ephemeral port
        closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed_sock.bind(("127.0.0.1", 0))
        closed_port = closed_sock.getsockname()[1]
        closed_sock.close()
        probe_res = tcp_open_many("127.0.0.1", [port, closed_port], timeout=0.5)
        self.assertTrue(probe_res[port])
        self.assertFalse(probe_res[closed_port])

        # _http_status works over raw socket HTTP
        self.assertEqual(_http_status(f"http://127.0.0.1:{port}/api/me", timeout=2.0), 200)
        self.assertEqual(_http_status(f"http://127.0.0.1:{port}/no-such-route", timeout=2.0), 404)

        # /api/export cache returns identical data and invalidates when public_inbound.json changes
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/api/export", headers={"Cookie": self.client.cookie, "Accept-Encoding": "gzip"})
            r1 = conn.getresponse()
            d1 = json.loads(gzip.decompress(r1.read()).decode("utf-8"))
            self.assertEqual(r1.status, 200)
            self.assertEqual(r1.getheader("Content-Encoding"), "gzip")

            conn.request("GET", "/api/export", headers={"Cookie": self.client.cookie, "Accept-Encoding": "gzip"})
            r2 = conn.getresponse()
            d2 = json.loads(gzip.decompress(r2.read()).decode("utf-8"))
            self.assertEqual(r2.status, 200)
            self.assertEqual(d1["public_sub_url"], d2["public_sub_url"])

            pub_path = self.data_dir / "public_inbound.json"
            pub_obj = json.loads(pub_path.read_text(encoding="utf-8"))
            pub_obj["sub_token"] = "RotatedCacheToken1234567890"
            pub_path.write_text(json.dumps(pub_obj, indent=2), encoding="utf-8")

            conn.request("GET", "/api/export", headers={"Cookie": self.client.cookie, "Accept-Encoding": "gzip"})
            r3 = conn.getresponse()
            d3 = json.loads(gzip.decompress(r3.read()).decode("utf-8"))
            self.assertEqual(r3.status, 200)
            self.assertIn("RotatedCacheToken1234567890", d3["public_sub_url"])
        finally:
            conn.close()

        # /api/logs cache invalidates immediately when relay.log grows
        from app.settings import get_log_file

        log_path = get_log_file()
        old_log_bytes = log_path.read_bytes() if log_path.is_file() else None
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_path.write_text("line-one\nline-two\n", encoding="utf-8")
            c1, l1, _ = self.client.request("GET", "/api/logs?tail=200")
            self.assertEqual(c1, 200)
            self.assertEqual(l1["lines"], ["line-one", "line-two"])
            log_path.write_text("line-one\nline-two\nline-three\n", encoding="utf-8")
            c2, l2, _ = self.client.request("GET", "/api/logs?tail=200")
            self.assertEqual(c2, 200)
            self.assertEqual(l2["lines"], ["line-one", "line-two", "line-three"])
        finally:
            if old_log_bytes is None:
                log_path.unlink(missing_ok=True)
            else:
                log_path.write_bytes(old_log_bytes)

        # Immutable icon cache header
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/favicon.svg")
            ri = conn.getresponse()
            ri.read()
            self.assertEqual(ri.status, 200)
            self.assertIn("max-age=86400", ri.getheader("Cache-Control", ""))
        finally:
            conn.close()

    def test_security_audit_host_origin_revocation_headers_and_secrets(self) -> None:
        import http.client
        import os
        import threading

        import app.sub_server as sub_srv_mod
        from app.admin_auth import verify_password

        port = self.server.server_address[1]
        # 1. Overlength password rejected immediately without PBKDF2
        self.assertFalse(verify_password(self.data_dir, "A" * 300))

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            # 2. DNS rebinding blocked with 421 Misdirected Request
            conn.request("GET", "/api/me", headers={"Host": "evil.example.com"})
            r_reb = conn.getresponse()
            r_reb.read()
            self.assertEqual(r_reb.status, 421)
        finally:
            conn.close()

        # 3. ADMIN_ALLOWED_HOSTS allowlists explicit reverse-proxy hostname
        old_allowed = os.environ.get("ADMIN_ALLOWED_HOSTS")
        os.environ["ADMIN_ALLOWED_HOSTS"] = "panel.internal.test"
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/api/me", headers={"Host": "panel.internal.test:20890"})
                r_ok = conn.getresponse()
                r_ok.read()
                self.assertEqual(r_ok.status, 200)
                csp = r_ok.getheader("Content-Security-Policy", "")
                self.assertIn("frame-ancestors 'none'", csp)
                self.assertIn("base-uri 'none'", csp)
                self.assertIn("object-src 'none'", csp)
                self.assertTrue(r_ok.getheader("Permissions-Policy"))
            finally:
                conn.close()
        finally:
            if old_allowed is None:
                os.environ.pop("ADMIN_ALLOWED_HOSTS", None)
            else:
                os.environ["ADMIN_ALLOWED_HOSTS"] = old_allowed

        # 4. Cross-origin login & Sec-Fetch-Site: cross-site rejected with 403 (closing keep-alive to prevent desync)
        for bad_hdrs in (
            {"Content-Type": "application/json", "Origin": "https://evil.example.com"},
            {"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"},
        ):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("POST", "/api/login", body=json.dumps({"password": "wrong"}), headers=bad_hdrs)
                r_bad = conn.getresponse()
                r_bad.read()
                self.assertEqual(r_bad.status, 403, msg=bad_hdrs)
            finally:
                conn.close()

        # 5. Server-side session revocation on logout, no gzip on /api/backup and /api/auth,
        #    and safe HTTP/1.1 keep-alive reuse when POST sends JSON body "{}"
        self._login()
        saved_cookie = self.client.cookie
        saved_csrf = self.client.csrf
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            for secret_ep in ("/api/backup", "/api/auth"):
                conn.request(
                    "GET",
                    secret_ep,
                    headers={"Cookie": saved_cookie, "Accept-Encoding": "gzip"},
                )
                rs = conn.getresponse()
                rs.read()
                self.assertEqual(rs.status, 200)
                self.assertIsNone(rs.getheader("Content-Encoding"), secret_ep)
        finally:
            conn.close()

        conn_doc = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn_doc.request(
                "POST",
                "/api/doctor",
                body="{}",
                headers={
                    "Cookie": saved_cookie,
                    "X-CSRF-Token": saved_csrf,
                    "Content-Type": "application/json",
                },
            )
            r_doc = conn_doc.getresponse()
            r_doc.read()
            self.assertEqual(r_doc.status, 200)
            self.assertEqual(r_doc.getheader("Connection"), "close")
            conn_doc.request("GET", "/api/me", headers={"Cookie": saved_cookie})
            r_me = conn_doc.getresponse()
            r_me.read()
            self.assertEqual(r_me.status, 200)
        finally:
            conn_doc.close()

        conn_out = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn_out.request(
                "POST",
                "/api/logout",
                body="{}",
                headers={
                    "Cookie": saved_cookie,
                    "X-CSRF-Token": saved_csrf,
                    "Content-Type": "application/json",
                },
            )
            r_out = conn_out.getresponse()
            r_out.read()
            self.assertEqual(r_out.status, 200)
            # Replaying old cookie after logout on the same HTTPConnection MUST return 401 (never 501)
            conn_out.request("GET", "/api/settings", headers={"Cookie": saved_cookie})
            r_replay = conn_out.getresponse()
            r_replay.read()
            self.assertEqual(r_replay.status, 401)
        finally:
            conn_out.close()

        # 6. sub_server emits full security headers on 200 and 404
        (self.data_dir / "sub.txt").write_text("YWJj\n", encoding="utf-8")
        reloader = sub_srv_mod.CertReloader(
            self.data_dir / "certs" / "missing.pem",
            self.data_dir / "certs" / "missing.key",
        )
        sub_srv = sub_srv_mod.ReusableThreadingHTTPServer(
            ("127.0.0.1", 0),
            sub_srv_mod.make_handler("/sub/sec_hdr_tok_1234", self.data_dir / "sub.txt"),
            reloader,
        )
        sub_port = sub_srv.server_address[1]
        t = threading.Thread(target=sub_srv.serve_forever, daemon=True)
        t.start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", sub_port, timeout=5)
            try:
                for p, exp_status in (("/sub/sec_hdr_tok_1234", 200), ("/missing", 404)):
                    c.request("GET", p)
                    rr = c.getresponse()
                    rr.read()
                    self.assertEqual(rr.status, exp_status)
                    self.assertEqual(rr.getheader("X-Content-Type-Options"), "nosniff")
                    self.assertEqual(rr.getheader("X-Frame-Options"), "DENY")
                    self.assertEqual(rr.getheader("Referrer-Policy"), "no-referrer")
                    self.assertEqual(rr.getheader("Content-Security-Policy"), "default-src 'none'")
            finally:
                c.close()
        finally:
            sub_srv.shutdown()
            sub_srv.server_close()


if __name__ == "__main__":
    unittest.main()
