"""Unit and integration tests for M0 desktop runtime integration."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

import app.admin_server as admin_server_mod
import app.cli as cli_mod
import app.supervisor as supervisor_mod
from app.admin_auth import DesktopExchangeStore
from app.supervisor import ExternalSingBoxRunner, LogTee, _is_sub_server_enabled
from app.supervisor_control import CONTROL_FILENAME, SupervisorControlServer, notify_supervisor

DESKTOP_TOKEN = "d" * 40


class _FakeLogger:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def write(self, msg: str) -> None:
        self.lines.append(msg)


def _start_mock_external_singbox(expected_token: str):
    state: dict[str, Any] = {"running": False, "pid": None, "calls": []}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _auth_ok(self) -> bool:
            return self.headers.get("Authorization", "") == f"Bearer {expected_token}"

        def do_POST(self) -> None:
            if not self._auth_ok():
                self._send(401, {"error": "unauthorized"})
                return
            state["calls"].append(("POST", self.path))
            if self.path == "/singbox/start":
                state["running"] = True
                state["pid"] = 12345
                self._send(200, {"running": True, "pid": 12345})
            elif self.path == "/singbox/restart":
                state["running"] = True
                state["pid"] = 23456
                self._send(200, {"running": True, "pid": 23456})
            elif self.path == "/singbox/stop":
                state["running"] = False
                state["pid"] = None
                self._send(200, {"running": False, "pid": None})
            else:
                self._send(404, {"error": "not_found"})

        def do_GET(self) -> None:
            if not self._auth_ok():
                self._send(401, {"error": "unauthorized"})
                return
            state["calls"].append(("GET", self.path))
            if self.path == "/singbox/status":
                self._send(200, {"running": state["running"], "pid": state["pid"]})
            else:
                self._send(404, {"error": "not_found"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, state


def _http_req(
    port: int,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        hdrs = dict(headers or {})
        hdrs.setdefault("Host", f"127.0.0.1:{port}")
        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
            hdrs["Content-Length"] = str(len(payload))
        elif method == "POST":
            hdrs.setdefault("Content-Length", "0")
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


class ExternalSingBoxRunnerTests(unittest.TestCase):
    def test_valid_loopback_lifecycle_and_auth(self) -> None:
        server, thread, state = _start_mock_external_singbox("ext-secret-token")
        port = int(server.server_address[1])
        logger = _FakeLogger()
        try:
            runner = ExternalSingBoxRunner(
                f"http://127.0.0.1:{port}", "ext-secret-token", logger=logger
            )
            self.assertIsNone(runner.pid)

            runner.start()
            self.assertEqual(runner.pid, 12345)

            runner.restart()
            self.assertEqual(runner.pid, 23456)

            state["pid"] = 34567
            runner.poll_and_recover()
            self.assertEqual(runner.pid, 34567)

            runner.stop(timeout=1.0)
            self.assertIsNone(runner.pid)

            self.assertEqual(
                state["calls"],
                [
                    ("POST", "/singbox/start"),
                    ("POST", "/singbox/restart"),
                    ("GET", "/singbox/status"),
                    ("POST", "/singbox/stop"),
                ],
            )

            bad_runner = ExternalSingBoxRunner(
                f"http://127.0.0.1:{port}", "wrong-token", logger=logger
            )
            with self.assertRaises(RuntimeError):
                bad_runner.start()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

    def test_rejects_invalid_urls_and_tokens(self) -> None:
        logger = _FakeLogger()
        bad_urls = [
            "",
            "https://127.0.0.1:12345",
            "http://0.0.0.0:12345",
            "http://192.168.1.10:12345",
            "http://localhost:12345",
            "http://example.com:12345",
            "http://127.0.0.1:12345/api",
            "http://127.0.0.1:12345?x=1",
            "http://127.0.0.1:12345#frag",
            "http://user:pass@127.0.0.1:12345",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:70000",
        ]
        for url in bad_urls:
            with self.subTest(url=url), self.assertRaises(ValueError):
                ExternalSingBoxRunner(url, "valid-token", logger=logger)

        for bad_tok in ("", "   ", "bad token", "bad\ntoken"):
            with self.subTest(token=bad_tok), self.assertRaises(ValueError):
                ExternalSingBoxRunner("http://127.0.0.1:12345", bad_tok, logger=logger)


class SupervisorControlMappingTests(unittest.TestCase):
    def test_all_actions_trigger_expected_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rt = Path(tmp)
            events = {
                "reload_singbox": threading.Event(),
                "full_reload": threading.Event(),
                "resync": threading.Event(),
                "shutdown": threading.Event(),
            }
            ctrl = SupervisorControlServer(runtime_dir=rt, events=events)
            ctrl.start()
            try:
                self.assertTrue((rt / CONTROL_FILENAME).is_file())
                for action, ev in events.items():
                    self.assertFalse(ev.is_set())
                    ok = notify_supervisor(action, runtime_dir=rt, pid_file=rt / "missing.pid")
                    self.assertTrue(ok, msg=f"action={action} failed")
                    self.assertTrue(ev.is_set(), msg=f"event for {action} not set")
            finally:
                ctrl.stop()
            self.assertFalse((rt / CONTROL_FILENAME).exists())

    def test_log_tee_copy_truncate_fallback_on_permission_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "relay.log"
            tee = LogTee(log_path)
            try:
                big_line = "x" * 2048
                with contextlib.redirect_stdout(io.StringIO()):
                    for _ in range(30):
                        tee.write(big_line)
                    with (
                        mock.patch.object(supervisor_mod, "LOG_MAX_BYTES", 4096),
                        mock.patch.object(
                            supervisor_mod,
                            "atomic_replace_retry",
                            side_effect=PermissionError("locked by reader"),
                        ),
                    ):
                        tee.write(big_line)
                self.assertTrue(log_path.is_file())
                self.assertLessEqual(log_path.stat().st_size, 4096)
            finally:
                tee.close()


class DesktopAuthEndpointsTests(unittest.TestCase):
    def _start_admin(self, data_dir: Path, *, admin_host: str, env_token: str | None):
        env_patch = {"RELAY_DESKTOP_AUTH_TOKEN": env_token or ""}
        with mock.patch.dict(os.environ, env_patch, clear=False):
            state = admin_server_mod.AdminState(
                data_dir, Path("/nonexistent/sing-box"), admin_host=admin_host
            )
        server = admin_server_mod.ReusableThreadingHTTPServer(
            ("127.0.0.1", 0),
            admin_server_mod.make_admin_handler(state),
            data_dir=data_dir,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread, state

    def test_fail_closed_gates_and_exchange_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            server, thread, state = self._start_admin(
                data_dir, admin_host="127.0.0.1", env_token=DESKTOP_TOKEN
            )
            port = int(server.server_address[1])
            try:
                # Gate 3: missing / wrong token
                code, hdrs, _ = _http_req(port, "POST", "/api/desktop/bootstrap", body={})
                self.assertEqual(code, 403)
                self.assertEqual(hdrs.get("cache-control"), "no-store")

                code, hdrs, _ = _http_req(
                    port,
                    "POST",
                    "/api/desktop/bootstrap",
                    body={},
                    headers={"X-Relay-Desktop-Token": "wrong" * 10},
                )
                self.assertEqual(code, 403)
                self.assertEqual(hdrs.get("cache-control"), "no-store")

                # Gate 2: forbidden forwarding headers
                for bad_hdr in (
                    "X-Forwarded-For",
                    "Forwarded",
                    "X-Real-IP",
                    "X-Forwarded-Host",
                    "X-Forwarded-Proto",
                ):
                    with self.subTest(header=bad_hdr):
                        code, hdrs, _ = _http_req(
                            port,
                            "POST",
                            "/api/desktop/bootstrap",
                            body={},
                            headers={
                                "X-Relay-Desktop-Token": DESKTOP_TOKEN,
                                bad_hdr: "10.0.0.1",
                            },
                        )
                        self.assertEqual(code, 403)
                        self.assertEqual(hdrs.get("cache-control"), "no-store")

                # Valid bootstrap (code mode)
                code, hdrs, raw = _http_req(
                    port,
                    "POST",
                    "/api/desktop/bootstrap",
                    body={},
                    headers={"X-Relay-Desktop-Token": DESKTOP_TOKEN},
                )
                self.assertEqual(code, 200)
                self.assertEqual(hdrs.get("cache-control"), "no-store")
                boot = json.loads(raw.decode("utf-8"))
                self.assertTrue(boot["ok"])
                ex_code = boot["exchange_code"]
                self.assertEqual(boot["expires_in"], 30)

                # Proxy header on exchange -> 403 (does not consume code)
                code, hdrs, _ = _http_req(
                    port,
                    "GET",
                    f"/api/desktop/exchange?code={ex_code}",
                    headers={"X-Forwarded-For": "203.0.113.9"},
                )
                self.assertEqual(code, 403)
                self.assertEqual(hdrs.get("cache-control"), "no-store")

                # Valid exchange -> 303 + HttpOnly SameSite=Strict cookie
                code, hdrs, _ = _http_req(
                    port, "GET", f"/api/desktop/exchange?code={ex_code}"
                )
                self.assertEqual(code, 303)
                self.assertEqual(hdrs.get("location"), "/")
                self.assertEqual(hdrs.get("cache-control"), "no-store")
                set_cookie = hdrs.get("set-cookie", "")
                self.assertIn("relay_session=", set_cookie)
                self.assertIn("HttpOnly", set_cookie)
                self.assertIn("SameSite=Strict", set_cookie)

                # /api/me reports auth_mode == "desktop"
                cookie_pair = set_cookie.split(";", 1)[0]
                code, _, raw = _http_req(
                    port, "GET", "/api/me", headers={"Cookie": cookie_pair}
                )
                self.assertEqual(code, 200)
                me = json.loads(raw.decode("utf-8"))
                self.assertTrue(me["authenticated"])
                self.assertEqual(me["auth_mode"], "desktop")
                self.assertTrue(me.get("csrf_token"))

                # Replay of same code -> 403
                code, hdrs, _ = _http_req(
                    port, "GET", f"/api/desktop/exchange?code={ex_code}"
                )
                self.assertEqual(code, 403)
                self.assertEqual(hdrs.get("cache-control"), "no-store")

                # Expired code -> 403
                fake_now = [100.0]
                state.desktop_exchange_store = DesktopExchangeStore(
                    ttl_seconds=30, clock=lambda: fake_now[0]
                )
                expired_code = state.desktop_exchange_store.issue_code()
                fake_now[0] = 131.0
                code, hdrs, _ = _http_req(
                    port, "GET", f"/api/desktop/exchange?code={expired_code}"
                )
                self.assertEqual(code, 403)
                self.assertEqual(hdrs.get("cache-control"), "no-store")

                # Valid bootstrap (session mode)
                code, hdrs, raw = _http_req(
                    port,
                    "POST",
                    "/api/desktop/bootstrap",
                    body={"mode": "session"},
                    headers={"X-Relay-Desktop-Token": DESKTOP_TOKEN},
                )
                self.assertEqual(code, 200)
                self.assertEqual(hdrs.get("cache-control"), "no-store")
                sess_body = json.loads(raw.decode("utf-8"))
                self.assertTrue(sess_body["ok"])
                self.assertEqual(sess_body["auth_mode"], "desktop")
                self.assertTrue(sess_body["csrf_token"])
                sess_cookie = hdrs.get("set-cookie", "")
                self.assertIn("relay_session=", sess_cookie)
                self.assertIn("HttpOnly", sess_cookie)
                self.assertIn("SameSite=Strict", sess_cookie)
                code, _, raw = _http_req(
                    port,
                    "GET",
                    "/api/me",
                    headers={"Cookie": sess_cookie.split(";", 1)[0]},
                )
                self.assertEqual(code, 200)
                me2 = json.loads(raw.decode("utf-8"))
                self.assertTrue(me2["authenticated"])
                self.assertEqual(me2["auth_mode"], "desktop")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)

    def test_wildcard_admin_host_hard_disables_desktop_auth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            server, thread, _ = self._start_admin(
                data_dir, admin_host="0.0.0.0", env_token=DESKTOP_TOKEN
            )
            port = int(server.server_address[1])
            try:
                code, hdrs, _ = _http_req(
                    port,
                    "POST",
                    "/api/desktop/bootstrap",
                    body={"mode": "session"},
                    headers={"X-Relay-Desktop-Token": DESKTOP_TOKEN},
                )
                self.assertEqual(code, 403)
                self.assertEqual(hdrs.get("cache-control"), "no-store")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)


class SubServerDisabledTests(unittest.TestCase):
    def _write_desktop_settings(self, data_dir: Path) -> dict[str, Any]:
        from app.settings import desktop_settings_template

        settings = desktop_settings_template()
        settings["regions"] = [
            {
                "tag": "us",
                "remark": "US",
                "sub_url": "https://example.com/sub",
                "lan_port": 21811,
                "enabled": True,
            }
        ]
        (data_dir / "settings.json").write_text(
            json.dumps(settings, indent=2), encoding="utf-8"
        )
        (data_dir / "config.json").write_text(json.dumps({}), encoding="utf-8")
        return settings

    def test_is_sub_server_enabled_helper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            self.assertTrue(_is_sub_server_enabled(d))
            (d / "settings.json").write_text(
                json.dumps({"sub_server_enabled": True}), encoding="utf-8"
            )
            self.assertTrue(_is_sub_server_enabled(d))
            (d / "settings.json").write_text(
                json.dumps({"sub_server_enabled": False}), encoding="utf-8"
            )
            self.assertFalse(_is_sub_server_enabled(d))

    def test_api_status_exposes_desktop_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            self._write_desktop_settings(d)
            with mock.patch.dict(
                os.environ, {"RELAY_DESKTOP_AUTH_TOKEN": DESKTOP_TOKEN}, clear=False
            ):
                state = admin_server_mod.AdminState(
                    d, Path("/nonexistent/sing-box"), admin_host="127.0.0.1"
                )
            server = admin_server_mod.ReusableThreadingHTTPServer(
                ("127.0.0.1", 0),
                admin_server_mod.make_admin_handler(state),
                data_dir=d,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            port = int(server.server_address[1])
            try:
                code, hdrs, _ = _http_req(
                    port,
                    "POST",
                    "/api/desktop/bootstrap",
                    body={"mode": "session"},
                    headers={"X-Relay-Desktop-Token": DESKTOP_TOKEN},
                )
                self.assertEqual(code, 200)
                cookie_pair = hdrs["set-cookie"].split(";", 1)[0]

                code, _, raw = _http_req(
                    port, "GET", "/api/status", headers={"Cookie": cookie_pair}
                )
                self.assertEqual(code, 200)
                status = json.loads(raw.decode("utf-8"))
                self.assertFalse(status["sub_server_enabled"])
                self.assertTrue(status["desktop_client_mode"])
                labels = [p["label"] for p in status["ports"]]
                self.assertNotIn("sub_server", labels)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)

    def test_cli_healthcheck_and_doctor_with_sub_server_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            settings = self._write_desktop_settings(d)
            fake_bin = d / "sing-box"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

            args = mock.Mock(data_dir=d)
            with (
                mock.patch.dict(os.environ, {"ADMIN_ENABLED": "false"}, clear=False),
                mock.patch.object(cli_mod, "_tcp_open", return_value=True) as tcp_mock,
                mock.patch.object(cli_mod, "_http_status") as http_mock,
            ):
                rc = cli_mod.cmd_healthcheck(args)
                self.assertEqual(rc, 0)
                tcp_mock.assert_called_once_with(
                    "127.0.0.1", int(settings["lan_auto_port"]), timeout=2.0
                )
                http_mock.assert_not_called()

            def _fake_run(cmd, **_kwargs):
                if "check" in cmd:
                    return mock.Mock(returncode=0, stdout="", stderr="")
                if cmd == ["curl", "-K", "-"]:
                    return mock.Mock(returncode=0, stdout="198.51.100.7\n", stderr="")
                raise AssertionError(f"Unexpected subprocess command: {cmd}")

            with (
                mock.patch("subprocess.run", side_effect=_fake_run),
                mock.patch.object(cli_mod, "_read_supervisor_pid", return_value=os.getpid()),
                mock.patch.object(cli_mod, "_tcp_open", return_value=True),
            ):
                checks = cli_mod.run_doctor_checks(d, fake_bin, lang="en")
            by_step = {c["step"]: c for c in checks}
            self.assertEqual(by_step[1]["status"], "ok")
            self.assertEqual(by_step[2]["status"], "ok")
            self.assertIn("sub_server disabled", by_step[2]["detail"])
            self.assertEqual(by_step[4]["status"], "ok")
            self.assertEqual(by_step[5]["status"], "ok")
            self.assertEqual(by_step[6]["status"], "ok")


if __name__ == "__main__":
    unittest.main()
