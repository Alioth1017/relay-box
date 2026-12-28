"""Comprehensive unit, API, concurrency, and security regression tests for relay-box v2.2.0."""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

from app import backup_sync, notifier
from app.admin_auth import ensure_admin_credentials
from app.admin_server import STATIC_FILES, create_server
from app.audit_log import list_audit_events
from app.config_history import list_settings_history, redact_settings_for_diff
from app.fetcher import _check_resolved_ip, _read_local_sub_file
from app.parsers.clash_yaml import parse_clash_yaml
from app.parsers.models import ParsedNode
from app.parsers.uri import parse_uri_line
from app.settings import (
    SUB_RULE_TEMPLATES,
    default_settings_template,
    validate_settings_dict,
    validate_telegram_bot_token,
)
from app.sub_exporter import (
    build_clash_yaml_from_nodes,
    build_loon_from_nodes,
    build_singbox_json_from_nodes,
    build_surge_from_nodes,
    build_uri_from_node,
)
from app.tg_bot import (
    TG_CONFLICT_BACKOFF_STEPS,
    TG_OFFSET_FILENAME,
    TelegramBotOps,
    load_tg_bot_offset,
    save_tg_bot_offset,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SING_BOX_BIN = Path("/usr/local/bin/sing-box")
ADMIN_PW = "TestV22Pass!"
FAKE_TG_TOKEN = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456"
FAKE_OPS_TOKEN = "987654321:zyxwvutsrqponmlkjihgfedcba9876543"
WG_PRIV = "oA6e6rY2wK1Q0yT+v7N2p9r5S3u1W8x0Z4b6d8f2h0k="
WG_PUB = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
WG_PSK = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="


def _make_settings(domain: str = "relay.example.org") -> dict:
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


def _start_admin_server(data_dir: Path):
    os.environ["ADMIN_PASSWORD"] = ADMIN_PW
    ensure_admin_credentials(data_dir)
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


def _login(port: int) -> tuple[str, str]:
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


def _sing_box_check(cfg_json_text: str) -> None:
    if not SING_BOX_BIN.is_file():
        raise unittest.SkipTest("sing-box binary not present")
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
        fh.write(cfg_json_text)
        cfg_path = Path(fh.name)
    try:
        proc = subprocess.run(
            [str(SING_BOX_BIN), "check", "-c", str(cfg_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"sing-box check failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}")
    finally:
        cfg_path.unlink(missing_ok=True)


def _sample_hy2_node(*, with_mport: bool = False) -> ParsedNode:
    ob: dict = {
        "type": "hysteria2",
        "server": "198.51.100.20",
        "server_port": 20821,
        "password": "hy2-test-password",
        "tls": {"enabled": True, "server_name": "hy2.example.org"},
    }
    if with_mport:
        ob["server_ports"] = ["20000:20050"]
        ob["hop_interval"] = "45s"
    return ParsedNode(protocol="hysteria2", remark="HY2-US", outbound=ob)


class TestV22M0Stabilization(unittest.TestCase):
    def test_01_double_stringify_and_keep_alive(self) -> None:
        # Static guard: no api() body should call JSON.stringify(...)
        for rel in ("app/web/js/regions.mjs", "app/web/js/dashboard.mjs"):
            path = REPO_ROOT / rel
            if not path.is_file():
                continue
            src = path.read_text(encoding="utf-8")
            self.assertIsNone(
                re.search(r"body\s*:\s*JSON\.stringify\s*\(", src),
                f"{rel} must pass plain object body to api() without JSON.stringify",
            )

        with tempfile.TemporaryDirectory() as tmp:
            server, port, _ = _start_admin_server(Path(tmp))
            try:
                cookie, csrf = _login(port)
                hdrs = {"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"}
                fake_probe = {
                    "ok": True,
                    "sni": "www.apple.com",
                    "tls_version": "TLSv1.3",
                    "alpn": "h2",
                    "latency_ms": 12.3,
                    "redirect": False,
                }
                ka = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    with mock.patch("app.admin_server._probe_reality_sni", return_value=fake_probe):
                        ka.request(
                            "POST",
                            "/api/probe/sni",
                            body=json.dumps({"sni": "www.apple.com"}),
                            headers=hdrs,
                        )
                        r1 = ka.getresponse()
                        b1 = json.loads(r1.read().decode("utf-8"))
                        self.assertEqual(r1.status, 200, b1)
                        self.assertEqual(b1["sni"], "www.apple.com")

                    # Follow up on the same keep-alive connection with /api/failover/check {}
                    ka.request("POST", "/api/failover/check", body="{}", headers=hdrs)
                    r2 = ka.getresponse()
                    b2 = json.loads(r2.read().decode("utf-8"))
                    # Setup mode returns 400 with descriptive JSON error, NOT 501 keep-alive desync
                    self.assertIn(r2.status, (200, 400), b2)
                    self.assertNotEqual(r2.status, 501)

                    # Confirm keep-alive framing remains clean afterwards
                    ka.request("GET", "/api/me", headers={"Cookie": cookie})
                    r3 = ka.getresponse()
                    r3.read()
                    self.assertEqual(r3.status, 200)
                finally:
                    ka.close()
            finally:
                server.shutdown()
                server.server_close()

    def test_02_psk_redaction_audit_and_settings_no_gzip(self) -> None:
        sample = {
            "exit_nodes": [
                {"id": "wg1", "type": "wireguard", "private_key": WG_PRIV, "pre_shared_key": WG_PSK},
                {"id": "wg2", "type": "wireguard", "private_key": WG_PRIV, "preshared_key": WG_PSK},
            ]
        }
        redacted = redact_settings_for_diff(sample)
        self.assertEqual(redacted["exit_nodes"][0]["pre_shared_key"], "***")
        self.assertEqual(redacted["exit_nodes"][1]["preshared_key"], "***")
        self.assertNotIn(WG_PSK, json.dumps(redacted))

        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, {"ADMIN_PASSWORD": ""}, clear=False),
        ):
            data_dir = Path(tmp)
            ensure_admin_credentials(data_dir)
            init_pw = (data_dir / "admin_password.txt").read_text(encoding="utf-8").strip()
            server = create_server(data_dir, SING_BOX_BIN, host="127.0.0.1", port=0)
            port = server.server_address[1]
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                st_l, raw_l, h_l = _http_req(
                    port,
                    "POST",
                    "/api/login",
                    body=json.dumps({"password": init_pw}),
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(st_l, 200, raw_l)
                cookie = h_l["set-cookie"].split(";", 1)[0]
                csrf = json.loads(raw_l.decode("utf-8"))["csrf_token"]
                # GET /api/settings must disable gzip even with Accept-Encoding: gzip
                st_get, raw_get, h_get = _http_req(
                    port,
                    "GET",
                    "/api/settings",
                    headers={"Cookie": cookie, "Accept-Encoding": "gzip"},
                )
                self.assertEqual(st_get, 200)
                self.assertNotIn("content-encoding", h_get)
                self.assertIn("settings", json.loads(raw_get.decode("utf-8")))

                # Password change must log audit event "password_change"
                new_pw = "NewStrongPass22!"
                st_pw, raw_pw, _ = _http_req(
                    port,
                    "POST",
                    "/api/admin/password",
                    body=json.dumps({"current_password": init_pw, "new_password": new_pw}),
                    headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"},
                )
                self.assertEqual(st_pw, 200, raw_pw)
                events = list_audit_events(data_dir, action="password_change", limit=10)
                self.assertTrue(events, "Expected password_change audit event")
                self.assertEqual(events[0]["action"], "password_change")
            finally:
                server.shutdown()
                server.server_close()

    def test_03_telegram_token_validation_and_notifier_pinned_http(self) -> None:
        self.assertEqual(validate_telegram_bot_token(FAKE_TG_TOKEN), FAKE_TG_TOKEN)
        for bad in (
            "",
            "short:abc",
            f"{FAKE_TG_TOKEN}/sendMessage",
            f"{FAKE_TG_TOKEN}?x=1",
            f"{FAKE_TG_TOKEN}#frag",
            f"12345:{'a' * 25} space",
            f"{FAKE_TG_TOKEN}\n",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject token {bad!r}"):
                validate_telegram_bot_token(bad)

        # notifier._post_json routes through backup_sync.pinned_http_request
        with mock.patch.object(
            backup_sync,
            "pinned_http_request",
            return_value=(200, {}, b'{"ok":true}'),
        ) as m_pin:
            ok, err = notifier._post_json(
                f"https://api.telegram.org/bot{FAKE_TG_TOKEN}/sendMessage",
                {"chat_id": "123", "text": "hi"},
                allow_private=False,
            )
            self.assertTrue(ok, err)
            m_pin.assert_called_once()
            self.assertEqual(m_pin.call_args.kwargs.get("allow_private"), False)

        # Raw token must be stripped from notifier error messages
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            notifier.save_notifications_config(
                data_dir,
                {
                    "enabled": True,
                    "events": {"test": True},
                    "channels": {
                        "telegram": {
                            "enabled": True,
                            "bot_token": FAKE_TG_TOKEN,
                            "chat_id": "123456",
                        }
                    },
                },
            )
            with mock.patch.object(
                backup_sync,
                "pinned_http_request",
                side_effect=RuntimeError(f"boom {FAKE_TG_TOKEN}"),
            ):
                res = notifier.dispatch_event(data_dir, "test", "title", "body", force=True)
            self.assertFalse(res["telegram"]["ok"])
            self.assertNotIn(FAKE_TG_TOKEN, res["telegram"]["error"])

            # backup_sync error must also strip raw Telegram bot_token
            backup_sync.save_backup_sync_config(
                data_dir,
                {
                    "enabled": True,
                    "target": "telegram",
                    "passphrase": "StrongBackupPass123!",
                    "telegram": {"bot_token": FAKE_TG_TOKEN, "chat_id": "123456"},
                },
            )
            with (
                mock.patch.object(
                    backup_sync,
                    "_http_send",
                    side_effect=RuntimeError(f"failed url /bot{FAKE_TG_TOKEN}/sendDocument"),
                ),
                self.assertRaises(RuntimeError) as b_ctx,
            ):
                backup_sync.push_encrypted_backup(data_dir, {"schema_version": 1})
            self.assertNotIn(FAKE_TG_TOKEN, str(b_ctx.exception))

    def test_04_rollback_tun_gate_and_fetcher_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            (data_dir / "up.txt").write_text(
                "anytls://p1@198.51.100.10:443?sni=a.example.com#US-1\n",
                encoding="utf-8",
            )
            (data_dir / ".notifications.json.tmp").write_text("secret", encoding="utf-8")
            (data_dir / "tg_bot_offset.json").write_text("{}", encoding="utf-8")

            # Fetcher dotfile & tg_bot_offset.json block
            with self.assertRaises(ValueError):
                _read_local_sub_file(data_dir / ".notifications.json.tmp", allowed_file_root=data_dir)
            with self.assertRaises(ValueError):
                _read_local_sub_file(data_dir / "tg_bot_offset.json", allowed_file_root=data_dir)

            # Fetcher dynamic clash_api_port block
            dyn_settings = _make_settings()
            dyn_settings["clash_api_port"] = 29991
            (data_dir / "settings.json").write_text(json.dumps(dyn_settings), encoding="utf-8")
            with (
                mock.patch.dict(os.environ, {"RELAY_DATA_DIR": str(data_dir)}, clear=False),
                self.assertRaises(ValueError),
            ):
                _check_resolved_ip(
                    __import__("ipaddress").ip_address("127.0.0.1"),
                    29991,
                )

            # Rollback TUN gate: ADMIN_HOST=0.0.0.0 and missing /dev/net/tun
            from app.config_history import record_settings_snapshot

            tun_s = _make_settings()
            tun_s["tun_enabled"] = True
            tun_s["dns_mode"] = "custom"
            tun_s["dns_remote"] = "https://1.1.1.1/dns-query"
            record_settings_snapshot(data_dir, tun_s, source="test-tun")
            snaps = list_settings_history(data_dir)
            rev_id = snaps[0]["id"]

            server, port, _ = _start_admin_server(data_dir)
            try:
                cookie, csrf = _login(port)
                hdrs = {"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"}
                with mock.patch.dict(
                    os.environ,
                    {"ADMIN_HOST": "0.0.0.0", "ALLOW_PUBLIC_ADMIN_IN_TUN_MODE": "false"},
                    clear=False,
                ):
                    st1, raw1, _ = _http_req(
                        port,
                        "POST",
                        f"/api/settings/history/{rev_id}/rollback",
                        body="{}",
                        headers=hdrs,
                    )
                self.assertEqual(st1, 400, raw1)
                self.assertIn("TUN", raw1.decode("utf-8"))

                with (
                    mock.patch.dict(os.environ, {"ADMIN_HOST": "127.0.0.1"}, clear=False),
                    mock.patch(
                        "app.settings.check_tun_environment",
                        return_value={"capable": False, "reason": "missing /dev/net/tun"},
                    ),
                ):
                    st2, raw2, _ = _http_req(
                        port,
                        "POST",
                        f"/api/settings/history/{rev_id}/rollback",
                        body="{}",
                        headers=hdrs,
                    )
                self.assertEqual(st2, 400, raw2)
                self.assertIn("dev/net/tun", raw2.decode("utf-8"))
            finally:
                server.shutdown()
                server.server_close()

    def test_05_sse_stays_open_while_valid_and_exits_on_revocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server, port, _ = _start_admin_server(Path(tmp))
            try:
                cookie, csrf = _login(port)
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request("GET", "/api/logs/stream", headers={"Cookie": cookie})
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    # Wait longer than one 0.5s SSE loop cycle; valid session MUST stay open!
                    time.sleep(0.8)
                    # Revoke session via logout while stream is open
                    st_out, _, _ = _http_req(
                        port,
                        "POST",
                        "/api/logout",
                        body="{}",
                        headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"},
                    )
                    self.assertEqual(st_out, 200)
                    # Now stream must terminate promptly and release sse_sem
                    deadline = time.monotonic() + 3.0
                    rest = b""
                    while time.monotonic() < deadline:
                        chunk = resp.read(1024)
                        if not chunk:
                            break
                        rest += chunk
                    self.assertTrue(
                        server.RequestHandlerClass.admin_state.sse_sem.acquire(blocking=False),
                        "SSE semaphore was not released after session revocation",
                    )
                    server.RequestHandlerClass.admin_state.sse_sem.release()
                finally:
                    conn.close()
            finally:
                server.shutdown()
                server.server_close()

    def test_05b_sse_does_not_drop_immediately_on_valid_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server, port, _ = _start_admin_server(Path(tmp))
            try:
                cookie, _ = _login(port)
                with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
                    sock.sendall(
                        (
                            f"GET /api/logs/stream HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Cookie: {cookie}\r\n\r\n"
                        ).encode("ascii")
                    )
                    sock.settimeout(1.2)
                    initial = sock.recv(4096)
                    self.assertIn(b"200 OK", initial)
                    # Valid stream must stay open (timeout expected), not immediately send EOF
                    eof = False
                    try:
                        tail = sock.recv(4096)
                        if tail == b"":
                            eof = True
                    except TimeoutError:
                        eof = False
                    self.assertFalse(
                        eof,
                        "Valid SSE /api/logs/stream closed immediately (check verify_session_claims arg order!)",
                    )
            finally:
                server.shutdown()
                server.server_close()


class TestV22M1ExportHy2AndWireGuard(unittest.TestCase):
    def test_06_structured_sub_custom_rules_and_singbox_check(self) -> None:
        self.assertEqual(SUB_RULE_TEMPLATES, ("minimal", "cn_direct"))
        s = _make_settings()
        s["sub_custom_rules"] = [
            {"type": "domain_suffix", "value": "openai.com", "policy": "proxy"},
            {"type": "domain_keyword", "value": "corp", "policy": "direct"},
            {"type": "domain", "value": "ads.example.com", "policy": "reject"},
            {"type": "ip_cidr", "value": "192.168.50.0/24", "policy": "direct"},
        ]
        validated = validate_settings_dict(s)
        self.assertEqual(len(validated["sub_custom_rules"]), 4)
        self.assertEqual(validated["sub_rule_template"], "minimal")

        # Reject invalid types, /0 CIDR, CRLF/[MITM] injection, >100 rules
        bad_cases = [
            [{"type": "domain_regex", "value": ".*a+", "policy": "proxy"}],
            [{"type": "ip_cidr", "value": "0.0.0.0/0", "policy": "direct"}],
            [{"type": "domain", "value": "a.com\n[MITM]\nenable=true", "policy": "proxy"}],
            [{"type": "domain", "value": "a.com\r\nfoo=bar", "policy": "proxy"}],
            [{"type": "domain", "value": f"d{i}.example.com", "policy": "proxy"} for i in range(101)],
        ]
        for bad in bad_cases:
            bad_s = _make_settings()
            bad_s["sub_custom_rules"] = bad
            with self.assertRaises(ValueError, msg=f"Should reject custom rules: {bad[:2]!r}"):
                validate_settings_dict(bad_s)

        # Reject unknown template name
        bad_tpl = _make_settings()
        bad_tpl["sub_rule_template"] = "custom"
        with self.assertRaises(ValueError):
            validate_settings_dict(bad_tpl)

        # Verify all 4 export formats + real sing-box check
        nodes = [_sample_hy2_node()]
        rules = validated["sub_custom_rules"]

        clash_text = build_clash_yaml_from_nodes(nodes, rule_template="cn_direct", custom_rules=rules)
        clash_obj = yaml.safe_load(clash_text)
        self.assertIn("DOMAIN-SUFFIX,openai.com,RELAY", clash_obj["rules"])
        self.assertIn("DOMAIN-KEYWORD,corp,DIRECT", clash_obj["rules"])
        self.assertIn("DOMAIN,ads.example.com,REJECT", clash_obj["rules"])
        self.assertIn("IP-CIDR,192.168.50.0/24,DIRECT,no-resolve", clash_obj["rules"])

        surge_text = build_surge_from_nodes(nodes, rule_template="cn_direct", custom_rules=rules)
        self.assertIn("DOMAIN-SUFFIX,openai.com,RELAY", surge_text)
        self.assertNotIn("[MITM]", surge_text)

        loon_text = build_loon_from_nodes(nodes, rule_template="cn_direct", custom_rules=rules)
        self.assertIn("DOMAIN,ads.example.com,REJECT", loon_text)

        sb_text = build_singbox_json_from_nodes(nodes, rule_template="cn_direct", custom_rules=rules)
        sb_obj = json.loads(sb_text)
        rule_dump = json.dumps(sb_obj["route"]["rules"])
        self.assertIn("openai.com", rule_dump)
        self.assertIn("192.168.50.0/24", rule_dump)
        self.assertIn('"action": "reject"', rule_dump)
        _sing_box_check(sb_text)

    def test_07_hy2_port_hopping_cross_format_and_roundtrip(self) -> None:
        # Reject out-of-range, overwide, and overlapping ports
        def _bad_mport(start: int, end: int, *, enabled: bool = True, extra: dict | None = None) -> None:
            s = _make_settings()
            s["public_hy2_enabled"] = True
            s["public_hy2_mport_enabled"] = enabled
            s["public_hy2_mport_start"] = start
            s["public_hy2_mport_end"] = end
            if extra:
                s.update(extra)
            with self.assertRaises(ValueError, msg=f"Should reject mport {start}-{end}"):
                validate_settings_dict(s)

        _bad_mport(80, 100)
        _bad_mport(20000, 45000)  # span > 20000
        _bad_mport(20800, 20900)  # overlaps ADMIN_PORT / sub_port / public_vless_port / lan_port 20811
        _bad_mport(20820, 20840, extra={"public_tuic_enabled": True, "public_tuic_port": 20824})

        # Cross-format syntax
        node = _sample_hy2_node(with_mport=True)
        uri = build_uri_from_node(node)
        self.assertIn("mport=20000-20050", uri)

        clash_text = build_clash_yaml_from_nodes([node])
        self.assertIn('ports: "20000-20050"', clash_text)
        self.assertIn("hop-interval: 45", clash_text)
        clash_obj = yaml.safe_load(clash_text)
        self.assertEqual(clash_obj["proxies"][0]["ports"], "20000-20050")
        self.assertEqual(clash_obj["proxies"][0]["hop-interval"], 45)

        surge_text = build_surge_from_nodes([node])
        self.assertIn("port-hopping=20000-20050, port-hopping-interval=45", surge_text)

        loon_text = build_loon_from_nodes([node])
        self.assertNotIn("port-hopping", loon_text)
        self.assertIn("20821", loon_text)

        sb_text = build_singbox_json_from_nodes([node])
        sb_obj = json.loads(sb_text)
        hy2_ob = next(o for o in sb_obj["outbounds"] if o.get("type") == "hysteria2")
        self.assertEqual(hy2_ob["server_ports"], ["20000:20050"])
        self.assertEqual(hy2_ob["hop_interval"], "45s")
        self.assertNotIn("server_port", hy2_ob)
        _sing_box_check(sb_text)

        # Round-trip parsers
        uri_parsed = parse_uri_line(uri)
        self.assertIsNotNone(uri_parsed)
        assert uri_parsed is not None
        self.assertEqual(uri_parsed.outbound["server_ports"], ["20000:20050"])
        clash_parsed = parse_clash_yaml(clash_text)
        self.assertEqual(clash_parsed[0].outbound["server_ports"], ["20000:20050"])
        self.assertEqual(clash_parsed[0].outbound["hop_interval"], "45s")

    def test_08_firewall_template_safety_and_static_files(self) -> None:
        self.assertIn("/js/wg_import.mjs", STATIC_FILES)
        regions_js = (REPO_ROOT / "app/web/js/regions.mjs").read_text(encoding="utf-8")
        self.assertIn("HY2_FW_IFACE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$/", regions_js)
        for token in (
            "iptables -t nat -I PREROUTING 1",
            "ip6tables -t nat -I PREROUTING 1",
            "iptables -t nat -D PREROUTING",
            "ip6tables -t nat -D PREROUTING",
            "nft add table inet relay_box_hy2",
            "nft delete table inet relay_box_hy2",
        ):
            self.assertIn(token, regions_js)

    def test_10_wireguard_server_side_hardening(self) -> None:
        s = _make_settings()
        s["exit_nodes"] = [
            {
                "id": "wg1",
                "type": "wireguard",
                "remark": "WARP",
                "server": "[2606:4700:d0::a29f:c001]",
                "server_port": 2408,
                "local_address": ["172.16.0.2", "2606:4700:110::2"],
                "private_key": WG_PRIV,
                "peer_public_key": WG_PUB,
                "pre_shared_key": WG_PSK,
                "reserved": "AQID",
            }
        ]
        validated = validate_settings_dict(s)
        wg = validated["exit_nodes"][0]
        self.assertEqual(wg["local_address"], ["172.16.0.2/32", "2606:4700:110::2/128"])
        self.assertEqual(wg["reserved"], [1, 2, 3])
        self.assertEqual(wg["server"], "2606:4700:d0::a29f:c001")

        # Validate generated sing-box WireGuard endpoint passes real sing-box check
        sb_cfg = {
            "log": {"level": "warn"},
            "endpoints": [
                {
                    "type": "wireguard",
                    "tag": "wg1",
                    "address": wg["local_address"],
                    "private_key": wg["private_key"],
                    "peers": [
                        {
                            "address": wg["server"],
                            "port": wg["server_port"],
                            "public_key": wg["peer_public_key"],
                            "pre_shared_key": wg["pre_shared_key"],
                            "allowed_ips": ["0.0.0.0/0", "::/0"],
                            "reserved": wg["reserved"],
                        }
                    ],
                }
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}],
        }
        _sing_box_check(json.dumps(sb_cfg))

        # DNS-resolved loopback/metadata host must be blocked
        for blocked_ip in ("127.0.0.1", "169.254.169.254", "0.0.0.0"):
            bad_s = _make_settings()
            bad_s["exit_nodes"] = [
                {
                    "id": "wg-bad",
                    "type": "wireguard",
                    "server": "evil.example.org",
                    "server_port": 51820,
                    "local_address": ["10.0.0.2/32"],
                    "private_key": WG_PRIV,
                    "peer_public_key": WG_PUB,
                }
            ]
            with (
                mock.patch(
                    "app.settings.socket.getaddrinfo",
                    return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", (blocked_ip, 0))],
                ),
                self.assertRaises(ValueError, msg=f"Should block DNS IP {blocked_ip}"),
            ):
                validate_settings_dict(bad_s)

        # Errors must never echo private key
        bad_key_s = _make_settings()
        bad_priv = "SECRET_PRIVATE_KEY_SHOULD_NOT_ECHO"
        bad_key_s["exit_nodes"] = [
            {
                "id": "wg-key",
                "type": "wireguard",
                "server": "198.51.100.30",
                "server_port": 51820,
                "local_address": ["10.0.0.2/32"],
                "private_key": bad_priv,
                "peer_public_key": WG_PUB,
            }
        ]
        with self.assertRaises(ValueError) as ctx:
            validate_settings_dict(bad_key_s)
        self.assertNotIn(bad_priv, str(ctx.exception))


class TestV22M2TelegramBotAndTopology(unittest.TestCase):
    def test_11_tg_bot_auth_replay_offset_and_conflict_backoff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            now = 1_700_000_000.0
            mono = 100.0
            calls: list[tuple[str, dict]] = []

            def fake_http(method: str, url: str, *, body: bytes | None = None, **_kw):
                api_method = url.rsplit("/", 1)[-1]
                payload = json.loads(body.decode("utf-8")) if body else {}
                calls.append((api_method, payload))
                return 200, {}, json.dumps({"ok": True, "result": [{"update_id": 10}]}).encode("utf-8")

            bot = TelegramBotOps(
                data_dir,
                FAKE_OPS_TOKEN,
                ["111222333"],
                _http_fn=fake_http,
                _now_fn=lambda: now,
                _mono_fn=lambda: mono,
            )
            try:
                self.assertEqual(bot.bootstrap(), 0.0)
                offset_file = data_dir / "cache" / TG_OFFSET_FILENAME
                self.assertTrue(offset_file.is_file())
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(offset_file.stat().st_mode), 0o600)
                self.assertEqual(load_tg_bot_offset(data_dir)["offset"], 11)

                # Reject group, channel, bot sender, forwarded, edited_message, unlisted, and >120s stale
                bad_updates = [
                    {
                        "update_id": 11,
                        "message": {
                            "date": int(now),
                            "text": "/status",
                            "chat": {"id": -1001, "type": "supergroup"},
                            "from": {"id": 111222333, "is_bot": False},
                        },
                    },
                    {
                        "update_id": 12,
                        "channel_post": {"date": int(now), "text": "/status", "chat": {"id": 111222333}},
                    },
                    {
                        "update_id": 13,
                        "edited_message": {
                            "date": int(now),
                            "text": "/status",
                            "chat": {"id": 111222333, "type": "private"},
                            "from": {"id": 111222333, "is_bot": False},
                        },
                    },
                    {
                        "update_id": 14,
                        "message": {
                            "date": int(now),
                            "text": "/status",
                            "chat": {"id": 111222333, "type": "private"},
                            "from": {"id": 111222333, "is_bot": True},
                        },
                    },
                    {
                        "update_id": 15,
                        "message": {
                            "date": int(now),
                            "forward_date": int(now) - 5,
                            "text": "/status",
                            "chat": {"id": 111222333, "type": "private"},
                            "from": {"id": 111222333, "is_bot": False},
                        },
                    },
                    {
                        "update_id": 16,
                        "message": {
                            "date": int(now),
                            "text": "/status",
                            "chat": {"id": 999999, "type": "private"},
                            "from": {"id": 999999, "is_bot": False},
                        },
                    },
                    {
                        "update_id": 17,
                        "message": {
                            "date": int(now) - 200,
                            "text": "/status",
                            "chat": {"id": 111222333, "type": "private"},
                            "from": {"id": 111222333, "is_bot": False},
                        },
                    },
                ]
                calls.clear()
                self.assertEqual(bot.handle_updates(bad_updates), 0)
                self.assertEqual(calls, [], "Unauthorized/stale updates must be silently dropped")
                self.assertEqual(load_tg_bot_offset(data_dir)["offset"], 18)

                # Offset must be persisted BEFORE dispatch runs
                seen_offset_in_cb: list[int] = []

                def sync_cb() -> str:
                    seen_offset_in_cb.append(load_tg_bot_offset(data_dir)["offset"])
                    return "synced ok"

                bot._sync_cb = sync_cb
                bot.handle_updates(
                    [
                        {
                            "update_id": 18,
                            "message": {
                                "date": int(now),
                                "text": "/sync",
                                "chat": {"id": 111222333, "type": "private"},
                                "from": {"id": 111222333, "is_bot": False},
                            },
                        }
                    ],
                    wait_executor=True,
                )
                self.assertEqual(seen_offset_in_cb, [19])

                # 409 backoff steps without deleteWebhook
                calls.clear()
                bot._http_fn = lambda *_a, **_kw: (409, {}, b'{"ok":false,"error_code":409,"description":"Conflict"}')
                delays = [bot.run_iteration() for _ in range(len(TG_CONFLICT_BACKOFF_STEPS))]
                self.assertEqual(tuple(delays), TG_CONFLICT_BACKOFF_STEPS)
                self.assertFalse(any(m == "deleteWebhook" for m, _ in calls))
            finally:
                bot.close()

            # bot_ops_token preferred over bot_token
            from app.tg_bot import _resolve_active_tg_config

            notifier.save_notifications_config(
                data_dir,
                {
                    "enabled": True,
                    "channels": {
                        "telegram": {
                            "enabled": True,
                            "bot_token": FAKE_TG_TOKEN,
                            "chat_id": "111222333",
                            "bot_ops_enabled": True,
                            "allowed_chat_ids": ["111222333"],
                            "bot_ops_token": FAKE_OPS_TOKEN,
                        }
                    },
                },
            )
            resolved = _resolve_active_tg_config(data_dir)
            self.assertIsNotNone(resolved)
            assert resolved is not None
            self.assertEqual(resolved[0], FAKE_OPS_TOKEN)
            save_tg_bot_offset(data_dir, 99)
            self.assertEqual(load_tg_bot_offset(data_dir)["offset"], 99)

    def test_12_tg_bot_commands_cooldown_ratelimit_and_zero_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            secret_sub_tok = "subtok_SUPERSECRET_1234567890"
            secret_uuid = "11111111-2222-3333-4444-555555555555"
            secret_pw = "SuperSecretAdminPw!"
            (data_dir / "public_inbound.json").write_text(
                json.dumps(
                    {
                        "subscriptions": [
                            {
                                "id": "alice",
                                "name": "Alice",
                                "enabled": True,
                                "sub_token": secret_sub_tok,
                                "uuid": secret_uuid,
                                "traffic_limit_gb": 50,
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            sent: list[dict] = []

            def fake_http(_method: str, url: str, *, body: bytes | None = None, **_kw):
                payload = json.loads(body.decode("utf-8")) if body else {}
                if url.endswith("/sendMessage"):
                    sent.append(payload)
                return 200, {}, b'{"ok":true,"result":[]}'

            clock = {"now": 1_700_000_000.0, "mono": 500.0}
            started = threading.Event()
            release = threading.Event()

            def slow_sync() -> str:
                started.set()
                release.wait(timeout=2.0)
                return f"ok tok={secret_sub_tok} uuid={secret_uuid} pw={secret_pw} " + ("x" * 5000)

            bot = TelegramBotOps(
                data_dir,
                FAKE_OPS_TOKEN,
                ["111222333"],
                sync_cb=slow_sync,
                extra_secrets=(secret_sub_tok, secret_uuid, secret_pw),
                _http_fn=fake_http,
                _now_fn=lambda: clock["now"],
                _mono_fn=lambda: clock["mono"],
            )
            try:
                bot.bootstrap()
                bot.offset = 1

                def _msg(uid: int, text: str) -> dict:
                    return {
                        "update_id": uid,
                        "message": {
                            "date": int(clock["now"]),
                            "text": text,
                            "chat": {"id": 111222333, "type": "private"},
                            "from": {"id": 111222333, "is_bot": False},
                        },
                    }

                # /help, /status, /usage
                bot.handle_updates([_msg(1, "/help"), _msg(2, "/status"), _msg(3, "/usage")])
                self.assertEqual(len(sent), 3)
                for msg in sent:
                    self.assertNotIn("parse_mode", msg)
                    self.assertTrue(msg.get("disable_web_page_preview"))
                    self.assertLessEqual(len(msg["text"]), 3800)
                    for sec in (secret_sub_tok, secret_uuid, secret_pw, FAKE_OPS_TOKEN, "/portal/"):
                        self.assertNotIn(sec, msg["text"])

                # /sync starts background task, immediate second /sync hits 60s cooldown
                bot.handle_updates([_msg(4, "/sync")])
                self.assertTrue(started.wait(timeout=1.0))
                bot.handle_updates([_msg(5, "/sync")])
                self.assertIn("cooling down", sent[-1]["text"])
                release.set()
                bot._wait_active_future(timeout=3.0)
                self.assertLessEqual(len(sent[-1]["text"]), 3800)
                for sec in (secret_sub_tok, secret_uuid, secret_pw, FAKE_OPS_TOKEN):
                    self.assertNotIn(sec, sent[-1]["text"])

                # Audit log recorded telegram_sync actor=tg:111222333
                events = list_audit_events(data_dir, action="telegram_sync", limit=5)
                self.assertTrue(events)
                self.assertEqual(events[0]["actor"], "tg:111222333")

                # Rate limit (5 cmds / 60s): advances clock past /sync cooldown first? No, test fresh window
                clock["mono"] += 120.0
                sent.clear()
                bot.handle_updates([_msg(i, "/help") for i in range(10, 17)])
                self.assertTrue(any("Rate limit" in m["text"] for m in sent))

                # stop_event exits run_iteration immediately
                stop_ev = threading.Event()
                stop_ev.set()
                self.assertEqual(bot.run_iteration(stop_event=stop_ev), 0.0)
            finally:
                release.set()
                bot.close()

    def test_13_topology_detour_exit_and_svg_safety(self) -> None:
        dash_js = (REPO_ROOT / "app/web/js/dashboard.mjs").read_text(encoding="utf-8")
        self.assertNotIn("foreignObject", dash_js)
        self.assertIn('document.createElementNS(SVG_NS, tag)', dash_js)
        # Topology builder section must not use innerHTML
        topo_slice = dash_js.split("function renderTopology", 1)[1].split("function renderStatus", 1)[0]
        self.assertNotIn("innerHTML", topo_slice)
        # Scale caps present (<= 8 regions, <= 6 peer badges)
        self.assertIn("maxRegionPills", topo_slice)
        self.assertIn("topology.more_peers", topo_slice)

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            s = _make_settings()
            s["exit_nodes"] = [
                {"id": "home-exit", "type": "socks", "server": "198.51.100.55", "server_port": 1080}
            ]
            s["regions"][0]["detour_exit"] = "home-exit"
            (data_dir / "settings.json").write_text(json.dumps(s), encoding="utf-8")
            (data_dir / "config.json").write_text(
                json.dumps(
                    {
                        "outbounds": [
                            {"type": "socks", "tag": "home-exit", "server": "198.51.100.55", "server_port": 1080},
                            {"type": "anytls", "tag": "us", "server": "198.51.100.10", "server_port": 443, "detour": "home-exit"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            server, port, _ = _start_admin_server(data_dir)
            try:
                cookie, _ = _login(port)
                st, raw, _ = _http_req(port, "GET", "/api/status", headers={"Cookie": cookie})
                self.assertEqual(st, 200, raw)
                payload = json.loads(raw.decode("utf-8"))
                us = next(u for u in payload["upstreams"] if u["tag"] == "us")
                self.assertEqual(us["detour_exit"], "home-exit")
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
