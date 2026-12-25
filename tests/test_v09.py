"""Unit and integration tests for Phase 1 (v0.9.0) features."""

from __future__ import annotations

import base64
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

from app.admin_auth import ensure_admin_credentials
from app.admin_helpers import probe_reality_sni, redact_config_obj
from app.admin_server import create_server
from app.builder import (
    build_clash_yaml_subscription,
    build_config,
    build_singbox_json_subscription,
    load_or_create_public_inbound,
    validate_and_write_config,
    write_subscription_bundle,
)
from app.health_guard import HealthGuard, load_failover_state
from app.parsers.models import ParsedNode
from app.rulesets import BUILTIN_RULE_SETS, validate_custom_ruleset_url
from app.settings import get_sing_box_bin, validate_settings_dict

_WG_PRIV = base64.b64encode(b"\x01" * 32).decode("ascii")
_WG_PUB = base64.b64encode(b"\x02" * 32).decode("ascii")
_WG_PSK = base64.b64encode(b"\x03" * 32).decode("ascii")


def _make_self_signed_cert(cert_dir: Path) -> None:
    cert_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(cert_dir / "privkey.pem"),
            "-out",
            str(cert_dir / "fullchain.pem"),
            "-days",
            "1",
            "-subj",
            "/CN=cdn.example.com",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


class TestV09Core(unittest.TestCase):
    def setUp(self) -> None:
        self.sb_bin = get_sing_box_bin()
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_health_guard_threshold_fastest_switch_and_stability(self) -> None:
        guard = HealthGuard()
        settings = {
            "clash_api_port": 20891,
            "failover_enabled": True,
            "failover_threshold": 2,
            "failover_timeout_ms": 3000,
            "regions": [{"tag": "us", "enabled": True}],
        }
        proxies_payload = {
            "proxies": {
                "us": {"type": "Selector", "now": "us#1", "all": ["us#1", "us#2", "us#3"]},
                "us#1": {"type": "AnyTLS", "history": []},
                "us#2": {"type": "AnyTLS", "history": []},
                "us#3": {"type": "AnyTLS", "history": []},
            }
        }
        selected: list[tuple[str, str]] = []

        def _fake_delay(_port, _secret, target, timeout_ms=5000):
            return {"us#1": None, "us#2": 180, "us#3": 72}.get(target)

        with (
            mock.patch("app.health_guard.clash_get_proxies", return_value=proxies_payload),
            mock.patch("app.health_guard.clash_measure_delay", side_effect=_fake_delay),
            mock.patch(
                "app.health_guard.clash_select_proxy",
                side_effect=lambda _p, _s, g, c: selected.append((g, c)),
            ),
            mock.patch("app.health_guard.dispatch_event_async") as mock_notify,
        ):
            # Failure 1/2: no switch yet
            s1 = guard.check_once(self.data_dir, settings, "secret123")
            self.assertEqual(s1["groups"]["us"]["consecutive_failures"], 1)
            self.assertEqual(selected, [])

            # Failure 2/2: switches to fastest healthy candidate (us#3 at 72ms)
            s2 = guard.check_once(self.data_dir, settings, "secret123")
            self.assertEqual(selected, [("us", "us#3")])
            self.assertEqual(s2["groups"]["us"]["active_candidate"], "us#3")
            self.assertEqual(s2["groups"]["us"]["consecutive_failures"], 0)
            self.assertEqual(len(s2["recent_events"]), 1)
            self.assertEqual(s2["recent_events"][0]["to_candidate"], "us#3")
            mock_notify.assert_called_once()
            self.assertEqual(mock_notify.call_args.args[1], "node_failover")

            # Persisted state matches
            persisted = load_failover_state(self.data_dir)
            self.assertEqual(persisted["groups"]["us"]["active_candidate"], "us#3")

            # Healthy probe on us#3 stays on us#3 (no failback flapping!)
            proxies_payload["proxies"]["us"]["now"] = "us#3"
            s3 = guard.check_once(self.data_dir, settings, "secret123")
            self.assertEqual(selected, [("us", "us#3")])
            self.assertEqual(s3["groups"]["us"]["active_candidate"], "us#3")
            self.assertEqual(s3["groups"]["us"]["consecutive_failures"], 0)

    def test_rulesets_validation_and_ssrf_guard(self) -> None:
        self.assertGreaterEqual(len(BUILTIN_RULE_SETS), 9)
        for bad_url in (
            "http://example.com/list.srs",
            "https://127.0.0.1/list.srs",
            "https://10.0.0.1/list.srs",
            "https://169.254.169.254/list.srs",
            "https://user:pass@example.com/list.srs",
            "https://example.com/list.txt",
        ):
            with self.assertRaises(ValueError, msg=bad_url):
                validate_custom_ruleset_url(bad_url)

        with mock.patch(
            "app.rulesets.socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
        ):
            ok_url = validate_custom_ruleset_url("https://rules.example.com/custom.srs")
            self.assertEqual(ok_url, "https://rules.example.com/custom.srs")

    def test_wireguard_uri_rulesets_block_and_ws_pass_singbox_check(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")

        cert_dir = self.data_dir / "certs"
        _make_self_signed_cert(cert_dir)

        with mock.patch(
            "app.rulesets.socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
        ):
            raw_settings = {
                "domain": "relay.example.com",
                "sni": "www.apple.com",
                "public_vless_port": 20820,
                "sub_port": 20880,
                "lan_auto_port": 20810,
                "lan_auto_remark": "relay-auto",
                "public_ws_enabled": True,
                "public_ws_mode": "tls",
                "public_ws_port": 20822,
                "public_ws_path": "/ws/cdn",
                "public_ws_host": "cdn.example.com",
                "failover_enabled": True,
                "failover_interval_seconds": 30,
                "failover_threshold": 2,
                "failover_timeout_ms": 4000,
                "exit_nodes": [
                    {
                        "id": "wg-warp",
                        "remark": "WARP Exit",
                        "type": "wireguard",
                        "server": "198.51.100.10",
                        "server_port": 2408,
                        "local_address": ["172.16.0.2/32"],
                        "private_key": _WG_PRIV,
                        "peer_public_key": _WG_PUB,
                        "pre_shared_key": _WG_PSK,
                        "reserved": [1, 2, 3],
                        "mtu": 1280,
                    },
                    {
                        "id": "uri-exit",
                        "remark": "URI Exit",
                        "type": "uri",
                        "uri": "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@203.0.113.5:8388#ExitSS",
                    },
                ],
                "rule_sets": [
                    {
                        "id": "my-custom-srs",
                        "name": "My SRS",
                        "url": "https://rules.example.com/my.srs",
                        "format": "binary",
                        "update_interval": "24h",
                        "download_detour": "us",
                    }
                ],
                "route_rules": [
                    {
                        "id": "ads-block",
                        "name": "Block Ads",
                        "enabled": True,
                        "domains": [],
                        "rule_sets": ["geosite-category-ads-all"],
                        "outbound": "block",
                    },
                    {
                        "id": "ai-us",
                        "name": "AI via US",
                        "enabled": True,
                        "domains": ["example.org"],
                        "rule_sets": ["geosite-openai", "my-custom-srs"],
                        "outbound": "us",
                    },
                ],
                "regions": [
                    {
                        "tag": "us",
                        "enabled": True,
                        "remark": "relay-US",
                        "lan_port": 20811,
                        "sub_url": "file:///data/up.txt",
                        "protocols": ["anytls"],
                        "detour_exit": "wg-warp",
                    },
                    {
                        "tag": "jp",
                        "enabled": True,
                        "remark": "relay-JP",
                        "lan_port": 20812,
                        "sub_url": "file:///data/up.txt",
                        "protocols": ["anytls"],
                        "detour_exit": "uri-exit",
                    },
                ],
            }
            settings = validate_settings_dict(raw_settings)

        pub_cfg = load_or_create_public_inbound(
            self.data_dir / "public_inbound.json",
            self.sb_bin,
            settings,
            ["auto", "us", "jp"],
        )
        selected = {
            "us": ParsedNode(
                remark="US-1",
                protocol="anytls",
                outbound={"type": "anytls", "server": "192.0.2.10", "server_port": 443, "password": "pw", "tls": {"enabled": True, "server_name": "a.example.com"}},
            ),
            "jp": ParsedNode(
                remark="JP-1",
                protocol="anytls",
                outbound={"type": "anytls", "server": "192.0.2.20", "server_port": 443, "password": "pw", "tls": {"enabled": True, "server_name": "b.example.com"}},
            ),
        }
        cfg = build_config(
            [{"username": "relay", "password": "secret"}],
            selected,
            pub_cfg,
            settings["regions"],
            settings,
            ["auto", "us", "jp"],
            cert_dir=cert_dir,
        )
        # Verify WireGuard endpoint, WS inbound without flow, rule_set, and action: reject
        self.assertEqual(len(cfg["endpoints"]), 1)
        self.assertEqual(cfg["endpoints"][0]["tag"], "us")
        self.assertEqual(cfg["endpoints"][0]["detour"], "us-hop")
        ws_ib = next(ib for ib in cfg["inbounds"] if ib["tag"] == "in-vless-ws-public")
        self.assertEqual(ws_ib["listen"], "0.0.0.0")
        self.assertNotIn("flow", ws_ib["users"][0])
        self.assertEqual(ws_ib["transport"]["path"], "/ws/cdn")
        rs_tags = {rs["tag"] for rs in cfg["route"]["rule_set"]}
        self.assertEqual(rs_tags, {"geosite-category-ads-all", "geosite-openai", "my-custom-srs"})
        self.assertTrue(any(r.get("action") == "reject" and "geosite-category-ads-all" in (r.get("rule_set") or []) for r in cfg["route"]["rules"]))

        # Redaction removes WireGuard private_key & pre_shared_key
        redacted_text = json.dumps(redact_config_obj(cfg))
        self.assertNotIn(_WG_PRIV, redacted_text)
        self.assertNotIn(_WG_PSK, redacted_text)

        # Must pass real sing-box check cleanly
        validate_and_write_config(cfg, self.data_dir / "config.json", self.sb_bin)

        # Reverse-proxy WS mode binds 127.0.0.1 with no TLS block and exports public port 443
        rp_settings = dict(settings)
        rp_settings["public_ws_mode"] = "reverse_proxy"
        rp_settings["public_ws_public_port"] = 443
        cfg_rp = build_config(
            [{"username": "relay", "password": "secret"}],
            selected,
            pub_cfg,
            rp_settings["regions"],
            rp_settings,
            ["auto", "us", "jp"],
            cert_dir=None,
        )
        ws_rp_ib = next(ib for ib in cfg_rp["inbounds"] if ib["tag"] == "in-vless-ws-public")
        self.assertEqual(ws_rp_ib["listen"], "127.0.0.1")
        self.assertNotIn("tls", ws_rp_ib)
        validate_and_write_config(cfg_rp, self.data_dir / "config_rp.json", self.sb_bin)

        # Subscription bundles include [WS] entries across v2rayN, Clash, and sing-box
        _, links_p, _, _ = write_subscription_bundle(
            self.data_dir, pub_cfg, rp_settings["regions"], rp_settings, include_auto=True
        )
        links = links_p.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(links), 6)  # 3 Reality + 3 WS
        self.assertTrue(any("cdn.example.com:443" in ln and "type=ws" in ln for ln in links))
        clash_yaml = build_clash_yaml_subscription(pub_cfg, rp_settings, rp_settings["regions"])
        self.assertIn("[WS]", clash_yaml)
        self.assertIn("network: ws", clash_yaml)
        sb_sub = json.loads(build_singbox_json_subscription(pub_cfg, rp_settings, rp_settings["regions"]))
        self.assertTrue(any(str(ob.get("tag", "")).endswith("[WS]") for ob in sb_sub["outbounds"]))

    def test_probe_reality_sni_ssrf_and_mock_tls(self) -> None:
        for bad in ("localhost", "127.0.0.1", "10.0.0.1", "169.254.169.254"):
            with self.assertRaises(ValueError):
                probe_reality_sni(bad)

        fake_tls_sock = mock.MagicMock()
        fake_tls_sock.version.return_value = "TLSv1.3"
        fake_tls_sock.selected_alpn_protocol.return_value = "h2"
        fake_tls_sock.__enter__.return_value = fake_tls_sock
        fake_raw = mock.MagicMock()
        fake_raw.__enter__.return_value = fake_raw

        with (
            mock.patch(
                "app.admin_helpers.socket.getaddrinfo",
                return_value=[(2, 1, 6, "", ("17.253.144.10", 443))],
            ),
            mock.patch("app.admin_helpers.socket.create_connection", return_value=fake_raw),
            mock.patch("ssl.SSLContext.wrap_socket", return_value=fake_tls_sock),
        ):
            res = probe_reality_sni("www.apple.com")
        self.assertTrue(res["ok"])
        self.assertTrue(res["tls13"])
        self.assertTrue(res["h2"])
        self.assertEqual(res["ip"], "17.253.144.10")


class TestV09AdminAPIs(unittest.TestCase):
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

    def _req(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        headers: dict[str, str] = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = self.cookie
        if method != "GET" and self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                sc = resp.headers.get("Set-Cookie", "")
                if sc:
                    self.cookie = sc.split(";", 1)[0]
                return int(resp.status), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            exc.close()
            return int(exc.code), json.loads(raw)

    def test_v09_settings_probe_sni_failover_status_and_export(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {self.sb_bin}")

        code, login = self._req("POST", "/api/login", {"password": self.pw})
        self.assertEqual(code, 200)
        self.csrf = login["csrf_token"]

        code, got_s = self._req("GET", "/api/settings")
        self.assertEqual(code, 200)
        self.assertIn("builtin_rule_sets", got_s)
        self.assertGreaterEqual(len(got_s["builtin_rule_sets"]), 9)

        us_file = self.data_dir / "us_v09.txt"
        us_file.write_text("anytls://p1@192.0.2.91:443?sni=a.example.com#US-1\n", encoding="utf-8")
        settings = {
            "domain": "relay.example.com",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "public_ws_enabled": True,
            "public_ws_mode": "reverse_proxy",
            "public_ws_port": 20822,
            "public_ws_path": "/ws/test",
            "public_ws_host": "cdn.example.com",
            "public_ws_public_port": 443,
            "failover_enabled": True,
            "failover_interval_seconds": 30,
            "failover_threshold": 2,
            "exit_nodes": [
                {
                    "id": "wg-us",
                    "remark": "WG US",
                    "type": "wireguard",
                    "server": "198.51.100.22",
                    "server_port": 2408,
                    "local_address": ["172.16.0.2/32"],
                    "private_key": _WG_PRIV,
                    "peer_public_key": _WG_PUB,
                }
            ],
            "regions": [
                {
                    "tag": "us",
                    "enabled": True,
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": us_file.as_uri(),
                    "protocols": ["anytls"],
                    "detour_exit": "wg-us",
                }
            ],
        }
        code, put_res = self._req("PUT", "/api/settings", {"settings": settings})
        self.assertEqual(code, 200, msg=put_res)

        code, st = self._req("GET", "/api/status")
        self.assertEqual(code, 200)
        self.assertTrue(any("in-vless-ws" in p["label"] for p in st["ports"]))
        us_up = next(u for u in st["upstreams"] if u["tag"] == "us")
        self.assertEqual(us_up["protocol"], "wireguard (endpoint)")
        self.assertEqual(us_up["server"], "198.51.100.22")

        code, exp = self._req("GET", "/api/export")
        self.assertEqual(code, 200)
        self.assertTrue(exp["public_info"]["ws_enabled"])
        self.assertEqual(exp["public_info"]["ws_mode"], "reverse_proxy")
        self.assertEqual(
            [x["protocol"] for x in exp["share_links"]],
            ["vless", "vless-ws", "vless", "vless-ws"],
        )

        with mock.patch(
            "app.admin_server._probe_reality_sni",
            return_value={
                "ok": True,
                "host": "www.apple.com",
                "ip": "17.253.144.10",
                "tls_version": "TLSv1.3",
                "tls13": True,
                "alpn": "h2",
                "h2": True,
                "latency_ms": 42,
                "warnings": [],
                "error": "",
            },
        ):
            code, sni_res = self._req("POST", "/api/probe/sni", {"sni": "www.apple.com"})
            self.assertEqual(code, 200)
            self.assertTrue(sni_res["ok"])

        with mock.patch(
            "app.health_guard.clash_get_proxies",
            return_value={"proxies": {}},
        ):
            code, fo_res = self._req("POST", "/api/failover/check", {})
            self.assertEqual(code, 200, msg=fo_res)
            self.assertTrue(fo_res["ok"])


if __name__ == "__main__":
    unittest.main()
