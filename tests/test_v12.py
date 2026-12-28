"""Unit and API integration tests for v1.2.0 features."""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from app.admin_auth import ensure_admin_credentials
from app.admin_server import create_server
from app.builder import (
    build_clash_yaml_subscription,
    build_config,
    build_loon_subscription,
    build_singbox_json_subscription,
    build_surge_subscription,
    inspect_region_nodes,
    load_or_create_public_inbound,
    select_nodes_for_region,
    write_subscription_bundle,
)
from app.clash_client import summarize_connections, summarize_subscription_ips
from app.notifier import EVENT_KEYS
from app.parsers.models import ParsedNode
from app.prometheus_metrics import render_prometheus_metrics
from app.settings import (
    default_settings_template,
    validate_dns_server_url,
    validate_settings_dict,
)


class TestV12Core(unittest.TestCase):
    def test_dns_validation_and_ssrf_guards(self) -> None:
        self.assertEqual(validate_dns_server_url("https://1.1.1.1/dns-query"), "https://1.1.1.1/dns-query")
        self.assertEqual(validate_dns_server_url("tls://dns.google:853"), "tls://dns.google:853")
        self.assertEqual(validate_dns_server_url("udp://223.5.5.5:53"), "udp://223.5.5.5:53")
        self.assertEqual(validate_dns_server_url("", allow_empty=True), "")

        for bad in (
            "http://1.1.1.1/dns-query",
            "https://user:pass@1.1.1.1/dns-query",
            "https://127.0.0.1/dns-query",
            "udp://169.254.169.254:53",
            "tls://localhost:853",
            "https://1.1.1.1:99999/dns-query",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                validate_dns_server_url(bad)

        # Port conflict detection for AnyTLS & TUIC v5
        base = default_settings_template()
        base["regions"][0]["sub_url"] = "file:///data/up.txt"
        validated = validate_settings_dict(base)
        self.assertEqual(validated["dns_mode"], "local")
        self.assertFalse(validated["public_anytls_enabled"])
        self.assertFalse(validated["public_tuic_enabled"])

        with self.assertRaises(ValueError):
            validate_settings_dict(
                {**base, "public_hy2_enabled": True, "public_tuic_enabled": True, "public_hy2_port": 20821, "public_tuic_port": 20821}
            )
        with self.assertRaises(ValueError):
            validate_settings_dict(
                {**base, "public_anytls_enabled": True, "public_anytls_port": 20820}
            )

    def test_custom_dns_anytls_tuic_server_and_client_pass_singbox_check(self) -> None:
        sb_bin = Path("/usr/local/bin/sing-box")
        if not sb_bin.exists():
            self.skipTest("sing-box binary not found")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            cert_dir = d / "certs"
            cert_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-keyout",
                    str(cert_dir / "privkey.pem"),
                    "-out",
                    str(cert_dir / "fullchain.pem"),
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    "/CN=relay.example.org",
                ],
                check=True,
                capture_output=True,
            )

            raw_settings = default_settings_template()
            raw_settings.update(
                {
                    "domain": "relay.example.org",
                    "dns_mode": "custom",
                    "dns_remote": "https://dns.google/dns-query",
                    "dns_direct": "udp://223.5.5.5:53",
                    "dns_strategy": "prefer_ipv4",
                    "public_hy2_enabled": True,
                    "public_anytls_enabled": True,
                    "public_anytls_port": 20823,
                    "public_tuic_enabled": True,
                    "public_tuic_port": 20824,
                    "public_tuic_congestion": "bbr",
                    "regions": [
                        {
                            "tag": "us",
                            "enabled": True,
                            "remark": "relay-US",
                            "lan_port": 20811,
                            "sub_url": "file:///data/up.txt",
                            "protocols": ["anytls"],
                        }
                    ],
                }
            )
            settings = validate_settings_dict(raw_settings)
            user_order = ["auto", "us"]
            pub_cfg = load_or_create_public_inbound(d / "public_inbound.json", sb_bin, settings, user_order)
            self.assertIn("anytls_users", pub_cfg)
            self.assertIn("tuic_users", pub_cfg)
            node = ParsedNode(
                protocol="anytls",
                remark="US-1",
                outbound={
                    "type": "anytls",
                    "tag": "us",
                    "server": "192.0.2.10",
                    "server_port": 443,
                    "password": "p1",
                    "tls": {"enabled": True, "server_name": "a.example.com"},
                },
            )
            cfg = build_config(
                [{"username": "relay", "password": "secret"}],
                {"us": node},
                pub_cfg,
                settings["regions"],
                settings,
                user_order,
                cert_dir=cert_dir,
            )
            self.assertEqual(cfg["dns"]["final"], "remote-dns")
            self.assertEqual(cfg["dns"]["strategy"], "prefer_ipv4")
            remote_srv = next(s for s in cfg["dns"]["servers"] if s["tag"] == "remote-dns")
            self.assertEqual(remote_srv["domain_resolver"], "local-dns")
            ib_types = {ib["type"] for ib in cfg["inbounds"]}
            self.assertTrue({"vless", "hysteria2", "anytls", "tuic"}.issubset(ib_types))

            if sb_bin.is_file():
                srv_path = d / "server.json"
                srv_path.write_text(json.dumps(cfg), encoding="utf-8")
                pr = subprocess.run([str(sb_bin), "check", "-c", str(srv_path)], capture_output=True, text=True, check=False)
                self.assertEqual(pr.returncode, 0, msg=pr.stdout + pr.stderr)
                self.assertNotIn("WARN", pr.stdout + pr.stderr)

            # Client exports contain AnyTLS & TUIC v5
            clash_txt = build_clash_yaml_subscription(pub_cfg, settings, settings["regions"])
            self.assertIn("[AnyTLS]", clash_txt)
            self.assertIn("[TUIC]", clash_txt)
            surge_txt = build_surge_subscription(pub_cfg, settings, settings["regions"])
            self.assertIn("= tuic-v5,", surge_txt)
            loon_txt = build_loon_subscription(pub_cfg, settings, settings["regions"])
            self.assertIn("= TUIC,", loon_txt)

            sb_client_txt = build_singbox_json_subscription(pub_cfg, settings, settings["regions"])
            self.assertIn("[AnyTLS]", sb_client_txt)
            self.assertIn("[TUIC]", sb_client_txt)
            if sb_bin.is_file():
                cli_path = d / "client.json"
                cli_path.write_text(sb_client_txt, encoding="utf-8")
                prc = subprocess.run([str(sb_bin), "check", "-c", str(cli_path)], capture_output=True, text=True, check=False)
                self.assertEqual(prc.returncode, 0, msg=prc.stdout + prc.stderr)
                self.assertNotIn("WARN", prc.stdout + prc.stderr)

            bundle = write_subscription_bundle(d / "bundle", pub_cfg, settings["regions"], settings)
            self.assertEqual(len(bundle), 4)
            links_txt = bundle[1].read_text(encoding="utf-8")
            self.assertIn("anytls://", links_txt)
            self.assertIn("tuic://", links_txt)

    def test_pin_block_node_selection_and_inspection(self) -> None:
        nodes = [
            ParsedNode("anytls", "US-Bad", {"type": "anytls", "server": "192.0.2.1", "server_port": 443}),
            ParsedNode("anytls", "US-Backup", {"type": "anytls", "server": "192.0.2.2", "server_port": 443}),
            ParsedNode("vless", "US-Pinned", {"type": "vless", "server": "192.0.2.3", "server_port": 443}),
            ParsedNode("vmess", "US-IgnoreProto", {"type": "vmess", "server": "192.0.2.4", "server_port": 443}),
        ]
        region = {
            "tag": "us",
            "protocols": ["anytls", "vless"],
            "node_regex": "US-",
            "exclude_regex": "",
            "top_n": 2,
            "pinned_nodes": ["US-Pinned"],
            "blocked_nodes": ["US-Bad"],
        }
        chosen = select_nodes_for_region(nodes, region)
        self.assertEqual([n.remark for n in chosen], ["US-Pinned", "US-Backup"])

        inspected = inspect_region_nodes(nodes, region)
        by_name = {item["remark"]: item for item in inspected}
        self.assertEqual(by_name["US-Bad"]["status"], "blocked")
        self.assertEqual(by_name["US-Pinned"]["status"], "selected")
        self.assertTrue(by_name["US-Pinned"]["pinned"])
        self.assertEqual(by_name["US-Backup"]["status"], "selected")
        self.assertEqual(by_name["US-IgnoreProto"]["status"], "excluded_protocol")

    def test_online_ip_audit_notifier_event_and_prometheus_metric(self) -> None:
        self.assertIn("sub_ip_limit", EVENT_KEYS)
        conn_payload = {
            "connections": [
                {"id": "c1", "metadata": {"user": "sub_abcd1234:us", "sourceIP": "::ffff:203.0.113.10", "host": "a.com"}},
                {"id": "c2", "metadata": {"user": "sub_abcd1234:us", "sourceIP": "203.0.113.10", "host": "b.com"}},
                {"id": "c3", "metadata": {"user": "sub_abcd1234:auto", "sourceIP": "203.0.113.11", "host": "c.com"}},
                {"id": "c4", "metadata": {"user": "us", "sourceIP": "198.51.100.5", "host": "d.com"}},
            ]
        }
        ip_summary = summarize_subscription_ips(conn_payload)
        self.assertEqual(ip_summary["sub_abcd1234"]["online_ip_count"], 2)
        self.assertEqual(ip_summary["sub_abcd1234"]["online_ips"], ["203.0.113.10", "203.0.113.11"])
        self.assertEqual(ip_summary["default"]["online_ip_count"], 1)

        rows = summarize_connections(conn_payload)
        self.assertEqual({r["source_ip"] for r in rows}, {"203.0.113.10", "203.0.113.11", "198.51.100.5"})

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            (data_dir / "public_inbound.json").write_text(
                json.dumps({"subscriptions": [{"id": "sub_abcd1234", "traffic_limit_gb": 10}]}),
                encoding="utf-8",
            )
            prom = render_prometheus_metrics(data_dir, sub_online_ips=ip_summary)
            self.assertIn('relay_box_subscription_online_ips{sub_id="sub_abcd1234"} 2', prom)


class TestV12AdminAPIs(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        self.sb_bin = Path("/usr/local/bin/sing-box")
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "RELAY_DATA_DIR": str(self.data_dir),
                "ADMIN_PASSWORD": "AdminV12TestPassword!",
                "UPDATE_CHECK_ENABLED": "false",
            },
            clear=False,
        )
        self._env_patch.start()
        ensure_admin_credentials(self.data_dir)
        self.server = create_server(self.data_dir, self.sb_bin, host="127.0.0.1", port=0)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        self.cookie = ""
        self.csrf = ""

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=3)
        self._env_patch.stop()
        self._tmp.cleanup()

    def _req(self, method: str, path: str, body: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs: dict[str, str] = {}
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if method in ("POST", "PUT", "DELETE") and self.csrf:
            hdrs["X-CSRF-Token"] = self.csrf
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, raw, resp_hdrs

    def test_region_nodes_api_max_online_ips_and_telemetry(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest("sing-box binary not found")

        st, raw, hdrs = self._req("POST", "/api/login", {"password": "AdminV12TestPassword!"})
        self.assertEqual(st, 200)
        self.cookie = hdrs["set-cookie"].split(";", 1)[0]
        self.csrf = json.loads(raw.decode("utf-8"))["csrf_token"]

        up_file = self.data_dir / "up.txt"
        up_file.write_text(
            "anytls://p1@192.0.2.10:443?sni=a.example.com#US-First\n"
            "anytls://p2@192.0.2.20:443?sni=b.example.com#US-Second\n",
            encoding="utf-8",
        )
        s = default_settings_template()
        s.update({"domain": "relay.example.org", "metrics_enabled": True})
        s["regions"][0]["sub_url"] = up_file.as_uri()
        st, raw, _ = self._req("PUT", "/api/settings", {"settings": s})
        self.assertEqual(st, 200, msg=raw)

        # Inspect nodes
        st, raw, _ = self._req("GET", "/api/regions/us/nodes")
        self.assertEqual(st, 200, msg=raw)
        nd = json.loads(raw.decode("utf-8"))
        self.assertEqual(nd["total"], 2)

        # Pin US-Second and block US-First
        st, raw, _ = self._req(
            "PUT",
            "/api/regions/us/nodes",
            {"pinned_nodes": ["US-Second"], "blocked_nodes": ["US-First"]},
        )
        self.assertEqual(st, 200, msg=raw)
        self.assertEqual(json.loads(raw.decode("utf-8"))["selected"], "US-Second")

        # Custom subscription with max_online_ips=1
        st, raw, _ = self._req(
            "POST",
            "/api/subscriptions",
            {"name": "Friend", "include_auto": True, "regions": ["us"], "max_online_ips": 1},
        )
        self.assertEqual(st, 201, msg=raw)
        sub_obj = json.loads(raw.decode("utf-8"))["subscription"]
        self.assertEqual(sub_obj["max_online_ips"], 1)
        sub_id = sub_obj["id"]

        # Telemetry reports online IP limit exceeded
        fake_conns = {
            "uploadTotal": 100,
            "downloadTotal": 200,
            "connections": [
                {"id": "1", "metadata": {"user": f"{sub_id}:us", "sourceIP": "203.0.113.1"}},
                {"id": "2", "metadata": {"user": f"{sub_id}:us", "sourceIP": "203.0.113.2"}},
            ],
        }
        with (
            mock.patch("app.admin_server.clash_get_connections", return_value=fake_conns),
            mock.patch("app.admin_server.clash_get_proxies", return_value={"proxies": {}}),
        ):
            st, raw, _ = self._req("GET", "/api/telemetry")
            self.assertEqual(st, 200, msg=raw)
            tele = json.loads(raw.decode("utf-8"))
            self.assertEqual(tele["sub_online_ips"][sub_id]["online_ip_count"], 2)
            self.assertTrue(tele["sub_online_ips"][sub_id]["exceeded"])
