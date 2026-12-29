"""Unit and API integration tests for v1.1.0 features."""

from __future__ import annotations

import http.client
import json
import os
import re
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import yaml

from app.admin_auth import ensure_admin_credentials
from app.admin_server import create_server
from app.builder import (
    build_loon_subscription,
    build_surge_subscription,
    write_subscription_bundle,
)
from app.config_history import (
    MAX_HISTORY_ENTRIES,
    diff_settings_snapshot,
    list_settings_history,
    load_settings_snapshot,
    record_settings_snapshot,
)
from app.portal import render_portal_html
from app.prometheus_metrics import render_prometheus_metrics
from app.settings import SETTINGS_SCHEMA_VERSION, default_settings_template, validate_settings_dict
from app.sub_server import FORMAT_SPECS, detect_format_from_ua

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestV11Core(unittest.TestCase):
    def test_schema_version_default_legacy_and_validation(self) -> None:
        tpl = default_settings_template()
        self.assertEqual(tpl["schema_version"], SETTINGS_SCHEMA_VERSION)

        # Legacy settings without schema_version default to 1
        legacy = {
            "domain": "relay.example.org",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "auto",
            "regions": [
                {
                    "tag": "us",
                    "lan_port": 20811,
                    "sub_url": "file:///data/up.txt",
                    "protocols": ["anytls"],
                }
            ],
        }
        validated = validate_settings_dict(legacy)
        self.assertEqual(validated["schema_version"], 1)

        # Invalid schema_version values rejected
        for bad in (True, False, "1", 0, SETTINGS_SCHEMA_VERSION + 1):
            with self.assertRaises(ValueError):
                validate_settings_dict({**legacy, "schema_version": bad})

    def test_config_history_dedup_pruning_redaction_and_traversal_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            s1 = {
                "domain": "a.example.org",
                "default_sub_url": "https://sub.example.org/feed?token=SUPERSECRETTOKEN",
                "exit_nodes": [
                    {
                        "id": "wg1",
                        "type": "wireguard",
                        "private_key": "PRIVKEYSECRET",
                        "preshared_key": "PSKSECRET",
                    }
                ],
                "regions": [
                    {"tag": "us", "enabled": True, "sub_url": "https://prov.example.org/sub/abc123?key=SECRETKEY"},
                ],
            }
            m1 = record_settings_snapshot(data_dir, s1, source="put_settings", actor_ip="127.0.0.1")
            self.assertIsNotNone(m1)
            assert m1 is not None

            # Duplicate content is deduplicated
            self.assertIsNone(record_settings_snapshot(data_dir, s1, source="put_settings"))
            self.assertEqual(len(list_settings_history(data_dir)), 1)

            # Redacted diff hides secrets
            s2 = {**s1, "domain": "b.example.org"}
            diff = diff_settings_snapshot(data_dir, m1["id"], s2)
            joined = "\n".join(diff["diff_lines"])
            self.assertTrue(diff["has_changes"])
            self.assertNotIn("SUPERSECRETTOKEN", joined)
            self.assertNotIn("PRIVKEYSECRET", joined)
            self.assertNotIn("PSKSECRET", joined)
            self.assertNotIn("SECRETKEY", joined)
            self.assertIn("a.example.org", joined)
            self.assertIn("b.example.org", joined)

            # Traversal IDs are rejected
            for bad_id in ("../settings", "20260101T000000Z-abc", "../../etc/passwd"):
                with self.assertRaises(ValueError):
                    load_settings_snapshot(data_dir, bad_id)

            # Pruning keeps at most MAX_HISTORY_ENTRIES snapshots
            hdir = data_dir / "history"
            for i in range(MAX_HISTORY_ENTRIES + 5):
                # Use deterministic distinct revision stems via record + rename? Wait: call directly with distinct second.
                rec = {
                    "id": f"20260101T00{i // 60:02d}{i % 60:02d}Z-abcdef",
                    "created_at": "2026-01-01T00:00:00Z",
                    "source": "seed",
                    "actor_ip": "",
                    "summary": f"d{i}",
                    "sha256": f"{i:064x}",
                    "region_count": 1,
                    "settings": {"domain": f"d{i}.example.org", "regions": []},
                }
                (hdir / f"{rec['id']}.json").write_text(json.dumps(rec), encoding="utf-8")
            record_settings_snapshot(
                data_dir,
                {"domain": "final.example.org", "regions": []},
                source="put_settings",
            )
            items = list_settings_history(data_dir)
            self.assertEqual(len(items), MAX_HISTORY_ENTRIES)

    def test_surge_loon_shadowrocket_generators_ua_detection_and_portal(self) -> None:
        self.assertEqual(detect_format_from_ua("Surge/5.8.0"), "surge")
        self.assertEqual(detect_format_from_ua("Loon/3.2.1 CFNetwork"), "loon")
        self.assertEqual(detect_format_from_ua("Shadowrocket/2.2.48"), "shadowrocket")
        self.assertEqual(detect_format_from_ua("Clash.Meta/1.18"), "clash")
        self.assertEqual(detect_format_from_ua("SFI/1.14.0 sing-box"), "singbox")
        self.assertEqual(detect_format_from_ua("RelayBox-iOS/3.0.0 (sing-box)"), "singbox")
        self.assertEqual(detect_format_from_ua("curl/8.7.1"), "v2rayn")
        for fmt in ("shadowrocket", "surge", "loon"):
            self.assertIn(fmt, FORMAT_SPECS)

        public_cfg = {
            "domain": "relay.example.org",
            "vless_port": 20820,
            "sni": "www.apple.com",
            "public_key": "PUBKEY123",
            "short_id": "aabbccdd",
            "users": {"auto": "11111111-1111-4111-8111-111111111111", "us": "22222222-2222-4222-8222-222222222222"},
            "hy2_users": {"auto": "hy2-auto-pw", "us": "hy2-us-pw"},
        }
        settings = {
            "lan_auto_remark": "relay,auto\n[inject]",
            "sub_rule_template": "cn_direct",
            "public_hy2_enabled": True,
            "public_hy2_port": 20821,
            "public_ws_enabled": True,
            "public_ws_mode": "tls",
            "public_ws_port": 20822,
            "public_ws_path": "/ws",
            "public_ws_host": "cdn.example.org",
        }
        regions = [{"tag": "us", "remark": "US-Node", "enabled": True}]

        surge_txt = build_surge_subscription(public_cfg, settings, regions)
        self.assertIn("[General]", surge_txt)
        self.assertIn("= hysteria2, relay.example.org, 20821, password=hy2-us-pw", surge_txt)
        self.assertNotIn("[inject]", surge_txt)
        self.assertIn("DOMAIN-SUFFIX,cn,DIRECT", surge_txt)
        self.assertIn("FINAL,RELAY", surge_txt)

        loon_txt = build_loon_subscription(public_cfg, settings, regions)
        self.assertIn("= VLESS, relay.example.org, 20820,", loon_txt)
        self.assertIn("reality-base64-pubkey=PUBKEY123", loon_txt)
        self.assertIn("= Hysteria2, relay.example.org, 20821,", loon_txt)
        self.assertIn("transport=ws, path=/ws, host=cdn.example.org", loon_txt)

        # write_subscription_bundle writes sub_surge.conf & sub_loon.conf while preserving 4-tuple return
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            bundle = write_subscription_bundle(tdir, public_cfg, regions, settings)
            self.assertEqual(len(bundle), 4)
            self.assertTrue((tdir / "sub_surge.conf").is_file())
            self.assertTrue((tdir / "sub_loon.conf").is_file())

        # Portal includes quick-import deep links and escapes HTML
        portal_html = render_portal_html(
            name='Team <script>alert(1)</script>',
            enabled=True,
            disabled_reason="",
            upload_bytes=1024,
            download_bytes=2048,
            limit_bytes=10 * 1024 * 1024,
            expires_at="2027-01-01T00:00:00Z",
            base_sub_url="https://relay.example.org:20880/sub/tok1234567890123",
            lang="en",
        )
        self.assertNotIn("<script>", portal_html)
        for scheme in ("relaybox://", "clash://", "sing-box://", "shadowrocket://", "surge:///", "loon://"):
            self.assertIn(scheme, portal_html)

    def test_monitoring_templates_reference_real_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            (data_dir / "failover_state.json").write_text(
                json.dumps({"groups": {"sel-us": {"region": "us", "last_delay_ms": 42, "consecutive_failures": 0}}}),
                encoding="utf-8",
            )
            prom_text = render_prometheus_metrics(data_dir)
            emitted = set(re.findall(r"^# TYPE (relay_box_[a-z0-9_]+) ", prom_text, re.MULTILINE))
            emitted.add("relay_box_tls_cert_days_remaining")  # emitted only when a TLS cert is installed

        mon_dir = REPO_ROOT / "deploy" / "monitoring"
        dashboard = json.loads((mon_dir / "grafana-dashboard.json").read_text(encoding="utf-8"))
        self.assertEqual(dashboard["schemaVersion"], 39)
        dash_metrics = set()
        for panel in dashboard["panels"]:
            for target in panel.get("targets", []):
                dash_metrics.update(re.findall(r"relay_box_[a-z0-9_]+", target.get("expr", "")))
        self.assertTrue(dash_metrics)
        self.assertEqual(dash_metrics - emitted, set())

        alerts = yaml.safe_load((mon_dir / "prometheus-alerts.yml").read_text(encoding="utf-8"))
        alert_metrics = set()
        for group in alerts["groups"]:
            for rule in group["rules"]:
                alert_metrics.update(re.findall(r"relay_box_[a-z0-9_]+", rule.get("expr", "")))
        self.assertTrue(alert_metrics)
        self.assertEqual(alert_metrics - emitted, set())


class TestV11AdminAPIs(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        self.sb_bin = Path("/usr/local/bin/sing-box")
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "RELAY_DATA_DIR": str(self.data_dir),
                "ADMIN_PASSWORD": "AdminV11TestPassword!",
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

    def _req(self, method: str, path: str, body: dict | None = None, *, headers: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = dict(headers or {})
        if self.cookie and "Cookie" not in hdrs:
            hdrs["Cookie"] = self.cookie
        if method in ("POST", "PUT", "DELETE") and self.csrf and "X-CSRF-Token" not in hdrs:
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

    def test_history_diff_rollback_export_deeplinks_and_esm_static(self) -> None:
        if not self.sb_bin.exists():
            self.skipTest("sing-box binary not found")

        # All modular ES module routes serve cleanly with ETag
        for mod in ("core", "dashboard", "regions", "export", "tls", "history", "version"):
            st, _, hdrs = self._req("GET", f"/js/{mod}.mjs")
            self.assertEqual(st, 200, msg=f"/js/{mod}.mjs -> {st}")
            self.assertIn("etag", hdrs)

        # Login
        st, raw, hdrs = self._req("POST", "/api/login", {"password": "AdminV11TestPassword!"})
        self.assertEqual(st, 200)
        self.cookie = hdrs["set-cookie"].split(";", 1)[0]
        self.csrf = json.loads(raw.decode("utf-8"))["csrf_token"]

        # Create initial settings (v1)
        up_file = self.data_dir / "up.txt"
        up_file.write_text("anytls://pw1@192.0.2.10:443?sni=a.example.com#US-1\n", encoding="utf-8")
        s1 = {
            "domain": "v1.example.org",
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
                    "sub_url": up_file.as_uri(),
                    "protocols": ["anytls"],
                }
            ],
        }
        st, raw, _ = self._req("PUT", "/api/settings", {"settings": s1})
        self.assertEqual(st, 200, msg=raw)

        # Update settings (v2)
        s2 = {**s1, "domain": "v2.example.org"}
        st, raw, _ = self._req("PUT", "/api/settings", {"settings": s2})
        self.assertEqual(st, 200, msg=raw)

        # History contains snapshots; diff vs v1 shows domain change
        st, raw, _ = self._req("GET", "/api/settings/history")
        self.assertEqual(st, 200)
        items = json.loads(raw.decode("utf-8"))["items"]
        self.assertGreaterEqual(len(items), 2)
        v1_item = next(it for it in items if "v1.example.org" in it["summary"])

        st, raw, _ = self._req("GET", f"/api/settings/history/{v1_item['id']}/diff")
        self.assertEqual(st, 200)
        diff = json.loads(raw.decode("utf-8"))
        self.assertTrue(diff["has_changes"])
        self.assertIn("v1.example.org", "\n".join(diff["diff_lines"]))
        self.assertIn("v2.example.org", "\n".join(diff["diff_lines"]))

        # Invalid/missing snapshot returns 404
        st, _, _ = self._req("GET", "/api/settings/history/20200101T000000Z-abcdef/diff")
        self.assertEqual(st, 404)

        # Rollback without CSRF fails (403)
        st, _, _ = self._req(
            "POST",
            f"/api/settings/history/{v1_item['id']}/rollback",
            {},
            headers={"X-CSRF-Token": "bad"},
        )
        self.assertEqual(st, 403)

        # Rollback restores v1.example.org and writes audit event
        st, raw, _ = self._req("POST", f"/api/settings/history/{v1_item['id']}/rollback", {})
        self.assertEqual(st, 200, msg=raw)
        st, raw, _ = self._req("GET", "/api/settings")
        self.assertEqual(json.loads(raw.decode("utf-8"))["settings"]["domain"], "v1.example.org")
        st, raw, _ = self._req("GET", "/api/audit")
        self.assertIn("settings_rollback", raw.decode("utf-8"))

        # Export payload includes new formats + deep_links
        st, raw, _ = self._req("GET", "/api/export")
        self.assertEqual(st, 200)
        exp = json.loads(raw.decode("utf-8"))
        for fmt in ("v2rayn", "shadowrocket", "clash", "singbox", "surge", "loon"):
            self.assertIn(fmt, exp["public_sub_urls"])
        dl = exp["subscriptions"][0]["deep_links"]
        for k in ("relaybox", "clash", "singbox", "shadowrocket", "surge", "loon"):
            self.assertIn(k, dl)
