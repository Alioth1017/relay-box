"""Tests for bundled offline .srs geo assets, DNS rule_set sync, and source switching."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Self
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.builder import _build_dns_config, build_config
from app.geo_assets import (
    BUNDLED_GEO_DIR,
    CORE_SRS_IDS,
    get_geo_assets_status,
    is_valid_srs_file,
    refresh_geo_assets_if_stale,
    seed_bundled_geo_assets,
)
from app.parsers import ParsedNode
from app.rulesets import (
    build_singbox_rule_sets,
    canonical_core_srs_filename,
    is_geoip_ruleset,
    resolve_builtin_ruleset_url,
    rewrite_known_ruleset_url_for_source,
)
from app.settings import (
    default_settings_template,
    desktop_settings_template,
    validate_settings_dict,
)


def _sample_node() -> ParsedNode:
    return ParsedNode(
        remark="US-1",
        protocol="anytls",
        outbound={
            "type": "anytls",
            "tag": "us",
            "server": "198.51.100.1",
            "server_port": 443,
            "password": "test-password",
            "tls": {"enabled": True, "server_name": "example.com"},
        },
    )


def _sample_public_cfg(domain: str = "") -> dict:
    return {
        "domain": domain,
        "sni": "www.apple.com",
        "private_key": "",
        "public_key": "",
        "short_id": "",
        "sub_token": "tok_test",
        "users": {},
        "hy2_users": {},
        "anytls_users": {},
        "tuic_users": {},
        "subscriptions": [],
    }


class TestGeoAssetsAndDNSRuleSets(unittest.TestCase):
    def setUp(self) -> None:
        self._old_bg = os.environ.get("RELAY_DISABLE_BG_GEO_REFRESH")
        os.environ["RELAY_DISABLE_BG_GEO_REFRESH"] = "1"

    def tearDown(self) -> None:
        if self._old_bg is None:
            os.environ.pop("RELAY_DISABLE_BG_GEO_REFRESH", None)
        else:
            os.environ["RELAY_DISABLE_BG_GEO_REFRESH"] = self._old_bg

    def test_bundled_core_srs_assets_exist_and_have_valid_magic(self) -> None:
        for filename in CORE_SRS_IDS:
            path = BUNDLED_GEO_DIR / filename
            self.assertTrue(path.is_file(), f"Missing bundled asset: {path}")
            self.assertTrue(is_valid_srs_file(path), f"Invalid SRS magic/size: {path}")

    def test_seed_and_refresh_validate_magic_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            geo_dir = Path(tmp) / "geo"
            seeded = seed_bundled_geo_assets(geo_dir)
            self.assertEqual(len(seeded), 4)
            # Second call is a no-op because files are valid
            self.assertEqual(seed_bundled_geo_assets(geo_dir), [])
            status_initial = get_geo_assets_status(geo_dir)
            self.assertEqual(status_initial["total_count"], 4)
            self.assertEqual(status_initial["ready_count"], 4)
            self.assertEqual(status_initial["last_updated_at"], "")

            valid_bytes = (geo_dir / "geosite-cn.srs").read_bytes()

            class _FakeResp:
                def __init__(self, payload: bytes) -> None:
                    self._payload = payload

                def read(self, _n: int = -1) -> bytes:
                    return self._payload

                def __enter__(self) -> Self:
                    return self

                def __exit__(self, *_args: object) -> None:
                    return None

            class _FakeOpener:
                def __init__(self, payload: bytes) -> None:
                    self._payload = payload

                def open(self, _req: object, timeout: int = 15) -> _FakeResp:
                    _ = timeout
                    return _FakeResp(self._payload)

            # Corrupt payload must be rejected without clobbering existing valid file
            with mock.patch(
                "app.geo_assets.urllib.request.build_opener",
                return_value=_FakeOpener(b"NOT_AN_SRS_FILE" * 20),
            ):
                res = refresh_geo_assets_if_stale(geo_dir, source="metacubex", max_age_seconds=0)
            self.assertFalse(any(res.values()))
            self.assertEqual((geo_dir / "geosite-cn.srs").read_bytes(), valid_bytes)
            self.assertFalse((geo_dir / ".source").exists())

            # Valid SRS payload updates all core files and records marker
            fresh_payload = b"SRS" + b"\x01" * 128
            with mock.patch(
                "app.geo_assets.urllib.request.build_opener",
                return_value=_FakeOpener(fresh_payload),
            ):
                res = refresh_geo_assets_if_stale(geo_dir, source="metacubex", max_age_seconds=0)
            self.assertTrue(all(res.values()))
            self.assertEqual((geo_dir / ".source").read_text(encoding="utf-8").strip(), "metacubex")
            self.assertEqual((geo_dir / "geosite-cn.srs").read_bytes(), fresh_payload)
            status_after = get_geo_assets_status(geo_dir)
            self.assertEqual(status_after["source"], "metacubex")
            self.assertTrue(bool(status_after["last_updated_at"]))

            # force=True refreshes even when source matches and mtime is fresh
            forced_payload = b"SRS" + b"\x02" * 128
            with mock.patch(
                "app.geo_assets.urllib.request.build_opener",
                return_value=_FakeOpener(forced_payload),
            ):
                res_force = refresh_geo_assets_if_stale(
                    geo_dir, source="metacubex", max_age_seconds=86400, force=True
                )
            self.assertTrue(all(res_force.values()))
            self.assertEqual((geo_dir / "geosite-geolocation-not-cn.srs").read_bytes(), forced_payload)

    def test_ruleset_source_urls_and_ir_fallback(self) -> None:
        self.assertIn("SagerNet/sing-geosite", resolve_builtin_ruleset_url("geosite-cn", "sagernet"))
        self.assertIn("MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs", resolve_builtin_ruleset_url("geosite-cn", "metacubex"))
        self.assertIn("MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs", resolve_builtin_ruleset_url("geoip-cn", "metacubex"))
        # MetaCubeX has no geosite/ir.srs — must fall back to SagerNet
        self.assertEqual(
            resolve_builtin_ruleset_url("geosite-ir", "metacubex"),
            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-ir.srs",
        )
        # Non-CN (!CN) maps cleanly without `!` in local tag/filename
        self.assertEqual(
            resolve_builtin_ruleset_url("geosite-geolocation-not-cn", "sagernet"),
            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
        )
        self.assertEqual(
            resolve_builtin_ruleset_url("geosite-geolocation-not-cn", "metacubex"),
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/geolocation-!cn.srs",
        )
        self.assertEqual(
            canonical_core_srs_filename("non-cn-geosite", ""),
            "geosite-geolocation-not-cn.srs",
        )
        # Rewriting known starter URLs
        self.assertEqual(
            rewrite_known_ruleset_url_for_source(
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
                "metacubex",
            ),
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs",
        )
        self.assertEqual(
            rewrite_known_ruleset_url_for_source("https://custom.example.com/my.srs", "metacubex"),
            "https://custom.example.com/my.srs",
        )
        self.assertEqual(
            canonical_core_srs_filename("cn-geosite", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"),
            "geosite-cn.srs",
        )
        self.assertIsNone(canonical_core_srs_filename("cn-geosite", "https://custom.example.com/my.srs"))
        self.assertTrue(is_geoip_ruleset("cn-geoip", ""))
        self.assertTrue(is_geoip_ruleset("custom", "https://example.com/geoip/jp.srs"))
        self.assertFalse(is_geoip_ruleset("cn-geosite", "https://example.com/geosite/cn.srs"))

    def test_settings_validate_rule_set_source(self) -> None:
        tpl = default_settings_template()
        tpl["regions"][0]["sub_url"] = "https://example.com/sub"
        self.assertEqual(tpl["rule_set_source"], "sagernet")

        tpl["rule_set_source"] = "metacubex"
        validated = validate_settings_dict(tpl)
        self.assertEqual(validated["rule_set_source"], "metacubex")

        tpl["rule_set_source"] = "invalid-source"
        with self.assertRaises(ValueError):
            validate_settings_dict(tpl)

    def test_desktop_dns_includes_cn_geosite_clash_mode_and_excludes_geoip(self) -> None:
        raw = desktop_settings_template()
        raw["rule_set_source"] = "metacubex"
        raw["route_rules"].append(
            {
                "id": "custom-direct",
                "name": "Custom Direct",
                "enabled": True,
                "domains": ["mycorp.local"],
                "rule_sets": [],
                "outbound": "direct",
            }
        )
        settings = validate_settings_dict(raw)
        settings["tun_enabled"] = True

        with tempfile.TemporaryDirectory() as tmp:
            geo_dir = Path(tmp) / "geo"
            seed_bundled_geo_assets(geo_dir)

            # Desktop TUN mode MUST keep rule_set entries remote (for IPC sanitizer)
            tun_cfg = build_config(
                [{"username": "relay", "password": "secret"}],
                {"us": _sample_node()},
                _sample_public_cfg(),
                settings["regions"],
                settings,
                ["auto", "us"],
                local_geo_dir=geo_dir,
            )
            for rs in tun_cfg["route"]["rule_set"]:
                self.assertEqual(rs["type"], "remote")
                self.assertIn("MetaCubeX/meta-rules-dat", rs["url"])

            dns_rules = tun_cfg["dns"]["rules"]
            self.assertEqual(dns_rules[0], {"clash_mode": "direct", "server": "direct-dns"})
            self.assertEqual(dns_rules[1], {"clash_mode": "global", "server": "remote-dns"})
            rs_dns_rule = next(r for r in dns_rules if "rule_set" in r)
            self.assertEqual(rs_dns_rule["rule_set"], ["cn-geosite"])
            self.assertNotIn("cn-geoip", rs_dns_rule["rule_set"])
            self.assertEqual(rs_dns_rule["server"], "direct-dns")
            suffix_dns_rule = next(r for r in dns_rules if "domain_suffix" in r)
            self.assertIn("mycorp.local", suffix_dns_rule["domain_suffix"])
            self.assertIn(".cn", suffix_dns_rule["domain_suffix"])

            # Desktop User mode (tun_enabled=False) uses bundled local .srs files
            settings["tun_enabled"] = False
            user_cfg = build_config(
                [{"username": "relay", "password": "secret"}],
                {"us": _sample_node()},
                _sample_public_cfg(),
                settings["regions"],
                settings,
                ["auto", "us"],
                local_geo_dir=geo_dir,
            )
            for rs in user_cfg["route"]["rule_set"]:
                self.assertEqual(rs["type"], "local")
                self.assertTrue(Path(rs["path"]).is_file())

    def test_build_singbox_rule_sets_defaults_remain_remote(self) -> None:
        sets = build_singbox_rule_sets(
            [{"id": "r1", "enabled": True, "rule_sets": ["geosite-cn", "geoip-cn"]}],
            [],
            {"us"},
        )
        self.assertEqual(len(sets), 2)
        self.assertTrue(all(s["type"] == "remote" for s in sets))
        # Direct helper test
        dns_doc = _build_dns_config(
            {"dns_mode": "custom", "dns_remote": "https://1.1.1.1/dns-query", "dns_direct": "udp://223.5.5.5:53"},
            sb_rule_sets=sets,
            enabled_route_rules=[{"id": "r1", "enabled": True, "outbound": "direct", "rule_sets": ["geosite-cn", "geoip-cn"]}],
        )
        self.assertTrue(any(r.get("rule_set") == ["geosite-cn"] for r in dns_doc["rules"]))

    def test_admin_geo_refresh_endpoint_and_settings_status(self) -> None:
        import json
        import threading
        import urllib.request

        from app.admin_server import create_server

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            data_dir.mkdir(parents=True)
            srv = create_server(data_dir, Path("/nonexistent/sing-box"), host="127.0.0.1", port=0)
            port = srv.server_address[1]
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                pw = (data_dir / "admin_password.txt").read_text(encoding="utf-8").strip()
                login_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/login",
                    data=json.dumps({"password": pw}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(login_req, timeout=10) as resp:
                    cookie = resp.headers["Set-Cookie"].split(";", 1)[0]
                    csrf = json.loads(resp.read().decode("utf-8"))["csrf_token"]

                get_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/settings",
                    headers={"Cookie": cookie},
                )
                with urllib.request.urlopen(get_req, timeout=10) as resp:
                    got = json.loads(resp.read().decode("utf-8"))
                self.assertIn("geo_status", got)
                self.assertEqual(got["geo_status"]["total_count"], 4)
                self.assertEqual(got["geo_status"]["ready_count"], 4)
                self.assertIn("rule_set_sources", got)

                with mock.patch(
                    "app.routes.settings.refresh_geo_assets_if_stale",
                    return_value={fn: True for fn in CORE_SRS_IDS},
                ), mock.patch("app.admin_server._signal_supervisor", return_value=False):
                    ref_req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/geo/refresh",
                        data=json.dumps({"source": "metacubex"}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "Cookie": cookie, "X-CSRF-Token": csrf},
                        method="POST",
                    )
                    with urllib.request.urlopen(ref_req, timeout=10) as resp:
                        ref = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(ref["ok"])
                self.assertEqual(ref["updated_count"], 4)
                self.assertEqual(ref["total_count"], 4)
                self.assertIn("geo_status", ref)
            finally:
                srv.shutdown()
                srv.server_close()
                thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
