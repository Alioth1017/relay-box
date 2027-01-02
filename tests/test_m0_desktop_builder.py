"""Unit tests for M0 desktop settings, parser hardening, and sing-box builder changes."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from app.builder import (
    PUBLIC_INBOUND_TAG,
    TUN_INBOUND_TAG,
    _resolve_tun_interface_name,
    build_config,
    build_local_export_nodes,
    load_or_create_public_inbound,
)
from app.parsers.models import ParsedNode, sanitize_ss_plugin_opts
from app.parsers.singbox_json import HOST_DIALER_FIELDS, parse_singbox_json
from app.settings import (
    DEFAULT_DESKTOP_TUN_EXCLUDE_ADDRESSES,
    DEFAULT_TUN_EXCLUDE_ADDRESSES,
    SETTINGS_SCHEMA_VERSION,
    check_tun_environment,
    default_settings_template,
    desktop_settings_template,
    get_data_dir,
    get_runtime_dir,
    get_sing_box_bin,
    validate_settings_dict,
)


def _sample_node(tag: str = "us") -> ParsedNode:
    return ParsedNode(
        protocol="vless",
        remark="US-1",
        outbound={
            "type": "vless",
            "tag": tag,
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "11111111-1111-4111-8111-111111111111",
        },
    )


def _sample_public_cfg(domain: str = "127.0.0.1") -> dict[str, Any]:
    return {
        "domain": domain,
        "vless_port": 20820,
        "sub_port": 21880,
        "sni": "www.apple.com",
        "sub_token": "tok_test_123456",
        "private_key": "",
        "public_key": "",
        "short_id": "abcd1234",
        "users": {"auto": "11111111-1111-4111-8111-111111111111", "us": "22222222-2222-4222-8222-222222222222"},
        "hy2_users": {},
        "anytls_users": {},
        "tuic_users": {},
        "subscriptions": [],
    }


class TestM0ParserHardening(unittest.TestCase):
    def test_host_dialer_fields_stripped(self) -> None:
        expected_fields = {
            "netns",
            "protect_path",
            "bind_address_no_port",
            "reuse_addr",
            "connect_timeout",
            "tcp_fast_open",
            "tcp_multi_path",
            "udp_fragment",
        }
        self.assertTrue(expected_fields.issubset(HOST_DIALER_FIELDS))

        doc = {
            "outbounds": [
                {
                    "tag": "node-1",
                    "type": "vless",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "detour": "evil",
                    "bind_interface": "eth0",
                    "routing_mark": 255,
                    "inet4_bind_address": "10.0.0.1",
                    "inet6_bind_address": "::1",
                    "netns": "/var/run/netns/host",
                    "protect_path": "/tmp/protect.sock",
                    "bind_address_no_port": True,
                    "reuse_addr": True,
                    "connect_timeout": "5s",
                    "tcp_fast_open": True,
                    "tcp_multi_path": True,
                    "udp_fragment": True,
                }
            ]
        }
        nodes = parse_singbox_json(doc)
        self.assertEqual(len(nodes), 1)
        ob = nodes[0].outbound
        for field in expected_fields | {"detour", "bind_interface", "routing_mark"}:
            self.assertNotIn(field, ob, f"Field {field!r} should have been stripped")

    def test_sanitize_ss_plugin_opts_allowlist_and_rejections(self) -> None:
        # Valid obfs-local / v2ray-plugin opts
        self.assertEqual(sanitize_ss_plugin_opts(""), "")
        self.assertEqual(
            sanitize_ss_plugin_opts("obfs=http;obfs-host=example.com;obfs-uri=/test"),
            "obfs=http;obfs-host=example.com;obfs-uri=/test",
        )
        self.assertEqual(
            sanitize_ss_plugin_opts("mode=websocket;host=cdn.example.com;path=/ws;tls;mux=1;fast-open"),
            "mode=websocket;host=cdn.example.com;path=/ws;tls;mux=1;fast-open",
        )
        self.assertEqual(
            sanitize_ss_plugin_opts("obfs=tls;obfs-host=example.com;\r\n"),
            "obfs=tls;obfs-host=example.com",
        )

        # Rejected keys, traversal, backslashes, shell metachars
        for bad in (
            "cert=/etc/passwd",
            "key=/etc/shadow",
            "ca=/tmp/ca.pem",
            "cacert=/tmp/ca.pem",
            "loglevel=debug",
            "exec=/bin/sh",
            "unknown-flag",
            "mode=websocket;path=/a/../b",
            "obfs=http;obfs-uri=/../secret",
            "mode=websocket;path=/a%2e%2e/b",
            "mode=websocket;path=\\windows\\system32",
            "obfs=http;obfs-uri=foo\\bar",
            "obfs=http;obfs-host=$(id)",
            "obfs=http;obfs-host=a|b",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                sanitize_ss_plugin_opts(bad)


class TestM0Settings(unittest.TestCase):
    def test_server_defaults_unchanged(self) -> None:
        tpl = default_settings_template()
        self.assertEqual(tpl["schema_version"], SETTINGS_SCHEMA_VERSION)
        self.assertEqual(tpl["schema_version"], 1)
        self.assertFalse(tpl["desktop_client_mode"])
        self.assertTrue(tpl["lan_auth_enabled"])
        self.assertTrue(tpl["public_vless_enabled"])
        self.assertTrue(tpl["sub_server_enabled"])
        self.assertEqual(tpl["lan_listen"], "0.0.0.0")
        self.assertEqual(tpl["domain"], "relay.example.com")
        self.assertEqual(tpl["lan_auto_port"], 20810)
        self.assertEqual(tpl["clash_api_port"], 20891)
        self.assertEqual(tpl["dns_mode"], "local")
        self.assertEqual(tpl["tun_interface_name"], "rb-tun0")
        self.assertEqual(tpl["tun_address"], "198.18.0.1/30")
        self.assertEqual(tpl["tun_address_v6"], "")
        self.assertFalse(tpl["tun_auto_route"])
        self.assertFalse(tpl["tun_strict_route"])
        self.assertEqual(tpl["tun_route_exclude_address"], list(DEFAULT_TUN_EXCLUDE_ADDRESSES))
        self.assertEqual(tpl["rule_sets"], [])
        self.assertEqual(tpl["route_rules"], [])

    def test_desktop_template_validates_and_has_expected_defaults(self) -> None:
        tpl = desktop_settings_template()
        validated = validate_settings_dict(tpl)
        self.assertTrue(validated["desktop_client_mode"])
        self.assertEqual(validated["domain"], "127.0.0.1")
        self.assertEqual(validated["lan_listen"], "127.0.0.1")
        self.assertFalse(validated["lan_auth_enabled"])
        self.assertFalse(validated["public_vless_enabled"])
        self.assertFalse(validated["sub_server_enabled"])
        self.assertEqual(validated["lan_auto_port"], 21810)
        self.assertEqual(validated["clash_api_port"], 21891)
        self.assertEqual(validated["sub_port"], 21880)
        self.assertEqual(validated["regions"][0]["lan_port"], 21811)
        self.assertEqual(validated["dns_mode"], "custom")
        self.assertEqual(validated["dns_remote"], "https://1.1.1.1/dns-query")
        self.assertEqual(validated["dns_direct"], "udp://223.5.5.5:53")
        self.assertEqual(validated["dns_strategy"], "prefer_ipv4")
        self.assertEqual(validated["tun_interface_name"], "auto")
        self.assertEqual(validated["tun_address"], "172.19.0.1/30")
        self.assertEqual(validated["tun_address_v6"], "fdfe:dcba:9876::1/126")
        self.assertTrue(validated["tun_auto_route"])
        self.assertTrue(validated["tun_strict_route"])
        self.assertEqual(
            validated["tun_route_exclude_address"],
            list(DEFAULT_DESKTOP_TUN_EXCLUDE_ADDRESSES),
        )
        for addr in ("::1/128", "fe80::/10", "fc00::/7", "224.0.0.0/4", "ff00::/8"):
            self.assertIn(addr, DEFAULT_DESKTOP_TUN_EXCLUDE_ADDRESSES)
        self.assertEqual(len(validated["rule_sets"]), 2)
        for rs in validated["rule_sets"]:
            self.assertEqual(rs["download_detour"], "auto")
        self.assertEqual(len(validated["route_rules"]), 2)
        self.assertEqual(validated["route_rules"][0]["id"], "non-cn-proxy")
        self.assertEqual(validated["route_rules"][0]["outbound"], "auto")
        self.assertEqual(validated["route_rules"][0]["rule_sets"], ["geosite-geolocation-not-cn"])
        self.assertEqual(validated["route_rules"][1]["id"], "cn-direct")
        self.assertEqual(validated["route_rules"][1]["outbound"], "direct")
        self.assertEqual(
            validated["route_rules"][1]["rule_sets"],
            [rs["id"] for rs in validated["rule_sets"]],
        )

    def test_lan_auth_disabled_fail_closed(self) -> None:
        base = desktop_settings_template()
        for bad_listen in ("0.0.0.0", "::", "192.168.1.10", "127.0.0.2"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_listen!r}"):
                validate_settings_dict({**base, "lan_auth_enabled": False, "lan_listen": bad_listen})

        for ok_listen in ("127.0.0.1", "::1"):
            val = validate_settings_dict({**base, "lan_auth_enabled": False, "lan_listen": ok_listen})
            self.assertFalse(val["lan_auth_enabled"])
            self.assertEqual(val["lan_listen"], ok_listen)

        # Builder also enforces fail-closed invariant
        bad_cfg = {**base, "lan_auth_enabled": False, "lan_listen": "0.0.0.0"}
        with self.assertRaises(ValueError):
            build_config(
                [{"username": "relay", "password": "secret"}],
                {"us": _sample_node()},
                _sample_public_cfg(),
                bad_cfg["regions"],
                bad_cfg,
                ["auto", "us"],
            )

    def test_disabled_public_and_sub_ports_excluded_from_collisions(self) -> None:
        base = desktop_settings_template()
        # All 5 public toggles False -> localhost domain allowed & disabled ports excluded
        val = validate_settings_dict(
            {
                **base,
                "domain": "localhost",
                "public_vless_port": 21810,  # same as lan_auto_port, allowed since disabled
                "sub_port": 21810,  # same as lan_auto_port, allowed since disabled
            }
        )
        self.assertEqual(val["domain"], "localhost")
        self.assertEqual(val["acme_email"], "admin@example.com")

        # Re-enabling public_vless_enabled brings back port collision check
        with self.assertRaises(ValueError):
            validate_settings_dict(
                {**base, "public_vless_enabled": True, "public_vless_port": 21810}
            )
        # Re-enabling sub_server_enabled brings back port collision check
        with self.assertRaises(ValueError):
            validate_settings_dict(
                {**base, "sub_server_enabled": True, "sub_port": 21810}
            )

    def test_tun_address_v6_validation(self) -> None:
        base = desktop_settings_template()
        self.assertEqual(
            validate_settings_dict({**base, "tun_address_v6": ""})["tun_address_v6"],
            "",
        )
        for bad_v6 in ("fdfe:dcba:9876::1", "172.19.0.1/30", "::/0", "::1/0", "ff02::1/128", "not-an-ip/64"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_v6!r}"):
                validate_settings_dict({**base, "tun_address_v6": bad_v6})

    def test_windows_path_helpers(self) -> None:
        with (
            mock.patch("app.settings.sys.platform", "win32"),
            mock.patch.dict(os.environ, {"LOCALAPPDATA": "/fake/localappdata"}, clear=False),
            mock.patch("app.settings.shutil.which", return_value=None),
            mock.patch.dict(os.environ, {"RELAY_DATA_DIR": "", "SING_BOX_BIN": "", "RELAY_RUNTIME_DIR": ""}, clear=False),
        ):
            self.assertNotEqual(str(get_data_dir()), "/data")
            self.assertTrue(str(get_sing_box_bin()).endswith("sing-box.exe"))
            self.assertEqual(get_runtime_dir(), Path("/fake/localappdata") / "relay-box" / "run")


class TestM0BuilderDesktop(unittest.TestCase):
    def test_resolve_tun_interface_name(self) -> None:
        self.assertIsNone(_resolve_tun_interface_name("auto", platform="darwin"))
        self.assertEqual(_resolve_tun_interface_name("auto", platform="win32"), "relay-box")
        self.assertEqual(_resolve_tun_interface_name("auto", platform="linux"), "rb-tun0")
        self.assertEqual(_resolve_tun_interface_name("utun9", platform="darwin"), "utun9")

    def test_desktop_config_dual_stack_selector_dns_and_no_public_inbounds(self) -> None:
        settings = validate_settings_dict(desktop_settings_template())
        settings["tun_enabled"] = True

        for plat, expected_iface in (("darwin", None), ("win32", "relay-box"), ("linux", "rb-tun0")):
            with mock.patch("app.builder.sys.platform", plat):
                cfg = build_config(
                    [{"username": "relay", "password": "secret"}],
                    {"us": _sample_node()},
                    _sample_public_cfg(),
                    settings["regions"],
                    settings,
                    ["auto", "us"],
                )

            inbounds_by_tag = {ib["tag"]: ib for ib in cfg["inbounds"]}
            # No public inbounds
            self.assertNotIn(PUBLIC_INBOUND_TAG, inbounds_by_tag)
            # No users key in mixed inbounds when lan_auth_enabled=False
            self.assertNotIn("users", inbounds_by_tag["in-auto"])
            self.assertNotIn("users", inbounds_by_tag["in-us"])
            # Dual-stack TUN address and OS-appropriate interface_name
            tun_ib = inbounds_by_tag[TUN_INBOUND_TAG]
            self.assertEqual(tun_ib["address"], ["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
            if expected_iface is None:
                self.assertNotIn("interface_name", tun_ib)
            else:
                self.assertEqual(tun_ib["interface_name"], expected_iface)

            # desktop-out selector present
            outbounds_by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}
            self.assertIn("desktop-out", outbounds_by_tag)
            self.assertEqual(outbounds_by_tag["desktop-out"]["type"], "selector")
            self.assertEqual(outbounds_by_tag["desktop-out"]["outbounds"], ["auto", "us", "direct"])
            self.assertEqual(outbounds_by_tag["desktop-out"]["default"], "auto")

            # DNS bootstrap deadlock fix
            self.assertEqual(cfg["route"]["default_domain_resolver"], "direct-dns")
            self.assertEqual(cfg["route"]["final"], "desktop-out")

            # No empty inbound: [] rules
            for rule in cfg["route"]["rules"]:
                if "inbound" in rule:
                    self.assertTrue(len(rule["inbound"]) > 0, f"Empty inbound in rule: {rule}")

            # Catch-all rules for in-auto and in-tun route to desktop-out
            self.assertIn({"inbound": ["in-auto"], "outbound": "desktop-out"}, cfg["route"]["rules"])
            self.assertIn({"inbound": ["in-tun"], "outbound": "desktop-out"}, cfg["route"]["rules"])

            # clash_mode rules appear immediately after sniff / hijack-dns and before route_rules
            rules = cfg["route"]["rules"]
            direct_rule = {"clash_mode": "direct", "outbound": "direct"}
            global_rule = {"clash_mode": "global", "outbound": "desktop-out"}
            self.assertEqual(rules[0], {"action": "sniff", "timeout": "300ms"})
            self.assertEqual(rules[1], {"inbound": [TUN_INBOUND_TAG], "protocol": "dns", "action": "hijack-dns"})
            self.assertEqual(rules[2], direct_rule)
            self.assertEqual(rules[3], global_rule)
            first_user_rule_idx = next(
                i for i, r in enumerate(rules) if r.get("rule_set")
            )
            self.assertLess(rules.index(global_rule), first_user_rule_idx)

            # Non-CN (!CN) + CN Direct rule_sets have download_detour="auto"
            self.assertEqual(len(cfg["route"]["rule_set"]), 3)
            rs_tags = [rs["tag"] for rs in cfg["route"]["rule_set"]]
            self.assertEqual(rs_tags, ["geosite-geolocation-not-cn", "cn-geosite", "cn-geoip"])
            for rs in cfg["route"]["rule_set"]:
                self.assertEqual(rs["download_detour"], "auto")
            non_cn_rule = next(
                r for r in rules if r.get("rule_set") == ["geosite-geolocation-not-cn"]
            )
            self.assertEqual(non_cn_rule["outbound"], "desktop-out")

    def test_desktop_clash_mode_rules_without_tun_and_absent_in_server_mode(self) -> None:
        desktop_cfg = validate_settings_dict(desktop_settings_template())
        desktop_cfg["tun_enabled"] = False
        cfg_desktop = build_config(
            [{"username": "relay", "password": "secret"}],
            {"us": _sample_node()},
            _sample_public_cfg(),
            desktop_cfg["regions"],
            desktop_cfg,
            ["auto", "us"],
        )
        desktop_rules = cfg_desktop["route"]["rules"]
        self.assertEqual(desktop_rules[0], {"action": "sniff", "timeout": "300ms"})
        self.assertEqual(desktop_rules[1], {"clash_mode": "direct", "outbound": "direct"})
        self.assertEqual(desktop_rules[2], {"clash_mode": "global", "outbound": "desktop-out"})
        first_user_rule_idx = next(
            i for i, r in enumerate(desktop_rules) if r.get("rule_set")
        )
        self.assertLess(2, first_user_rule_idx)

        server_raw = default_settings_template()
        server_raw["regions"][0]["sub_url"] = "https://example.com/sub"
        server_cfg = validate_settings_dict(server_raw)
        cfg_server = build_config(
            [{"username": "relay", "password": "secret"}],
            {"us": _sample_node()},
            _sample_public_cfg("relay.example.com"),
            server_cfg["regions"],
            server_cfg,
            ["auto", "us"],
        )
        self.assertFalse(
            any("clash_mode" in r for r in cfg_server["route"]["rules"]),
            "Server mode must not emit clash_mode rules",
        )

    def test_load_or_create_public_inbound_skips_reality_when_disabled(self) -> None:
        settings = validate_settings_dict(desktop_settings_template())
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "public_inbound.json"
            with mock.patch("app.builder.generate_reality_keypair") as mock_kp:
                pub = load_or_create_public_inbound(pub_path, Path("/nonexistent/sing-box"), settings, ["auto", "us"])
                mock_kp.assert_not_called()
            self.assertEqual(pub["private_key"], "")
            self.assertEqual(pub["public_key"], "")
            # Re-loading succeeds without private_key/public_key
            pub2 = load_or_create_public_inbound(pub_path, Path("/nonexistent/sing-box"), settings, ["auto", "us"])
            self.assertEqual(pub2["sub_token"], pub["sub_token"])
            # Local export nodes omit VLESS-Reality when disabled
            nodes = build_local_export_nodes(pub2, settings, settings["regions"])
            self.assertEqual(nodes, [])

    def test_tun_non_auto_outbound_still_gets_route_rules(self) -> None:
        raw = default_settings_template()
        raw["regions"][0]["sub_url"] = "https://example.com/sub"
        raw.update(
            {
                "dns_mode": "custom",
                "dns_remote": "https://dns.google/dns-query",
                "dns_direct": "udp://223.5.5.5:53",
                "tun_enabled": True,
                "tun_outbound": "us",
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
        cfg = build_config(
            [{"username": "relay", "password": "secret"}],
            {"us": _sample_node()},
            _sample_public_cfg("relay.example.com"),
            settings["regions"],
            settings,
            ["auto", "us"],
        )
        matching = [r for r in cfg["route"]["rules"] if r.get("domain_suffix") == ["direct.example.com"]]
        self.assertTrue(any("in-tun" in (r.get("inbound") or []) and "in-auto" in (r.get("inbound") or []) for r in matching))
        self.assertEqual(cfg["route"]["default_domain_resolver"], "direct-dns")
        # Server mode keeps final="auto" and catch-all tun_outbound="us"
        self.assertEqual(cfg["route"]["final"], "auto")
        self.assertIn({"inbound": ["in-tun"], "outbound": "us"}, cfg["route"]["rules"])
        # sing-box 1.14 forbids detour="direct" on DNS servers at runtime
        for srv in cfg["dns"]["servers"]:
            self.assertNotEqual(srv.get("detour"), "direct")

    def test_desktop_dns_detour_and_tun_bootstrap_resolver(self) -> None:
        desktop_cfg = validate_settings_dict(desktop_settings_template())
        desktop_cfg["dns_mode"] = "custom"
        desktop_cfg["dns_remote"] = "https://dns.google/dns-query"
        desktop_cfg["dns_direct"] = "https://dns.alidns.com/dns-query"
        desktop_cfg["tun_enabled"] = False
        cfg_user = build_config(
            [{"username": "relay", "password": "secret"}],
            {"us": _sample_node()},
            _sample_public_cfg(),
            desktop_cfg["regions"],
            desktop_cfg,
            ["auto", "us"],
        )
        user_dns = {s["tag"]: s for s in cfg_user["dns"]["servers"]}
        self.assertEqual(user_dns["remote-dns"]["detour"], "desktop-out")
        self.assertNotEqual(user_dns["direct-dns"].get("detour"), "direct")

        desktop_cfg["tun_enabled"] = True
        cfg_tun = build_config(
            [{"username": "relay", "password": "secret"}],
            {"us": _sample_node()},
            _sample_public_cfg(),
            desktop_cfg["regions"],
            desktop_cfg,
            ["auto", "us"],
        )
        tun_dns = {s["tag"]: s for s in cfg_tun["dns"]["servers"]}
        self.assertEqual(tun_dns["remote-dns"]["detour"], "desktop-out")
        self.assertIn("bootstrap-dns", tun_dns)
        self.assertIsNone(tun_dns["bootstrap-dns"].get("detour"))
        self.assertEqual(tun_dns["direct-dns"]["domain_resolver"], "bootstrap-dns")
        self.assertEqual(tun_dns["remote-dns"]["domain_resolver"], "bootstrap-dns")
        self.assertEqual(cfg_tun["route"]["default_domain_resolver"], "bootstrap-dns")
        for srv in cfg_tun["dns"]["servers"]:
            self.assertNotEqual(srv.get("detour"), "direct")


class TestM0ExternalTunCheck(unittest.TestCase):
    def test_external_loopback_capability_query(self) -> None:
        seen_auth: list[str] = []
        seen_path: list[str] = []
        response_state: dict[str, Any] = {
            "status": 200,
            "body": json.dumps(
                {
                    "capable": True,
                    "platform_ok": True,
                    "dev_tun_ok": True,
                    "cap_net_admin_ok": True,
                    "reason": "",
                    "helper_installed": True,
                }
            ),
        }

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                seen_auth.append(self.headers.get("Authorization", ""))
                seen_path.append(self.path)
                self.send_response(response_state["status"])
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(response_state["body"].encode("utf-8"))

            def log_message(self, format: str, *args: Any) -> None:
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with mock.patch.dict(
                os.environ,
                {
                    "RELAY_EXTERNAL_SINGBOX_URL": f"http://127.0.0.1:{port}",
                    "RELAY_EXTERNAL_SINGBOX_TOKEN": "secret-tok-123",
                },
                clear=False,
            ):
                env = check_tun_environment()
                self.assertTrue(env["capable"])
                self.assertTrue(env["helper_installed"])
                self.assertTrue(env["platform_ok"])
                self.assertTrue(env["dev_tun_ok"])
                self.assertTrue(env["cap_net_admin_ok"])
                self.assertEqual(env["reason"], "")
                self.assertEqual(seen_path[-1], "/tun/capability")
                self.assertEqual(seen_auth[-1], "Bearer secret-tok-123")

                response_state["status"] = 500
                response_state["body"] = "boom"
                env_fail = check_tun_environment()
                self.assertFalse(env_fail["capable"])
                self.assertFalse(env_fail["helper_installed"])
                self.assertIn("500", env_fail["reason"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_external_url_rejects_non_loopback_and_invalid_urls(self) -> None:
        for bad_url in (
            "https://127.0.0.1:9999",
            "http://example.com:9999",
            "http://0.0.0.0:9999",
            "http://localhost:9999",
            "http://127.0.0.1:9999/extra",
            "http://127.0.0.1:9999?a=1",
            "http://user:pass@127.0.0.1:9999",
            "http://127.0.0.1",
        ):
            with mock.patch.dict(
                os.environ,
                {
                    "RELAY_EXTERNAL_SINGBOX_URL": bad_url,
                    "RELAY_EXTERNAL_SINGBOX_TOKEN": "tok",
                },
                clear=False,
            ):
                env = check_tun_environment()
                self.assertFalse(env["capable"], f"Should reject {bad_url!r}")
                self.assertFalse(env["helper_installed"])
                self.assertTrue(env["reason"])

    def test_selectors_set_interrupt_exist_connections_and_admin_proxies_select_accepts_put_and_post(
        self,
    ) -> None:
        settings = validate_settings_dict(desktop_settings_template())
        cands = [_sample_node("us#1"), _sample_node("us#2")]
        cfg = build_config(
            [{"username": "relay", "password": "secret"}],
            {"us": cands[0]},
            _sample_public_cfg(),
            settings["regions"],
            settings,
            ["auto", "us"],
            candidate_nodes={"us": cands},
        )
        outbounds_by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}
        self.assertTrue(outbounds_by_tag["desktop-out"]["interrupt_exist_connections"])
        self.assertTrue(outbounds_by_tag["us"]["interrupt_exist_connections"])

        from app.admin_server import create_server

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            (data_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
            srv = create_server(data_dir, Path("/nonexistent/sing-box"), host="127.0.0.1", port=0)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                import http.client

                pw = (data_dir / "admin_password.txt").read_text(encoding="utf-8").strip()
                port = srv.server_address[1]
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request(
                        "POST",
                        "/api/login",
                        body=json.dumps({"password": pw}),
                        headers={"Content-Type": "application/json"},
                    )
                    login_resp = conn.getresponse()
                    login_body = json.loads(login_resp.read().decode("utf-8"))
                    cookie = login_resp.getheader("Set-Cookie", "").split(";", 1)[0]
                    csrf = login_body["csrf_token"]
                    self.assertEqual(login_resp.status, 200)
                finally:
                    conn.close()

                with mock.patch("app.admin_server.clash_select_proxy") as mock_select:
                    for method in ("PUT", "POST"):
                        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                        try:
                            conn.request(
                                method,
                                "/api/proxies/select",
                                body=json.dumps({"group": "us", "candidate": "us#2"}),
                                headers={
                                    "Content-Type": "application/json",
                                    "Cookie": cookie,
                                    "X-CSRF-Token": csrf,
                                },
                            )
                            resp = conn.getresponse()
                            body = json.loads(resp.read().decode("utf-8"))
                            self.assertEqual(resp.status, 200, f"{method} failed: {body}")
                            self.assertTrue(body["ok"])
                        finally:
                            conn.close()
                    self.assertEqual(mock_select.call_count, 2)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_log_level_validation_and_builder_propagation(self) -> None:
        base = desktop_settings_template()
        self.assertEqual(validate_settings_dict(base)["log_level"], "info")
        for lvl in ("warn", "info", "debug"):
            validated = validate_settings_dict({**base, "log_level": lvl})
            self.assertEqual(validated["log_level"], lvl)
            cfg = build_config(
                [{"username": "relay", "password": "secret"}],
                {"us": _sample_node("us")},
                _sample_public_cfg(),
                validated["regions"],
                validated,
                ["auto", "us"],
            )
            self.assertEqual(cfg["log"]["level"], lvl)
        with self.assertRaises(ValueError):
            validate_settings_dict({**base, "log_level": "verbose"})

    def test_desktop_multi_candidate_emits_auto_urltest_and_clash_resolves_now(self) -> None:
        import copy

        from app.clash_client import extract_region_selectors

        settings = validate_settings_dict(desktop_settings_template())
        cands = [_sample_node("us#1"), _sample_node("us#2"), _sample_node("us#3")]

        # Unpinned desktop region defaults to us-auto urltest.
        cfg = build_config(
            [{"username": "relay", "password": "secret"}],
            {"us": cands[0]},
            _sample_public_cfg(),
            settings["regions"],
            settings,
            ["auto", "us"],
            candidate_nodes={"us": cands},
        )
        outbounds_by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}
        self.assertIn("us-auto", outbounds_by_tag)
        auto_ob = outbounds_by_tag["us-auto"]
        self.assertEqual(auto_ob["type"], "urltest")
        self.assertEqual(auto_ob["interval"], "3m")
        self.assertEqual(auto_ob["tolerance"], 50)
        self.assertEqual(auto_ob["idle_timeout"], "30m")
        self.assertEqual(auto_ob["outbounds"], ["us#1", "us#2", "us#3"])
        sel_ob = outbounds_by_tag["us"]
        self.assertEqual(sel_ob["outbounds"], ["us-auto", "us#1", "us#2", "us#3"])
        self.assertEqual(sel_ob["default"], "us-auto")
        self.assertTrue(sel_ob["interrupt_exist_connections"])

        # Pinned desktop region defaults to first pinned candidate (us#1).
        pinned_settings = copy.deepcopy(settings)
        pinned_settings["regions"][0]["pinned_nodes"] = ["us#1"]
        pinned_cfg = build_config(
            [{"username": "relay", "password": "secret"}],
            {"us": cands[0]},
            _sample_public_cfg(),
            pinned_settings["regions"],
            pinned_settings,
            ["auto", "us"],
            candidate_nodes={"us": cands},
        )
        pinned_by_tag = {ob["tag"]: ob for ob in pinned_cfg["outbounds"]}
        self.assertEqual(pinned_by_tag["us"]["default"], "us#1")

        # Server mode (desktop_client_mode=False) must NOT emit us-auto.
        server_settings = copy.deepcopy(settings)
        server_settings["desktop_client_mode"] = False
        server_cfg = build_config(
            [{"username": "relay", "password": "secret"}],
            {"us": cands[0]},
            _sample_public_cfg(),
            server_settings["regions"],
            server_settings,
            ["auto", "us"],
            candidate_nodes={"us": cands},
        )
        server_by_tag = {ob["tag"]: ob for ob in server_cfg["outbounds"]}
        self.assertNotIn("us-auto", server_by_tag)
        self.assertEqual(server_by_tag["us"]["outbounds"], ["us#1", "us#2", "us#3"])

        # clash_client.extract_region_selectors unwraps us-auto -> underlying node & delay.
        payload = {
            "proxies": {
                "us": {
                    "type": "Selector",
                    "now": "us-auto",
                    "all": ["us-auto", "us#1", "us#2"],
                    "history": [],
                },
                "us-auto": {
                    "type": "URLTest",
                    "now": "us#2",
                    "all": ["us#1", "us#2"],
                    "history": [],
                },
                "us#1": {"type": "Shadowsocks", "history": [{"delay": 180}]},
                "us#2": {"type": "Shadowsocks", "history": [{"delay": 64}]},
            }
        }
        extracted = extract_region_selectors(payload, ["us"])
        self.assertEqual(extracted["us"]["now"], "us-auto")
        self.assertEqual(extracted["us"]["resolved_now"], "us#2")
        self.assertEqual(extracted["us"]["delay_ms"], 64)


if __name__ == "__main__":
    unittest.main()
