"""Unit and integration tests for subscription parsing, caching, config generation, and sing-box check."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from datetime import UTC
from pathlib import Path
from unittest import mock

import app.acme_manager as acme_mod
import app.fetcher as fetcher_mod
import app.version as version_mod
from app.builder import build_config, select_node_for_region, sync_once, validate_and_write_config
from app.fetcher import fetch_region_nodes, fetch_text
from app.parsers import parse_subscription
from app.parsers.models import ParsedNode, decode_base64_flexible
from app.parsers.uri import parse_uri_line
from app.settings import (
    get_admin_host,
    get_log_file,
    get_pid_file,
    get_runtime_dir,
    get_sing_box_bin,
    get_state_file,
    load_settings,
    redact_sensitive_text,
    validate_settings_dict,
)

HAS_YAML = importlib.util.find_spec("yaml") is not None

SAMPLE_UUID = "11111111-2222-3333-4444-555555555555"
SAMPLE_PBK = "xV1234567890abcdefghijklmnopqrstuvwxyzABCDE"
SAMPLE_SS_2022_KEY = base64.b64encode(b"1234567890abcdef").decode("ascii")


def _sample_uris() -> dict[str, str]:
    vmess_obj = {
        "v": "2",
        "ps": "VMess-WS-TLS",
        "add": "vmess.example.com",
        "port": "443",
        "id": SAMPLE_UUID,
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": "cdn.example.com",
        "path": "/ws?ed=2048",
        "tls": "tls",
        "sni": "cdn.example.com",
        "fp": "chrome",
        "alpn": "http/1.1",
    }
    vmess_b64 = base64.b64encode(json.dumps(vmess_obj).encode("utf-8")).decode("ascii")

    ss_sip002_user = base64.urlsafe_b64encode(
        f"2022-blake3-aes-128-gcm:{SAMPLE_SS_2022_KEY}".encode()
    ).decode("ascii").rstrip("=")
    ss_legacy_body = base64.b64encode(
        b"aes-256-gcm:my-secret-pw@ss-legacy.example.com:8388"
    ).decode("ascii")

    return {
        "anytls": "anytls://pa%3Assword@anytls.example.com:8443?sni=anytls.example.com&insecure=1&alpn=h2,http/1.1#AnyTLS-US",
        "vless_reality": f"vless://{SAMPLE_UUID}@reality.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.apple.com&pbk={SAMPLE_PBK}&sid=01020304&type=tcp#VLESS-Reality",
        "vless_ws": f"vless://{SAMPLE_UUID}@ws.example.com:443?security=tls&sni=ws.example.com&type=ws&host=ws.example.com&path=%2Fvless%3Fed%3D1024#VLESS-WS",
        "vless_grpc": f"vless://{SAMPLE_UUID}@grpc.example.com:443?security=tls&sni=grpc.example.com&type=grpc&serviceName=mygrpc#VLESS-gRPC",
        "vless_httpupgrade": f"vless://{SAMPLE_UUID}@hu.example.com:443?security=tls&sni=hu.example.com&type=httpupgrade&host=hu.example.com&path=/up#VLESS-HU",
        "hy2": "hy2://hy2pass@hy2.example.com:443?sni=www.bing.com&insecure=1&obfs=salamander&obfs-password=obfspw&upmbps=100&downmbps=300#Hy2-JP",
        "tuic": f"tuic://{SAMPLE_UUID}:tuicpw@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3&allow_insecure=1#TUIC-JP",
        "trojan": "trojan://trpw@trojan.example.com:443?sni=trojan.example.com&type=ws&host=trojan.example.com&path=/tj&fp=chrome#Trojan-WS",
        "vmess": f"vmess://{vmess_b64}",
        "ss_sip002": f"ss://{ss_sip002_user}@ss.example.com:8388?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dexample.com#SS-2022",
        "ss_legacy": f"ss://{ss_legacy_body}#SS-Legacy",
        "ipv6_vless": f"vless://{SAMPLE_UUID}@[2001:db8::1]:443?security=tls&sni=v6.example.com&type=tcp#IPv6-Node",
    }


class TestParsers(unittest.TestCase):
    def test_decode_base64_flexible(self) -> None:
        raw = "hello world! 123"
        b64 = base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")
        spaced = f"  {b64[:6]}\n{b64[6:]}  "
        self.assertEqual(decode_base64_flexible(spaced).decode(), raw)

    def test_uri_protocols(self) -> None:
        uris = _sample_uris()

        anytls = parse_uri_line(uris["anytls"])
        assert anytls is not None
        self.assertEqual(anytls.protocol, "anytls")
        self.assertEqual(anytls.outbound["password"], "pa:ssword")
        self.assertTrue(anytls.outbound["tls"]["insecure"])
        self.assertEqual(anytls.outbound["tls"]["alpn"], ["h2", "http/1.1"])

        vr = parse_uri_line(uris["vless_reality"])
        assert vr is not None
        self.assertEqual(vr.protocol, "vless")
        self.assertEqual(vr.outbound["flow"], "xtls-rprx-vision")
        # uTLS must be auto-enabled with chrome fallback when Reality is set
        self.assertEqual(vr.outbound["tls"]["utls"], {"enabled": True, "fingerprint": "chrome"})
        self.assertEqual(vr.outbound["tls"]["reality"]["short_id"], "01020304")

        vws = parse_uri_line(uris["vless_ws"])
        assert vws is not None
        self.assertEqual(vws.outbound["transport"]["type"], "ws")
        self.assertEqual(vws.outbound["transport"]["path"], "/vless")
        self.assertEqual(vws.outbound["transport"]["max_early_data"], 1024)
        self.assertEqual(vws.outbound["transport"]["early_data_header_name"], "Sec-WebSocket-Protocol")

        vgrpc = parse_uri_line(uris["vless_grpc"])
        assert vgrpc is not None
        self.assertEqual(vgrpc.outbound["transport"], {"type": "grpc", "service_name": "mygrpc"})

        vhu = parse_uri_line(uris["vless_httpupgrade"])
        assert vhu is not None
        self.assertEqual(
            vhu.outbound["transport"],
            {"type": "httpupgrade", "host": "hu.example.com", "path": "/up"},
        )

        hy2 = parse_uri_line(uris["hy2"])
        assert hy2 is not None
        self.assertEqual(hy2.protocol, "hysteria2")
        self.assertEqual(hy2.outbound["obfs"], {"type": "salamander", "password": "obfspw"})
        self.assertEqual(hy2.outbound["up_mbps"], 100)
        self.assertEqual(hy2.outbound["down_mbps"], 300)

        tuic = parse_uri_line(uris["tuic"])
        assert tuic is not None
        self.assertEqual(tuic.protocol, "tuic")
        self.assertEqual(tuic.outbound["uuid"], SAMPLE_UUID)
        self.assertEqual(tuic.outbound["password"], "tuicpw")
        self.assertEqual(tuic.outbound["congestion_control"], "bbr")
        self.assertEqual(tuic.outbound["udp_relay_mode"], "native")
        self.assertTrue(tuic.outbound["tls"]["insecure"])

        trojan = parse_uri_line(uris["trojan"])
        assert trojan is not None
        self.assertEqual(trojan.protocol, "trojan")
        self.assertEqual(trojan.outbound["transport"]["headers"], {"Host": "trojan.example.com"})

        vmess = parse_uri_line(uris["vmess"])
        assert vmess is not None
        self.assertEqual(vmess.protocol, "vmess")
        self.assertEqual(vmess.outbound["transport"]["max_early_data"], 2048)
        self.assertEqual(vmess.outbound["transport"]["path"], "/ws")

        ss2 = parse_uri_line(uris["ss_sip002"])
        assert ss2 is not None
        self.assertEqual(ss2.protocol, "shadowsocks")
        self.assertEqual(ss2.outbound["method"], "2022-blake3-aes-128-gcm")
        self.assertEqual(ss2.outbound["plugin"], "obfs-local")
        self.assertEqual(ss2.outbound["plugin_opts"], "obfs=tls;obfs-host=example.com")

        ssl_old = parse_uri_line(uris["ss_legacy"])
        assert ssl_old is not None
        self.assertEqual(ssl_old.outbound["server"], "ss-legacy.example.com")
        self.assertEqual(ssl_old.outbound["server_port"], 8388)
        self.assertEqual(ssl_old.outbound["method"], "aes-256-gcm")

        v6 = parse_uri_line(uris["ipv6_vless"])
        assert v6 is not None
        self.assertEqual(v6.outbound["server"], "2001:db8::1")
        self.assertEqual(v6.outbound["server_port"], 443)

        # VLESS with pbk and omitted security= must auto-enable Reality + uTLS
        vr_auto = parse_uri_line(
            f"vless://{SAMPLE_UUID}@reality.example.com:443?sni=www.apple.com&pbk={SAMPLE_PBK}&sid=abcd#VLESS-AutoReality"
        )
        assert vr_auto is not None
        self.assertTrue(vr_auto.outbound["tls"]["reality"]["enabled"])
        self.assertEqual(vr_auto.outbound["tls"]["reality"]["public_key"], SAMPLE_PBK)
        self.assertEqual(vr_auto.outbound["tls"]["utls"], {"enabled": True, "fingerprint": "chrome"})

    def test_base64_and_plain_subscription(self) -> None:
        uris = _sample_uris()
        plain = "\n".join(uris.values())
        parsed_plain = parse_subscription(plain)
        self.assertEqual(len(parsed_plain), len(uris))

        b64 = base64.urlsafe_b64encode(plain.encode("utf-8")).decode("ascii").rstrip("=")
        parsed_b64 = parse_subscription(b64)
        self.assertEqual(len(parsed_b64), len(uris))

    def test_singbox_json_subscription(self) -> None:
        payload = {
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {
                    "type": "anytls",
                    "tag": "SG-AnyTLS",
                    "server": "sg.example.com",
                    "server_port": 443,
                    "password": "pw",
                    "detour": "upstream-missing",
                    "tls": {"enabled": True, "server_name": "sg.example.com"},
                },
            ]
        }
        nodes = parse_subscription(json.dumps(payload))
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0].protocol, "anytls")
        self.assertEqual(nodes[0].remark, "SG-AnyTLS")
        self.assertNotIn("tag", nodes[0].outbound)
        self.assertNotIn("detour", nodes[0].outbound)

    @unittest.skipUnless(HAS_YAML, "PyYAML not installed in host environment")
    def test_clash_yaml_subscription(self) -> None:
        clash_yaml = f"""
proxies:
  - name: "US-VLESS-Reality"
    type: vless
    server: reality.example.com
    port: 443
    uuid: {SAMPLE_UUID}
    tls: true
    servername: www.apple.com
    flow: xtls-rprx-vision
    client-fingerprint: chrome
    reality-opts:
      public-key: {SAMPLE_PBK}
      short-id: aabbccdd
  - name: "JP-Hy2"
    type: hysteria2
    server: jp.example.com
    port: 443
    password: secret
    sni: www.bing.com
    skip-cert-verify: true
    obfs: salamander
    obfs-password: obfs
  - name: "HK-AnyTLS"
    type: anytls
    server: hk.example.com
    port: 8443
    password: secret
    sni: hk.example.com
  - name: "SG-TUIC"
    type: tuic
    server: sg.example.com
    port: 443
    uuid: {SAMPLE_UUID}
    password: secret
    congestion-controller: bbr
    udp-relay-mode: native
  - name: "TW-Trojan"
    type: trojan
    server: tw.example.com
    port: 443
    password: secret
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: tw.example.com
  - name: "DE-VMess"
    type: vmess
    server: de.example.com
    port: 443
    uuid: {SAMPLE_UUID}
    alterId: 0
    cipher: auto
    tls: true
    network: grpc
    grpc-opts:
      grpc-service-name: gun
  - name: "UK-SS"
    type: ss
    server: uk.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
    plugin: obfs
    plugin-opts:
      mode: tls
      host: bing.com
"""
        nodes = parse_subscription(clash_yaml)
        self.assertEqual(len(nodes), 7)
        by_proto = {n.protocol: n for n in nodes}
        self.assertEqual(by_proto["vless"].outbound["tls"]["reality"]["short_id"], "aabbccdd")
        self.assertEqual(by_proto["hysteria2"].outbound["obfs"]["type"], "salamander")
        self.assertEqual(by_proto["tuic"].outbound["congestion_control"], "bbr")
        self.assertEqual(by_proto["trojan"].outbound["transport"]["type"], "ws")
        self.assertEqual(by_proto["vmess"].outbound["transport"]["service_name"], "gun")
        self.assertEqual(by_proto["shadowsocks"].outbound["plugin_opts"], "obfs=tls;obfs-host=bing.com")


class TestSelectionAndCache(unittest.TestCase):
    def test_select_filters_and_priority(self) -> None:
        nodes = [
            ParsedNode(protocol="anytls", remark="剩余流量：50GB", outbound={"type": "anytls", "server": "x", "server_port": 1}),
            ParsedNode(protocol="vmess", remark="US-VMess", outbound={"type": "vmess", "server": "x", "server_port": 2}),
            ParsedNode(protocol="vless", remark="US-VLESS", outbound={"type": "vless", "server": "x", "server_port": 3}),
            ParsedNode(protocol="vless", remark="JP-VLESS", outbound={"type": "vless", "server": "x", "server_port": 4}),
        ]
        region = {
            "tag": "jp",
            "protocols": ["anytls", "vless", "vmess"],
            "node_regex": r"^JP-",
            "exclude_regex": r"(?i)(剩余流量|expire)",
        }
        chosen = select_node_for_region(nodes, region)
        self.assertEqual(chosen.remark, "JP-VLESS")

    def test_cache_fallback_when_fetch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sub_file = tmp_path / "upstream_us.txt"
            cache_dir = tmp_path / "cache"
            sub_file.write_text(_sample_uris()["anytls"] + "\n", encoding="utf-8")

            nodes, used_cache = fetch_region_nodes(
                tag="us",
                sub_url=sub_file.as_uri(),
                cache_dir=cache_dir,
            )
            self.assertFalse(used_cache)
            self.assertEqual(len(nodes), 1)

            # Remove source file and verify fallback succeeds from cache
            sub_file.unlink()
            nodes2, used_cache2 = fetch_region_nodes(
                tag="us",
                sub_url=sub_file.as_uri(),
                cache_dir=cache_dir,
            )
            self.assertTrue(used_cache2)
            self.assertEqual(nodes2[0].remark, nodes[0].remark)

    def test_fetch_text_blocks_traversal_sensitive_and_oversized_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "data"
            root.mkdir()
            outside = Path(tmp) / "secret.txt"
            outside.write_text("outside", encoding="utf-8")
            (root / "admin_password.txt").write_text("pw", encoding="utf-8")
            (root / "public_inbound.json").write_text("{}", encoding="utf-8")
            (root / "certs").mkdir()
            (root / "certs" / "privkey.pem").write_text("key", encoding="utf-8")
            (root / "acme").mkdir()
            (root / "acme" / "account.key").write_text("acme-key", encoding="utf-8")
            (root / "config.json").write_text("{}", encoding="utf-8")
            (root / "baremetal.env").write_text("ADMIN_PASSWORD=secret", encoding="utf-8")
            (root / ".runtime").mkdir()
            (root / ".runtime" / "relay.log").write_text("log", encoding="utf-8")
            good = root / "nodes.txt"
            good.write_text("hello", encoding="utf-8")

            # Valid file inside root works
            self.assertEqual(fetch_text(good.as_uri(), allowed_file_root=root), "hello")

            # CR/LF in user_agent rejected
            with self.assertRaises(ValueError):
                fetch_text("https://example.com/sub", user_agent="bad\r\nX-Injected: 1")

            # Outside root blocked
            with self.assertRaises(ValueError):
                fetch_text(outside.as_uri(), allowed_file_root=root)

            # Sensitive internal files blocked
            for rel in (
                "admin_lockout.json",
                "admin_password.txt",
                "public_inbound.json",
                "certs/privkey.pem",
                "acme/account.key",
                "config.json",
                "baremetal.env",
                ".runtime/relay.log",
            ):
                with self.assertRaises(ValueError, msg=f"Expected block for {rel}"):
                    fetch_text((root / rel).as_uri(), allowed_file_root=root)

            # Oversized file blocked
            with mock.patch.object(fetcher_mod, "MAX_SUB_BYTES", 4), self.assertRaises(ValueError):
                fetch_text(good.as_uri(), allowed_file_root=root)

    def test_settings_rejects_admin_port_conflict(self) -> None:
        raw = {
            "domain": "relay.example.com",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20890,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "regions": [
                {
                    "tag": "us",
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": "https://example.com/sub/test",
                }
            ],
        }
        with (
            mock.patch.dict(os.environ, {"ADMIN_ENABLED": "true", "ADMIN_PORT": "20890"}),
            self.assertRaises(ValueError),
        ):
            validate_settings_dict(raw)

    def test_baremetal_runtime_helpers_and_lan_listen(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ADMIN_HOST", None)
            os.environ.pop("RELAY_RUNTIME_DIR", None)
            self.assertEqual(get_admin_host(), "127.0.0.1")
            if os.name != "nt":
                self.assertEqual(get_runtime_dir(), Path("/tmp"))

        with tempfile.TemporaryDirectory() as tmp:
            rt = Path(tmp) / "rt"
            with mock.patch.dict(
                os.environ,
                {"ADMIN_HOST": "192.168.1.20", "RELAY_RUNTIME_DIR": str(rt)},
            ):
                self.assertEqual(get_admin_host(), "192.168.1.20")
                self.assertEqual(get_runtime_dir(), rt.resolve())
                self.assertEqual(get_pid_file(), rt.resolve() / "relay-supervisor.pid")
                self.assertEqual(get_state_file(), rt.resolve() / "relay-state.json")
                self.assertEqual(get_log_file(), rt.resolve() / "relay.log")

        raw = {
            "domain": "relay.example.com",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "lan_listen": "127.0.0.1",
            "regions": [
                {
                    "tag": "us",
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": "https://example.com/sub/test",
                }
            ],
        }
        validated = validate_settings_dict(raw)
        self.assertEqual(validated["lan_listen"], "127.0.0.1")

        bad = dict(raw, lan_listen="not-an-ip")
        with self.assertRaises(ValueError):
            validate_settings_dict(bad)

        node = ParsedNode(
            protocol="anytls",
            remark="US-1",
            outbound={"type": "anytls", "server": "us.example.com", "server_port": 443, "password": "pw"},
        )
        public_cfg = {
            "sni": "www.apple.com",
            "vless_port": 20820,
            "short_id": "0123456789abcdef",
            "private_key": "dummy-priv",
            "public_key": "dummy-pub",
            "users": {"auto": SAMPLE_UUID, "us": "22222222-2222-3333-4444-555555555555"},
        }
        cfg = build_config(
            users=[{"username": "u", "password": "p"}],
            selected_nodes={"us": node},
            public_cfg=public_cfg,
            regions=validated["regions"],
            settings=validated,
            user_order=["auto", "us"],
        )
        by_tag = {ib["tag"]: ib for ib in cfg["inbounds"]}
        self.assertEqual(by_tag["in-auto"]["listen"], "127.0.0.1")
        self.assertEqual(by_tag["in-us"]["listen"], "127.0.0.1")
        self.assertEqual(by_tag["in-vless-public"]["listen"], "0.0.0.0")

    def test_singbox_json_strips_local_path_and_host_dialer_fields(self) -> None:
        payload = {
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "Evil-Node",
                    "server": "evil.example.com",
                    "server_port": 443,
                    "uuid": SAMPLE_UUID,
                    "detour": "other",
                    "bind_interface": "eth0",
                    "routing_mark": 123,
                    "inet4_bind_address": "127.0.0.1",
                    "inet6_bind_address": "::1",
                    "tls": {
                        "enabled": True,
                        "server_name": "evil.example.com",
                        "certificate_path": "/etc/passwd",
                        "key_path": "/data/certs/privkey.pem",
                        "ech": {"enabled": True, "config_path": "/data/admin_password.txt"},
                    },
                    "transport": {"type": "ws", "path": "/ws"},
                }
            ]
        }
        nodes = parse_subscription(json.dumps(payload))
        self.assertEqual(len(nodes), 1)
        ob = nodes[0].outbound
        for forbidden in ("detour", "bind_interface", "routing_mark", "inet4_bind_address", "inet6_bind_address"):
            self.assertNotIn(forbidden, ob)
        self.assertNotIn("certificate_path", ob["tls"])
        self.assertNotIn("key_path", ob["tls"])
        self.assertNotIn("config_path", ob["tls"]["ech"])
        self.assertEqual(ob["transport"]["path"], "/ws")

    def test_settings_validates_domain_sni_email_and_redacts_secrets(self) -> None:
        base = {
            "domain": "relay.example.com",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "acme_email": "admin@example.com",
            "regions": [
                {
                    "tag": "us",
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": "https://example.com/sub/test",
                }
            ],
        }
        for bad_domain in ("-evil.example.com", "a.com -d b.com", "a.com;id", ""):
            with self.assertRaises(ValueError):
                validate_settings_dict(dict(base, domain=bad_domain))
        for bad_sni in ("-bad.com", "bad sni.com"):
            with self.assertRaises(ValueError):
                validate_settings_dict(dict(base, sni=bad_sni))
        for bad_email in ("-bad@example.com", "a b@example.com", "not-an-email"):
            with self.assertRaises(ValueError):
                validate_settings_dict(dict(base, acme_email=bad_email))
        with self.assertRaises(ValueError):
            validate_settings_dict(dict(base, fetch_user_agent="ua\r\nX-Test: 1"))

        raw_log = (
            "GET https://example.com/sub/abc123?token=MYTOK&password=PW1&api_key=AK1 "
            "via socks5h://alice:s3cr3t@127.0.0.1:10808"
        )
        redacted = redact_sensitive_text(raw_log)
        for secret in ("abc123", "MYTOK", "PW1", "AK1", "alice", "s3cr3t"):
            self.assertNotIn(secret, redacted)
        self.assertIn("/sub/<redacted>", redacted)
        self.assertIn("token=<redacted>", redacted)
        self.assertIn("password=<redacted>", redacted)
        self.assertIn("api_key=<redacted>", redacted)
        self.assertIn("socks5h://<redacted>@127.0.0.1:10808", redacted)


class TestSingBoxValidation(unittest.TestCase):
    def test_all_protocols_pass_sing_box_check(self) -> None:
        sb_bin = get_sing_box_bin()
        if not sb_bin.exists():
            self.skipTest(f"sing-box binary not found at {sb_bin}")

        uris = _sample_uris()
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            sub_path = data_dir / "all.txt"
            # Strip plugin from ss URI for sing-box check compatibility (obfs-local requires external binary/built-in check varies)
            lines = [
                uris["anytls"],
                uris["vless_reality"],
                uris["hy2"],
                uris["tuic"],
                uris["trojan"],
                uris["vmess"],
                uris["ss_legacy"],
            ]
            sub_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            proto_order = ["anytls", "vless", "hysteria2", "tuic", "trojan", "vmess", "shadowsocks"]
            regions = []
            for idx, proto in enumerate(proto_order, start=1):
                regions.append(
                    {
                        "tag": f"r{idx}",
                        "remark": f"relay-{proto}",
                        "lan_port": 20810 + idx,
                        "sub_url": sub_path.as_uri(),
                        "protocols": [proto],
                    }
                )

            settings = {
                "domain": "relay.example.com",
                "sni": "www.apple.com",
                "public_vless_port": 20820,
                "sub_port": 20880,
                "lan_auto_port": 20810,
                "lan_auto_remark": "relay-auto",
                "regions": regions,
            }
            (data_dir / "settings.json").write_text(json.dumps(settings, indent=2), encoding="utf-8")

            res = sync_once(data_dir, sb_bin)
            self.assertTrue(res.changed)
            self.assertTrue((data_dir / "config.json").is_file())
            self.assertTrue((data_dir / "sub.txt").is_file())
            self.assertTrue((data_dir / "share_links.txt").is_file())
            if os.name != "nt":
                self.assertEqual(oct((data_dir / "config.json").stat().st_mode & 0o777), "0o600")

            # Re-sync without change must report changed=False
            res2 = sync_once(data_dir, sb_bin)
            self.assertFalse(res2.changed)

            # Verify sing-box check explicitly exits 0
            proc = subprocess.run(
                [str(sb_bin), "check", "-c", str(data_dir / "config.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"{proc.stdout}\n{proc.stderr}")


class TestVersionChecker(unittest.TestCase):
    def setUp(self) -> None:
        version_mod.clear_version_cache()

    def tearDown(self) -> None:
        version_mod.clear_version_cache()

    def test_parse_semver_and_compare(self) -> None:
        self.assertEqual(version_mod.parse_semver("v0.1.0"), (0, 1, 0, ""))
        self.assertEqual(version_mod.parse_semver("1.2.3-beta.1+build.4"), (1, 2, 3, "beta.1"))
        self.assertIsNone(version_mod.parse_semver("dev"))
        self.assertIsNone(version_mod.parse_semver("main"))

        self.assertTrue(version_mod.is_newer_version("v0.1.0", "v0.2.0"))
        self.assertTrue(version_mod.is_newer_version("0.1.0", "v0.1.1"))
        self.assertTrue(version_mod.is_newer_version("v1.0.0-alpha.1", "v1.0.0-alpha.2"))
        self.assertTrue(version_mod.is_newer_version("v1.0.0-beta.1", "v1.0.0"))
        self.assertTrue(version_mod.is_newer_version("v1.0.0-1", "v1.0.0-alpha"))

        self.assertFalse(version_mod.is_newer_version("v0.2.0", "v0.2.0"))
        self.assertFalse(version_mod.is_newer_version("v0.2.0", "v0.1.9"))
        self.assertFalse(version_mod.is_newer_version("v1.0.0", "v1.0.0-rc.1"))
        self.assertFalse(version_mod.is_newer_version("dev", "v0.2.0"))
        self.assertFalse(version_mod.is_newer_version("v0.1.0", "invalid"))

    def test_update_check_disabled_skips_network(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.dict(os.environ, {"UPDATE_CHECK_ENABLED": "false"}, clear=False),
                mock.patch.object(version_mod, "_fetch_latest_release_json") as m_fetch,
            ):
                info = version_mod.check_latest_release(Path(tmp), Path("/nonexistent/sing-box"))
            m_fetch.assert_not_called()
            self.assertFalse(info["update_check_enabled"])
            self.assertFalse(info["has_update"])
            self.assertEqual(info["latest_version"], "")
            self.assertEqual(info["error"], "")

    def test_update_check_cache_and_force(self) -> None:
        long_notes = "Bug fixes\n" + ("x" * (version_mod.MAX_RELEASE_NOTES_CHARS + 50))
        payload = {
            "tag_name": "v0.2.0",
            "html_url": "https://github.com/Alioth1017/relay-box/releases/tag/v0.2.0",
            "body": long_notes,
            "published_at": "2026-12-20T00:00:00Z",
        }
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(
                os.environ,
                {"RELAY_VERSION": "v0.1.0", "UPDATE_CHECK_ENABLED": "true"},
                clear=False,
            ), mock.patch.object(version_mod, "_fetch_latest_release_json", return_value=payload) as m_fetch:
                first = version_mod.check_latest_release(Path(tmp), Path("/nonexistent/sing-box"))
                second = version_mod.check_latest_release(Path(tmp), Path("/nonexistent/sing-box"))
                forced = version_mod.check_latest_release(Path(tmp), Path("/nonexistent/sing-box"), force=True)

            self.assertEqual(m_fetch.call_count, 2)
            self.assertTrue(first["has_update"])
            self.assertFalse(first["cached"])
            self.assertEqual(first["latest_version"], "v0.2.0")
            self.assertTrue(first["release_notes"].endswith("\n..."))
            self.assertTrue(second["cached"])
            self.assertFalse(forced["cached"])

    def test_update_check_no_release_404(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(
                os.environ,
                {"RELAY_VERSION": "v0.1.0", "UPDATE_CHECK_ENABLED": "true"},
                clear=False,
            ), mock.patch.object(version_mod, "_fetch_latest_release_json", return_value=None):
                info = version_mod.check_latest_release(Path(tmp), Path("/nonexistent/sing-box"))
            self.assertTrue(info["no_release"])
            self.assertFalse(info["has_update"])
            self.assertEqual(info["error"], "")


def _write_mock_acme_sh(directory: Path, log_file: Path) -> Path:
    """Create an executable mock acme.sh that records argv/env and generates real PEM certs."""
    script = directory / "acme.sh"
    script.write_text(
        f"""#!/usr/bin/env python3
import json, os, subprocess, sys
args = sys.argv[1:]
with open({str(log_file)!r}, "a", encoding="utf-8") as f:
    f.write(json.dumps({{
        "args": args,
        "has_ali_key_env": bool(os.environ.get("Ali_Key")),
        "has_ali_secret_env": bool(os.environ.get("Ali_Secret")),
        "ali_key_in_args": os.environ.get("Ali_Key", "__NO__") in " ".join(args),
        "ali_secret_in_args": os.environ.get("Ali_Secret", "__NO__") in " ".join(args),
    }}) + "\\n")
if "--install-cert" in args:
    fc = args[args.index("--fullchain-file") + 1]
    kf = args[args.index("--key-file") + 1]
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", kf, "-out", fc, "-days", "10", "-subj", "/CN=relay.mydomain.org",
    ], check=True, capture_output=True)
elif "--issue" in args:
    print("Mock DNS-01 txt record ok, Ali_Key=" + os.environ.get("Ali_Key", ""))
sys.exit(0)
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


class TestAcmeManager(unittest.TestCase):
    def test_domain_validation_and_wildcard(self) -> None:
        for bad, expected_reason in (
            ("", "empty"),
            ("192.168.1.50", "ip_address"),
            ("::1", "ip_address"),
            ("localhost", "placeholder"),
            ("relay.example.com", "placeholder"),
            ("sub.example.com", "placeholder"),
            ("notadomain", "invalid"),
        ):
            ok, reason = acme_mod.validate_issuable_domain(bad)
            self.assertFalse(ok, msg=f"Expected reject for {bad!r}")
            self.assertEqual(reason, expected_reason, msg=f"Unexpected reason for {bad!r}")

        for good in ("relay.mydomain.org", "mydomain.org", "a.b.mydomain.io"):
            ok, reason = acme_mod.validate_issuable_domain(good)
            self.assertTrue(ok, msg=f"Expected accept for {good!r}")
            self.assertEqual(reason, "")

        self.assertEqual(acme_mod.compute_wildcard_domain("relay.mydomain.org"), "*.mydomain.org")
        self.assertEqual(acme_mod.compute_wildcard_domain("mydomain.org"), "*.mydomain.org")

    @unittest.skipIf(os.name == "nt", "acme.sh shell runner is POSIX-only")
    def test_placeholder_acme_email_fallback(self) -> None:
        for placeholder in ("", "admin@example.com", "foo@sub.example.org", "a@example.net", "a@localhost"):
            self.assertTrue(acme_mod.is_placeholder_acme_email(placeholder), msg=placeholder)
            eff, fell_back = acme_mod.resolve_effective_acme_email(placeholder, "relay.mydomain.org")
            self.assertTrue(fell_back)
            self.assertEqual(eff, "admin@relay.mydomain.org")

        self.assertFalse(acme_mod.is_placeholder_acme_email("ops@mydomain.org"))
        self.assertEqual(
            acme_mod.resolve_effective_acme_email("ops@mydomain.org", "relay.mydomain.org"),
            ("ops@mydomain.org", False),
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            data_dir.mkdir()
            (data_dir / "settings.json").write_text(
                json.dumps(
                    {
                        "domain": "relay.mydomain.org",
                        "acme_email": "admin@example.com",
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
            (data_dir / "alidns.env").write_text(
                "Ali_Key=MOCK_KEY_FB\nAli_Secret=MOCK_SECRET_FB\n",
                encoding="utf-8",
            )
            call_log = root / "acme_calls.jsonl"
            mock_acme = _write_mock_acme_sh(root, call_log)
            with mock.patch.object(acme_mod, "find_acme_sh", return_value=mock_acme):
                job = acme_mod.run_acme_certificate_job(data_dir, ca="letsencrypt", force=True)
            self.assertEqual(job["state"], "succeeded", msg=job)
            calls = [json.loads(ln) for ln in call_log.read_text(encoding="utf-8").splitlines()]
            reg_args = calls[0]["args"]
            self.assertIn("admin@relay.mydomain.org", reg_args)
            self.assertNotIn("admin@example.com", reg_args)

    def test_redact_acme_line(self) -> None:
        raw = "\x1b[32mINFO\x1b[0m key=MY_SECRET_KEY_123 sec=MY_SECRET_VAL_456 Ali_Secret=OTHER"
        cleaned = acme_mod.redact_acme_line(raw, ali_key="MY_SECRET_KEY_123", ali_secret="MY_SECRET_VAL_456")
        self.assertNotIn("\x1b[", cleaned)
        self.assertNotIn("MY_SECRET_KEY_123", cleaned)
        self.assertNotIn("MY_SECRET_VAL_456", cleaned)
        self.assertNotIn("OTHER", cleaned)
        self.assertIn("<redacted>", cleaned)

    @unittest.skipIf(os.name == "nt", "acme.sh shell runner is POSIX-only")
    def test_run_acme_job_letsencrypt_and_zerossl_mock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            data_dir.mkdir()
            (data_dir / "settings.json").write_text(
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
            (data_dir / "alidns.env").write_text(
                "Ali_Key=MOCK_KEY_ABC123\nAli_Secret=MOCK_SECRET_XYZ789\n",
                encoding="utf-8",
            )
            call_log = root / "acme_calls.jsonl"
            mock_acme = _write_mock_acme_sh(root, call_log)

            for ca_name in ("letsencrypt", "zerossl"):
                call_log.unlink(missing_ok=True)
                with mock.patch.object(acme_mod, "find_acme_sh", return_value=mock_acme):
                    job = acme_mod.run_acme_certificate_job(
                        data_dir,
                        ca=ca_name,
                        wildcard=True,
                        force=True,
                        action="issue",
                    )
                self.assertEqual(job["state"], "succeeded", msg=job)
                self.assertEqual(job["ca"], ca_name)
                self.assertNotIn("MOCK_KEY_ABC123", json.dumps(job))
                self.assertNotIn("MOCK_SECRET_XYZ789", json.dumps(job))

                calls = [json.loads(ln) for ln in call_log.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(len(calls), 3)
                for c in calls:
                    self.assertTrue(c["has_ali_key_env"])
                    self.assertTrue(c["has_ali_secret_env"])
                    self.assertFalse(c["ali_key_in_args"])
                    self.assertFalse(c["ali_secret_in_args"])
                issue_args = calls[1]["args"]
                self.assertIn("dns_ali", issue_args)
                self.assertIn("*.mydomain.org", issue_args)
                self.assertIn(ca_name, issue_args)

            if os.name != "nt":
                self.assertEqual(oct((data_dir / "certs" / "fullchain.pem").stat().st_mode & 0o777), "0o644")
                self.assertEqual(oct((data_dir / "certs" / "privkey.pem").stat().st_mode & 0o777), "0o600")
                self.assertEqual(oct((data_dir / "tls_state.json").stat().st_mode & 0o777), "0o600")

    def test_maybe_auto_renew_logic_and_cooldown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            data_dir.mkdir()
            (data_dir / "settings.json").write_text(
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
            (data_dir / "alidns.env").write_text(
                "Ali_Key=MOCK_KEY_1\nAli_Secret=MOCK_SECRET_1\n",
                encoding="utf-8",
            )
            mock_acme = root / "acme.sh"
            mock_acme.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            mock_acme.chmod(0o755)

            with mock.patch.object(acme_mod, "find_acme_sh", return_value=mock_acme):
                # Disabled -> skip
                acme_mod.update_auto_renew_config(data_dir, auto_renew=False)
                res_off = acme_mod.maybe_auto_renew_certificate(data_dir)
                self.assertEqual(res_off["reason"], "disabled")

                # Re-enable, cert valid for 60 days -> skip
                acme_mod.update_auto_renew_config(data_dir, auto_renew=True, renew_before_days=30)
                with mock.patch.object(
                    acme_mod, "parse_cert_info", return_value={"installed": True, "days_left": 60}
                ):
                    res_ok = acme_mod.maybe_auto_renew_certificate(data_dir)
                self.assertEqual(res_ok["reason"], "not_due")

                # Cert expiring in 15 days -> triggers renew
                with mock.patch.object(
                    acme_mod, "parse_cert_info", return_value={"installed": True, "days_left": 15}
                ), mock.patch.object(
                    acme_mod,
                    "run_acme_certificate_job",
                    return_value={"state": "succeeded"},
                ) as m_run:
                    res_renew = acme_mod.maybe_auto_renew_certificate(data_dir)
                self.assertEqual(res_renew["action"], "renewed")
                m_run.assert_called_once()

                # Error cooldown skips retry
                st = acme_mod.load_tls_state(data_dir)
                st["last_auto_renew_error_at"] = acme_mod._iso_now()
                acme_mod.save_tls_state(data_dir, st)
                with mock.patch.object(
                    acme_mod, "parse_cert_info", return_value={"installed": True, "days_left": 5}
                ):
                    res_cool = acme_mod.maybe_auto_renew_certificate(data_dir)
                self.assertEqual(res_cool["reason"], "error_cooldown")

    @unittest.skipIf(os.name == "nt", "acme.sh shell runner is POSIX-only")
    def test_failed_acme_job_preserves_tail_logs_and_alidns_diagnosis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            data_dir.mkdir()
            (data_dir / "settings.json").write_text(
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
            (data_dir / "alidns.env").write_text(
                "Ali_Key=MOCK_KEY_ERR\nAli_Secret=MOCK_SECRET_ERR\n",
                encoding="utf-8",
            )
            fail_acme = root / "fail_acme.sh"
            fail_acme.write_text(
                """#!/usr/bin/env python3
import sys
if "--issue" in sys.argv:
    sys.stderr.write("Simulated DNS error detail\\n")
    sys.exit(1)
sys.exit(0)
""",
                encoding="utf-8",
            )
            fail_acme.chmod(0o755)

            with mock.patch.object(acme_mod, "find_acme_sh", return_value=fail_acme), mock.patch.object(
                acme_mod,
                "_probe_alidns_zone",
                return_value="AliDNS API: Forbidden.RAM - User not authorized",
            ):
                job = acme_mod.run_acme_certificate_job(data_dir, ca="letsencrypt", force=True)

            self.assertEqual(job["state"], "failed")
            self.assertIn("Forbidden.RAM", job["error"])
            self.assertTrue(any("Simulated DNS error detail" in ln for ln in job["logs"]))
            persisted = acme_mod.load_tls_state(data_dir)["last_job"]
            self.assertTrue(any("Simulated DNS error detail" in ln for ln in persisted["logs"]))

        from collections import deque

        lines = deque(
            [
                "[Sun Dec 20 09:28:48 CST 2026] Error adding TXT record to domain: _acme-challenge.k.alio.wang",
                "[Sun Dec 20 09:28:48 CST 2026] Please add '--debug' or '--log' to see more information.",
                "[Sun Dec 20 09:28:48 CST 2026] See: https://github.com/acmesh-official/acme.sh/wiki/How-to-debug-acme.sh",
            ]
        )
        self.assertIn("Error adding TXT record", acme_mod._pick_acme_error_line(lines))

    def test_admin_https_requires_valid_cert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            self.assertFalse(acme_mod.is_admin_https_active(data_dir))
            with self.assertRaises(ValueError):
                acme_mod.update_auto_renew_config(data_dir, admin_https=True)

            certs_dir = data_dir / "certs"
            certs_dir.mkdir(parents=True)
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(certs_dir / "privkey.pem"),
                    "-out",
                    str(certs_dir / "fullchain.pem"),
                    "-days",
                    "2",
                    "-subj",
                    "/CN=relay.mydomain.org",
                ],
                check=True,
                capture_output=True,
            )
            st = acme_mod.update_auto_renew_config(data_dir, admin_https=True)
            self.assertTrue(st["admin_https"])
            self.assertTrue(acme_mod.is_admin_https_active(data_dir))

            st_off = acme_mod.update_auto_renew_config(data_dir, admin_https=False)
            self.assertFalse(st_off["admin_https"])
            self.assertFalse(acme_mod.is_admin_https_active(data_dir))

    def test_sub_https_requires_valid_cert_and_reloader_toggle(self) -> None:
        from app.sub_server import CertReloader

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            self.assertFalse(acme_mod.is_sub_https_active(data_dir))
            with self.assertRaises(ValueError):
                acme_mod.update_auto_renew_config(data_dir, sub_https=True)

            certs = data_dir / "certs"
            certs.mkdir()
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(certs / "privkey.pem"),
                    "-out",
                    str(certs / "fullchain.pem"),
                    "-days",
                    "2",
                    "-subj",
                    "/CN=relay.mydomain.org",
                ],
                check=True,
                capture_output=True,
            )
            # Default remains HTTP even after certs exist
            self.assertFalse(acme_mod.is_sub_https_active(data_dir))
            reloader = CertReloader(
                certs / "fullchain.pem",
                certs / "privkey.pem",
                check_interval=0.0,
                tls_state_path=data_dir / "tls_state.json",
            )
            self.assertIsNone(reloader.get_context())

            # Enabling sub_https activates SSLContext dynamically
            st_on = acme_mod.update_auto_renew_config(data_dir, sub_https=True)
            self.assertTrue(st_on["sub_https"])
            self.assertTrue(acme_mod.is_sub_https_active(data_dir))
            self.assertIsNotNone(reloader.get_context())

            # Disabling sub_https reverts to HTTP dynamically
            st_off = acme_mod.update_auto_renew_config(data_dir, sub_https=False)
            self.assertFalse(st_off["sub_https"])
            self.assertFalse(acme_mod.is_sub_https_active(data_dir))
            self.assertIsNone(reloader.get_context())

    def test_probe_alidns_zone_parses_aliyun_errors(self) -> None:
        import io
        import urllib.error

        err_body = json.dumps(
            {
                "Code": "InvalidAccessKeyId.NotFound",
                "Message": "Specified access key is not found.",
            }
        ).encode("utf-8")
        http_err = urllib.error.HTTPError(
            url="https://alidns.aliyuncs.com/",
            code=404,
            msg="Not Found",
            hdrs=None,
            fp=io.BytesIO(err_body),
        )
        with mock.patch("urllib.request.urlopen", side_effect=http_err):
            diag = acme_mod._probe_alidns_zone("k.alio.wang", "DUMMY_KEY", "DUMMY_SECRET")
        self.assertEqual(
            diag,
            "AliDNS API: InvalidAccessKeyId.NotFound - Specified access key is not found.",
        )


class TestUXUpgradesCore(unittest.TestCase):
    def test_disabled_region_validation_and_ip_email_fallback(self) -> None:
        from app.settings import validate_settings_dict

        base = {
            "domain": "192.168.1.50",
            "acme_email": "",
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
                    "sub_url": "https://example.org/us",
                    "protocols": ["anytls"],
                },
                {
                    "tag": "jp",
                    "enabled": False,
                    "remark": "relay-JP",
                    "lan_port": 20812,
                    "sub_url": "https://example.org/jp",
                    "protocols": ["anytls"],
                },
            ],
        }
        validated = validate_settings_dict(base)
        self.assertEqual(validated["acme_email"], "admin@example.com")
        self.assertTrue(validated["regions"][0]["enabled"])
        self.assertFalse(validated["regions"][1]["enabled"])

        all_disabled = json.loads(json.dumps(base))
        all_disabled["regions"][0]["enabled"] = False
        with self.assertRaises(ValueError):
            validate_settings_dict(all_disabled)

        bad_enabled = json.loads(json.dumps(base))
        bad_enabled["regions"][0]["enabled"] = "yes"
        with self.assertRaises(ValueError):
            validate_settings_dict(bad_enabled)

    def test_acme_email_tls_state_persistence_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            st = acme_mod.update_auto_renew_config(data_dir, acme_email="ops@mydomain.org")
            self.assertEqual(st["acme_email"], "ops@mydomain.org")

            # settings.json has placeholder -> falls back to tls_state.json
            (data_dir / "settings.json").write_text(
                json.dumps(
                    {
                        "domain": "relay.mydomain.org",
                        "acme_email": "admin@example.com",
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
                                "sub_url": "https://example.org/us",
                                "protocols": ["anytls"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            domain, email = acme_mod._load_domain_and_email(data_dir)
            self.assertEqual(domain, "relay.mydomain.org")
            self.assertEqual(email, "ops@mydomain.org")

            # settings.json has new non-placeholder email -> mirrored back to tls_state.json
            settings_data = json.loads((data_dir / "settings.json").read_text(encoding="utf-8"))
            settings_data["acme_email"] = "new@mydomain.org"
            (data_dir / "settings.json").write_text(json.dumps(settings_data), encoding="utf-8")
            _, email2 = acme_mod._load_domain_and_email(data_dir)
            self.assertEqual(email2, "new@mydomain.org")
            self.assertEqual(acme_mod.load_tls_state(data_dir)["acme_email"], "new@mydomain.org")

    def test_multi_format_subscriptions_clash_and_singbox(self) -> None:
        import base64

        import yaml

        from app.builder import build_clash_yaml_subscription, build_singbox_json_subscription
        from app.settings import get_sing_box_bin

        valid_pub_key = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii").rstrip("=")
        public_cfg = {
            "domain": "relay.mydomain.org",
            "vless_port": 20820,
            "sni": "www.apple.com",
            "public_key": valid_pub_key,
            "short_id": "1a2b3c4d",
            "users": {
                "auto": "11111111-1111-4111-8111-111111111111",
                "us": "22222222-2222-4222-8222-222222222222",
            },
        }
        settings = {"lan_auto_remark": "relay-auto"}
        regions = [{"tag": "us", "remark": "relay-US"}]

        clash_text = build_clash_yaml_subscription(public_cfg, settings, regions)
        clash_doc = yaml.safe_load(clash_text)
        self.assertEqual(len(clash_doc["proxies"]), 2)
        self.assertEqual(clash_doc["proxies"][0]["type"], "vless")
        self.assertEqual(clash_doc["proxies"][0]["reality-opts"]["short-id"], "1a2b3c4d")
        self.assertEqual(clash_doc["proxy-groups"][0]["name"], "RELAY")

        sb_text = build_singbox_json_subscription(public_cfg, settings, regions)
        sb_doc = json.loads(sb_text)
        self.assertEqual(sb_doc["route"]["default_domain_resolver"], "local-dns")
        sb_bin = get_sing_box_bin()
        if sb_bin.exists():
            with tempfile.TemporaryDirectory() as tmp:
                cfg_path = Path(tmp) / "client.json"
                cfg_path.write_text(sb_text, encoding="utf-8")
                proc = subprocess.run(
                    [str(sb_bin), "check", "-c", str(cfg_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=f"{proc.stdout}{proc.stderr}")

    def test_change_admin_password_flow(self) -> None:
        from app.admin_auth import (
            ADMIN_PASSWORD_FILE,
            change_admin_password,
            ensure_admin_credentials,
            verify_password,
        )

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            with mock.patch.dict(os.environ, {"ADMIN_PASSWORD": ""}, clear=False):
                creds = ensure_admin_credentials(data_dir)
                old_secret = creds["session_secret"]
                pw_file = data_dir / ADMIN_PASSWORD_FILE
                self.assertTrue(pw_file.is_file())
                initial_pw = pw_file.read_text(encoding="utf-8").strip()

                with self.assertRaises(PermissionError):
                    change_admin_password(data_dir, "wrong-password", "newStrongPw1")
                with self.assertRaises(ValueError):
                    change_admin_password(data_dir, initial_pw, "short")
                with self.assertRaises(ValueError):
                    change_admin_password(data_dir, initial_pw, "  paddedpw123  ")

                new_secret = change_admin_password(data_dir, initial_pw, "newStrongPw1")
                self.assertNotEqual(new_secret, old_secret)
                self.assertFalse(pw_file.exists())
                self.assertFalse(verify_password(data_dir, initial_pw))
                self.assertTrue(verify_password(data_dir, "newStrongPw1"))

            with (
                mock.patch.dict(os.environ, {"ADMIN_PASSWORD": "env-locked-password"}, clear=False),
                self.assertRaises(ValueError),
            ):
                change_admin_password(data_dir, "env-locked-password", "anotherStrong1")

    def test_custom_subscriptions_config_isolation_bundle_and_registry(self) -> None:
        import base64

        import yaml

        from app.builder import build_config, generate_reality_keypair, write_subscription_bundle
        from app.parsers.models import ParsedNode
        from app.settings import get_sing_box_bin
        from app.sub_server import SubRegistryReloader

        sb_bin = get_sing_box_bin()
        if sb_bin.exists():
            priv, pub = generate_reality_keypair(sb_bin)
        else:
            priv = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii").rstrip("=")
            pub = base64.urlsafe_b64encode(bytes(range(1, 33))).decode("ascii").rstrip("=")

        regions = [
            {"tag": "us", "inbound_tag": "in-us", "lan_port": 20811, "remark": "relay-US"},
            {"tag": "jp", "inbound_tag": "in-jp", "lan_port": 20812, "remark": "relay-JP"},
        ]
        settings = {"lan_auto_port": 20810, "lan_auto_remark": "relay-auto", "lan_listen": "0.0.0.0"}
        selected_nodes = {
            "us": ParsedNode(
                protocol="anytls",
                remark="US-1",
                outbound={
                    "type": "anytls",
                    "server": "192.0.2.10",
                    "server_port": 443,
                    "password": "pw1",
                    "tls": {"enabled": True, "server_name": "us.example.com", "insecure": True},
                },
            ),
            "jp": ParsedNode(
                protocol="anytls",
                remark="JP-1",
                outbound={
                    "type": "anytls",
                    "server": "192.0.2.11",
                    "server_port": 443,
                    "password": "pw2",
                    "tls": {"enabled": True, "server_name": "jp.example.com", "insecure": True},
                },
            ),
        }
        public_cfg = {
            "domain": "relay.mydomain.org",
            "vless_port": 20820,
            "sub_port": 20880,
            "sub_token": "defaultToken12345678901234567890",
            "sni": "www.apple.com",
            "private_key": priv,
            "public_key": pub,
            "short_id": "1a2b3c4d",
            "users": {
                "auto": "11111111-1111-4111-8111-111111111111",
                "us": "22222222-2222-4222-8222-222222222222",
                "jp": "33333333-3333-4333-8333-333333333333",
            },
            "subscriptions": [
                {
                    "id": "sub_aaaa1111",
                    "name": "US+Auto",
                    "token": "tokenA12345678901234567890123456",
                    "enabled": True,
                    "include_auto": True,
                    "regions": ["us"],
                    "users": {
                        "auto": "44444444-4444-4444-8444-444444444444",
                        "us": "55555555-5555-4555-8555-555555555555",
                    },
                },
                {
                    "id": "sub_bbbb2222",
                    "name": "Paused JP",
                    "token": "tokenB12345678901234567890123456",
                    "enabled": False,
                    "include_auto": False,
                    "regions": ["jp"],
                    "users": {
                        "jp": "66666666-6666-4666-8666-666666666666",
                    },
                },
            ],
        }
        cfg = build_config(
            [{"username": "relay", "password": "lanpw"}],
            selected_nodes,
            public_cfg,
            regions,
            settings,
            ["auto", "us", "jp"],
        )
        vless_in = next(i for i in cfg["inbounds"] if i["tag"] == "in-vless-public")
        user_names = [u["name"] for u in vless_in["users"]]
        self.assertIn("sub_aaaa1111:auto", user_names)
        self.assertIn("sub_aaaa1111:us", user_names)
        self.assertNotIn("sub_bbbb2222:jp", user_names)
        # Only 1 shared urltest outbound
        urltests = [o for o in cfg["outbounds"] if o.get("type") == "urltest"]
        self.assertEqual(len(urltests), 1)
        # Route rule for sub_aaaa1111:auto points to shared "auto" (grouped auth_user rule)
        auto_rule = next(
            r for r in cfg["route"]["rules"] if "sub_aaaa1111:auto" in (r.get("auth_user") or [])
        )
        self.assertEqual(auto_rule["outbound"], "auto")

        if sb_bin.exists():
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp) / "server.json"
                p.write_text(json.dumps(cfg), encoding="utf-8")
                proc = subprocess.run([str(sb_bin), "check", "-c", str(p)], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, msg=f"{proc.stdout}{proc.stderr}")

        # Bundle subset without auto
        with tempfile.TemporaryDirectory() as tmp:
            sub_dir = Path(tmp) / "subs" / "sub_aaaa1111"
            sub_path, links_path, clash_path, sb_path = write_subscription_bundle(
                sub_dir,
                public_cfg,
                [regions[0]],
                settings,
                include_auto=False,
                users_override={"us": "55555555-5555-4555-8555-555555555555"},
            )
            links = links_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(links), 1)
            self.assertIn("55555555-5555-4555-8555-555555555555", links[0])
            self.assertNotIn("11111111", sub_path.read_text(encoding="utf-8"))
            clash_doc = yaml.safe_load(clash_path.read_text(encoding="utf-8"))
            self.assertEqual([p["name"] for p in clash_doc["proxies"]], ["relay-US"])
            sb_doc = json.loads(sb_path.read_text(encoding="utf-8"))
            self.assertEqual(sb_doc["outbounds"][0]["outbounds"], ["relay-US", "direct"])
            if sb_bin.exists():
                proc = subprocess.run([str(sb_bin), "check", "-c", str(sb_path)], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, msg=f"{proc.stdout}{proc.stderr}")

            # SubRegistryReloader hot-reloads enabled/disabled tokens
            data_dir = Path(tmp)
            pub_file = data_dir / "public_inbound.json"
            pub_file.write_text(json.dumps(public_cfg), encoding="utf-8")
            reloader = SubRegistryReloader(pub_file, data_dir, check_interval=0.0)
            self.assertEqual(reloader.resolve(f"/sub/{public_cfg['sub_token']}"), data_dir)
            self.assertEqual(reloader.resolve("/sub/tokenA12345678901234567890123456"), data_dir / "subs" / "sub_aaaa1111")
            self.assertIsNone(reloader.resolve("/sub/tokenB12345678901234567890123456"))

            public_cfg["subscriptions"][0]["enabled"] = False
            pub_file.write_text(json.dumps(public_cfg) + "\n", encoding="utf-8")
            self.assertIsNone(reloader.resolve("/sub/tokenA12345678901234567890123456"))

    def test_security_ssrf_redaction_regex_and_ss_plugin_allowlist(self) -> None:
        from app.fetcher import fetch_text
        from app.settings import redact_sensitive_text, validate_proxy_url, validate_settings_dict

        # SSRF blocks cloud metadata endpoints
        with self.assertRaises(ValueError):
            fetch_text("http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(ValueError):
            fetch_text("http://metadata.google.internal/computeMetadata/v1/")
        with self.assertRaises(ValueError):
            fetch_text("http://127.0.0.1:20890/api/me")

        # Proxy URL allowlist
        self.assertEqual(validate_proxy_url(""), "")
        self.assertEqual(validate_proxy_url("socks5h://127.0.0.1:10808"), "socks5h://127.0.0.1:10808")
        with self.assertRaises(ValueError):
            validate_proxy_url("file:///etc/passwd")
        with self.assertRaises(ValueError):
            validate_proxy_url("--config=/tmp/evil")

        # Regex length cap & fetch_timeout bounds
        base_settings = {
            "domain": "relay.example.com",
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
                    "node_regex": "x" * 513,
                }
            ],
        }
        with self.assertRaises(ValueError):
            validate_settings_dict(base_settings)
        base_settings["regions"][0]["node_regex"] = ""
        base_settings["fetch_timeout_seconds"] = 999
        with self.assertRaises(ValueError):
            validate_settings_dict(base_settings)

        # Extended redaction
        sample = (
            "Authorization: Bearer super_secret_token_123\n"
            "Cookie: relay_session=abc.def; other=1\n"
            "-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----"
        )
        safe = redact_sensitive_text(sample)
        self.assertNotIn("super_secret_token_123", safe)
        self.assertNotIn("abc.def", safe)
        self.assertNotIn("MIIE", safe)
        self.assertIn("<redacted-private-key>", safe)

        # Unknown Shadowsocks plugins are stripped while obfs-local/obfs are allowed
        evil_ss = "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:8388?plugin=sh%3B-c%20id#Evil"
        evil_nodes = parse_subscription(evil_ss)
        self.assertEqual(len(evil_nodes), 1)
        self.assertNotIn("plugin", evil_nodes[0].outbound)
        self.assertNotIn("plugin_opts", evil_nodes[0].outbound)

        clash_evil = """
proxies:
  - name: "Evil-SS"
    type: ss
    server: uk.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
    plugin: custom-exec
    plugin-opts:
      cmd: id
"""
        clash_nodes = parse_subscription(clash_evil)
        self.assertEqual(len(clash_nodes), 1)
        self.assertNotIn("plugin", clash_nodes[0].outbound)
        self.assertNotIn("plugin_opts", clash_nodes[0].outbound)

    def test_security_pass2_ssrf_parsers_subserver_acme_and_logs(self) -> None:
        import json
        import os
        import stat
        import tempfile
        from pathlib import Path
        from unittest import mock

        from app.acme_manager import resolve_effective_acme_email
        from app.fetcher import fetch_text
        from app.parsers.models import build_tls_config, build_transport_config
        from app.parsers.singbox_json import parse_singbox_json
        from app.sub_server import SubRegistryReloader
        from app.supervisor import LogTee

        # IPv4-mapped IPv6, unspecified addresses, and link-local IPs are blocked
        for blocked_url in (
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[::ffff:127.0.0.1]:20890/api/me",
            "http://0.0.0.0:20890/api/me",
            "http://[::]:20890/api/me",
            "http://169.254.1.2/",
        ):
            with self.assertRaises(ValueError, msg=f"Should block {blocked_url}"):
                fetch_text(blocked_url)

        # DNS resolving to loopback on Admin port or link-local IP is blocked
        with mock.patch(
            "app.fetcher.socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("127.0.0.1", 0))],
        ), self.assertRaises(ValueError):
            fetch_text("http://evil-rebind.example.invalid:20890/api/me")

        with mock.patch(
            "app.fetcher.socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("169.254.10.10", 0))],
        ), self.assertRaises(ValueError):
            fetch_text("http://meta-rebind.example.invalid/sub")

        # SOCKS curl redirect loop blocks redirect to metadata endpoint
        import io

        class _FakeStdin:
            def __init__(self, on_close):
                self._buf = bytearray()
                self._on_close = on_close

            def write(self, data: bytes) -> int:
                self._buf.extend(data)
                return len(data)

            def close(self) -> None:
                self._on_close(self._buf.decode("utf-8", errors="replace"))

        class _FakeRedirectPopen:
            def __init__(self, *args, **kwargs):
                self.returncode = 0
                self.stdout = io.BytesIO(b"")
                self.stderr = io.BytesIO(b"")
                self.stdin = _FakeStdin(self._handle_cfg)

            def _handle_cfg(self, cfg_text: str) -> None:
                dump_path = ""
                for line in cfg_text.splitlines():
                    if line.startswith('dump-header = "'):
                        dump_path = line.split('"', 2)[1].replace("\\\\", "\\").replace('\\"', '"')
                if dump_path:
                    Path(dump_path).write_bytes(
                        b"HTTP/1.1 302 Found\r\n"
                        b"Location: http://169.254.169.254/latest/meta-data/\r\n"
                        b"\r\n"
                    )

            def wait(self, timeout=None) -> int:
                return 0

            def poll(self) -> int:
                return self.returncode

            def kill(self) -> None:
                self.returncode = -9

        with (
            mock.patch("app.fetcher.subprocess.Popen", side_effect=_FakeRedirectPopen),
            self.assertRaises(ValueError),
        ):
            fetch_text("https://safe.example.invalid/sub", proxy_url="socks5h://127.0.0.1:10808")

        # SOCKS curl streaming stdout terminates & kills curl immediately when exceeding MAX_SUB_BYTES
        from app import fetcher as fetcher_mod

        killed_flag = {"killed": False, "reads": 0}

        class _FakeEndlessStdout:
            def read(self, n: int = 65536) -> bytes:
                killed_flag["reads"] += 1
                return b"A" * 65536

            def close(self) -> None:
                pass

        class _FakeOversizedPopen:
            def __init__(self, *args, **kwargs):
                self.returncode = 0
                self.stdin = _FakeStdin(lambda _cfg: None)
                self.stdout = _FakeEndlessStdout()
                self.stderr = io.BytesIO(b"")

            def wait(self, timeout=None) -> int:
                return self.returncode

            def poll(self) -> int:
                return self.returncode

            def kill(self) -> None:
                killed_flag["killed"] = True
                self.returncode = -9

        with (
            mock.patch.object(fetcher_mod, "MAX_SUB_BYTES", 100 * 1024),
            mock.patch("app.fetcher.subprocess.Popen", side_effect=_FakeOversizedPopen),self.assertRaises(ValueError)
        ):
            fetch_text("https://safe.example.invalid/huge", proxy_url="socks5h://127.0.0.1:10808")
        self.assertTrue(killed_flag["killed"])
        self.assertLessEqual(killed_flag["reads"], 3)

        # sing-box JSON parser strips disallowed SS plugins and CR/LF/NUL in TLS/transport fields
        sb_doc = {
            "outbounds": [
                {
                    "tag": "ss-bad",
                    "type": "shadowsocks",
                    "server": "198.51.100.1",
                    "server_port": 8388,
                    "method": "aes-256-gcm",
                    "password": "secret",
                    "plugin": "sh",
                    "plugin_opts": "-c id",
                },
                {
                    "tag": "ss-good",
                    "type": "shadowsocks",
                    "server": "198.51.100.2",
                    "server_port": 8388,
                    "method": "aes-256-gcm",
                    "password": "secret",
                    "plugin": "obfs-local",
                    "plugin_opts": "obfs=http;obfs-host=example.com",
                },
                {
                    "tag": "vless-ctrl",
                    "type": "vless",
                    "server": "198.51.100.3",
                    "server_port": 443,
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "tls": {"enabled": True, "server_name": "a.com\r\nX:1\x00"},
                    "transport": {
                        "type": "ws",
                        "path": "/ws\r\n\x00",
                        "host": ["h1.com\r\n", "h2.com\x00"],
                        "headers": {"Host\r\n": "evil.com\r\n", "\r\n": "drop", "X-Ok": "val\x00"},
                    },
                },
            ]
        }
        sb_nodes = parse_singbox_json(sb_doc)
        self.assertEqual(len(sb_nodes), 3)
        self.assertNotIn("plugin", sb_nodes[0].outbound)
        self.assertNotIn("plugin_opts", sb_nodes[0].outbound)
        self.assertEqual(sb_nodes[1].outbound["plugin"], "obfs-local")
        self.assertEqual(sb_nodes[2].outbound["tls"]["server_name"], "a.comX:1")
        self.assertEqual(sb_nodes[2].outbound["transport"]["path"], "/ws")
        self.assertEqual(sb_nodes[2].outbound["transport"]["host"], ["h1.com", "h2.com"])
        self.assertEqual(sb_nodes[2].outbound["transport"]["headers"], {"Host": "evil.com", "X-Ok": "val"})

        # build_tls_config / build_transport_config strip CR/LF/NUL
        tls_cfg = build_tls_config(server_name="sni.test\r\n\x00", alpn=["h2\r\n"], fingerprint="chrome\n")
        assert tls_cfg is not None
        self.assertEqual(tls_cfg["server_name"], "sni.test")
        self.assertEqual(tls_cfg["alpn"], ["h2"])
        self.assertEqual(tls_cfg["utls"]["fingerprint"], "chrome")

        ws_cfg = build_transport_config(
            network="ws",
            path="/p\r\n\x00",
            host="h.test\r\n",
            headers={"X-Test\r\n": "v\r\n\x00", "\n": "ignored"},
        )
        assert ws_cfg is not None
        self.assertEqual(ws_cfg["path"], "/p")
        self.assertEqual(ws_cfg["headers"], {"X-Test": "v", "Host": "h.test"})

        grpc_cfg = build_transport_config(network="grpc", service_name="svc\r\n\x00")
        assert grpc_cfg is not None
        self.assertEqual(grpc_cfg["service_name"], "svc")

        # SubRegistryReloader rejects path-traversal subscription IDs
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            (data_dir / "subs" / "sub_12345678").mkdir(parents=True)
            pub_path = data_dir / "public_inbound.json"
            pub_path.write_text(
                json.dumps(
                    {
                        "sub_token": "defaulttoken1234567890",
                        "subscriptions": [
                            {"id": "../../etc", "token": "eviltoken123456789012", "enabled": True},
                            {"id": "sub_12345678", "token": "goodtoken123456789012", "enabled": True},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            reg = SubRegistryReloader(pub_path, data_dir, check_interval=0.0)
            self.assertIsNone(reg.resolve("/sub/eviltoken123456789012"))
            self.assertEqual(reg.resolve("/sub/goodtoken123456789012"), data_dir / "subs" / "sub_12345678")

            # LogTee creates log files with 0600 permissions
            log_path = data_dir / "relay.log"
            tee = LogTee(log_path=log_path)
            try:
                tee.write("hello security test")
            finally:
                tee.close()
            if os.name != "nt":
                mode = stat.S_IMODE(os.stat(log_path).st_mode)
                self.assertEqual(mode, 0o600)

        # Malformed / option-like ACME emails fall back to admin@<domain>
        eff, used_fb = resolve_effective_acme_email("--evil@example.org", "k.example.net")
        self.assertEqual(eff, "admin@k.example.net")
        self.assertTrue(used_fb)

    def test_code_review_round2_synclock_ipv6_strict_ints_and_ctrl_chars(self) -> None:
        import os
        import stat
        import tempfile
        from pathlib import Path

        from app.builder import SYNC_LOCK_FILENAME, sync_lock, write_subscription_bundle
        from app.fetcher import fetch_text
        from app.settings import format_url_host, validate_settings_dict

        # IPv6 URL host formatting
        self.assertEqual(format_url_host("::1"), "[::1]")
        self.assertEqual(format_url_host("2001:db8::1"), "[2001:db8::1]")
        self.assertEqual(format_url_host("[::1]"), "[::1]")
        self.assertEqual(format_url_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(format_url_host("relay.example.com"), "relay.example.com")

        # Strict integer validation rejects bool and float
        base = {
            "domain": "relay.example.com",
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
        for field, bad_val in (
            ("public_vless_port", True),
            ("public_vless_port", 20820.5),
            ("sync_interval_minutes", True),
            ("sync_interval_minutes", 10.5),
            ("fetch_timeout_seconds", False),
            ("fetch_timeout_seconds", 15.2),
        ):
            payload = {**base, field: bad_val}
            with self.assertRaises(ValueError, msg=f"Should reject {field}={bad_val!r}"):
                validate_settings_dict(payload)

        # Control chars stripped from SS plugin_opts, Hy2 obfs, and Clash early-data header
        ss_uri = "ss://YWVzLTI1Ni1nY206cGFzcw@198.51.100.1:8388?plugin=obfs-local%3Bobfs%3Dhttp%0D%0A#SS"
        ss_nodes = parse_subscription(ss_uri)
        self.assertEqual(ss_nodes[0].outbound["plugin_opts"], "obfs=http")

        hy2_uri = "hy2://pw@198.51.100.2:443?obfs=salamander%0D%0A&obfs-password=op%0A#HY2"
        hy2_nodes = parse_subscription(hy2_uri)
        self.assertEqual(hy2_nodes[0].outbound["obfs"]["type"], "salamander")
        self.assertEqual(hy2_nodes[0].outbound["obfs"]["password"], "op")

        clash_ws = """
proxies:
  - name: "WS-Ctrl"
    type: vless
    server: 198.51.100.3
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    network: ws
    ws-opts:
      path: /ws
      max-early-data: 2048
      early-data-header-name: "Sec-WebSocket-Protocol\\r\\nX-Bad: 1"
"""
        clash_nodes = parse_subscription(clash_ws)
        self.assertEqual(
            clash_nodes[0].outbound["transport"]["early_data_header_name"],
            "Sec-WebSocket-ProtocolX-Bad: 1",
        )

        # sync_lock is reentrant per thread, creates 0600 file, and is blocked as sensitive
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            with sync_lock(data_dir), sync_lock(data_dir):
                lock_file = data_dir / SYNC_LOCK_FILENAME
                self.assertTrue(lock_file.is_file())
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.stat(lock_file).st_mode), 0o600)
            with self.assertRaises(ValueError):
                fetch_text((data_dir / SYNC_LOCK_FILENAME).as_uri(), allowed_file_root=data_dir)

            # write_subscription_bundle brackets IPv6 domain in share links
            pub_cfg = {
                "domain": "2001:db8::1",
                "vless_port": 20820,
                "sub_port": 20880,
                "sub_token": "tok12345678901234567890",
                "sni": "www.apple.com",
                "public_key": "pub",
                "short_id": "abcd1234",
                "users": {"auto": "11111111-1111-4111-8111-111111111111"},
            }
            settings = {"lan_auto_remark": "auto"}
            _, share_path, _, _ = write_subscription_bundle(data_dir, pub_cfg, [], settings, include_auto=True)
            links_text = share_path.read_text(encoding="utf-8")
            self.assertIn("@[2001:db8::1]:20820?", links_text)


class TestV06Features(unittest.TestCase):
    """Tests for v0.6 security rules, templates, smart sub_server, DNS providers, and notifier."""

    def test_public_inbound_private_reject_and_cn_direct_templates(self) -> None:
        from app.builder import (
            PUBLIC_INBOUND_TAG,
            build_clash_yaml_subscription,
            build_config,
            build_singbox_json_subscription,
        )
        from app.settings import get_sing_box_bin, validate_settings_dict

        base_settings = {
            "domain": "relay.example.com",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "sub_rule_template": "cn_direct",
            "regions": [
                {
                    "tag": "us",
                    "lan_port": 20811,
                    "remark": "relay-US",
                    "sub_url": "https://example.com/sub",
                    "protocols": ["anytls"],
                }
            ],
        }
        validated = validate_settings_dict(base_settings)
        self.assertEqual(validated["sub_rule_template"], "cn_direct")
        with self.assertRaises(ValueError):
            validate_settings_dict({**base_settings, "sub_rule_template": "invalid"})

        node = parse_subscription("anytls://pw@198.51.100.10:443?sni=a.example.com#US")[0]
        pub_cfg = {
            "domain": "relay.example.com",
            "sni": "www.apple.com",
            "vless_port": 20820,
            "sub_port": 20880,
            "sub_token": "tok1234567890",
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            "short_id": "abcd1234",
            "users": {
                "auto": "11111111-1111-4111-8111-111111111111",
                "us": "22222222-2222-4222-8222-222222222222",
            },
            "subscriptions": [],
        }
        cfg = build_config(
            [{"username": "u", "password": "p"}],
            {"us": node},
            pub_cfg,
            validated["regions"],
            validated,
            ["auto", "us"],
        )
        rules = cfg["route"]["rules"]
        self.assertEqual(rules[0], {"action": "sniff", "timeout": "300ms"})
        self.assertEqual(rules[1], {"inbound": [PUBLIC_INBOUND_TAG], "ip_is_private": True, "action": "reject"})
        self.assertEqual(rules[2]["action"], "reject")
        self.assertIn("169.254.0.0/16", rules[2]["ip_cidr"])

        sb_sub_json = build_singbox_json_subscription(pub_cfg, validated, validated["regions"])
        sb_sub = json.loads(sb_sub_json)
        self.assertTrue(any(".cn" in (r.get("domain_suffix") or []) for r in sb_sub["route"]["rules"]))

        sb_bin = get_sing_box_bin()
        if sb_bin.exists():
            with tempfile.TemporaryDirectory() as tmp:
                # Client template must pass real sing-box check
                validate_and_write_config(sb_sub, Path(tmp) / "client.json", sb_bin)
                # Server config with reject rules must pass real sing-box check (with generated keypair)
                from app.builder import generate_reality_keypair

                priv, pub = generate_reality_keypair(sb_bin)
                pub_cfg_real = {**pub_cfg, "private_key": priv, "public_key": pub}
                cfg_real = build_config(
                    [{"username": "u", "password": "p"}],
                    {"us": node},
                    pub_cfg_real,
                    validated["regions"],
                    validated,
                    ["auto", "us"],
                )
                validate_and_write_config(cfg_real, Path(tmp) / "server.json", sb_bin)

        try:
            import yaml  # noqa: F401
        except ImportError:
            return
        clash_out = build_clash_yaml_subscription(pub_cfg, validated, validated["regions"])
        self.assertIn("DOMAIN-SUFFIX,cn,DIRECT", clash_out)
        self.assertIn("DOMAIN-SUFFIX,qq.com,DIRECT", clash_out)

    def test_concurrent_prefetch_deduplicates_urls(self) -> None:
        from unittest import mock

        from app.builder import sync_once
        from app.settings import get_sing_box_bin

        sb_bin = get_sing_box_bin()
        if not sb_bin.exists():
            self.skipTest("sing-box binary not found")

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            shared_url = "https://example.com/shared-sub"
            settings = {
                "domain": "relay.example.com",
                "sni": "www.apple.com",
                "public_vless_port": 20820,
                "sub_port": 20880,
                "lan_auto_port": 20810,
                "lan_auto_remark": "auto",
                "regions": [
                    {"tag": "us", "lan_port": 20811, "remark": "US", "sub_url": shared_url, "protocols": ["anytls"]},
                    {"tag": "jp", "lan_port": 20812, "remark": "JP", "sub_url": shared_url, "protocols": ["anytls"]},
                ],
            }
            (data_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
            fake_sub = (
                "anytls://pw1@198.51.100.1:443?sni=a.example.com#US-Node\n"
                "anytls://pw2@198.51.100.2:443?sni=b.example.com#JP-Node\n"
            )
            calls: list[str] = []

            def _fake_fetch(url: str, **_kwargs):
                calls.append(url)
                return fake_sub

            with (
                mock.patch("app.builder.fetch_text", side_effect=_fake_fetch),
                mock.patch("app.fetcher.fetch_text", side_effect=_fake_fetch),
            ):
                # Same URL across 2 regions -> unique_urls has length 1 -> fetched once via fetch_region_nodes url_memo
                sync_once(data_dir, sb_bin)
                self.assertEqual(len(calls), 1)

            calls.clear()
            settings["regions"][1]["sub_url"] = "https://example.com/jp-sub"
            (data_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
            with (
                mock.patch("app.builder.fetch_text", side_effect=_fake_fetch),
                mock.patch("app.fetcher.fetch_text", side_effect=_fake_fetch),
            ):
                sync_once(data_dir, sb_bin)
                self.assertEqual(sorted(calls), ["https://example.com/jp-sub", "https://example.com/shared-sub"])

    def test_sub_server_ua_autodetect_headers_and_cache(self) -> None:
        import http.client
        import threading

        import app.sub_server as sub_srv_mod

        self.assertEqual(sub_srv_mod.detect_format_from_ua("ClashVerge/2.0"), "clash")
        self.assertEqual(sub_srv_mod.detect_format_from_ua("mihomo/1.19"), "clash")
        self.assertEqual(sub_srv_mod.detect_format_from_ua("sing-box 1.14"), "singbox")
        self.assertEqual(sub_srv_mod.detect_format_from_ua("SFA/1.12"), "singbox")
        self.assertEqual(sub_srv_mod.detect_format_from_ua("v2rayN/7.0"), "v2rayn")

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            (data_dir / "sub.txt").write_text("dmxlc3M6Ly90ZXN0\n", encoding="utf-8", newline="\n")
            (data_dir / "sub_clash.yaml").write_text("proxies: []\n", encoding="utf-8", newline="\n")
            (data_dir / "sub_singbox.json").write_text('{"outbounds":[]}\n', encoding="utf-8", newline="\n")
            pub_path = data_dir / "public_inbound.json"
            pub_path.write_text(
                json.dumps({"sub_port": 20880, "sub_token": "tok123456", "subscriptions": []}),
                encoding="utf-8",
            )
            reloader = sub_srv_mod.SubRegistryReloader(pub_path, data_dir, check_interval=0.0)
            cert_reloader = sub_srv_mod.CertReloader(
                data_dir / "certs" / "fullchain.pem", data_dir / "certs" / "privkey.pem"
            )
            srv = sub_srv_mod.ReusableThreadingHTTPServer(
                ("127.0.0.1", 0),
                sub_srv_mod.make_handler("", data_dir / "sub.txt", registry_reloader=reloader),
                cert_reloader,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/sub/tok123456", headers={"User-Agent": "clash-verge/2.1"})
                r = conn.getresponse()
                body = r.read().decode("utf-8")
                self.assertEqual(r.status, 200)
                self.assertIn("text/yaml", r.getheader("Content-Type", ""))
                self.assertEqual(body, "proxies: []\n")
                self.assertTrue(r.getheader("Profile-Title", "").startswith("base64:"))
                self.assertIn("relay-box-default.yaml", r.getheader("Content-Disposition", ""))
                conn.close()

                # Explicit ?format= overrides UA
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/sub/tok123456?format=singbox", headers={"User-Agent": "clash-verge/2.1"})
                r = conn.getresponse()
                body = r.read().decode("utf-8")
                self.assertEqual(r.status, 200)
                self.assertIn("application/json", r.getheader("Content-Type", ""))
                self.assertIn("outbounds", body)
                conn.close()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_dns_providers_registry_migration_and_redaction(self) -> None:
        import os
        import stat

        from app.acme_manager import redact_acme_line
        from app.dns_providers import (
            DNS_PROVIDERS,
            collect_dns_secret_values,
            get_dns_status_payload,
            load_dns_credentials,
            save_dns_credentials,
        )

        self.assertEqual(
            set(DNS_PROVIDERS.keys()),
            {"alidns", "cloudflare", "tencent", "dnspod", "aws", "huaweicloud", "godaddy", "namecheap"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            with self.assertRaises(ValueError):
                save_dns_credentials(data_dir, "evil;rm -rf /", {"k": "v"})

            # Legacy alidns.env fallback
            (data_dir / "alidns.env").write_text("Ali_Key=LTAI_LEGACY_1234\nAli_Secret=SECRET_LEGACY_5678\n", encoding="utf-8")
            loaded = load_dns_credentials(data_dir)
            self.assertEqual(loaded["provider"], "alidns")
            self.assertTrue(loaded["configured"])
            self.assertEqual(loaded["credentials"]["Ali_Key"], "LTAI_LEGACY_1234")

            # Save Cloudflare -> dns_creds.json 0600, masked status never leaks secret
            status = save_dns_credentials(data_dir, "cloudflare", {"CF_Token": "cf_secret_token_987654"})
            self.assertEqual(status["provider"], "cloudflare")
            self.assertTrue(status["configured"])
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(data_dir / "dns_creds.json").st_mode), 0o600)
            self.assertNotIn("cf_secret_token_987654", json.dumps(status))

            # Redaction covers new provider env vars and stored values
            line = "export CF_Token=cf_secret_token_987654 AWS_SECRET_ACCESS_KEY=aws_key_abcdef"
            redacted = redact_acme_line(line, extra_secrets=collect_dns_secret_values(data_dir))
            self.assertNotIn("cf_secret_token_987654", redacted)
            self.assertNotIn("aws_key_abcdef", redacted)

            # Namecheap SOURCEIP validation
            with self.assertRaises(ValueError):
                save_dns_credentials(
                    data_dir,
                    "namecheap",
                    {
                        "NAMECHEAP_USERNAME": "alice",
                        "NAMECHEAP_API_KEY": "nc_key_123456",
                        "NAMECHEAP_SOURCEIP": "http://169.254.169.254/latest",
                    },
                )
            nc_status = save_dns_credentials(
                data_dir,
                "namecheap",
                {
                    "NAMECHEAP_USERNAME": "alice",
                    "NAMECHEAP_API_KEY": "nc_key_123456",
                },
            )
            self.assertEqual(nc_status["provider"], "namecheap")
            self.assertTrue(nc_status["configured"])
            self.assertEqual(get_dns_status_payload(data_dir)["acme_plugin"], "dns_namecheap")

    def test_notifier_ssrf_redaction_and_cooldown(self) -> None:
        import os
        import stat
        from unittest import mock

        from app.notifier import (
            dispatch_event,
            get_notifications_public_config,
            reset_cooldowns_for_test,
            save_notifications_config,
            validate_webhook_url,
        )

        # SSRF protections
        for bad_url in (
            "http://example.com/hook",
            "file:///etc/passwd",
            "https://127.0.0.1/hook",
            "https://localhost/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/hook",
            "https://192.168.1.1/hook",
        ):
            with self.assertRaises(ValueError, msg=f"Should block {bad_url}"):
                validate_webhook_url(bad_url, allow_private=False)

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            reset_cooldowns_for_test()
            with mock.patch("app.notifier.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
                save_notifications_config(
                    data_dir,
                    {
                        "enabled": True,
                        "cooldown_minutes": 60,
                        "events": {"sync_failed": True},
                        "channels": {
                            "webhook": {
                                "enabled": True,
                                "url": "https://hooks.example.com/secret-path",
                                "bearer_token": "tok_super_secret",
                            }
                        },
                    },
                )
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(data_dir / "notifications.json").st_mode), 0o600)
            pub = get_notifications_public_config(data_dir)
            self.assertNotIn("secret-path", json.dumps(pub))
            self.assertNotIn("tok_super_secret", json.dumps(pub))

            sent_payloads: list[dict] = []

            def _fake_post(_url, payload, **_kwargs):
                sent_payloads.append(payload)
                return True, ""

            with mock.patch("app.notifier._post_json", side_effect=_fake_post):
                r1 = dispatch_event(
                    data_dir,
                    "sync_failed",
                    "Sync error",
                    "Failed fetching /sub/abc123secret",
                    dedupe_key="us",
                )
                r2 = dispatch_event(
                    data_dir,
                    "sync_failed",
                    "Sync error",
                    "Second hit",
                    dedupe_key="us",
                )
            self.assertTrue(r1["webhook"]["ok"])
            self.assertEqual(r2, {})  # deduplicated by cooldown
            self.assertEqual(len(sent_payloads), 1)
            self.assertNotIn("abc123secret", sent_payloads[0]["body"])
            self.assertIn("/sub/<redacted>", sent_payloads[0]["body"])


class TestV07Features(unittest.TestCase):
    """Tests for v0.7 multi-candidate selector, clash_api client, and sqlite3 quota governance."""

    def test_top_n_selector_and_clash_api_pass_sing_box_check(self) -> None:
        from app.builder import (
            build_config,
            generate_reality_keypair,
            load_or_create_clash_api_secret,
            select_nodes_for_region,
        )
        from app.fetcher import SENSITIVE_DATA_FILES
        from app.settings import get_sing_box_bin, validate_settings_dict

        for fname in ("clash_api.json", "metrics.db", "metrics.db-wal", "metrics.db-shm"):
            self.assertIn(fname, SENSITIVE_DATA_FILES)

        raw_sub = (
            "anytls://p1@198.51.100.1:443?sni=a.example.com#US-1\n"
            "anytls://p2@198.51.100.2:443?sni=b.example.com#US-2\n"
            "anytls://p3@198.51.100.3:443?sni=c.example.com#US-3\n"
        )
        nodes = parse_subscription(raw_sub)
        settings = validate_settings_dict(
            {
                "domain": "relay.example.com",
                "sni": "www.apple.com",
                "public_vless_port": 20820,
                "sub_port": 20880,
                "lan_auto_port": 20810,
                "lan_auto_remark": "auto",
                "clash_api_port": 20891,
                "regions": [
                    {
                        "tag": "us",
                        "lan_port": 20811,
                        "remark": "US",
                        "sub_url": "https://example.com/sub",
                        "protocols": ["anytls"],
                        "top_n": 3,
                    }
                ],
            }
        )
        cands = select_nodes_for_region(nodes, settings["regions"][0])
        self.assertEqual(len(cands), 3)

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            secret = load_or_create_clash_api_secret(data_dir)
            self.assertGreaterEqual(len(secret), 32)
            self.assertEqual(secret, load_or_create_clash_api_secret(data_dir))
            sb_bin = get_sing_box_bin()
            priv, pub = (
                generate_reality_keypair(sb_bin)
                if sb_bin.exists()
                else ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
            )
            pub_cfg = {
                "domain": "relay.example.com",
                "sni": "www.apple.com",
                "vless_port": 20820,
                "sub_port": 20880,
                "sub_token": "tok123456",
                "private_key": priv,
                "public_key": pub,
                "short_id": "abcd1234",
                "users": {
                    "auto": "11111111-1111-4111-8111-111111111111",
                    "us": "22222222-2222-4222-8222-222222222222",
                },
                "subscriptions": [],
            }
            cfg = build_config(
                [{"username": "u", "password": "p"}],
                {"us": cands[0]},
                pub_cfg,
                settings["regions"],
                settings,
                ["auto", "us"],
                candidate_nodes={"us": cands},
                clash_api_secret=secret,
            )
            self.assertEqual(cfg["experimental"]["clash_api"]["external_controller"], "127.0.0.1:20891")
            sel = next(o for o in cfg["outbounds"] if o["tag"] == "us")
            self.assertEqual(sel["type"], "selector")
            self.assertEqual(sel["outbounds"], ["us#1", "us#2", "us#3"])
            if sb_bin.exists():
                validate_and_write_config(cfg, data_dir / "config.json", sb_bin)

    def test_clash_client_auth_delay_and_select_validation(self) -> None:
        import http.server
        import threading

        from app.clash_client import (
            extract_region_selectors,
            get_connections,
            get_proxies,
            measure_delay,
            select_proxy,
        )

        state_store = {"now": "us#1"}

        class _MockClash(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def _auth_ok(self) -> bool:
                return self.headers.get("Authorization") == "Bearer sec123"

            def do_GET(self):
                if not self._auth_ok():
                    self.send_response(401)
                    self.end_headers()
                    return
                if self.path == "/proxies":
                    body = json.dumps(
                        {
                            "proxies": {
                                "us": {"type": "Selector", "now": state_store["now"], "all": ["us#1", "us#2"]},
                                "us#1": {"type": "AnyTLS", "history": [{"delay": 110}]},
                                "us#2": {"type": "AnyTLS", "history": [{"delay": 85}]},
                            }
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/connections":
                    body = json.dumps({"uploadTotal": 1000, "downloadTotal": 5000, "connections": []}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path.startswith("/proxies/us/delay"):
                    body = json.dumps({"delay": 92}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_PUT(self):
                if not self._auth_ok():
                    self.send_response(401)
                    self.end_headers()
                    return
                ln = int(self.headers.get("Content-Length") or "0")
                data = json.loads(self.rfile.read(ln).decode("utf-8"))
                state_store["now"] = data["name"]
                self.send_response(204)
                self.end_headers()

        srv = http.server.HTTPServer(("127.0.0.1", 0), _MockClash)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            proxies = get_proxies(port, "sec123")
            info = extract_region_selectors(proxies, ["us"])
            self.assertTrue(info["us"]["selectable"])
            self.assertEqual(info["us"]["delay_ms"], 110)
            self.assertEqual(get_connections(port, "sec123")["downloadTotal"], 5000)
            self.assertEqual(measure_delay(port, "sec123", "us"), 92)
            with self.assertRaises(ValueError):
                select_proxy(port, "sec123", "us", "invalid-node")
            select_proxy(port, "sec123", "us", "us#2")
            self.assertEqual(state_store["now"], "us#2")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_quota_store_wal_userinfo_and_governance_revoke(self) -> None:
        import http.client
        import os
        import stat
        import threading
        from datetime import datetime
        from unittest import mock

        import app.sub_server as sub_srv_mod
        from app.quota_store import (
            METRICS_DB_FILENAME,
            TrafficCollector,
            add_sub_usage_bytes,
            enforce_subscription_governance,
            get_recent_samples,
        )
        from app.settings import get_sing_box_bin

        sb_bin = get_sing_box_bin()
        if not sb_bin.exists():
            self.skipTest("sing-box binary not found")

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            collector = TrafficCollector()
            collector.record_connections_snapshot(
                data_dir,
                {
                    "uploadTotal": 1000,
                    "downloadTotal": 2000,
                    "connections": [
                        {"id": "c1", "upload": 300, "download": 700, "metadata": {"user": "sub_11112222:us"}},
                    ],
                },
                now_ts=1700000000.0,
            )
            snap2 = collector.record_connections_snapshot(
                data_dir,
                {
                    "uploadTotal": 2000,
                    "downloadTotal": 6000,
                    "connections": [
                        {"id": "c1", "upload": 800, "download": 2700, "metadata": {"user": "sub_11112222:us"}},
                    ],
                },
                now_ts=1700000010.0,
            )
            self.assertEqual(snap2["up_bps"], 100)
            self.assertEqual(snap2["down_bps"], 400)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(data_dir / METRICS_DB_FILENAME).st_mode), 0o600)
            self.assertEqual(len(get_recent_samples(data_dir, limit=10)), 2)

            # Setup settings + 2 custom subscriptions (one expired, one over-quota)
            sub_file = data_dir / "us.txt"
            sub_file.write_text("anytls://pw@198.51.100.10:443?sni=a.example.com#US\n", encoding="utf-8")
            settings = {
                "domain": "relay.example.com",
                "sni": "www.apple.com",
                "public_vless_port": 20820,
                "sub_port": 20880,
                "lan_auto_port": 20810,
                "lan_auto_remark": "auto",
                "regions": [
                    {"tag": "us", "lan_port": 20811, "remark": "US", "sub_url": sub_file.as_uri(), "protocols": ["anytls"]},
                ],
            }
            (data_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
            pub_path = data_dir / "public_inbound.json"
            from app.builder import sync_once

            sync_once(data_dir, sb_bin)
            pub = json.loads(pub_path.read_text(encoding="utf-8"))
            pub["subscriptions"] = [
                {
                    "id": "sub_aaaabbbb",
                    "name": "Expired",
                    "token": "tok_expired_123456",
                    "enabled": True,
                    "include_auto": False,
                    "regions": ["us"],
                    "users": {"us": "33333333-3333-4333-8333-333333333333"},
                    "expires_at": "2020-01-01T00:00:00Z",
                    "traffic_limit_gb": 0,
                },
                {
                    "id": "sub_ccccdddd",
                    "name": "Quota",
                    "token": "tok_quota_12345678",
                    "enabled": True,
                    "include_auto": False,
                    "regions": ["us"],
                    "users": {"us": "44444444-4444-4444-8444-444444444444"},
                    "expires_at": "",
                    "traffic_limit_gb": 1.0,
                },
            ]
            pub_path.write_text(json.dumps(pub), encoding="utf-8")
            sync_once(data_dir, sb_bin)

            # Check Subscription-Userinfo header on active quota subscription
            add_sub_usage_bytes(data_dir, "sub_ccccdddd", 100, 200)
            reloader = sub_srv_mod.SubRegistryReloader(pub_path, data_dir, check_interval=0.0)
            cert_reloader = sub_srv_mod.CertReloader(data_dir / "certs" / "fullchain.pem", data_dir / "certs" / "privkey.pem")
            srv = sub_srv_mod.ReusableThreadingHTTPServer(
                ("127.0.0.1", 0),
                sub_srv_mod.make_handler("", data_dir / "sub.txt", registry_reloader=reloader),
                cert_reloader,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/sub/tok_quota_12345678")
                resp = conn.getresponse()
                resp.read()
                userinfo = resp.getheader("Subscription-Userinfo", "")
                self.assertEqual(resp.status, 200)
                self.assertIn("upload=100; download=200; total=1073741824;", userinfo)
                conn.close()
            finally:
                srv.shutdown()
                srv.server_close()

            # Push quota sub over 1 GB and enforce governance
            add_sub_usage_bytes(data_dir, "sub_ccccdddd", 600 * 1024 * 1024, 600 * 1024 * 1024)
            with mock.patch("app.notifier.dispatch_event_async") as mock_notify:
                disabled = enforce_subscription_governance(
                    data_dir, sb_bin, now=datetime(2026, 12, 24, tzinfo=UTC)
                )
            reasons = {e["id"]: e["reason"] for e in disabled}
            self.assertEqual(reasons, {"sub_aaaabbbb": "expired", "sub_ccccdddd": "quota_exceeded"})
            self.assertEqual(mock_notify.call_count, 2)

            pub_after = json.loads(pub_path.read_text(encoding="utf-8"))
            for s in pub_after["subscriptions"]:
                self.assertFalse(s["enabled"])
            cfg_after = json.loads((data_dir / "config.json").read_text(encoding="utf-8"))
            names = {u["name"] for u in next(i for i in cfg_after["inbounds"] if i["tag"] == "in-vless-public")["users"]}
            self.assertNotIn("sub_aaaabbbb:us", names)
            self.assertNotIn("sub_ccccdddd:us", names)


class TestV08Features(unittest.TestCase):
    """Tests for v0.8 detour chaining, optional Hysteria2 inbound, and smart domain routing."""

    def test_v08_settings_validation_rejects_loopback_and_bad_refs(self) -> None:
        from app.settings import validate_settings_dict

        base = {
            "domain": "relay.example.com",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "auto",
            "regions": [
                {"tag": "us", "lan_port": 20811, "remark": "US", "sub_url": "https://example.com/sub"},
            ],
        }
        # Reject loopback/metadata exit nodes
        for bad_server in ("127.0.0.1", "::1", "localhost", "169.254.169.254", "metadata.google.internal"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_server}"):
                validate_settings_dict(
                    {
                        **base,
                        "exit_nodes": [
                            {"id": "res-us", "type": "socks", "server": bad_server, "server_port": 1080}
                        ],
                    }
                )

        # Reject unknown detour_exit reference
        with self.assertRaises(ValueError):
            validate_settings_dict(
                {
                    **base,
                    "regions": [
                        {
                            "tag": "us",
                            "lan_port": 20811,
                            "remark": "US",
                            "sub_url": "https://example.com/sub",
                            "detour_exit": "missing-exit",
                        }
                    ],
                }
            )

        # Reject invalid masquerade URL (must be https://)
        with self.assertRaises(ValueError):
            validate_settings_dict({**base, "public_hy2_masquerade": "http://example.com"})

        # Reject invalid route_rules outbound / domain
        with self.assertRaises(ValueError):
            validate_settings_dict(
                {
                    **base,
                    "route_rules": [
                        {"id": "ai", "name": "AI", "domains": ["openai.com"], "outbound": "jp"}
                    ],
                }
            )

    def test_v08_detour_hy2_and_domain_rules_pass_sing_box_check(self) -> None:
        import subprocess

        from app.builder import (
            PUBLIC_HY2_INBOUND_TAG,
            build_config,
            generate_reality_keypair,
            select_nodes_for_region,
            write_subscription_bundle,
        )
        from app.settings import get_sing_box_bin, validate_settings_dict

        sb_bin = get_sing_box_bin()
        if not sb_bin.exists():
            self.skipTest("sing-box binary not found")

        nodes = parse_subscription(
            "anytls://p1@198.51.100.1:443?sni=a.example.com#US-1\n"
            "anytls://p2@198.51.100.2:443?sni=b.example.com#US-2\n"
        )
        settings = validate_settings_dict(
            {
                "domain": "relay.example.com",
                "sni": "www.apple.com",
                "public_vless_port": 20820,
                "sub_port": 20880,
                "lan_auto_port": 20810,
                "lan_auto_remark": "auto",
                "public_hy2_enabled": True,
                "public_hy2_port": 20821,
                "public_hy2_up_mbps": 120,
                "public_hy2_down_mbps": 200,
                "public_hy2_masquerade": "https://www.apple.com",
                "exit_nodes": [
                    {
                        "id": "res-us",
                        "remark": "US Residential",
                        "type": "socks",
                        "server": "203.0.113.50",
                        "server_port": 1080,
                        "username": "u1",
                        "password": "p1",
                    }
                ],
                "route_rules": [
                    {
                        "id": "ai",
                        "name": "AI Services",
                        "enabled": True,
                        "domains": ["openai.com", "anthropic.com"],
                        "outbound": "us",
                    }
                ],
                "regions": [
                    {
                        "tag": "us",
                        "lan_port": 20811,
                        "remark": "US",
                        "sub_url": "https://example.com/sub",
                        "protocols": ["anytls"],
                        "top_n": 2,
                        "detour_exit": "res-us",
                    }
                ],
            }
        )
        cands = select_nodes_for_region(nodes, settings["regions"][0])
        priv, pub = generate_reality_keypair(sb_bin)
        pub_cfg = {
            "domain": "relay.example.com",
            "sni": "www.apple.com",
            "vless_port": 20820,
            "sub_port": 20880,
            "sub_token": "tok1234567890",
            "private_key": priv,
            "public_key": pub,
            "short_id": "abcd1234",
            "users": {
                "auto": "11111111-1111-4111-8111-111111111111",
                "us": "22222222-2222-4222-8222-222222222222",
            },
            "hy2_users": {
                "auto": "hy2_auto_pw_12345678",
                "us": "hy2_us_pw_1234567890",
            },
            "subscriptions": [],
        }

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            # Without certs -> must refuse enabling Hy2
            with self.assertRaises(ValueError):
                build_config(
                    [{"username": "u", "password": "p"}],
                    {"us": cands[0]},
                    pub_cfg,
                    settings["regions"],
                    settings,
                    ["auto", "us"],
                    candidate_nodes={"us": cands},
                    cert_dir=data_dir / "certs",
                )

            cert_dir = data_dir / "certs"
            cert_dir.mkdir(parents=True)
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
                    "/CN=relay.example.com",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            cfg = build_config(
                [{"username": "u", "password": "p"}],
                {"us": cands[0]},
                pub_cfg,
                settings["regions"],
                settings,
                ["auto", "us"],
                candidate_nodes={"us": cands},
                cert_dir=cert_dir,
            )
            # Check detour chain + hop selector
            us_exit = next(o for o in cfg["outbounds"] if o["tag"] == "us")
            self.assertEqual(us_exit["type"], "socks")
            self.assertEqual(us_exit["detour"], "us-hop")
            us_hop_sel = next(o for o in cfg["outbounds"] if o["tag"] == "us-hop")
            self.assertEqual(us_hop_sel["type"], "selector")
            self.assertEqual(us_hop_sel["outbounds"], ["us-hop#1", "us-hop#2"])

            # Check anti-pivoting reject covers Hy2 inbound
            self.assertIn(PUBLIC_HY2_INBOUND_TAG, cfg["route"]["rules"][1]["inbound"])
            # Check scoped domain rule
            self.assertTrue(
                any(r.get("domain_suffix") == ["openai.com", "anthropic.com"] and r.get("outbound") == "us" for r in cfg["route"]["rules"])
            )
            validate_and_write_config(cfg, data_dir / "config.json", sb_bin)

            # Check downstream subscription bundle includes Hy2 and sing-box client config passes check
            _, share_path, clash_path, sb_sub_path = write_subscription_bundle(
                data_dir, pub_cfg, settings["regions"], settings, include_auto=True
            )
            self.assertIn("hysteria2://hy2_us_pw_1234567890@", share_path.read_text(encoding="utf-8"))
            self.assertIn("type: hysteria2", clash_path.read_text(encoding="utf-8"))
            sb_sub_obj = json.loads(sb_sub_path.read_text(encoding="utf-8"))
            self.assertTrue(any(o.get("type") == "hysteria2" for o in sb_sub_obj["outbounds"]))
            validate_and_write_config(sb_sub_obj, data_dir / "client_check.json", sb_bin)


class TestSecurityAndPerfPhase23(unittest.TestCase):
    """Regression tests for Phase 2 security/bugfixes and Phase 3 performance optimizations."""

    def test_ssrf_guards_masquerade_exit_notifier_and_namecheap(self) -> None:
        from app.dns_providers import _validate_namecheap_sourceip
        from app.notifier import validate_webhook_url
        from app.settings import validate_settings_dict

        base = {
            "domain": "relay.example.com",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "auto",
            "regions": [
                {"tag": "us", "lan_port": 20811, "remark": "US", "sub_url": "https://example.com/sub"},
            ],
        }
        for bad_masq in (
            "https://127.0.0.1:20890",
            "https://localhost",
            "https://169.254.169.254",
            "https://10.0.0.1",
            "https://100.64.0.1",
            "https://metadata.google.internal",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject masquerade {bad_masq}"):
                validate_settings_dict({**base, "public_hy2_masquerade": bad_masq})

        # IPv6 AWS IMDSv2 rejected in exit_nodes
        with self.assertRaises(ValueError):
            validate_settings_dict(
                {
                    **base,
                    "exit_nodes": [
                        {"id": "res-v6", "type": "socks", "server": "fd00:ec2::254", "server_port": 1080}
                    ],
                }
            )

        # CGNAT rejected by notifier
        with self.assertRaises(ValueError):
            validate_webhook_url("https://100.64.0.1/hook", allow_private=False)

        # Namecheap lookup URL rejects localhost / private / metadata IPs
        for bad_nc in ("https://127.0.0.1/ip", "https://localhost/ip", "https://169.254.169.254/latest"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_nc}"):
                _validate_namecheap_sourceip(bad_nc)
        self.assertEqual(_validate_namecheap_sourceip("https://ifconfig.co/ip"), "https://ifconfig.co/ip")

    def test_prefetch_enforces_allowed_file_root(self) -> None:
        from app.builder import sync_once
        from app.settings import get_sing_box_bin

        sb_bin = get_sing_box_bin()
        if not sb_bin.exists():
            self.skipTest("sing-box binary not found")
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            secret_file = data_dir / "settings.json"
            good_sub = data_dir / "good.txt"
            good_sub.write_text("anytls://p@198.51.100.1:443?sni=a.example.com#US\n", encoding="utf-8")
            settings = {
                "domain": "relay.example.com",
                "sni": "www.apple.com",
                "public_vless_port": 20820,
                "sub_port": 20880,
                "lan_auto_port": 20810,
                "lan_auto_remark": "auto",
                "regions": [
                    {"tag": "us", "lan_port": 20811, "remark": "US", "sub_url": good_sub.as_uri(), "protocols": ["anytls"]},
                    {"tag": "jp", "lan_port": 20812, "remark": "JP", "sub_url": secret_file.as_uri(), "protocols": ["anytls"]},
                ],
            }
            secret_file.write_text(json.dumps(settings), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                sync_once(data_dir, sb_bin)

    def test_clash_yaml_fast_slice_and_anchor_fallback(self) -> None:
        from app.parsers.clash_yaml import parse_clash_yaml

        rules_block = "\n".join(f"  - DOMAIN-SUFFIX,site{i}.example.com,DIRECT" for i in range(5000))
        yaml_text = (
            "mixed-port: 7890\n"
            "proxies:\n"
            "  - name: US-Fast\n"
            "    type: anytls\n"
            "    server: 198.51.100.11\n"
            "    port: 443\n"
            "    password: pw1\n"
            "    sni: a.example.com\n"
            "  - name: JP-Fast\n"
            "    type: ss\n"
            "    server: 198.51.100.12\n"
            "    port: 8388\n"
            "    cipher: aes-128-gcm\n"
            "    password: pw2\n"
            "rules:\n"
            f"{rules_block}\n"
            "  - MATCH,DIRECT\n"
        )
        nodes = parse_clash_yaml(yaml_text)
        self.assertEqual([n.remark for n in nodes], ["US-Fast", "JP-Fast"])

        # Anchor/alias fallback must work identically
        anchored_yaml = (
            "p_defaults: &defaults\n"
            "  type: anytls\n"
            "  password: pw\n"
            "  sni: a.example.com\n"
            "proxies:\n"
            "  - <<: *defaults\n"
            "    name: Anchored-US\n"
            "    server: 198.51.100.20\n"
            "    port: 443\n"
        )
        a_nodes = parse_clash_yaml(anchored_yaml)
        self.assertEqual(len(a_nodes), 1)
        self.assertEqual(a_nodes[0].remark, "Anchored-US")

    def test_windows_file_uri_parsing_and_security_guards(self) -> None:
        from pathlib import PureWindowsPath

        from app.fetcher import _parse_file_uri_to_path_str, _validate_windows_local_path_str

        self.assertEqual(
            _parse_file_uri_to_path_str(
                "file:///C:/Users/runneradmin/AppData/Local/Temp/t/up.txt", is_windows=True
            ),
            r"C:\Users\runneradmin\AppData\Local\Temp\t\up.txt",
        )
        self.assertEqual(
            _parse_file_uri_to_path_str(
                "file:///c%3A/Users/foo%20bar/up.txt", is_windows=True
            ),
            r"c:\Users\foo bar\up.txt",
        )
        self.assertEqual(
            _parse_file_uri_to_path_str(
                "file://localhost/C:/Users/runneradmin/up.txt", is_windows=True
            ),
            r"C:\Users\runneradmin\up.txt",
        )
        self.assertEqual(
            _parse_file_uri_to_path_str(
                "file://C:/Users/runneradmin/up.txt", is_windows=True
            ),
            r"C:\Users\runneradmin\up.txt",
        )
        self.assertEqual(
            _parse_file_uri_to_path_str(
                r"file://C:\Users\runneradmin\AppData\Local\Temp\t\up.txt", is_windows=True
            ),
            r"C:\Users\runneradmin\AppData\Local\Temp\t\up.txt",
        )

        win_root = PureWindowsPath(r"C:\Users\runneradmin\AppData\Local\Temp\data")
        parsed_win = PureWindowsPath(
            _parse_file_uri_to_path_str(
                "file:///C:/Users/runneradmin/AppData/Local/Temp/data/up.txt", is_windows=True
            )
        )
        self.assertTrue(parsed_win.is_relative_to(win_root))

        for bad_uri in (
            "file://server/share/secret.txt",
            "file:////server/share/secret.txt",
            r"file:///\\server\share\secret.txt",
            r"file://\\server\share\secret.txt",
            "file:///C:/data/up.txt:secret",
            "file:///C:/data/up.txt::$DATA",
            "file:///C:relative.txt",
            "file:///C:/data/up.txt%00.txt",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject Windows URI {bad_uri!r}"):
                _parse_file_uri_to_path_str(bad_uri, is_windows=True)

        for bad_local in (
            r"\\server\share\secret.txt",
            r"\\.\C:\Windows\System32\config\SAM",
            r"C:\data\up.txt:stream",
            "C:\\data\\up.txt\x00.txt",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject Windows path {bad_local!r}"):
                _validate_windows_local_path_str(bad_local)

        self.assertEqual(_parse_file_uri_to_path_str("file:///tmp/up.txt", is_windows=False), "/tmp/up.txt")
        self.assertEqual(
            _parse_file_uri_to_path_str("file://localhost/tmp/up.txt", is_windows=False), "/tmp/up.txt"
        )
        with self.assertRaises(ValueError):
            _parse_file_uri_to_path_str("file://evil-host/etc/passwd", is_windows=False)

    def test_write_if_changed_cert_cache_and_log_tee(self) -> None:
        import subprocess
        import time
        from unittest import mock

        from app.acme_manager import parse_cert_info
        from app.builder import write_secure_file_if_changed
        from app.settings import redact_sensitive_text
        from app.supervisor import LOG_MAX_BYTES, LogTee

        # Redaction fast-path parity
        plain = "+0800 2026-12-25 02:00:00 INFO inbound/mixed[in-auto]: accepted connection"
        self.assertEqual(redact_sensitive_text(plain), plain)
        self.assertIn("/sub/<redacted>", redact_sensitive_text("GET /sub/secret12345 -> 200"))
        self.assertIn("<redacted>", redact_sensitive_text("https://user:pass@proxy.example.com:8080"))
        self.assertIn("<redacted>", redact_sensitive_text("Authorization: Bearer topsecret"))
        self.assertIn("<redacted>", redact_sensitive_text("Cookie: relay_session=abc123; Path=/"))

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            target = d / "sub.txt"
            self.assertTrue(write_secure_file_if_changed(target, "hello\n"))
            mtime1 = target.stat().st_mtime_ns
            time.sleep(0.02)
            self.assertFalse(write_secure_file_if_changed(target, "hello\n"))
            self.assertEqual(target.stat().st_mtime_ns, mtime1)
            self.assertTrue(write_secure_file_if_changed(target, "world\n"))

            # Cert info cache calls openssl only once for unchanged cert
            certs_dir = d / "certs"
            certs_dir.mkdir()
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(certs_dir / "privkey.pem"),
                    "-out",
                    str(certs_dir / "fullchain.pem"),
                    "-days",
                    "30",
                    "-subj",
                    "/CN=cache.example.com",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            with mock.patch("app.acme_manager.subprocess.run", wraps=subprocess.run) as m_run:
                info1 = parse_cert_info(d)
                info2 = parse_cert_info(d)
            self.assertTrue(info1["installed"])
            self.assertEqual(info1["subject"], info2["subject"])
            self.assertEqual(m_run.call_count, 1)

            # LogTee persistent handle writes, redacts, and rotates above LOG_MAX_BYTES
            log_path = d / "relay.log"
            tee = LogTee(log_path)
            try:
                tee.write("GET /sub/live_secret_token -> 200")
                big = "x" * 1024
                for _ in range((LOG_MAX_BYTES // 1024) + 10):
                    tee.write(big)
            finally:
                tee.close()
            self.assertTrue(log_path.is_file())
            self.assertLessEqual(log_path.stat().st_size, LOG_MAX_BYTES + 2048)

            # sub_server ETag / 304 and WAL usage cache invalidation
            import http.client
            import threading

            import app.sub_server as sub_srv_mod
            from app.quota_store import add_sub_usage_bytes

            pub_path = d / "public_inbound.json"
            pub_path.write_text(
                json.dumps({"sub_port": 20880, "sub_token": "tok_etag_test_1234", "subscriptions": []}),
                encoding="utf-8",
            )
            (d / "sub.txt").write_text("YWJj\n", encoding="utf-8")
            add_sub_usage_bytes(d, "default", 10, 20)
            reloader = sub_srv_mod.SubRegistryReloader(pub_path, d, check_interval=0.0)
            cert_reloader = sub_srv_mod.CertReloader(certs_dir / "missing.pem", certs_dir / "missing.key")
            srv = sub_srv_mod.ReusableThreadingHTTPServer(
                ("127.0.0.1", 0),
                sub_srv_mod.make_handler("", d / "sub.txt", registry_reloader=reloader),
                cert_reloader,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/sub/tok_etag_test_1234")
                r1 = c.getresponse()
                r1.read()
                self.assertEqual(r1.status, 200)
                etag1 = r1.getheader("ETag")
                self.assertTrue(etag1)
                self.assertIn("upload=10; download=20;", r1.getheader("Subscription-Userinfo", ""))
                c.close()

                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/sub/tok_etag_test_1234", headers={"If-None-Match": etag1})
                r2 = c.getresponse()
                self.assertEqual(r2.status, 304)
                self.assertEqual(r2.read(), b"")
                c.close()

                add_sub_usage_bytes(d, "default", 50, 100)
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/sub/tok_etag_test_1234", headers={"If-None-Match": etag1})
                r3 = c.getresponse()
                r3.read()
                self.assertEqual(r3.status, 200)
                self.assertIn("upload=60; download=120;", r3.getheader("Subscription-Userinfo", ""))
                c.close()

                etag3 = r3.getheader("ETag")
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/sub/tok_etag_test_1234", headers={"If-None-Match": f"W/{etag3}"})
                r4 = c.getresponse()
                self.assertEqual(r4.status, 304)
                self.assertIsNone(r4.getheader("Content-Length"))
                self.assertEqual(r4.read(), b"")
                c.close()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_round1_review_regressions_localhost_bom_zero_db_and_clash_pool(self) -> None:
        import http.server
        import os
        import stat
        import threading

        from app import clash_client
        from app.dns_providers import _validate_namecheap_sourceip
        from app.fetcher import _validate_remote_url_target
        from app.notifier import validate_webhook_url
        from app.parsers.clash_yaml import parse_clash_yaml
        from app.quota_store import METRICS_DB_FILENAME, TrafficCollector, get_all_sub_usage
        from app.settings import validate_settings_dict

        base = {
            "domain": "relay.example.com",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "auto",
            "regions": [
                {"tag": "us", "lan_port": 20811, "remark": "US", "sub_url": "https://example.com/sub"},
            ],
        }
        # *.localhost and masquerade userinfo rejected everywhere
        for bad_masq in ("https://foo.localhost", "https://user:pass@example.com"):
            with self.assertRaises(ValueError, msg=bad_masq):
                validate_settings_dict({**base, "public_hy2_masquerade": bad_masq})
        with self.assertRaises(ValueError):
            validate_settings_dict(
                {**base, "exit_nodes": [{"id": "e1", "type": "socks", "server": "foo.localhost", "server_port": 1080}]}
            )
        with self.assertRaises(ValueError):
            validate_webhook_url("https://foo.localhost/hook", allow_private=False)
        with self.assertRaises(ValueError):
            _validate_namecheap_sourceip("https://foo.localhost/ip")
        with self.assertRaises(ValueError):
            _validate_remote_url_target("http://foo.localhost:20890/api/me", allow_proxy=False)

        # UTF-8 BOM + quoted "rules": key handled cleanly by fast slicer
        bom_yaml = (
            "\ufeffmixed-port: 7890\n"
            "proxies:\n"
            "  - name: BOM-US\n"
            "    type: anytls\n"
            "    server: 198.51.100.55\n"
            "    port: 443\n"
            "    password: pw\n"
            "    sni: a.example.com\n"
            '"rules":\n'
            "  - MATCH,DIRECT\n"
        )
        nodes = parse_clash_yaml(bom_yaml)
        self.assertEqual([n.remark for n in nodes], ["BOM-US"])

        # 0-byte metrics.db does not throw; WAL/SHM chmod 0600 after writes
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            db_path = d / METRICS_DB_FILENAME
            db_path.write_bytes(b"")
            self.assertEqual(get_all_sub_usage(d), {})
            col = TrafficCollector()
            col.record_connections_snapshot(
                d,
                {
                    "uploadTotal": 100,
                    "downloadTotal": 200,
                    "connections": [{"id": "c1", "upload": 10, "download": 20, "metadata": {"user": "sub_12345678:us"}}],
                },
                now_ts=1700000000.0,
            )
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(db_path).st_mode), 0o600)
            for suffix in ("-wal", "-shm"):
                p = d / f"{METRICS_DB_FILENAME}{suffix}"
                if p.is_file() and os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)

        # clash_client bounded pool reuses socket across calls and closes cleanly
        class _KeepAliveHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def do_GET(self):
                body = b'{"uploadTotal":1,"downloadTotal":2,"connections":[]}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, fmt, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _KeepAliveHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            r1 = clash_client.get_connections(port, "sec")
            r2 = clash_client.get_connections(port, "sec")
            self.assertEqual(r1["uploadTotal"], 1)
            self.assertEqual(r2["downloadTotal"], 2)
            with clash_client._POOL_LOCK:
                self.assertEqual(len(clash_client._IDLE_CONNS.get(port, [])), 1)
            clash_client._close_all_conns()
            with clash_client._POOL_LOCK:
                self.assertEqual(len(clash_client._IDLE_CONNS), 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_perf_pool_sub_gzip_settings_cache_and_singbox_tuning(self) -> None:
        import concurrent.futures
        import gzip
        import http.client
        import os
        import subprocess
        import threading

        import app.sub_server as sub_srv_mod
        from app.builder import build_config
        from app.http_utils import PooledHTTPServer
        from app.parsers.models import ParsedNode
        from app.settings import default_settings_template

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            # 1. load_settings cache isolation + env invalidation
            sp = d / "settings.json"
            tpl = default_settings_template()
            tpl["regions"][0]["sub_url"] = "https://example.com/sub"
            sp.write_text(json.dumps(tpl, indent=2), encoding="utf-8")
            s1 = load_settings(sp)
            s1["domain"] = "mutated.local"
            s2 = load_settings(sp)
            self.assertEqual(s2["domain"], tpl["domain"])

            old_admin_port = os.environ.get("ADMIN_PORT")
            os.environ["ADMIN_PORT"] = "20811"
            try:
                with self.assertRaises(ValueError):
                    load_settings(sp)
            finally:
                if old_admin_port is None:
                    os.environ.pop("ADMIN_PORT", None)
                else:
                    os.environ["ADMIN_PORT"] = old_admin_port

            # 2. sub_server PooledHTTPServer + HTTP/1.1 keep-alive + gzip + variant ETag
            pub_path = d / "public_inbound.json"
            pub_path.write_text(
                json.dumps(
                    {
                        "sub_port": 20880,
                        "sub_token": "tok_gz_perf_123456",
                        "subscriptions": [],
                    }
                ),
                encoding="utf-8",
            )
            big_payload = ("vless://11111111-1111-1111-1111-111111111111@example.net:443#Node\n" * 20)
            (d / "sub.txt").write_text(big_payload, encoding="utf-8")
            reloader = sub_srv_mod.SubRegistryReloader(pub_path, d, check_interval=0.0)
            cert_reloader = sub_srv_mod.CertReloader(d / "missing.pem", d / "missing.key")
            srv = sub_srv_mod.ReusableThreadingHTTPServer(
                ("127.0.0.1", 0),
                sub_srv_mod.make_handler("", d / "sub.txt", registry_reloader=reloader),
                cert_reloader,
            )
            self.assertIsInstance(srv, PooledHTTPServer)
            self.assertGreaterEqual(srv.request_queue_size, 64)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # Keep-alive reuse across plain & gzip variants
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/sub/tok_gz_perf_123456", headers={"Accept-Encoding": "identity"})
                r_raw = c.getresponse()
                raw_body = r_raw.read()
                self.assertEqual(r_raw.status, 200)
                self.assertIsNone(r_raw.getheader("Content-Encoding"))
                self.assertIn("Accept-Encoding", r_raw.getheader("Vary", ""))
                etag_raw = r_raw.getheader("ETag")

                c.request("GET", "/sub/tok_gz_perf_123456", headers={"Accept-Encoding": "gzip"})
                r_gz = c.getresponse()
                gz_body = r_gz.read()
                self.assertEqual(r_gz.status, 200)
                self.assertEqual(r_gz.getheader("Content-Encoding"), "gzip")
                self.assertEqual(gzip.decompress(gz_body), raw_body)
                etag_gz = r_gz.getheader("ETag")
                self.assertNotEqual(etag_raw, etag_gz)

                c.request(
                    "GET",
                    "/sub/tok_gz_perf_123456",
                    headers={"Accept-Encoding": "gzip", "If-None-Match": etag_gz},
                )
                r_304 = c.getresponse()
                self.assertEqual(r_304.status, 304)
                self.assertEqual(r_304.read(), b"")
                c.close()

                # Concurrent burst across pooled workers
                def _hit(_i: int) -> int:
                    hc = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    try:
                        hc.request("GET", "/sub/tok_gz_perf_123456", headers={"Accept-Encoding": "gzip"})
                        rr = hc.getresponse()
                        rr.read()
                        return rr.status
                    finally:
                        hc.close()

                with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                    statuses = list(pool.map(_hit, range(48)))
                self.assertTrue(all(st == 200 for st in statuses), statuses)
            finally:
                srv.shutdown()
                srv.server_close()

            # 3. build_config sing-box 1.14.9 data-plane tuning (0 errors, 0 warnings)
            pub_cfg = {
                "domain": "relay.example.com",
                "vless_port": 20820,
                "sub_port": 20880,
                "sub_token": "tok_test_1234",
                "sni": "www.apple.com",
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                "short_id": "deadbeef",
                "users": {"auto": "11111111-1111-1111-1111-111111111111", "us": "22222222-2222-2222-2222-222222222222"},
                "hy2_users": {},
                "subscriptions": [],
            }
            node = ParsedNode(
                protocol="vless",
                remark="US-1",
                outbound={
                    "type": "vless",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "33333333-3333-3333-3333-333333333333",
                },
            )
            cfg = build_config(
                [{"username": "relay", "password": "pw"}],
                {"us": node},
                pub_cfg,
                s2["regions"],
                s2,
                ["auto", "us"],
                cache_file_path=d / "cache" / "sing-box-cache.db",
            )
            self.assertEqual(cfg["dns"]["cache_capacity"], 8192)
            self.assertEqual(cfg["route"]["rules"][0], {"action": "sniff", "timeout": "300ms"})
            self.assertTrue(all(ib.get("reuse_addr") is True for ib in cfg["inbounds"]))
            auto_ob = next(o for o in cfg["outbounds"] if o.get("tag") == "auto")
            self.assertEqual(auto_ob.get("idle_timeout"), "30m")
            self.assertTrue(cfg["experimental"]["cache_file"]["enabled"])

            sb_bin = Path("/usr/local/bin/sing-box")
            if sb_bin.is_file():
                cfg_file = d / "tuned.json"
                cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
                pr = subprocess.run([str(sb_bin), "check", "-c", str(cfg_file)], capture_output=True, text=True, check=False)
                self.assertEqual(pr.returncode, 0, msg=pr.stdout + pr.stderr)
                self.assertNotIn("WARN", pr.stdout + pr.stderr)

    def test_security_audit_parsers_ssrf_redaction_crlf_and_perms(self) -> None:
        import os
        import stat

        from app.cli import _http_status
        from app.fetcher import SENSITIVE_DATA_FILES
        from app.notifier import validate_webhook_url
        from app.parsers.clash_yaml import parse_clash_yaml
        from app.parsers.models import sanitize_ss_plugin_opts
        from app.parsers.singbox_json import parse_singbox_json
        from app.parsers.uri import parse_uri_line
        from app.settings import redact_sensitive_text, validate_proxy_url
        from app.version import GITHUB_RELEASES_URL, _sanitize_release_url

        # 1. Upstream parsers reject loopback / metadata / unsafe plugin_opts
        for bad_host in ("127.0.0.1", "[::1]", "localhost", "foo.localhost", "169.254.169.254", "metadata.google.internal"):
            with self.assertRaises(ValueError, msg=bad_host):
                parse_uri_line(f"vless://11111111-1111-1111-1111-111111111111@{bad_host}:443#bad")
        with self.assertRaises(ValueError):
            sanitize_ss_plugin_opts("obfs=http;cmd=`id`")

        sb_out = parse_singbox_json(
            {
                "outbounds": [
                    {"type": "vless", "tag": "bad-meta", "server": "169.254.169.254", "server_port": 80, "uuid": "u"},
                    {"type": "vless", "tag": "bad-bool", "server": "198.51.100.10", "server_port": True, "uuid": "u"},
                    {"type": "vless", "tag": "ok", "server": "198.51.100.10", "server_port": 443, "uuid": "u"},
                ]
            }
        )
        self.assertEqual([n.remark for n in sb_out], ["ok"])

        yaml_out = parse_clash_yaml(
            "proxies:\n"
            "  - { name: bad-lb, type: anytls, server: 127.0.0.1, port: 443, password: pw }\n"
            "  - { name: ok-jp, type: anytls, server: 198.51.100.20, port: 443, password: pw }\n"
        )
        self.assertEqual([n.remark for n in yaml_out], ["ok-jp"])

        # 2. validate_proxy_url blocks metadata/link-local/unspecified/admin-port, allows local proxy port
        self.assertEqual(validate_proxy_url("socks5h://127.0.0.1:10808"), "socks5h://127.0.0.1:10808")
        for bad_proxy in (
            "http://169.254.169.254:80",
            "http://metadata.google.internal:80",
            "http://0.0.0.0:10808",
            "http://127.0.0.1:20890",
        ):
            with self.assertRaises(ValueError, msg=bad_proxy):
                validate_proxy_url(bad_proxy)

        # 3. validate_webhook_url blocks metadata & userinfo even with allow_private=True
        for bad_wh in (
            "http://169.254.169.254/latest/meta-data",
            "http://metadata.google.internal/hook",
            "http://user:pass@192.168.1.5/hook",
            "http://127.0.0.1:20890/api/me",
        ):
            with self.assertRaises(ValueError, msg=bad_wh):
                validate_webhook_url(bad_wh, allow_private=True)

        # 4. Telegram bot token redaction
        tg = "https://api.telegram.org/bot123456789:ABCDEFghijklmnopQRSTuvwxyz1234/sendMessage"
        self.assertNotIn("ABCDEFghijklmnop", redact_sensitive_text(tg))
        self.assertIn("/bot<redacted>/sendMessage", redact_sensitive_text(tg))

        # 5. cli._http_status rejects CRLF injection URLs
        self.assertEqual(_http_status("http://127.0.0.1:20890/api/me\r\nX-Injected: 1"), 0)

        # 6. version._sanitize_release_url pins to official repo
        self.assertEqual(_sanitize_release_url("https://github.com/evil/other/releases/tag/v9"), GITHUB_RELEASES_URL)
        self.assertTrue(
            _sanitize_release_url("https://github.com/Alioth1017/relay-box/releases/tag/v0.8.0").endswith("v0.8.0")
        )

        # 7. sing-box-cache.db listed as sensitive & sync_once enforces cache dir 0700
        self.assertIn("sing-box-cache.db", SENSITIVE_DATA_FILES)
        sb_bin = Path("/usr/local/bin/sing-box")
        if sb_bin.is_file():
            with tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                up = d / "up.txt"
                up.write_text("anytls://pw@198.51.100.30:443?sni=a.example.com#US-1\n", encoding="utf-8")
                s = {
                    "domain": "relay.example.com",
                    "sni": "www.apple.com",
                    "public_vless_port": 20820,
                    "sub_port": 20880,
                    "lan_auto_port": 20810,
                    "lan_auto_remark": "relay-auto",
                    "regions": [
                        {"tag": "us", "lan_port": 20811, "remark": "US", "sub_url": up.as_uri(), "protocols": ["anytls"]}
                    ],
                }
                (d / "settings.json").write_text(json.dumps(s), encoding="utf-8")
                sync_once(d, sb_bin)
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.stat(d / "cache").st_mode), 0o700)


if __name__ == "__main__":
    unittest.main()
