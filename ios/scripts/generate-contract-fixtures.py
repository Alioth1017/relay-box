#!/usr/bin/env python3
"""Generate deterministic cross-language subscription contract fixtures from app.sub_exporter.

Produces JSON/YAML/Base64 outputs covering VLESS+Reality, Hysteria2+mport (without
server_port in sing-box JSON), VLESS+WS, AnyTLS, TUIC v5, and sub_custom_rules so
RelayBoxAppTests can verify parsing, recompilation, and real LibboxCheckConfig validation.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.parsers.models import ParsedNode  # noqa: E402
from app.sub_exporter import (  # noqa: E402
    build_clash_yaml_from_nodes,
    build_singbox_json_from_nodes,
    build_uri_from_node,
)

FIXTURE_PATH = REPO_ROOT / "ios" / "RelayBoxAppTests" / "Fixtures" / "generated_contract_bundle.json"


def build_sample_nodes() -> list[ParsedNode]:
    return [
        ParsedNode(
            protocol="vless",
            remark="Contract-VLESS-Reality",
            outbound={
                "type": "vless",
                "server": "reality.example.test",
                "server_port": 20820,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": "www.apple.com",
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {
                        "enabled": True,
                        "public_key": "0123456789abcdef0123456789abcdef0123456789a",
                        "short_id": "aabbccdd",
                    },
                },
            },
        ),
        ParsedNode(
            protocol="hysteria2",
            remark="Contract-Hy2-Hop",
            outbound={
                "type": "hysteria2",
                "server": "hy2.example.test",
                "server_port": 20821,
                "server_ports": ["30000:30050"],
                "hop_interval": "30s",
                "password": "contract-hy2-password",
                "up_mbps": 100,
                "down_mbps": 200,
                "tls": {"enabled": True, "server_name": "hy2.example.test", "alpn": ["h3"]},
            },
        ),
        ParsedNode(
            protocol="vless",
            remark="Contract-VLESS-WS",
            outbound={
                "type": "vless",
                "server": "ws.example.test",
                "server_port": 20822,
                "uuid": "22222222-2222-4222-8222-222222222222",
                "transport": {"type": "ws", "path": "/relay-ws", "headers": {"Host": "ws.example.test"}},
                "tls": {"enabled": True, "server_name": "ws.example.test"},
            },
        ),
        ParsedNode(
            protocol="anytls",
            remark="Contract-AnyTLS",
            outbound={
                "type": "anytls",
                "server": "anytls.example.test",
                "server_port": 20823,
                "password": "contract:anytls:password",
                "tls": {"enabled": True, "server_name": "anytls.example.test", "alpn": ["h2", "http/1.1"]},
            },
        ),
        ParsedNode(
            protocol="tuic",
            remark="Contract-TUIC",
            outbound={
                "type": "tuic",
                "server": "tuic.example.test",
                "server_port": 20824,
                "uuid": "33333333-3333-4333-8333-333333333333",
                "password": "contract-tuic-password",
                "congestion_control": "bbr",
                "tls": {"enabled": True, "server_name": "tuic.example.test", "alpn": ["h3"]},
            },
        ),
    ]


def build_sample_custom_rules() -> list[dict[str, str]]:
    return [
        {"type": "domain", "value": "exact.example.test", "policy": "proxy"},
        {"type": "domain_suffix", "value": "cn.example.test", "policy": "direct"},
        {"type": "domain_keyword", "value": "blockedkw", "policy": "reject"},
        {"type": "ip_cidr", "value": "198.51.100.0/24", "policy": "direct"},
    ]


def main() -> int:
    nodes = build_sample_nodes()
    custom_rules = build_sample_custom_rules()
    singbox_json = build_singbox_json_from_nodes(nodes, rule_template="cn_direct", custom_rules=custom_rules)
    clash_yaml = build_clash_yaml_from_nodes(nodes, rule_template="cn_direct", custom_rules=custom_rules)
    uris = [u for u in (build_uri_from_node(n) for n in nodes) if u]
    v2rayn_b64 = base64.b64encode("\n".join(uris).encode("utf-8")).decode("ascii")

    bundle = {
        "singbox_json": singbox_json,
        "clash_yaml": clash_yaml,
        "v2rayn_b64": v2rayn_b64,
    }
    FIXTURE_PATH.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE_PATH.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Generated contract fixture: {FIXTURE_PATH} ({len(nodes)} nodes, {len(custom_rules)} custom rules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
