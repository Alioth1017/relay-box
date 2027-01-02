"""Built-in SagerNet binary `.srs` rule-set presets and custom HTTPS rule-set validation."""

from __future__ import annotations

import ipaddress
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog"}
_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("fd00:ec2::254"),
}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

ALLOWED_RULE_SET_FORMATS = ("binary", "source")
ALLOWED_UPDATE_INTERVALS = ("6h", "12h", "24h", "72h", "168h")
ALLOWED_RULE_SET_SOURCES = ("sagernet", "metacubex")

BUILTIN_RULE_SETS: tuple[dict[str, Any], ...] = (
    {
        "id": "geosite-openai",
        "name_en": "OpenAI",
        "name_zh": "OpenAI",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs",
        "format": "binary",
        "default_detour": "auto",
    },
    {
        "id": "geosite-anthropic",
        "name_en": "Anthropic / Claude",
        "name_zh": "Anthropic / Claude",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-anthropic.srs",
        "format": "binary",
        "default_detour": "auto",
    },
    {
        "id": "geosite-google-gemini",
        "name_en": "Google Gemini",
        "name_zh": "Google Gemini",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-google-gemini.srs",
        "format": "binary",
        "default_detour": "auto",
    },
    {
        "id": "geosite-netflix",
        "name_en": "Netflix",
        "name_zh": "Netflix",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-netflix.srs",
        "format": "binary",
        "default_detour": "auto",
    },
    {
        "id": "geosite-disney",
        "name_en": "Disney+",
        "name_zh": "Disney+",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-disney.srs",
        "format": "binary",
        "default_detour": "auto",
    },
    {
        "id": "geosite-youtube",
        "name_en": "YouTube",
        "name_zh": "YouTube",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-youtube.srs",
        "format": "binary",
        "default_detour": "auto",
    },
    {
        "id": "geosite-category-ads-all",
        "name_en": "Ads / Trackers",
        "name_zh": "广告拦截",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
        "format": "binary",
        "default_detour": "auto",
    },
    {
        "id": "geosite-geolocation-not-cn",
        "name_en": "Non-CN Domains (!CN)",
        "name_zh": "海外域名（!CN）",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
        "format": "binary",
        "default_detour": "auto",
    },
    {
        "id": "geosite-cn",
        "name_en": "China Domains (CN)",
        "name_zh": "国内域名（CN）",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
        "format": "binary",
        "default_detour": "direct",
    },
    {
        "id": "geoip-cn",
        "name_en": "China IPs (CN)",
        "name_zh": "国内 IP（CN）",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
        "format": "binary",
        "default_detour": "direct",
    },
)

BUILTIN_RULE_SETS_MAP: dict[str, dict[str, Any]] = {
    item["id"]: item for item in BUILTIN_RULE_SETS
}


def _is_forbidden_remote_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    norm_ip = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
    if norm_ip in _METADATA_IPS:
        return True
    if isinstance(norm_ip, ipaddress.IPv4Address) and norm_ip in _CGNAT_NET:
        return True
    return bool(
        norm_ip.is_private
        or norm_ip.is_loopback
        or norm_ip.is_link_local
        or norm_ip.is_unspecified
        or norm_ip.is_reserved
        or norm_ip.is_multicast
    )


def validate_custom_ruleset_url(url: str, label: str = "rule_sets.url") -> str:
    """Validate a remote HTTPS `.srs` / `.json` rule-set URL with SSRF protections."""
    raw = str(url or "").strip()
    if not raw:
        raise ValueError(f"{label} is required")
    if len(raw) > 512:
        raise ValueError(f"{label} exceeds 512 characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError(f"{label} must not contain whitespace or control characters")

    parsed = urlsplit(raw)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"{label} must use https://")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{label} must not embed credentials")
    if not parsed.hostname:
        raise ValueError(f"{label} must include a valid hostname")

    path_lower = parsed.path.lower()
    if not path_lower.endswith((".srs", ".json")):
        raise ValueError(f"{label} path must end with .srs or .json")

    host_lower = parsed.hostname.lower().rstrip(".")
    if host_lower == "localhost" or host_lower.endswith(".localhost") or host_lower in _METADATA_HOSTS:
        raise ValueError(f"{label} must not target localhost or metadata hosts")

    try:
        ip_obj = ipaddress.ip_address(host_lower)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if _is_forbidden_remote_ip(ip_obj):
            raise ValueError(f"{label} must not target private, loopback, link-local, metadata, or CGNAT IPs")
        return raw

    try:
        infos = socket.getaddrinfo(host_lower, parsed.port or 443, type=socket.SOCK_STREAM)
    except OSError:
        infos = []
    for info in infos:
        addr = str(info[4][0])
        try:
            resolved_ip = ipaddress.ip_address(addr.split("%", 1)[0])
        except ValueError:
            continue
        if _is_forbidden_remote_ip(resolved_ip):
            raise ValueError(f"{label} host resolves to a forbidden IP address")
    return raw


_CORE_SRS_KNOWN_URLS: dict[str, tuple[str, ...]] = {
    "geosite-cn.srs": (
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs",
    ),
    "geoip-cn.srs": (
        "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs",
    ),
    "geosite-category-ads-all.srs": (
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-ads-all.srs",
    ),
    "geosite-geolocation-not-cn.srs": (
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/geolocation-!cn.srs",
    ),
}
_KNOWN_URL_TO_BUILTIN_ID: dict[str, str] = {
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs": "geosite-cn",
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs": "geosite-cn",
    "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs": "geoip-cn",
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs": "geoip-cn",
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs": "geosite-category-ads-all",
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-ads-all.srs": "geosite-category-ads-all",
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs": "geosite-geolocation-not-cn",
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/geolocation-!cn.srs": "geosite-geolocation-not-cn",
}


def resolve_builtin_ruleset_url(rs_id: str, source: str = "sagernet") -> str:
    """Resolve a built-in rule-set URL for the chosen upstream source."""
    clean_id = str(rs_id or "").strip().lower()
    src = str(source or "sagernet").strip().lower()
    if clean_id == "geosite-geolocation-not-cn":
        if src == "metacubex":
            return "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/geolocation-!cn.srs"
        return "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs"
    if src != "metacubex":
        if clean_id in BUILTIN_RULE_SETS_MAP:
            return str(BUILTIN_RULE_SETS_MAP[clean_id]["url"])
        if clean_id.startswith("geosite-"):
            return f"https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{clean_id}.srs"
        if clean_id.startswith("geoip-"):
            return f"https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{clean_id}.srs"
        raise ValueError(f"Unknown built-in rule-set id: {rs_id!r}")

    # MetaCubeX does not publish geosite/ir.srs — fall back to SagerNet.
    if clean_id == "geosite-ir":
        return "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-ir.srs"
    if clean_id.startswith("geosite-"):
        name = clean_id[len("geosite-") :]
        return f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/{name}.srs"
    if clean_id.startswith("geoip-"):
        cc = clean_id[len("geoip-") :]
        return f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/{cc}.srs"
    if clean_id in BUILTIN_RULE_SETS_MAP:
        return str(BUILTIN_RULE_SETS_MAP[clean_id]["url"])
    raise ValueError(f"Unknown built-in rule-set id: {rs_id!r}")


def canonical_core_srs_filename(tag: str, url: str) -> str | None:
    """Return bundled core `.srs` filename for known built-in tags/URLs, else None."""
    clean_url = str(url or "").strip()
    clean_tag = str(tag or "").strip().lower()
    for filename, known_urls in _CORE_SRS_KNOWN_URLS.items():
        if clean_url in known_urls:
            return filename
    if not clean_url:
        if clean_tag in {"geosite-cn", "cn-geosite"}:
            return "geosite-cn.srs"
        if clean_tag in {"geoip-cn", "cn-geoip"}:
            return "geoip-cn.srs"
        if clean_tag == "geosite-category-ads-all":
            return "geosite-category-ads-all.srs"
        if clean_tag in {"geosite-geolocation-not-cn", "non-cn-geosite"}:
            return "geosite-geolocation-not-cn.srs"
    return None


def rewrite_known_ruleset_url_for_source(url: str, source: str) -> str:
    """Rewrite official SagerNet/MetaCubeX core rule-set URLs to match `source`."""
    clean_url = str(url or "").strip()
    builtin_id = _KNOWN_URL_TO_BUILTIN_ID.get(clean_url)
    if builtin_id is not None:
        return resolve_builtin_ruleset_url(builtin_id, source)
    return clean_url


def is_geoip_ruleset(tag: str, url_or_path: str = "") -> bool:
    """Return True when a rule-set matches IP addresses rather than domains."""
    clean_tag = str(tag or "").strip().lower()
    if clean_tag.startswith("geoip") or clean_tag.endswith("-geoip"):
        return True
    clean_ref = str(url_or_path or "").strip().lower().replace("\\", "/")
    if "/geoip/" in clean_ref:
        return True
    basename = clean_ref.rsplit("/", 1)[-1]
    return basename.startswith("geoip-")


def build_singbox_rule_sets(
    enabled_rules: list[dict[str, Any]],
    custom_rule_sets: list[dict[str, Any]] | None,
    active_region_tags: set[str],
    *,
    rule_set_source: str = "sagernet",
    local_geo_dir: Path | None = None,
    allow_local_files: bool = False,
) -> list[dict[str, Any]]:
    """Build deduplicated sing-box `route.rule_set` entries referenced by enabled `route_rules`."""
    from app.geo_assets import is_valid_srs_file

    custom_map = {
        str(rs["id"]): rs
        for rs in (custom_rule_sets or [])
        if isinstance(rs, dict) and rs.get("id")
    }
    referenced: list[str] = []
    seen: set[str] = set()
    for rule in enabled_rules:
        if not isinstance(rule, dict) or not rule.get("enabled", True):
            continue
        for rs_id in rule.get("rule_sets") or []:
            clean_id = str(rs_id or "").strip().lower()
            if not clean_id or clean_id in seen:
                continue
            if clean_id in BUILTIN_RULE_SETS_MAP or clean_id in custom_map:
                seen.add(clean_id)
                referenced.append(clean_id)

    result: list[dict[str, Any]] = []
    for rs_id in referenced:
        if rs_id in BUILTIN_RULE_SETS_MAP:
            spec = BUILTIN_RULE_SETS_MAP[rs_id]
            rs_tag = str(spec["id"])
            rs_format = str(spec["format"])
            rs_url = resolve_builtin_ruleset_url(rs_id, rule_set_source)
            rs_detour = str(spec["default_detour"])
            rs_interval = "24h"
        else:
            spec = custom_map[rs_id]
            rs_tag = str(spec["id"])
            rs_format = str(spec.get("format") or "binary")
            rs_url = rewrite_known_ruleset_url_for_source(str(spec["url"]), rule_set_source)
            rs_detour = str(spec.get("download_detour") or "auto").strip().lower()
            if rs_detour not in {"auto", "direct"} and rs_detour not in active_region_tags:
                rs_detour = "auto"
            rs_interval = str(spec.get("update_interval") or "24h")

        if allow_local_files and local_geo_dir is not None and rs_format == "binary":
            canonical_name = canonical_core_srs_filename(rs_tag, rs_url)
            if canonical_name is not None:
                local_path = local_geo_dir / canonical_name
                if is_valid_srs_file(local_path):
                    result.append(
                        {
                            "type": "local",
                            "tag": rs_tag,
                            "format": "binary",
                            "path": str(local_path),
                        }
                    )
                    continue

        result.append(
            {
                "type": "remote",
                "tag": rs_tag,
                "format": rs_format,
                "url": rs_url,
                "download_detour": rs_detour,
                "update_interval": rs_interval,
            }
        )
    return result
