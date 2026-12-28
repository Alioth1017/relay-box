"""Multi-provider DNS-01 credential registry and secure storage for acme.sh."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.builder import write_secure_file
from app.platform_compat import secure_chmod_path

DNS_CREDS_FILENAME = "dns_creds.json"
LEGACY_ALIDNS_FILENAME = "alidns.env"
DEFAULT_DNS_PROVIDER = "alidns"
MAX_CRED_LEN = 512

_PLACEHOLDER_PREFIXES = ("PASTE_YOUR_", "YOUR_", "REPLACE_")
_SAFE_FIELD_RE = re.compile(r"^[^\r\n\x00]+$")
_SIMPLE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:/+=@~-]+$")
_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog"}
_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("fd00:ec2::254"),
}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


@dataclass(frozen=True)
class DnsFieldSpec:
    env_key: str
    label_zh: str
    label_en: str
    required: bool = True
    secret: bool = False
    default: str = ""
    placeholder_zh: str = ""
    placeholder_en: str = ""


@dataclass(frozen=True)
class DnsProviderSpec:
    id: str
    acme_plugin: str
    name_zh: str
    name_en: str
    hint_zh: str
    hint_en: str
    fields: tuple[DnsFieldSpec, ...]


# Strictly whitelisted acme.sh DNS-01 plugins (verified present in container image).
DNS_PROVIDERS: dict[str, DnsProviderSpec] = {
    "alidns": DnsProviderSpec(
        id="alidns",
        acme_plugin="dns_ali",
        name_zh="阿里云 DNS（AliDNS）",
        name_en="Alibaba Cloud DNS (AliDNS)",
        hint_zh="建议创建仅授予 AliyunDNSFullAccess 权限的 RAM 子账号 AccessKey。",
        hint_en="Use a dedicated RAM AccessKey scoped to AliyunDNSFullAccess.",
        fields=(
            DnsFieldSpec("Ali_Key", "Ali_Key", "Ali_Key", required=True, secret=False),
            DnsFieldSpec("Ali_Secret", "Ali_Secret", "Ali_Secret", required=True, secret=True),
        ),
    ),
    "cloudflare": DnsProviderSpec(
        id="cloudflare",
        acme_plugin="dns_cf",
        name_zh="Cloudflare DNS",
        name_en="Cloudflare DNS",
        hint_zh="推荐使用仅含 Zone:DNS:Edit 权限的 API Token（无需全局 Key）。",
        hint_en="Use a scoped API Token with Zone:DNS:Edit permission.",
        fields=(
            DnsFieldSpec("CF_Token", "API Token (CF_Token)", "API Token (CF_Token)", required=True, secret=True),
            DnsFieldSpec("CF_Zone_ID", "Zone ID（可选）", "Zone ID (optional)", required=False, secret=False),
            DnsFieldSpec("CF_Account_ID", "Account ID（可选）", "Account ID (optional)", required=False, secret=False),
        ),
    ),
    "tencent": DnsProviderSpec(
        id="tencent",
        acme_plugin="dns_tencent",
        name_zh="腾讯云 DNS（DNSPod 国际/国内统一 API）",
        name_en="Tencent Cloud DNS (TC3 API)",
        hint_zh="在腾讯云 CAM 创建仅含 QcloudDNSPodFullAccess 的 API 密钥。",
        hint_en="Create a Tencent Cloud CAM key with QcloudDNSPodFullAccess.",
        fields=(
            DnsFieldSpec("Tencent_SecretId", "Tencent_SecretId", "Tencent_SecretId", required=True, secret=False),
            DnsFieldSpec("Tencent_SecretKey", "Tencent_SecretKey", "Tencent_SecretKey", required=True, secret=True),
        ),
    ),
    "dnspod": DnsProviderSpec(
        id="dnspod",
        acme_plugin="dns_dp",
        name_zh="DNSPod（传统 Token）",
        name_en="DNSPod (Legacy Token)",
        hint_zh="在 DNSPod 控制台创建 API Token，填入 ID 与 Token Key。",
        hint_en="Create an API Token in DNSPod console (ID and Token Key).",
        fields=(
            DnsFieldSpec("DP_Id", "DP_Id", "DP_Id", required=True, secret=False),
            DnsFieldSpec("DP_Key", "DP_Key", "DP_Key", required=True, secret=True),
        ),
    ),
    "aws": DnsProviderSpec(
        id="aws",
        acme_plugin="dns_aws",
        name_zh="AWS Route53",
        name_en="AWS Route53",
        hint_zh="建议创建仅授予 route53:ChangeResourceRecordSets 与 ListHostedZones 的 IAM 用户。",
        hint_en="Use an IAM key scoped to Route53 DNS record changes.",
        fields=(
            DnsFieldSpec("AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID", required=True, secret=False),
            DnsFieldSpec("AWS_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY", required=True, secret=True),
        ),
    ),
    "huaweicloud": DnsProviderSpec(
        id="huaweicloud",
        acme_plugin="dns_huaweicloud",
        name_zh="华为云 DNS",
        name_en="Huawei Cloud DNS",
        hint_zh="填写华为云 IAM 子账号用户名、密码与主账号 DomainName。",
        hint_en="Provide Huawei Cloud IAM username, password, and account DomainName.",
        fields=(
            DnsFieldSpec("HUAWEICLOUD_Username", "IAM Username", "IAM Username", required=True, secret=False),
            DnsFieldSpec("HUAWEICLOUD_Password", "IAM Password", "IAM Password", required=True, secret=True),
            DnsFieldSpec("HUAWEICLOUD_DomainName", "Account DomainName", "Account DomainName", required=True, secret=False),
        ),
    ),
    "godaddy": DnsProviderSpec(
        id="godaddy",
        acme_plugin="dns_gd",
        name_zh="GoDaddy DNS",
        name_en="GoDaddy DNS",
        hint_zh="在 GoDaddy Developer Portal 创建 Production API Key 与 Secret。",
        hint_en="Create a Production API Key and Secret in GoDaddy Developer Portal.",
        fields=(
            DnsFieldSpec("GD_Key", "GD_Key", "GD_Key", required=True, secret=False),
            DnsFieldSpec("GD_Secret", "GD_Secret", "GD_Secret", required=True, secret=True),
        ),
    ),
    "namecheap": DnsProviderSpec(
        id="namecheap",
        acme_plugin="dns_namecheap",
        name_zh="Namecheap DNS",
        name_en="Namecheap DNS",
        hint_zh="需在 Namecheap 后台开启 API 并把当前公网 IP 加入白名单。",
        hint_en="Enable API access in Namecheap and allowlist your server egress IP.",
        fields=(
            DnsFieldSpec("NAMECHEAP_USERNAME", "Username", "Username", required=True, secret=False),
            DnsFieldSpec("NAMECHEAP_API_KEY", "API Key", "API Key", required=True, secret=True),
            DnsFieldSpec(
                "NAMECHEAP_SOURCEIP",
                "Source IP 或探测 URL（可选）",
                "Source IP or lookup URL (optional)",
                required=False,
                secret=False,
                default="https://ifconfig.co/ip",
                placeholder_zh="默认 https://ifconfig.co/ip",
                placeholder_en="Default https://ifconfig.co/ip",
            ),
        ),
    ),
}

ALL_DNS_SECRET_ENV_KEYS: tuple[str, ...] = tuple(
    field.env_key for spec in DNS_PROVIDERS.values() for field in spec.fields if field.secret
)
ALL_DNS_ENV_KEYS: tuple[str, ...] = tuple(
    field.env_key for spec in DNS_PROVIDERS.values() for field in spec.fields
)


def mask_secret_value(value: str) -> str:
    """Return a masked summary without exposing the full credential."""
    val = str(value or "")
    if not val:
        return ""
    if len(val) <= 6:
        return "*" * len(val)
    return f"{val[:3]}***{val[-3:]}"


def _is_placeholder(value: str) -> bool:
    up = value.strip().upper()
    return any(up.startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES)


def _validate_namecheap_sourceip(value: str) -> str:
    val = value.strip()
    if not val:
        return "https://ifconfig.co/ip"
    if any(ch.isspace() for ch in val) or "\x00" in val:
        raise ValueError("NAMECHEAP_SOURCEIP must not contain whitespace or control characters")
    try:
        ip_obj = ipaddress.ip_address(val)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        if not isinstance(ip_obj, ipaddress.IPv4Address):
            raise ValueError("NAMECHEAP_SOURCEIP IP literal must be IPv4")
        return val
    parsed = urlsplit(val)
    if parsed.username or parsed.password:
        raise ValueError("NAMECHEAP_SOURCEIP lookup URL must not embed userinfo credentials")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if parsed.scheme.lower() != "https" or not host:
        raise ValueError("NAMECHEAP_SOURCEIP must be an IPv4 address or https:// lookup URL")
    if host == "localhost" or host.endswith(".localhost") or host in _METADATA_HOSTS:
        raise ValueError("NAMECHEAP_SOURCEIP lookup URL must not target localhost/metadata hosts")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        norm = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
        if (
            norm in _METADATA_IPS
            or (isinstance(norm, ipaddress.IPv4Address) and norm in _CGNAT_NET)
            or norm.is_private
            or norm.is_loopback
            or norm.is_link_local
            or norm.is_unspecified
            or norm.is_reserved
            or norm.is_multicast
        ):
            raise ValueError(
                "NAMECHEAP_SOURCEIP lookup URL must not target private/loopback/link-local/metadata/CGNAT IP"
            )
    else:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            infos = []
        for info in infos:
            addr_str = str(info[4][0]).split("%", 1)[0]
            try:
                resolved = ipaddress.ip_address(addr_str)
            except ValueError:
                continue
            norm = getattr(resolved, "ipv4_mapped", None) or resolved
            if (
                norm in _METADATA_IPS
                or (isinstance(norm, ipaddress.IPv4Address) and norm in _CGNAT_NET)
                or norm.is_private
                or norm.is_loopback
                or norm.is_link_local
                or norm.is_unspecified
                or norm.is_reserved
                or norm.is_multicast
            ):
                raise ValueError(
                    "NAMECHEAP_SOURCEIP lookup URL host resolves to private/loopback/link-local/metadata/CGNAT IP"
                )
    return val


def _validate_field_value(spec: DnsProviderSpec, field: DnsFieldSpec, raw: str) -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    if len(val) > MAX_CRED_LEN or not _SAFE_FIELD_RE.match(val):
        raise ValueError(f"{field.env_key} contains invalid characters or exceeds {MAX_CRED_LEN} chars")
    if field.env_key == "NAMECHEAP_SOURCEIP":
        return _validate_namecheap_sourceip(val)
    # Passwords (like Huawei Cloud IAM password) may contain punctuation; reject only control chars.
    if field.env_key != "HUAWEICLOUD_Password" and not _SIMPLE_TOKEN_RE.match(val):
        raise ValueError(f"{field.env_key} contains unsupported characters")
    if _is_placeholder(val):
        raise ValueError(f"{field.env_key} must not be a placeholder value")
    return val


def parse_legacy_alidns_env(data_dir: Path) -> dict[str, str]:
    """Read legacy data/alidns.env key/value pairs."""
    env_path = data_dir / LEGACY_ALIDNS_FILENAME
    values: dict[str, str] = {}
    if env_path.is_file():
        try:
            for raw in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                key = k.strip()
                val = v.strip().strip('"').strip("'")
                if key in {"Ali_Key", "Ali_Secret"}:
                    values[key] = val
        except OSError:
            pass
    return values


def _is_provider_configured(spec: DnsProviderSpec, creds: dict[str, str]) -> bool:
    for field in spec.fields:
        if not field.required:
            continue
        val = str(creds.get(field.env_key) or "").strip()
        if not val or _is_placeholder(val):
            return False
    return True


def _load_raw_store(data_dir: Path) -> dict[str, Any]:
    path = data_dir / DNS_CREDS_FILENAME
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except (OSError, json.JSONDecodeError):
            pass
    return {}


def load_dns_credentials(data_dir: Path) -> dict[str, Any]:
    """Load active DNS provider credentials, falling back transparently to legacy alidns.env."""
    raw = _load_raw_store(data_dir)
    all_providers: dict[str, dict[str, str]] = {}
    raw_providers = raw.get("providers")
    if isinstance(raw_providers, dict):
        for pid, pcreds in raw_providers.items():
            if pid not in DNS_PROVIDERS or not isinstance(pcreds, dict):
                continue
            spec = DNS_PROVIDERS[pid]
            allowed_keys = {f.env_key for f in spec.fields}
            cleaned: dict[str, str] = {}
            for k, v in pcreds.items():
                if k in allowed_keys and isinstance(v, str):
                    cleaned[k] = v
            all_providers[pid] = cleaned

    # Merge legacy alidns.env when alidns creds are not yet saved in dns_creds.json.
    legacy = parse_legacy_alidns_env(data_dir)
    if legacy and not _is_provider_configured(DNS_PROVIDERS["alidns"], all_providers.get("alidns", {})):
        all_providers["alidns"] = {**all_providers.get("alidns", {}), **legacy}

    active_provider = str(raw.get("provider") or "").strip().lower()
    if active_provider not in DNS_PROVIDERS:
        active_provider = DEFAULT_DNS_PROVIDER

    spec = DNS_PROVIDERS[active_provider]
    active_creds = dict(all_providers.get(active_provider, {}))
    for field in spec.fields:
        if field.default and not active_creds.get(field.env_key):
            active_creds[field.env_key] = field.default

    return {
        "provider": active_provider,
        "acme_plugin": spec.acme_plugin,
        "configured": _is_provider_configured(spec, active_creds),
        "credentials": active_creds,
        "all_providers": all_providers,
    }


def save_dns_credentials(
    data_dir: Path,
    provider: str,
    incoming_creds: dict[str, Any],
) -> dict[str, Any]:
    """Validate and atomically persist DNS provider credentials (mirroring alidns.env for compat)."""
    pid = str(provider or "").strip().lower()
    if pid not in DNS_PROVIDERS:
        raise ValueError(
            f"Unsupported DNS provider {provider!r} (expected one of {', '.join(DNS_PROVIDERS)})"
        )
    if not isinstance(incoming_creds, dict):
        raise ValueError("credentials must be an object")

    spec = DNS_PROVIDERS[pid]
    loaded = load_dns_credentials(data_dir)
    all_providers: dict[str, dict[str, str]] = {
        k: dict(v) for k, v in loaded["all_providers"].items()
    }
    existing = dict(all_providers.get(pid, {}))
    merged: dict[str, str] = {}

    for field in spec.fields:
        raw_val = incoming_creds.get(field.env_key)
        if raw_val is None or str(raw_val).strip() == "":
            val = existing.get(field.env_key, "")
            if not val and field.default:
                val = field.default
        else:
            val = _validate_field_value(spec, field, str(raw_val))
        if field.required and (not val or _is_placeholder(val)):
            raise ValueError(f"{field.env_key} cannot be empty")
        if val:
            merged[field.env_key] = val

    all_providers[pid] = merged
    payload = {
        "provider": pid,
        "providers": all_providers,
    }
    write_secure_file(
        data_dir / DNS_CREDS_FILENAME,
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
    )

    if pid == "alidns":
        content = (
            "# Alibaba Cloud RAM credentials (managed via Web Admin)\n"
            f"Ali_Key={merged['Ali_Key']}\n"
            f"Ali_Secret={merged['Ali_Secret']}\n"
        )
        write_secure_file(data_dir / LEGACY_ALIDNS_FILENAME, content)

    return get_dns_status_payload(data_dir)


def get_dns_status_payload(data_dir: Path) -> dict[str, Any]:
    """Build non-secret metadata & masked credential status for Web Admin UI."""
    loaded = load_dns_credentials(data_dir)
    active_pid = loaded["provider"]
    all_providers = loaded["all_providers"]

    providers_meta: list[dict[str, Any]] = []
    for spec in DNS_PROVIDERS.values():
        pcreds = all_providers.get(spec.id, {})
        configured = _is_provider_configured(spec, pcreds)
        fields_out: list[dict[str, Any]] = []
        for field in spec.fields:
            raw_val = str(pcreds.get(field.env_key) or "")
            fields_out.append(
                {
                    "env_key": field.env_key,
                    "label_zh": field.label_zh,
                    "label_en": field.label_en,
                    "required": field.required,
                    "secret": field.secret,
                    "default": field.default,
                    "placeholder_zh": field.placeholder_zh,
                    "placeholder_en": field.placeholder_en,
                    "has_value": bool(raw_val),
                    "masked": mask_secret_value(raw_val),
                }
            )
        providers_meta.append(
            {
                "id": spec.id,
                "acme_plugin": spec.acme_plugin,
                "name_zh": spec.name_zh,
                "name_en": spec.name_en,
                "hint_zh": spec.hint_zh,
                "hint_en": spec.hint_en,
                "configured": configured,
                "fields": fields_out,
            }
        )

    return {
        "provider": active_pid,
        "acme_plugin": loaded["acme_plugin"],
        "configured": loaded["configured"],
        "providers": providers_meta,
    }


def collect_dns_secret_values(data_dir: Path) -> list[str]:
    """Collect all stored DNS credential values (keys & secrets) for log redaction."""
    loaded = load_dns_credentials(data_dir)
    secrets_list: list[str] = []
    for pcreds in loaded["all_providers"].values():
        for val in pcreds.values():
            clean = str(val or "").strip()
            if len(clean) >= 6:
                secrets_list.append(clean)
    return secrets_list


def ensure_private_perms(path: Path) -> None:
    try:
        if path.is_file():
            secure_chmod_path(path, 0o600)
    except OSError:
        pass
