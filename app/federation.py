"""Lightweight multi-node federation hub: hardened SSRF-safe fetcher, sanitizer, cache, and merger."""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import copy
import errno
import functools
import http.client
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import ssl
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from app import __version__
from app.acme_manager import parse_cert_info
from app.builder import build_local_export_nodes, generate_sub_token, write_secure_file
from app.health_guard import load_failover_state
from app.parsers import parse_subscription
from app.parsers.models import ParsedNode, is_truthy, strip_ctrl_chars, validate_outbound_server
from app.platform_compat import (
    acquire_file_lock,
    open_nofollow_flags,
    reject_reparse_point,
    release_file_lock,
    secure_chmod_fd,
    secure_chmod_path,
)
from app.quota_store import get_recent_samples
from app.settings import (
    SUB_RULE_TEMPLATES,
    format_url_host,
    get_state_file,
    load_settings,
    redact_sensitive_text,
)
from app.sub_exporter import write_subscription_bundle_from_nodes

_FED_CONFIG_COMMIT_LOCK = threading.Lock()

FEDERATION_FILE = "federation.json"
FEDERATION_DIR = "federation"
FEDERATION_STATE_FILE = "federation_state.json"
FEDERATION_LOCK_FILE = ".fed_sync.lock"
FEDERATION_LOOP_HEADER = "X-Relay-Box-Federation"

MAX_PEERS = 16
MAX_NODES_PER_PEER = 64
MAX_TOTAL_NODES = 512
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB
CACHE_TTL_SECONDS = 86400  # 24h
STATUS_TIMEOUT_SECONDS = 5.0
SUB_TIMEOUT_SECONDS = 10.0
MIN_POLL_INTERVAL_MINUTES = 5
MAX_POLL_INTERVAL_MINUTES = 1440
DEFAULT_POLL_INTERVAL_MINUTES = 15

_PEER_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$")
_FED_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata.goog"})
_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_DANGEROUS_OUTBOUND_KEYS = frozenset(
    {
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "routing_mark",
        "certificate_path",
        "key_path",
    }
)
_PROM_SAMPLE_RE = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)\s*$"
)
_PROM_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')

_THREAD_SYNC_LOCK = threading.Lock()
_ASYNC_STATE_LOCK = threading.Lock()
_ASYNC_SYNC_STATES: dict[str, dict[str, Any]] = {}


class FederationFetchError(Exception):
    """Error raised when fetching a peer subscription or status endpoint fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        definitive_auth_error: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.definitive_auth_error = definitive_auth_error


class BearerFailureRateLimiter:
    """Bounded thread-safe per-IP rate limiter for Bearer token authentication failures."""

    def __init__(
        self,
        *,
        max_failures: int = 10,
        window_seconds: float = 300.0,
        lockout_seconds: float = 300.0,
        max_entries: int = 1024,
    ) -> None:
        self.max_failures = max(1, int(max_failures))
        self.window_seconds = max(1.0, float(window_seconds))
        self.lockout_seconds = max(1.0, float(lockout_seconds))
        self.max_entries = max(16, int(max_entries))
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}
        self._blocked_until: dict[str, float] = {}

    def _prune_unlocked(self, now: float) -> None:
        cutoff = now - self.window_seconds
        expired_blocks = [ip for ip, until in self._blocked_until.items() if until <= now]
        for ip in expired_blocks:
            self._blocked_until.pop(ip, None)
        empty_ips: list[str] = []
        for ip, stamps in self._failures.items():
            kept = [t for t in stamps if t >= cutoff]
            if kept:
                self._failures[ip] = kept
            else:
                empty_ips.append(ip)
        for ip in empty_ips:
            self._failures.pop(ip, None)

        while len(self._failures) > self.max_entries:
            oldest_ip = min(self._failures, key=lambda k: self._failures[k][-1])
            self._failures.pop(oldest_ip, None)
        while len(self._blocked_until) > self.max_entries:
            oldest_ip = min(self._blocked_until, key=lambda k: self._blocked_until[k])
            self._blocked_until.pop(oldest_ip, None)

    def check(self, ip: str) -> tuple[bool, int]:
        key = str(ip or "unknown").strip()[:64] or "unknown"
        now = time.monotonic()
        with self._lock:
            until = self._blocked_until.get(key)
            if until is not None:
                if until > now:
                    return True, max(1, math.ceil(until - now))
                self._blocked_until.pop(key, None)
            return False, 0

    def record_failure(self, ip: str) -> tuple[bool, int]:
        key = str(ip or "unknown").strip()[:64] or "unknown"
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if len(self._failures) >= self.max_entries or len(self._blocked_until) >= self.max_entries:
                self._prune_unlocked(now)
            until = self._blocked_until.get(key)
            if until is not None and until > now:
                return True, max(1, math.ceil(until - now))
            stamps = [t for t in self._failures.get(key, []) if t >= cutoff]
            stamps.append(now)
            self._failures[key] = stamps
            if len(stamps) >= self.max_failures:
                block_until = now + self.lockout_seconds
                self._blocked_until[key] = block_until
                self._failures.pop(key, None)
                return True, max(1, math.ceil(self.lockout_seconds))
            return False, 0

    def reset(self, ip: str) -> None:
        key = str(ip or "unknown").strip()[:64] or "unknown"
        with self._lock:
            self._failures.pop(key, None)
            self._blocked_until.pop(key, None)


def _iso_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def is_allow_private_enabled() -> bool:
    """Return True iff FEDERATION_ALLOW_PRIVATE env opt-in is explicitly enabled."""
    return os.environ.get("FEDERATION_ALLOW_PRIVATE", "").strip().lower() in _TRUE_VALUES


def _mask_token(val: str) -> str:
    if not val:
        return ""
    if len(val) <= 6:
        return "*" * len(val)
    return f"{val[:3]}***{val[-3:]}"


def _clean_text(val: Any, *, max_len: int = 128) -> str:
    return strip_ctrl_chars(str(val or "")).strip()[:max_len]


def _normalize_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return getattr(ip_obj, "ipv4_mapped", None) or ip_obj


def _is_always_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool = False) -> bool:
    norm = _normalize_ip(ip_obj)
    if norm in _METADATA_IPS:
        return True
    if norm.is_link_local or norm.is_unspecified or norm.is_multicast:
        return True
    if norm.is_loopback and not allow_loopback:
        return True
    # Note: RFC 6598 CGNAT (100.64.0.0/10) is checked separately; reserved blocks everything else reserved.
    return bool(norm.is_reserved and not (isinstance(norm, ipaddress.IPv4Address) and norm in _CGNAT_NET))


def _is_private_or_cgnat_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    norm = _normalize_ip(ip_obj)
    if isinstance(norm, ipaddress.IPv4Address) and norm in _CGNAT_NET:
        return True
    return bool(norm.is_private)


def _validate_peer_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
    allow_loopback_for_test: bool = False,
) -> None:
    norm = _normalize_ip(ip_obj)
    if _is_always_blocked_ip(norm, allow_loopback=allow_loopback_for_test):
        raise FederationFetchError(f"Blocked forbidden IP address: {norm}")
    if _is_private_or_cgnat_ip(norm) and not allow_private:
        raise FederationFetchError(
            f"Private/CGNAT IP {norm} is blocked (set FEDERATION_ALLOW_PRIVATE=true to allow)"
        )


def collect_local_self_targets(data_dir: Path) -> tuple[set[tuple[str, int]], str]:
    """Return local (host, port) targets and active fed_token to block self-federation loops."""
    targets: set[tuple[str, int]] = set()
    domain = ""
    sub_port = 0
    pub_path = data_dir / "public_inbound.json"
    if pub_path.is_file():
        try:
            pub = json.loads(pub_path.read_text(encoding="utf-8"))
            if isinstance(pub, dict):
                domain = str(pub.get("domain") or "").strip().lower().rstrip(".")
                sub_port = int(pub.get("sub_port") or 0)
        except (OSError, ValueError, TypeError):
            pass
    if not domain or not sub_port:
        sp = data_dir / "settings.json"
        if sp.is_file():
            try:
                s = load_settings(sp)
                domain = domain or str(s.get("domain") or "").strip().lower().rstrip(".")
                if not sub_port:
                    sub_port = int(s.get("sub_port") or 0)
            except Exception:
                pass
    if domain and 1 <= sub_port <= 65535:
        targets.add((domain, sub_port))

    fed_token = ""
    fed_path = data_dir / FEDERATION_FILE
    if fed_path.is_file():
        try:
            raw = json.loads(fed_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                fed_token = str(raw.get("fed_token") or "").strip()
        except (OSError, ValueError, TypeError):
            pass
    return targets, fed_token


def validate_federation_url(
    url: str,
    *,
    label: str = "sub_url",
    allow_private: bool | None = None,
    local_self_targets: set[tuple[str, int]] | None = None,
    local_fed_token: str = "",
    allow_loopback_for_test: bool = False,
) -> str:
    """Validate a federation peer URL syntax, scheme, SSRF targets, and self-loop indicators."""
    eff_private = is_allow_private_enabled() if allow_private is None else bool(allow_private)
    clean = strip_ctrl_chars(str(url or "")).strip()
    if not clean or len(clean) > 2048 or any(ch.isspace() for ch in clean):
        raise ValueError(f"{label} must be a valid URL without whitespace or control characters")
    parsed = urlsplit(clean)
    scheme = parsed.scheme.lower()
    if scheme != "https" and not (scheme == "http" and (eff_private or allow_loopback_for_test)):
        raise ValueError(
            f"{label} must use https:// (set FEDERATION_ALLOW_PRIVATE=true to allow private http:// peers)"
        )
    if parsed.username or parsed.password:
        raise ValueError(f"{label} must not contain embedded URL credentials")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError(f"{label} is missing a hostname")
    if host in _METADATA_HOSTS:
        raise ValueError(f"{label} must not target cloud metadata hosts")
    if (host == "localhost" or host.endswith(".localhost")) and not allow_loopback_for_test:
        raise ValueError(f"{label} must not target localhost")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{label} has an invalid port") from exc
    eff_port = port if port is not None else (443 if scheme == "https" else 80)
    if not (1 <= eff_port <= 65535):
        raise ValueError(f"{label} port must be between 1 and 65535")

    if local_self_targets and (host, eff_port) in local_self_targets:
        raise ValueError(f"{label} must not target this relay-box instance ({host}:{eff_port})")
    if local_fed_token and f"/sub/{local_fed_token}" in parsed.path:
        raise ValueError(f"{label} must not target this instance's own federation subscription")

    # If host is an IP literal, enforce IP policy immediately at config save time.
    unbracketed = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ip_obj = ipaddress.ip_address(unbracketed)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        try:
            _validate_peer_ip(
                ip_obj,
                allow_private=eff_private,
                allow_loopback_for_test=allow_loopback_for_test,
            )
        except FederationFetchError as exc:
            raise ValueError(f"{label}: {exc}") from exc
        if scheme == "http" and not _is_private_or_cgnat_ip(ip_obj) and not (
            allow_loopback_for_test and _normalize_ip(ip_obj).is_loopback
        ):
            raise ValueError(f"{label}: http:// is only allowed for private/CGNAT peers")

    return clean


def _create_pinned_socket(
    pinned_ip: str,
    port: int,
    timeout: float,
) -> socket.socket:
    ip_obj = ipaddress.ip_address(pinned_ip)
    family = socket.AF_INET6 if isinstance(ip_obj, ipaddress.IPv6Address) else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        addr: tuple[Any, ...] = (pinned_ip, port, 0, 0) if family == socket.AF_INET6 else (pinned_ip, port)
        sock.connect(addr)
        return sock
    except BaseException:
        sock.close()
        raise


def _read_bounded_response(resp: http.client.HTTPResponse, max_bytes: int) -> bytes:
    content_length = resp.getheader("Content-Length")
    if content_length is not None:
        try:
            if int(content_length.strip()) > max_bytes:
                raise FederationFetchError(
                    f"Response Content-Length exceeds {max_bytes} byte limit",
                    status_code=resp.status,
                )
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise FederationFetchError(
                f"Response body exceeds {max_bytes} byte limit",
                status_code=resp.status,
            )
        chunks.append(chunk)
    return b"".join(chunks)


def fetch_federation_url(
    url: str,
    *,
    timeout: float = SUB_TIMEOUT_SECONDS,
    bearer_token: str = "",
    accept: str = "*/*",
    reject_federation_header: bool = False,
    local_self_targets: set[tuple[str, int]] | None = None,
    local_fed_token: str = "",
    allow_private: bool | None = None,
    max_bytes: int = MAX_RESPONSE_BYTES,
    _allow_loopback_for_test: bool = False,
) -> tuple[int, str, dict[str, str]]:
    """Fetch a federation peer URL with IP pinning, strict SSRF blocking, and zero redirects."""
    eff_private = is_allow_private_enabled() if allow_private is None else bool(allow_private)
    try:
        clean_url = validate_federation_url(
            url,
            label="url",
            allow_private=eff_private,
            local_self_targets=local_self_targets,
            local_fed_token=local_fed_token,
            allow_loopback_for_test=_allow_loopback_for_test,
        )
    except ValueError as exc:
        raise FederationFetchError(str(exc)) from exc

    parsed = urlsplit(clean_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    eff_port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    req_target = parsed.path or "/"
    if parsed.query:
        req_target = f"{req_target}?{parsed.query}"

    unbracketed = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        lit_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(unbracketed)
    except ValueError:
        lit_ip = None

    resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    if lit_ip is not None:
        resolved_ips.append(lit_ip)
    else:
        try:
            infos = socket.getaddrinfo(host, eff_port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise FederationFetchError(f"DNS resolution failed for {host}: {exc}") from exc
        if not infos:
            raise FederationFetchError(f"DNS returned no records for {host}")
        seen_ips: set[str] = set()
        for info in infos:
            addr_str = str(info[4][0]).split("%", 1)[0]
            if addr_str in seen_ips:
                continue
            seen_ips.add(addr_str)
            try:
                resolved_ips.append(ipaddress.ip_address(addr_str))
            except ValueError:
                continue
        if not resolved_ips:
            raise FederationFetchError(f"No usable IP addresses resolved for {host}")

    # Validate EVERY resolved IP before opening any socket (zero DNS rebinding TOCTOU).
    for ip_obj in resolved_ips:
        _validate_peer_ip(
            ip_obj,
            allow_private=eff_private,
            allow_loopback_for_test=_allow_loopback_for_test,
        )
        if scheme == "http" and not _is_private_or_cgnat_ip(ip_obj) and not (
            _allow_loopback_for_test and _normalize_ip(ip_obj).is_loopback
        ):
            raise FederationFetchError(
                f"http:// is only allowed for private/CGNAT peers (resolved {ip_obj})"
            )

    pinned_ip = str(resolved_ips[0])
    default_port = 443 if scheme == "https" else 80
    host_header = format_url_host(host)
    if eff_port != default_port:
        host_header = f"{host_header}:{eff_port}"

    headers: dict[str, str] = {
        "Host": host_header,
        "User-Agent": f"relay-box-federation/{__version__}",
        "Accept": strip_ctrl_chars(accept) or "*/*",
        "Connection": "close",
    }
    clean_bearer = strip_ctrl_chars(bearer_token).strip()
    if clean_bearer:
        headers["Authorization"] = f"Bearer {clean_bearer}"

    eff_timeout = max(1.0, min(30.0, float(timeout)))
    conn: http.client.HTTPConnection | None = None
    raw_sock: socket.socket | None = None
    try:
        raw_sock = _create_pinned_socket(pinned_ip, eff_port, eff_timeout)
        if scheme == "https":
            ssl_ctx = ssl.create_default_context()
            tls_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=unbracketed)
            raw_sock = tls_sock
            conn = http.client.HTTPSConnection(unbracketed, eff_port, timeout=eff_timeout, context=ssl_ctx)
            conn.sock = tls_sock
        else:
            conn = http.client.HTTPConnection(unbracketed, eff_port, timeout=eff_timeout)
            conn.sock = raw_sock
        raw_sock = None  # owned by conn

        conn.putrequest("GET", req_target, skip_host=True, skip_accept_encoding=True)
        for hk, hv in headers.items():
            conn.putheader(hk, hv)
        conn.endheaders()

        resp = conn.getresponse()
        status = int(resp.status)
        resp_headers = {str(k).lower(): str(v) for k, v in resp.getheaders()}

        # Never follow redirects so Authorization Bearer headers can never leak.
        if 300 <= status < 400:
            raise FederationFetchError(f"Redirects are blocked (HTTP {status})", status_code=status)

        if reject_federation_header:
            fed_hdr = resp_headers.get(FEDERATION_LOOP_HEADER.lower(), "").strip()
            if fed_hdr and fed_hdr != "0":
                raise FederationFetchError(
                    f"Self-loop blocked: response contained {FEDERATION_LOOP_HEADER}: {fed_hdr}",
                    status_code=status,
                )

        if status in (401, 403, 404):
            raise FederationFetchError(
                f"Peer rejected request (HTTP {status})",
                status_code=status,
                definitive_auth_error=True,
            )
        if status >= 400:
            raise FederationFetchError(f"Peer returned HTTP {status}", status_code=status)

        body = _read_bounded_response(resp, max_bytes)
        return status, body.decode("utf-8", errors="replace"), resp_headers
    except FederationFetchError:
        raise
    except (ssl.SSLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        raise FederationFetchError(f"Network error contacting peer: {exc}") from exc
    finally:
        if raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def _strip_dangerous_outbound_fields(obj: Any) -> Any:
    if isinstance(obj, str):
        return strip_ctrl_chars(obj)
    if isinstance(obj, list):
        return [_strip_dangerous_outbound_fields(item) for item in obj]
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            ck = strip_ctrl_chars(str(k))
            kl = ck.lower()
            if kl in _DANGEROUS_OUTBOUND_KEYS or kl.endswith("_path"):
                continue
            cleaned[ck] = _strip_dangerous_outbound_fields(v)
        return cleaned
    return obj


def sanitize_peer_nodes(
    nodes: list[ParsedNode],
    *,
    prefix: str,
    allow_private: bool | None = None,
    max_nodes: int = MAX_NODES_PER_PEER,
) -> tuple[list[ParsedNode], int]:
    """Strictly validate, sanitize, strip dangerous fields, and prefix remarks for peer nodes."""
    eff_private = is_allow_private_enabled() if allow_private is None else bool(allow_private)
    clean_prefix = strip_ctrl_chars(str(prefix or "")).strip()[:16]
    accepted: list[ParsedNode] = []
    dropped = 0

    for node in nodes:
        if len(accepted) >= max_nodes:
            dropped += 1
            continue
        ob_raw = node.outbound if isinstance(node.outbound, dict) else {}
        tls_raw = ob_raw.get("tls")
        if isinstance(tls_raw, dict) and is_truthy(tls_raw.get("insecure")):
            dropped += 1
            continue

        raw_server = strip_ctrl_chars(str(ob_raw.get("server") or "")).strip()
        try:
            server = validate_outbound_server(raw_server)
        except ValueError:
            dropped += 1
            continue

        unbracketed = server[1:-1] if server.startswith("[") and server.endswith("]") else server
        try:
            ip_obj = ipaddress.ip_address(unbracketed)
        except ValueError:
            ip_obj = None
        if ip_obj is not None:
            try:
                _validate_peer_ip(ip_obj, allow_private=eff_private, allow_loopback_for_test=False)
            except FederationFetchError:
                dropped += 1
                continue

        try:
            port = int(ob_raw.get("server_port") or 0)
        except (TypeError, ValueError):
            dropped += 1
            continue
        if not (1 <= port <= 65535):
            dropped += 1
            continue

        sanitized_ob = _strip_dangerous_outbound_fields(copy.deepcopy(ob_raw))
        if not isinstance(sanitized_ob, dict):
            dropped += 1
            continue
        sanitized_ob["server"] = server
        sanitized_ob["server_port"] = port
        sanitized_ob.pop("tag", None)

        raw_remark = strip_ctrl_chars(str(node.remark or "")).strip() or f"{server}:{port}"
        remark = f"[{clean_prefix}] {raw_remark}" if clean_prefix else raw_remark
        proto = strip_ctrl_chars(str(node.protocol or sanitized_ob.get("type") or "")).strip().lower()
        if not proto:
            dropped += 1
            continue

        accepted.append(
            ParsedNode(
                protocol=proto,
                remark=remark,
                outbound=sanitized_ob,
                source_url="",
            )
        )
    return accepted, dropped


def _parse_prom_labels(raw: str) -> dict[str, str]:
    labels: dict[str, str] = {}
    for m in _PROM_LABEL_RE.finditer(raw):
        key = m.group(1)
        val = m.group(2).replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")
        labels[key] = val
    return labels


def parse_prometheus_status_text(text: str) -> dict[str, Any]:
    """Fallback parser extracting federation summary fields from v1.2.0 Prometheus /metrics text."""
    version = ""
    up = False
    last_sync_ok = False
    active_conns = 0
    up_bps = 0
    down_bps = 0
    cert_days_left: int | None = None
    regions: set[str] = set()
    failover_degraded = False
    matched_any = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _PROM_SAMPLE_RE.match(line)
        if m is None:
            continue
        name = m.group(1)
        raw_labels = m.group(2) or ""
        try:
            val = float(m.group(3))
        except ValueError:
            continue
        if name == "relay_box_info":
            labels = _parse_prom_labels(raw_labels)
            if labels.get("version"):
                version = strip_ctrl_chars(labels["version"])[:32]
            matched_any = True
        elif name == "relay_box_up":
            up = val > 0
            matched_any = True
        elif name == "relay_box_last_sync_ok":
            last_sync_ok = val > 0
            matched_any = True
        elif name == "relay_box_active_connections":
            active_conns = max(0, int(val))
            matched_any = True
        elif name == "relay_box_traffic_up_bps":
            up_bps = max(0, int(val))
            matched_any = True
        elif name == "relay_box_traffic_down_bps":
            down_bps = max(0, int(val))
            matched_any = True
        elif name == "relay_box_tls_cert_days_remaining":
            cert_days_left = int(val)
            matched_any = True
        elif name == "relay_box_region_failover_consecutive_failures":
            labels = _parse_prom_labels(raw_labels)
            rtag = labels.get("region") or labels.get("group")
            if rtag:
                regions.add(rtag)
            if val > 0:
                failover_degraded = True
            matched_any = True

    if not matched_any:
        raise ValueError("Unrecognized status response (neither JSON /fed-status nor Prometheus /metrics)")

    return {
        "version": version,
        "up": up,
        "last_sync_ok": last_sync_ok,
        "active_conns": active_conns,
        "up_bps": up_bps,
        "down_bps": down_bps,
        "cert_days_left": cert_days_left,
        "region_count": len(regions),
        "failover_degraded": failover_degraded,
    }


def _normalize_status_json(obj: dict[str, Any]) -> dict[str, Any]:
    cert_raw = obj.get("cert_days_left")
    cert_days: int | None = None
    if isinstance(cert_raw, (int, float)) and not isinstance(cert_raw, bool):
        cert_days = int(cert_raw)
    return {
        "version": strip_ctrl_chars(str(obj.get("version") or ""))[:32],
        "up": bool(obj.get("up", False)),
        "last_sync_ok": bool(obj.get("last_sync_ok", False)),
        "active_conns": max(0, int(obj.get("active_conns") or 0)),
        "up_bps": max(0, int(obj.get("up_bps") or 0)),
        "down_bps": max(0, int(obj.get("down_bps") or 0)),
        "cert_days_left": cert_days,
        "region_count": max(0, int(obj.get("region_count") or 0)),
        "failover_degraded": bool(obj.get("failover_degraded", False)),
    }


def parse_status_response(body: str, content_type: str = "") -> tuple[dict[str, Any], str]:
    """Parse peer status payload from either JSON /fed-status or Prometheus /metrics text."""
    stripped = body.lstrip("\ufeff").strip()
    if not stripped:
        raise ValueError("Status response is empty")
    if stripped.startswith("{") or "application/json" in content_type.lower():
        obj = json.loads(stripped)
        if not isinstance(obj, dict):
            raise ValueError("JSON status response must be an object")
        return _normalize_status_json(obj), "json"
    return parse_prometheus_status_text(stripped), "prometheus"


def build_fed_status_payload(data_dir: Path) -> dict[str, Any]:
    """Build the minimal non-sensitive status payload exposed by GET /fed-status."""
    last_sync_ok = False
    state_file = get_state_file()
    if state_file.is_file():
        try:
            rt = json.loads(state_file.read_text(encoding="utf-8"))
            last_sync_ok = bool(rt.get("last_sync_ok"))
        except (OSError, ValueError, TypeError):
            pass

    active_conns = 0
    up_bps = 0
    down_bps = 0
    try:
        recent = get_recent_samples(data_dir, limit=1)
        if recent:
            active_conns = max(0, int(recent[0].get("active_conns") or 0))
            up_bps = max(0, int(recent[0].get("up_bps") or 0))
            down_bps = max(0, int(recent[0].get("down_bps") or 0))
    except Exception:
        pass

    cert_days_left: int | None = None
    try:
        cert = parse_cert_info(data_dir)
        if cert.get("installed") and isinstance(cert.get("days_left"), int):
            cert_days_left = int(cert["days_left"])
    except Exception:
        pass

    region_count = 0
    sp = data_dir / "settings.json"
    if sp.is_file():
        try:
            s = load_settings(sp)
            region_count = sum(1 for r in s.get("regions") or [] if r.get("enabled", True))
        except Exception:
            pass

    failover_degraded = False
    try:
        fo = load_failover_state(data_dir)
        raw_groups = fo.get("groups")
        groups: dict[str, Any] = raw_groups if isinstance(raw_groups, dict) else {}
        for ginfo in groups.values():
            if isinstance(ginfo, dict) and int(ginfo.get("consecutive_failures") or 0) > 0:
                failover_degraded = True
                break
    except Exception:
        pass

    return {
        "version": __version__,
        "up": True,
        "last_sync_ok": last_sync_ok,
        "active_conns": active_conns,
        "up_bps": up_bps,
        "down_bps": down_bps,
        "cert_days_left": cert_days_left,
        "region_count": region_count,
        "failover_degraded": failover_degraded,
    }


def default_federation_config() -> dict[str, Any]:
    return {
        "enabled": False,
        "merge_local": True,
        "fed_token": generate_sub_token(),
        "rule_template": "minimal",
        "poll_interval_minutes": DEFAULT_POLL_INTERVAL_MINUTES,
        "expose_status": False,
        "peers": [],
    }


def load_federation_config(data_dir: Path) -> dict[str, Any]:
    """Load federation.json returning safe defaults when missing or unreadable."""
    path = data_dir / FEDERATION_FILE
    if not path.is_file():
        return default_federation_config()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return default_federation_config()
    except (OSError, json.JSONDecodeError):
        return default_federation_config()

    fed_token = str(raw.get("fed_token") or "").strip()
    if not _FED_TOKEN_RE.match(fed_token):
        fed_token = generate_sub_token()

    tpl = str(raw.get("rule_template") or "minimal").strip().lower()
    if tpl not in SUB_RULE_TEMPLATES:
        tpl = "minimal"

    try:
        poll = int(raw.get("poll_interval_minutes", DEFAULT_POLL_INTERVAL_MINUTES))
    except (TypeError, ValueError):
        poll = DEFAULT_POLL_INTERVAL_MINUTES
    poll = max(MIN_POLL_INTERVAL_MINUTES, min(MAX_POLL_INTERVAL_MINUTES, poll))

    peers: list[dict[str, Any]] = []
    raw_peers = raw.get("peers")
    if isinstance(raw_peers, list):
        for item in raw_peers[:MAX_PEERS]:
            if not isinstance(item, dict):
                continue
            pid = str(item.get("id") or "").strip()
            if not _PEER_ID_RE.match(pid):
                continue
            peers.append(
                {
                    "id": pid,
                    "name": _clean_text(item.get("name"), max_len=60) or pid,
                    "prefix": _clean_text(item.get("prefix"), max_len=16),
                    "enabled": bool(item.get("enabled", True)),
                    "sub_url": strip_ctrl_chars(str(item.get("sub_url") or "")).strip(),
                    "status_url": strip_ctrl_chars(str(item.get("status_url") or "")).strip(),
                    "metrics_token": strip_ctrl_chars(str(item.get("metrics_token") or "")).strip(),
                }
            )

    return {
        "enabled": bool(raw.get("enabled", False)),
        "merge_local": bool(raw.get("merge_local", True)),
        "fed_token": fed_token,
        "rule_template": tpl,
        "poll_interval_minutes": poll,
        "expose_status": bool(raw.get("expose_status", False)),
        "peers": peers,
    }


def mask_federation_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return API-safe copy of federation config with bearer tokens masked."""
    masked_peers: list[dict[str, Any]] = []
    for p in cfg.get("peers") or []:
        if not isinstance(p, dict):
            continue
        tok = str(p.get("metrics_token") or "")
        masked_peers.append(
            {
                "id": str(p.get("id") or ""),
                "name": str(p.get("name") or ""),
                "prefix": str(p.get("prefix") or ""),
                "enabled": bool(p.get("enabled", True)),
                "sub_url": str(p.get("sub_url") or ""),
                "status_url": str(p.get("status_url") or ""),
                "has_metrics_token": bool(tok),
                "metrics_token_masked": _mask_token(tok),
            }
        )
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "merge_local": bool(cfg.get("merge_local", True)),
        "fed_token": str(cfg.get("fed_token") or ""),
        "rule_template": str(cfg.get("rule_template") or "minimal"),
        "poll_interval_minutes": int(cfg.get("poll_interval_minutes", DEFAULT_POLL_INTERVAL_MINUTES)),
        "expose_status": bool(cfg.get("expose_status", False)),
        "peers": masked_peers,
    }


def _url_origin_key(raw_url: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(str(raw_url or "").strip())
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError:
        return None
    if not scheme or not host:
        return None
    return (scheme, host, port)


def save_federation_config(
    data_dir: Path,
    payload: dict[str, Any],
    *,
    allow_loopback_for_test: bool = False,
) -> dict[str, Any]:
    """Validate and atomically persist federation.json (0600), preserving omitted secrets."""
    if not isinstance(payload, dict):
        raise ValueError("Federation config must be a JSON object")

    existing = load_federation_config(data_dir)
    existing_tokens = {
        str(p["id"]): (str(p.get("metrics_token") or ""), _url_origin_key(str(p.get("status_url") or "")))
        for p in existing.get("peers") or []
    }
    self_targets, local_fed_token = collect_local_self_targets(data_dir)

    enabled = payload.get("enabled", existing["enabled"])
    if not isinstance(enabled, bool):
        raise ValueError("enabled must be a boolean")

    merge_local = payload.get("merge_local", existing["merge_local"])
    if not isinstance(merge_local, bool):
        raise ValueError("merge_local must be a boolean")

    expose_status = payload.get("expose_status", existing["expose_status"])
    if not isinstance(expose_status, bool):
        raise ValueError("expose_status must be a boolean")

    tpl = str(payload.get("rule_template", existing["rule_template"]) or "minimal").strip().lower()
    if tpl not in SUB_RULE_TEMPLATES:
        raise ValueError(f"rule_template must be one of {list(SUB_RULE_TEMPLATES)}")

    raw_poll = payload.get("poll_interval_minutes", existing["poll_interval_minutes"])
    if isinstance(raw_poll, bool) or not isinstance(raw_poll, int):
        raise ValueError(
            f"poll_interval_minutes must be an integer between {MIN_POLL_INTERVAL_MINUTES} and {MAX_POLL_INTERVAL_MINUTES}"
        )
    if not (MIN_POLL_INTERVAL_MINUTES <= raw_poll <= MAX_POLL_INTERVAL_MINUTES):
        raise ValueError(
            f"poll_interval_minutes must be between {MIN_POLL_INTERVAL_MINUTES} and {MAX_POLL_INTERVAL_MINUTES}"
        )

    fed_token = str(existing.get("fed_token") or "").strip()
    if not _FED_TOKEN_RE.match(fed_token):
        fed_token = generate_sub_token()

    raw_peers = payload.get("peers", existing["peers"])
    if not isinstance(raw_peers, list):
        raise ValueError("peers must be a list")
    if len(raw_peers) > MAX_PEERS:
        raise ValueError(f"At most {MAX_PEERS} federation peers are allowed")

    validated_peers: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_peers):
        if not isinstance(item, dict):
            raise ValueError(f"peers[{idx}] must be an object")
        raw_id = str(item.get("id") or "").strip()
        if not raw_id:
            raw_id = f"peer_{secrets.token_hex(4)}"
        if not _PEER_ID_RE.match(raw_id):
            raise ValueError(f"peers[{idx}].id is invalid: {raw_id!r}")
        if raw_id in seen_ids:
            raise ValueError(f"Duplicate federation peer id: {raw_id!r}")
        seen_ids.add(raw_id)

        name = _clean_text(item.get("name"), max_len=60)
        if not name:
            raise ValueError(f"peers[{idx}].name must be 1 to 60 characters")
        prefix = _clean_text(item.get("prefix"), max_len=16)
        p_enabled = item.get("enabled", True)
        if not isinstance(p_enabled, bool):
            raise ValueError(f"peers[{idx}].enabled must be a boolean")

        sub_url = validate_federation_url(
            str(item.get("sub_url") or ""),
            label=f"peers[{idx}].sub_url",
            local_self_targets=self_targets,
            local_fed_token=local_fed_token,
            allow_loopback_for_test=allow_loopback_for_test,
        )
        raw_status_url = str(item.get("status_url") or "").strip()
        status_url = ""
        if raw_status_url:
            status_url = validate_federation_url(
                raw_status_url,
                label=f"peers[{idx}].status_url",
                local_self_targets=self_targets,
                local_fed_token=local_fed_token,
                allow_loopback_for_test=allow_loopback_for_test,
            )

        raw_tok = item.get("metrics_token")
        if item.get("clear_metrics_token") is True:
            metrics_token = ""
        elif raw_tok is None or (isinstance(raw_tok, str) and not raw_tok.strip()):
            prev_tok, prev_origin = existing_tokens.get(raw_id, ("", None))
            new_origin = _url_origin_key(status_url)
            metrics_token = prev_tok if (prev_origin is not None and new_origin == prev_origin) else ""
        else:
            metrics_token = strip_ctrl_chars(str(raw_tok)).strip()
            if len(metrics_token) > 512:
                raise ValueError(f"peers[{idx}].metrics_token exceeds 512 characters")

        validated_peers.append(
            {
                "id": raw_id,
                "name": name,
                "prefix": prefix,
                "enabled": p_enabled,
                "sub_url": sub_url,
                "status_url": status_url,
                "metrics_token": metrics_token,
            }
        )

    cfg = {
        "enabled": enabled,
        "merge_local": merge_local,
        "fed_token": fed_token,
        "rule_template": tpl,
        "poll_interval_minutes": raw_poll,
        "expose_status": expose_status,
        "peers": validated_peers,
    }
    with _FED_CONFIG_COMMIT_LOCK:
        write_secure_file(data_dir / FEDERATION_FILE, json.dumps(cfg, indent=2, ensure_ascii=False) + "\n")
    return cfg


def rotate_fed_token(data_dir: Path) -> dict[str, Any]:
    """Rotate fed_token in federation.json without altering peers or other settings."""
    cfg = load_federation_config(data_dir)
    cfg["fed_token"] = generate_sub_token()
    with _FED_CONFIG_COMMIT_LOCK:
        write_secure_file(data_dir / FEDERATION_FILE, json.dumps(cfg, indent=2, ensure_ascii=False) + "\n")
    return cfg


def _peer_cache_path(data_dir: Path, peer_id: str) -> Path:
    safe_id = re.sub(r"[^a-zA-Z0-9_-]", "", peer_id) or "unknown"
    return data_dir / "cache" / f"fed_{safe_id}.json"


def _save_peer_cache(data_dir: Path, peer_id: str, nodes: list[ParsedNode]) -> str:
    cache_dir = data_dir / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    try:
        secure_chmod_path(cache_dir, 0o700, is_dir=True)
    except OSError:
        pass
    fetched_iso = _iso_now()
    payload = {
        "fetched_at": time.time(),
        "fetched_at_iso": fetched_iso,
        "nodes": [n.to_dict() for n in nodes],
    }
    write_secure_file(
        _peer_cache_path(data_dir, peer_id),
        json.dumps(payload, ensure_ascii=False) + "\n",
    )
    return fetched_iso


def _load_peer_cache(
    data_dir: Path,
    peer_id: str,
    *,
    max_age_seconds: float = CACHE_TTL_SECONDS,
) -> tuple[list[ParsedNode], str] | None:
    path = _peer_cache_path(data_dir, peer_id)
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        fetched_at = float(raw.get("fetched_at") or 0.0)
        if fetched_at <= 0 or (time.time() - fetched_at) > max_age_seconds:
            return None
        raw_nodes = raw.get("nodes")
        if not isinstance(raw_nodes, list):
            return None
        nodes = [ParsedNode.from_dict(item) for item in raw_nodes if isinstance(item, dict)]
        return nodes, str(raw.get("fetched_at_iso") or "")
    except (OSError, ValueError, TypeError, KeyError):
        return None


def _purge_peer_cache(data_dir: Path, peer_id: str) -> None:
    _peer_cache_path(data_dir, peer_id).unlink(missing_ok=True)


def load_federation_state(data_dir: Path) -> dict[str, Any]:
    """Load latest cached federation sync state from cache/federation_state.json."""
    path = data_dir / "cache" / FEDERATION_STATE_FILE
    if not path.is_file():
        return {
            "last_sync_at": None,
            "ok": False,
            "total_nodes": 0,
            "local_nodes": 0,
            "peer_nodes": 0,
            "truncated": False,
            "peers": {},
        }
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return raw
    except (OSError, json.JSONDecodeError):
        pass
    return {
        "last_sync_at": None,
        "ok": False,
        "total_nodes": 0,
        "local_nodes": 0,
        "peer_nodes": 0,
        "truncated": False,
        "peers": {},
    }


def _federation_lock_path(data_dir: Path) -> Path:
    return data_dir / FEDERATION_DIR / FEDERATION_LOCK_FILE


def _open_lock_fd(data_dir: Path, *, create: bool = True) -> int:
    fed_dir = data_dir / FEDERATION_DIR
    if create:
        fed_dir.mkdir(parents=True, exist_ok=True)
        try:
            secure_chmod_path(fed_dir, 0o700, is_dir=True)
        except OSError:
            pass
    flags = open_nofollow_flags(os.O_RDWR)
    if create:
        flags |= os.O_CREAT
    lock_path = _federation_lock_path(data_dir)
    reject_reparse_point(lock_path)
    fd = os.open(lock_path, flags, 0o600)
    if create:
        try:
            secure_chmod_fd(fd, 0o600)
        except OSError:
            pass
    return fd


def _release_lock_fd(fd: int | None) -> None:
    if fd is None:
        return
    try:
        release_file_lock(fd)
    except OSError:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _try_acquire_cross_process_lock(data_dir: Path) -> tuple[bool, int | None]:
    """Attempt non-blocking exclusive file lock on data/federation/.fed_sync.lock."""
    fd = _open_lock_fd(data_dir, create=True)
    try:
        acquire_file_lock(fd, nonblocking=True)
        return True, fd
    except BlockingIOError:
        _release_lock_fd(fd)
        return False, None
    except OSError as exc:
        _release_lock_fd(fd)
        if exc.errno in (errno.EAGAIN, errno.EACCES):
            return False, None
        raise


def _is_cross_process_lock_held(data_dir: Path) -> bool:
    lock_path = _federation_lock_path(data_dir)
    if not lock_path.exists():
        return False
    fd: int | None = None
    try:
        fd = _open_lock_fd(data_dir, create=False)
        acquire_file_lock(fd, nonblocking=True)
        return False
    except BlockingIOError:
        return True
    except OSError as exc:
        return exc.errno in (errno.EAGAIN, errno.EACCES)
    finally:
        _release_lock_fd(fd)


def _sync_state_key(data_dir: Path) -> str:
    return str(data_dir.resolve())


def get_federation_sync_status(data_dir: Path) -> dict[str, Any]:
    """Return single-flight background sync status with redacted last error."""
    key = _sync_state_key(data_dir)
    with _ASYNC_STATE_LOCK:
        entry = _ASYNC_SYNC_STATES.get(key)
        running = bool(entry.get("sync_running", False)) if entry else False
        last_started_at = entry.get("last_started_at") if entry else None
        last_finished_at = entry.get("last_finished_at") if entry else None
        last_error = str(entry.get("last_error") or "") if entry else ""
    if not running and _is_cross_process_lock_held(data_dir):
        running = True
    return {
        "sync_running": running,
        "last_started_at": last_started_at,
        "last_finished_at": last_finished_at,
        "last_error": last_error,
    }


@contextlib.contextmanager
def _federation_sync_lock(data_dir: Path):
    with _THREAD_SYNC_LOCK:
        fd = _open_lock_fd(data_dir, create=True)
        try:
            acquire_file_lock(fd)
            yield
        finally:
            _release_lock_fd(fd)


def _sync_single_peer(
    data_dir: Path,
    peer: dict[str, Any],
    *,
    local_self_targets: set[tuple[str, int]],
    local_fed_token: str,
    allow_private: bool,
    fetcher: Any,
    allow_loopback_for_test: bool,
) -> tuple[str, str, dict[str, Any], list[ParsedNode], str]:
    pid = str(peer["id"])
    name = str(peer.get("name") or pid)
    prefix = str(peer.get("prefix") or "")
    sub_url = str(peer.get("sub_url") or "")
    status_url = str(peer.get("status_url") or "")
    metrics_token = str(peer.get("metrics_token") or "")

    info: dict[str, Any] = {
        "id": pid,
        "name": name,
        "prefix": prefix,
        "enabled": bool(peer.get("enabled", True)),
        "ok": False,
        "status": "disabled" if not peer.get("enabled", True) else "pending",
        "node_count": 0,
        "dropped_count": 0,
        "used_cache": False,
        "fetched_at": None,
        "error": "",
        "peer_status": None,
        "status_format": "",
        "status_error": "",
    }
    if not peer.get("enabled", True):
        return pid, sub_url, info, [], "none"

    nodes: list[ParsedNode] = []
    cache_action = "none"
    # 1. Fetch & sanitize subscription nodes (cache persistence happens after config re-read)
    try:
        _, body, _ = fetcher(
            sub_url,
            timeout=SUB_TIMEOUT_SECONDS,
            reject_federation_header=True,
            local_self_targets=local_self_targets,
            local_fed_token=local_fed_token,
            allow_private=allow_private,
            max_bytes=MAX_RESPONSE_BYTES,
            _allow_loopback_for_test=allow_loopback_for_test,
        )
        parsed = parse_subscription(body, source_url="")
        nodes, dropped = sanitize_peer_nodes(
            parsed,
            prefix=prefix,
            allow_private=allow_private,
            max_nodes=MAX_NODES_PER_PEER,
        )
        cache_action = "save"
        info["ok"] = True
        info["status"] = "ok"
        info["node_count"] = len(nodes)
        info["dropped_count"] = dropped
        info["fetched_at"] = _iso_now()
    except FederationFetchError as exc:
        if exc.definitive_auth_error:
            cache_action = "purge"
            info["status"] = "error"
            info["error"] = str(exc)
        else:
            cached = _load_peer_cache(data_dir, pid, max_age_seconds=CACHE_TTL_SECONDS)
            if cached is not None:
                nodes, fetched_iso = cached
                info["ok"] = True
                info["status"] = "cached"
                info["used_cache"] = True
                info["node_count"] = len(nodes)
                info["fetched_at"] = fetched_iso
                info["error"] = f"Using cache: {exc}"
            else:
                info["status"] = "error"
                info["error"] = str(exc)
    except Exception as exc:
        cached = _load_peer_cache(data_dir, pid, max_age_seconds=CACHE_TTL_SECONDS)
        if cached is not None:
            nodes, fetched_iso = cached
            info["ok"] = True
            info["status"] = "cached"
            info["used_cache"] = True
            info["node_count"] = len(nodes)
            info["fetched_at"] = fetched_iso
            info["error"] = f"Using cache: {exc}"
        else:
            info["status"] = "error"
            info["error"] = str(exc)

    # 2. Fetch optional peer status (/fed-status JSON or v1.2.0 /metrics text)
    if status_url:
        try:
            _, s_body, s_hdrs = fetcher(
                status_url,
                timeout=STATUS_TIMEOUT_SECONDS,
                bearer_token=metrics_token,
                accept="application/json, text/plain;version=0.0.4, */*",
                reject_federation_header=False,
                local_self_targets=local_self_targets,
                local_fed_token=local_fed_token,
                allow_private=allow_private,
                max_bytes=MAX_RESPONSE_BYTES,
                _allow_loopback_for_test=allow_loopback_for_test,
            )
            parsed_status, fmt = parse_status_response(s_body, s_hdrs.get("content-type", ""))
            info["peer_status"] = parsed_status
            info["status_format"] = fmt
        except Exception as exc:
            info["status_error"] = str(exc)

    return pid, sub_url, info, nodes, cache_action


def _load_local_nodes(data_dir: Path) -> list[ParsedNode]:
    sp = data_dir / "settings.json"
    pp = data_dir / "public_inbound.json"
    if not sp.is_file() or not pp.is_file():
        return []
    try:
        settings = load_settings(sp)
        pub = json.loads(pp.read_text(encoding="utf-8"))
        if not isinstance(pub, dict):
            return []
        active_regions = [r for r in settings.get("regions") or [] if r.get("enabled", True)]
        if not active_regions:
            return []
        return build_local_export_nodes(pub, settings, active_regions, include_auto=True)
    except Exception:
        return []


def _sync_federation_locked(
    data_dir: Path,
    *,
    allow_empty: bool = True,
    _fetcher: Any = None,
    _allow_loopback_for_test: bool = False,
) -> dict[str, Any]:
    """Run federation sync while caller already holds thread and cross-process locks."""
    fetcher = _fetcher if _fetcher is not None else fetch_federation_url
    allow_private = is_allow_private_enabled()

    cfg = load_federation_config(data_dir)
    self_targets, local_fed_token = collect_local_self_targets(data_dir)
    peers = cfg.get("peers") or []

    fetched_results: list[tuple[str, str, dict[str, Any], list[ParsedNode], str]] = []
    if peers:
        worker_count = max(1, min(4, len(peers)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            fn = functools.partial(
                _sync_single_peer,
                data_dir,
                local_self_targets=self_targets,
                local_fed_token=local_fed_token,
                allow_private=allow_private,
                fetcher=fetcher,
                allow_loopback_for_test=_allow_loopback_for_test,
            )
            fetched_results = list(pool.map(fn, peers))

    # Anti-resurrection guard: serialize post-fetch re-read + cache/bundle/state commit
    # with save_federation_config() so mid-flight deletes/disables/edits cannot race.
    with _FED_CONFIG_COMMIT_LOCK:
        latest_cfg = load_federation_config(data_dir)
        latest_peers = latest_cfg.get("peers") or []
        latest_peers_by_id = {
            str(p["id"]): p for p in latest_peers if isinstance(p, dict) and p.get("id")
        }
        configured_ids = set(latest_peers_by_id.keys())

        cache_dir = data_dir / "cache"
        if cache_dir.is_dir():
            for entry in cache_dir.glob("fed_*.json"):
                if entry.name == FEDERATION_STATE_FILE:
                    continue
                cand_id = entry.stem[4:]
                if cand_id not in configured_ids:
                    entry.unlink(missing_ok=True)

        peer_results: dict[str, dict[str, Any]] = {}
        peer_nodes: list[ParsedNode] = []
        for pid, orig_sub_url, info, nodes, cache_action in fetched_results:
            cur_peer = latest_peers_by_id.get(pid)
            if cur_peer is None:
                # Peer was deleted while sync was in flight; never resurrect its cache or nodes.
                _purge_peer_cache(data_dir, pid)
                continue
            if not cur_peer.get("enabled", True):
                # Peer was disabled while sync was in flight; do not write/revive cache or merge nodes.
                peer_results[pid] = {
                    "id": pid,
                    "name": str(cur_peer.get("name") or pid),
                    "prefix": str(cur_peer.get("prefix") or ""),
                    "enabled": False,
                    "ok": False,
                    "status": "disabled",
                    "node_count": 0,
                    "dropped_count": 0,
                    "used_cache": False,
                    "fetched_at": None,
                    "error": "",
                    "peer_status": None,
                    "status_format": "",
                    "status_error": "",
                }
                continue
            if str(cur_peer.get("sub_url") or "") != orig_sub_url:
                # Peer URL changed while sync was in flight; skip writing stale cache or old nodes.
                continue
            if str(cur_peer.get("prefix") or "") != str(info.get("prefix") or ""):
                # Peer prefix changed while sync was in flight; skip committing stale prefixed nodes.
                continue
            info["name"] = str(cur_peer.get("name") or pid)

            if cache_action == "save":
                fetched_iso = _save_peer_cache(data_dir, pid, nodes)
                info["fetched_at"] = fetched_iso
            elif cache_action == "purge":
                _purge_peer_cache(data_dir, pid)

            peer_results[pid] = info
            peer_nodes.extend(nodes)

        local_nodes = _load_local_nodes(data_dir) if latest_cfg.get("merge_local", True) else []
        merged = [*local_nodes, *peer_nodes]
        truncated = False
        if len(merged) > MAX_TOTAL_NODES:
            merged = merged[:MAX_TOTAL_NODES]
            truncated = True

        fed_dir = data_dir / FEDERATION_DIR
        if latest_cfg.get("enabled", False) and (merged or allow_empty):
            fed_dir.mkdir(parents=True, exist_ok=True)
            try:
                secure_chmod_path(fed_dir, 0o700, is_dir=True)
            except OSError:
                pass
            write_subscription_bundle_from_nodes(
                fed_dir,
                merged,
                rule_template=str(latest_cfg.get("rule_template") or "minimal"),
            )

        enabled_infos = [i for i in peer_results.values() if i.get("enabled")]
        all_ok = all(bool(i.get("ok")) for i in enabled_infos) if enabled_infos else True
        state = {
            "last_sync_at": _iso_now(),
            "ok": all_ok,
            "total_nodes": len(merged),
            "local_nodes": len(local_nodes),
            "peer_nodes": len(peer_nodes),
            "truncated": truncated,
            "peers": peer_results,
        }
        cache_dir.mkdir(parents=True, exist_ok=True)
        write_secure_file(
            cache_dir / FEDERATION_STATE_FILE,
            json.dumps(state, indent=2, ensure_ascii=False) + "\n",
        )
        return state


def sync_federation(
    data_dir: Path,
    *,
    allow_empty: bool = True,
    _fetcher: Any = None,
    _allow_loopback_for_test: bool = False,
) -> dict[str, Any]:
    """Poll enabled peers concurrently, sanitize & cache nodes, and emit data/federation/ bundle."""
    with _federation_sync_lock(data_dir):
        return _sync_federation_locked(
            data_dir,
            allow_empty=allow_empty,
            _fetcher=_fetcher,
            _allow_loopback_for_test=_allow_loopback_for_test,
        )


def start_federation_sync_async(
    data_dir: Path,
    *,
    allow_empty: bool = True,
    _fetcher: Any = None,
    _allow_loopback_for_test: bool = False,
) -> dict[str, Any]:
    """Start a single-flight background federation sync, coalescing concurrent callers."""
    key = _sync_state_key(data_dir)
    with _ASYNC_STATE_LOCK:
        entry = _ASYNC_SYNC_STATES.setdefault(
            key,
            {
                "sync_running": False,
                "last_started_at": None,
                "last_finished_at": None,
                "last_error": "",
                "thread": None,
            },
        )
        if entry["sync_running"]:
            return {"ok": True, "sync_running": True, "started": False}
        if not _THREAD_SYNC_LOCK.acquire(blocking=False):
            return {"ok": True, "sync_running": True, "started": False}
        lock_fd: int | None = None
        try:
            acquired, lock_fd = _try_acquire_cross_process_lock(data_dir)
        except Exception:
            _THREAD_SYNC_LOCK.release()
            raise
        if not acquired:
            _THREAD_SYNC_LOCK.release()
            return {"ok": True, "sync_running": True, "started": False}

        started_at = _iso_now()
        entry["sync_running"] = True
        entry["last_started_at"] = started_at
        entry["last_error"] = ""

        def _runner() -> None:
            err_msg = ""
            try:
                _sync_federation_locked(
                    data_dir,
                    allow_empty=allow_empty,
                    _fetcher=_fetcher,
                    _allow_loopback_for_test=_allow_loopback_for_test,
                )
            except Exception as exc:
                err_msg = redact_sensitive_text(str(exc))
            finally:
                _release_lock_fd(lock_fd)
                _THREAD_SYNC_LOCK.release()
                with _ASYNC_STATE_LOCK:
                    entry["sync_running"] = False
                    entry["last_finished_at"] = _iso_now()
                    entry["last_error"] = err_msg
                    entry["thread"] = None

        t = threading.Thread(
            target=_runner,
            name="federation-sync",
            daemon=True,
        )
        entry["thread"] = t
        try:
            t.start()
        except Exception:
            _release_lock_fd(lock_fd)
            _THREAD_SYNC_LOCK.release()
            entry["sync_running"] = False
            entry["last_finished_at"] = _iso_now()
            entry["thread"] = None
            raise
        return {"ok": True, "sync_running": True, "started": True}


def test_federation_peer(
    data_dir: Path,
    *,
    sub_url: str,
    status_url: str = "",
    metrics_token: str = "",
    prefix: str = "",
    peer_id: str = "",
    _fetcher: Any = None,
    _allow_loopback_for_test: bool = False,
) -> dict[str, Any]:
    """Test connectivity, SSRF safety, and parsing for a single federation peer without saving."""
    fetcher = _fetcher if _fetcher is not None else fetch_federation_url
    allow_private = is_allow_private_enabled()
    self_targets, local_fed_token = collect_local_self_targets(data_dir)

    clean_tok = strip_ctrl_chars(metrics_token).strip()
    if not clean_tok and peer_id and status_url:
        req_origin = _url_origin_key(status_url)
        cfg = load_federation_config(data_dir)
        for p in cfg.get("peers") or []:
            if str(p.get("id")) == peer_id:
                if req_origin is not None and req_origin == _url_origin_key(str(p.get("status_url") or "")):
                    clean_tok = str(p.get("metrics_token") or "")
                break

    result: dict[str, Any] = {
        "ok": False,
        "sub_ok": False,
        "node_count": 0,
        "sub_node_count": 0,
        "dropped_count": 0,
        "sample_remarks": [],
        "sub_error": "",
        "status_ok": False,
        "status_format": "",
        "status_source": "",
        "peer_status": None,
        "status_error": "",
    }
    try:
        _, body, _ = fetcher(
            sub_url,
            timeout=SUB_TIMEOUT_SECONDS,
            reject_federation_header=True,
            local_self_targets=self_targets,
            local_fed_token=local_fed_token,
            allow_private=allow_private,
            max_bytes=MAX_RESPONSE_BYTES,
            _allow_loopback_for_test=_allow_loopback_for_test,
        )
        parsed = parse_subscription(body, source_url="")
        accepted, dropped = sanitize_peer_nodes(
            parsed,
            prefix=prefix,
            allow_private=allow_private,
            max_nodes=MAX_NODES_PER_PEER,
        )
        result["sub_ok"] = True
        result["node_count"] = len(accepted)
        result["sub_node_count"] = len(accepted)
        result["dropped_count"] = dropped
        result["sample_remarks"] = [n.remark for n in accepted[:5]]
    except Exception as exc:
        result["sub_error"] = str(exc)

    clean_status_url = strip_ctrl_chars(status_url).strip()
    if clean_status_url:
        try:
            _, s_body, s_hdrs = fetcher(
                clean_status_url,
                timeout=STATUS_TIMEOUT_SECONDS,
                bearer_token=clean_tok,
                accept="application/json, text/plain;version=0.0.4, */*",
                reject_federation_header=False,
                local_self_targets=self_targets,
                local_fed_token=local_fed_token,
                allow_private=allow_private,
                max_bytes=MAX_RESPONSE_BYTES,
                _allow_loopback_for_test=_allow_loopback_for_test,
            )
            parsed_status, fmt = parse_status_response(s_body, s_hdrs.get("content-type", ""))
            result["status_ok"] = True
            result["status_format"] = fmt
            result["status_source"] = fmt
            result["peer_status"] = parsed_status
        except Exception as exc:
            result["status_error"] = str(exc)

    result["ok"] = bool(result["sub_ok"] and (not clean_status_url or result["status_ok"]))
    return result


def build_federation_export_urls(
    data_dir: Path,
    cfg: dict[str, Any],
    *,
    scheme: str,
    base_host: str,
    name: str = "relay-box Federation",
) -> dict[str, Any]:
    """Build subscription URLs, deep links, QR SVGs, and optional portal URL for federation."""
    from app.admin_helpers import make_qr_svg

    tok = str(cfg.get("fed_token") or "").strip()
    if not tok or not base_host:
        return {"urls": {}, "deep_links": {}, "qr_svgs": {}, "portal_url": ""}

    base_url = f"{scheme}://{base_host}/sub/{tok}"
    urls = {
        "v2rayn": base_url,
        "shadowrocket": f"{base_url}?format=shadowrocket",
        "clash": f"{base_url}?format=clash",
        "singbox": f"{base_url}?format=singbox",
        "surge": f"{base_url}?format=surge",
        "loon": f"{base_url}?format=loon",
    }
    sr_b64 = base64.urlsafe_b64encode(urls["shadowrocket"].encode("utf-8")).decode("ascii").rstrip("=")
    enc_name = quote(name, safe="")
    deep_links = {
        "relaybox": f"relaybox://import?url={quote(urls['singbox'], safe='')}&name={enc_name}",
        "clash": f"clash://install-config?url={quote(urls['clash'], safe='')}&name={enc_name}",
        "singbox": f"sing-box://import-remote-profile?url={quote(urls['singbox'], safe='')}#{enc_name}",
        "shadowrocket": f"shadowrocket://add/sub://{sr_b64}?remark={enc_name}",
        "surge": f"surge:///install-config?url={quote(urls['surge'], safe='')}",
        "loon": f"loon://import?sub={quote(urls['loon'], safe='')}",
    }
    qr_svgs = {k: make_qr_svg(v) for k, v in urls.items()}
    urls["relaybox"] = deep_links["relaybox"]
    qr_svgs["relaybox"] = make_qr_svg(deep_links["relaybox"])

    portal_url = ""
    pub_path = data_dir / "public_inbound.json"
    if pub_path.is_file():
        try:
            pub = json.loads(pub_path.read_text(encoding="utf-8"))
            if isinstance(pub, dict) and bool(pub.get("portal_enabled", False)):
                portal_url = f"{scheme}://{base_host}/portal/{tok}"
        except (OSError, ValueError, TypeError):
            pass

    return {
        "urls": urls,
        "deep_links": deep_links,
        "qr_svgs": qr_svgs,
        "portal_url": portal_url,
    }


__all__ = [
    "CACHE_TTL_SECONDS",
    "DEFAULT_POLL_INTERVAL_MINUTES",
    "FEDERATION_DIR",
    "FEDERATION_FILE",
    "FEDERATION_LOCK_FILE",
    "FEDERATION_LOOP_HEADER",
    "FEDERATION_STATE_FILE",
    "MAX_NODES_PER_PEER",
    "MAX_PEERS",
    "MAX_RESPONSE_BYTES",
    "MAX_TOTAL_NODES",
    "STATUS_TIMEOUT_SECONDS",
    "SUB_TIMEOUT_SECONDS",
    "BearerFailureRateLimiter",
    "FederationFetchError",
    "build_fed_status_payload",
    "build_federation_export_urls",
    "collect_local_self_targets",
    "default_federation_config",
    "fetch_federation_url",
    "get_federation_sync_status",
    "is_allow_private_enabled",
    "load_federation_config",
    "load_federation_state",
    "mask_federation_config",
    "parse_prometheus_status_text",
    "parse_status_response",
    "rotate_fed_token",
    "sanitize_peer_nodes",
    "save_federation_config",
    "start_federation_sync_async",
    "sync_federation",
    "test_federation_peer",
    "validate_federation_url",
]
