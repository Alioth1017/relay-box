"""Hardened HTTP/HTTPS subscription server with smart UA adaptation, memory cache, and TLS hot-reload."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import re
import ssl
import sys
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from app.federation import (
    FEDERATION_DIR,
    FEDERATION_FILE,
    FEDERATION_LOOP_HEADER,
    BearerFailureRateLimiter,
    build_fed_status_payload,
)
from app.http_utils import (
    PooledHTTPServer,
    accepts_gzip,
    compress_gzip_bytes,
    etag_matches,
    set_tcp_nodelay,
)
from app.quota_store import METRICS_DB_FILENAME, current_month_key, get_all_sub_usage, parse_expires_at
from app.settings import format_url_host

SUB_TOKEN_RE = re.compile(r"/(?:sub|portal)/[^/\s?#]+")
_SUB_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9_-]")
MAX_CONCURRENT_REQUESTS = 64
MAX_PAYLOAD_CACHE_ENTRIES = 64
USAGE_CACHE_MAX_TTL = 5.0
_GZIP_MIN_BYTES = 256
_MAX_KEEPALIVE_REQUESTS = 100


def load_sub_settings(public_inbound_path: Path) -> tuple[int, str]:
    """Load subscription port and secret token from public_inbound.json."""
    cfg = json.loads(public_inbound_path.read_text(encoding="utf-8"))
    port = int(cfg["sub_port"])
    token = str(cfg["sub_token"])
    if not token:
        raise ValueError(f"sub_token in {public_inbound_path} is empty")
    return port, token


def _file_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    if st.st_size == 0:
        return None
    return (int(st.st_mtime_ns), int(st.st_size), int(st.st_ino))


def detect_format_from_ua(user_agent: str) -> str:
    """Detect subscription output format from client User-Agent when ?format= is omitted."""
    ua = str(user_agent or "").lower()
    if "surge" in ua:
        return "surge"
    if "loon" in ua:
        return "loon"
    if "shadowrocket" in ua:
        return "shadowrocket"
    if any(tok in ua for tok in ("clash", "mihomo", "stash", "flclash", "verge")):
        return "clash"
    if any(tok in ua for tok in ("sing-box", "singbox", "sfa", "sfi", "sfm", "hiddify", "karing", "relaybox")):
        return "singbox"
    return "v2rayn"


def _encode_profile_title(title: str) -> str:
    clean = str(title or "relay-box").replace("\r", " ").replace("\n", " ").strip() or "relay-box"
    encoded = base64.b64encode(clean.encode("utf-8")).decode("ascii")
    return f"base64:{encoded}"


class _PayloadCache:
    """Thread-safe LRU file payload cache with pre-gzipped bytes invalidated by (mtime_ns, size, ino)."""

    def __init__(self, max_entries: int = MAX_PAYLOAD_CACHE_ENTRIES) -> None:
        self.max_entries = max(1, max_entries)
        self._lock = threading.Lock()
        self._entries: OrderedDict[Path, tuple[tuple[int, int, int], bytes, bytes | None, str]] = OrderedDict()

    def read_bundle(self, path: Path) -> tuple[bytes, bytes | None, str] | None:
        sig = _file_sig(path)
        if sig is None:
            with self._lock:
                self._entries.pop(path, None)
            return None
        with self._lock:
            cached = self._entries.get(path)
            if cached is not None and cached[0] == sig:
                self._entries.move_to_end(path)
                return cached[1], cached[2], cached[3]
        try:
            payload = path.read_bytes()
        except OSError:
            return None
        digest = hashlib.sha256(payload).hexdigest()[:16]
        gz_payload: bytes | None = None
        if len(payload) >= _GZIP_MIN_BYTES:
            compressed = compress_gzip_bytes(payload, compresslevel=6)
            if len(compressed) < len(payload):
                gz_payload = compressed
        with self._lock:
            self._entries[path] = (sig, payload, gz_payload, digest)
            self._entries.move_to_end(path)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
        return payload, gz_payload, digest

    def read_with_sig(self, path: Path) -> tuple[bytes, str] | None:
        entry = self.read_bundle(path)
        return (entry[0], entry[2]) if entry is not None else None

    def read(self, path: Path) -> bytes | None:
        entry = self.read_bundle(path)
        return entry[0] if entry is not None else None


class _UsageCache:
    """Thread-safe cache for monthly subscription usage invalidated by DB/WAL file sig & month."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self._db_path = data_dir / METRICS_DB_FILENAME
        self._wal_path = data_dir / f"{METRICS_DB_FILENAME}-wal"
        self._lock = threading.Lock()
        self._last_sig: tuple[tuple[int, int, int] | None, tuple[int, int, int] | None, str] = (
            None,
            None,
            "",
        )
        self._last_loaded_at = 0.0
        self._usage_map: dict[str, dict[str, int]] = {}

    def get(self, sub_id: str) -> tuple[int, int]:
        mk = current_month_key()
        now = time.monotonic()
        sig = (_file_sig(self._db_path), _file_sig(self._wal_path), mk)
        with self._lock:
            if sig == self._last_sig and (now - self._last_loaded_at) < USAGE_CACHE_MAX_TTL:
                entry = self._usage_map.get(sub_id)
                return (int(entry["upload_bytes"]), int(entry["download_bytes"])) if entry else (0, 0)
        if sig[0] is None:
            usage_map: dict[str, dict[str, int]] = {}
        else:
            try:
                usage_map = get_all_sub_usage(self.data_dir, month_key=mk)
            except Exception:
                usage_map = {}
        with self._lock:
            self._last_sig = sig
            self._last_loaded_at = now
            self._usage_map = usage_map
            entry = usage_map.get(sub_id)
            return (int(entry["upload_bytes"]), int(entry["download_bytes"])) if entry else (0, 0)


def build_ssl_context(cert_path: Path, key_path: Path) -> ssl.SSLContext | None:
    """Create a hardened TLS 1.2+ SSLContext if both cert and key files exist and are non-empty."""
    if _file_sig(cert_path) is None or _file_sig(key_path) is None:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    for opt_name in (
        "OP_NO_COMPRESSION",
        "OP_CIPHER_SERVER_PREFERENCE",
        "OP_SINGLE_DH_USE",
        "OP_SINGLE_ECDH_USE",
    ):
        opt = getattr(ssl, opt_name, 0)
        if opt:
            ctx.options |= opt
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


class CertReloader:
    """Thread-safe lazy TLS certificate reloader triggered by file (mtime_ns, size) changes."""

    def __init__(
        self,
        cert_path: Path,
        key_path: Path,
        check_interval: float = 5.0,
        *,
        tls_state_path: Path | None = None,
    ) -> None:
        self.cert_path = cert_path
        self.key_path = key_path
        self.tls_state_path = tls_state_path
        self.check_interval = check_interval
        self._lock = threading.Lock()
        self._last_check = 0.0
        self._last_sig: tuple[
            tuple[int, int, int] | None,
            tuple[int, int, int] | None,
            tuple[int, int, int] | None,
        ] = (
            None,
            None,
            None,
        )
        self._ssl_context: ssl.SSLContext | None = None
        self.refresh(force=True)

    def _is_sub_https_enabled(self) -> bool:
        if self.tls_state_path is None:
            return True
        if not self.tls_state_path.is_file():
            return False
        try:
            raw = json.loads(self.tls_state_path.read_text(encoding="utf-8"))
            return bool(isinstance(raw, dict) and raw.get("sub_https", False))
        except (OSError, json.JSONDecodeError):
            return False

    def refresh(self, *, force: bool = False) -> ssl.SSLContext | None:
        now = time.monotonic()
        if not force and (now - self._last_check) < self.check_interval:
            return self._ssl_context

        with self._lock:
            now = time.monotonic()
            if not force and (now - self._last_check) < self.check_interval:
                return self._ssl_context
            self._last_check = now

            state_sig = _file_sig(self.tls_state_path) if self.tls_state_path is not None else None
            sig = (_file_sig(self.cert_path), _file_sig(self.key_path), state_sig)
            if sig == self._last_sig and not force:
                return self._ssl_context

            if not self._is_sub_https_enabled():
                if self._ssl_context is not None:
                    print("[sub_server] Subscription HTTPS disabled; switching to HTTP mode", flush=True)
                self._ssl_context = None
                self._last_sig = sig
                return None

            if sig[0] is None or sig[1] is None:
                if self._ssl_context is not None:
                    print(
                        "[sub_server] TLS certs removed or empty; falling back to HTTP mode",
                        flush=True,
                    )
                self._ssl_context = None
                self._last_sig = sig
                return None

            try:
                new_ctx = build_ssl_context(self.cert_path, self.key_path)
            except Exception as exc:
                print(
                    f"[sub_server] Warning: failed to reload TLS certs ({exc}); keeping previous context",
                    file=sys.stderr,
                    flush=True,
                )
                return self._ssl_context

            was_enabled = self._ssl_context is not None
            self._ssl_context = new_ctx
            self._last_sig = sig
            if not force:
                action = "reloaded" if was_enabled else "enabled"
                print(f"[sub_server] TLS certificate {action} automatically", flush=True)
            return self._ssl_context

    def get_context(self) -> ssl.SSLContext | None:
        return self.refresh(force=False)


class ReusableThreadingHTTPServer(PooledHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass,
        cert_reloader: CertReloader,
        *,
        max_concurrent: int = MAX_CONCURRENT_REQUESTS,
    ) -> None:
        self.cert_reloader = cert_reloader
        super().__init__(
            server_address,
            RequestHandlerClass,
            max_concurrent=max_concurrent,
            worker_prefix="sub",
        )

    def is_tls_active(self) -> bool:
        return self.cert_reloader.get_context() is not None

    def finish_request(self, request, client_address) -> None:
        request.settimeout(8)
        set_tcp_nodelay(request)
        ssl_context = self.cert_reloader.get_context()
        if ssl_context is not None:
            try:
                wrapped = ssl_context.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError):
                try:
                    request.close()
                except OSError:
                    pass
                return
            try:
                HTTPServer.finish_request(self, wrapped, client_address)
            finally:
                try:
                    wrapped.close()
                except OSError:
                    pass
            return
        HTTPServer.finish_request(self, request, client_address)


FORMAT_SPECS: dict[str, tuple[str, str, str]] = {
    "v2rayn": ("sub.txt", "text/plain; charset=utf-8", "txt"),
    "shadowrocket": ("sub.txt", "text/plain; charset=utf-8", "txt"),
    "clash": ("sub_clash.yaml", "text/yaml; charset=utf-8", "yaml"),
    "mihomo": ("sub_clash.yaml", "text/yaml; charset=utf-8", "yaml"),
    "yaml": ("sub_clash.yaml", "text/yaml; charset=utf-8", "yaml"),
    "singbox": ("sub_singbox.json", "application/json; charset=utf-8", "json"),
    "sing-box": ("sub_singbox.json", "application/json; charset=utf-8", "json"),
    "json": ("sub_singbox.json", "application/json; charset=utf-8", "json"),
    "surge": ("sub_surge.conf", "text/plain; charset=utf-8", "conf"),
    "loon": ("sub_loon.conf", "text/plain; charset=utf-8", "conf"),
}


def _precompute_route_meta(
    sub_id: str,
    display_name: str,
    expires_at: str,
    limit_gb: float,
) -> tuple[str, str, int, int]:
    safe_id = _SAFE_FILENAME_RE.sub("", sub_id) or "default"
    profile_title_hdr = _encode_profile_title(display_name)
    total_bytes = int(limit_gb * 1024 * 1024 * 1024) if limit_gb > 0 else 0
    expire_ts = 0
    if expires_at:
        try:
            exp_dt = parse_expires_at(expires_at)
            expire_ts = int(exp_dt.timestamp()) if exp_dt is not None else 0
        except ValueError:
            expire_ts = 0
    return safe_id, profile_title_hdr, total_bytes, expire_ts


class SubRegistryReloader:
    """Thread-safe lazy multi-token registry reloaded when public_inbound.json or federation.json changes."""

    def __init__(self, public_inbound_path: Path, data_dir: Path, check_interval: float = 2.0) -> None:
        self.public_inbound_path = public_inbound_path
        self.federation_path = data_dir / FEDERATION_FILE
        self.data_dir = data_dir
        self.check_interval = check_interval
        self._lock = threading.Lock()
        self._last_check = 0.0
        self._last_sig: tuple[tuple[int, int, int] | None, tuple[int, int, int] | None] | None = None
        self._routes: list[tuple[str, Path, str, str, str, int, int, str]] = []
        self._fed_paths: set[str] = set()
        self._expose_status: bool = False
        self._portal_enabled: bool = False
        self._portal_routes: list[tuple[str, dict[str, object]]] = []
        self.refresh(force=True)

    def refresh(self, *, force: bool = False) -> list[tuple[str, Path, str, str, str, int, int, str]]:
        now = time.monotonic()
        if not force and (now - self._last_check) < self.check_interval:
            return self._routes
        with self._lock:
            now = time.monotonic()
            if not force and (now - self._last_check) < self.check_interval:
                return self._routes
            self._last_check = now
            pub_sig = _file_sig(self.public_inbound_path)
            fed_sig = _file_sig(self.federation_path)
            sig = (pub_sig, fed_sig)
            if sig == self._last_sig and not force:
                return self._routes
            if pub_sig is None and fed_sig is None:
                self._routes = []
                self._fed_paths = set()
                self._expose_status = False
                self._portal_routes = []
                self._portal_enabled = False
                self._last_sig = sig
                return self._routes
            try:
                routes: list[tuple[str, Path, str, str, str, int, int, str]] = []
                portal_routes: list[tuple[str, dict[str, object]]] = []
                fed_paths: set[str] = set()
                used_tokens: set[str] = set()
                portal_enabled = False
                pub_domain = ""
                pub_sub_port = 0
                if pub_sig is not None:
                    pub = json.loads(self.public_inbound_path.read_text(encoding="utf-8"))
                    portal_enabled = bool(pub.get("portal_enabled", False))
                    pub_domain = str(pub.get("domain") or "").strip()
                    if any(ch in pub_domain for ch in "\r\n\x00 /\\"):
                        pub_domain = ""
                    try:
                        pub_sub_port = int(pub.get("sub_port") or 0)
                        if not (1 <= pub_sub_port <= 65535):
                            pub_sub_port = 0
                    except (TypeError, ValueError):
                        pub_sub_port = 0
                    default_tok = str(pub.get("sub_token") or "").strip()
                    if default_tok:
                        used_tokens.add(default_tok)
                        safe_id, p_title, total_b, exp_ts = _precompute_route_meta("default", "relay-box", "", 0.0)
                        routes.append((f"/sub/{default_tok}", self.data_dir, "default", safe_id, p_title, total_b, exp_ts, "relay-box"))
                        portal_routes.append((
                            f"/portal/{default_tok}",
                            {
                                "sub_id": "default",
                                "token": default_tok,
                                "name": "relay-box",
                                "enabled": True,
                                "disabled_reason": "",
                                "expires_at": "",
                                "limit_bytes": 0,
                                "domain": pub_domain,
                                "sub_port": pub_sub_port,
                            },
                        ))
                    subs_root = self.data_dir / "subs"
                    subs_root_resolved = subs_root.resolve()
                    for sub in pub.get("subscriptions") or []:
                        if not isinstance(sub, dict):
                            continue
                        sub_id = str(sub.get("id") or "").strip()
                        tok = str(sub.get("token") or "").strip()
                        display_name = str(sub.get("name") or sub_id).strip() or sub_id
                        expires_at = str(sub.get("expires_at") or "").strip()
                        enabled = bool(sub.get("enabled", True))
                        disabled_reason = str(sub.get("disabled_reason") or "").strip()
                        try:
                            limit_gb = max(0.0, float(sub.get("traffic_limit_gb") or 0.0))
                        except (TypeError, ValueError):
                            limit_gb = 0.0
                        if sub_id and tok and _SUB_ID_RE.match(sub_id):
                            used_tokens.add(tok)
                            portal_routes.append((
                                f"/portal/{tok}",
                                {
                                    "sub_id": sub_id,
                                    "token": tok,
                                    "name": display_name,
                                    "enabled": enabled,
                                    "disabled_reason": disabled_reason,
                                    "expires_at": expires_at,
                                    "limit_bytes": int(limit_gb * 1024 * 1024 * 1024) if limit_gb > 0 else 0,
                                    "domain": pub_domain,
                                    "sub_port": pub_sub_port,
                                },
                            ))
                            if enabled:
                                candidate_dir = subs_root / sub_id
                                if candidate_dir.resolve().parent == subs_root_resolved:
                                    safe_id, p_title, total_b, exp_ts = _precompute_route_meta(
                                        sub_id, display_name, expires_at, limit_gb
                                    )
                                    routes.append((f"/sub/{tok}", candidate_dir, sub_id, safe_id, p_title, total_b, exp_ts, display_name))

                expose_status = False
                if fed_sig is not None:
                    try:
                        fed = json.loads(self.federation_path.read_text(encoding="utf-8"))
                        if isinstance(fed, dict):
                            expose_status = bool(fed.get("expose_status", False))
                            fed_enabled = bool(fed.get("enabled", False))
                            fed_tok = str(fed.get("fed_token") or "").strip()
                            if fed_enabled and fed_tok:
                                if fed_tok in used_tokens:
                                    print(
                                        "[sub_server] Warning: federation fed_token collides with an existing subscription token; ignoring",
                                        file=sys.stderr,
                                        flush=True,
                                    )
                                else:
                                    fed_dir = self.data_dir / FEDERATION_DIR
                                    fed_path = f"/sub/{fed_tok}"
                                    safe_id, p_title, total_b, exp_ts = _precompute_route_meta(
                                        "federation", "relay-box Federation", "", 0.0
                                    )
                                    routes.append((fed_path, fed_dir, "federation", safe_id, p_title, total_b, exp_ts, "relay-box Federation"))
                                    fed_paths.add(fed_path)
                                    portal_routes.append((
                                        f"/portal/{fed_tok}",
                                        {
                                            "sub_id": "federation",
                                            "token": fed_tok,
                                            "name": "relay-box Federation",
                                            "enabled": True,
                                            "disabled_reason": "",
                                            "expires_at": "",
                                            "limit_bytes": 0,
                                            "domain": pub_domain,
                                            "sub_port": pub_sub_port,
                                        },
                                    ))
                    except Exception as exc:
                        print(
                            f"[sub_server] Warning: failed to reload federation.json ({exc})",
                            file=sys.stderr,
                            flush=True,
                        )

                self._routes = routes
                self._fed_paths = fed_paths
                self._expose_status = expose_status
                self._portal_enabled = portal_enabled
                self._portal_routes = portal_routes
                self._last_sig = sig
            except Exception as exc:
                print(
                    f"[sub_server] Warning: failed to reload subscription registry ({exc})",
                    file=sys.stderr,
                    flush=True,
                )
            return self._routes

    def resolve_entry(self, req_path: str) -> tuple[Path, str, str, str, int, int, str] | None:
        routes = self.refresh(force=False)
        matched: tuple[Path, str, str, str, int, int, str] | None = None
        for expected_path, base_dir, sub_id, safe_id, p_title, total_b, exp_ts, display_name in routes:
            if hmac.compare_digest(req_path, expected_path):
                matched = (base_dir, sub_id, safe_id, p_title, total_b, exp_ts, display_name)
        return matched

    def is_federation_route(self, req_path: str) -> bool:
        self.refresh(force=False)
        matched = False
        for fed_path in self._fed_paths:
            if hmac.compare_digest(req_path, fed_path):
                matched = True
        return matched

    def is_expose_status_enabled(self) -> bool:
        self.refresh(force=False)
        return self._expose_status

    def resolve(self, req_path: str) -> Path | None:
        entry = self.resolve_entry(req_path)
        return entry[0] if entry is not None else None

    def resolve_portal(self, req_path: str) -> dict[str, object] | None:
        self.refresh(force=False)
        if not self._portal_enabled:
            return None
        matched: dict[str, object] | None = None
        for expected_path, meta in self._portal_routes:
            if hmac.compare_digest(req_path, expected_path):
                matched = meta
        return matched


def make_handler(
    expected_path: str,
    sub_path: Path,
    *,
    registry_reloader: SubRegistryReloader | None = None,
):
    data_dir = sub_path.parent
    payload_cache = _PayloadCache()
    usage_cache = _UsageCache(data_dir)
    fed_status_limiter = BearerFailureRateLimiter()
    default_entry = (
        data_dir,
        "default",
        *_precompute_route_meta("default", "relay-box", "", 0.0),
        "relay-box",
    )

    class SubscriptionHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        server_version = ""
        sys_version = ""
        _req_count = 0

        def _security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'")
            if isinstance(self.connection, ssl.SSLSocket):
                self.send_header("Strict-Transport-Security", "max-age=31536000")

        def _enforce_tls_transport(self) -> bool:
            tls_checker = getattr(self.server, "is_tls_active", None)
            if tls_checker is None:
                return True
            tls_active = bool(tls_checker())
            is_ssl = isinstance(self.connection, ssl.SSLSocket)
            if tls_active and not is_ssl:
                self.close_connection = True
                self.send_response(426)
                self._security_headers()
                self.send_header("Upgrade", "TLS/1.2")
                self.send_header("Connection", "close")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return False
            if not tls_active and is_ssl:
                self.close_connection = True
            return True

        def _handle(self, send_body: bool) -> None:
            self._req_count += 1
            if self._req_count >= _MAX_KEEPALIVE_REQUESTS:
                self.close_connection = True
            if self.headers.get("Transfer-Encoding") or (self.headers.get("Content-Length") or "0").strip() not in {"", "0"}:
                self.close_connection = True
            if not self._enforce_tls_transport():
                return
            parsed = urlsplit(self.path)
            req_path = parsed.path
            if req_path == "/fed-status":
                if registry_reloader is None or not registry_reloader.is_expose_status_enabled():
                    self.send_response(404)
                    self._security_headers()
                    self.send_header("Content-Length", "0")
                    if self.close_connection:
                        self.send_header("Connection", "close")
                    self.end_headers()
                    return
                client_ip = self.client_address[0] if self.client_address else "unknown"
                blocked, retry_after = fed_status_limiter.check(client_ip)
                if blocked:
                    body = json.dumps({"error": "Too many invalid bearer token attempts"}).encode("utf-8")
                    self.send_response(429)
                    self._security_headers()
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Retry-After", str(retry_after))
                    self.send_header("Content-Length", str(len(body)))
                    if self.close_connection:
                        self.send_header("Connection", "close")
                    self.end_headers()
                    if send_body:
                        self.wfile.write(body)
                    return
                from app.prometheus_metrics import verify_metrics_token

                auth_hdr = self.headers.get("Authorization", "")
                if not verify_metrics_token(data_dir, auth_hdr):
                    now_blocked, retry_after = fed_status_limiter.record_failure(client_ip)
                    if now_blocked:
                        body = json.dumps({"error": "Too many invalid bearer token attempts"}).encode("utf-8")
                        self.send_response(429)
                        self._security_headers()
                        self.send_header("Retry-After", str(retry_after))
                    else:
                        body = json.dumps({"error": "Unauthorized"}).encode("utf-8")
                        self.send_response(401)
                        self._security_headers()
                        self.send_header("WWW-Authenticate", "Bearer")
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(body)))
                    if self.close_connection:
                        self.send_header("Connection", "close")
                    self.end_headers()
                    if send_body:
                        self.wfile.write(body)
                    return
                fed_status_limiter.reset(client_ip)
                body = json.dumps(build_fed_status_payload(data_dir), ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self._security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                if self.close_connection:
                    self.send_header("Connection", "close")
                self.end_headers()
                if send_body:
                    self.wfile.write(body)
                return

            if registry_reloader is not None and req_path.startswith("/portal/"):
                portal_meta = registry_reloader.resolve_portal(req_path)
                if portal_meta is None:
                    self.send_response(404)
                    self._security_headers()
                    self.send_header("Content-Length", "0")
                    if self.close_connection:
                        self.send_header("Connection", "close")
                    self.end_headers()
                    return
                from app.portal import render_portal_html

                q_lang = ""
                if parsed.query:
                    vals = parse_qs(parsed.query).get("lang", [])
                    q_lang = (vals[0] if vals else "").strip().lower()
                if not q_lang:
                    q_lang = str(self.headers.get("Accept-Language") or "en").split(",", 1)[0]
                up_b, down_b = usage_cache.get(str(portal_meta["sub_id"]))
                scheme = "https" if isinstance(self.connection, ssl.SSLSocket) else "http"
                cfg_domain = str(portal_meta.get("domain") or "").strip()
                raw_cfg_port = portal_meta.get("sub_port")
                cfg_port = int(str(raw_cfg_port)) if raw_cfg_port else 0
                if cfg_domain:
                    url_host = format_url_host(cfg_domain)
                    if cfg_port and not (
                        (scheme == "https" and cfg_port == 443) or (scheme == "http" and cfg_port == 80)
                    ):
                        base_sub_url = f"{scheme}://{url_host}:{cfg_port}/sub/{portal_meta['token']}"
                    else:
                        base_sub_url = f"{scheme}://{url_host}/sub/{portal_meta['token']}"
                else:
                    srv_addr = self.server.server_address
                    listen_port = int(srv_addr[1]) if isinstance(srv_addr, tuple) else 0
                    base_sub_url = f"{scheme}://127.0.0.1:{listen_port}/sub/{portal_meta['token']}"
                html_bytes = render_portal_html(
                    name=str(portal_meta["name"]),
                    enabled=bool(portal_meta["enabled"]),
                    disabled_reason=str(portal_meta["disabled_reason"]),
                    upload_bytes=up_b,
                    download_bytes=down_b,
                    limit_bytes=int(str(portal_meta["limit_bytes"])),
                    expires_at=str(portal_meta["expires_at"]),
                    base_sub_url=base_sub_url,
                    lang=q_lang,
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; frame-ancestors 'none'",
                )
                if isinstance(self.connection, ssl.SSLSocket):
                    self.send_header("Strict-Transport-Security", "max-age=31536000")
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(html_bytes)))
                if self.close_connection:
                    self.send_header("Connection", "close")
                self.end_headers()
                if send_body:
                    self.wfile.write(html_bytes)
                return

            entry: tuple[Path, str, str, str, int, int, str] | None = None
            if registry_reloader is not None:
                entry = registry_reloader.resolve_entry(req_path)
            elif hmac.compare_digest(req_path, expected_path):
                entry = default_entry

            if entry is not None:
                base_dir, sub_id, safe_id, profile_title_hdr, total_bytes, expire_ts, display_name = entry
                is_fed = registry_reloader is not None and registry_reloader.is_federation_route(req_path)
                raw_fmt = ""
                if parsed.query:
                    fmt_values = parse_qs(parsed.query).get("format", [])
                    raw_fmt = (fmt_values[0] if fmt_values else "").strip().lower()
                fmt_key = raw_fmt or detect_format_from_ua(self.headers.get("User-Agent", ""))
                spec = FORMAT_SPECS.get(fmt_key)
                if spec is None:
                    self.send_response(400)
                    self._security_headers()
                    self.send_header("Content-Length", "0")
                    if self.close_connection:
                        self.send_header("Connection", "close")
                    self.end_headers()
                    return
                filename, content_type, ext = spec
                target_path = sub_path if (base_dir == data_dir and filename == "sub.txt") else (base_dir / filename)
                cached = payload_cache.read_bundle(target_path)
                if cached is None:
                    self.send_response(404)
                    self._security_headers()
                    self.send_header("Content-Length", "0")
                    if self.close_connection:
                        self.send_header("Connection", "close")
                    self.end_headers()
                    return
                raw_payload, gz_payload, payload_digest = cached
                up_bytes, down_bytes = usage_cache.get(sub_id)
                userinfo_val = (
                    f"upload={up_bytes}; download={down_bytes}; total={total_bytes}; expire={expire_ts}"
                )
                use_gzip = gz_payload is not None and accepts_gzip(self.headers.get("Accept-Encoding"))
                etag_raw = f"{payload_digest}|{userinfo_val}|{display_name}".encode()
                etag_base = hashlib.sha256(etag_raw).hexdigest()[:16]
                etag = f'"{etag_base}-gz"' if use_gzip else f'"{etag_base}"'
                if etag_matches(self.headers.get("If-None-Match"), etag):
                    self.send_response(304)
                    self._security_headers()
                    if is_fed:
                        self.send_header(FEDERATION_LOOP_HEADER, "1")
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Vary", "User-Agent, Accept-Encoding")
                    if self.close_connection:
                        self.send_header("Connection", "close")
                    self.end_headers()
                    return
                body = gz_payload if use_gzip and gz_payload is not None else raw_payload
                self.send_response(200)
                self._security_headers()
                if is_fed:
                    self.send_header(FEDERATION_LOOP_HEADER, "1")
                self.send_header("Content-Type", content_type)
                if use_gzip:
                    self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Vary", "User-Agent, Accept-Encoding")
                self.send_header("Profile-Update-Interval", "24")
                self.send_header("Profile-Title", profile_title_hdr)
                self.send_header("Subscription-Userinfo", userinfo_val)
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="relay-box-{safe_id}.{ext}"',
                )
                if self.close_connection:
                    self.send_header("Connection", "close")
                self.end_headers()
                if send_body:
                    self.wfile.write(body)
                return

            self.send_response(404)
            self._security_headers()
            self.send_header("Content-Length", "0")
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()

        def do_GET(self) -> None:
            self._handle(send_body=True)

        def do_HEAD(self) -> None:
            self._handle(send_body=False)

        def log_message(self, fmt: str, *args: object) -> None:
            raw_path = getattr(self, "path", "")
            addr = self.address_string()
            if raw_path:
                req_path = urlsplit(raw_path).path
                if req_path.startswith("/sub/"):
                    safe_path = "/sub/<redacted>"
                elif req_path.startswith("/portal/"):
                    safe_path = "/portal/<redacted>"
                else:
                    safe_path = req_path
                cmd = getattr(self, "command", "-")
                status = args[1] if len(args) > 1 else "-"
                sys.stdout.write(f"[sub_server] {addr} {cmd} {safe_path} -> {status}\n")
            else:
                try:
                    msg = fmt % args if args else str(fmt)
                except Exception:
                    msg = str(fmt)
                msg = SUB_TOKEN_RE.sub("/sub/<redacted>", msg)
                sys.stdout.write(f"[sub_server] {addr} {msg}\n")
            sys.stdout.flush()

    return SubscriptionHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve relay-box subscriptions over HTTP or HTTPS.")
    parser.add_argument("--data-dir", type=Path, default=None, help="Runtime data directory")
    parser.add_argument("--port", type=int, default=None, help="Override listen port")
    parser.add_argument("--cert", type=Path, default=None, help="Override TLS fullchain certificate path")
    parser.add_argument("--key", type=Path, default=None, help="Override TLS private key path")
    parser.add_argument("--check-interval", type=float, default=2.0, help="TLS cert/toggle reload check interval (s)")
    args = parser.parse_args()

    from app.settings import get_data_dir

    data_dir = get_data_dir(args.data_dir)
    public_inbound_path = data_dir / "public_inbound.json"
    sub_path = data_dir / "sub.txt"
    cert_path = args.cert or (data_dir / "certs" / "fullchain.pem")
    key_path = args.key or (data_dir / "certs" / "privkey.pem")
    tls_state_path = data_dir / "tls_state.json"

    default_port, token = load_sub_settings(public_inbound_path)
    listen_port = args.port if args.port is not None else default_port
    cert_reloader = CertReloader(
        cert_path,
        key_path,
        check_interval=args.check_interval,
        tls_state_path=tls_state_path,
    )
    registry_reloader = SubRegistryReloader(public_inbound_path, data_dir)
    expected_path = f"/sub/{token}"

    server = ReusableThreadingHTTPServer(
        ("0.0.0.0", listen_port),
        make_handler(expected_path, sub_path, registry_reloader=registry_reloader),
        cert_reloader=cert_reloader,
    )
    if cert_reloader.get_context() is not None:
        print(f"[sub_server] Listening on https://0.0.0.0:{listen_port} (TLS enabled, auto-reload on)", flush=True)
    elif cert_path.is_file() and key_path.is_file():
        print(f"[sub_server] Listening on http://0.0.0.0:{listen_port} (TLS disabled: sub_https=false)", flush=True)
    else:
        print(f"[sub_server] Listening on http://0.0.0.0:{listen_port} (TLS pending: watching {cert_path})", flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
