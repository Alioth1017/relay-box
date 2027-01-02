"""Embedded Web Admin HTTP server providing REST APIs and static SPA UI."""

from __future__ import annotations

import argparse
import contextlib
import hmac
import json
import re
import signal
import socket
import ssl
import sys
import threading
import time
from dataclasses import dataclass
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from app.acme_manager import (
    AcmeJobBusyError,
    load_tls_state,
    parse_cert_info,
)
from app.admin_auth import (
    ADMIN_LOCKOUT_FILE,
    MAX_REVOKED_SESSIONS,
    SESSION_TTL_SECONDS,
    SSO_LOGGED_OUT_COOKIE_NAME,
    DesktopExchangeStore,
    LoginRateLimiter,
    clear_revoked_sessions_file,
    ensure_admin_credentials,
    extract_client_ip,
    get_password_source,
    hash_session_token,
    is_ip_trusted,
    is_strict_loopback_host,
    issue_session,
    load_desktop_auth_token,
    load_revoked_sessions,
    load_sso_config,
    normalize_ip_str,
    parse_forwarded_proto,
    parse_sso_user_header,
    rotate_session_secret,
    save_revoked_sessions,
    verify_session_claims,
)
from app.admin_helpers import (
    StaticAssetCache,
    accepts_gzip,
    compress_gzip_bytes,
    etag_matches,
)
from app.admin_helpers import is_allowed_admin_host as _is_allowed_admin_host
from app.admin_helpers import is_allowed_redirect_host as _is_allowed_redirect_host
from app.admin_helpers import is_same_origin as _is_same_origin
from app.admin_helpers import probe_reality_sni as _probe_reality_sni  # noqa: F401
from app.audit_log import record_audit_event
from app.backup_sync import get_backup_sync_public_config
from app.builder import sync_lock
from app.clash_client import get_connections as clash_get_connections  # noqa: F401
from app.clash_client import get_proxies as clash_get_proxies  # noqa: F401
from app.clash_client import measure_delay as clash_measure_delay  # noqa: F401
from app.clash_client import select_proxy as clash_select_proxy  # noqa: F401
from app.cli import run_doctor_checks
from app.federation import BearerFailureRateLimiter
from app.health_guard import HealthGuard
from app.http_utils import PooledHTTPServer, set_tcp_nodelay
from app.platform_compat import is_pid_alive
from app.quota_store import TrafficCollector
from app.routes import (
    AuthRoutesMixin,
    BackupRoutesMixin,
    FederationRoutesMixin,
    SettingsRoutesMixin,
    SubscriptionRoutesMixin,
    TelemetryRoutesMixin,
    TlsRoutesMixin,
)
from app.settings import (
    get_admin_host,
    get_admin_port,
    get_data_dir,
    get_pid_file,
    get_runtime_dir,
    get_sing_box_bin,
    redact_sensitive_text,
)
from app.sub_server import CertReloader
from app.supervisor_control import notify_supervisor
from app.totp import get_totp_status

WEB_DIR = Path(__file__).resolve().parent / "web"
SESSION_COOKIE_NAME = "relay_session"
MAX_BODY_BYTES = 1 * 1024 * 1024
_MAX_CUSTOM_SUBS = 50
_SUB_TOKEN_VALUE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_SHORT_ID_RE = re.compile(r"^[0-9a-fA-F]{1,16}$")
_SUB_ITEM_PATH_RE = re.compile(r"^/api/subscriptions/([A-Za-z0-9_-]+)$")
_SUB_ROTATE_PATH_RE = re.compile(r"^/api/subscriptions/([A-Za-z0-9_-]+)/rotate$")
_CONN_ITEM_PATH_RE = re.compile(r"^/api/connections/([^/]+)$")
_HISTORY_DIFF_PATH_RE = re.compile(r"^/api/settings/history/([0-9]{8}T[0-9]{6}Z-[0-9a-f]{6})/diff$")
_HISTORY_ROLLBACK_PATH_RE = re.compile(r"^/api/settings/history/([0-9]{8}T[0-9]{6}Z-[0-9a-f]{6})/rollback$")
_REGION_NODES_PATH_RE = re.compile(r"^/api/regions/([a-z0-9][a-z0-9_-]*)/nodes$")
_STATIC_CACHE = StaticAssetCache(WEB_DIR)
_ALLOWED_DISABLED_REASONS = frozenset({"", "expired", "quota_exceeded"})

STATIC_FILES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/i18n.js": ("i18n.js", "application/javascript; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/js/core.mjs": ("js/core.mjs", "application/javascript; charset=utf-8"),
    "/js/dashboard.mjs": ("js/dashboard.mjs", "application/javascript; charset=utf-8"),
    "/js/regions.mjs": ("js/regions.mjs", "application/javascript; charset=utf-8"),
    "/js/export.mjs": ("js/export.mjs", "application/javascript; charset=utf-8"),
    "/js/tls.mjs": ("js/tls.mjs", "application/javascript; charset=utf-8"),
    "/js/history.mjs": ("js/history.mjs", "application/javascript; charset=utf-8"),
    "/js/federation.mjs": ("js/federation.mjs", "application/javascript; charset=utf-8"),
    "/js/version.mjs": ("js/version.mjs", "application/javascript; charset=utf-8"),
    "/js/wg_import.mjs": ("js/wg_import.mjs", "application/javascript; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/favicon.ico": ("favicon.ico", "image/x-icon"),
    "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png"),
}

_IMMUTABLE_STATIC_PATHS = frozenset({"/favicon.svg", "/favicon.ico", "/apple-touch-icon.png"})
_MAX_KEEPALIVE_REQUESTS = 100


def _redact(text: str) -> str:
    return redact_sensitive_text(text)


_DESKTOP_FORBIDDEN_PROXY_HEADERS = (
    "X-Forwarded-For",
    "Forwarded",
    "X-Real-IP",
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
)

_SIGNUM_TO_ACTION: dict[int, str] = {}
for _sig_name, _act in (
    ("SIGUSR1", "reload_singbox"),
    ("SIGUSR2", "full_reload"),
    ("SIGHUP", "resync"),
    ("SIGTERM", "shutdown"),
):
    _sig_obj = getattr(signal, _sig_name, None)
    if _sig_obj is not None:
        _SIGNUM_TO_ACTION[int(_sig_obj)] = _act


def _read_supervisor_pid() -> int | None:
    pid_file = get_pid_file()
    if not pid_file.is_file():
        return None
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
    except (ValueError, OSError):
        return None
    return pid if is_pid_alive(pid) else None


def _signal_supervisor(action_or_signum: str | int) -> bool:
    if isinstance(action_or_signum, str):
        action = action_or_signum
    else:
        action = _SIGNUM_TO_ACTION.get(int(action_or_signum), "")
        if not action:
            return False
    return notify_supervisor(
        action,
        runtime_dir=get_runtime_dir(),
        pid_file=get_pid_file(),
    )


def _parse_cert_info(data_dir: Path) -> dict[str, Any]:
    return parse_cert_info(data_dir)


def _validate_secret_map(raw_map: Any, label: str, msg_fn) -> dict[str, str]:
    if raw_map is None:
        return {}
    if not isinstance(raw_map, dict):
        raise ValueError(msg_fn(f"备份中的 {label} 必须是对象", f"Backup {label} must be an object"))
    if len(raw_map) > 200:
        raise ValueError(msg_fn(f"备份中的 {label} 条目过多（上限 200）", f"Backup {label} exceeds 200 entries"))
    out: dict[str, str] = {}
    for k, v in raw_map.items():
        if not isinstance(k, str) or not isinstance(v, str) or not v:
            continue
        if len(k) > 128 or any(ch in k for ch in ("\r", "\n", "\x00")):
            raise ValueError(msg_fn(f"备份中的 {label} 键名无效", f"Invalid key in backup {label}"))
        if len(v) > 128 or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in v):
            raise ValueError(msg_fn(f"备份中的 {label}[{k!r}] 格式无效", f"Invalid value in backup {label}[{k!r}]"))
        out[k] = v
    return out


def _file_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return (int(st.st_mtime_ns), int(st.st_size), int(st.st_ino))


def _encode_json_pair(payload: dict[str, Any]) -> tuple[bytes, bytes | None]:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    gz: bytes | None = None
    if len(raw) >= 1024:
        compressed = compress_gzip_bytes(raw, compresslevel=5)
        if len(compressed) < len(raw):
            gz = compressed
    return raw, gz


@dataclass(frozen=True)
class _ProxyContext:
    trusted_peer: bool
    smuggled: bool
    smuggle_reason: str
    forwarded_proto: str | None
    sso_user: str | None
    sso_allowed: bool
    effective_client_ip: str


class AdminState:
    def __init__(self, data_dir: Path, sing_box_bin: Path, admin_host: str = "") -> None:
        self.data_dir = data_dir
        self.sing_box_bin = sing_box_bin
        self.admin_host = admin_host
        creds = ensure_admin_credentials(data_dir)
        self.session_secret = str(creds["session_secret"])
        self.sso_config = load_sso_config(log_warnings=True)
        self.desktop_auth_token = load_desktop_auth_token(admin_host)
        self.desktop_exchange_store = DesktopExchangeStore()
        self.rate_limiter = LoginRateLimiter(state_path=data_dir / ADMIN_LOCKOUT_FILE)
        self.metrics_rate_limiter = BearerFailureRateLimiter()
        self.mutation_lock = threading.Lock()
        self.sse_sem = threading.BoundedSemaphore(4)
        self.collector = TrafficCollector()
        self.health_guard = HealthGuard()
        self.cache_lock = threading.Lock()
        self.export_cache: dict[tuple[Any, ...], tuple[bytes, bytes | None]] = {}
        self.logs_cache: dict[tuple[tuple[int, int, int] | None, int, str], tuple[bytes, bytes | None]] = {}
        self.config_upstreams_cache: tuple[
            tuple[tuple[int, int, int] | None, tuple[int, int, int] | None],
            list[dict[str, Any]],
        ] | None = None
        self.revoked_lock = threading.Lock()
        self._revoked_persist_lock = threading.Lock()
        self._revoked_gen = 0
        self._persisted_gen = 0
        self.revoked_sessions: dict[str, int] = load_revoked_sessions(data_dir)

    def _persist_revoked_snapshot(self, gen: int, snapshot: dict[str, int]) -> None:
        with self._revoked_persist_lock:
            if gen < self._persisted_gen:
                return
            try:
                save_revoked_sessions(self.data_dir, snapshot)
            except OSError as exc:
                sys.stderr.write(f"[admin] WARNING: Failed to persist revoked sessions: {exc}\n")
                sys.stderr.flush()
            else:
                self._persisted_gen = gen

    def clear_revoked_sessions(self) -> None:
        with self.revoked_lock:
            self.revoked_sessions.clear()
            self._revoked_gen += 1
            gen = self._revoked_gen
        with self._revoked_persist_lock:
            if gen >= self._persisted_gen:
                clear_revoked_sessions_file(self.data_dir)
                self._persisted_gen = gen

    def revoke_session_token(self, cookie_value: str, exp: int | None = None) -> None:
        if not cookie_value:
            return
        digest = hash_session_token(cookie_value)
        now = int(time.time())
        max_exp = now + SESSION_TTL_SECONDS
        if exp is None or isinstance(exp, bool):
            clamped_exp = max_exp
        else:
            try:
                clamped_exp = min(int(exp), max_exp)
            except (TypeError, ValueError):
                clamped_exp = max_exp
        if clamped_exp < now:
            return
        overflow = False
        gen = 0
        snapshot: dict[str, int] = {}
        with self.revoked_lock:
            expired = [k for k, v in self.revoked_sessions.items() if v < now]
            for k in expired:
                self.revoked_sessions.pop(k, None)
            if digest not in self.revoked_sessions and len(self.revoked_sessions) >= MAX_REVOKED_SESSIONS:
                overflow = True
            else:
                self.revoked_sessions[digest] = clamped_exp
                self._revoked_gen += 1
                gen = self._revoked_gen
                snapshot = dict(self.revoked_sessions)
        if overflow:
            with self._revoked_persist_lock:
                still_full = False
                with self.revoked_lock:
                    cur_now = int(time.time())
                    expired = [k for k, v in self.revoked_sessions.items() if v < cur_now]
                    for k in expired:
                        self.revoked_sessions.pop(k, None)
                    still_full = (
                        digest not in self.revoked_sessions
                        and len(self.revoked_sessions) >= MAX_REVOKED_SESSIONS
                    )
                if not still_full:
                    with self.revoked_lock:
                        self.revoked_sessions[digest] = clamped_exp
                        self._revoked_gen += 1
                        gen = self._revoked_gen
                        snapshot = dict(self.revoked_sessions)
                    if gen > self._persisted_gen:
                        try:
                            save_revoked_sessions(self.data_dir, snapshot)
                            self._persisted_gen = gen
                        except OSError as exc:
                            sys.stderr.write(
                                f"[admin] WARNING: Failed to persist revoked sessions: {exc}\n"
                            )
                            sys.stderr.flush()
                    return
                sys.stderr.write(
                    f"[admin] WARNING: Revoked session table reached {MAX_REVOKED_SESSIONS} active entries; "
                    "rotating session_secret to invalidate all old sessions\n"
                )
                sys.stderr.flush()
                new_secret = rotate_session_secret(self.data_dir)
                self.session_secret = new_secret
                with self.revoked_lock:
                    self.revoked_sessions.clear()
                    self._revoked_gen += 1
                    clear_gen = self._revoked_gen
                clear_revoked_sessions_file(self.data_dir)
                self._persisted_gen = clear_gen
            return
        self._persist_revoked_snapshot(gen, snapshot)

    def is_session_revoked(self, cookie_value: str) -> bool:
        if not cookie_value:
            return False
        digest = hash_session_token(cookie_value)
        now = int(time.time())
        with self.revoked_lock:
            exp = self.revoked_sessions.get(digest)
            if exp is None:
                return False
            if exp < now:
                self.revoked_sessions.pop(digest, None)
                return False
            return True

    def is_setup_mode(self) -> bool:
        return not (self.data_dir / "settings.json").is_file() or not (
            self.data_dir / "config.json"
        ).is_file()

    @contextlib.contextmanager
    def mutation_guard(self):
        """Hold both in-process mutation lock and cross-process sync lock."""
        with self.mutation_lock, sync_lock(self.data_dir):
            yield


def make_admin_handler(state: AdminState):
    bound_state = state

    class AdminHandler(
        AuthRoutesMixin,
        SettingsRoutesMixin,
        SubscriptionRoutesMixin,
        TlsRoutesMixin,
        TelemetryRoutesMixin,
        BackupRoutesMixin,
        FederationRoutesMixin,
        BaseHTTPRequestHandler,
    ):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        server_version = ""
        sys_version = ""
        admin_state = bound_state
        _req_count = 0
        _body_consumed = False
        _proxy_ctx: _ProxyContext | None = None

        @property
        def state(self) -> AdminState:
            return self.admin_state

        @staticmethod
        def _srv() -> Any:
            return sys.modules[__name__]

        def _resolve_proxy_context(self) -> _ProxyContext:
            if self._proxy_ctx is not None:
                return self._proxy_ctx
            peer_ip = self.client_address[0] if self.client_address else ""
            sso_cfg = self.state.sso_config
            trusted_peer = is_ip_trusted(peer_ip, sso_cfg.trusted_proxies)
            if not trusted_peer:
                ctx = _ProxyContext(
                    trusted_peer=False,
                    smuggled=False,
                    smuggle_reason="",
                    forwarded_proto=None,
                    sso_user=None,
                    sso_allowed=False,
                    effective_client_ip=normalize_ip_str(peer_ip),
                )
                self._proxy_ctx = ctx
                return ctx

            smuggled = False
            smuggle_reason = ""
            forwarded_proto: str | None = None
            if sso_cfg.trust_proto:
                forwarded_proto, proto_err = parse_forwarded_proto(self.headers)
                if proto_err:
                    smuggled = True
                    smuggle_reason = "invalid_forwarded_proto"

            sso_user: str | None = None
            sso_allowed = False
            if sso_cfg.enabled:
                sso_user, user_err = parse_sso_user_header(self.headers, sso_cfg.user_header)
                if user_err:
                    smuggled = True
                    smuggle_reason = smuggle_reason or "invalid_sso_header"
                elif sso_user:
                    sso_allowed = sso_user.lower() in sso_cfg.allowed_users

            eff_ip = extract_client_ip(peer_ip, self.headers, sso_cfg.trusted_proxies)
            ctx = _ProxyContext(
                trusted_peer=True,
                smuggled=smuggled,
                smuggle_reason=smuggle_reason,
                forwarded_proto=forwarded_proto,
                sso_user=sso_user,
                sso_allowed=sso_allowed,
                effective_client_ip=eff_ip,
            )
            self._proxy_ctx = ctx
            return ctx

        def _is_trusted_proxy_peer(self) -> bool:
            return self._resolve_proxy_context().trusted_peer

        def _is_effective_https(self) -> bool:
            if isinstance(self.connection, ssl.SSLSocket):
                return True
            ctx = self._resolve_proxy_context()
            return bool(
                ctx.trusted_peer
                and not ctx.smuggled
                and self.state.sso_config.trust_proto
                and ctx.forwarded_proto == "https"
            )

        def _effective_client_ip(self) -> str:
            return self._resolve_proxy_context().effective_client_ip

        def _is_password_login_enabled(self) -> bool:
            sso_cfg = self.state.sso_config
            return not (sso_cfg.enabled and sso_cfg.disable_password_login)

        def _is_sso_logged_out(self) -> bool:
            cookie_header = self.headers.get("Cookie", "")
            if not cookie_header:
                return False
            jar = SimpleCookie()
            try:
                jar.load(cookie_header)
            except Exception:
                return False
            morsel = jar.get(SSO_LOGGED_OUT_COOKIE_NAME)
            return morsel is not None and morsel.value == "1"

        def _audit_actor(self) -> str:
            client_ip = self._effective_client_ip()
            claims = self._get_session_claims()
            if claims is not None and claims["auth"] == "sso" and claims["sub"]:
                return f"sso:{claims['sub']}@{client_ip}"
            return client_ip

        def _check_proxy_headers(self) -> bool:
            ctx = self._resolve_proxy_context()
            if ctx.smuggled:
                self.close_connection = True
                self._send_json(
                    403,
                    {
                        "error": self._msg(
                            "检测到异常或重复的代理请求头，已拒绝访问",
                            "Invalid or duplicate proxy header detected; request rejected",
                        )
                    },
                    compress=False,
                )
                return False
            return True

        def _security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'",
            )
            if self._is_effective_https():
                self.send_header("Strict-Transport-Security", "max-age=31536000")

        def _check_host_and_origin(self, *, is_mutation: bool) -> bool:
            self._req_count += 1
            if self._req_count >= _MAX_KEEPALIVE_REQUESTS:
                self.close_connection = True
            host_hdr = str(self.headers.get("Host") or "").strip()
            if not _is_allowed_admin_host(host_hdr, self.state.data_dir):
                self.close_connection = True
                self._send_json(
                    421,
                    {
                        "error": self._msg(
                            "未授权的 Host 访问请求（如需经反代或自定义域名访问，请设置 ADMIN_ALLOWED_HOSTS）",
                            "Disallowed Host header (configure domain or ADMIN_ALLOWED_HOSTS to allow)",
                        )
                    },
                    compress=False,
                )
                return False
            if is_mutation:
                sfs = str(self.headers.get("Sec-Fetch-Site") or "").strip().lower()
                if sfs == "cross-site":
                    self.close_connection = True
                    self._send_json(
                        403,
                        {
                            "error": self._msg(
                                "已拦截跨站请求",
                                "Cross-site request blocked",
                            )
                        },
                        compress=False,
                    )
                    return False
                origin_hdr = self.headers.get("Origin")
                if origin_hdr is not None and not _is_same_origin(
                    origin_hdr,
                    host_hdr,
                    is_https=self._is_effective_https(),
                ):
                    self.close_connection = True
                    self._send_json(
                        403,
                        {
                            "error": self._msg(
                                "Origin 来源校验失败，已拦截请求",
                                "Origin validation failed; request blocked",
                            )
                        },
                        compress=False,
                    )
                    return False
            return True

        def _accepts_gzip(self) -> bool:
            return accepts_gzip(self.headers.get("Accept-Encoding"))

        def _enforce_tls_transport(self) -> bool:
            tls_active = self.server.is_tls_active()
            is_ssl = isinstance(self.connection, ssl.SSLSocket)
            if tls_active and not is_ssl:
                if self._is_trusted_proxy_peer() and self._is_effective_https():
                    return True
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

        def _has_unread_request_body(self) -> bool:
            if self._body_consumed:
                return False
            if self.headers.get("Transfer-Encoding"):
                return True
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            return raw_len not in {"", "0"}

        def _send_preencoded_json(
            self,
            status: int,
            raw_body: bytes,
            gz_body: bytes | None,
            *,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            if self._has_unread_request_body():
                self.close_connection = True
            has_conn_hdr = bool(extra_headers and any(k.lower() == "connection" for k, _ in extra_headers))
            use_gzip = gz_body is not None and self._accepts_gzip()
            body = gz_body if use_gzip and gz_body is not None else raw_body
            self.send_response(status)
            self._security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            if gz_body is not None:
                self.send_header("Vary", "Accept-Encoding")
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            if self.close_connection and not has_conn_hdr:
                self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            *,
            extra_headers: list[tuple[str, str]] | None = None,
            compress: bool = True,
        ) -> None:
            if compress:
                raw_body, gz_body = _encode_json_pair(payload)
            else:
                raw_body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                gz_body = None
            self._send_preencoded_json(status, raw_body, gz_body, extra_headers=extra_headers)

        def _read_json_body(self, *, max_bytes: int = MAX_BODY_BYTES) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length") from exc
            if length < 0 or length > max_bytes:
                raise ValueError("Request body too large")
            if length == 0:
                self._body_consumed = True
                return {}
            data = self.rfile.read(length)
            self._body_consumed = True
            parsed = json.loads(data.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Request body must be a JSON object")
            return parsed

        def _drain_optional_body(self) -> None:
            try:
                self._read_json_body()
            except Exception:
                pass

        def _get_session_cookie_value(self) -> str:
            cookie_header = self.headers.get("Cookie", "")
            if not cookie_header:
                return ""
            jar = SimpleCookie()
            try:
                jar.load(cookie_header)
            except Exception:
                return ""
            morsel = jar.get(SESSION_COOKIE_NAME)
            return morsel.value if morsel is not None and morsel.value else ""

        def _get_session_claims(self) -> dict[str, Any] | None:
            cookie_val = self._get_session_cookie_value()
            if not cookie_val or self.state.is_session_revoked(cookie_val):
                return None
            claims = verify_session_claims(self.state.session_secret, cookie_val)
            if claims is None:
                return None
            if claims["auth"] == "sso":
                sso_cfg = self.state.sso_config
                ctx = self._resolve_proxy_context()
                if (
                    not sso_cfg.enabled
                    or not ctx.trusted_peer
                    or ctx.smuggled
                    or not ctx.sso_user
                    or not ctx.sso_allowed
                    or ctx.sso_user.lower() != str(claims["sub"]).lower()
                ):
                    return None
            return claims

        def _get_session_csrf(self) -> str | None:
            claims = self._get_session_claims()
            return str(claims["csrf"]) if claims is not None else None

        def _req_lang(self) -> str:
            raw = str(self.headers.get("Accept-Language") or "").strip().lower()
            primary = raw.split(",", 1)[0].split(";", 1)[0].strip()
            return "en" if primary.startswith("en") else "zh-CN"

        def _msg(self, zh: str, en: str) -> str:
            return en if self._req_lang() == "en" else zh

        def _require_auth(self, *, check_csrf: bool = False) -> str | None:
            csrf = self._get_session_csrf()
            if csrf is None:
                self._send_json(401, {"error": self._msg("请先登录", "Please sign in first")})
                return None
            if check_csrf:
                provided = self.headers.get("X-CSRF-Token", "")
                if not provided or not hmac.compare_digest(provided, csrf):
                    self._send_json(
                        403,
                        {
                            "error": self._msg(
                                "CSRF 校验失败，请刷新页面重试",
                                "CSRF validation failed; please refresh and try again",
                            )
                        },
                    )
                    return None
            return csrf

        def _serve_static(self, req_path: str) -> None:
            entry = STATIC_FILES.get(req_path)
            if entry is None:
                self.send_response(404)
                self._security_headers()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            filename, content_type = entry
            cached = _STATIC_CACHE.get(filename, content_type)
            if cached is None:
                self.send_response(404)
                self._security_headers()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            raw_data, gz_data, etag = cached
            cache_ctrl = (
                "public, max-age=86400"
                if req_path in _IMMUTABLE_STATIC_PATHS
                else "no-cache"
            )
            if etag_matches(self.headers.get("If-None-Match"), etag):
                self.send_response(304)
                self._security_headers()
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", cache_ctrl)
                if gz_data is not None:
                    self.send_header("Vary", "Accept-Encoding")
                self.end_headers()
                return
            use_gzip = gz_data is not None and self._accepts_gzip()
            data = gz_data if use_gzip and gz_data is not None else raw_data
            self.send_response(200)
            self._security_headers()
            self.send_header("Content-Type", content_type)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", cache_ctrl)
            if gz_data is not None:
                self.send_header("Vary", "Accept-Encoding")
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            self._body_consumed = False
            self._proxy_ctx = None
            if not self._check_proxy_headers():
                return
            if not self._enforce_tls_transport():
                return
            if not self._check_host_and_origin(is_mutation=False):
                return
            parsed = urlsplit(self.path)
            path = parsed.path
            if path == "/metrics":
                self._handle_prometheus_metrics()
                return
            if not path.startswith("/api/"):
                self._serve_static(path)
                return

            if path == "/api/desktop/exchange":
                self._handle_desktop_exchange(parse_qs(parsed.query))
                return

            if path == "/api/me":
                raw_cookie = self._get_session_cookie_value()
                claims = self._get_session_claims()
                sso_cfg = self.state.sso_config
                proxy_ctx = self._resolve_proxy_context()
                sso_available = bool(
                    sso_cfg.enabled
                    and proxy_ctx.trusted_peer
                    and not proxy_ctx.smuggled
                    and proxy_ctx.sso_user
                    and proxy_ctx.sso_allowed
                )
                sso_logged_out = self._is_sso_logged_out()
                password_login_enabled = self._is_password_login_enabled()
                eff_https = self._is_effective_https()

                resp: dict[str, Any] = {
                    "authenticated": False,
                    "setup_mode": self.state.is_setup_mode(),
                    "password_source": get_password_source(),
                    "auth_mode": "local",
                    "sso_enabled": sso_cfg.enabled,
                    "sso_available": sso_available,
                    "sso_user": str(proxy_ctx.sso_user) if sso_available else "",
                    "sso_logged_out": sso_logged_out,
                    "password_login_enabled": password_login_enabled,
                }
                extra_headers: list[tuple[str, str]] | None = None
                if claims is not None:
                    resp["authenticated"] = True
                    resp["csrf_token"] = str(claims["csrf"])
                    if claims["auth"] == "sso":
                        resp["auth_mode"] = "sso"
                        resp["sso_user"] = str(claims["sub"])
                    elif claims["auth"] == "desktop":
                        resp["auth_mode"] = "desktop"
                    if eff_https and raw_cookie:
                        extra_headers = [
                            (
                                "Set-Cookie",
                                (
                                    f"{SESSION_COOKIE_NAME}={raw_cookie}; HttpOnly; SameSite=Strict; "
                                    f"Path=/; Max-Age={SESSION_TTL_SECONDS}; Secure"
                                ),
                            )
                        ]
                elif sso_available and not sso_logged_out and not raw_cookie and proxy_ctx.sso_user:
                    cookie_val, csrf_token = issue_session(
                        self.state.session_secret,
                        SESSION_TTL_SECONDS,
                        auth_method="sso",
                        subject=proxy_ctx.sso_user,
                    )
                    record_audit_event(
                        self.state.data_dir,
                        "login",
                        f"sso:{proxy_ctx.sso_user}@{proxy_ctx.effective_client_ip}",
                        "Web Admin SSO sign-in",
                    )
                    cookie_hdr = (
                        f"{SESSION_COOKIE_NAME}={cookie_val}; HttpOnly; SameSite=Strict; "
                        f"Path=/; Max-Age={SESSION_TTL_SECONDS}"
                    )
                    if eff_https:
                        cookie_hdr += "; Secure"
                    resp["authenticated"] = True
                    resp["csrf_token"] = csrf_token
                    resp["auth_mode"] = "sso"
                    resp["sso_user"] = proxy_ctx.sso_user
                    extra_headers = [("Set-Cookie", cookie_hdr)]
                else:
                    if raw_cookie:
                        clear_hdr = f"{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                        if eff_https:
                            clear_hdr += "; Secure"
                        extra_headers = [("Set-Cookie", clear_hdr)]
                    blocked, retry_after, scope = self.state.rate_limiter.check_block(
                        self._effective_client_ip()
                    )
                    if blocked:
                        resp["retry_after"] = retry_after
                        resp["locked_scope"] = scope
                self._send_json(200, resp, extra_headers=extra_headers)
                return

            if self._require_auth(check_csrf=False) is None:
                return

            try:
                if path == "/api/status":
                    self._handle_status()
                elif path == "/api/settings":
                    self._handle_get_settings()
                elif path == "/api/settings/history":
                    self._handle_get_settings_history()
                elif (mh := _HISTORY_DIFF_PATH_RE.match(path)) is not None:
                    self._handle_get_settings_history_diff(mh.group(1))
                elif (mr := _REGION_NODES_PATH_RE.match(path)) is not None:
                    self._handle_get_region_nodes(mr.group(1), parse_qs(parsed.query))
                elif path == "/api/auth":
                    self._handle_get_auth()
                elif path == "/api/export":
                    self._handle_export()
                elif path == "/api/tls":
                    self._handle_get_tls()
                elif path == "/api/notifications":
                    self._handle_get_notifications()
                elif path == "/api/telemetry":
                    self._handle_get_telemetry()
                elif path == "/api/telemetry/daily":
                    self._handle_get_telemetry_daily(parse_qs(parsed.query))
                elif path == "/api/connections":
                    self._handle_get_connections(parse_qs(parsed.query))
                elif path == "/api/audit":
                    self._handle_get_audit(parse_qs(parsed.query))
                elif path == "/api/metrics/config":
                    self._handle_get_metrics_config()
                elif path == "/api/federation":
                    self._handle_get_federation()
                elif path == "/api/2fa/status":
                    self._send_json(200, get_totp_status(self.state.data_dir))
                elif path == "/api/backup/sync":
                    self._send_json(200, get_backup_sync_public_config(self.state.data_dir))
                elif path == "/api/backup/sync/remote":
                    self._handle_list_remote_backups()
                elif path == "/api/logs":
                    self._handle_get_logs(parse_qs(parsed.query))
                elif path == "/api/logs/stream":
                    self._handle_logs_stream()
                elif path == "/api/version":
                    self._handle_get_version(parse_qs(parsed.query))
                elif path == "/api/config/preview":
                    self._handle_config_preview()
                elif path == "/api/backup":
                    self._handle_backup()
                else:
                    self._send_json(404, {"error": f"Unknown API endpoint: {path}"})
            except FileNotFoundError as exc:
                self._send_json(404, {"error": _redact(str(exc))})
            except ValueError as exc:
                self._send_json(400, {"error": _redact(str(exc))})
            except Exception as exc:
                self._send_json(500, {"error": _redact(str(exc))})

        def do_POST(self) -> None:
            self._body_consumed = False
            self._proxy_ctx = None
            if not self._check_proxy_headers():
                return
            if not self._enforce_tls_transport():
                return
            if not self._check_host_and_origin(is_mutation=True):
                return
            path = urlsplit(self.path).path
            if path == "/api/desktop/bootstrap":
                self._handle_desktop_bootstrap()
                return
            if path == "/api/login":
                self._handle_login()
                return
            if path == "/api/sso/login":
                self._handle_sso_login()
                return
            if path == "/api/logout":
                self._handle_logout()
                return

            if self._require_auth(check_csrf=True) is None:
                return

            try:
                if path == "/api/doctor":
                    checks = run_doctor_checks(
                        self.state.data_dir,
                        self.state.sing_box_bin,
                        lang=self._req_lang(),
                    )
                    passed = all(c["status"] != "fail" for c in checks)
                    self._send_json(200, {"passed": passed, "checks": checks})
                elif path == "/api/subscriptions/preview":
                    self._handle_preview()
                elif path == "/api/sync":
                    self._handle_sync()
                elif path == "/api/geo/refresh":
                    self._handle_geo_refresh()
                elif path == "/api/public-inbound/rotate":
                    self._handle_rotate()
                elif path == "/api/tls/issue":
                    self._handle_issue_tls()
                elif path == "/api/notifications/test":
                    self._handle_test_notifications()
                elif path == "/api/proxies/delay":
                    self._handle_proxies_delay()
                elif path == "/api/proxies/select":
                    self._handle_proxies_select()
                elif path == "/api/admin/password":
                    self._handle_change_password()
                elif path == "/api/probe":
                    self._handle_probe()
                elif path == "/api/probe/sni":
                    self._handle_probe_sni()
                elif path == "/api/failover/check":
                    self._handle_failover_check()
                elif path == "/api/reload":
                    self._handle_reload()
                elif path == "/api/backup/restore":
                    self._handle_backup_restore()
                elif path == "/api/backup/sync/now":
                    self._handle_backup_sync_now()
                elif path == "/api/backup/sync/restore":
                    self._handle_restore_remote_backup()
                elif path == "/api/metrics/rotate":
                    self._handle_rotate_metrics_token()
                elif path == "/api/federation/sync":
                    self._handle_federation_sync()
                elif path == "/api/federation/test":
                    self._handle_federation_test()
                elif path == "/api/federation/rotate":
                    self._handle_federation_rotate()
                elif path == "/api/2fa/setup":
                    self._handle_2fa_setup()
                elif path == "/api/2fa/enable":
                    self._handle_2fa_enable()
                elif path == "/api/2fa/disable":
                    self._handle_2fa_disable()
                elif path == "/api/subscriptions":
                    self._handle_create_subscription()
                elif (m := _SUB_ROTATE_PATH_RE.match(path)) is not None:
                    self._handle_rotate_subscription(m.group(1))
                elif (mh := _HISTORY_ROLLBACK_PATH_RE.match(path)) is not None:
                    self._handle_rollback_settings_history(mh.group(1))
                else:
                    self._send_json(404, {"error": f"Unknown API endpoint: {path}"})
            except FileNotFoundError as exc:
                self._send_json(404, {"error": _redact(str(exc))})
            except PermissionError as exc:
                self._send_json(403, {"error": _redact(str(exc))})
            except AcmeJobBusyError as exc:
                self._send_json(409, {"error": _redact(str(exc))})
            except ValueError as exc:
                self._send_json(400, {"error": _redact(str(exc))})
            except Exception as exc:
                self._send_json(500, {"error": _redact(str(exc))})

        def do_PUT(self) -> None:
            self._body_consumed = False
            self._proxy_ctx = None
            if not self._check_proxy_headers():
                return
            if not self._enforce_tls_transport():
                return
            if not self._check_host_and_origin(is_mutation=True):
                return
            path = urlsplit(self.path).path
            if self._require_auth(check_csrf=True) is None:
                return

            try:
                if path == "/api/settings":
                    self._handle_put_settings()
                elif path == "/api/auth":
                    self._handle_put_auth()
                elif path == "/api/tls/alidns":
                    self._handle_put_alidns()
                elif path == "/api/tls/dns":
                    self._handle_put_dns()
                elif path == "/api/tls/auto-renew":
                    self._handle_put_auto_renew()
                elif path == "/api/tls/upload":
                    self._handle_upload_tls()
                elif path == "/api/notifications":
                    self._handle_put_notifications()
                elif path == "/api/proxies/select":
                    self._handle_proxies_select()
                elif path == "/api/backup/sync":
                    self._handle_put_backup_sync()
                elif path == "/api/federation":
                    self._handle_put_federation()
                elif (m := _SUB_ITEM_PATH_RE.match(path)) is not None:
                    self._handle_update_subscription(m.group(1))
                elif (mr := _REGION_NODES_PATH_RE.match(path)) is not None:
                    self._handle_put_region_nodes(mr.group(1))
                else:
                    self._send_json(404, {"error": f"Unknown API endpoint: {path}"})
            except FileNotFoundError as exc:
                self._send_json(404, {"error": _redact(str(exc))})
            except ValueError as exc:
                self._send_json(400, {"error": _redact(str(exc))})
            except Exception as exc:
                self._send_json(500, {"error": _redact(str(exc))})

        def do_DELETE(self) -> None:
            self._body_consumed = False
            self._proxy_ctx = None
            if not self._check_proxy_headers():
                return
            if not self._enforce_tls_transport():
                return
            if not self._check_host_and_origin(is_mutation=True):
                return
            path = urlsplit(self.path).path
            if self._require_auth(check_csrf=True) is None:
                return

            try:
                if (m := _SUB_ITEM_PATH_RE.match(path)) is not None:
                    self._handle_delete_subscription(m.group(1))
                elif (mc := _CONN_ITEM_PATH_RE.match(path)) is not None:
                    self._handle_close_connection(unquote(mc.group(1)))
                else:
                    self._send_json(404, {"error": f"Unknown API endpoint: {path}"})
            except FileNotFoundError as exc:
                self._send_json(404, {"error": _redact(str(exc))})
            except ValueError as exc:
                self._send_json(400, {"error": _redact(str(exc))})
            except Exception as exc:
                self._send_json(500, {"error": _redact(str(exc))})

        def _has_desktop_proxy_headers(self) -> bool:
            return any(bool(self.headers.get_all(h)) for h in _DESKTOP_FORBIDDEN_PROXY_HEADERS)

        def _verify_desktop_gates(self, *, require_token: bool) -> bool:
            # Gate 1: desktop auth token configured (>=32 chars) AND server bound strictly to loopback IP
            expected = self.state.desktop_auth_token
            if not expected:
                self._send_json(403, {"error": "Desktop auth disabled"}, compress=False)
                return False
            # Gate 2: direct loopback peer IP AND no reverse-proxy forwarding headers
            peer_ip = self.client_address[0] if self.client_address else ""
            if not is_strict_loopback_host(peer_ip) or self._has_desktop_proxy_headers():
                self._send_json(403, {"error": "Desktop auth denied"}, compress=False)
                return False
            # Gate 3: constant-time token header check (bootstrap endpoint; reject duplicate headers)
            if require_token:
                all_tokens = self.headers.get_all("X-Relay-Desktop-Token") or []
                if len(all_tokens) != 1:
                    self._send_json(403, {"error": "Desktop auth denied"}, compress=False)
                    return False
                presented = str(all_tokens[0] or "").strip()
                if not presented or not hmac.compare_digest(presented, expected):
                    self._send_json(403, {"error": "Desktop auth denied"}, compress=False)
                    return False
            return True

        def _build_desktop_session_cookie(self, cookie_val: str) -> str:
            hdr = (
                f"{SESSION_COOKIE_NAME}={cookie_val}; HttpOnly; SameSite=Strict; "
                f"Path=/; Max-Age={SESSION_TTL_SECONDS}"
            )
            if self._is_effective_https():
                hdr += "; Secure"
            return hdr

        def _handle_desktop_bootstrap(self) -> None:
            if not self._verify_desktop_gates(require_token=True):
                return
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(400, {"error": _redact(str(exc))}, compress=False)
                return
            if body.get("mode") == "session":
                cookie_val, csrf_token = issue_session(
                    self.state.session_secret,
                    SESSION_TTL_SECONDS,
                    auth_method="desktop",
                )
                record_audit_event(
                    self.state.data_dir,
                    "login",
                    f"desktop@{self._effective_client_ip()}",
                    "Web Admin desktop session bootstrap",
                )
                self._send_json(
                    200,
                    {"ok": True, "auth_mode": "desktop", "csrf_token": csrf_token},
                    extra_headers=[("Set-Cookie", self._build_desktop_session_cookie(cookie_val))],
                    compress=False,
                )
                return
            code = self.state.desktop_exchange_store.issue_code()
            self._send_json(
                200,
                {
                    "ok": True,
                    "exchange_code": code,
                    "expires_in": self.state.desktop_exchange_store.ttl_seconds,
                },
                compress=False,
            )

        def _handle_desktop_exchange(self, qs: dict[str, list[str]]) -> None:
            if not self._verify_desktop_gates(require_token=False):
                return
            codes = qs.get("code") or []
            code = str(codes[0]) if len(codes) == 1 else ""
            if not self.state.desktop_exchange_store.consume_code(code):
                self._send_json(
                    403,
                    {"error": "Invalid or expired exchange code"},
                    compress=False,
                )
                return
            cookie_val, _csrf_token = issue_session(
                self.state.session_secret,
                SESSION_TTL_SECONDS,
                auth_method="desktop",
            )
            record_audit_event(
                self.state.data_dir,
                "login",
                f"desktop@{self._effective_client_ip()}",
                "Web Admin desktop exchange sign-in",
            )
            location = "/"
            params: list[str] = []
            raw_theme = str((qs.get("theme") or [""])[0]).strip().lower()
            if raw_theme in {"auto", "light", "dark"}:
                params.append(f"theme={raw_theme}")
            raw_lang = str((qs.get("lang") or [""])[0]).strip()
            if raw_lang:
                norm_lang = "zh-CN" if raw_lang.lower().startswith("zh") else ("en" if raw_lang.lower() == "en" else "")
                if norm_lang:
                    params.append(f"lang={norm_lang}")
            if params:
                location = "/?" + "&".join(params)
            self.send_response(303)
            self._security_headers()
            self.send_header("Cache-Control", "no-store")
            self.send_header("Location", location)
            self.send_header("Set-Cookie", self._build_desktop_session_cookie(cookie_val))
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, fmt: str, *args: object) -> None:
            raw_path = urlsplit(getattr(self, "path", "")).path
            if raw_path in {"/api/me", "/api/logs", "/api/tls", "/api/telemetry"}:
                return
            addr = self.address_string()
            cmd = getattr(self, "command", "-")
            status = args[1] if len(args) > 1 else "-"
            sys.stdout.write(f"[admin] {addr} {cmd} {_redact(raw_path)} -> {status}\n")
            sys.stdout.flush()

    return AdminHandler


class ReusableThreadingHTTPServer(PooledHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass,
        data_dir: Path,
    ) -> None:
        self.data_dir = data_dir
        self.cert_reloader = CertReloader(
            data_dir / "certs" / "fullchain.pem",
            data_dir / "certs" / "privkey.pem",
            check_interval=5.0,
        )
        self._tls_lock = threading.Lock()
        self._admin_https = bool(load_tls_state(data_dir).get("admin_https", False))
        super().__init__(
            server_address,
            RequestHandlerClass,
            max_concurrent=64,
            worker_prefix="admin",
        )

    def set_admin_https(self, enabled: bool) -> bool:
        with self._tls_lock:
            self._admin_https = bool(enabled)
        if enabled:
            self.cert_reloader.refresh(force=True)
        return self.is_tls_active()

    def is_tls_active(self) -> bool:
        with self._tls_lock:
            enabled = self._admin_https
        if not enabled:
            return False
        return self.cert_reloader.get_context() is not None

    def _redirect_http_to_https(self, request: socket.socket) -> None:
        bind_host = self.server_address[0]
        fallback_addr = "127.0.0.1" if bind_host in {"0.0.0.0", "::", ""} else bind_host
        fallback_host = f"{fallback_addr}:{self.server_address[1]}"
        host = fallback_host
        target = "/"
        try:
            raw = request.recv(4096).decode("latin-1", errors="ignore")
            lines = raw.split("\r\n")
            if lines:
                parts = lines[0].split(" ")
                method = parts[0].upper() if parts else ""
                if method and method not in {"GET", "HEAD"}:
                    resp = (
                        "HTTP/1.1 426 Upgrade Required\r\n"
                        "Upgrade: TLS/1.2\r\n"
                        "Connection: close\r\n"
                        "Content-Length: 0\r\n"
                        "\r\n"
                    ).encode("latin-1")
                    request.sendall(resp)
                    return
                if len(parts) >= 2 and parts[1].startswith("/"):
                    cleaned = parts[1].replace("\r", "").replace("\n", "")
                    if (
                        cleaned.startswith("/")
                        and not cleaned.startswith(("//", "/\\"))
                        and "\\" not in cleaned[:2]
                        and not any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
                    ):
                        target = cleaned
            for line in lines[1:]:
                if not line:
                    break
                if line.lower().startswith("host:"):
                    candidate = line.split(":", 1)[1].strip()
                    if _is_allowed_redirect_host(candidate, self.data_dir):
                        host = candidate
                    break
            location = f"https://{host}{target}"
            resp = (
                "HTTP/1.1 307 Temporary Redirect\r\n"
                f"Location: {location}\r\n"
                "Connection: close\r\n"
                "Content-Length: 0\r\n"
                "\r\n"
            ).encode("latin-1")
            request.sendall(resp)
        except OSError:
            pass
        finally:
            try:
                request.close()
            except OSError:
                pass

    def finish_request(self, request, client_address) -> None:
        request.settimeout(8)
        set_tcp_nodelay(request)
        if self.is_tls_active():
            try:
                first = request.recv(1, socket.MSG_PEEK)
            except OSError:
                try:
                    request.close()
                except OSError:
                    pass
                return
            if not first:
                try:
                    request.close()
                except OSError:
                    pass
                return
            if first[0] != 0x16:
                sso_state = getattr(self.RequestHandlerClass, "admin_state", None)
                trusted_proxies = sso_state.sso_config.trusted_proxies if sso_state is not None else ()
                if is_ip_trusted(client_address[0], trusted_proxies):
                    HTTPServer.finish_request(self, request, client_address)
                    return
                self._redirect_http_to_https(request)
                return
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


def create_server(
    data_dir: Path,
    sing_box_bin: Path,
    host: str | None = None,
    port: int = 20890,
) -> ReusableThreadingHTTPServer:
    resolved_host = host if host is not None else get_admin_host()
    admin_state = AdminState(data_dir, sing_box_bin, admin_host=resolved_host)
    return ReusableThreadingHTTPServer(
        (resolved_host, port),
        make_admin_handler(admin_state),
        data_dir=data_dir,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the embedded Web Admin console.")
    parser.add_argument("--data-dir", type=Path, default=None, help="Runtime data directory")
    parser.add_argument("--host", type=str, default=None, help="Listen host (default: ADMIN_HOST or 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Listen port")
    args = parser.parse_args()

    data_dir = get_data_dir(args.data_dir)
    sing_box_bin = get_sing_box_bin()
    host = args.host if args.host is not None else get_admin_host()
    port = args.port if args.port is not None else get_admin_port()

    server = create_server(data_dir, sing_box_bin, host=host, port=port)
    scheme = "https" if server.is_tls_active() else "http"
    print(f"[admin] Listening on {scheme}://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
