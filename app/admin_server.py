"""Embedded Web Admin HTTP server providing REST APIs and static SPA UI."""

from __future__ import annotations

import argparse
import contextlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from app.acme_manager import (
    AcmeJobBusyError,
    SUPPORTED_CAS,
    compute_wildcard_domain,
    find_acme_sh,
    has_tls_certs,
    is_placeholder_acme_email,
    is_sub_https_active,
    load_tls_state,
    parse_alidns_env,
    parse_cert_info,
    resolve_effective_acme_email,
    start_acme_job_async,
    update_auto_renew_config,
    validate_issuable_domain,
)
from app.admin_auth import (
    ADMIN_LOCKOUT_FILE,
    SESSION_TTL_SECONDS,
    LoginRateLimiter,
    acquire_auth_slot,
    change_admin_password,
    ensure_admin_credentials,
    get_password_source,
    issue_session,
    verify_password,
    verify_session,
)
from app.builder import (
    SUB_ID_RE,
    generate_hy2_password,
    generate_reality_keypair,
    generate_sub_token,
    load_or_create_clash_api_secret,
    select_node_for_region,
    sync_lock,
    sync_once,
    write_secure_file,
)
from app.clash_client import (
    extract_region_selectors,
    get_connections as clash_get_connections,
    get_proxies as clash_get_proxies,
    measure_delay as clash_measure_delay,
    select_proxy as clash_select_proxy,
)
from app.cli import run_doctor_checks
from app.dns_providers import get_dns_status_payload, save_dns_credentials
from app.fetcher import fetch_text
from app.notifier import (
    dispatch_event_async,
    get_notifications_public_config,
    save_notifications_config,
    send_test_notification,
)
from app.parsers import parse_subscription
from app.parsers.models import decode_base64_flexible
from app.parsers.uri import SUPPORTED_URI_SCHEMES
from app.quota_store import (
    TrafficCollector,
    get_all_sub_usage,
    get_recent_samples,
    normalize_expires_at,
    normalize_traffic_limit_gb,
)
from app.settings import (
    DEFAULT_EXCLUDE_REGEX,
    DEFAULT_PROTOCOLS,
    MAX_REGEX_LENGTH,
    _parse_port,
    _validate_hostname,
    curl_escape,
    default_settings_template,
    format_url_host,
    get_admin_host,
    get_admin_port,
    get_data_dir,
    get_log_file,
    get_pid_file,
    get_sing_box_bin,
    get_state_file,
    load_settings,
    normalize_protocol_name,
    redact_sensitive_text,
    validate_proxy_url,
    validate_settings_dict,
)
from app.sub_server import CertReloader
from app.version import check_latest_release, get_current_version

WEB_DIR = Path(__file__).resolve().parent / "web"
SESSION_COOKIE_NAME = "relay_session"
CLASH_PROXIES_RE = re.compile(r"(?m)^proxies\s*:")
ALIDNS_CRED_RE = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_BODY_BYTES = 1 * 1024 * 1024
_REDACTED_CONFIG_KEYS = frozenset(
    {"password", "uuid", "private_key", "short_id", "pre_shared_key", "preshared_key", "secret"}
)
_PROBE_URLS = ("https://api.ipify.org", "https://ifconfig.me/ip")
_MAX_CUSTOM_SUBS = 50
_SUB_TOKEN_VALUE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_SHORT_ID_RE = re.compile(r"^[0-9a-fA-F]{1,16}$")
_SUB_ITEM_PATH_RE = re.compile(r"^/api/subscriptions/([A-Za-z0-9_-]+)$")
_SUB_ROTATE_PATH_RE = re.compile(r"^/api/subscriptions/([A-Za-z0-9_-]+)/rotate$")


def _validate_lan_credential(u: str, p: str) -> str | None:
    if len(u) > 128 or any(ch in u for ch in (":", "\r", "\n", "\x00")):
        return "invalid_username"
    if len(p) > 256 or any(ch in p for ch in ("\r", "\n", "\x00")):
        return "invalid_password"
    return None

STATIC_FILES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/i18n.js": ("i18n.js", "application/javascript; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/favicon.ico": ("favicon.ico", "image/x-icon"),
    "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png"),
}


def _redact(text: str) -> str:
    return redact_sensitive_text(text)


def _tcp_open(host: str, port: int, timeout: float = 0.8) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _read_supervisor_pid() -> int | None:
    pid_file = get_pid_file()
    if not pid_file.is_file():
        return None
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        os.kill(pid, 0)
        return pid
    except (ValueError, OSError):
        return None


def _signal_supervisor(signum: int) -> bool:
    pid = _read_supervisor_pid()
    if pid is None:
        return False
    try:
        os.kill(pid, signum)
        return True
    except OSError:
        return False


def _parse_cert_info(data_dir: Path) -> dict[str, Any]:
    return parse_cert_info(data_dir)


def _parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        values[k] = v
    return values


def _mask_secret(val: str) -> str:
    if not val or val.startswith("PASTE_YOUR_"):
        return ""
    if len(val) <= 6:
        return "*" * len(val)
    return f"{val[:3]}***{val[-3:]}"


def _redact_config_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in _REDACTED_CONFIG_KEYS:
                if isinstance(v, list):
                    out[k] = ["<redacted>" if isinstance(item, str) and item else item for item in v]
                elif isinstance(v, str) and v:
                    out[k] = "<redacted>"
                else:
                    out[k] = v
            else:
                out[k] = _redact_config_obj(v)
        return out
    if isinstance(obj, list):
        return [_redact_config_obj(item) for item in obj]
    return obj


def _is_allowed_redirect_host(candidate: str, data_dir: Path) -> bool:
    if not candidate or any(ch.isspace() for ch in candidate):
        return False
    if any(bad in candidate for bad in ("\r", "\n", "/", "\\", "@", "?", "#")):
        return False
    host_part = candidate
    port_part: str | None = None
    if candidate.startswith("["):
        end_bracket = candidate.find("]")
        if end_bracket == -1:
            return False
        host_part = candidate[1:end_bracket]
        rest = candidate[end_bracket + 1 :]
        if rest:
            if not rest.startswith(":"):
                return False
            port_part = rest[1:]
    elif candidate.count(":") == 1:
        host_part, port_part = candidate.rsplit(":", 1)
    elif candidate.count(":") > 1:
        return False

    if port_part is not None:
        try:
            port_num = int(port_part)
        except ValueError:
            return False
        if not (1 <= port_num <= 65535):
            return False

    clean_host = host_part.strip().lower().rstrip(".")
    if not clean_host:
        return False
    if clean_host == "localhost":
        return True
    try:
        ip_obj = ipaddress.ip_address(clean_host)
        ip_obj = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
        return not ip_obj.is_unspecified and (
            ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local
        )
    except ValueError:
        pass

    settings_path = data_dir / "settings.json"
    if settings_path.is_file():
        try:
            configured = str(load_settings(settings_path).get("domain") or "").strip().lower().rstrip(".")
            if configured and clean_host == configured:
                return True
        except Exception:
            pass
    return False


def _probe_single_region(
    tag: str,
    lan_port: int,
    username: str,
    password: str,
    timeout: int = 8,
) -> dict[str, Any]:
    proxy_url = f"socks5h://127.0.0.1:{lan_port}"
    last_err = ""
    for target_url in _PROBE_URLS:
        cfg_lines = [
            f'proxy = "{curl_escape(proxy_url)}"',
            f'url = "{curl_escape(target_url)}"',
            f"max-time = {int(timeout)}",
            "silent",
            "show-error",
            "location",
        ]
        if username:
            cfg_lines.append(f'proxy-user = "{curl_escape(f"{username}:{password}")}"')
        cfg_data = "\n".join(cfg_lines) + "\n"
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                ["curl", "-K", "-"],
                input=cfg_data,
                capture_output=True,
                text=True,
                timeout=timeout + 3,
                check=False,
            )
            elapsed_ms = int(round((time.monotonic() - t0) * 1000))
            if proc.returncode == 0:
                ip_text = proc.stdout.strip().splitlines()[0].strip() if proc.stdout.strip() else ""
                if ip_text and len(ip_text) <= 64 and " " not in ip_text:
                    return {
                        "tag": tag,
                        "ok": True,
                        "latency_ms": elapsed_ms,
                        "egress_ip": ip_text,
                        "error": "",
                    }
                last_err = "Unexpected response from IP check endpoint"
            else:
                last_err = _redact((proc.stderr or "").strip()) or f"curl exit {proc.returncode}"
        except subprocess.TimeoutExpired:
            last_err = "Request timed out"
        except FileNotFoundError:
            return {
                "tag": tag,
                "ok": False,
                "latency_ms": None,
                "egress_ip": "",
                "error": "curl binary not found",
            }
        except Exception as exc:
            last_err = _redact(str(exc))
    return {
        "tag": tag,
        "ok": False,
        "latency_ms": None,
        "egress_ip": "",
        "error": last_err,
    }


def _make_qr_svg(content: str) -> str | None:
    try:
        import io
        import segno  # type: ignore[import-untyped]

        qr = segno.make(content, error="l")
        buf = io.BytesIO()
        qr.save(
            buf,
            kind="svg",
            xmldecl=False,
            scale=5,
            border=2,
            omitsize=True,
            dark="#111827",
            light="#ffffff",
        )
        return buf.getvalue().decode("utf-8")
    except Exception:
        return None


def _detect_sub_format(raw_text: str) -> str:
    stripped = raw_text.lstrip("\ufeff").strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict) and isinstance(obj.get("outbounds"), list):
                return "sing-box-json"
        except Exception:
            pass
    if CLASH_PROXIES_RE.search(stripped):
        return "clash-yaml"
    lines = [line.strip() for line in stripped.splitlines() if line.strip()]
    if any(line.lower().startswith(SUPPORTED_URI_SCHEMES) for line in lines):
        return "uri-plain"
    try:
        decoded = decode_base64_flexible(stripped).decode("utf-8", errors="replace").strip()
        if decoded.startswith("{"):
            return "base64(sing-box-json)"
        if CLASH_PROXIES_RE.search(decoded):
            return "base64(clash-yaml)"
        return "uri-base64"
    except Exception:
        return "unknown"


def _format_wait_duration(seconds: int, lang: str) -> str:
    secs_total = max(1, int(seconds))
    mins, secs = divmod(secs_total, 60)
    if lang == "en":
        if mins and secs == 0:
            return f"{mins}m"
        if mins:
            return f"{mins}m {secs}s"
        return f"{secs}s"
    if mins and secs == 0:
        return f"{mins} 分钟"
    if mins:
        return f"{mins} 分 {secs} 秒"
    return f"{secs} 秒"


class AdminState:
    def __init__(self, data_dir: Path, sing_box_bin: Path) -> None:
        self.data_dir = data_dir
        self.sing_box_bin = sing_box_bin
        creds = ensure_admin_credentials(data_dir)
        self.session_secret = str(creds["session_secret"])
        self.rate_limiter = LoginRateLimiter(state_path=data_dir / ADMIN_LOCKOUT_FILE)
        self.mutation_lock = threading.Lock()
        self.collector = TrafficCollector()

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
    class AdminHandler(BaseHTTPRequestHandler):
        server_version = ""
        sys_version = ""

        def _security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'",
            )

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            *,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self._security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length") from exc
            if length < 0 or length > MAX_BODY_BYTES:
                raise ValueError("Request body too large")
            if length == 0:
                return {}
            data = self.rfile.read(length)
            parsed = json.loads(data.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Request body must be a JSON object")
            return parsed

        def _get_session_csrf(self) -> str | None:
            cookie_header = self.headers.get("Cookie", "")
            if not cookie_header:
                return None
            jar = SimpleCookie()
            try:
                jar.load(cookie_header)
            except Exception:
                return None
            morsel = jar.get(SESSION_COOKIE_NAME)
            if morsel is None:
                return None
            return verify_session(state.session_secret, morsel.value)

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
            file_path = WEB_DIR / filename
            if not file_path.is_file():
                self.send_response(404)
                self._security_headers()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            data = file_path.read_bytes()
            self.send_response(200)
            self._security_headers()
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            if not path.startswith("/api/"):
                self._serve_static(path)
                return

            if path == "/api/me":
                csrf = self._get_session_csrf()
                resp: dict[str, Any] = {
                    "authenticated": csrf is not None,
                    "setup_mode": state.is_setup_mode(),
                    "password_source": get_password_source(),
                }
                extra_headers: list[tuple[str, str]] | None = None
                if csrf is not None:
                    resp["csrf_token"] = csrf
                    if isinstance(self.connection, ssl.SSLSocket):
                        jar = SimpleCookie()
                        try:
                            jar.load(self.headers.get("Cookie", ""))
                            morsel = jar.get(SESSION_COOKIE_NAME)
                            if morsel is not None and morsel.value:
                                extra_headers = [
                                    (
                                        "Set-Cookie",
                                        f"{SESSION_COOKIE_NAME}={morsel.value}; HttpOnly; SameSite=Strict; "
                                        f"Path=/; Max-Age={SESSION_TTL_SECONDS}; Secure",
                                    )
                                ]
                        except Exception:
                            pass
                else:
                    blocked, retry_after, scope = state.rate_limiter.check_block(
                        self.client_address[0]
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
                elif path == "/api/logs":
                    self._handle_get_logs(parse_qs(parsed.query))
                elif path == "/api/version":
                    self._handle_get_version(parse_qs(parsed.query))
                elif path == "/api/config/preview":
                    self._handle_config_preview()
                elif path == "/api/backup":
                    self._handle_backup()
                else:
                    self._send_json(404, {"error": f"Unknown API endpoint: {path}"})
            except Exception as exc:
                self._send_json(500, {"error": _redact(str(exc))})

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            if path == "/api/login":
                self._handle_login()
                return
            if path == "/api/logout":
                self._handle_logout()
                return

            if self._require_auth(check_csrf=True) is None:
                return

            try:
                if path == "/api/doctor":
                    checks = run_doctor_checks(
                        state.data_dir,
                        state.sing_box_bin,
                        lang=self._req_lang(),
                    )
                    passed = all(c["status"] != "fail" for c in checks)
                    self._send_json(200, {"passed": passed, "checks": checks})
                elif path == "/api/subscriptions/preview":
                    self._handle_preview()
                elif path == "/api/sync":
                    self._handle_sync()
                elif path == "/api/public-inbound/rotate":
                    self._handle_rotate()
                elif path == "/api/tls/issue":
                    self._handle_issue_tls()
                elif path == "/api/notifications/test":
                    self._handle_test_notifications()
                elif path == "/api/proxies/delay":
                    self._handle_proxies_delay()
                elif path == "/api/admin/password":
                    self._handle_change_password()
                elif path == "/api/probe":
                    self._handle_probe()
                elif path == "/api/reload":
                    self._handle_reload()
                elif path == "/api/backup/restore":
                    self._handle_backup_restore()
                elif path == "/api/subscriptions":
                    self._handle_create_subscription()
                elif (m := _SUB_ROTATE_PATH_RE.match(path)) is not None:
                    self._handle_rotate_subscription(m.group(1))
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
                elif (m := _SUB_ITEM_PATH_RE.match(path)) is not None:
                    self._handle_update_subscription(m.group(1))
                else:
                    self._send_json(404, {"error": f"Unknown API endpoint: {path}"})
            except FileNotFoundError as exc:
                self._send_json(404, {"error": _redact(str(exc))})
            except ValueError as exc:
                self._send_json(400, {"error": _redact(str(exc))})
            except Exception as exc:
                self._send_json(500, {"error": _redact(str(exc))})

        def do_DELETE(self) -> None:
            path = urlsplit(self.path).path
            if self._require_auth(check_csrf=True) is None:
                return

            try:
                if (m := _SUB_ITEM_PATH_RE.match(path)) is not None:
                    self._handle_delete_subscription(m.group(1))
                else:
                    self._send_json(404, {"error": f"Unknown API endpoint: {path}"})
            except FileNotFoundError as exc:
                self._send_json(404, {"error": _redact(str(exc))})
            except ValueError as exc:
                self._send_json(400, {"error": _redact(str(exc))})
            except Exception as exc:
                self._send_json(500, {"error": _redact(str(exc))})

        def _send_rate_limited(self, retry_after: int, scope: str) -> None:
            wait_str = _format_wait_duration(retry_after, self._req_lang())
            if scope == "global":
                msg = self._msg(
                    f"全局登录失败次数过多，已临时锁定，请 {wait_str} 后再试",
                    f"Too many failed attempts globally; login locked for {wait_str}",
                )
            else:
                msg = self._msg(
                    f"失败次数过多，已触发防暴力破解锁定，请 {wait_str} 后再试",
                    f"Too many failed attempts; please try again in {wait_str}",
                )
            self._send_json(
                429,
                {
                    "error": msg,
                    "retry_after": retry_after,
                    "locked_scope": scope,
                },
                extra_headers=[("Retry-After", str(retry_after))],
            )

        def _handle_login(self) -> None:
            client_ip = self.client_address[0]
            blocked, retry_after, scope = state.rate_limiter.check_block(client_ip)
            if blocked:
                self._send_rate_limited(retry_after, scope)
                return
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
                return
            password = str(body.get("password") or "")
            info: dict[str, Any] = {}
            ok = False
            with acquire_auth_slot(timeout=2.0) as acquired:
                if not acquired:
                    self._send_json(
                        429,
                        {
                            "error": self._msg(
                                "认证请求过于频繁，请稍后再试",
                                "Too many concurrent authentication attempts; please retry shortly",
                            ),
                            "retry_after": 2,
                            "locked_scope": "busy",
                        },
                        extra_headers=[("Retry-After", "2")],
                    )
                    return
                blocked, retry_after, scope = state.rate_limiter.check_block(client_ip)
                if blocked:
                    self._send_rate_limited(retry_after, scope)
                    return
                ok = verify_password(state.data_dir, password, _acquire_slot=False)
                if ok:
                    state.rate_limiter.record_success(client_ip)
                else:
                    info = state.rate_limiter.record_failure(client_ip)

            if not ok:
                if info["locked"]:
                    sys.stdout.write(
                        f"[admin] Auth lockout triggered from {client_ip} "
                        f"(scope={info['scope']}, retry_after={info['retry_after']}s, strikes={info['strikes']})\n"
                    )
                    dispatch_event_async(
                        state.data_dir,
                        "admin_lockout",
                        "Admin console login locked",
                        f"Brute-force protection engaged from {client_ip} (scope={info['scope']}, retry_after={info['retry_after']}s).",
                        dedupe_key=f"{client_ip}:{info['scope']}",
                    )
                else:
                    sys.stdout.write(
                        f"[admin] Failed login from {client_ip} "
                        f"(ip_fails={info['ip_failures']}/{state.rate_limiter.max_failures}, "
                        f"global_fails={info['global_failures']}/{state.rate_limiter.global_max_failures})\n"
                    )
                sys.stdout.flush()
                if info["delay_seconds"] > 0:
                    time.sleep(info["delay_seconds"])
                if info["locked"]:
                    wait_str = _format_wait_duration(info["retry_after"], self._req_lang())
                    self._send_json(
                        401,
                        {
                            "error": self._msg(
                                f"密码错误，已触发防暴力破解保护，请 {wait_str} 后再试",
                                f"Incorrect password; login locked for {wait_str}",
                            ),
                            "remaining_attempts": 0,
                            "retry_after": info["retry_after"],
                            "locked_scope": info["scope"],
                        },
                        extra_headers=[("Retry-After", str(info["retry_after"]))],
                    )
                else:
                    rem = min(info["ip_remaining"], info["global_remaining"])
                    self._send_json(
                        401,
                        {
                            "error": self._msg(
                                f"密码错误（还可尝试 {rem} 次）",
                                f"Incorrect password ({rem} attempt(s) remaining)",
                            ),
                            "remaining_attempts": rem,
                        },
                    )
                return
            cookie_val, csrf_token = issue_session(state.session_secret, SESSION_TTL_SECONDS)
            cookie_header = (
                f"{SESSION_COOKIE_NAME}={cookie_val}; HttpOnly; SameSite=Strict; "
                f"Path=/; Max-Age={SESSION_TTL_SECONDS}"
            )
            if isinstance(self.connection, ssl.SSLSocket):
                cookie_header += "; Secure"
            self._send_json(
                200,
                {
                    "authenticated": True,
                    "setup_mode": state.is_setup_mode(),
                    "csrf_token": csrf_token,
                },
                extra_headers=[("Set-Cookie", cookie_header)],
            )

        def _handle_logout(self) -> None:
            csrf = self._get_session_csrf()
            if csrf is not None:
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
                    return
            cookie_header = f"{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            if isinstance(self.connection, ssl.SSLSocket):
                cookie_header += "; Secure"
            self._send_json(
                200,
                {"authenticated": False},
                extra_headers=[("Set-Cookie", cookie_header)],
            )

        def _handle_status(self) -> None:
            runtime: dict[str, Any] = {}
            state_file = get_state_file()
            if state_file.is_file():
                try:
                    runtime = json.loads(state_file.read_text(encoding="utf-8"))
                except Exception:
                    runtime = {}

            sup_pid = _read_supervisor_pid()
            setup_mode = state.is_setup_mode() or bool(runtime.get("setup_mode"))
            cert_info = _parse_cert_info(state.data_dir)
            tls_state = load_tls_state(state.data_dir)
            cert_warning = ""
            if cert_info.get("installed") and cert_info.get("error"):
                cert_warning = "error"
            elif (
                cert_info.get("installed")
                and cert_info.get("days_left") is not None
                and int(cert_info["days_left"]) <= 7
            ):
                cert_warning = "expiring"
            elif tls_state["last_job"].get("state") == "failed":
                cert_warning = "job_failed"

            ports: list[dict[str, Any]] = []
            upstreams: list[dict[str, Any]] = []
            region_count = 0
            enabled_region_count = 0
            sync_interval_minutes = 60

            settings_path = state.data_dir / "settings.json"
            if settings_path.is_file():
                try:
                    settings = load_settings(settings_path)
                    all_regions = settings["regions"]
                    active_regions = [r for r in all_regions if r.get("enabled", True)]
                    region_count = len(all_regions)
                    enabled_region_count = len(active_regions)
                    sync_interval_minutes = int(settings.get("sync_interval_minutes", 60))
                    port_defs = [("in-auto", int(settings["lan_auto_port"]), "lan")]
                    for r in active_regions:
                        port_defs.append((str(r["inbound_tag"]), int(r["lan_port"]), "lan"))
                    port_defs.append(("in-vless-public", int(settings["public_vless_port"]), "public"))
                    port_defs.append(("sub_server", int(settings["sub_port"]), "subscription"))
                    for label, port, kind in port_defs:
                        ports.append(
                            {
                                "label": label,
                                "port": port,
                                "kind": kind,
                                "open": _tcp_open("127.0.0.1", port),
                            }
                        )
                    if settings.get("public_hy2_enabled"):
                        ports.append(
                            {
                                "label": "in-hy2-public (UDP)",
                                "port": int(settings["public_hy2_port"]),
                                "kind": "public",
                                "open": bool(runtime.get("sing_box_pid")),
                            }
                        )
                except Exception:
                    pass

            config_path = state.data_dir / "config.json"
            if config_path.is_file():
                try:
                    cfg = json.loads(config_path.read_text(encoding="utf-8"))
                    remark_map: dict[str, str] = {}
                    port_map: dict[str, int] = {}
                    if settings_path.is_file():
                        for r in load_settings(settings_path)["regions"]:
                            remark_map[str(r["tag"])] = str(r["remark"])
                            port_map[str(r["tag"])] = int(r["lan_port"])
                    for ob in cfg.get("outbounds", []):
                        if ob.get("type") in {"urltest", "direct", "block"}:
                            continue
                        tag = str(ob.get("tag") or "")
                        if tag not in remark_map:
                            continue
                        upstreams.append(
                            {
                                "tag": tag,
                                "remark": remark_map.get(tag, tag),
                                "lan_port": port_map.get(tag),
                                "protocol": str(ob.get("type") or ""),
                                "server": str(ob.get("server") or ""),
                                "server_port": ob.get("server_port"),
                            }
                        )
                except Exception:
                    pass

            self._send_json(
                200,
                {
                    "setup_mode": setup_mode,
                    "supervisor_pid": sup_pid,
                    "sing_box_pid": runtime.get("sing_box_pid"),
                    "sub_server_pid": runtime.get("sub_server_pid"),
                    "admin_server_pid": os.getpid(),
                    "last_sync_at": runtime.get("last_sync_at"),
                    "last_sync_ok": runtime.get("last_sync_ok"),
                    "last_sync_error": runtime.get("last_sync_error", ""),
                    "sync_interval_minutes": sync_interval_minutes,
                    "cache_fallback_tags": runtime.get("cache_fallback_tags", []),
                    "region_count": region_count,
                    "enabled_region_count": enabled_region_count,
                    "ports": ports,
                    "upstreams": upstreams,
                    "cert": cert_info,
                    "cert_warning": cert_warning,
                    "sub_https": is_sub_https_active(state.data_dir),
                    "tls_auto_renew": bool(tls_state["auto_renew"]),
                    "tls_last_job_state": str(tls_state["last_job"].get("state") or "idle"),
                },
            )

        def _handle_get_settings(self) -> None:
            settings_path = state.data_dir / "settings.json"
            if not settings_path.is_file():
                tpl = default_settings_template()
                if self._req_lang() == "en":
                    tpl["lan_auto_remark"] = "relay-auto"
                self._send_json(200, {"is_default": True, "settings": tpl})
                return
            settings = load_settings(settings_path)
            self._send_json(200, {"is_default": False, "settings": settings})

        def _handle_put_settings(self) -> None:
            body = self._read_json_body()
            raw_settings = body.get("settings") if isinstance(body.get("settings"), dict) else body
            validated = validate_settings_dict(raw_settings, source_label="settings payload")

            with state.mutation_guard():
                settings_path = state.data_dir / "settings.json"
                pub_path = state.data_dir / "public_inbound.json"
                config_path = state.data_dir / "config.json"
                had_old = settings_path.is_file()
                had_pub = pub_path.is_file()
                had_config = config_path.is_file()
                runtime_setup = False
                state_file = get_state_file()
                if state_file.is_file():
                    try:
                        runtime_setup = bool(json.loads(state_file.read_text(encoding="utf-8")).get("setup_mode"))
                    except Exception:
                        runtime_setup = False

                old_bytes = settings_path.read_bytes() if had_old else None
                old_pub_bytes = pub_path.read_bytes() if had_pub else None
                old_sub_port: int | None = None
                old_sync_interval: int | None = None
                old_urls_by_tag: dict[str, str] = {}
                if had_old:
                    try:
                        old_raw = json.loads(old_bytes.decode("utf-8"))  # type: ignore[union-attr]
                        old_sub_port = int(old_raw.get("sub_port"))
                        old_sync_interval = int(old_raw.get("sync_interval_minutes", 60))
                        for r in old_raw.get("regions", []):
                            if isinstance(r, dict) and r.get("tag"):
                                old_urls_by_tag[str(r["tag"]).strip().lower()] = str(r.get("sub_url") or "").strip()
                    except Exception:
                        pass

                strict_tags = {
                    str(r["tag"])
                    for r in validated["regions"]
                    if r.get("enabled", True)
                    and old_urls_by_tag.get(str(r["tag"])) != str(r["sub_url"]).strip()
                }

                write_secure_file(settings_path, json.dumps(validated, indent=2, ensure_ascii=False) + "\n")
                try:
                    result = sync_once(state.data_dir, state.sing_box_bin, strict_tags=strict_tags)
                except Exception as exc:
                    # Roll back settings.json and public_inbound.json atomically so running relay is untouched.
                    if had_old and old_bytes is not None:
                        write_secure_file(settings_path, old_bytes.decode("utf-8"))
                    else:
                        settings_path.unlink(missing_ok=True)
                    if had_pub and old_pub_bytes is not None:
                        write_secure_file(pub_path, old_pub_bytes.decode("utf-8"))
                    else:
                        pub_path.unlink(missing_ok=True)
                    self._send_json(
                        400,
                        {
                            "error": self._msg(
                                f"校验或拉取订阅失败（已回滚，原配置未受影响）: {_redact(str(exc))}",
                                f"Validation or subscription fetch failed (rolled back; previous config unchanged): {_redact(str(exc))}",
                            )
                        },
                    )
                    return

                exited_setup = (not had_old) or (not had_config) or runtime_setup
                sub_port_changed = old_sub_port is not None and old_sub_port != int(validated["sub_port"])
                sync_interval_changed = (
                    old_sync_interval is not None
                    and old_sync_interval != int(validated["sync_interval_minutes"])
                )
                if exited_setup or sub_port_changed:
                    _signal_supervisor(signal.SIGUSR2)
                elif result.changed or sync_interval_changed:
                    _signal_supervisor(signal.SIGUSR1)

                try:
                    update_auto_renew_config(state.data_dir, acme_email=validated["acme_email"])
                except Exception:
                    pass

                regions_synced = [
                    {
                        "tag": str(r["tag"]),
                        "lan_port": int(r["lan_port"]),
                        "protocol": result.selected_nodes[str(r["tag"])].protocol,
                        "remark": result.selected_nodes[str(r["tag"])].remark,
                        "server": str(result.selected_nodes[str(r["tag"])].outbound["server"]),
                        "server_port": int(result.selected_nodes[str(r["tag"])].outbound["server_port"]),
                        "cached": str(r["tag"]) in result.cache_fallback_tags,
                    }
                    for r in result.regions
                ]
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "changed": result.changed,
                        "exited_setup_mode": exited_setup,
                        "cache_fallback_tags": result.cache_fallback_tags,
                        "regions_synced": regions_synced,
                    },
                )

        def _handle_preview(self) -> None:
            body = self._read_json_body()
            sub_url = str(body.get("sub_url") or "").strip()
            if not sub_url:
                raise ValueError(self._msg("请输入订阅链接 sub_url", "Please enter a subscription URL (sub_url)"))

            raw_protos = body.get("protocols")
            if isinstance(raw_protos, list) and raw_protos:
                protocols = [normalize_protocol_name(str(p)) for p in raw_protos if str(p).strip()]
            else:
                protocols = list(DEFAULT_PROTOCOLS)

            node_regex = str(body.get("node_regex") or "")
            if "exclude_regex" in body and body["exclude_regex"] is not None:
                exclude_regex = str(body["exclude_regex"])
            else:
                exclude_regex = DEFAULT_EXCLUDE_REGEX

            for label, pat in (("node_regex", node_regex), ("exclude_regex", exclude_regex)):
                if pat:
                    if len(pat) > MAX_REGEX_LENGTH:
                        raise ValueError(
                            self._msg(
                                f"{label} 正则长度不能超过 {MAX_REGEX_LENGTH}",
                                f"{label} regex exceeds maximum length ({MAX_REGEX_LENGTH})",
                            )
                        )
                    try:
                        re.compile(pat)
                    except re.error as exc:
                        raise ValueError(
                            self._msg(f"{label} 正则无效: {exc}", f"Invalid {label} regex: {exc}")
                        ) from exc

            try:
                raw_timeout = int(body.get("fetch_timeout_seconds") or 15)
            except (TypeError, ValueError) as exc:
                raise ValueError(self._msg("拉取超时必须是整数", "fetch_timeout_seconds must be an integer")) from exc
            timeout = max(1, min(60, raw_timeout))
            user_agent = str(body.get("fetch_user_agent") or "v2rayN/7.0").strip()
            proxy_url = validate_proxy_url(str(body.get("fetch_proxy") or "").strip(), "fetch_proxy")

            raw_text = fetch_text(
                sub_url,
                timeout=timeout,
                user_agent=user_agent,
                proxy_url=proxy_url,
                allowed_file_root=state.data_dir,
            )
            detected_format = _detect_sub_format(raw_text)
            nodes = parse_subscription(raw_text, source_url=sub_url)

            exclude_re = re.compile(exclude_regex) if exclude_regex else None
            include_re = re.compile(node_regex) if node_regex else None

            filtered_nodes = [
                n
                for n in nodes
                if not (exclude_re and exclude_re.search(n.remark))
                and (not include_re or include_re.search(n.remark))
            ]

            selected_node = None
            selection_error = ""
            try:
                chosen = select_node_for_region(
                    nodes,
                    {
                        "tag": "preview",
                        "protocols": protocols,
                        "node_regex": node_regex,
                        "exclude_regex": exclude_regex,
                    },
                )
                selected_node = {
                    "protocol": chosen.protocol,
                    "remark": chosen.remark,
                    "server": chosen.outbound.get("server"),
                    "server_port": chosen.outbound.get("server_port"),
                }
            except Exception as exc:
                selection_error = str(exc)

            candidates = []
            for n in nodes[:100]:
                excluded = bool(exclude_re and exclude_re.search(n.remark))
                included = True if include_re is None else bool(include_re.search(n.remark))
                is_selected = (
                    selected_node is not None
                    and n.remark == selected_node["remark"]
                    and n.protocol == selected_node["protocol"]
                    and n.outbound.get("server") == selected_node["server"]
                    and n.outbound.get("server_port") == selected_node["server_port"]
                )
                candidates.append(
                    {
                        "protocol": n.protocol,
                        "remark": n.remark,
                        "server": n.outbound.get("server"),
                        "server_port": n.outbound.get("server_port"),
                        "matched": (not excluded) and included and (n.protocol in protocols),
                        "excluded": excluded,
                        "selected": is_selected,
                    }
                )

            self._send_json(
                200,
                {
                    "ok": selected_node is not None,
                    "format": detected_format,
                    "total_nodes": len(nodes),
                    "filtered_count": len(filtered_nodes),
                    "selected_node": selected_node,
                    "selection_error": selection_error,
                    "candidates": candidates,
                },
            )

        def _handle_sync(self) -> None:
            if state.is_setup_mode():
                raise ValueError(
                    self._msg(
                        "尚未完成初始化配置，请先在「地区与订阅」保存配置",
                        "Setup not complete yet; please save configuration under Regions & Subs first",
                    )
                )
            body = self._read_json_body()
            force = bool(body.get("force_reload", False))
            with state.mutation_guard():
                result = sync_once(state.data_dir, state.sing_box_bin)
                reloaded = False
                if result.changed or force:
                    reloaded = _signal_supervisor(signal.SIGUSR1)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "changed": result.changed,
                        "reloaded": reloaded,
                        "cache_fallback_tags": result.cache_fallback_tags,
                        "regions_count": len(result.regions),
                    },
                )

        def _handle_get_auth(self) -> None:
            auth_path = state.data_dir / "auth.json"
            if not auth_path.is_file():
                self._send_json(200, {"users": []})
                return
            payload = json.loads(auth_path.read_text(encoding="utf-8"))
            self._send_json(200, {"users": payload.get("users", [])})

        def _handle_put_auth(self) -> None:
            body = self._read_json_body()
            raw_users = body.get("users")
            if not isinstance(raw_users, list) or not raw_users:
                raise ValueError(
                    self._msg(
                        "至少需要保留 1 个局域网认证账号",
                        "Keep at least 1 LAN authentication account",
                    )
                )
            cleaned: list[dict[str, str]] = []
            seen: set[str] = set()
            for idx, entry in enumerate(raw_users):
                if not isinstance(entry, dict):
                    raise ValueError(
                        self._msg(f"users[{idx}] 格式无效", f"Invalid format for users[{idx}]")
                    )
                raw_u = str(entry.get("username") or "")
                u = raw_u.strip()
                p = str(entry.get("password") or "")
                if not u or not p:
                    raise ValueError(
                        self._msg(
                            f"users[{idx}] 用户名和密码不能为空",
                            f"Username and password cannot be empty for users[{idx}]",
                        )
                    )
                if u in seen:
                    raise ValueError(self._msg(f"重复的用户名: {u}", f"Duplicate username: {u}"))
                cred_err = _validate_lan_credential(raw_u, p)
                if cred_err == "invalid_username":
                    raise ValueError(
                        self._msg(
                            f"users[{idx}] 用户名不能包含 ':' 或控制字符且长度不超过 128",
                            f"Username for users[{idx}] must be <=128 chars without ':' or control characters",
                        )
                    )
                if cred_err == "invalid_password":
                    raise ValueError(
                        self._msg(
                            f"users[{idx}] 密码不能包含控制字符且长度不超过 256",
                            f"Password for users[{idx}] must be <=256 chars without control characters",
                        )
                    )
                seen.add(u)
                cleaned.append({"username": u, "password": p})

            with state.mutation_guard():
                auth_path = state.data_dir / "auth.json"
                had_old = auth_path.is_file()
                old_text = auth_path.read_text(encoding="utf-8") if had_old else ""
                write_secure_file(auth_path, json.dumps({"users": cleaned}, indent=2, ensure_ascii=False) + "\n")

                reloaded = False
                if not state.is_setup_mode():
                    try:
                        res = sync_once(state.data_dir, state.sing_box_bin)
                        if res.changed:
                            reloaded = _signal_supervisor(signal.SIGUSR1)
                    except Exception as exc:
                        if had_old:
                            write_secure_file(auth_path, old_text)
                        else:
                            auth_path.unlink(missing_ok=True)
                        raise RuntimeError(
                            self._msg(
                                f"应用新账号失败（已回滚）: {exc}",
                                f"Failed to apply updated accounts (rolled back): {exc}",
                            )
                        ) from exc

                self._send_json(200, {"ok": True, "reloaded": reloaded, "users": cleaned})

        def _format_subscription_item(
            self,
            *,
            sub_id: str,
            is_default: bool,
            name: str,
            token: str,
            enabled: bool,
            include_auto: bool,
            selected_regions: list[str],
            scheme: str,
            pub: dict[str, Any],
            active_tags: set[str],
            expires_at: str = "",
            traffic_limit_gb: float = 0.0,
            disabled_reason: str = "",
            usage: dict[str, int] | None = None,
        ) -> dict[str, Any]:
            base_url = f"{scheme}://{format_url_host(pub['domain'])}:{pub['sub_port']}/sub/{token}"
            urls = {
                "v2rayn": base_url,
                "clash": f"{base_url}?format=clash",
                "singbox": f"{base_url}?format=singbox",
            }
            qr_svgs = {k: _make_qr_svg(v) for k, v in urls.items()}
            active_list = [t for t in selected_regions if t in active_tags]
            inactive_list = [t for t in selected_regions if t not in active_tags]
            return {
                "id": sub_id,
                "is_default": is_default,
                "name": name,
                "enabled": enabled,
                "include_auto": include_auto,
                "regions": selected_regions,
                "active_regions": active_list,
                "inactive_regions": inactive_list,
                "expires_at": expires_at,
                "traffic_limit_gb": traffic_limit_gb,
                "disabled_reason": disabled_reason,
                "usage": usage or {"upload_bytes": 0, "download_bytes": 0, "total_bytes": 0},
                "urls": urls,
                "qr_svgs": qr_svgs,
            }

        def _validate_custom_sub_payload(
            self,
            body: dict[str, Any],
            all_region_tags: set[str],
        ) -> tuple[str, bool, bool, list[str], str, float]:
            name = str(body.get("name") or "").strip()
            if not name or len(name) > 60:
                raise ValueError(
                    self._msg(
                        "订阅名称不能为空且不能超过 60 个字符",
                        "Subscription name must be 1 to 60 characters",
                    )
                )
            include_auto = body.get("include_auto", False)
            if not isinstance(include_auto, bool):
                raise ValueError(self._msg("include_auto 必须是布尔值", "include_auto must be a boolean"))
            enabled = body.get("enabled", True)
            if not isinstance(enabled, bool):
                raise ValueError(self._msg("enabled 必须是布尔值", "enabled must be a boolean"))
            raw_regions = body.get("regions")
            if raw_regions is None:
                raw_regions = []
            if not isinstance(raw_regions, list):
                raise ValueError(self._msg("regions 必须是数组", "regions must be a list"))
            regions: list[str] = []
            seen: set[str] = set()
            for item in raw_regions:
                tag = str(item or "").strip().lower()
                if not tag:
                    continue
                if tag not in all_region_tags:
                    raise ValueError(
                        self._msg(f"未知的地区标识: {tag}", f"Unknown region tag: {tag}")
                    )
                if tag not in seen:
                    seen.add(tag)
                    regions.append(tag)
            if not include_auto and not regions:
                raise ValueError(
                    self._msg(
                        "请至少选择 1 个地区或勾选包含 auto 节点",
                        "Select at least 1 region or enable include_auto",
                    )
                )
            expires_at = normalize_expires_at(body.get("expires_at", ""))
            traffic_limit_gb = normalize_traffic_limit_gb(body.get("traffic_limit_gb", 0))
            return name, enabled, include_auto, regions, expires_at, traffic_limit_gb

        def _handle_export(self) -> None:
            pub_path = state.data_dir / "public_inbound.json"
            auth_path = state.data_dir / "auth.json"
            settings_path = state.data_dir / "settings.json"
            links_path = state.data_dir / "share_links.txt"

            if not pub_path.is_file() or not settings_path.is_file():
                self._send_json(
                    200,
                    {
                        "ready": False,
                        "public_sub_url": "",
                        "public_sub_qr_svg": None,
                        "public_sub_urls": {"v2rayn": "", "clash": "", "singbox": ""},
                        "public_sub_qr_svgs": {"v2rayn": None, "clash": None, "singbox": None},
                        "available_regions": [],
                        "subscriptions": [],
                        "lan_proxies": [],
                        "share_links": [],
                        "public_info": None,
                    },
                )
                return

            pub = json.loads(pub_path.read_text(encoding="utf-8"))
            settings = load_settings(settings_path)
            all_regions = settings["regions"]
            active_regions = [r for r in all_regions if r.get("enabled", True)]
            active_tags = {str(r["tag"]) for r in active_regions}
            scheme = "https" if is_sub_https_active(state.data_dir) else "http"
            usage_map = get_all_sub_usage(state.data_dir)
            default_item = self._format_subscription_item(
                sub_id="default",
                is_default=True,
                name=self._msg("默认全量订阅", "Default (All Regions)"),
                token=str(pub["sub_token"]),
                enabled=True,
                include_auto=True,
                selected_regions=[str(r["tag"]) for r in active_regions],
                scheme=scheme,
                pub=pub,
                active_tags=active_tags,
                usage=usage_map.get("default"),
            )
            public_sub_url = default_item["urls"]["v2rayn"]
            public_sub_urls = default_item["urls"]
            public_sub_qr_svgs = default_item["qr_svgs"]

            subscriptions = [default_item]
            for sub in pub.get("subscriptions") or []:
                if not isinstance(sub, dict) or not sub.get("id") or not sub.get("token"):
                    continue
                sub_id_str = str(sub["id"])
                subscriptions.append(
                    self._format_subscription_item(
                        sub_id=sub_id_str,
                        is_default=False,
                        name=str(sub.get("name") or sub_id_str),
                        token=str(sub["token"]),
                        enabled=bool(sub.get("enabled", True)),
                        include_auto=bool(sub.get("include_auto", False)),
                        selected_regions=[str(t) for t in (sub.get("regions") or [])],
                        scheme=scheme,
                        pub=pub,
                        active_tags=active_tags,
                        expires_at=str(sub.get("expires_at") or ""),
                        traffic_limit_gb=float(sub.get("traffic_limit_gb") or 0.0),
                        disabled_reason=str(sub.get("disabled_reason") or ""),
                        usage=usage_map.get(sub_id_str),
                    )
                )

            available_regions = [
                {
                    "tag": str(r["tag"]),
                    "remark": str(r["remark"]),
                    "enabled": bool(r.get("enabled", True)),
                }
                for r in all_regions
            ]

            auth_users = []
            if auth_path.is_file():
                auth_users = json.loads(auth_path.read_text(encoding="utf-8")).get("users", [])
            u0 = auth_users[0] if auth_users else {"username": "", "password": ""}

            lan_proxies = [
                {
                    "tag": "auto",
                    "remark": str(settings["lan_auto_remark"]),
                    "port": int(settings["lan_auto_port"]),
                    "username": str(u0.get("username") or ""),
                    "password": str(u0.get("password") or ""),
                }
            ]
            for r in active_regions:
                lan_proxies.append(
                    {
                        "tag": str(r["tag"]),
                        "remark": str(r["remark"]),
                        "port": int(r["lan_port"]),
                        "username": str(u0.get("username") or ""),
                        "password": str(u0.get("password") or ""),
                    }
                )

            user_order = ["auto", *(str(r["tag"]) for r in active_regions)]
            remark_map = {"auto": str(settings["lan_auto_remark"])}
            for r in active_regions:
                remark_map[str(r["tag"])] = str(r["remark"])

            raw_links: list[str] = []
            if links_path.is_file():
                raw_links = [
                    line.strip()
                    for line in links_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
            share_links = []
            for idx, uri in enumerate(raw_links):
                tag = user_order[idx] if idx < len(user_order) else f"node-{idx}"
                share_links.append(
                    {
                        "tag": tag,
                        "remark": remark_map.get(tag, tag),
                        "uri": uri,
                        "qr_svg": _make_qr_svg(uri),
                    }
                )

            # NEVER expose private_key or raw custom subscription UUIDs!
            users_map = pub.get("users") if isinstance(pub.get("users"), dict) else {}
            self._send_json(
                200,
                {
                    "ready": True,
                    "public_sub_url": public_sub_url,
                    "public_sub_qr_svg": public_sub_qr_svgs["v2rayn"],
                    "public_sub_urls": public_sub_urls,
                    "public_sub_qr_svgs": public_sub_qr_svgs,
                    "available_regions": available_regions,
                    "subscriptions": subscriptions,
                    "lan_proxies": lan_proxies,
                    "share_links": share_links,
                    "public_info": {
                        "domain": pub["domain"],
                        "vless_port": pub["vless_port"],
                        "sub_port": pub["sub_port"],
                        "sni": pub["sni"],
                        "short_id": pub["short_id"],
                        "public_key": pub["public_key"],
                        "hy2_enabled": bool(settings.get("public_hy2_enabled", False)),
                        "hy2_port": int(settings.get("public_hy2_port", 20821)),
                        "users": [u for u in user_order if u in users_map],
                    },
                },
            )

        def _handle_create_subscription(self) -> None:
            if state.is_setup_mode():
                raise ValueError(self._msg("尚未完成初始化配置", "Setup not complete yet"))
            body = self._read_json_body()
            pub_path = state.data_dir / "public_inbound.json"
            settings_path = state.data_dir / "settings.json"
            settings = load_settings(settings_path)
            all_region_tags = {str(r["tag"]) for r in settings["regions"]}
            active_tags = {str(r["tag"]) for r in settings["regions"] if r.get("enabled", True)}
            name, enabled, include_auto, regions, expires_at, traffic_limit_gb = self._validate_custom_sub_payload(body, all_region_tags)

            with state.mutation_guard():
                pub = json.loads(pub_path.read_text(encoding="utf-8"))
                old_text = pub_path.read_text(encoding="utf-8")
                subs = pub.get("subscriptions") if isinstance(pub.get("subscriptions"), list) else []
                if len(subs) >= _MAX_CUSTOM_SUBS:
                    raise ValueError(
                        self._msg(
                            f"自定义订阅数量已达上限（{_MAX_CUSTOM_SUBS}）",
                            f"Maximum number of custom subscriptions reached ({_MAX_CUSTOM_SUBS})",
                        )
                    )
                existing_ids = {str(s.get("id") or "") for s in subs if isinstance(s, dict)}
                existing_tokens = {str(pub.get("sub_token") or "")} | {
                    str(s.get("token") or "") for s in subs if isinstance(s, dict)
                }
                sub_id = f"sub_{secrets.token_hex(4)}"
                while sub_id in existing_ids:
                    sub_id = f"sub_{secrets.token_hex(4)}"
                token = generate_sub_token()
                while token in existing_tokens:
                    token = generate_sub_token()
                targets = (["auto"] if include_auto else []) + regions
                new_sub: dict[str, Any] = {
                    "id": sub_id,
                    "name": name,
                    "token": token,
                    "enabled": enabled,
                    "include_auto": include_auto,
                    "regions": regions,
                    "users": {t: str(uuid.uuid4()) for t in targets},
                    "hy2_users": {t: generate_hy2_password() for t in targets},
                    "expires_at": expires_at,
                    "traffic_limit_gb": traffic_limit_gb,
                    "disabled_reason": "",
                }
                subs.append(new_sub)
                pub["subscriptions"] = subs
                write_secure_file(pub_path, json.dumps(pub, indent=2, ensure_ascii=False) + "\n")
                try:
                    sync_once(state.data_dir, state.sing_box_bin)
                except Exception as exc:
                    write_secure_file(pub_path, old_text)
                    raise RuntimeError(
                        self._msg(
                            f"创建自定义订阅失败（已回滚）: {exc}",
                            f"Failed to create custom subscription (rolled back): {exc}",
                        )
                    ) from exc
                reloaded = _signal_supervisor(signal.SIGUSR1) if enabled else False
                scheme = "https" if is_sub_https_active(state.data_dir) else "http"
                self._send_json(
                    201,
                    {
                        "ok": True,
                        "reloaded": reloaded,
                        "subscription": self._format_subscription_item(
                            sub_id=sub_id,
                            is_default=False,
                            name=name,
                            token=token,
                            enabled=enabled,
                            include_auto=include_auto,
                            selected_regions=regions,
                            scheme=scheme,
                            pub=pub,
                            active_tags=active_tags,
                            expires_at=expires_at,
                            traffic_limit_gb=traffic_limit_gb,
                            disabled_reason="",
                        ),
                    },
                )

        def _handle_update_subscription(self, sub_id: str) -> None:
            if sub_id == "default":
                raise ValueError(
                    self._msg("内置默认订阅不可编辑", "The built-in default subscription cannot be edited")
                )
            if state.is_setup_mode():
                raise ValueError(self._msg("尚未完成初始化配置", "Setup not complete yet"))
            body = self._read_json_body()
            pub_path = state.data_dir / "public_inbound.json"
            settings_path = state.data_dir / "settings.json"
            settings = load_settings(settings_path)
            all_region_tags = {str(r["tag"]) for r in settings["regions"]}
            active_tags = {str(r["tag"]) for r in settings["regions"] if r.get("enabled", True)}

            with state.mutation_guard():
                pub = json.loads(pub_path.read_text(encoding="utf-8"))
                old_text = pub_path.read_text(encoding="utf-8")
                subs = pub.get("subscriptions") if isinstance(pub.get("subscriptions"), list) else []
                target_sub = next((s for s in subs if isinstance(s, dict) and s.get("id") == sub_id), None)
                if target_sub is None:
                    raise FileNotFoundError(
                        self._msg(f"未找到订阅: {sub_id}", f"Subscription not found: {sub_id}")
                    )
                merged = {
                    "name": body.get("name", target_sub.get("name")),
                    "enabled": body.get("enabled", target_sub.get("enabled", True)),
                    "include_auto": body.get("include_auto", target_sub.get("include_auto", False)),
                    "regions": body.get("regions", target_sub.get("regions", [])),
                    "expires_at": body.get("expires_at", target_sub.get("expires_at", "")),
                    "traffic_limit_gb": body.get("traffic_limit_gb", target_sub.get("traffic_limit_gb", 0)),
                }
                name, enabled, include_auto, regions, expires_at, traffic_limit_gb = self._validate_custom_sub_payload(merged, all_region_tags)
                old_users = target_sub.get("users") if isinstance(target_sub.get("users"), dict) else {}
                old_hy2 = target_sub.get("hy2_users") if isinstance(target_sub.get("hy2_users"), dict) else {}
                new_targets = (["auto"] if include_auto else []) + regions
                new_users = {
                    t: (str(old_users[t]) if old_users.get(t) else str(uuid.uuid4()))
                    for t in new_targets
                }
                new_hy2 = {
                    t: (str(old_hy2[t]) if old_hy2.get(t) else generate_hy2_password())
                    for t in new_targets
                }
                disabled_reason = "" if enabled else str(target_sub.get("disabled_reason") or "")
                target_sub["name"] = name
                target_sub["enabled"] = enabled
                target_sub["include_auto"] = include_auto
                target_sub["regions"] = regions
                target_sub["users"] = new_users
                target_sub["hy2_users"] = new_hy2
                target_sub["expires_at"] = expires_at
                target_sub["traffic_limit_gb"] = traffic_limit_gb
                target_sub["disabled_reason"] = disabled_reason

                write_secure_file(pub_path, json.dumps(pub, indent=2, ensure_ascii=False) + "\n")
                try:
                    res = sync_once(state.data_dir, state.sing_box_bin)
                except Exception as exc:
                    write_secure_file(pub_path, old_text)
                    raise RuntimeError(
                        self._msg(
                            f"更新自定义订阅失败（已回滚）: {exc}",
                            f"Failed to update custom subscription (rolled back): {exc}",
                        )
                    ) from exc
                reloaded = _signal_supervisor(signal.SIGUSR1) if res.changed else False
                scheme = "https" if is_sub_https_active(state.data_dir) else "http"
                usage_map = get_all_sub_usage(state.data_dir)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "reloaded": reloaded,
                        "subscription": self._format_subscription_item(
                            sub_id=sub_id,
                            is_default=False,
                            name=name,
                            token=str(target_sub["token"]),
                            enabled=enabled,
                            include_auto=include_auto,
                            selected_regions=regions,
                            scheme=scheme,
                            pub=pub,
                            active_tags=active_tags,
                            expires_at=expires_at,
                            traffic_limit_gb=traffic_limit_gb,
                            disabled_reason=disabled_reason,
                            usage=usage_map.get(sub_id),
                        ),
                    },
                )

        def _handle_delete_subscription(self, sub_id: str) -> None:
            if sub_id == "default":
                raise ValueError(
                    self._msg("内置默认订阅不可删除", "The built-in default subscription cannot be deleted")
                )
            if state.is_setup_mode():
                raise ValueError(self._msg("尚未完成初始化配置", "Setup not complete yet"))
            pub_path = state.data_dir / "public_inbound.json"
            with state.mutation_guard():
                pub = json.loads(pub_path.read_text(encoding="utf-8"))
                old_text = pub_path.read_text(encoding="utf-8")
                subs = pub.get("subscriptions") if isinstance(pub.get("subscriptions"), list) else []
                new_subs = [s for s in subs if not (isinstance(s, dict) and s.get("id") == sub_id)]
                if len(new_subs) == len(subs):
                    raise FileNotFoundError(
                        self._msg(f"未找到订阅: {sub_id}", f"Subscription not found: {sub_id}")
                    )
                pub["subscriptions"] = new_subs
                write_secure_file(pub_path, json.dumps(pub, indent=2, ensure_ascii=False) + "\n")
                try:
                    res = sync_once(state.data_dir, state.sing_box_bin)
                except Exception as exc:
                    write_secure_file(pub_path, old_text)
                    raise RuntimeError(
                        self._msg(
                            f"删除自定义订阅失败（已回滚）: {exc}",
                            f"Failed to delete custom subscription (rolled back): {exc}",
                        )
                    ) from exc
                reloaded = _signal_supervisor(signal.SIGUSR1) if res.changed else False
                self._send_json(200, {"ok": True, "deleted": sub_id, "reloaded": reloaded})

        def _handle_rotate_subscription(self, sub_id: str) -> None:
            if state.is_setup_mode():
                raise ValueError(self._msg("尚未完成初始化配置", "Setup not complete yet"))
            body = self._read_json_body()
            target = str(body.get("target") or "token").strip().lower()
            if target not in {"token", "uuids", "both"}:
                raise ValueError(
                    self._msg(
                        "target 必须为 token、uuids 或 both",
                        "target must be token, uuids, or both",
                    )
                )
            pub_path = state.data_dir / "public_inbound.json"
            with state.mutation_guard():
                pub = json.loads(pub_path.read_text(encoding="utf-8"))
                old_text = pub_path.read_text(encoding="utf-8")
                subs = pub.get("subscriptions") if isinstance(pub.get("subscriptions"), list) else []
                existing_tokens = {str(pub.get("sub_token") or "")} | {
                    str(s.get("token") or "") for s in subs if isinstance(s, dict)
                }

                def _fresh_token() -> str:
                    tok = generate_sub_token()
                    while tok in existing_tokens:
                        tok = generate_sub_token()
                    existing_tokens.add(tok)
                    return tok

                need_sb_reload = False
                if sub_id == "default":
                    if target in {"token", "both"}:
                        pub["sub_token"] = _fresh_token()
                    if target in {"uuids", "both"}:
                        users_map = pub.get("users")
                        if isinstance(users_map, dict):
                            for k in list(users_map.keys()):
                                users_map[k] = str(uuid.uuid4())
                        hy2_map = pub.get("hy2_users")
                        if isinstance(hy2_map, dict):
                            for k in list(hy2_map.keys()):
                                hy2_map[k] = generate_hy2_password()
                        need_sb_reload = True
                else:
                    target_sub = next((s for s in subs if isinstance(s, dict) and s.get("id") == sub_id), None)
                    if target_sub is None:
                        raise FileNotFoundError(
                            self._msg(f"未找到订阅: {sub_id}", f"Subscription not found: {sub_id}")
                        )
                    if target in {"token", "both"}:
                        target_sub["token"] = _fresh_token()
                    if target in {"uuids", "both"}:
                        sub_users = target_sub.get("users") if isinstance(target_sub.get("users"), dict) else {}
                        for k in list(sub_users.keys()):
                            sub_users[k] = str(uuid.uuid4())
                        target_sub["users"] = sub_users
                        sub_hy2 = target_sub.get("hy2_users") if isinstance(target_sub.get("hy2_users"), dict) else {}
                        for k in list(sub_hy2.keys()):
                            sub_hy2[k] = generate_hy2_password()
                        target_sub["hy2_users"] = sub_hy2
                        need_sb_reload = bool(target_sub.get("enabled", True))

                write_secure_file(pub_path, json.dumps(pub, indent=2, ensure_ascii=False) + "\n")
                try:
                    res = sync_once(state.data_dir, state.sing_box_bin)
                except Exception as exc:
                    write_secure_file(pub_path, old_text)
                    raise RuntimeError(
                        self._msg(
                            f"轮换失败（已回滚）: {exc}",
                            f"Rotation failed (rolled back): {exc}",
                        )
                    ) from exc

                reloaded = False
                if sub_id == "default" and target in {"token", "both"}:
                    reloaded = _signal_supervisor(signal.SIGUSR2)
                elif need_sb_reload and res.changed:
                    reloaded = _signal_supervisor(signal.SIGUSR1)
                self._send_json(200, {"ok": True, "id": sub_id, "target": target, "reloaded": reloaded})

        def _handle_rotate(self) -> None:
            if state.is_setup_mode():
                raise ValueError(self._msg("尚未完成初始化配置", "Setup not complete yet"))
            pub_path = state.data_dir / "public_inbound.json"
            if not pub_path.is_file():
                raise ValueError(
                    self._msg(
                        "public_inbound.json 尚未生成",
                        "public_inbound.json has not been generated yet",
                    )
                )
            body = self._read_json_body()
            target = str(body.get("target") or "").strip()
            with state.mutation_guard():
                pub = json.loads(pub_path.read_text(encoding="utf-8"))
                old_text = pub_path.read_text(encoding="utf-8")

                if target == "sub_token":
                    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                    pub["sub_token"] = "".join(secrets.choice(alphabet) for _ in range(32))
                elif target == "reality_keypair":
                    priv, pub_key = generate_reality_keypair(state.sing_box_bin)
                    pub["private_key"] = priv
                    pub["public_key"] = pub_key
                    pub["short_id"] = secrets.token_hex(4)
                elif target == "user_uuid":
                    user = str(body.get("user") or "").strip()
                    users_map = pub.get("users")
                    if not isinstance(users_map, dict) or user not in users_map:
                        raise ValueError(
                            self._msg(
                                f"未知的地区/用户标识: {user!r}",
                                f"Unknown region/user identifier: {user!r}",
                            )
                        )
                    users_map[user] = str(uuid.uuid4())
                    hy2_map = pub.get("hy2_users")
                    if isinstance(hy2_map, dict) and user in hy2_map:
                        hy2_map[user] = generate_hy2_password()
                else:
                    raise ValueError(
                        self._msg(
                            "target 必须为 sub_token、reality_keypair 或 user_uuid",
                            "target must be sub_token, reality_keypair, or user_uuid",
                        )
                    )

                write_secure_file(pub_path, json.dumps(pub, indent=2, ensure_ascii=False) + "\n")
                try:
                    sync_once(state.data_dir, state.sing_box_bin)
                except Exception as exc:
                    write_secure_file(pub_path, old_text)
                    raise RuntimeError(
                        self._msg(
                            f"轮换失败（已回滚）: {exc}",
                            f"Rotation failed (rolled back): {exc}",
                        )
                    ) from exc

                # Full reload so sub_server refreshes sub_token and sing-box refreshes keys/UUIDs.
                reloaded = _signal_supervisor(signal.SIGUSR2)
                self._send_json(200, {"ok": True, "target": target, "reloaded": reloaded})

        def _handle_get_tls(self) -> None:
            ali_key, ali_secret, configured = parse_alidns_env(state.data_dir)
            domain = ""
            acme_email = ""
            sub_port = 20880
            settings_path = state.data_dir / "settings.json"
            if settings_path.is_file():
                try:
                    s = load_settings(settings_path)
                    domain = str(s["domain"])
                    acme_email = str(s["acme_email"])
                    sub_port = int(s["sub_port"])
                except Exception:
                    pass

            tls_state = load_tls_state(state.data_dir)
            mirrored_email = str(tls_state.get("acme_email") or "").strip()
            if is_placeholder_acme_email(acme_email) and mirrored_email and not is_placeholder_acme_email(mirrored_email):
                acme_email = mirrored_email
            domain_issuable, domain_issue_reason = validate_issuable_domain(domain)
            email_placeholder = is_placeholder_acme_email(acme_email)
            effective_email = (
                resolve_effective_acme_email(acme_email, domain)[0] if domain_issuable else ""
            )

            self._send_json(
                200,
                {
                    "cert": _parse_cert_info(state.data_dir),
                    "domain": domain,
                    "acme_email": acme_email,
                    "acme_email_placeholder": email_placeholder,
                    "effective_acme_email": effective_email,
                    "acme_available": find_acme_sh() is not None,
                    "domain_issuable": domain_issuable,
                    "domain_issue_reason": domain_issue_reason,
                    "wildcard_preview": compute_wildcard_domain(domain) if domain_issuable else "",
                    "auto_renew": tls_state["auto_renew"],
                    "renew_before_days": tls_state["renew_before_days"],
                    "ca": tls_state["ca"],
                    "wildcard": tls_state["wildcard"],
                    "sub_https": bool(tls_state["sub_https"]),
                    "sub_https_active": is_sub_https_active(state.data_dir),
                    "sub_port": sub_port,
                    "admin_https": bool(tls_state["admin_https"]),
                    "admin_https_active": bool(self.server.is_tls_active()),
                    "admin_port": int(self.server.server_address[1]),
                    "supported_cas": list(SUPPORTED_CAS),
                    "last_auto_check_at": tls_state["last_auto_check_at"],
                    "job": tls_state["last_job"],
                    "dns": get_dns_status_payload(state.data_dir),
                    "alidns": {
                        "configured": configured,
                        "ali_key_masked": _mask_secret(ali_key),
                        "ali_secret_masked": _mask_secret(ali_secret),
                    },
                    "issue_command": "./scripts/docker-issue-cert.sh",
                    "issue_wildcard_command": "./scripts/docker-issue-cert.sh --wildcard",
                },
            )

        def _handle_issue_tls(self) -> None:
            body = self._read_json_body()
            ca_raw = body.get("ca")
            ca = str(ca_raw).strip().lower() if ca_raw is not None and str(ca_raw).strip() else None
            wildcard_raw = body.get("wildcard")
            wildcard = bool(wildcard_raw) if wildcard_raw is not None else None
            force = bool(body.get("force", False))
            action = "renew" if force else "issue"
            job = start_acme_job_async(
                state.data_dir,
                ca=ca,
                wildcard=wildcard,
                force=force,
                action=action,
            )
            self._send_json(202, {"ok": True, "job": job})

        def _handle_put_auto_renew(self) -> None:
            body = self._read_json_body()
            auto_renew = body.get("auto_renew") if "auto_renew" in body else None
            renew_before_days = body.get("renew_before_days") if "renew_before_days" in body else None
            ca = body.get("ca") if "ca" in body else None
            wildcard = body.get("wildcard") if "wildcard" in body else None
            sub_https = body.get("sub_https") if "sub_https" in body else None
            admin_https = body.get("admin_https") if "admin_https" in body else None
            st = update_auto_renew_config(
                state.data_dir,
                auto_renew=auto_renew,
                renew_before_days=renew_before_days,
                ca=ca,
                wildcard=wildcard,
                sub_https=sub_https,
                admin_https=admin_https,
            )
            if admin_https is not None:
                active = self.server.set_admin_https(bool(st["admin_https"]))
            else:
                active = self.server.is_tls_active()
            self._send_json(
                200,
                {
                    "ok": True,
                    "auto_renew": st["auto_renew"],
                    "renew_before_days": st["renew_before_days"],
                    "ca": st["ca"],
                    "wildcard": st["wildcard"],
                    "sub_https": bool(st["sub_https"]),
                    "sub_https_active": is_sub_https_active(state.data_dir),
                    "admin_https": bool(st["admin_https"]),
                    "admin_https_active": bool(active),
                    "admin_port": int(self.server.server_address[1]),
                },
            )

        def _handle_put_alidns(self) -> None:
            body = self._read_json_body()
            with state.mutation_guard():
                ali_key = str(body.get("ali_key") or "").strip()
                ali_secret = str(body.get("ali_secret") or "").strip()
                try:
                    dns_status = save_dns_credentials(
                        state.data_dir,
                        "alidns",
                        {"Ali_Key": ali_key, "Ali_Secret": ali_secret},
                    )
                except ValueError as exc:
                    raise ValueError(
                        self._msg(
                            f"AliDNS 凭据无效: {exc}",
                            f"Invalid AliDNS credentials: {exc}",
                        )
                    ) from exc
                new_key, new_secret, configured = parse_alidns_env(state.data_dir)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "configured": configured,
                        "ali_key_masked": _mask_secret(new_key),
                        "ali_secret_masked": _mask_secret(new_secret),
                        "dns": dns_status,
                    },
                )

        def _handle_put_dns(self) -> None:
            body = self._read_json_body()
            provider = str(body.get("provider") or "").strip().lower()
            credentials = body.get("credentials")
            if not isinstance(credentials, dict):
                raise ValueError(
                    self._msg(
                        "credentials 必须是对象",
                        "credentials must be an object",
                    )
                )
            with state.mutation_guard():
                dns_status = save_dns_credentials(state.data_dir, provider, credentials)
                ali_key, ali_secret, ali_cfg = parse_alidns_env(state.data_dir)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "dns": dns_status,
                        "alidns": {
                            "configured": ali_cfg,
                            "ali_key_masked": _mask_secret(ali_key),
                            "ali_secret_masked": _mask_secret(ali_secret),
                        },
                    },
                )

        def _handle_get_notifications(self) -> None:
            self._send_json(200, get_notifications_public_config(state.data_dir))

        def _handle_put_notifications(self) -> None:
            body = self._read_json_body()
            with state.mutation_guard():
                cfg = save_notifications_config(state.data_dir, body)
                self._send_json(200, {"ok": True, "notifications": cfg})

        def _handle_test_notifications(self) -> None:
            results = send_test_notification(state.data_dir)
            if not results:
                self._send_json(
                    200,
                    {
                        "ok": False,
                        "results": {},
                        "message": self._msg(
                            "没有已启用的通知渠道，请先配置并启用至少一个渠道",
                            "No enabled notification channels; enable at least one channel first",
                        ),
                    },
                )
                return
            all_ok = all(bool(v.get("ok")) for v in results.values())
            self._send_json(200, {"ok": all_ok, "results": results})

        def _get_clash_api_conn(self) -> tuple[int, str, list[str]]:
            settings_path = state.data_dir / "settings.json"
            if not settings_path.is_file():
                return (0, "", [])
            s = load_settings(settings_path)
            c_port = int(s.get("clash_api_port", 0) or 0)
            tags = [str(r["tag"]) for r in s["regions"] if r.get("enabled", True)]
            if c_port <= 0:
                return (0, "", tags)
            secret = load_or_create_clash_api_secret(state.data_dir)
            return (c_port, secret, tags)

        def _handle_get_telemetry(self) -> None:
            sub_usage = get_all_sub_usage(state.data_dir)
            try:
                c_port, c_secret, tags = self._get_clash_api_conn()
            except Exception:
                c_port, c_secret, tags = (0, "", [])
            if c_port <= 0 or state.is_setup_mode():
                self._send_json(
                    200,
                    {
                        "available": False,
                        "clash_api_port": c_port,
                        "up_bps": 0,
                        "down_bps": 0,
                        "active_conns": 0,
                        "history": get_recent_samples(state.data_dir, limit=30),
                        "regions": {},
                        "sub_usage": sub_usage,
                    },
                )
                return
            try:
                conns_payload = clash_get_connections(c_port, c_secret)
                proxies_payload = clash_get_proxies(c_port, c_secret)
                snap = state.collector.record_connections_snapshot(state.data_dir, conns_payload)
                regions_info = extract_region_selectors(proxies_payload, tags)
                sub_usage = get_all_sub_usage(state.data_dir)
                self._send_json(
                    200,
                    {
                        "available": True,
                        "clash_api_port": c_port,
                        "up_bps": snap["up_bps"],
                        "down_bps": snap["down_bps"],
                        "active_conns": snap["active_conns"],
                        "total_up": snap["total_up"],
                        "total_down": snap["total_down"],
                        "history": get_recent_samples(state.data_dir, limit=30),
                        "regions": regions_info,
                        "sub_usage": sub_usage,
                    },
                )
            except Exception:
                self._send_json(
                    200,
                    {
                        "available": False,
                        "clash_api_port": c_port,
                        "up_bps": 0,
                        "down_bps": 0,
                        "active_conns": 0,
                        "history": get_recent_samples(state.data_dir, limit=30),
                        "regions": {},
                        "sub_usage": sub_usage,
                    },
                )

        def _handle_proxies_delay(self) -> None:
            body = self._read_json_body()
            c_port, c_secret, tags = self._get_clash_api_conn()
            if c_port <= 0:
                raise ValueError(
                    self._msg(
                        "内部 clash_api 已禁用（clash_api_port=0）",
                        "Internal clash_api is disabled (clash_api_port=0)",
                    )
                )
            req_tag = str(body.get("tag") or "").strip().lower()
            targets = [req_tag] if req_tag else tags
            for t in targets:
                if t not in tags:
                    raise ValueError(
                        self._msg(f"未知或未启用的地区: {t}", f"Unknown or disabled region: {t}")
                    )
            delays: dict[str, int | None] = {}
            with ThreadPoolExecutor(max_workers=max(1, min(4, len(targets)))) as pool:
                futs = {t: pool.submit(clash_measure_delay, c_port, c_secret, t) for t in targets}
                for t, fut in futs.items():
                    delays[t] = fut.result()
            self._send_json(200, {"ok": True, "delays": delays})

        def _handle_proxies_select(self) -> None:
            body = self._read_json_body()
            group = str(body.get("group") or "").strip().lower()
            candidate = str(body.get("candidate") or "").strip()
            c_port, c_secret, tags = self._get_clash_api_conn()
            if c_port <= 0:
                raise ValueError(
                    self._msg(
                        "内部 clash_api 已禁用（clash_api_port=0）",
                        "Internal clash_api is disabled (clash_api_port=0)",
                    )
                )
            allowed_groups = set(tags) | {f"{t}-hop" for t in tags}
            if group not in allowed_groups:
                raise ValueError(
                    self._msg(f"未知或未启用的地区组: {group}", f"Unknown or disabled region group: {group}")
                )
            clash_select_proxy(c_port, c_secret, group, candidate)
            self._send_json(200, {"ok": True, "group": group, "candidate": candidate})

        def _handle_upload_tls(self) -> None:
            body = self._read_json_body()
            fullchain_pem = str(body.get("fullchain_pem") or "").strip()
            privkey_pem = str(body.get("privkey_pem") or "").strip()
            if "BEGIN CERTIFICATE" not in fullchain_pem:
                raise ValueError(
                    self._msg(
                        "fullchain.pem 内容无效（缺少 BEGIN CERTIFICATE）",
                        "Invalid fullchain.pem (missing BEGIN CERTIFICATE)",
                    )
                )
            if "PRIVATE KEY" not in privkey_pem:
                raise ValueError(
                    self._msg(
                        "privkey.pem 内容无效（缺少 PRIVATE KEY）",
                        "Invalid privkey.pem (missing PRIVATE KEY)",
                    )
                )

            with state.mutation_guard():
                certs_dir = state.data_dir / "certs"
                certs_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(certs_dir, 0o700)

                with tempfile.TemporaryDirectory() as tmp:
                    tmp_cert = Path(tmp) / "fullchain.pem"
                    tmp_key = Path(tmp) / "privkey.pem"
                    tmp_cert.write_text(fullchain_pem + "\n", encoding="utf-8")
                    tmp_key.write_text(privkey_pem + "\n", encoding="utf-8")
                    os.chmod(tmp_key, 0o600)
                    try:
                        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                        ctx.load_cert_chain(certfile=str(tmp_cert), keyfile=str(tmp_key))
                    except Exception as exc:
                        raise ValueError(
                            self._msg(
                                f"证书与私钥校验失败（不匹配或格式错误）: {exc}",
                                f"Certificate/key validation failed (mismatch or invalid format): {exc}",
                            )
                        ) from exc

                    dest_cert = certs_dir / "fullchain.pem"
                    dest_key = certs_dir / "privkey.pem"
                    write_secure_file(dest_key, privkey_pem + "\n")
                    write_secure_file(dest_cert, fullchain_pem + "\n")
                    os.chmod(dest_cert, 0o644)
                    os.chmod(dest_key, 0o600)

                self._send_json(
                    200,
                    {
                        "ok": True,
                        "cert": _parse_cert_info(state.data_dir),
                        "message": self._msg(
                            "证书已校验并安装，可在下方按需单独开启订阅链接 HTTPS 或管理端 HTTPS",
                            "Certificate verified and installed; you can now independently enable HTTPS for subscriptions or the Admin Console below",
                        ),
                    },
                )

        def _handle_get_logs(self, qs: dict[str, list[str]]) -> None:
            try:
                tail = int((qs.get("tail") or ["200"])[0])
            except ValueError:
                tail = 200
            tail = max(10, min(1000, tail))
            query = str((qs.get("q") or [""])[0]).strip().lower()

            log_file = get_log_file()
            if not log_file.is_file():
                self._send_json(200, {"lines": []})
                return
            max_log_bytes = 512 * 1024
            with open(log_file, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                offset = max(0, size - max_log_bytes)
                fh.seek(offset, os.SEEK_SET)
                raw_bytes = fh.read(max_log_bytes)
            text = raw_bytes.decode("utf-8", errors="replace")
            lines = text.splitlines()
            if offset > 0 and lines:
                lines = lines[1:]
            if query:
                lines = [ln for ln in lines if query in ln.lower()]
            sliced = [_redact(ln) for ln in lines[-tail:]]
            self._send_json(200, {"lines": sliced})

        def _handle_get_version(self, qs: dict[str, list[str]]) -> None:
            raw_force = str((qs.get("force") or [""])[0]).strip().lower()
            force = raw_force in {"1", "true", "yes"}
            info = check_latest_release(state.data_dir, state.sing_box_bin, force=force)
            self._send_json(200, info)

        def _handle_change_password(self) -> None:
            client_ip = self.client_address[0]
            blocked, retry_after, scope = state.rate_limiter.check_block(client_ip)
            if blocked:
                self._send_rate_limited(retry_after, scope)
                return
            body = self._read_json_body()
            current_password = str(body.get("current_password") or "")
            new_password = str(body.get("new_password") or "")
            info: dict[str, Any] = {}
            new_secret = ""
            wrong_current = False
            with acquire_auth_slot(timeout=2.0) as acquired:
                if not acquired:
                    self._send_json(
                        429,
                        {
                            "error": self._msg(
                                "认证请求过于频繁，请稍后再试",
                                "Too many concurrent authentication attempts; please retry shortly",
                            ),
                            "retry_after": 2,
                            "locked_scope": "busy",
                        },
                        extra_headers=[("Retry-After", "2")],
                    )
                    return
                blocked, retry_after, scope = state.rate_limiter.check_block(client_ip)
                if blocked:
                    self._send_rate_limited(retry_after, scope)
                    return
                try:
                    new_secret = change_admin_password(
                        state.data_dir,
                        current_password,
                        new_password,
                        _acquire_slot=False,
                    )
                except PermissionError:
                    wrong_current = True
                    info = state.rate_limiter.record_failure(client_ip)
                else:
                    state.rate_limiter.record_success(client_ip)

            if wrong_current:
                if info["locked"]:
                    sys.stdout.write(
                        f"[admin] Auth lockout triggered on password change from {client_ip} "
                        f"(scope={info['scope']}, retry_after={info['retry_after']}s, strikes={info['strikes']})\n"
                    )
                else:
                    sys.stdout.write(
                        f"[admin] Failed password change verification from {client_ip} "
                        f"(ip_fails={info['ip_failures']}/{state.rate_limiter.max_failures}, "
                        f"global_fails={info['global_failures']}/{state.rate_limiter.global_max_failures})\n"
                    )
                sys.stdout.flush()
                if info["delay_seconds"] > 0:
                    time.sleep(info["delay_seconds"])
                if info["locked"]:
                    wait_str = _format_wait_duration(info["retry_after"], self._req_lang())
                    self._send_json(
                        403,
                        {
                            "error": self._msg(
                                f"当前密码不正确，已触发防暴力破解保护，请 {wait_str} 后再试",
                                f"Current password is incorrect; locked for {wait_str}",
                            ),
                            "remaining_attempts": 0,
                            "retry_after": info["retry_after"],
                            "locked_scope": info["scope"],
                        },
                        extra_headers=[("Retry-After", str(info["retry_after"]))],
                    )
                else:
                    rem = min(info["ip_remaining"], info["global_remaining"])
                    self._send_json(
                        403,
                        {
                            "error": self._msg(
                                f"当前密码不正确（还可尝试 {rem} 次）",
                                f"Current password is incorrect ({rem} attempt(s) remaining)",
                            ),
                            "remaining_attempts": rem,
                        },
                    )
                return
            state.session_secret = new_secret
            cookie_val, csrf_token = issue_session(state.session_secret, SESSION_TTL_SECONDS)
            cookie_header = (
                f"{SESSION_COOKIE_NAME}={cookie_val}; HttpOnly; SameSite=Strict; "
                f"Path=/; Max-Age={SESSION_TTL_SECONDS}"
            )
            if isinstance(self.connection, ssl.SSLSocket):
                cookie_header += "; Secure"
            self._send_json(
                200,
                {"ok": True, "csrf_token": csrf_token},
                extra_headers=[("Set-Cookie", cookie_header)],
            )

        def _handle_probe(self) -> None:
            if state.is_setup_mode():
                raise ValueError(
                    self._msg(
                        "尚未完成初始化配置，无法测速",
                        "Setup not complete yet; unable to probe",
                    )
                )
            body = self._read_json_body()
            settings_path = state.data_dir / "settings.json"
            settings = load_settings(settings_path)
            active_regions = [r for r in settings["regions"] if r.get("enabled", True)]

            req_tags = body.get("tags")
            if isinstance(req_tags, list) and req_tags:
                wanted = {str(t).strip().lower() for t in req_tags if str(t).strip()}
                targets = [r for r in active_regions if str(r["tag"]).lower() in wanted]
            else:
                targets = active_regions

            if not targets:
                self._send_json(200, {"results": {}})
                return

            auth_path = state.data_dir / "auth.json"
            username = ""
            password = ""
            if auth_path.is_file():
                users = json.loads(auth_path.read_text(encoding="utf-8")).get("users", [])
                if isinstance(users, list) and users and isinstance(users[0], dict):
                    username = str(users[0].get("username") or "")
                    password = str(users[0].get("password") or "")

            results: dict[str, Any] = {}
            max_workers = max(1, min(8, len(targets)))
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                futures = [
                    pool.submit(
                        _probe_single_region,
                        str(r["tag"]),
                        int(r["lan_port"]),
                        username,
                        password,
                    )
                    for r in targets
                ]
                for fut in futures:
                    res = fut.result()
                    results[str(res["tag"])] = {
                        "ok": res["ok"],
                        "latency_ms": res["latency_ms"],
                        "egress_ip": res["egress_ip"],
                        "error": res["error"],
                    }
            self._send_json(200, {"results": results})

        def _handle_config_preview(self) -> None:
            config_path = state.data_dir / "config.json"
            if not config_path.is_file():
                self._send_json(200, {"ready": False, "config_json": ""})
                return
            cfg = json.loads(config_path.read_text(encoding="utf-8"))
            redacted = _redact_config_obj(cfg)
            self._send_json(
                200,
                {
                    "ready": True,
                    "config_json": json.dumps(redacted, indent=2, ensure_ascii=False) + "\n",
                },
            )

        def _handle_reload(self) -> None:
            body = self._read_json_body()
            full = bool(body.get("full", False))
            signum = signal.SIGUSR2 if full else signal.SIGUSR1
            signaled = _signal_supervisor(signum)
            self._send_json(200, {"ok": True, "full": full, "signaled": signaled})

        def _handle_backup(self) -> None:
            settings_path = state.data_dir / "settings.json"
            auth_path = state.data_dir / "auth.json"
            pub_path = state.data_dir / "public_inbound.json"
            tls_st = load_tls_state(state.data_dir)
            payload: dict[str, Any] = {
                "schema_version": 1,
                "exported_at": datetime.now(timezone.utc)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z"),
                "app_version": get_current_version(),
                "settings": (
                    json.loads(settings_path.read_text(encoding="utf-8"))
                    if settings_path.is_file()
                    else None
                ),
                "auth": (
                    json.loads(auth_path.read_text(encoding="utf-8"))
                    if auth_path.is_file()
                    else None
                ),
                "public_inbound": (
                    json.loads(pub_path.read_text(encoding="utf-8"))
                    if pub_path.is_file()
                    else None
                ),
                "tls_prefs": {
                    "auto_renew": bool(tls_st["auto_renew"]),
                    "renew_before_days": int(tls_st["renew_before_days"]),
                    "ca": str(tls_st["ca"]),
                    "wildcard": bool(tls_st["wildcard"]),
                    "sub_https": bool(tls_st["sub_https"]),
                    "admin_https": bool(tls_st["admin_https"]),
                    "acme_email": str(tls_st.get("acme_email") or ""),
                },
            }
            self._send_json(
                200,
                payload,
                extra_headers=[
                    ("Content-Disposition", 'attachment; filename="relay-box-backup.json"')
                ],
            )

        def _handle_backup_restore(self) -> None:
            body = self._read_json_body()
            backup = body.get("backup") if isinstance(body.get("backup"), dict) else body
            if backup.get("schema_version") != 1:
                raise ValueError(
                    self._msg(
                        "不支持的备份格式或 schema_version",
                        "Unsupported backup format or schema_version",
                    )
                )
            raw_settings = backup.get("settings")
            if not isinstance(raw_settings, dict):
                raise ValueError(
                    self._msg("备份中缺少 settings 字段", "Backup is missing 'settings'")
                )
            validated_settings = validate_settings_dict(raw_settings, source_label="backup settings")

            clean_auth: dict[str, Any] | None = None
            raw_auth = backup.get("auth")
            if raw_auth is not None:
                if not isinstance(raw_auth, dict) or not isinstance(raw_auth.get("users"), list) or not raw_auth["users"]:
                    raise ValueError(
                        self._msg("备份中的 auth.users 无效", "Invalid auth.users in backup")
                    )
                auth_users_clean: list[dict[str, str]] = []
                seen_users: set[str] = set()
                for idx, entry in enumerate(raw_auth["users"]):
                    if not isinstance(entry, dict):
                        raise ValueError(
                            self._msg(f"备份中的 auth.users[{idx}] 无效", f"Invalid auth.users[{idx}] in backup")
                        )
                    raw_u = str(entry.get("username") or "")
                    u = raw_u.strip()
                    p = str(entry.get("password") or "")
                    if not u or not p or u in seen_users or _validate_lan_credential(raw_u, p) is not None:
                        raise ValueError(
                            self._msg(
                                f"备份中的 auth.users[{idx}] 无效",
                                f"Invalid auth.users[{idx}] in backup",
                            )
                        )
                    seen_users.add(u)
                    auth_users_clean.append({"username": u, "password": p})
                clean_auth = {"users": auth_users_clean}

            clean_pub: dict[str, Any] | None = None
            raw_pub = backup.get("public_inbound")
            if raw_pub is not None:
                if not isinstance(raw_pub, dict):
                    raise ValueError(
                        self._msg("备份中的 public_inbound 无效", "Invalid public_inbound in backup")
                    )
                for key in ("sub_token", "private_key", "public_key", "short_id", "users"):
                    if key not in raw_pub or not raw_pub[key]:
                        raise ValueError(
                            self._msg(
                                f"备份中的 public_inbound 缺少字段: {key}",
                                f"Backup public_inbound missing field: {key}",
                            )
                        )
                default_tok = str(raw_pub["sub_token"]).strip()
                if not _SUB_TOKEN_VALUE_RE.match(default_tok):
                    raise ValueError(
                        self._msg(
                            "备份中的 public_inbound.sub_token 格式无效",
                            "Invalid public_inbound.sub_token format in backup",
                        )
                    )
                if not isinstance(raw_pub["users"], dict):
                    raise ValueError(
                        self._msg(
                            "备份中的 public_inbound.users 必须是对象",
                            "Backup public_inbound.users must be an object",
                        )
                    )
                clean_pub_users: dict[str, str] = {}
                for k, v in raw_pub["users"].items():
                    if not isinstance(k, str) or not isinstance(v, str) or not v:
                        continue
                    try:
                        uuid.UUID(v)
                    except ValueError:
                        raise ValueError(
                            self._msg(
                                f"备份中的 public_inbound.users[{k!r}] UUID 格式无效",
                                f"Invalid UUID in backup public_inbound.users[{k!r}]",
                            )
                        ) from None
                    clean_pub_users[k] = v
                if not clean_pub_users:
                    raise ValueError(
                        self._msg(
                            "备份中的 public_inbound.users 不能为空",
                            "Backup public_inbound.users cannot be empty",
                        )
                    )
                pub_domain = _validate_hostname(
                    str(raw_pub.get("domain") or validated_settings["domain"]),
                    "public_inbound.domain",
                )
                pub_sni = _validate_hostname(
                    str(raw_pub.get("sni") or validated_settings["sni"]),
                    "public_inbound.sni",
                )
                pub_vless_port = _parse_port(
                    raw_pub.get("vless_port") or validated_settings["public_vless_port"],
                    "public_inbound.vless_port",
                )
                pub_sub_port = _parse_port(
                    raw_pub.get("sub_port") or validated_settings["sub_port"],
                    "public_inbound.sub_port",
                )
                pub_short_id = str(raw_pub["short_id"]).strip()
                if not _SHORT_ID_RE.match(pub_short_id):
                    raise ValueError(
                        self._msg(
                            "备份中的 public_inbound.short_id 格式无效",
                            "Invalid public_inbound.short_id format in backup",
                        )
                    )
                pub_priv_key = str(raw_pub["private_key"])
                pub_pub_key = str(raw_pub["public_key"])
                for kname, kval in (("private_key", pub_priv_key), ("public_key", pub_pub_key)):
                    if (
                        not kval
                        or len(kval) > 128
                        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in kval)
                    ):
                        raise ValueError(
                            self._msg(
                                f"备份中的 public_inbound.{kname} 格式无效",
                                f"Invalid public_inbound.{kname} format in backup",
                            )
                        )
                clean_subs: list[dict[str, Any]] = []
                if "subscriptions" in raw_pub:
                    if not isinstance(raw_pub["subscriptions"], list):
                        raise ValueError(
                            self._msg(
                                "备份中的 public_inbound.subscriptions 必须是数组",
                                "Backup public_inbound.subscriptions must be a list",
                            )
                        )
                    if len(raw_pub["subscriptions"]) > _MAX_CUSTOM_SUBS:
                        raise ValueError(
                            self._msg(
                                f"备份中的自定义订阅数量超过上限（{_MAX_CUSTOM_SUBS}）",
                                f"Backup custom subscriptions exceed limit ({_MAX_CUSTOM_SUBS})",
                            )
                        )
                    seen_ids: set[str] = set()
                    seen_tokens: set[str] = {default_tok}
                    for idx, s in enumerate(raw_pub["subscriptions"]):
                        sid = str(s.get("id") or "").strip().lower() if isinstance(s, dict) else ""
                        sname = str(s.get("name") or "").strip() if isinstance(s, dict) else ""
                        stok = str(s.get("token") or "").strip() if isinstance(s, dict) else ""
                        if (
                            not isinstance(s, dict)
                            or not SUB_ID_RE.match(sid)
                            or sid in seen_ids
                            or not sname
                            or len(sname) > 60
                            or not _SUB_TOKEN_VALUE_RE.match(stok)
                            or stok in seen_tokens
                            or not isinstance(s.get("regions"), list)
                            or not isinstance(s.get("users"), dict)
                        ):
                            raise ValueError(
                                self._msg(
                                    f"备份中的 public_inbound.subscriptions[{idx}] 无效",
                                    f"Invalid public_inbound.subscriptions[{idx}] in backup",
                                )
                            )
                        seen_ids.add(sid)
                        seen_tokens.add(stok)
                        sub_users_clean: dict[str, str] = {}
                        for uk, uv in s["users"].items():
                            if not isinstance(uk, str) or not isinstance(uv, str) or not uv:
                                continue
                            try:
                                uuid.UUID(uv)
                            except ValueError:
                                raise ValueError(
                                    self._msg(
                                        f"备份中的 public_inbound.subscriptions[{idx}].users[{uk!r}] UUID 格式无效",
                                        f"Invalid UUID in backup public_inbound.subscriptions[{idx}].users[{uk!r}]",
                                    )
                                ) from None
                            sub_users_clean[uk] = uv
                        clean_subs.append(
                            {
                                "id": sid,
                                "name": sname,
                                "token": stok,
                                "enabled": bool(s.get("enabled", True)),
                                "include_auto": bool(s.get("include_auto", False)),
                                "regions": [str(r).strip().lower() for r in s["regions"] if str(r).strip()],
                                "users": sub_users_clean,
                            }
                        )
                clean_pub = {
                    "domain": pub_domain,
                    "vless_port": pub_vless_port,
                    "sub_port": pub_sub_port,
                    "sub_token": default_tok,
                    "sni": pub_sni,
                    "private_key": pub_priv_key,
                    "public_key": pub_pub_key,
                    "short_id": pub_short_id,
                    "users": clean_pub_users,
                    "subscriptions": clean_subs,
                }

            raw_prefs = backup.get("tls_prefs")
            if raw_prefs is not None and not isinstance(raw_prefs, dict):
                raise ValueError(
                    self._msg("备份中的 tls_prefs 无效", "Invalid tls_prefs in backup")
                )

            with state.mutation_guard():
                snapshot_names = (
                    "settings.json",
                    "auth.json",
                    "public_inbound.json",
                    "config.json",
                    "tls_state.json",
                )
                snapshots: dict[str, bytes | None] = {}
                for name in snapshot_names:
                    p = state.data_dir / name
                    snapshots[name] = p.read_bytes() if p.is_file() else None

                old_urls_by_tag: dict[str, str] = {}
                if snapshots["settings.json"] is not None:
                    try:
                        old_raw = json.loads(snapshots["settings.json"].decode("utf-8"))  # type: ignore[union-attr]
                        for r in old_raw.get("regions", []):
                            if isinstance(r, dict) and r.get("tag"):
                                old_urls_by_tag[str(r["tag"]).strip().lower()] = str(r.get("sub_url") or "").strip()
                    except Exception:
                        pass
                strict_tags = {
                    str(r["tag"])
                    for r in validated_settings["regions"]
                    if r.get("enabled", True)
                    and old_urls_by_tag.get(str(r["tag"])) != str(r["sub_url"]).strip()
                }

                try:
                    write_secure_file(
                        state.data_dir / "settings.json",
                        json.dumps(validated_settings, indent=2, ensure_ascii=False) + "\n",
                    )
                    if clean_auth is not None:
                        write_secure_file(
                            state.data_dir / "auth.json",
                            json.dumps(clean_auth, indent=2, ensure_ascii=False) + "\n",
                        )
                    if clean_pub is not None:
                        write_secure_file(
                            state.data_dir / "public_inbound.json",
                            json.dumps(clean_pub, indent=2, ensure_ascii=False) + "\n",
                        )
                    result = sync_once(state.data_dir, state.sing_box_bin, strict_tags=strict_tags)
                    if isinstance(raw_prefs, dict):
                        prefs_email = str(raw_prefs.get("acme_email") or "").strip()
                        if not prefs_email or is_placeholder_acme_email(prefs_email):
                            prefs_email = validated_settings["acme_email"]
                        update_auto_renew_config(
                            state.data_dir,
                            auto_renew=raw_prefs.get("auto_renew")
                            if isinstance(raw_prefs.get("auto_renew"), bool)
                            else None,
                            renew_before_days=raw_prefs.get("renew_before_days")
                            if isinstance(raw_prefs.get("renew_before_days"), int)
                            and not isinstance(raw_prefs.get("renew_before_days"), bool)
                            else None,
                            ca=str(raw_prefs["ca"]) if raw_prefs.get("ca") else None,
                            wildcard=raw_prefs.get("wildcard")
                            if isinstance(raw_prefs.get("wildcard"), bool)
                            else None,
                            sub_https=(
                                bool(raw_prefs["sub_https"])
                                if isinstance(raw_prefs.get("sub_https"), bool)
                                and has_tls_certs(state.data_dir)
                                else None
                            ),
                            admin_https=(
                                bool(raw_prefs["admin_https"])
                                if isinstance(raw_prefs.get("admin_https"), bool)
                                and has_tls_certs(state.data_dir)
                                else None
                            ),
                            acme_email=prefs_email,
                        )
                    else:
                        update_auto_renew_config(
                            state.data_dir, acme_email=validated_settings["acme_email"]
                        )
                except Exception as exc:
                    for name, raw_bytes in snapshots.items():
                        p = state.data_dir / name
                        if raw_bytes is not None:
                            write_secure_file(p, raw_bytes.decode("utf-8"))
                        else:
                            p.unlink(missing_ok=True)
                    raise ValueError(
                        self._msg(
                            f"恢复备份失败（已回滚，原配置未受影响）: {_redact(str(exc))}",
                            f"Backup restore failed (rolled back; previous config unchanged): {_redact(str(exc))}",
                        )
                    ) from exc

                admin_https_active = self.server.set_admin_https(
                    bool(load_tls_state(state.data_dir).get("admin_https", False))
                )
                reloaded = _signal_supervisor(signal.SIGUSR2)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "reloaded": reloaded,
                        "regions_count": len(result.regions),
                        "admin_https_active": bool(admin_https_active),
                    },
                )

        def log_message(self, fmt: str, *args: object) -> None:
            raw_path = urlsplit(getattr(self, "path", "")).path
            if raw_path in {"/api/me", "/api/logs", "/api/tls"}:
                return
            addr = self.address_string()
            cmd = getattr(self, "command", "-")
            status = args[1] if len(args) > 1 else "-"
            sys.stdout.write(f"[admin] {addr} {cmd} {_redact(raw_path)} -> {status}\n")
            sys.stdout.flush()

    return AdminHandler


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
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
        self._conn_sem = threading.BoundedSemaphore(64)
        super().__init__(server_address, RequestHandlerClass)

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
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            request.settimeout(15)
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
                        super().finish_request(wrapped, client_address)
                    finally:
                        try:
                            wrapped.close()
                        except OSError:
                            pass
                    return
            super().finish_request(request, client_address)
        finally:
            self._conn_sem.release()


def create_server(
    data_dir: Path,
    sing_box_bin: Path,
    host: str | None = None,
    port: int = 20890,
) -> ReusableThreadingHTTPServer:
    resolved_host = host if host is not None else get_admin_host()
    admin_state = AdminState(data_dir, sing_box_bin)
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
