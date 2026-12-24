"""Hardened HTTP/HTTPS subscription server with smart UA adaptation, memory cache, and TLS hot-reload."""

from __future__ import annotations

import argparse
import base64
import hmac
import json
import re
import ssl
import sys
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from app.quota_store import get_sub_month_usage, parse_expires_at
from app.settings import get_data_dir

SUB_TOKEN_RE = re.compile(r"/sub/[^/\s?#]+")
_SUB_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
MAX_CONCURRENT_REQUESTS = 64
MAX_PAYLOAD_CACHE_ENTRIES = 64


def load_sub_settings(public_inbound_path: Path) -> tuple[int, str]:
    """Load subscription port and secret token from public_inbound.json."""
    cfg = json.loads(public_inbound_path.read_text(encoding="utf-8"))
    port = int(cfg["sub_port"])
    token = str(cfg["sub_token"])
    if not token:
        raise ValueError(f"sub_token in {public_inbound_path} is empty")
    return port, token


def _file_sig(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    if st.st_size == 0:
        return None
    return (st.st_mtime_ns, st.st_size)


def detect_format_from_ua(user_agent: str) -> str:
    """Detect subscription output format from client User-Agent when ?format= is omitted."""
    ua = str(user_agent or "").lower()
    if any(tok in ua for tok in ("clash", "mihomo", "stash", "flclash", "verge")):
        return "clash"
    if any(tok in ua for tok in ("sing-box", "singbox", "sfa", "sfi", "sfm", "hiddify", "karing")):
        return "singbox"
    return "v2rayn"


def _encode_profile_title(title: str) -> str:
    clean = str(title or "relay-box").replace("\r", " ").replace("\n", " ").strip() or "relay-box"
    encoded = base64.b64encode(clean.encode("utf-8")).decode("ascii")
    return f"base64:{encoded}"


class _PayloadCache:
    """Thread-safe LRU file payload cache invalidated by (mtime_ns, size)."""

    def __init__(self, max_entries: int = MAX_PAYLOAD_CACHE_ENTRIES) -> None:
        self.max_entries = max(1, max_entries)
        self._lock = threading.Lock()
        self._entries: OrderedDict[Path, tuple[tuple[int, int], bytes]] = OrderedDict()

    def read(self, path: Path) -> bytes | None:
        sig = _file_sig(path)
        if sig is None:
            with self._lock:
                self._entries.pop(path, None)
            return None
        with self._lock:
            cached = self._entries.get(path)
            if cached is not None and cached[0] == sig:
                self._entries.move_to_end(path)
                return cached[1]
        try:
            payload = path.read_bytes()
        except OSError:
            return None
        with self._lock:
            self._entries[path] = (sig, payload)
            self._entries.move_to_end(path)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
        return payload


def build_ssl_context(cert_path: Path, key_path: Path) -> ssl.SSLContext | None:
    """Create a TLS 1.2+ SSLContext if both cert and key files exist and are non-empty."""
    if _file_sig(cert_path) is None or _file_sig(key_path) is None:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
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
        self._last_sig: tuple[tuple[int, int] | None, tuple[int, int] | None, tuple[int, int] | None] = (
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


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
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
        self._conn_sem = threading.BoundedSemaphore(max(1, max_concurrent))
        super().__init__(server_address, RequestHandlerClass)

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
            request.settimeout(10)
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


FORMAT_SPECS: dict[str, tuple[str, str, str]] = {
    "v2rayn": ("sub.txt", "text/plain; charset=utf-8", "txt"),
    "clash": ("sub_clash.yaml", "text/yaml; charset=utf-8", "yaml"),
    "mihomo": ("sub_clash.yaml", "text/yaml; charset=utf-8", "yaml"),
    "yaml": ("sub_clash.yaml", "text/yaml; charset=utf-8", "yaml"),
    "singbox": ("sub_singbox.json", "application/json; charset=utf-8", "json"),
    "sing-box": ("sub_singbox.json", "application/json; charset=utf-8", "json"),
    "json": ("sub_singbox.json", "application/json; charset=utf-8", "json"),
}


class SubRegistryReloader:
    """Thread-safe lazy multi-token registry reloaded when public_inbound.json changes."""

    def __init__(self, public_inbound_path: Path, data_dir: Path, check_interval: float = 2.0) -> None:
        self.public_inbound_path = public_inbound_path
        self.data_dir = data_dir
        self.check_interval = check_interval
        self._lock = threading.Lock()
        self._last_check = 0.0
        self._last_sig: tuple[int, int] | None = None
        self._routes: list[tuple[str, Path, str, str, str, float]] = []
        self.refresh(force=True)

    def refresh(self, *, force: bool = False) -> list[tuple[str, Path, str, str, str, float]]:
        now = time.monotonic()
        if not force and (now - self._last_check) < self.check_interval:
            return self._routes
        with self._lock:
            now = time.monotonic()
            if not force and (now - self._last_check) < self.check_interval:
                return self._routes
            self._last_check = now
            sig = _file_sig(self.public_inbound_path)
            if sig == self._last_sig and not force:
                return self._routes
            if sig is None:
                self._routes = []
                self._last_sig = None
                return self._routes
            try:
                pub = json.loads(self.public_inbound_path.read_text(encoding="utf-8"))
                routes: list[tuple[str, Path, str, str, str, float]] = []
                default_tok = str(pub.get("sub_token") or "").strip()
                if default_tok:
                    routes.append((f"/sub/{default_tok}", self.data_dir, "default", "relay-box", "", 0.0))
                subs_root = self.data_dir / "subs"
                subs_root_resolved = subs_root.resolve()
                for sub in pub.get("subscriptions") or []:
                    if not isinstance(sub, dict) or not sub.get("enabled", True):
                        continue
                    sub_id = str(sub.get("id") or "").strip()
                    tok = str(sub.get("token") or "").strip()
                    display_name = str(sub.get("name") or sub_id).strip() or sub_id
                    expires_at = str(sub.get("expires_at") or "").strip()
                    try:
                        limit_gb = float(sub.get("traffic_limit_gb") or 0.0)
                    except (TypeError, ValueError):
                        limit_gb = 0.0
                    if sub_id and tok and _SUB_ID_RE.match(sub_id):
                        candidate_dir = subs_root / sub_id
                        if candidate_dir.resolve().parent == subs_root_resolved:
                            routes.append((f"/sub/{tok}", candidate_dir, sub_id, display_name, expires_at, max(0.0, limit_gb)))
                self._routes = routes
                self._last_sig = sig
            except Exception as exc:
                print(
                    f"[sub_server] Warning: failed to reload subscription registry ({exc})",
                    file=sys.stderr,
                    flush=True,
                )
            return self._routes

    def resolve_entry(self, req_path: str) -> tuple[Path, str, str, str, float] | None:
        routes = self.refresh(force=False)
        matched: tuple[Path, str, str, str, float] | None = None
        for expected_path, base_dir, sub_id, display_name, expires_at, limit_gb in routes:
            if hmac.compare_digest(req_path, expected_path):
                matched = (base_dir, sub_id, display_name, expires_at, limit_gb)
        return matched

    def resolve(self, req_path: str) -> Path | None:
        entry = self.resolve_entry(req_path)
        return entry[0] if entry is not None else None


def make_handler(
    expected_path: str,
    sub_path: Path,
    *,
    registry_reloader: SubRegistryReloader | None = None,
):
    data_dir = sub_path.parent
    payload_cache = _PayloadCache()

    class SubscriptionHandler(BaseHTTPRequestHandler):
        server_version = ""
        sys_version = ""

        def _handle(self, send_body: bool) -> None:
            parsed = urlsplit(self.path)
            req_path = parsed.path
            entry: tuple[Path, str, str, str, float] | None = None
            if registry_reloader is not None:
                entry = registry_reloader.resolve_entry(req_path)
            elif hmac.compare_digest(req_path, expected_path):
                entry = (data_dir, "default", "relay-box", "", 0.0)

            if entry is not None:
                base_dir, sub_id, display_name, expires_at, limit_gb = entry
                fmt_values = parse_qs(parsed.query).get("format", [])
                raw_fmt = (fmt_values[0] if fmt_values else "").strip().lower()
                if raw_fmt:
                    fmt_key = raw_fmt
                else:
                    fmt_key = detect_format_from_ua(self.headers.get("User-Agent", ""))
                if fmt_key not in FORMAT_SPECS:
                    self.send_response(400)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                filename, content_type, ext = FORMAT_SPECS[fmt_key]
                target_path = sub_path if (base_dir == data_dir and filename == "sub.txt") else (base_dir / filename)
                payload = payload_cache.read(target_path)
                if payload is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                safe_id = re.sub(r"[^a-zA-Z0-9_-]", "", sub_id) or "default"
                up_bytes, down_bytes = 0, 0
                try:
                    up_bytes, down_bytes = get_sub_month_usage(data_dir, sub_id)
                except Exception:
                    pass
                total_bytes = int(limit_gb * 1024 * 1024 * 1024) if limit_gb > 0 else 0
                expire_ts = 0
                if expires_at:
                    try:
                        exp_dt = parse_expires_at(expires_at)
                        expire_ts = int(exp_dt.timestamp()) if exp_dt is not None else 0
                    except ValueError:
                        expire_ts = 0
                self.send_response(200)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Vary", "User-Agent")
                self.send_header("Profile-Update-Interval", "24")
                self.send_header("Profile-Title", _encode_profile_title(display_name))
                self.send_header(
                    "Subscription-Userinfo",
                    f"upload={up_bytes}; download={down_bytes}; total={total_bytes}; expire={expire_ts}",
                )
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="relay-box-{safe_id}.{ext}"',
                )
                self.end_headers()
                if send_body:
                    self.wfile.write(payload)
                return

            self.send_response(404)
            self.send_header("Content-Length", "0")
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
                safe_path = "/sub/<redacted>" if req_path.startswith("/sub/") else req_path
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
