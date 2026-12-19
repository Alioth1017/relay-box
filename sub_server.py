#!/usr/bin/env python3
"""Minimal hardened HTTP/HTTPS server serving the Base64 v2rayN subscription at a secret token path."""

from __future__ import annotations

import argparse
import hmac
import json
import re
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent
PUBLIC_INBOUND_PATH = BASE_DIR / "public_inbound.json"
SUB_PATH = BASE_DIR / "sub.txt"
DEFAULT_CERT_PATH = BASE_DIR / "certs" / "fullchain.pem"
DEFAULT_KEY_PATH = BASE_DIR / "certs" / "privkey.pem"
SUB_TOKEN_RE = re.compile(r"/sub/[^/\s?#]+")


def load_sub_settings() -> tuple[int, str]:
    """Load subscription port and secret token from public_inbound.json."""
    cfg = json.loads(PUBLIC_INBOUND_PATH.read_text(encoding="utf-8"))
    port = int(cfg["sub_port"])
    token = str(cfg["sub_token"])
    if not token:
        raise ValueError("sub_token in public_inbound.json is empty")
    return port, token


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.ssl_context = ssl_context
        super().__init__(server_address, RequestHandlerClass)

    def finish_request(self, request, client_address) -> None:
        request.settimeout(10)
        if self.ssl_context is not None:
            try:
                request = self.ssl_context.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError):
                try:
                    request.close()
                except OSError:
                    pass
                return
        super().finish_request(request, client_address)


def make_handler(expected_path: str):
    class SubscriptionHandler(BaseHTTPRequestHandler):
        server_version = ""
        sys_version = ""

        def _handle(self, send_body: bool) -> None:
            req_path = urlsplit(self.path).path
            if hmac.compare_digest(req_path, expected_path):
                if not SUB_PATH.exists():
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                payload = SUB_PATH.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Profile-Update-Interval", "24")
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
                sys.stdout.write(f"{addr} {cmd} {safe_path} -> {status}\n")
            else:
                try:
                    msg = fmt % args if args else str(fmt)
                except Exception:
                    msg = str(fmt)
                msg = SUB_TOKEN_RE.sub("/sub/<redacted>", msg)
                sys.stdout.write(f"{addr} {msg}\n")
            sys.stdout.flush()

    return SubscriptionHandler


def build_ssl_context(cert_path: Path, key_path: Path) -> ssl.SSLContext | None:
    """Create a TLS 1.2+ SSLContext if both cert and key files exist and are non-empty."""
    if not (cert_path.is_file() and key_path.is_file()):
        return None
    if cert_path.stat().st_size == 0 or key_path.stat().st_size == 0:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def main() -> int:
    default_port, token = load_sub_settings()
    parser = argparse.ArgumentParser(description="Serve v2rayN subscription over HTTP or HTTPS.")
    parser.add_argument("--port", type=int, default=default_port, help="Listen port")
    parser.add_argument("--cert", type=Path, default=DEFAULT_CERT_PATH, help="TLS fullchain certificate path")
    parser.add_argument("--key", type=Path, default=DEFAULT_KEY_PATH, help="TLS private key path")
    args = parser.parse_args()

    ssl_context = build_ssl_context(args.cert, args.key)
    expected_path = f"/sub/{token}"
    server = ReusableThreadingHTTPServer(("0.0.0.0", args.port), make_handler(expected_path), ssl_context=ssl_context)
    if ssl_context is not None:
        print(f"Subscription server listening on https://0.0.0.0:{args.port} (TLS enabled)", flush=True)
    else:
        print(f"Subscription server listening on http://0.0.0.0:{args.port} (TLS pending: certs not found)", flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
