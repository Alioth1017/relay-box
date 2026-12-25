"""Reusable stateless helpers, QR caching, and static asset gzip/ETag cache for admin_server."""

from __future__ import annotations

import errno
import functools
import hashlib
import io
import ipaddress
import json
import os
import re
import selectors
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.http_utils import accepts_gzip, compress_gzip_bytes, etag_matches
from app.parsers.models import decode_base64_flexible
from app.parsers.uri import SUPPORTED_URI_SCHEMES
from app.settings import curl_escape, load_settings, redact_sensitive_text

CLASH_PROXIES_RE = re.compile(r"(?m)^proxies\s*:")
_REDACTED_CONFIG_KEYS = frozenset(
    {"password", "uuid", "private_key", "short_id", "pre_shared_key", "preshared_key", "secret"}
)
_REDACTED_HEADER_KEYS = frozenset({"authorization", "proxy-authorization", "cookie"})
_PROBE_URLS = ("https://api.ipify.org", "https://ifconfig.me/ip")
_COMPRESSIBLE_PREFIXES = ("text/", "application/javascript", "application/json", "image/svg+xml")


def validate_lan_credential(u: str, p: str) -> str | None:
    if len(u) > 128 or any(ch in u for ch in (":", "\r", "\n", "\x00")):
        return "invalid_username"
    if len(p) > 256 or any(ch in p for ch in ("\r", "\n", "\x00")):
        return "invalid_password"
    return None


def tcp_open(host: str, port: int, timeout: float = 0.35) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tcp_open_many(
    host: str,
    ports: list[int],
    *,
    timeout: float = 0.35,
) -> dict[int, bool]:
    """Probe multiple TCP ports concurrently without spawning threads via non-blocking selector."""
    unique_ports = list(dict.fromkeys(int(p) for p in ports))
    if not unique_ports:
        return {}
    if len(unique_ports) == 1:
        p = unique_ports[0]
        return {p: tcp_open(host, p, timeout=timeout)}

    results: dict[int, bool] = {p: False for p in unique_ports}
    try:
        addr_infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return results
    if not addr_infos:
        return results
    family, socktype, proto, _, base_sockaddr = addr_infos[0]
    base_ip = base_sockaddr[0]

    sel = selectors.DefaultSelector()
    pending: dict[socket.socket, int] = {}
    all_socks: list[socket.socket] = []
    in_progress = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY}
    if hasattr(errno, "WSAEINPROGRESS"):
        in_progress.add(getattr(errno, "WSAEINPROGRESS"))
    try:
        for port in unique_ports:
            sock = socket.socket(family, socktype, proto)
            all_socks.append(sock)
            sock.setblocking(False)
            target = (base_ip, port) if family == socket.AF_INET else (base_ip, port, *base_sockaddr[2:])
            try:
                err = sock.connect_ex(target)
            except OSError:
                continue
            if err == 0:
                results[port] = True
            elif err in in_progress:
                pending[sock] = port
                sel.register(sock, selectors.EVENT_WRITE, data=port)

        deadline = time.monotonic() + max(0.05, float(timeout))
        while pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            events = sel.select(timeout=remaining)
            if not events:
                break
            for key, _ in events:
                sock = key.fileobj  # type: ignore[assignment]
                port = pending.pop(sock, None)
                sel.unregister(sock)
                if port is None:
                    continue
                try:
                    so_err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    results[port] = so_err == 0
                except OSError:
                    results[port] = False
    finally:
        sel.close()
        for sock in all_socks:
            try:
                sock.close()
            except OSError:
                pass
    return results


def mask_secret(val: str) -> str:
    if not val or val.startswith("PASTE_YOUR_"):
        return ""
    if len(val) <= 6:
        return "*" * len(val)
    return f"{val[:3]}***{val[-3:]}"


def redact_config_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _REDACTED_CONFIG_KEYS:
                if isinstance(v, list):
                    out[k] = ["<redacted>" if isinstance(item, str) and item else item for item in v]
                elif isinstance(v, str) and v:
                    out[k] = "<redacted>"
                else:
                    out[k] = v
            elif kl == "headers" and isinstance(v, dict):
                redacted_hdrs: dict[str, Any] = {}
                for hk, hv in v.items():
                    if str(hk).lower() in _REDACTED_HEADER_KEYS and isinstance(hv, str) and hv:
                        redacted_hdrs[hk] = "<redacted>"
                    else:
                        redacted_hdrs[hk] = redact_config_obj(hv)
                out[k] = redacted_hdrs
            else:
                out[k] = redact_config_obj(v)
        return out
    if isinstance(obj, list):
        return [redact_config_obj(item) for item in obj]
    if isinstance(obj, str) and (("/bot" in obj) or ("://" in obj and "@" in obj)):
        return redact_sensitive_text(obj)
    return obj


def _split_authority(authority: str) -> tuple[str, int | None] | None:
    if not authority or any(ch.isspace() for ch in authority):
        return None
    if any(bad in authority for bad in ("\r", "\n", "/", "\\", "@", "?", "#", "\x00")):
        return None
    host_part = authority
    port_part: str | None = None
    if authority.startswith("["):
        end_bracket = authority.find("]")
        if end_bracket == -1:
            return None
        host_part = authority[1:end_bracket]
        rest = authority[end_bracket + 1 :]
        if rest:
            if not rest.startswith(":"):
                return None
            port_part = rest[1:]
    elif authority.count(":") == 1:
        host_part, port_part = authority.rsplit(":", 1)
    elif authority.count(":") > 1:
        return None

    port_num: int | None = None
    if port_part is not None:
        if not port_part.isdigit():
            return None
        port_num = int(port_part)
        if not (1 <= port_num <= 65535):
            return None
    clean_host = host_part.strip().lower().rstrip(".")
    if not clean_host:
        return None
    return clean_host, port_num


def is_allowed_redirect_host(candidate: str, data_dir: Path) -> bool:
    parsed = _split_authority(candidate)
    if parsed is None:
        return False
    clean_host, _ = parsed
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


def is_allowed_admin_host(candidate: str, data_dir: Path) -> bool:
    """Validate Host header to mitigate DNS rebinding attacks on the Web Admin console."""
    parsed = _split_authority(candidate)
    if parsed is None:
        return False
    clean_host, _ = parsed
    if clean_host.endswith(".local") or clean_host == "localhost":
        return True
    extra_raw = os.environ.get("ADMIN_ALLOWED_HOSTS", "").strip()
    if extra_raw:
        allowed_extra = {h.strip().lower().rstrip(".") for h in extra_raw.split(",") if h.strip()}
        if clean_host in allowed_extra:
            return True
    return is_allowed_redirect_host(candidate, data_dir)


def is_same_origin(origin_header: str, host_header: str, *, is_https: bool) -> bool:
    """Validate HTTP Origin header against request Host header (blocks login CSRF & cross-site writes)."""
    raw_origin = str(origin_header or "").strip()
    if not raw_origin or raw_origin.lower() == "null":
        return False
    if any(ch.isspace() for ch in raw_origin) or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_origin):
        return False
    req_parsed = _split_authority(str(host_header or "").strip())
    if req_parsed is None:
        return False
    req_host, req_port = req_parsed

    parsed = urlsplit(raw_origin)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return False
    if parsed.username or parsed.password:
        return False
    o_host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not o_host or o_host != req_host:
        return False
    try:
        o_port = parsed.port
    except ValueError:
        return False
    default_port = 443 if scheme == "https" else 80
    expected_scheme = "https" if is_https else "http"
    if scheme != expected_scheme:
        return False
    if req_port is not None:
        eff_o_port = o_port if o_port is not None else default_port
        return eff_o_port == req_port
    return o_port is None or o_port == default_port


def probe_single_region(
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
                last_err = redact_sensitive_text((proc.stderr or "").strip()) or f"curl exit {proc.returncode}"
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
            last_err = redact_sensitive_text(str(exc))
    return {
        "tag": tag,
        "ok": False,
        "latency_ms": None,
        "egress_ip": "",
        "error": last_err,
    }


@functools.lru_cache(maxsize=256)
def make_qr_svg(content: str) -> str | None:
    try:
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


def detect_sub_format(raw_text: str) -> str:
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


def format_wait_duration(seconds: int, lang: str) -> str:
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


class StaticAssetCache:
    """Thread-safe in-memory cache for Web Admin static assets with ETag and pre-gzipped bytes."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[tuple[int, int, int], bytes, bytes | None, str]] = {}

    def get(self, filename: str, content_type: str) -> tuple[bytes, bytes | None, str] | None:
        file_path = self.root_dir / filename
        try:
            st = file_path.stat()
        except OSError:
            return None
        sig = (int(st.st_mtime_ns), int(st.st_size), int(st.st_ino))
        with self._lock:
            cached = self._entries.get(filename)
            if cached is not None and cached[0] == sig:
                return cached[1], cached[2], cached[3]
        try:
            raw = file_path.read_bytes()
        except OSError:
            return None
        etag = f'"{hashlib.sha256(raw).hexdigest()[:16]}"'
        gz: bytes | None = None
        if len(raw) >= 256 and content_type.startswith(_COMPRESSIBLE_PREFIXES):
            compressed = compress_gzip_bytes(raw, compresslevel=6)
            if len(compressed) < len(raw):
                gz = compressed
        with self._lock:
            self._entries[filename] = (sig, raw, gz, etag)
        return raw, gz, etag
