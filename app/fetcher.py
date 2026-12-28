"""Subscription URL fetcher with optional proxy support and fail-safe region cache."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

from app.parsers import parse_subscription
from app.parsers.models import ParsedNode
from app.platform_compat import (
    atomic_replace_retry,
    secure_chmod_fd,
    secure_chmod_path,
    subprocess_kwargs,
)
from app.settings import (
    curl_escape,
    get_admin_enabled,
    get_admin_port,
    get_data_dir,
    redact_sensitive_text,
    validate_proxy_url,
)

MAX_SUB_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_REDIRECTS = 5
_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog"}
_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("fd00:ec2::254"),
}
SENSITIVE_DATA_FILES = {
    ".sync.lock",
    "admin.json",
    "admin_lockout.json",
    "admin_password.txt",
    "auth.json",
    "backup_sync.json",
    "failover_state.json",
    "federation.json",
    "metrics_token.json",
    "public_inbound.json",
    "revoked_sessions.json",
    "alidns.env",
    "dns_creds.json",
    "notifications.json",
    "clash_api.json",
    "metrics.db",
    "metrics.db-wal",
    "metrics.db-shm",
    "sing-box-cache.db",
    "baremetal.env",
    "settings.json",
    "config.json",
    "sub.txt",
    "sub_clash.yaml",
    "sub_singbox.json",
    "sub_surge.conf",
    "sub_loon.conf",
    "share_links.txt",
    "tg_bot_offset.json",
    "tls_state.json",
    "totp.json",
}
SENSITIVE_DATA_DIRS = {"certs", "acme", "cache", "federation", "history", "subs", ".runtime"}


def _get_blocked_clash_api_port() -> int | None:
    """Dynamically read clash_api_port from settings.json (falling back to default 20891)."""
    settings_path = get_data_dir() / "settings.json"
    if settings_path.is_file():
        try:
            raw = json.loads(settings_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and "clash_api_port" in raw:
                cp = raw.get("clash_api_port")
                if isinstance(cp, int) and not isinstance(cp, bool):
                    return cp if 1 <= cp <= 65535 else None
        except (OSError, json.JSONDecodeError, ValueError):
            pass
    return 20891


def _check_resolved_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int) -> bool:
    norm_ip = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
    if (
        norm_ip in _METADATA_IPS
        or norm_ip.is_link_local
        or norm_ip.is_unspecified
        or norm_ip.is_multicast
        or norm_ip.is_reserved
    ):
        raise ValueError(f"Blocked request to metadata/link-local/unspecified IP: {norm_ip}")
    if norm_ip.is_loopback:
        if get_admin_enabled() and port == get_admin_port():
            raise ValueError("Blocked request targeting local Admin Console port")
        clash_port = _get_blocked_clash_api_port()
        if clash_port is not None and port == clash_port:
            raise ValueError("Blocked request targeting local clash_api port")
    return bool(norm_ip.is_loopback)


def _validate_remote_url_target(url: str, *, allow_proxy: bool = False) -> None:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {scheme!r}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Subscription URL is missing a hostname")
    if host in _METADATA_HOSTS:
        raise ValueError(f"Blocked request to metadata host: {host!r}")

    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    if (host == "localhost" or host.endswith(".localhost")) and get_admin_enabled() and port == get_admin_port():
        raise ValueError("Blocked request targeting local Admin Console port")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        _check_resolved_ip(ip_obj, port)

    if not allow_proxy and ip_obj is None:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            return
        for info in infos:
            addr_str = str(info[4][0]).split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(addr_str)
            except ValueError:
                continue
            _check_resolved_ip(resolved_ip, port)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTP redirects only to validated http:// or https:// targets."""

    def __init__(self, *, has_proxy: bool = False) -> None:
        super().__init__()
        self._has_proxy = has_proxy

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        scheme = urlsplit(newurl).scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError(f"Blocked redirect to unsupported URL scheme: {scheme!r}")
        _validate_remote_url_target(newurl, allow_proxy=self._has_proxy)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _write_secure_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        secure_chmod_fd(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
            f.write("\n")
        atomic_replace_retry(tmp_path, path)
        secure_chmod_path(path, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:[\\/]")
_WIN_DRIVE_NETLOC_RE = re.compile(r"^[A-Za-z]:$")
_WIN_SLASH_DRIVE_RE = re.compile(r"^/[A-Za-z]:(?:[\\/]|$)")
_WIN_SLASH_DRIVE_ANY_RE = re.compile(r"^/[A-Za-z]:")


def _validate_windows_local_path_str(raw: str) -> None:
    """Reject NUL bytes, UNC/device paths, and NTFS alternate data streams on Windows."""
    if "\x00" in raw:
        raise ValueError("Invalid local subscription path: NUL byte is not allowed")
    if raw.startswith(("\\\\", "//")):
        raise ValueError(f"UNC/device paths are not allowed for local subscriptions: {raw!r}")
    rest = raw[2:] if _WIN_DRIVE_PREFIX_RE.match(raw) else raw
    if ":" in rest:
        raise ValueError(f"NTFS alternate data streams are not allowed: {raw!r}")


def _parse_file_uri_to_path_str(url: str, *, is_windows: bool | None = None) -> str:
    """Parse a file:// URI into a local filesystem path string with strict UNC/ADS guards."""
    win = (os.name == "nt") if is_windows is None else is_windows
    parsed = urlsplit(url)
    netloc = unquote(parsed.netloc)
    raw_path = unquote(parsed.path)
    if "\x00" in netloc or "\x00" in raw_path:
        raise ValueError("Invalid file:// URI: NUL byte is not allowed")

    if not win:
        if netloc and netloc.lower() != "localhost":
            raise ValueError(f"Unsupported file:// host: {netloc!r}")
        return raw_path

    if netloc.startswith(("\\\\", "//")):
        raise ValueError(f"UNC/device paths are not allowed in file:// URI: {url!r}")
    if (_WIN_DRIVE_NETLOC_RE.match(netloc) and raw_path.startswith("/")) or _WIN_DRIVE_PREFIX_RE.match(netloc):
        candidate = netloc + raw_path
    elif not netloc or netloc.lower() == "localhost":
        norm_slashes = raw_path.replace("\\", "/")
        if norm_slashes.startswith("//") or raw_path.startswith(("/\\\\", "\\\\")):
            raise ValueError(f"UNC paths are not allowed in file:// URI: {url!r}")
        if _WIN_SLASH_DRIVE_RE.match(raw_path):
            candidate = raw_path[1:]
        elif _WIN_SLASH_DRIVE_ANY_RE.match(raw_path):
            raise ValueError(f"Drive-relative file:// URI is not allowed: {url!r}")
        elif raw_path.startswith("/"):
            candidate = raw_path
        else:
            raise ValueError(f"Invalid Windows file:// URI path: {url!r}")
    else:
        raise ValueError(f"Unsupported file:// host or UNC path: {netloc!r}")

    candidate = candidate.replace("/", "\\")
    _validate_windows_local_path_str(candidate)
    return candidate


def _read_local_sub_file(file_path: Path, *, allowed_file_root: Path | None) -> str:
    if os.name == "nt":
        _validate_windows_local_path_str(str(file_path))
    resolved = file_path.expanduser().resolve()
    if allowed_file_root is not None:
        root_resolved = allowed_file_root.resolve()
        if not resolved.is_relative_to(root_resolved):
            raise ValueError(f"Local subscription path must stay within {root_resolved}")
        rel = resolved.relative_to(root_resolved)
        if any(part.startswith(".") for part in rel.parts):
            raise ValueError(f"Refusing to read hidden/dotfile as subscription: {rel}")
        if rel.parts and (rel.parts[0] in SENSITIVE_DATA_DIRS or resolved.name in SENSITIVE_DATA_FILES):
            raise ValueError(f"Refusing to read sensitive file as subscription: {rel}")

    if not resolved.is_file():
        raise FileNotFoundError(f"Subscription file not found: {resolved}")
    size = resolved.stat().st_size
    if size > MAX_SUB_BYTES:
        raise ValueError(f"Subscription file exceeds size limit ({size} > {MAX_SUB_BYTES} bytes)")
    return resolved.read_text(encoding="utf-8")


def _run_curl_bounded(cfg_data: str, *, max_bytes: int, timeout: float) -> tuple[int, bytes, str]:
    """Run curl -K - while bounding stdout size incrementally and enforcing a wall deadline."""
    proc = subprocess.Popen(
        ["curl", "-K", "-"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **subprocess_kwargs(),
    )
    timed_out = False

    def _kill_on_timeout() -> None:
        nonlocal timed_out
        timed_out = True
        try:
            proc.kill()
        except OSError:
            pass

    timer = threading.Timer(max(1.0, timeout), _kill_on_timeout)
    timer.daemon = True
    timer.start()
    try:
        if proc.stdin is not None:
            try:
                proc.stdin.write(cfg_data.encode("utf-8"))
                proc.stdin.close()
            except BrokenPipeError:
                pass
        buf = bytearray()
        if proc.stdout is not None:
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    timer.cancel()
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=2.0)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                    raise ValueError(f"Subscription response exceeds size limit ({max_bytes} bytes)")
        err_bytes = proc.stderr.read(65536) if proc.stderr is not None else b""
        rc = proc.wait()
        timer.cancel()
        if timed_out:
            raise TimeoutError("curl fetch timed out")
        return rc, bytes(buf), err_bytes.decode("utf-8", errors="replace")
    finally:
        timer.cancel()
        if proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=2.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


def fetch_text(
    sub_url: str,
    *,
    timeout: int = 15,
    user_agent: str = "v2rayN/7.0",
    proxy_url: str = "",
    allowed_file_root: Path | None = None,
) -> str:
    """Fetch raw subscription text from file://, local path, or HTTP(S) URL."""
    url = sub_url.strip()
    if not url:
        raise ValueError("Empty subscription URL")
    if "\r" in user_agent or "\n" in user_agent:
        raise ValueError("Invalid user_agent: CR/LF characters are not allowed")

    if url.lower().startswith("file://"):
        local_path_str = _parse_file_uri_to_path_str(url)
        return _read_local_sub_file(Path(local_path_str), allowed_file_root=allowed_file_root)

    if not url.lower().startswith(("http://", "https://")):
        if os.name == "nt":
            _validate_windows_local_path_str(url)
        return _read_local_sub_file(Path(url), allowed_file_root=allowed_file_root)

    proxy_clean = validate_proxy_url(proxy_url, "proxy_url")
    _validate_remote_url_target(url, allow_proxy=bool(proxy_clean))

    if proxy_clean and proxy_clean.lower().startswith("socks"):
        current_url = url
        deadline = time.monotonic() + max(1, int(timeout))
        with tempfile.TemporaryDirectory(prefix="relay-curl-") as tmp_dir:
            headers_path = Path(tmp_dir) / "headers.txt"
            for hop in range(MAX_REDIRECTS + 1):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"Subscription fetch timed out after {timeout}s")
                if headers_path.exists():
                    headers_path.unlink(missing_ok=True)
                cfg_lines = [
                    "silent",
                    "show-error",
                    'proto = "=http,https"',
                    f"max-time = {max(1, math.ceil(remaining))}",
                    f"max-filesize = {int(MAX_SUB_BYTES)}",
                    f'dump-header = "{curl_escape(str(headers_path))}"',
                    f'user-agent = "{curl_escape(user_agent)}"',
                    f'proxy = "{curl_escape(proxy_clean)}"',
                    f'url = "{curl_escape(current_url)}"',
                ]
                cfg_data = "\n".join(cfg_lines) + "\n"
                rc, stdout_bytes, stderr_text = _run_curl_bounded(
                    cfg_data,
                    max_bytes=MAX_SUB_BYTES,
                    timeout=remaining + 3.0,
                )
                if rc != 0:
                    err_detail = redact_sensitive_text(stderr_text.strip())
                    raise RuntimeError(f"curl fetch failed (exit {rc}): {err_detail}")

                status = 0
                location = ""
                if headers_path.is_file():
                    raw_hdrs = headers_path.read_bytes().decode("latin-1", errors="replace")
                    blocks = [
                        b.strip()
                        for b in raw_hdrs.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n").split("\n\n")
                        if b.strip() and "HTTP/" in b
                    ]
                    if blocks:
                        hdr_lines = blocks[-1].splitlines()
                        parts = hdr_lines[0].split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            status = int(parts[1])
                        for hline in hdr_lines[1:]:
                            if ":" in hline:
                                hk, hv = hline.split(":", 1)
                                if hk.strip().lower() == "location":
                                    location = hv.strip()

                if status in {301, 302, 303, 307, 308} and location:
                    if hop >= MAX_REDIRECTS:
                        raise ValueError(f"Too many HTTP redirects (>{MAX_REDIRECTS})")
                    next_url = urljoin(current_url, location)
                    _validate_remote_url_target(next_url, allow_proxy=True)
                    current_url = next_url
                    continue
                if status >= 400:
                    raise RuntimeError(f"curl fetch failed (HTTP {status})")
                return stdout_bytes.decode("utf-8", errors="replace")
        raise ValueError(f"Too many HTTP redirects (>{MAX_REDIRECTS})")

    handlers: list[urllib.request.BaseHandler] = [_SafeRedirectHandler(has_proxy=bool(proxy_clean))]
    if proxy_clean:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_clean, "https": proxy_clean}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": user_agent, "Accept": "*/*"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = resp.read(MAX_SUB_BYTES + 1)
            if len(data) > MAX_SUB_BYTES:
                raise ValueError(f"Subscription response exceeds size limit ({MAX_SUB_BYTES} bytes)")
            charset = resp.headers.get_content_charset() or "utf-8"
            return data.decode(charset, errors="replace")
    except ValueError:
        raise
    except Exception as exc:
        raise RuntimeError(redact_sensitive_text(str(exc))) from None


def _encode_nodes_cache(nodes: list[ParsedNode]) -> bytes:
    serialized = json.dumps([n.to_dict() for n in nodes], ensure_ascii=False, separators=(",", ":")) + "\n"
    return serialized.encode("utf-8")


def save_region_cache(
    cache_dir: Path,
    tag: str,
    nodes: list[ParsedNode],
    *,
    pre_encoded: bytes | None = None,
) -> None:
    """Atomically cache parsed nodes for a region with 0600 permissions (skipping unchanged writes)."""
    cache_path = cache_dir / f"{tag}.json"
    encoded = pre_encoded if pre_encoded is not None else _encode_nodes_cache(nodes)
    if cache_path.is_file():
        try:
            if cache_path.read_bytes() == encoded:
                if (cache_path.stat().st_mode & 0o777) != 0o600:
                    secure_chmod_path(cache_path, 0o600)
                return
        except OSError:
            pass
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{cache_path.name}.", dir=str(cache_path.parent))
    tmp_path = Path(tmp_name)
    try:
        secure_chmod_fd(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(encoded)
        atomic_replace_retry(tmp_path, cache_path)
        secure_chmod_path(cache_path, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def load_region_cache(cache_dir: Path, tag: str) -> list[ParsedNode] | None:
    """Load previously cached nodes for a region, or return None if unavailable/invalid."""
    cache_path = cache_dir / f"{tag}.json"
    if not cache_path.is_file():
        return None
    try:
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
        if not isinstance(raw, list) or not raw:
            return None
        return [ParsedNode.from_dict(item) for item in raw if isinstance(item, dict)]
    except Exception:
        return None


def fetch_region_nodes(
    *,
    tag: str,
    sub_url: str,
    cache_dir: Path,
    timeout: int = 15,
    user_agent: str = "v2rayN/7.0",
    proxy_url: str = "",
    url_memo: dict[str, list[ParsedNode]] | None = None,
    encoded_memo: dict[str, bytes] | None = None,
) -> tuple[list[ParsedNode], bool]:
    """Fetch and parse nodes for a region, falling back to cache on error.

    Returns (nodes, used_cache).
    """
    memo_key = sub_url.strip()
    if url_memo is not None and memo_key in url_memo:
        nodes = url_memo[memo_key]
        pre_encoded = encoded_memo.get(memo_key) if encoded_memo is not None else None
        if pre_encoded is None and encoded_memo is not None:
            pre_encoded = _encode_nodes_cache(nodes)
            encoded_memo[memo_key] = pre_encoded
        save_region_cache(cache_dir, tag, nodes, pre_encoded=pre_encoded)
        return nodes, False

    try:
        raw_text = fetch_text(
            memo_key,
            timeout=timeout,
            user_agent=user_agent,
            proxy_url=proxy_url,
            allowed_file_root=cache_dir.parent,
        )
        nodes = parse_subscription(raw_text, source_url=memo_key)
    except Exception as exc:
        safe_exc = redact_sensitive_text(str(exc))
        cached = load_region_cache(cache_dir, tag)
        if cached is not None:
            print(
                f"[fetcher] Warning: failed to refresh region '{tag}' ({safe_exc}); "
                f"falling back to cached {len(cached)} node(s).",
                file=sys.stderr,
                flush=True,
            )
            return cached, True
        raise RuntimeError(
            f"Failed to fetch/parse subscription for region '{tag}' and no cache exists: {safe_exc}"
        ) from None

    pre_encoded = None
    if url_memo is not None:
        url_memo[memo_key] = nodes
    if encoded_memo is not None:
        pre_encoded = _encode_nodes_cache(nodes)
        encoded_memo[memo_key] = pre_encoded
    save_region_cache(cache_dir, tag, nodes, pre_encoded=pre_encoded)
    return nodes, False
