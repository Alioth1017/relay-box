"""Subscription URL fetcher with optional proxy support and fail-safe region cache."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from urllib.parse import unquote, urlsplit

from app.parsers import parse_subscription
from app.parsers.models import ParsedNode
from app.settings import redact_sensitive_text


MAX_SUB_BYTES = 10 * 1024 * 1024  # 10 MB
SENSITIVE_DATA_FILES = {
    "admin.json",
    "admin_password.txt",
    "auth.json",
    "public_inbound.json",
    "alidns.env",
    "baremetal.env",
    "settings.json",
    "config.json",
    "sub.txt",
    "sub_clash.yaml",
    "sub_singbox.json",
    "share_links.txt",
    "tls_state.json",
}
SENSITIVE_DATA_DIRS = {"certs", "acme", "cache", "subs", ".runtime"}


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTP redirects only to http:// or https:// targets."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        scheme = urlsplit(newurl).scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError(f"Blocked redirect to unsupported URL scheme: {scheme!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _write_secure_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _read_local_sub_file(file_path: Path, *, allowed_file_root: Path | None) -> str:
    resolved = file_path.expanduser().resolve()
    if allowed_file_root is not None:
        root_resolved = allowed_file_root.resolve()
        if not resolved.is_relative_to(root_resolved):
            raise ValueError(f"Local subscription path must stay within {root_resolved}")
        rel = resolved.relative_to(root_resolved)
        if rel.parts and (rel.parts[0] in SENSITIVE_DATA_DIRS or resolved.name in SENSITIVE_DATA_FILES):
            raise ValueError(f"Refusing to read sensitive file as subscription: {rel}")

    if not resolved.is_file():
        raise FileNotFoundError(f"Subscription file not found: {resolved}")
    size = resolved.stat().st_size
    if size > MAX_SUB_BYTES:
        raise ValueError(f"Subscription file exceeds size limit ({size} > {MAX_SUB_BYTES} bytes)")
    return resolved.read_text(encoding="utf-8")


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
        parsed = urlsplit(url)
        return _read_local_sub_file(Path(unquote(parsed.path)), allowed_file_root=allowed_file_root)

    if not url.lower().startswith(("http://", "https://")):
        return _read_local_sub_file(Path(url), allowed_file_root=allowed_file_root)

    if proxy_url and proxy_url.lower().startswith("socks"):
        if proxy_url.startswith("-") or any(ch.isspace() for ch in proxy_url):
            raise ValueError("Invalid proxy_url")
        proc = subprocess.run(
            [
                "curl",
                "-fsSL",
                "--proto",
                "=http,https",
                "--proto-redir",
                "=http,https",
                "--max-time",
                str(timeout),
                "--max-filesize",
                str(MAX_SUB_BYTES),
                "-A",
                user_agent,
                "--proxy",
                proxy_url,
                "--",
                url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            err_detail = redact_sensitive_text(proc.stderr.strip())
            raise RuntimeError(f"curl fetch failed (exit {proc.returncode}): {err_detail}")
        if len(proc.stdout.encode("utf-8")) > MAX_SUB_BYTES:
            raise ValueError(f"Subscription response exceeds size limit ({MAX_SUB_BYTES} bytes)")
        return proc.stdout

    handlers: list[urllib.request.BaseHandler] = [_SafeRedirectHandler()]
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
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


def save_region_cache(cache_dir: Path, tag: str, nodes: list[ParsedNode]) -> None:
    """Atomically cache parsed nodes for a region with 0600 permissions."""
    cache_path = cache_dir / f"{tag}.json"
    _write_secure_json(cache_path, [n.to_dict() for n in nodes])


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
) -> tuple[list[ParsedNode], bool]:
    """Fetch and parse nodes for a region, falling back to cache on error.

    Returns (nodes, used_cache).
    """
    memo_key = sub_url.strip()
    if url_memo is not None and memo_key in url_memo:
        nodes = url_memo[memo_key]
        save_region_cache(cache_dir, tag, nodes)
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

    if url_memo is not None:
        url_memo[memo_key] = nodes
    save_region_cache(cache_dir, tag, nodes)
    return nodes, False
