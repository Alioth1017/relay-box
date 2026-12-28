"""Lightweight cached GitHub Release update checker and runtime version metadata."""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app import GITHUB_REPO, __version__
from app.platform_compat import subprocess_kwargs
from app.settings import curl_escape, redact_sensitive_text, validate_proxy_url

GITHUB_REPO_URL = f"https://github.com/{GITHUB_REPO}"
GITHUB_API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
GITHUB_RELEASES_URL = f"https://github.com/{GITHUB_REPO}/releases"
CACHE_TTL_SECONDS = 12 * 3600
ERROR_CACHE_TTL_SECONDS = 300
REQUEST_TIMEOUT_SECONDS = 5
MAX_RELEASE_NOTES_CHARS = 4000
MAX_RESPONSE_BYTES = 512 * 1024

_SEMVER_RE = re.compile(
    r"^[vV]?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
_SING_BOX_VER_RE = re.compile(r"sing-box version\s+([0-9A-Za-z._-]+)")

_cache_lock = threading.Lock()
_release_cache: dict[str, Any] | None = None
_release_cache_expires_at: float = 0.0
_sing_box_version_cache: dict[str, str] = {}


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTP redirects only to https:// targets."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        scheme = urlsplit(newurl).scheme.lower()
        if scheme != "https":
            raise ValueError(f"Blocked redirect to non-HTTPS URL scheme: {scheme!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get_current_version() -> str:
    """Return current relay-box version string (normalized with leading 'v' for digits)."""
    raw = os.environ.get("RELAY_VERSION", "").strip()
    if not raw:
        return f"v{__version__}"
    if raw[0].isdigit():
        return f"v{raw}"
    return raw


def is_update_check_enabled() -> bool:
    """Return whether outbound GitHub Releases update checking is enabled."""
    val = os.environ.get("UPDATE_CHECK_ENABLED", "true").strip().lower()
    return val not in {"0", "false", "no", "off"}


def detect_deploy_mode() -> str:
    """Detect whether running inside Docker, desktop app, or bare-metal."""
    mode = os.environ.get("RELAY_DEPLOY_MODE", "").strip().lower()
    if mode == "desktop":
        return "desktop"
    if mode == "docker":
        return "docker"
    if Path("/.dockerenv").exists():
        return "docker"
    return "baremetal"


def get_sing_box_version(sing_box_bin: Path) -> str:
    """Return cached sing-box binary version string, or empty string on failure."""
    key = str(sing_box_bin)
    with _cache_lock:
        if key in _sing_box_version_cache:
            return _sing_box_version_cache[key]

    version = ""
    try:
        proc = subprocess.run(
            [key, "version"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
            **subprocess_kwargs(),
        )
        if proc.returncode == 0:
            match = _SING_BOX_VER_RE.search(proc.stdout)
            if match:
                version = match.group(1)
    except (OSError, subprocess.SubprocessError):
        version = ""

    with _cache_lock:
        _sing_box_version_cache[key] = version
    return version


def parse_semver(tag: str) -> tuple[int, int, int, str] | None:
    """Parse a semver tag into (major, minor, patch, prerelease), or None."""
    match = _SEMVER_RE.match(tag.strip())
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    return (int(major), int(minor), int(patch), pre or "")


def _compare_prerelease(cur_pre: str, lat_pre: str) -> int:
    """Compare SemVer 2.0 prerelease identifiers. Returns >0 if latest > current."""
    if cur_pre == lat_pre:
        return 0
    if not cur_pre:
        return -1  # stable current > prerelease latest
    if not lat_pre:
        return 1  # stable latest > prerelease current

    cur_parts = cur_pre.split(".")
    lat_parts = lat_pre.split(".")
    for c_part, l_part in zip(cur_parts, lat_parts, strict=False):
        if c_part == l_part:
            continue
        c_num = c_part.isdigit()
        l_num = l_part.isdigit()
        if c_num and l_num:
            return 1 if int(l_part) > int(c_part) else -1
        if c_num != l_num:
            # Per SemVer 2.0: numeric identifiers have lower precedence than non-numeric.
            return -1 if l_num else 1
        return 1 if l_part > c_part else -1

    if len(lat_parts) == len(cur_parts):
        return 0
    return 1 if len(lat_parts) > len(cur_parts) else -1


def is_newer_version(current: str, latest: str) -> bool:
    """Return True if latest is strictly newer than current per SemVer 2.0."""
    cur = parse_semver(current)
    lat = parse_semver(latest)
    if cur is None or lat is None:
        return False
    cur_core = cur[:3]
    lat_core = lat[:3]
    if lat_core != cur_core:
        return lat_core > cur_core
    return _compare_prerelease(cur[3], lat[3]) > 0


def clear_version_cache() -> None:
    """Clear in-memory release check and sing-box version caches (mainly for tests)."""
    global _release_cache, _release_cache_expires_at
    with _cache_lock:
        _release_cache = None
        _release_cache_expires_at = 0.0
        _sing_box_version_cache.clear()


def _read_fetch_proxy(data_dir: Path) -> str:
    settings_path = data_dir / "settings.json"
    if not settings_path.is_file():
        return ""
    try:
        raw = json.loads(settings_path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            proxy = raw.get("fetch_proxy", "")
            return proxy.strip() if isinstance(proxy, str) else ""
    except (OSError, json.JSONDecodeError):
        return ""
    return ""


def _fetch_latest_release_json(proxy_url: str, user_agent: str) -> dict[str, Any] | None:
    """Fetch latest GitHub Release metadata. Returns None on HTTP 404."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": user_agent,
        "X-GitHub-Api-Version": "2022-11-28",
    }

    proxy_clean = validate_proxy_url(proxy_url, "fetch_proxy") if proxy_url else ""
    if proxy_clean and proxy_clean.lower().startswith("socks"):
        cfg_lines = [
            "silent",
            "show-error",
            'proto = "=https"',
            'proto-redir = "=https"',
            f"max-time = {int(REQUEST_TIMEOUT_SECONDS)}",
            f"max-filesize = {int(MAX_RESPONSE_BYTES)}",
            'write-out = "\\n%{http_code}"',
            f'proxy = "{curl_escape(proxy_clean)}"',
        ]
        for k, v in headers.items():
            cfg_lines.append(f'header = "{curl_escape(f"{k}: {v}")}"')
        cfg_lines.append(f'url = "{curl_escape(GITHUB_API_URL)}"')
        proc = subprocess.run(
            ["curl", "-K", "-"],
            input="\n".join(cfg_lines) + "\n",
            capture_output=True,
            text=True,
            timeout=int(REQUEST_TIMEOUT_SECONDS) + 5,
            check=False,
            **subprocess_kwargs(),
        )
        if proc.returncode != 0:
            detail = redact_sensitive_text(proc.stderr.strip())
            raise RuntimeError(f"curl failed (exit {proc.returncode}): {detail}")
        body, _, status_str = proc.stdout.rpartition("\n")
        status_code = int(status_str.strip() or "0")
        if status_code == 404:
            return None
        if status_code != 200:
            raise RuntimeError(f"GitHub API HTTP {status_code}")
        data = json.loads(body)
        if not isinstance(data, dict):
            raise ValueError("Unexpected GitHub API response")
        return data

    handlers: list[urllib.request.BaseHandler] = [_HttpsOnlyRedirectHandler()]
    if proxy_clean:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_clean, "https": proxy_clean}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(GITHUB_API_URL, headers=headers)
    try:
        with opener.open(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise RuntimeError(f"GitHub API HTTP {exc.code}") from exc

    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("GitHub API response exceeds size limit")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Unexpected GitHub API response")
    return data


def _sanitize_release_url(url: Any) -> str:
    prefix = f"https://github.com/{GITHUB_REPO}/"
    if (
        isinstance(url, str)
        and url.startswith(prefix)
        and not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url)
    ):
        return url
    return GITHUB_RELEASES_URL


def _truncate_notes(notes: Any) -> str:
    if not isinstance(notes, str):
        return ""
    cleaned = notes.strip()
    if len(cleaned) <= MAX_RELEASE_NOTES_CHARS:
        return cleaned
    return cleaned[:MAX_RELEASE_NOTES_CHARS].rstrip() + "\n..."


def check_latest_release(
    data_dir: Path,
    sing_box_bin: Path,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Return current runtime version metadata and latest GitHub Release check result."""
    global _release_cache, _release_cache_expires_at

    current = get_current_version()
    sb_version = get_sing_box_version(sing_box_bin)
    deploy_mode = detect_deploy_mode()
    enabled = is_update_check_enabled()

    base: dict[str, Any] = {
        "current_version": current,
        "sing_box_version": sb_version,
        "deploy_mode": deploy_mode,
        "update_check_enabled": enabled,
        "repo_url": GITHUB_REPO_URL,
        "releases_url": GITHUB_RELEASES_URL,
    }

    if not enabled:
        return {
            **base,
            "latest_version": "",
            "has_update": False,
            "release_url": GITHUB_RELEASES_URL,
            "release_notes": "",
            "published_at": "",
            "checked_at": "",
            "cached": False,
            "no_release": False,
            "error": "",
        }

    now = time.monotonic()
    if not force:
        with _cache_lock:
            if _release_cache is not None and now < _release_cache_expires_at:
                cached_entry = dict(_release_cache)
                latest = cached_entry.get("latest_version", "")
                return {
                    **base,
                    **cached_entry,
                    "has_update": bool(latest) and is_newer_version(current, latest),
                    "cached": True,
                }

    proxy_url = _read_fetch_proxy(data_dir)
    user_agent = f"relay-box/{current}"
    checked_at = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")

    ttl = CACHE_TTL_SECONDS
    try:
        release = _fetch_latest_release_json(proxy_url, user_agent)
        if release is None:
            entry: dict[str, Any] = {
                "latest_version": "",
                "release_url": GITHUB_RELEASES_URL,
                "release_notes": "",
                "published_at": "",
                "checked_at": checked_at,
                "no_release": True,
                "error": "",
            }
        else:
            tag = str(release.get("tag_name") or "").strip()
            entry = {
                "latest_version": tag,
                "release_url": _sanitize_release_url(release.get("html_url")),
                "release_notes": _truncate_notes(release.get("body")),
                "published_at": str(release.get("published_at") or "").strip(),
                "checked_at": checked_at,
                "no_release": False,
                "error": "",
            }
    except Exception as exc:
        ttl = ERROR_CACHE_TTL_SECONDS
        entry = {
            "latest_version": "",
            "release_url": GITHUB_RELEASES_URL,
            "release_notes": "",
            "published_at": "",
            "checked_at": checked_at,
            "no_release": False,
            "error": redact_sensitive_text(str(exc)),
        }

    with _cache_lock:
        _release_cache = dict(entry)
        _release_cache_expires_at = time.monotonic() + ttl

    latest = entry["latest_version"]
    return {
        **base,
        **entry,
        "has_update": bool(latest) and is_newer_version(current, latest),
        "cached": False,
    }
