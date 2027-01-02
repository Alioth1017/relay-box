"""Offline bundled core `.srs` rule-set seeding and background refresh helpers."""

from __future__ import annotations

import os
import subprocess
import threading
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.platform_compat import atomic_replace_retry
from app.rulesets import resolve_builtin_ruleset_url

SRS_MAGIC = b"SRS"
MIN_SRS_BYTES = 64
MAX_SRS_BYTES = 20 * 1024 * 1024

CORE_SRS_IDS: dict[str, str] = {
    "geosite-cn.srs": "geosite-cn",
    "geoip-cn.srs": "geoip-cn",
    "geosite-category-ads-all.srs": "geosite-category-ads-all",
    "geosite-geolocation-not-cn.srs": "geosite-geolocation-not-cn",
}

BUNDLED_GEO_DIR = Path(__file__).resolve().parent / "geo_assets"
_SOURCE_MARKER_NAME = ".source"
_UPDATED_AT_MARKER_NAME = ".updated_at"
_REFRESH_LOCK = threading.Lock()


def is_valid_srs_bytes(data: bytes) -> bool:
    """Return True when `data` starts with the sing-box SRS binary magic and fits bounds."""
    return MIN_SRS_BYTES <= len(data) <= MAX_SRS_BYTES and data[:3] == SRS_MAGIC


def is_valid_srs_file(path: Path) -> bool:
    """Return True when `path` is a readable binary `.srs` file with valid magic and size."""
    try:
        st = path.stat()
        if not path.is_file() or not (MIN_SRS_BYTES <= st.st_size <= MAX_SRS_BYTES):
            return False
        with path.open("rb") as fh:
            return fh.read(3) == SRS_MAGIC
    except OSError:
        return False


def _atomic_write_bytes(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.with_name(f".{dest.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        tmp_path.write_bytes(data)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        atomic_replace_retry(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def seed_bundled_geo_assets(target_dir: Path, *, bundled_dir: Path = BUNDLED_GEO_DIR) -> list[Path]:
    """Copy missing or invalid core `.srs` assets from `bundled_dir` into `target_dir`."""
    target_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target_dir, 0o700)
    except OSError:
        pass

    seeded: list[Path] = []
    for filename in CORE_SRS_IDS:
        dst = target_dir / filename
        if is_valid_srs_file(dst):
            continue
        src = bundled_dir / filename
        if not is_valid_srs_file(src):
            continue
        data = src.read_bytes()
        if is_valid_srs_bytes(data):
            _atomic_write_bytes(dst, data)
            seeded.append(dst)
    return seeded


def _download_bytes(url: str, *, proxy_url: str = "", timeout: int = 15) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS geo rule-set URL: {url}")
    if proxy_url and proxy_url.lower().startswith("socks"):
        proc = subprocess.run(
            [
                "curl",
                "-fsSL",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--max-time",
                str(max(1, int(timeout))),
                "--max-filesize",
                str(MAX_SRS_BYTES),
                "-A",
                "relay-box-geo-assets/1.0",
                "-x",
                proxy_url,
                url,
            ],
            capture_output=True,
            timeout=max(5, int(timeout) + 5),
            check=False,
        )
        if proc.returncode != 0:
            raise OSError(f"curl failed with exit code {proc.returncode}")
        if len(proc.stdout) > MAX_SRS_BYTES:
            raise ValueError("Downloaded .srs payload exceeds size limit")
        return proc.stdout
    handlers: list[urllib.request.BaseHandler] = []
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": "relay-box-geo-assets/1.0"})
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(MAX_SRS_BYTES + 1)
    if len(raw) > MAX_SRS_BYTES:
        raise ValueError("Downloaded .srs payload exceeds size limit")
    return raw


def get_geo_assets_status(
    target_dir: Path,
    *,
    bundled_dir: Path = BUNDLED_GEO_DIR,
    default_source: str = "sagernet",
) -> dict[str, Any]:
    """Return offline readiness, active source, and last update timestamp for core `.srs` assets."""
    ready_count = 0
    for filename in CORE_SRS_IDS:
        if is_valid_srs_file(target_dir / filename) or is_valid_srs_file(bundled_dir / filename):
            ready_count += 1
    try:
        raw_source = (target_dir / _SOURCE_MARKER_NAME).read_text(encoding="utf-8").strip().lower()
    except OSError:
        raw_source = ""
    source = raw_source if raw_source in {"sagernet", "metacubex"} else str(default_source or "sagernet").strip().lower()
    if source not in {"sagernet", "metacubex"}:
        source = "sagernet"
    try:
        last_updated_at = (target_dir / _UPDATED_AT_MARKER_NAME).read_text(encoding="utf-8").strip()
    except OSError:
        last_updated_at = ""
    return {
        "total_count": len(CORE_SRS_IDS),
        "ready_count": ready_count,
        "source": source,
        "last_updated_at": last_updated_at,
    }


def _refresh_geo_assets_unlocked(
    target_dir: Path,
    *,
    source: str = "sagernet",
    proxy_url: str = "",
    max_age_seconds: int = 86400,
    timeout: int = 15,
    force: bool = False,
) -> dict[str, bool]:
    """Refresh stale, forced, or source-mismatched core `.srs` files in `target_dir`.

    Caller must hold `_REFRESH_LOCK`.
    """
    normalized_source = str(source or "sagernet").strip().lower()
    if normalized_source not in {"sagernet", "metacubex"}:
        normalized_source = "sagernet"

    target_dir.mkdir(parents=True, exist_ok=True)
    marker_path = target_dir / _SOURCE_MARKER_NAME
    updated_at_path = target_dir / _UPDATED_AT_MARKER_NAME
    try:
        current_source = marker_path.read_text(encoding="utf-8").strip().lower()
    except OSError:
        current_source = ""
    source_changed = current_source != normalized_source

    results: dict[str, bool] = {}
    now = time.time()
    all_updated = True

    for filename, rs_id in CORE_SRS_IDS.items():
        dst = target_dir / filename
        needs_refresh = force or source_changed or not is_valid_srs_file(dst)
        if not needs_refresh:
            try:
                age = now - dst.stat().st_mtime
                needs_refresh = age >= max_age_seconds
            except OSError:
                needs_refresh = True

        if not needs_refresh:
            results[filename] = False
            continue

        url = resolve_builtin_ruleset_url(rs_id, normalized_source)
        data: bytes | None = None
        attempts: list[str] = [proxy_url] if proxy_url else []
        attempts.append("")
        for candidate_proxy in attempts:
            try:
                raw = _download_bytes(url, proxy_url=candidate_proxy, timeout=timeout)
                if is_valid_srs_bytes(raw):
                    data = raw
                    break
            except Exception:
                continue

        if data is None:
            results[filename] = False
            all_updated = False
            continue

        try:
            _atomic_write_bytes(dst, data)
            results[filename] = True
        except OSError:
            results[filename] = False
            all_updated = False

    if any(results.values()):
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            _atomic_write_bytes(updated_at_path, f"{ts}\n".encode())
        except OSError:
            pass

    if (force or source_changed) and all_updated:
        try:
            _atomic_write_bytes(marker_path, f"{normalized_source}\n".encode())
        except OSError:
            pass

    return results


def refresh_geo_assets_if_stale(
    target_dir: Path,
    *,
    source: str = "sagernet",
    proxy_url: str = "",
    max_age_seconds: int = 86400,
    timeout: int = 15,
    force: bool = False,
) -> dict[str, bool]:
    """Refresh stale, forced, or source-mismatched core `.srs` files under `_REFRESH_LOCK`.

    Never raises on network errors; rejects payloads without valid `SRS` magic bytes.
    """
    with _REFRESH_LOCK:
        return _refresh_geo_assets_unlocked(
            target_dir,
            source=source,
            proxy_url=proxy_url,
            max_age_seconds=max_age_seconds,
            timeout=timeout,
            force=force,
        )


def schedule_background_geo_refresh(
    target_dir: Path,
    *,
    source: str = "sagernet",
    proxy_url: str = "",
    on_updated: Callable[[], None] | None = None,
) -> bool:
    """Kick off a non-blocking daemon refresh unless disabled or already running."""
    if os.environ.get("RELAY_DISABLE_BG_GEO_REFRESH") == "1":
        return False
    if not _REFRESH_LOCK.acquire(blocking=False):
        return False

    def _worker() -> None:
        updated = False
        try:
            res = _refresh_geo_assets_unlocked(target_dir, source=source, proxy_url=proxy_url)
            updated = any(res.values())
        finally:
            _REFRESH_LOCK.release()
        if updated and on_updated is not None:
            try:
                on_updated()
            except Exception:
                pass

    thread = threading.Thread(target=_worker, name="relay-box-geo-refresh", daemon=True)
    thread.start()
    return True
