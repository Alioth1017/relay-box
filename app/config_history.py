"""Persistent settings.json history snapshots, redacted unified diff, and rollback helpers."""

from __future__ import annotations

import copy
import difflib
import hashlib
import json
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.builder import write_secure_file
from app.platform_compat import secure_chmod_path
from app.settings import redact_sensitive_text

HISTORY_DIRNAME = "history"
MAX_HISTORY_ENTRIES = 20
_MAX_DIFF_LINES = 2000
_REV_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$")


def _history_dir(data_dir: Path) -> Path:
    return data_dir / HISTORY_DIRNAME


def _validate_rev_id(rev_id: str) -> str:
    clean = str(rev_id or "").strip()
    if not _REV_ID_RE.match(clean):
        raise ValueError("Invalid history snapshot ID")
    return clean


def _canonical_sha256(settings_dict: dict[str, Any]) -> str:
    canonical = json.dumps(settings_dict, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _summarize_settings(settings_dict: dict[str, Any]) -> str:
    domain = str(settings_dict.get("domain") or "").strip() or "-"
    raw_regions = settings_dict.get("regions")
    regions: list[Any] = raw_regions if isinstance(raw_regions, list) else []
    enabled_count = sum(1 for r in regions if isinstance(r, dict) and r.get("enabled", True))
    return f"domain={domain}, regions={enabled_count}/{len(regions)}"


def redact_settings_for_diff(settings_dict: dict[str, Any]) -> dict[str, Any]:
    """Deep-copy a settings dictionary and redact credentials/tokens before diffing."""
    data = copy.deepcopy(settings_dict)
    if not isinstance(data, dict):
        return {}
    if isinstance(data.get("default_sub_url"), str) and data["default_sub_url"]:
        data["default_sub_url"] = redact_sensitive_text(data["default_sub_url"])
    if isinstance(data.get("fetch_proxy"), str) and data["fetch_proxy"]:
        data["fetch_proxy"] = redact_sensitive_text(data["fetch_proxy"])
    for region in data.get("regions") or []:
        if isinstance(region, dict) and isinstance(region.get("sub_url"), str) and region["sub_url"]:
            region["sub_url"] = redact_sensitive_text(region["sub_url"])
    for node in data.get("exit_nodes") or []:
        if not isinstance(node, dict):
            continue
        for secret_key in ("password", "private_key", "preshared_key", "pre_shared_key"):
            if node.get(secret_key):
                node[secret_key] = "***"
        if isinstance(node.get("uri"), str) and node["uri"]:
            node["uri"] = redact_sensitive_text(node["uri"])
    return data


def _list_snapshot_files(data_dir: Path) -> list[Path]:
    hdir = _history_dir(data_dir)
    if not hdir.is_dir():
        return []
    files = [p for p in hdir.iterdir() if p.is_file() and p.suffix == ".json" and _REV_ID_RE.match(p.stem)]
    return sorted(files, key=lambda p: p.stem, reverse=True)


def record_settings_snapshot(
    data_dir: Path,
    settings_dict: dict[str, Any],
    *,
    source: str,
    actor_ip: str = "",
) -> dict[str, Any] | None:
    """Persist a deduplicated settings snapshot (0600) and prune entries past MAX_HISTORY_ENTRIES."""
    if not isinstance(settings_dict, dict):
        return None
    sha = _canonical_sha256(settings_dict)
    existing = _list_snapshot_files(data_dir)
    if existing:
        try:
            newest = json.loads(existing[0].read_text(encoding="utf-8"))
            if isinstance(newest, dict) and newest.get("sha256") == sha:
                return None
        except (OSError, json.JSONDecodeError):
            pass

    hdir = _history_dir(data_dir)
    hdir.mkdir(parents=True, exist_ok=True)
    try:
        secure_chmod_path(hdir, 0o700, is_dir=True)
    except OSError:
        pass

    now = datetime.now(UTC)
    rev_id = f"{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
    raw_regions = settings_dict.get("regions")
    regions: list[Any] = raw_regions if isinstance(raw_regions, list) else []
    meta = {
        "id": rev_id,
        "created_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "source": str(source or "update").strip()[:32],
        "actor_ip": str(actor_ip or "").strip()[:64],
        "summary": _summarize_settings(settings_dict),
        "sha256": sha,
        "region_count": len(regions),
    }
    record = {**meta, "settings": settings_dict}
    write_secure_file(hdir / f"{rev_id}.json", json.dumps(record, indent=2, ensure_ascii=False) + "\n")

    for stale in _list_snapshot_files(data_dir)[MAX_HISTORY_ENTRIES:]:
        try:
            stale.unlink(missing_ok=True)
        except OSError:
            pass
    return meta


def list_settings_history(data_dir: Path, *, limit: int = MAX_HISTORY_ENTRIES) -> list[dict[str, Any]]:
    """Return newest-first history metadata entries without raw settings payloads."""
    cap = max(1, min(MAX_HISTORY_ENTRIES, int(limit)))
    items: list[dict[str, Any]] = []
    for path in _list_snapshot_files(data_dir)[:cap]:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(raw, dict):
            continue
        items.append(
            {
                "id": str(raw.get("id") or path.stem),
                "created_at": str(raw.get("created_at") or ""),
                "source": str(raw.get("source") or ""),
                "actor_ip": str(raw.get("actor_ip") or ""),
                "summary": str(raw.get("summary") or ""),
                "sha256": str(raw.get("sha256") or ""),
                "region_count": int(raw.get("region_count") or 0),
            }
        )
    return items


def load_settings_snapshot(data_dir: Path, rev_id: str) -> dict[str, Any]:
    """Load a validated settings snapshot record by ID."""
    clean_id = _validate_rev_id(rev_id)
    path = _history_dir(data_dir) / f"{clean_id}.json"
    if not path.is_file():
        raise FileNotFoundError(f"Settings snapshot not found: {clean_id}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("settings"), dict):
        raise ValueError(f"Corrupted settings snapshot: {clean_id}")
    return raw


def diff_settings_snapshot(
    data_dir: Path,
    rev_id: str,
    current_settings: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compute a redacted unified diff from the selected snapshot to the current settings."""
    snap = load_settings_snapshot(data_dir, rev_id)
    old_redacted = redact_settings_for_diff(snap["settings"])
    cur_redacted = redact_settings_for_diff(current_settings or {})
    old_lines = json.dumps(old_redacted, indent=2, sort_keys=True, ensure_ascii=False).splitlines()
    cur_lines = json.dumps(cur_redacted, indent=2, sort_keys=True, ensure_ascii=False).splitlines()
    diff_lines = list(
        difflib.unified_diff(
            old_lines,
            cur_lines,
            fromfile=f"snapshot/{snap['id']}",
            tofile="current/settings.json",
            lineterm="",
            n=3,
        )
    )
    added = sum(1 for line in diff_lines if line.startswith("+") and not line.startswith("+++"))
    removed = sum(1 for line in diff_lines if line.startswith("-") and not line.startswith("---"))
    truncated = len(diff_lines) > _MAX_DIFF_LINES
    if truncated:
        diff_lines = diff_lines[:_MAX_DIFF_LINES]
    return {
        "id": str(snap.get("id") or rev_id),
        "created_at": str(snap.get("created_at") or ""),
        "source": str(snap.get("source") or ""),
        "summary": str(snap.get("summary") or ""),
        "has_changes": bool(added or removed),
        "added_lines": added,
        "removed_lines": removed,
        "truncated": truncated,
        "diff_lines": diff_lines,
    }
