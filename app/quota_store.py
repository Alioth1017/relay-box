"""Lightweight sqlite3 WAL traffic accounting and custom subscription governance."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

METRICS_DB_FILENAME = "metrics.db"
SAMPLE_RETENTION_SECONDS = 24 * 3600
USAGE_RETENTION_MONTHS = 12
PRUNE_INTERVAL_SECONDS = 900.0
_SUB_PREFIX_RE = re.compile(r"^(sub_[a-f0-9]{8}):")
_BYTES_PER_GB = 1024 * 1024 * 1024
_SCHEMA_LOCK = threading.Lock()
_INITIALIZED_DBS: set[tuple[str, int, int]] = set()
_READ_CACHE_LOCK = threading.Lock()
_USAGE_CACHE: dict[
    tuple[str, tuple[int, int, int] | None, tuple[int, int, int] | None, str],
    dict[str, dict[str, int]],
] = {}
_SAMPLES_CACHE: dict[
    tuple[str, tuple[int, int, int] | None, tuple[int, int, int] | None, int],
    list[dict[str, Any]],
] = {}


def _stat_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    if st.st_size == 0:
        return None
    return (int(st.st_mtime_ns), int(st.st_size), int(st.st_ino))


def current_month_key(now: datetime | None = None) -> str:
    dt = now or datetime.now(timezone.utc)
    return dt.strftime("%Y-%m")


def _iso_utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_expires_at(value: Any) -> datetime | None:
    """Parse an optional ISO-8601 expiry timestamp into timezone-aware UTC datetime."""
    raw = str(value or "").strip()
    if not raw:
        return None
    if len(raw) == 10 and raw[4] == "-" and raw[7] == "-":
        raw = f"{raw}T23:59:59+00:00"
    elif raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid expires_at timestamp: {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def normalize_expires_at(value: Any) -> str:
    """Normalize optional expiry string to canonical UTC ISO-8601 (...Z) or empty string."""
    dt = parse_expires_at(value)
    if dt is None:
        return ""
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def normalize_traffic_limit_gb(value: Any) -> float:
    """Validate optional monthly traffic cap in GB (0 = unlimited, max 100000)."""
    if value is None or value == "":
        return 0.0
    if isinstance(value, bool):
        raise ValueError("traffic_limit_gb must be a number")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid traffic_limit_gb: {value!r}") from exc
    if not (0.0 <= num <= 100000.0):
        raise ValueError("traffic_limit_gb must be between 0 and 100000")
    return round(num, 2)


def _chmod_db_sidecars(db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        p = db_path if not suffix else db_path.with_name(db_path.name + suffix)
        if p.is_file():
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass


def _db_key(db_path: Path) -> tuple[str, int, int] | None:
    try:
        st = db_path.stat()
    except OSError:
        return None
    if st.st_size == 0:
        return None
    return (str(db_path.resolve()), int(st.st_dev), int(st.st_ino))


def _ensure_db_initialized(db_path: Path) -> sqlite3.Connection | None:
    key = _db_key(db_path)
    if key is not None:
        with _SCHEMA_LOCK:
            if key in _INITIALIZED_DBS:
                return None
    conn = sqlite3.connect(str(db_path), timeout=3.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=3000;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS traffic_samples (
                ts INTEGER PRIMARY KEY,
                up_bps INTEGER NOT NULL,
                down_bps INTEGER NOT NULL,
                active_conns INTEGER NOT NULL,
                total_up INTEGER NOT NULL,
                total_down INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sub_usage (
                sub_id TEXT NOT NULL,
                month_key TEXT NOT NULL,
                upload_bytes INTEGER NOT NULL DEFAULT 0,
                download_bytes INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (sub_id, month_key)
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_sub_usage_month ON sub_usage (month_key)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sub_daily_usage (
                sub_id TEXT NOT NULL,
                day_key TEXT NOT NULL,
                upload_bytes INTEGER NOT NULL DEFAULT 0,
                download_bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (sub_id, day_key)
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_sub_daily_day ON sub_daily_usage (day_key)"
        )
        _chmod_db_sidecars(db_path)
        new_key = _db_key(db_path)
        if new_key is not None:
            with _SCHEMA_LOCK:
                if len(_INITIALIZED_DBS) > 64:
                    _INITIALIZED_DBS.clear()
                _INITIALIZED_DBS.add(new_key)
        return conn
    except BaseException:
        conn.close()
        raise


def _connect_db(data_dir: Path) -> sqlite3.Connection:
    data_dir.mkdir(parents=True, exist_ok=True)
    db_path = data_dir / METRICS_DB_FILENAME
    conn = _ensure_db_initialized(db_path)
    if conn is not None:
        return conn
    conn = sqlite3.connect(str(db_path), timeout=3.0)
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=3000;")
    return conn


def _connect_read_db(data_dir: Path) -> sqlite3.Connection | None:
    db_path = data_dir / METRICS_DB_FILENAME
    if not db_path.is_file():
        return None
    key = _db_key(db_path)
    if key is None:
        return None
    with _SCHEMA_LOCK:
        initialized = key in _INITIALIZED_DBS
    if not initialized:
        init_conn = _ensure_db_initialized(db_path)
        if init_conn is not None:
            init_conn.close()
    conn = sqlite3.connect(str(db_path), timeout=2.0)
    conn.execute("PRAGMA busy_timeout=2000;")
    conn.execute("PRAGMA query_only=ON;")
    return conn


def _extract_sub_id_from_conn(conn_obj: dict[str, Any]) -> str:
    meta = conn_obj.get("metadata") if isinstance(conn_obj.get("metadata"), dict) else {}
    for candidate in (
        str(meta.get("user") or ""),
        str(conn_obj.get("rulePayload") or ""),
        str(meta.get("inboundUser") or ""),
    ):
        m = _SUB_PREFIX_RE.match(candidate.strip())
        if m:
            return m.group(1)
    return "default"


def _prune_old_rows(conn: sqlite3.Connection, now_ts: int, now_dt: datetime) -> None:
    conn.execute("DELETE FROM traffic_samples WHERE ts < ?", (now_ts - SAMPLE_RETENTION_SECONDS,))
    cutoff_year = now_dt.year - (USAGE_RETENTION_MONTHS // 12)
    cutoff_month = now_dt.month - (USAGE_RETENTION_MONTHS % 12)
    if cutoff_month <= 0:
        cutoff_year -= 1
        cutoff_month += 12
    cutoff_key = f"{cutoff_year:04d}-{cutoff_month:02d}"
    conn.execute("DELETE FROM sub_usage WHERE month_key < ?", (cutoff_key,))
    cutoff_day_dt = datetime.fromtimestamp(now_ts - 90 * 86400, tz=timezone.utc)
    conn.execute("DELETE FROM sub_daily_usage WHERE day_key < ?", (cutoff_day_dt.strftime("%Y-%m-%d"),))


class TrafficCollector:
    """Thread-safe delta tracker persisting clash_api snapshots into sqlite3 WAL."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last_sample_ts: float | None = None
        self._last_total_up: int | None = None
        self._last_total_down: int | None = None
        self._last_prune_ts: float = 0.0
        self._conn_watermarks: dict[str, tuple[int, int, str]] = {}

    def compute_live_rates(
        self,
        conn_payload: dict[str, Any],
        *,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        """Compute live throughput rates in memory without writing to SQLite or sub_usage."""
        ts_float = now_ts if now_ts is not None else time.time()
        total_up = max(0, int(conn_payload.get("uploadTotal") or 0))
        total_down = max(0, int(conn_payload.get("downloadTotal") or 0))
        conns_raw = conn_payload.get("connections")
        active_conns = len(conns_raw) if isinstance(conns_raw, list) else 0
        with self._lock:
            if self._last_sample_ts is None or self._last_total_up is None or self._last_total_down is None:
                up_bps = 0
                down_bps = 0
            else:
                dt = max(1.0, ts_float - self._last_sample_ts)
                d_up = total_up - self._last_total_up if total_up >= self._last_total_up else total_up
                d_down = total_down - self._last_total_down if total_down >= self._last_total_down else total_down
                up_bps = max(0, int(round(d_up / dt)))
                down_bps = max(0, int(round(d_down / dt)))
            self._last_sample_ts = ts_float
            self._last_total_up = total_up
            self._last_total_down = total_down
        return {
            "ts": int(ts_float),
            "up_bps": up_bps,
            "down_bps": down_bps,
            "active_conns": active_conns,
            "total_up": total_up,
            "total_down": total_down,
        }

    def record_connections_snapshot(
        self,
        data_dir: Path,
        conn_payload: dict[str, Any],
        *,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        ts_float = now_ts if now_ts is not None else time.time()
        ts_int = int(ts_float)
        now_dt = datetime.fromtimestamp(ts_float, tz=timezone.utc)
        month = current_month_key(now_dt)

        total_up = max(0, int(conn_payload.get("uploadTotal") or 0))
        total_down = max(0, int(conn_payload.get("downloadTotal") or 0))
        conns_raw = conn_payload.get("connections")
        conns = conns_raw if isinstance(conns_raw, list) else []
        active_conns = len(conns)

        sub_deltas: dict[str, list[int]] = {}
        should_prune = False
        with self._lock:
            if self._last_sample_ts is None or self._last_total_up is None or self._last_total_down is None:
                up_bps = 0
                down_bps = 0
            else:
                dt = max(1.0, ts_float - self._last_sample_ts)
                d_up = total_up - self._last_total_up if total_up >= self._last_total_up else total_up
                d_down = total_down - self._last_total_down if total_down >= self._last_total_down else total_down
                up_bps = max(0, int(round(d_up / dt)))
                down_bps = max(0, int(round(d_down / dt)))
            self._last_sample_ts = ts_float
            self._last_total_up = total_up
            self._last_total_down = total_down
            if self._last_prune_ts == 0.0 or abs(ts_float - self._last_prune_ts) >= PRUNE_INTERVAL_SECONDS:
                self._last_prune_ts = ts_float
                should_prune = True

            seen_ids: set[str] = set()
            for item in conns:
                if not isinstance(item, dict):
                    continue
                cid = str(item.get("id") or "")
                if not cid:
                    continue
                seen_ids.add(cid)
                cu = max(0, int(item.get("upload") or 0))
                cd = max(0, int(item.get("download") or 0))
                sub_id = _extract_sub_id_from_conn(item)
                prev = self._conn_watermarks.get(cid)
                if prev is None:
                    du, dd = cu, cd
                else:
                    pu, pd, _ = prev
                    du = cu - pu if cu >= pu else cu
                    dd = cd - pd if cd >= pd else cd
                self._conn_watermarks[cid] = (cu, cd, sub_id)
                if du > 0 or dd > 0:
                    acc = sub_deltas.setdefault(sub_id, [0, 0])
                    acc[0] += du
                    acc[1] += dd

            # Drop closed connections from watermark map.
            if len(self._conn_watermarks) > len(seen_ids):
                for cid in list(self._conn_watermarks.keys()):
                    if cid not in seen_ids:
                        self._conn_watermarks.pop(cid, None)

        updated_at = _iso_utc_now()
        conn = _connect_db(data_dir)
        try:
            with conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO traffic_samples (ts, up_bps, down_bps, active_conns, total_up, total_down)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (ts_int, up_bps, down_bps, active_conns, total_up, total_down),
                )
                day_key = now_dt.strftime("%Y-%m-%d")
                for sub_id, (du, dd) in sub_deltas.items():
                    conn.execute(
                        """
                        INSERT INTO sub_usage (sub_id, month_key, upload_bytes, download_bytes, updated_at)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(sub_id, month_key) DO UPDATE SET
                            upload_bytes = upload_bytes + excluded.upload_bytes,
                            download_bytes = download_bytes + excluded.download_bytes,
                            updated_at = excluded.updated_at
                        """,
                        (sub_id, month, du, dd, updated_at),
                    )
                    conn.execute(
                        """
                        INSERT INTO sub_daily_usage (sub_id, day_key, upload_bytes, download_bytes)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(sub_id, day_key) DO UPDATE SET
                            upload_bytes = upload_bytes + excluded.upload_bytes,
                            download_bytes = download_bytes + excluded.download_bytes
                        """,
                        (sub_id, day_key, du, dd),
                    )
                if should_prune:
                    _prune_old_rows(conn, ts_int, now_dt)
        finally:
            conn.close()
        _chmod_db_sidecars(data_dir / METRICS_DB_FILENAME)

        return {
            "ts": ts_int,
            "up_bps": up_bps,
            "down_bps": down_bps,
            "active_conns": active_conns,
            "total_up": total_up,
            "total_down": total_down,
        }


def get_recent_samples(data_dir: Path, limit: int = 30) -> list[dict[str, Any]]:
    db_path = data_dir / METRICS_DB_FILENAME
    db_sig = _stat_sig(db_path)
    if db_sig is None:
        return []
    lim = max(1, min(240, int(limit)))
    wal_sig = _stat_sig(data_dir / f"{METRICS_DB_FILENAME}-wal")
    cache_key = (str(db_path.resolve()), db_sig, wal_sig, lim)
    with _READ_CACHE_LOCK:
        cached = _SAMPLES_CACHE.get(cache_key)
    if cached is not None:
        return [dict(r) for r in cached]
    conn = _connect_read_db(data_dir)
    if conn is None:
        return []
    try:
        rows = conn.execute(
            """
            SELECT ts, up_bps, down_bps, active_conns, total_up, total_down
            FROM traffic_samples
            ORDER BY ts DESC
            LIMIT ?
            """,
            (lim,),
        ).fetchall()
    finally:
        conn.close()
    rows.reverse()
    result = [
        {
            "ts": int(r[0]),
            "up_bps": int(r[1]),
            "down_bps": int(r[2]),
            "active_conns": int(r[3]),
            "total_up": int(r[4]),
            "total_down": int(r[5]),
        }
        for r in rows
    ]
    with _READ_CACHE_LOCK:
        if len(_SAMPLES_CACHE) >= 32:
            _SAMPLES_CACHE.clear()
        _SAMPLES_CACHE[cache_key] = result
    return [dict(r) for r in result]


def get_sub_daily_usage(
    data_dir: Path,
    sub_id: str | None = None,
    days: int = 30,
) -> list[dict[str, Any]]:
    """Return chronological daily upload/download totals for the past `days` UTC days."""
    conn = _connect_read_db(data_dir)
    if conn is None:
        return []
    span = max(1, min(90, int(days)))
    cutoff_dt = datetime.fromtimestamp(time.time() - (span - 1) * 86400, tz=timezone.utc)
    cutoff_day = cutoff_dt.strftime("%Y-%m-%d")
    try:
        if sub_id and sub_id.strip():
            rows = conn.execute(
                """
                SELECT day_key, upload_bytes, download_bytes
                FROM sub_daily_usage
                WHERE sub_id = ? AND day_key >= ?
                ORDER BY day_key ASC
                """,
                (sub_id.strip(), cutoff_day),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT day_key, SUM(upload_bytes), SUM(download_bytes)
                FROM sub_daily_usage
                WHERE day_key >= ?
                GROUP BY day_key
                ORDER BY day_key ASC
                """,
                (cutoff_day,),
            ).fetchall()
    finally:
        conn.close()
    return [
        {
            "day": str(r[0]),
            "upload_bytes": int(r[1] or 0),
            "download_bytes": int(r[2] or 0),
        }
        for r in rows
    ]


def get_sub_month_usage(
    data_dir: Path,
    sub_id: str,
    month_key: str | None = None,
) -> tuple[int, int]:
    conn = _connect_read_db(data_dir)
    if conn is None:
        return (0, 0)
    mk = month_key or current_month_key()
    try:
        row = conn.execute(
            "SELECT upload_bytes, download_bytes FROM sub_usage WHERE sub_id = ? AND month_key = ?",
            (sub_id, mk),
        ).fetchone()
    finally:
        conn.close()
    if not row:
        return (0, 0)
    return (int(row[0]), int(row[1]))


def get_all_sub_usage(data_dir: Path, month_key: str | None = None) -> dict[str, dict[str, int]]:
    db_path = data_dir / METRICS_DB_FILENAME
    db_sig = _stat_sig(db_path)
    if db_sig is None:
        return {}
    mk = month_key or current_month_key()
    wal_sig = _stat_sig(data_dir / f"{METRICS_DB_FILENAME}-wal")
    cache_key = (str(db_path.resolve()), db_sig, wal_sig, mk)
    with _READ_CACHE_LOCK:
        cached = _USAGE_CACHE.get(cache_key)
    if cached is not None:
        return {k: dict(v) for k, v in cached.items()}
    conn = _connect_read_db(data_dir)
    if conn is None:
        return {}
    try:
        rows = conn.execute(
            "SELECT sub_id, upload_bytes, download_bytes FROM sub_usage WHERE month_key = ?",
            (mk,),
        ).fetchall()
    finally:
        conn.close()
    result = {
        str(r[0]): {
            "upload_bytes": int(r[1]),
            "download_bytes": int(r[2]),
            "total_bytes": int(r[1]) + int(r[2]),
        }
        for r in rows
    }
    with _READ_CACHE_LOCK:
        if len(_USAGE_CACHE) >= 32:
            _USAGE_CACHE.clear()
        _USAGE_CACHE[cache_key] = result
    return {k: dict(v) for k, v in result.items()}


def add_sub_usage_bytes(
    data_dir: Path,
    sub_id: str,
    upload_bytes: int,
    download_bytes: int,
    *,
    month_key: str | None = None,
) -> None:
    """Increment monthly usage counters for a subscription (used by collector/tests)."""
    mk = month_key or current_month_key()
    conn = _connect_db(data_dir)
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO sub_usage (sub_id, month_key, upload_bytes, download_bytes, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(sub_id, month_key) DO UPDATE SET
                    upload_bytes = upload_bytes + excluded.upload_bytes,
                    download_bytes = download_bytes + excluded.download_bytes,
                    updated_at = excluded.updated_at
                """,
                (sub_id, mk, max(0, int(upload_bytes)), max(0, int(download_bytes)), _iso_utc_now()),
            )
    finally:
        conn.close()
    _chmod_db_sidecars(data_dir / METRICS_DB_FILENAME)


def _find_governance_breaches(
    subs: list[Any],
    usage_map: dict[str, dict[str, int]],
    now_dt: datetime,
) -> list[tuple[dict[str, Any], str, str]]:
    breaches: list[tuple[dict[str, Any], str, str]] = []
    for sub in subs:
        if not isinstance(sub, dict) or not sub.get("enabled", True):
            continue
        sub_id = str(sub.get("id") or "")
        sub_name = str(sub.get("name") or sub_id)
        reason = ""
        detail = ""

        exp_raw = str(sub.get("expires_at") or "").strip()
        if exp_raw:
            try:
                exp_dt = parse_expires_at(exp_raw)
            except ValueError:
                exp_dt = None
            if exp_dt is not None and now_dt >= exp_dt:
                reason = "expired"
                detail = f"Subscription '{sub_name}' ({sub_id}) expired at {exp_raw}."

        if not reason:
            try:
                limit_gb = float(sub.get("traffic_limit_gb") or 0.0)
            except (TypeError, ValueError):
                limit_gb = 0.0
            if limit_gb > 0:
                used = usage_map.get(sub_id, {}).get("total_bytes", 0)
                limit_bytes = int(limit_gb * _BYTES_PER_GB)
                if used >= limit_bytes:
                    reason = "quota_exceeded"
                    used_gb = used / _BYTES_PER_GB
                    detail = (
                        f"Subscription '{sub_name}' ({sub_id}) exceeded monthly quota "
                        f"({used_gb:.2f} / {limit_gb:.2f} GB)."
                    )
        if reason:
            breaches.append((sub, reason, detail))
    return breaches


def _has_governed_subscriptions(subs: list[Any]) -> bool:
    for sub in subs:
        if not isinstance(sub, dict) or not sub.get("enabled", True):
            continue
        if str(sub.get("expires_at") or "").strip():
            return True
        try:
            if float(sub.get("traffic_limit_gb") or 0.0) > 0:
                return True
        except (TypeError, ValueError):
            pass
    return False


def enforce_subscription_governance(
    data_dir: Path,
    sing_box_bin: Path,
    *,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Disable expired or over-quota custom subscriptions and trigger sync_once() to revoke UUIDs."""
    from app.builder import sync_lock, sync_once, write_secure_file
    from app.notifier import dispatch_event_async

    pub_path = data_dir / "public_inbound.json"
    if not pub_path.is_file():
        return []
    now_dt = now or datetime.now(timezone.utc)
    mk = current_month_key(now_dt)

    # Lock-free pre-check avoids acquiring sync_lock when no subscription is due for pausing.
    try:
        pre_pub = json.loads(pub_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    pre_subs = pre_pub.get("subscriptions")
    if not isinstance(pre_subs, list) or not pre_subs or not _has_governed_subscriptions(pre_subs):
        return []
    pre_usage = get_all_sub_usage(data_dir, month_key=mk)
    if not _find_governance_breaches(pre_subs, pre_usage, now_dt):
        return []

    disabled_events: list[dict[str, Any]] = []
    with sync_lock(data_dir):
        try:
            pub = json.loads(pub_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        subs = pub.get("subscriptions")
        if not isinstance(subs, list) or not subs:
            return []
        usage_map = get_all_sub_usage(data_dir, month_key=mk)
        breaches = _find_governance_breaches(subs, usage_map, now_dt)
        if not breaches:
            return []

        for sub, reason, detail in breaches:
            sub["enabled"] = False
            sub["disabled_reason"] = reason
            disabled_events.append(
                {
                    "id": str(sub.get("id") or ""),
                    "name": str(sub.get("name") or sub.get("id") or ""),
                    "reason": reason,
                    "detail": detail,
                }
            )

        write_secure_file(pub_path, json.dumps(pub, indent=2, ensure_ascii=False) + "\n")
        sync_once(data_dir, sing_box_bin)
        for ev in disabled_events:
            dispatch_event_async(
                data_dir,
                "sub_governance",
                f"Subscription auto-paused ({ev['reason']})",
                ev["detail"],
                dedupe_key=f"{ev['id']}:{ev['reason']}",
            )
    return disabled_events
