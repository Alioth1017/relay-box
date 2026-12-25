"""Lightweight SQLite audit log stored in metrics.db (retains latest 500 events)."""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.quota_store import METRICS_DB_FILENAME, _chmod_db_sidecars
from app.settings import redact_sensitive_text

MAX_AUDIT_EVENTS = 500
_INIT_LOCK = threading.Lock()
_INIT_DBS: set[tuple[str, int, int]] = set()


def _iso_utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _connect_audit(data_dir: Path, *, read_only: bool = False) -> sqlite3.Connection | None:
    db_path = data_dir / METRICS_DB_FILENAME
    if read_only and not db_path.is_file():
        return None
    data_dir.mkdir(parents=True, exist_ok=True)
    if read_only:
        conn = sqlite3.connect(str(db_path), timeout=2.0)
        conn.execute("PRAGMA busy_timeout=2000;")
        conn.execute("PRAGMA query_only=ON;")
        return conn
    conn = sqlite3.connect(str(db_path), timeout=3.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=3000;")
    try:
        st = db_path.stat()
        key = (str(db_path.resolve()), int(st.st_dev), int(st.st_ino))
    except OSError:
        key = None
    if key is None or key not in _INIT_DBS:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events (action)")
        _chmod_db_sidecars(db_path)
        if key is not None:
            with _INIT_LOCK:
                if len(_INIT_DBS) > 64:
                    _INIT_DBS.clear()
                _INIT_DBS.add(key)
    return conn


def record_audit_event(
    data_dir: Path,
    action: str,
    actor: str,
    detail: str = "",
) -> None:
    """Append a redacted audit event without ever raising into callers."""
    try:
        clean_action = str(action or "event").strip()[:64] or "event"
        clean_actor = str(actor or "unknown").strip()[:64] or "unknown"
        clean_detail = redact_sensitive_text(str(detail or ""))[:512]
        conn = _connect_audit(data_dir, read_only=False)
        if conn is None:
            return
        try:
            with conn:
                conn.execute(
                    "INSERT INTO audit_events (ts, action, actor, detail) VALUES (?, ?, ?, ?)",
                    (_iso_utc_now(), clean_action, clean_actor, clean_detail),
                )
                conn.execute(
                    """
                    DELETE FROM audit_events
                    WHERE id NOT IN (
                        SELECT id FROM audit_events ORDER BY id DESC LIMIT ?
                    )
                    """,
                    (MAX_AUDIT_EVENTS,),
                )
        finally:
            conn.close()
        _chmod_db_sidecars(data_dir / METRICS_DB_FILENAME)
    except Exception:
        return


def list_audit_events(
    data_dir: Path,
    *,
    action: str = "",
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Return latest audit events (newest first), optionally filtered by action."""
    conn = _connect_audit(data_dir, read_only=True)
    if conn is None:
        return []
    lim = max(1, min(500, int(limit)))
    act = str(action or "").strip()[:64]
    try:
        if act:
            rows = conn.execute(
                "SELECT id, ts, action, actor, detail FROM audit_events WHERE action = ? ORDER BY id DESC LIMIT ?",
                (act, lim),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, ts, action, actor, detail FROM audit_events ORDER BY id DESC LIMIT ?",
                (lim,),
            ).fetchall()
    except sqlite3.OperationalError:
        return []
    finally:
        conn.close()
    return [
        {
            "id": int(r[0]),
            "ts": str(r[1]),
            "action": str(r[2]),
            "actor": str(r[3]),
            "detail": str(r[4]),
        }
        for r in rows
    ]
