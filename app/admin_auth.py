"""Authentication, HMAC-signed session cookies, CSRF tokens, and login rate limiting."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import math
import os
import secrets
import string
import threading
import time
from pathlib import Path
from typing import Any, Callable

from app.builder import write_secure_file

ADMIN_FILE = "admin.json"
ADMIN_PASSWORD_FILE = "admin_password.txt"
ADMIN_LOCKOUT_FILE = "admin_lockout.json"
PBKDF2_ITERATIONS = 200_000
SESSION_TTL_SECONDS = 43_200  # 12 hours
DEFAULT_MAX_IP_FAILURES = 5
DEFAULT_GLOBAL_MAX_FAILURES = 15
DEFAULT_WINDOW_SECONDS = 300.0
LOCKOUT_STEPS_SECONDS = (300, 900, 1800, 3600)
STRIKE_RESET_SECONDS = 86400.0
DEFAULT_FAILURE_DELAY_BASE = 0.2
MAX_FAILURE_DELAY_SECONDS = 1.5
_AUTH_VERIFY_LOCK = threading.Lock()


@contextlib.contextmanager
def acquire_auth_slot(timeout: float = 2.0):
    """Serialize password verification checks with bounded wait to prevent burst bypass and CPU DoS."""
    acquired = _AUTH_VERIFY_LOCK.acquire(timeout=timeout)
    try:
        yield acquired
    finally:
        if acquired:
            _AUTH_VERIFY_LOCK.release()


def _hash_password(password: str, salt_hex: str) -> str:
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        PBKDF2_ITERATIONS,
    )
    return dk.hex()


def _generate_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def ensure_admin_credentials(data_dir: Path) -> dict[str, Any]:
    """Ensure admin.json exists with session_secret (and password hash when not using env).

    Returns {"session_secret": str, "source": "env" | "file" | "generated"}.
    """
    data_dir.mkdir(parents=True, exist_ok=True)
    admin_path = data_dir / ADMIN_FILE
    pw_path = data_dir / ADMIN_PASSWORD_FILE
    env_pw = os.environ.get("ADMIN_PASSWORD", "").strip()

    if admin_path.is_file():
        os.chmod(admin_path, 0o600)
        cfg = json.loads(admin_path.read_text(encoding="utf-8"))
        if not isinstance(cfg, dict):
            cfg = {}
    else:
        cfg = {}

    changed = False
    if not isinstance(cfg.get("session_secret"), str) or len(cfg["session_secret"]) < 32:
        cfg["session_secret"] = secrets.token_hex(32)
        changed = True

    source = "env" if env_pw else "file"
    if not env_pw:
        if not (cfg.get("password_salt") and cfg.get("password_hash")):
            plain_pw = _generate_password(16)
            salt_hex = secrets.token_hex(16)
            cfg["password_salt"] = salt_hex
            cfg["password_hash"] = _hash_password(plain_pw, salt_hex)
            write_secure_file(pw_path, plain_pw + "\n")
            changed = True
            source = "generated"

    if changed:
        write_secure_file(admin_path, json.dumps(cfg, indent=2) + "\n")

    return {"session_secret": str(cfg["session_secret"]), "source": source}


def get_password_source() -> str:
    return "env" if os.environ.get("ADMIN_PASSWORD", "").strip() else "file"


def verify_password(data_dir: Path, candidate: str, *, _acquire_slot: bool = True) -> bool:
    """Verify candidate password against ADMIN_PASSWORD env var or PBKDF2 hash in admin.json."""
    if not isinstance(candidate, str) or not candidate or len(candidate) > 256:
        return False

    def _check() -> bool:
        env_pw = os.environ.get("ADMIN_PASSWORD", "").strip()
        if env_pw:
            return hmac.compare_digest(candidate.encode("utf-8"), env_pw.encode("utf-8"))

        admin_path = data_dir / ADMIN_FILE
        if not admin_path.is_file():
            return False
        try:
            cfg = json.loads(admin_path.read_text(encoding="utf-8"))
            salt_hex = str(cfg["password_salt"])
            expected_hash = str(cfg["password_hash"])
        except Exception:
            return False
        actual_hash = _hash_password(candidate, salt_hex)
        return hmac.compare_digest(actual_hash, expected_hash)

    if _acquire_slot:
        with _AUTH_VERIFY_LOCK:
            return _check()
    return _check()


def change_admin_password(
    data_dir: Path,
    current_password: str,
    new_password: str,
    *,
    _acquire_slot: bool = True,
) -> str:
    """Change file-managed admin password, rotate session_secret, and remove plaintext password file."""
    if get_password_source() == "env":
        raise ValueError("Admin password is locked by the ADMIN_PASSWORD environment variable")
    if not isinstance(current_password, str) or not verify_password(
        data_dir, current_password, _acquire_slot=_acquire_slot
    ):
        raise PermissionError("Current password is incorrect")
    if not isinstance(new_password, str):
        raise ValueError("New password must be a string")
    if new_password != new_password.strip():
        raise ValueError("New password must not start or end with whitespace")
    if any(ch in new_password for ch in ("\r", "\n", "\x00")):
        raise ValueError("New password must not contain control characters")
    if not (8 <= len(new_password) <= 128):
        raise ValueError("New password must be between 8 and 128 characters")

    data_dir.mkdir(parents=True, exist_ok=True)
    admin_path = data_dir / ADMIN_FILE
    pw_path = data_dir / ADMIN_PASSWORD_FILE

    salt_hex = secrets.token_hex(16)
    new_session_secret = secrets.token_hex(32)
    cfg = {
        "session_secret": new_session_secret,
        "password_salt": salt_hex,
        "password_hash": _hash_password(new_password, salt_hex),
    }
    write_secure_file(admin_path, json.dumps(cfg, indent=2) + "\n")
    pw_path.unlink(missing_ok=True)
    return new_session_secret


def issue_session(session_secret: str, ttl_seconds: int = SESSION_TTL_SECONDS) -> tuple[str, str]:
    """Return (cookie_value, csrf_token) signed with HMAC-SHA256."""
    exp = int(time.time()) + ttl_seconds
    csrf_token = secrets.token_urlsafe(24)
    payload_dict = {"exp": exp, "csrf": csrf_token, "nonce": secrets.token_hex(8)}
    payload_b64 = base64.urlsafe_b64encode(
        json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")
    sig = hmac.new(
        session_secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{payload_b64}.{sig}", csrf_token


def hash_session_token(cookie_value: str) -> str:
    """Return SHA-256 hex digest of a session cookie value for server-side revocation."""
    return hashlib.sha256(cookie_value.encode("utf-8")).hexdigest()


def verify_session(session_secret: str, cookie_value: str) -> str | None:
    """Validate signed session cookie; return expected CSRF token or None if invalid/expired."""
    if not cookie_value or "." not in cookie_value:
        return None
    parts = cookie_value.split(".")
    if len(parts) != 2:
        return None
    payload_b64, sig = parts
    expected_sig = hmac.new(
        session_secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        exp = int(payload["exp"])
        csrf = str(payload["csrf"])
    except Exception:
        return None
    if exp < int(time.time()) or not csrf:
        return None
    return csrf


def clear_admin_lockout(data_dir: Path) -> bool:
    """Remove persisted admin lockout state file; returns True if a file was removed."""
    lockout_path = data_dir / ADMIN_LOCKOUT_FILE
    if lockout_path.exists():
        lockout_path.unlink(missing_ok=True)
        return True
    return False


class LoginRateLimiter:
    """Thread-safe per-IP & global brute-force limiter with progressive lockout and persistence."""

    def __init__(
        self,
        max_failures: int = DEFAULT_MAX_IP_FAILURES,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        max_tracked_ips: int = 1024,
        *,
        global_max_failures: int = DEFAULT_GLOBAL_MAX_FAILURES,
        lockout_steps: tuple[int, ...] = LOCKOUT_STEPS_SECONDS,
        strike_reset_seconds: float = STRIKE_RESET_SECONDS,
        failure_delay_base: float = DEFAULT_FAILURE_DELAY_BASE,
        state_path: Path | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.max_tracked_ips = max_tracked_ips
        self.global_max_failures = global_max_failures
        self.lockout_steps = lockout_steps or LOCKOUT_STEPS_SECONDS
        self.strike_reset_seconds = strike_reset_seconds
        self.failure_delay_base = failure_delay_base
        self._state_path = state_path
        self._clock = clock or time.time
        self._failures: dict[str, list[float]] = {}
        self._ip_locks: dict[str, dict[str, float | int]] = {}
        self._global_failures: list[float] = []
        self._global_locked_until: float = 0.0
        self._global_strikes: int = 0
        self._global_last_failure: float = 0.0
        self._persisted_exists: bool = False
        self._lock = threading.Lock()
        self._load_initial()

    def _load_initial(self) -> None:
        if self._state_path is None or not self._state_path.is_file():
            return
        self._persisted_exists = True
        try:
            raw = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(raw, dict):
            return
        now = self._clock()
        cutoff = now - self.window_seconds

        raw_failures = raw.get("failures")
        if isinstance(raw_failures, dict):
            for ip, ts_list in raw_failures.items():
                if not isinstance(ip, str) or not isinstance(ts_list, list):
                    continue
                kept = [float(ts) for ts in ts_list if isinstance(ts, (int, float)) and float(ts) >= cutoff]
                if kept:
                    self._failures[ip] = kept

        raw_locks = raw.get("ip_locks")
        if isinstance(raw_locks, dict):
            for ip, info in raw_locks.items():
                if not isinstance(ip, str) or not isinstance(info, dict):
                    continue
                locked_until = float(info.get("locked_until") or 0.0)
                strikes = int(info.get("strikes") or 0)
                last_failure = float(info.get("last_failure") or 0.0)
                if locked_until > now or (strikes > 0 and (now - last_failure) < self.strike_reset_seconds):
                    self._ip_locks[ip] = {
                        "locked_until": locked_until,
                        "strikes": strikes,
                        "last_failure": last_failure,
                    }

        raw_g_fails = raw.get("global_failures")
        if isinstance(raw_g_fails, list):
            self._global_failures = [
                float(ts) for ts in raw_g_fails if isinstance(ts, (int, float)) and float(ts) >= cutoff
            ]
        g_locked = float(raw.get("global_locked_until") or 0.0)
        g_strikes = int(raw.get("global_strikes") or 0)
        g_last = float(raw.get("global_last_failure") or 0.0)
        if g_locked > now or (g_strikes > 0 and (now - g_last) < self.strike_reset_seconds):
            self._global_locked_until = g_locked
            self._global_strikes = g_strikes
            self._global_last_failure = g_last

    def _sync_external_unlock_unlocked(self) -> None:
        if self._state_path is not None and self._persisted_exists and not self._state_path.exists():
            self._failures.clear()
            self._ip_locks.clear()
            self._global_failures.clear()
            self._global_locked_until = 0.0
            self._global_strikes = 0
            self._global_last_failure = 0.0
            self._persisted_exists = False

    def _save_unlocked(self, now: float) -> None:
        if self._state_path is None:
            return
        cutoff = now - self.window_seconds
        failures_clean = {
            ip: [ts for ts in vals if ts >= cutoff]
            for ip, vals in self._failures.items()
        }
        failures_clean = {ip: vals for ip, vals in failures_clean.items() if vals}

        locks_clean = {
            ip: info
            for ip, info in self._ip_locks.items()
            if float(info.get("locked_until") or 0.0) > now
            or (
                int(info.get("strikes") or 0) > 0
                and (now - float(info.get("last_failure") or 0.0)) < self.strike_reset_seconds
            )
        }
        g_fails_clean = [ts for ts in self._global_failures if ts >= cutoff]
        g_active = self._global_locked_until > now or (
            self._global_strikes > 0 and (now - self._global_last_failure) < self.strike_reset_seconds
        )
        if not failures_clean and not locks_clean and not g_fails_clean and not g_active:
            try:
                self._state_path.unlink(missing_ok=True)
            except OSError:
                pass
            self._persisted_exists = False
            return

        payload = {
            "failures": failures_clean,
            "ip_locks": locks_clean,
            "global_failures": g_fails_clean,
            "global_locked_until": self._global_locked_until if g_active else 0.0,
            "global_strikes": self._global_strikes if g_active else 0,
            "global_last_failure": self._global_last_failure if g_active else 0.0,
        }
        try:
            write_secure_file(self._state_path, json.dumps(payload, indent=2) + "\n")
            self._persisted_exists = True
        except OSError:
            pass

    def _prune(self, ip: str, now: float) -> list[float]:
        cutoff = now - self.window_seconds
        kept = [ts for ts in self._failures.get(ip, []) if ts >= cutoff]
        if kept:
            self._failures[ip] = kept
        else:
            self._failures.pop(ip, None)
        return kept

    def _evict_if_full(self, now: float) -> None:
        cutoff = now - self.window_seconds
        if len(self._failures) >= self.max_tracked_ips:
            expired = [k for k, vals in self._failures.items() if not vals or vals[-1] < cutoff]
            for k in expired:
                self._failures.pop(k, None)
            if len(self._failures) >= self.max_tracked_ips:
                oldest_ip = min(self._failures, key=lambda k: self._failures[k][-1])
                self._failures.pop(oldest_ip, None)
        if len(self._ip_locks) >= self.max_tracked_ips:
            expired_locks = [
                k
                for k, info in self._ip_locks.items()
                if float(info.get("locked_until") or 0.0) <= now
                and (
                    int(info.get("strikes") or 0) <= 0
                    or (now - float(info.get("last_failure") or 0.0)) >= self.strike_reset_seconds
                )
            ]
            for k in expired_locks:
                self._ip_locks.pop(k, None)
            if len(self._ip_locks) >= self.max_tracked_ips:
                unlocked_keys = [
                    k
                    for k, info in self._ip_locks.items()
                    if float(info.get("locked_until") or 0.0) <= now
                ]
                if unlocked_keys:
                    oldest_unlocked = min(
                        unlocked_keys,
                        key=lambda k: float(self._ip_locks[k].get("last_failure") or 0.0),
                    )
                    self._ip_locks.pop(oldest_unlocked, None)
                else:
                    soonest_expiring = min(
                        self._ip_locks,
                        key=lambda k: float(self._ip_locks[k].get("locked_until") or 0.0),
                    )
                    self._ip_locks.pop(soonest_expiring, None)

    def _compute_block_unlocked(self, ip: str, now: float) -> tuple[bool, int, str]:
        ip_info = self._ip_locks.get(ip)
        ip_until = float(ip_info.get("locked_until") or 0.0) if ip_info else 0.0
        global_until = self._global_locked_until

        if ip_until <= now and global_until <= now:
            return False, 0, ""
        if ip_until >= global_until:
            return True, max(1, math.ceil(ip_until - now)), "ip"
        return True, max(1, math.ceil(global_until - now)), "global"

    def check_block(self, ip: str) -> tuple[bool, int, str]:
        """Return (is_blocked, retry_after_seconds, scope) where scope is '', 'ip', or 'global'."""
        with self._lock:
            self._sync_external_unlock_unlocked()
            now = self._clock()
            return self._compute_block_unlocked(ip, now)

    def is_blocked(self, ip: str) -> bool:
        return self.check_block(ip)[0]

    def record_failure(self, ip: str) -> dict[str, Any]:
        """Record a failed auth attempt and return lockout/remaining/delay metadata."""
        with self._lock:
            self._sync_external_unlock_unlocked()
            now = self._clock()
            cutoff = now - self.window_seconds

            if ip not in self._failures:
                self._evict_if_full(now)
            kept_ip = self._prune(ip, now)
            kept_ip.append(now)
            self._failures[ip] = kept_ip

            self._global_failures = [ts for ts in self._global_failures if ts >= cutoff]
            self._global_failures.append(now)

            ip_info = self._ip_locks.get(ip)
            ip_strikes = int(ip_info.get("strikes") or 0) if ip_info else 0
            ip_last = float(ip_info.get("last_failure") or 0.0) if ip_info else 0.0
            ip_until = float(ip_info.get("locked_until") or 0.0) if ip_info else 0.0
            if ip_last and (now - ip_last) >= self.strike_reset_seconds:
                ip_strikes = 0
            ip_last = now

            if self._global_last_failure and (now - self._global_last_failure) >= self.strike_reset_seconds:
                self._global_strikes = 0
            self._global_last_failure = now

            ip_fails_count = len(kept_ip)
            global_fails_count = len(self._global_failures)

            if ip_fails_count >= self.max_failures:
                ip_strikes += 1
                dur = self.lockout_steps[min(ip_strikes - 1, len(self.lockout_steps) - 1)]
                ip_until = max(ip_until, now + dur)
                self._failures.pop(ip, None)

            if ip_until > now or ip_strikes > 0:
                self._ip_locks[ip] = {
                    "locked_until": ip_until,
                    "strikes": ip_strikes,
                    "last_failure": ip_last,
                }
            else:
                self._ip_locks.pop(ip, None)

            if global_fails_count >= self.global_max_failures:
                self._global_strikes += 1
                gdur = self.lockout_steps[min(self._global_strikes - 1, len(self.lockout_steps) - 1)]
                self._global_locked_until = max(self._global_locked_until, now + gdur)
                self._global_failures = []

            locked, retry_after, scope = self._compute_block_unlocked(ip, now)
            if locked:
                delay_seconds = 0.0
                active_strikes = ip_strikes if scope == "ip" else self._global_strikes
            else:
                delay_seconds = (
                    min(
                        MAX_FAILURE_DELAY_SECONDS,
                        self.failure_delay_base * (2 ** min(max(0, ip_fails_count - 1), 3)),
                    )
                    if self.failure_delay_base > 0
                    else 0.0
                )
                active_strikes = ip_strikes

            ip_remaining = 0 if locked and scope == "ip" else max(0, self.max_failures - ip_fails_count)
            global_remaining = (
                0 if locked and scope == "global" else max(0, self.global_max_failures - global_fails_count)
            )

            self._save_unlocked(now)
            return {
                "locked": locked,
                "retry_after": retry_after,
                "scope": scope,
                "strikes": active_strikes,
                "ip_failures": ip_fails_count,
                "global_failures": global_fails_count,
                "ip_remaining": ip_remaining,
                "global_remaining": global_remaining,
                "delay_seconds": delay_seconds,
            }

    def record_success(self, ip: str) -> None:
        with self._lock:
            self._sync_external_unlock_unlocked()
            now = self._clock()
            self._failures.pop(ip, None)
            self._ip_locks.pop(ip, None)
            self._global_failures.clear()
            self._global_locked_until = 0.0
            self._global_strikes = 0
            self._global_last_failure = 0.0
            self._save_unlocked(now)
