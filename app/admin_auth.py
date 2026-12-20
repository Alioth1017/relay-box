"""Authentication, HMAC-signed session cookies, CSRF tokens, and login rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import string
import threading
import time
from pathlib import Path
from typing import Any

from app.builder import write_secure_file

ADMIN_FILE = "admin.json"
ADMIN_PASSWORD_FILE = "admin_password.txt"
PBKDF2_ITERATIONS = 200_000
SESSION_TTL_SECONDS = 43_200  # 12 hours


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


def verify_password(data_dir: Path, candidate: str) -> bool:
    """Verify candidate password against ADMIN_PASSWORD env var or PBKDF2 hash in admin.json."""
    if not isinstance(candidate, str) or not candidate:
        return False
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


def change_admin_password(data_dir: Path, current_password: str, new_password: str) -> str:
    """Change file-managed admin password, rotate session_secret, and remove plaintext password file."""
    if get_password_source() == "env":
        raise ValueError("Admin password is locked by the ADMIN_PASSWORD environment variable")
    if not isinstance(current_password, str) or not verify_password(data_dir, current_password):
        raise PermissionError("Current password is incorrect")
    if not isinstance(new_password, str):
        raise ValueError("New password must be a string")
    if new_password != new_password.strip():
        raise ValueError("New password must not start or end with whitespace")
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


class LoginRateLimiter:
    """Thread-safe per-IP sliding window failure rate limiter with bounded memory."""

    def __init__(
        self,
        max_failures: int = 10,
        window_seconds: float = 300.0,
        max_tracked_ips: int = 1024,
    ) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.max_tracked_ips = max_tracked_ips
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, ip: str, now: float) -> list[float]:
        cutoff = now - self.window_seconds
        kept = [ts for ts in self._failures.get(ip, []) if ts >= cutoff]
        if kept:
            self._failures[ip] = kept
        else:
            self._failures.pop(ip, None)
        return kept

    def _evict_if_full(self, now: float) -> None:
        if len(self._failures) < self.max_tracked_ips:
            return
        cutoff = now - self.window_seconds
        expired = [k for k, vals in self._failures.items() if not vals or vals[-1] < cutoff]
        for k in expired:
            self._failures.pop(k, None)
        if len(self._failures) >= self.max_tracked_ips:
            # Drop oldest tracked IP by last failure timestamp.
            oldest_ip = min(self._failures, key=lambda k: self._failures[k][-1])
            self._failures.pop(oldest_ip, None)

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            return len(self._prune(ip, time.monotonic())) >= self.max_failures

    def record_failure(self, ip: str) -> None:
        with self._lock:
            now = time.monotonic()
            if ip not in self._failures:
                self._evict_if_full(now)
            kept = self._prune(ip, now)
            kept.append(now)
            self._failures[ip] = kept

    def record_success(self, ip: str) -> None:
        with self._lock:
            self._failures.pop(ip, None)
