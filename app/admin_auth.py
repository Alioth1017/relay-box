"""Authentication, HMAC-signed session cookies, CSRF tokens, and login rate limiting."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import stat
import string
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.builder import write_secure_file
from app.platform_compat import (
    atomic_replace_retry,
    open_nofollow_flags,
    reject_reparse_point,
    secure_chmod_fd,
    secure_chmod_path,
)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

SSO_LOGGED_OUT_COOKIE_NAME = "relay_sso_logged_out"
SSO_USER_HEADER_RE = re.compile(r"^[A-Za-z0-9-]+$")
_FORBIDDEN_SSO_HEADERS = frozenset(
    {
        "host",
        "cookie",
        "content-length",
        "transfer-encoding",
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-csrf-token",
        "origin",
        "referer",
    }
)
_DOCKER_BRIDGE_NETS = (
    ipaddress.ip_network("172.17.0.0/16"),
    ipaddress.ip_network("172.18.0.0/16"),
)
_CF_ACCESS_EMAIL_HEADER = "cf-access-authenticated-user-email"
_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"0", "false", "no", "off"})

_ALLOWED_AUTH_METHODS = frozenset({"password", "sso", "desktop"})
DESKTOP_AUTH_TOKEN_ENV = "RELAY_DESKTOP_AUTH_TOKEN"
MIN_DESKTOP_AUTH_TOKEN_LEN = 32
MAX_DESKTOP_EXCHANGE_CODE_LEN = 128

ADMIN_FILE = "admin.json"
ADMIN_PASSWORD_FILE = "admin_password.txt"
ADMIN_LOCKOUT_FILE = "admin_lockout.json"
REVOKED_SESSIONS_FILE = "revoked_sessions.json"
MAX_REVOKED_SESSIONS = 1024
MAX_REVOKED_SESSIONS_BYTES = 128 * 1024
_ADMIN_FILE_LOCK = threading.Lock()
_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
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
def acquire_auth_slot(timeout: float = 2.0) -> Iterator[bool]:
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
        secure_chmod_path(admin_path, 0o600)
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
    if not env_pw and not (cfg.get("password_salt") and cfg.get("password_hash")):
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
    with _ADMIN_FILE_LOCK:
        write_secure_file(admin_path, json.dumps(cfg, indent=2) + "\n")
        pw_path.unlink(missing_ok=True)
        clear_revoked_sessions_file(data_dir)
    return new_session_secret


def rotate_session_secret(data_dir: Path) -> str:
    """Rotate session_secret in admin.json while preserving existing password fields."""
    data_dir.mkdir(parents=True, exist_ok=True)
    admin_path = data_dir / ADMIN_FILE
    with _ADMIN_FILE_LOCK:
        cfg: dict[str, Any] = {}
        try:
            reject_reparse_point(admin_path)
            flags = open_nofollow_flags(os.O_RDONLY)
            fd = os.open(admin_path, flags)
        except FileNotFoundError:
            cfg = {}
        except OSError as exc:
            raise RuntimeError(f"Failed to open {ADMIN_FILE} for session rotation: {exc}") from exc
        else:
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    os.close(fd)
                    raise RuntimeError(f"Refusing to rotate session_secret: {ADMIN_FILE} is not a regular file")
                with os.fdopen(fd, "r", encoding="utf-8") as fh:
                    raw = json.load(fh)
            except RuntimeError:
                raise
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RuntimeError(f"Failed to read {ADMIN_FILE} for session rotation: {exc}") from exc
            if not isinstance(raw, dict):
                raise RuntimeError(f"Refusing to rotate session_secret: {ADMIN_FILE} must be a JSON object")
            cfg = dict(raw)
        new_session_secret = secrets.token_hex(32)
        cfg["session_secret"] = new_session_secret
        write_secure_file(admin_path, json.dumps(cfg, indent=2) + "\n")
        return new_session_secret


def clear_revoked_sessions_file(data_dir: Path) -> None:
    """Remove persisted revoked_sessions.json if present."""
    try:
        (data_dir / REVOKED_SESSIONS_FILE).unlink(missing_ok=True)
    except OSError:
        pass


def load_revoked_sessions(data_dir: Path, *, now: int | None = None) -> dict[str, int]:
    """Load persisted revoked session digests, failing safe on corrupt/oversized files."""
    path = data_dir / REVOKED_SESSIONS_FILE
    cur_now = int(time.time()) if now is None else int(now)
    max_exp = cur_now + SESSION_TTL_SECONDS
    try:
        reject_reparse_point(path)
        flags = open_nofollow_flags(os.O_RDONLY)
        fd = os.open(path, flags)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        _emit_sso_warning(
            f"Failed to open {REVOKED_SESSIONS_FILE}: {exc}; ignoring revoked session store",
            log_warnings=True,
        )
        return {}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            _emit_sso_warning(
                f"{REVOKED_SESSIONS_FILE} is not a regular file; ignoring",
                log_warnings=True,
            )
            return {}
        if st.st_size > MAX_REVOKED_SESSIONS_BYTES:
            os.close(fd)
            _emit_sso_warning(
                f"{REVOKED_SESSIONS_FILE} exceeds {MAX_REVOKED_SESSIONS_BYTES} bytes; ignoring",
                log_warnings=True,
            )
            return {}
        fh = os.fdopen(fd, "rb")
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        _emit_sso_warning(
            f"Failed to read {REVOKED_SESSIONS_FILE}: {exc}; ignoring",
            log_warnings=True,
        )
        return {}
    try:
        with fh:
            raw_bytes = fh.read(MAX_REVOKED_SESSIONS_BYTES + 1)
    except OSError as exc:
        _emit_sso_warning(
            f"Failed to read {REVOKED_SESSIONS_FILE}: {exc}; ignoring",
            log_warnings=True,
        )
        return {}
    if len(raw_bytes) > MAX_REVOKED_SESSIONS_BYTES:
        _emit_sso_warning(
            f"{REVOKED_SESSIONS_FILE} exceeds {MAX_REVOKED_SESSIONS_BYTES} bytes; ignoring",
            log_warnings=True,
        )
        return {}
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        _emit_sso_warning(
            f"Corrupt {REVOKED_SESSIONS_FILE} ({exc}); ignoring",
            log_warnings=True,
        )
        return {}
    if not isinstance(parsed, dict):
        _emit_sso_warning(
            f"Invalid {REVOKED_SESSIONS_FILE} format (expected object); ignoring",
            log_warnings=True,
        )
        return {}
    cleaned: dict[str, int] = {}
    for digest, raw_exp in parsed.items():
        if not isinstance(digest, str) or not _HEX_SHA256_RE.match(digest):
            continue
        if isinstance(raw_exp, bool) or not isinstance(raw_exp, int):
            continue
        exp = min(raw_exp, max_exp)
        if exp >= cur_now:
            cleaned[digest] = exp
    if len(cleaned) > MAX_REVOKED_SESSIONS:
        _emit_sso_warning(
            f"{REVOKED_SESSIONS_FILE} exceeds {MAX_REVOKED_SESSIONS} active entries; ignoring",
            log_warnings=True,
        )
        return {}
    if not cleaned:
        clear_revoked_sessions_file(data_dir)
    return cleaned


def save_revoked_sessions(
    data_dir: Path,
    sessions: Mapping[str, int],
    *,
    now: int | None = None,
) -> None:
    """Atomically persist pruned revoked session digests (0600); unlink when empty."""
    cur_now = int(time.time()) if now is None else int(now)
    max_exp = cur_now + SESSION_TTL_SECONDS
    pruned: dict[str, int] = {}
    for digest, raw_exp in sessions.items():
        if not isinstance(digest, str) or not _HEX_SHA256_RE.match(digest):
            continue
        if isinstance(raw_exp, bool) or not isinstance(raw_exp, int):
            continue
        exp = min(raw_exp, max_exp)
        if exp >= cur_now:
            pruned[digest] = exp
    if not pruned:
        clear_revoked_sessions_file(data_dir)
        return
    if len(pruned) > MAX_REVOKED_SESSIONS:
        raise ValueError(f"Revoked session store exceeds {MAX_REVOKED_SESSIONS} active entries")
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / REVOKED_SESSIONS_FILE
    encoded = json.dumps(pruned, separators=(",", ":"), sort_keys=True) + "\n"
    if len(encoded.encode("utf-8")) > MAX_REVOKED_SESSIONS_BYTES:
        raise ValueError(f"Revoked session store exceeds {MAX_REVOKED_SESSIONS_BYTES} bytes")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{REVOKED_SESSIONS_FILE}.", dir=str(data_dir))
    tmp_path = Path(tmp_name)
    try:
        secure_chmod_fd(fd, 0o600)
        fh = os.fdopen(fd, "w", encoding="utf-8")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        tmp_path.unlink(missing_ok=True)
        raise
    try:
        with fh:
            fh.write(encoded)
        reject_reparse_point(path)
        atomic_replace_retry(tmp_path, path)
        secure_chmod_path(path, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _emit_sso_warning(message: str, *, log_warnings: bool) -> None:
    if log_warnings:
        sys.stderr.write(f"[admin] WARNING: {message}\n")
        sys.stderr.flush()


def _parse_env_bool(raw: str | None, *, default: bool) -> bool:
    if raw is None:
        return default
    val = str(raw).strip().lower()
    if not val:
        return default
    if val in _TRUE_VALUES:
        return True
    if val in _FALSE_VALUES:
        return False
    return default


def parse_normalized_ip(addr: str) -> IPAddress | None:
    """Parse an IP literal and normalize IPv4-mapped IPv6 addresses (e.g. ::ffff:10.0.0.5 -> 10.0.0.5)."""
    raw = str(addr or "").strip()
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw):
        return None
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    raw = raw.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(raw)
    except ValueError:
        return None
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    return mapped if mapped is not None else ip_obj


def normalize_ip_str(addr: str) -> str:
    """Return canonical normalized IP string, falling back to stripped input when unparseable."""
    ip_obj = parse_normalized_ip(addr)
    return str(ip_obj) if ip_obj is not None else str(addr or "").strip()


def _normalize_network(net: IPNetwork) -> IPNetwork:
    if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None and net.prefixlen >= 96:
        return ipaddress.IPv4Network((net.network_address.ipv4_mapped, net.prefixlen - 96), strict=False)
    return net


def parse_trusted_proxies(
    raw: str,
    *,
    log_warnings: bool = False,
) -> tuple[IPNetwork, ...]:
    """Parse ADMIN_TRUSTED_PROXIES CIDR/IP list, rejecting /0 networks and warning on overly broad ranges."""
    entries: list[IPNetwork] = []
    if not raw:
        return ()
    for item in str(raw).split(","):
        token = item.strip()
        if not token:
            continue
        try:
            net = _normalize_network(ipaddress.ip_network(token, strict=False))
        except ValueError:
            _emit_sso_warning(
                f"Ignoring invalid CIDR/IP in ADMIN_TRUSTED_PROXIES: {token!r}",
                log_warnings=log_warnings,
            )
            continue
        if net.prefixlen == 0:
            _emit_sso_warning(
                f"Rejecting overly permissive /0 network in ADMIN_TRUSTED_PROXIES: {token!r} (fail-closed)",
                log_warnings=log_warnings,
            )
            continue
        if isinstance(net, ipaddress.IPv4Network):
            if net.prefixlen <= 16:
                _emit_sso_warning(
                    f"Broad IPv4 CIDR in ADMIN_TRUSTED_PROXIES ({net}); restrict to the exact proxy IP or a narrow subnet",
                    log_warnings=log_warnings,
                )
            for bridge in _DOCKER_BRIDGE_NETS:
                if net.overlaps(bridge):
                    _emit_sso_warning(
                        f"ADMIN_TRUSTED_PROXIES entry {net} overlaps common Docker bridge subnet {bridge}; "
                        "any container on that bridge could spoof SSO headers",
                        log_warnings=log_warnings,
                    )
        elif isinstance(net, ipaddress.IPv6Network) and net.prefixlen <= 48:
            _emit_sso_warning(
                f"Broad IPv6 CIDR in ADMIN_TRUSTED_PROXIES ({net}); restrict to the exact proxy IP or a narrow subnet",
                log_warnings=log_warnings,
            )
        if net not in entries:
            entries.append(net)
    return tuple(entries)


def is_ip_obj_trusted(ip_obj: IPAddress, trusted_proxies: tuple[IPNetwork, ...]) -> bool:
    return any(ip_obj.version == net.version and ip_obj in net for net in trusted_proxies)


def is_ip_trusted(addr: str, trusted_proxies: tuple[IPNetwork, ...]) -> bool:
    """Return True iff addr normalizes to an IP strictly inside trusted_proxies."""
    if not trusted_proxies:
        return False
    ip_obj = parse_normalized_ip(addr)
    if ip_obj is None:
        return False
    return is_ip_obj_trusted(ip_obj, trusted_proxies)


@dataclass(frozen=True)
class SSOConfig:
    """Pure environment-variable configuration for trusted reverse-proxy SSO.

    NOTE: `Cf-Access-Authenticated-User-Email` is ONLY safe behind a private
    `cloudflared` tunnel IP, never Cloudflare public edge IP ranges.
    """

    trusted_proxies: tuple[IPNetwork, ...] = ()
    user_header: str = ""
    allowed_users: frozenset[str] = frozenset()
    trust_proto: bool = True
    disable_password_login: bool = False
    enabled: bool = False


def load_sso_config(
    env: Mapping[str, str] | None = None,
    *,
    log_warnings: bool = False,
) -> SSOConfig:
    """Load and validate trusted reverse-proxy SSO settings purely from environment variables.

    Fail-closed gate: SSO activates ONLY when ADMIN_TRUSTED_PROXIES,
    ADMIN_SSO_USER_HEADER, and ADMIN_SSO_ALLOWED_USERS are all valid and non-empty.
    Note: `Cf-Access-Authenticated-User-Email` is only safe behind a private
    `cloudflared` tunnel IP, never Cloudflare public edge IP ranges.
    """
    source = os.environ if env is None else env
    raw_proxies = str(source.get("ADMIN_TRUSTED_PROXIES") or "").strip()
    raw_header = str(source.get("ADMIN_SSO_USER_HEADER") or "").strip()
    raw_users = str(source.get("ADMIN_SSO_ALLOWED_USERS") or "").strip()
    trust_proto = _parse_env_bool(source.get("ADMIN_SSO_TRUST_PROTO"), default=True)
    disable_pw = _parse_env_bool(source.get("ADMIN_SSO_DISABLE_PASSWORD_LOGIN"), default=False)

    trusted_proxies = parse_trusted_proxies(raw_proxies, log_warnings=log_warnings)

    user_header = ""
    if raw_header:
        if (
            not SSO_USER_HEADER_RE.match(raw_header)
            or raw_header.lower() in _FORBIDDEN_SSO_HEADERS
        ):
            _emit_sso_warning(
                f"Invalid ADMIN_SSO_USER_HEADER {raw_header!r}; SSO disabled (fail-closed)",
                log_warnings=log_warnings,
            )
        else:
            user_header = raw_header
            if user_header.lower() == _CF_ACCESS_EMAIL_HEADER:
                _emit_sso_warning(
                    "Cf-Access-Authenticated-User-Email is ONLY safe behind a private cloudflared tunnel IP; "
                    "NEVER add Cloudflare public edge IP ranges to ADMIN_TRUSTED_PROXIES",
                    log_warnings=log_warnings,
                )

    allowed_set: set[str] = set()
    if raw_users:
        for item in raw_users.split(","):
            entry = item.strip()
            if not entry:
                continue
            if len(entry) > 256 or any(ch in entry for ch in ("\r", "\n", "\x00")):
                _emit_sso_warning(
                    f"Ignoring invalid entry in ADMIN_SSO_ALLOWED_USERS: {entry!r}",
                    log_warnings=log_warnings,
                )
                continue
            allowed_set.add(entry.lower())
    allowed_users = frozenset(allowed_set)

    enabled = bool(trusted_proxies and user_header and allowed_users)

    sso_attempted = bool(raw_header or raw_users or disable_pw)
    if not enabled and sso_attempted:
        missing: list[str] = []
        if not trusted_proxies:
            missing.append("ADMIN_TRUSTED_PROXIES")
        if not user_header:
            missing.append("ADMIN_SSO_USER_HEADER")
        if not allowed_users:
            missing.append("ADMIN_SSO_ALLOWED_USERS")
        _emit_sso_warning(
            f"SSO configuration incomplete/invalid (missing or invalid: {', '.join(missing)}); "
            "failing closed to local password mode",
            log_warnings=log_warnings,
        )

    return SSOConfig(
        trusted_proxies=trusted_proxies,
        user_header=user_header,
        allowed_users=allowed_users,
        trust_proto=trust_proto,
        disable_password_login=disable_pw,
        enabled=enabled,
    )


def _has_header_smuggling_chars(value: str) -> bool:
    return any(ch in value for ch in (",", "\r", "\n", "\x00")) or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in value
    )


def parse_sso_user_header(headers: Any, header_name: str) -> tuple[str | None, bool]:
    """Read an SSO identity header via get_all(); returns (value, is_smuggled)."""
    if not header_name or headers is None:
        return None, False
    values = headers.get_all(header_name)
    if not values:
        return None, False
    if len(values) > 1:
        return None, True
    raw = str(values[0])
    if _has_header_smuggling_chars(raw):
        return None, True
    cleaned = raw.strip()
    if not cleaned:
        return None, False
    if len(cleaned) > 256:
        return None, True
    return cleaned, False


def parse_forwarded_proto(headers: Any) -> tuple[str | None, bool]:
    """Read X-Forwarded-Proto via get_all(); returns ('http'|'https'|None, is_smuggled)."""
    if headers is None:
        return None, False
    values = headers.get_all("X-Forwarded-Proto")
    if not values:
        return None, False
    if len(values) > 1:
        return None, True
    raw = str(values[0])
    if _has_header_smuggling_chars(raw):
        return None, True
    proto = raw.strip().lower()
    if proto not in {"http", "https"}:
        return None, True
    return proto, False


def extract_client_ip(
    peer_ip: str,
    headers: Any,
    trusted_proxies: tuple[IPNetwork, ...],
) -> str:
    """Resolve effective client IP from X-Forwarded-For (right-to-left) when peer is a trusted proxy."""
    norm_peer = normalize_ip_str(peer_ip)
    if not trusted_proxies or not is_ip_trusted(peer_ip, trusted_proxies) or headers is None:
        return norm_peer
    xff_values = headers.get_all("X-Forwarded-For")
    if not xff_values:
        return norm_peer
    parts = [part.strip() for raw in xff_values for part in str(raw).split(",") if part.strip()]
    for part in reversed(parts):
        ip_obj = parse_normalized_ip(part)
        if ip_obj is None:
            return norm_peer
        if is_ip_obj_trusted(ip_obj, trusted_proxies):
            continue
        return str(ip_obj)
    return norm_peer


def is_strict_loopback_host(host: str) -> bool:
    """Return True only when host is an explicit loopback IP literal.

    Rejects hostnames (including ``localhost``), wildcard binds (``0.0.0.0``,
    ``::``), zone-scoped addresses, and LAN/public IPs so desktop auth remains
    fail-closed.
    """
    if not isinstance(host, str):
        return False
    if any(ch in host for ch in ("\r", "\n", "\x00")):
        return False
    raw = host.strip()
    if (
        not raw
        or "%" in raw
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw)
    ):
        return False
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(addr.is_loopback)


def load_desktop_auth_token(admin_host: str) -> str:
    """Load the desktop bootstrap token only when fail-closed gates pass.

    Returns ``""`` (hard-disabled) unless ``RELAY_DESKTOP_AUTH_TOKEN`` is at
    least 32 characters long, contains no whitespace/control characters, and
    ``admin_host`` is a strict loopback IP literal.
    """
    if not is_strict_loopback_host(admin_host):
        return ""
    token = os.environ.get(DESKTOP_AUTH_TOKEN_ENV, "").strip()
    if len(token) < MIN_DESKTOP_AUTH_TOKEN_LEN:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in token):
        return ""
    return token


class DesktopExchangeStore:
    """Thread-safe single-use exchange code store for desktop console handoff.

    Stores SHA-256 hex digests mapped to monotonic expiry timestamps and checks
    candidates with ``hmac.compare_digest`` without short-circuiting so replay
    and timing-oracle attacks fail closed.
    """

    def __init__(
        self,
        ttl_seconds: int = 30,
        max_entries: int = 32,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.ttl_seconds = max(1, int(ttl_seconds))
        self.max_entries = max(1, int(max_entries))
        self._clock = clock or time.monotonic
        self._entries: dict[str, float] = {}
        self._lock = threading.Lock()

    def _prune_unlocked(self, now: float) -> None:
        expired = [digest for digest, expiry in self._entries.items() if expiry <= now]
        for digest in expired:
            self._entries.pop(digest, None)

    def issue_code(self) -> str:
        """Issue a fresh URL-safe single-use exchange code and store its SHA-256 digest."""
        code = secrets.token_urlsafe(32)
        digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
        with self._lock:
            now = self._clock()
            self._prune_unlocked(now)
            while len(self._entries) >= self.max_entries:
                oldest_digest = min(self._entries, key=self._entries.__getitem__)
                self._entries.pop(oldest_digest, None)
            self._entries[digest] = now + self.ttl_seconds
        return code

    def consume_code(self, code: str) -> bool:
        """Atomically consume a valid, unexpired exchange code; replay returns False."""
        if (
            not isinstance(code, str)
            or not code
            or len(code) > MAX_DESKTOP_EXCHANGE_CODE_LEN
        ):
            return False
        candidate_digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
        with self._lock:
            now = self._clock()
            self._prune_unlocked(now)
            matched_digest: str | None = None
            for stored_digest in self._entries:
                if hmac.compare_digest(stored_digest, candidate_digest):
                    matched_digest = stored_digest
            if matched_digest is not None:
                self._entries.pop(matched_digest, None)
                return True
            return False


def issue_session(
    session_secret: str,
    ttl_seconds: int = SESSION_TTL_SECONDS,
    *,
    auth_method: str = "password",
    subject: str = "",
) -> tuple[str, str]:
    """Return (cookie_value, csrf_token) signed with HMAC-SHA256."""
    norm_auth = auth_method if auth_method in _ALLOWED_AUTH_METHODS else "password"
    exp = int(time.time()) + ttl_seconds
    csrf_token = secrets.token_urlsafe(24)
    payload_dict: dict[str, Any] = {
        "exp": exp,
        "csrf": csrf_token,
        "nonce": secrets.token_hex(8),
        "auth": norm_auth,
    }
    clean_sub = str(subject or "").strip()
    if clean_sub:
        payload_dict["sub"] = clean_sub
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


def verify_session_claims(session_secret: str, cookie_value: str) -> dict[str, Any] | None:
    """Validate signed session cookie; return {'csrf', 'auth', 'sub', 'exp'} or None."""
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
        raw_auth = payload.get("auth", "password")
        raw_sub = payload.get("sub", "")
    except Exception:
        return None
    if exp < int(time.time()) or not csrf:
        return None
    if not isinstance(raw_auth, str) or raw_auth not in _ALLOWED_AUTH_METHODS:
        return None
    if not isinstance(raw_sub, str):
        return None
    sub = raw_sub.strip()
    if raw_auth == "sso" and not sub:
        return None
    return {"csrf": csrf, "auth": raw_auth, "sub": sub, "exp": exp}


def verify_session(session_secret: str, cookie_value: str) -> str | None:
    """Validate signed session cookie; return expected CSRF token or None if invalid/expired."""
    claims = verify_session_claims(session_secret, cookie_value)
    return str(claims["csrf"]) if claims is not None else None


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
