"""Scheduled encrypted backup push to WebDAV, S3-compatible storage, or Telegram."""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import email.utils
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, parse_qsl, quote, unquote, urlsplit
from xml.parsers import expat

from app.builder import write_secure_file
from app.notifier import validate_webhook_url
from app.platform_compat import IS_WINDOWS, subprocess_kwargs
from app.settings import format_url_host, get_admin_port, redact_sensitive_text, validate_telegram_bot_token

BACKUP_SYNC_FILENAME = "backup_sync.json"
MAX_BACKUP_ENVELOPE_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_REMOTE_XML_BYTES = 512 * 1024  # 512 KiB
MAX_REMOTE_XML_DEPTH = 32
MAX_REMOTE_XML_ELEMENTS = 10_000
MAX_REMOTE_ITEMS = 100
REMOTE_BACKUP_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.enc\.json$")
_S3_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_S3_REGION_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_S3_PREFIX_RE = re.compile(r"^[A-Za-z0-9._/-]*$")
_UNRESERVED_SAFE = "-_.~"
_TRUE_VALUES = frozenset({"1", "true", "yes"})
_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata.goog"})
_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_ALLOWED_HTTP_METHODS = frozenset({"GET", "PUT", "POST", "PROPFIND", "HEAD"})
_DOCTYPE_ENTITY_RE = re.compile(r"<!\s*(?:doctype|entity)\b", re.IGNORECASE)
_MIN_PBKDF2_ITERS = 100_000
_MAX_PBKDF2_ITERS = 1_000_000
_PBKDF2_ITERS = 200_000
_SUPPORTED_TARGETS = ("webdav", "s3", "telegram")
_TIMEOUT_SEC = 20
_SAFE_TLS_PREF_KEYS = (
    "auto_renew",
    "renew_before_days",
    "ca",
    "wildcard",
    "sub_https",
    "admin_https",
    "acme_email",
)
_LIBCRYPTO_HANDLE: ctypes.CDLL | None = None
_LIBCRYPTO_LOADED = False


def _iso_utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _mask(val: str) -> str:
    s = str(val or "").strip()
    if not s:
        return ""
    return "*" * len(s) if len(s) <= 8 else f"{s[:3]}***{s[-3:]}"


def _derive_keys(passphrase: str, salt: bytes, iterations: int = _PBKDF2_ITERS) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        iterations,
        dklen=64,
    )
    return material[:32], material[32:]


def _load_libcrypto() -> ctypes.CDLL | None:
    """Load OpenSSL libcrypto for in-process AES-256-CBC without exposing keys in /proc/<pid>/cmdline."""
    global _LIBCRYPTO_HANDLE, _LIBCRYPTO_LOADED
    if _LIBCRYPTO_LOADED:
        return _LIBCRYPTO_HANDLE
    _LIBCRYPTO_LOADED = True
    candidates: list[str] = []
    if IS_WINDOWS:
        win_dll_names = ("libcrypto-3-x64.dll", "libcrypto-3-arm64.dll", "libcrypto-3.dll")
        for dll_name in win_dll_names:
            dll_found = ctypes.util.find_library(dll_name)
            if dll_found:
                candidates.append(dll_found)
        dll_dirs = (
            Path(sys.base_prefix) / "DLLs",
            Path(sys.executable).parent,
        )
        for dll_dir in dll_dirs:
            for dll_name in win_dll_names:
                dll_path = dll_dir / dll_name
                if dll_path.is_file():
                    candidates.append(str(dll_path))
    else:
        found = ctypes.util.find_library("crypto")
        if found:
            candidates.append(found)
        candidates.extend(
            (
                "/usr/lib/libcrypto.so.3",
                "/lib/libcrypto.so.3",
                "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
                "/usr/lib/aarch64-linux-gnu/libcrypto.so.3",
                "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
                "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
            )
        )
    for path in candidates:
        try:
            lib = ctypes.CDLL(path)
            if (
                hasattr(lib, "EVP_CIPHER_CTX_new")
                and hasattr(lib, "EVP_CIPHER_CTX_free")
                and hasattr(lib, "EVP_aes_256_cbc")
                and hasattr(lib, "EVP_CipherInit_ex")
                and hasattr(lib, "EVP_CipherUpdate")
                and hasattr(lib, "EVP_CipherFinal_ex")
            ):
                lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
                lib.EVP_CIPHER_CTX_new.argtypes = []
                lib.EVP_CIPHER_CTX_free.restype = None
                lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
                lib.EVP_aes_256_cbc.restype = ctypes.c_void_p
                lib.EVP_aes_256_cbc.argtypes = []
                lib.EVP_CipherInit_ex.restype = ctypes.c_int
                lib.EVP_CipherInit_ex.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_int,
                ]
                lib.EVP_CipherUpdate.restype = ctypes.c_int
                lib.EVP_CipherUpdate.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_char_p,
                    ctypes.POINTER(ctypes.c_int),
                    ctypes.c_char_p,
                    ctypes.c_int,
                ]
                lib.EVP_CipherFinal_ex.restype = ctypes.c_int
                lib.EVP_CipherFinal_ex.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_char_p,
                    ctypes.POINTER(ctypes.c_int),
                ]
                _LIBCRYPTO_HANDLE = lib
                return lib
        except OSError:
            continue
    return None


def _aes_256_cbc_evp(data: bytes, key: bytes, iv: bytes, *, encrypt: bool) -> bytes:
    """Encrypt/decrypt AES-256-CBC (PKCS#7) via in-process libcrypto EVP API (never leaks key to argv)."""
    if len(key) != 32 or len(iv) != 16:
        raise ValueError("AES-256-CBC requires a 32-byte key and 16-byte IV")
    lib = _load_libcrypto()
    if lib is not None:
        ctx = lib.EVP_CIPHER_CTX_new()
        if not ctx:
            raise RuntimeError("OpenSSL EVP_CIPHER_CTX_new failed")
        try:
            cipher = lib.EVP_aes_256_cbc()
            if lib.EVP_CipherInit_ex(ctx, cipher, None, key, iv, 1 if encrypt else 0) != 1:
                raise RuntimeError("OpenSSL EVP_CipherInit_ex failed")
            out_buf = ctypes.create_string_buffer(len(data) + 32)
            out_len = ctypes.c_int(0)
            if lib.EVP_CipherUpdate(ctx, out_buf, ctypes.byref(out_len), data, len(data)) != 1:
                raise RuntimeError("OpenSSL EVP_CipherUpdate failed")
            total = out_len.value
            final_buf = ctypes.create_string_buffer(32)
            final_len = ctypes.c_int(0)
            if lib.EVP_CipherFinal_ex(ctx, final_buf, ctypes.byref(final_len)) != 1:
                raise RuntimeError("OpenSSL EVP_CipherFinal_ex failed")
            return out_buf.raw[:total] + final_buf.raw[: final_len.value]
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)

    if IS_WINDOWS:
        raise RuntimeError(
            "OpenSSL libcrypto DLL unavailable; refusing insecure CLI key fallback on Windows"
        )

    # Portable fallback if libcrypto shared library is unavailable on the host.
    cmd = ["openssl", "enc", *(["-d"] if not encrypt else []), "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex(), "-nosalt"]
    proc = subprocess.run(cmd, input=data, capture_output=True, timeout=15, check=False, **subprocess_kwargs())
    if proc.returncode != 0:
        action = "encryption" if encrypt else "decryption"
        raise RuntimeError(f"openssl {action} failed")
    return proc.stdout


def extract_safe_tls_prefs(raw_tls: Any) -> dict[str, Any]:
    """Extract only portable, non-runtime TLS preference fields from tls_state or tls_prefs."""
    if not isinstance(raw_tls, dict):
        return {}
    prefs: dict[str, Any] = {}
    for key in _SAFE_TLS_PREF_KEYS:
        if key not in raw_tls:
            continue
        val = raw_tls[key]
        if key in {"auto_renew", "wildcard", "sub_https", "admin_https"}:
            if isinstance(val, bool):
                prefs[key] = val
        elif key == "renew_before_days":
            if isinstance(val, int) and not isinstance(val, bool):
                prefs[key] = val
        elif val is not None:
            prefs[key] = str(val)
    return prefs


def build_backup_snapshot(data_dir: Path) -> dict[str, Any]:
    """Build the canonical schema_version=1 backup snapshot shared by manual and scheduled backups."""
    from app.acme_manager import load_tls_state
    from app.version import get_current_version

    settings_path = data_dir / "settings.json"
    auth_path = data_dir / "auth.json"
    pub_path = data_dir / "public_inbound.json"
    tls_st = load_tls_state(data_dir)
    return {
        "schema_version": 1,
        "exported_at": _iso_utc_now(),
        "app_version": get_current_version(),
        "settings": (
            json.loads(settings_path.read_text(encoding="utf-8"))
            if settings_path.is_file()
            else None
        ),
        "auth": (
            json.loads(auth_path.read_text(encoding="utf-8"))
            if auth_path.is_file()
            else None
        ),
        "public_inbound": (
            json.loads(pub_path.read_text(encoding="utf-8"))
            if pub_path.is_file()
            else None
        ),
        "tls_prefs": extract_safe_tls_prefs(tls_st),
    }


def encrypt_backup_bytes(plaintext: bytes, passphrase: str) -> bytes:
    """Encrypt bytes with AES-256-CBC (via libcrypto EVP) + HMAC-SHA256 Encrypt-then-MAC JSON envelope."""
    pw = str(passphrase or "")
    if len(pw) < 8:
        raise ValueError("Backup encryption passphrase must be at least 8 characters")
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(pw, salt, _PBKDF2_ITERS)
    ciphertext = _aes_256_cbc_evp(plaintext, enc_key, iv, encrypt=True)
    mac = hmac.new(mac_key, salt + iv + ciphertext, hashlib.sha256).digest()
    envelope = {
        "v": 1,
        "alg": "aes-256-cbc+hmac-sha256",
        "iter": _PBKDF2_ITERS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ct": base64.b64encode(ciphertext).decode("ascii"),
        "mac": base64.b64encode(mac).decode("ascii"),
    }
    return (json.dumps(envelope, separators=(",", ":")) + "\n").encode("utf-8")


def decrypt_backup_bytes(envelope_bytes: bytes, passphrase: str) -> bytes:
    """Validate envelope bounds, verify HMAC-SHA256 first, then decrypt AES-256-CBC backup envelope."""
    if len(envelope_bytes) > MAX_BACKUP_ENVELOPE_BYTES:
        raise ValueError(f"Encrypted backup exceeds maximum size ({MAX_BACKUP_ENVELOPE_BYTES} bytes)")
    try:
        env = json.loads(envelope_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid encrypted backup JSON envelope") from exc
    if not isinstance(env, dict) or isinstance(env.get("v"), bool) or env.get("v") != 1:
        raise ValueError("Unsupported backup envelope format")
    alg = env.get("alg")
    if alg is not None and alg != "aes-256-cbc+hmac-sha256":
        raise ValueError(f"Unsupported backup encryption algorithm: {alg!r}")
    iters = env.get("iter", _PBKDF2_ITERS)
    if isinstance(iters, bool) or not isinstance(iters, int) or not (_MIN_PBKDF2_ITERS <= iters <= _MAX_PBKDF2_ITERS):
        raise ValueError(
            f"Invalid backup PBKDF2 iteration count (must be integer in [{_MIN_PBKDF2_ITERS}, {_MAX_PBKDF2_ITERS}])"
        )
    try:
        salt = base64.b64decode(env["salt"], validate=True)
        iv = base64.b64decode(env["iv"], validate=True)
        ciphertext = base64.b64decode(env["ct"], validate=True)
        provided_mac = base64.b64decode(env["mac"], validate=True)
    except Exception as exc:
        raise ValueError("Malformed base64 fields in encrypted backup envelope") from exc
    if len(salt) != 16 or len(iv) != 16 or len(provided_mac) != 32:
        raise ValueError("Invalid salt, IV, or MAC length in encrypted backup envelope")
    enc_key, mac_key = _derive_keys(str(passphrase or ""), salt, iters)
    expected_mac = hmac.new(mac_key, salt + iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(provided_mac, expected_mac):
        raise ValueError("Backup authentication failed (wrong passphrase or corrupted file)")
    return _aes_256_cbc_evp(ciphertext, enc_key, iv, encrypt=False)


def _default_config() -> dict[str, Any]:
    return {
        "enabled": False,
        "interval_hours": 24,
        "target": "webdav",
        "passphrase": "",
        "last_backup_at": "",
        "last_backup_ok": None,
        "last_backup_error": "",
        "webdav": {"url": "", "username": "", "password": ""},
        "s3": {"endpoint": "", "region": "us-east-1", "bucket": "", "prefix": "relay-box/", "access_key": "", "secret_key": ""},
        "telegram": {"bot_token": "", "chat_id": ""},
    }


def load_backup_sync_config(data_dir: Path) -> dict[str, Any]:
    cfg = _default_config()
    path = data_dir / BACKUP_SYNC_FILENAME
    if not path.is_file():
        return cfg
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return cfg
        cfg["enabled"] = bool(raw.get("enabled", False))
        cfg["interval_hours"] = max(1, min(720, int(raw.get("interval_hours", 24))))
        tgt = str(raw.get("target") or "webdav").strip().lower()
        cfg["target"] = tgt if tgt in _SUPPORTED_TARGETS else "webdav"
        cfg["passphrase"] = str(raw.get("passphrase") or "")
        cfg["last_backup_at"] = str(raw.get("last_backup_at") or "")
        cfg["last_backup_ok"] = raw.get("last_backup_ok")
        cfg["last_backup_error"] = str(raw.get("last_backup_error") or "")
        for section in ("webdav", "s3", "telegram"):
            if isinstance(raw.get(section), dict):
                for k in cfg[section]:
                    if k in raw[section] and raw[section][k] is not None:
                        cfg[section][k] = str(raw[section][k])
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    return cfg


def get_backup_sync_public_config(data_dir: Path) -> dict[str, Any]:
    cfg = load_backup_sync_config(data_dir)
    return {
        "enabled": cfg["enabled"],
        "interval_hours": cfg["interval_hours"],
        "target": cfg["target"],
        "has_passphrase": bool(cfg["passphrase"]),
        "last_backup_at": cfg["last_backup_at"],
        "last_backup_ok": cfg["last_backup_ok"],
        "last_backup_error": cfg["last_backup_error"],
        "webdav": {
            "url": cfg["webdav"]["url"],
            "username": cfg["webdav"]["username"],
            "has_password": bool(cfg["webdav"]["password"]),
            "password_masked": _mask(cfg["webdav"]["password"]),
        },
        "s3": {
            "endpoint": cfg["s3"]["endpoint"],
            "region": cfg["s3"]["region"],
            "bucket": cfg["s3"]["bucket"],
            "prefix": cfg["s3"]["prefix"],
            "has_access_key": bool(cfg["s3"]["access_key"]),
            "has_secret_key": bool(cfg["s3"]["secret_key"]),
        },
        "telegram": {
            "has_bot_token": bool(cfg["telegram"]["bot_token"]),
            "bot_token_masked": _mask(cfg["telegram"]["bot_token"]),
            "chat_id": cfg["telegram"]["chat_id"],
        },
    }


def _allow_private_backup() -> bool:
    raw = os.environ.get("ALLOW_PRIVATE_BACKUP", "").strip().lower()
    if raw:
        return raw in _TRUE_VALUES
    return os.environ.get("ALLOW_PRIVATE_WEBHOOK", "").strip().lower() in _TRUE_VALUES


def _normalize_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return getattr(ip_obj, "ipv4_mapped", None) or ip_obj


def _is_private_or_cgnat_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    norm = _normalize_ip(ip_obj)
    if isinstance(norm, ipaddress.IPv4Address) and norm in _CGNAT_NET:
        return True
    return bool(norm.is_private)


def _is_always_blocked_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback_for_test: bool = False,
) -> bool:
    norm = _normalize_ip(ip_obj)
    if norm in _METADATA_IPS or norm.is_link_local or norm.is_unspecified or norm.is_multicast:
        return True
    if norm.is_loopback and not allow_loopback_for_test:
        return True
    return bool(norm.is_reserved and not (isinstance(norm, ipaddress.IPv4Address) and norm in _CGNAT_NET))


def _validate_backup_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
    allow_loopback_for_test: bool = False,
) -> None:
    norm = _normalize_ip(ip_obj)
    if _is_always_blocked_ip(norm, allow_loopback_for_test=allow_loopback_for_test):
        raise ValueError(f"Blocked forbidden backup target IP: {norm}")
    if norm.is_loopback and allow_loopback_for_test:
        return
    if _is_private_or_cgnat_ip(norm) and not allow_private:
        raise ValueError(
            f"Private/CGNAT backup target IP {norm} is blocked (set ALLOW_PRIVATE_BACKUP=true to allow)"
        )


def _get_blocked_local_ports(data_dir: Path | None = None) -> set[int]:
    ports: set[int] = set()
    try:
        ports.add(get_admin_port())
    except ValueError:
        pass
    if data_dir is not None:
        settings_path = data_dir / "settings.json"
        if settings_path.is_file():
            try:
                raw = json.loads(settings_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    cp = raw.get("clash_api_port")
                    if isinstance(cp, int) and not isinstance(cp, bool) and 1 <= cp <= 65535:
                        ports.add(cp)
            except (OSError, json.JSONDecodeError, ValueError):
                pass
    return ports


def _canonical_host_from_parsed(parsed: SplitResult) -> str:
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    default_port = 443 if scheme == "https" else 80
    port = parsed.port
    formatted = format_url_host(host)
    if port is not None and port != default_port:
        return f"{formatted}:{port}"
    return formatted


def _validate_backup_url(
    url: str,
    *,
    allow_private: bool | None = None,
    allow_loopback: bool = False,
    data_dir: Path | None = None,
    _allow_loopback_for_test: bool = False,
) -> str:
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise ValueError("Backup URL must not contain control characters")
    val = str(url or "").strip()
    if not val or any(ch.isspace() for ch in val):
        raise ValueError("Backup URL must not contain whitespace or control characters")
    parsed = urlsplit(val)
    scheme = parsed.scheme.lower()
    eff_private = _allow_private_backup() if allow_private is None else bool(allow_private)
    eff_loopback = bool(allow_loopback or _allow_loopback_for_test)
    if scheme != "https" and not (scheme == "http" and (eff_private or eff_loopback)):
        raise ValueError("Backup URL must use https:// (or http:// only for private targets with ALLOW_PRIVATE_BACKUP=true)")
    if parsed.username or parsed.password:
        raise ValueError("Backup URL must not embed userinfo credentials")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Backup URL is missing a hostname")
    if host in _METADATA_HOSTS:
        raise ValueError(f"Blocked backup target metadata host: {host!r}")
    if (host == "localhost" or host.endswith(".localhost")) and not eff_loopback:
        raise ValueError("Blocked backup target: localhost")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Backup URL has an invalid port") from exc
    eff_port = port if port is not None else (443 if scheme == "https" else 80)
    if not (1 <= eff_port <= 65535):
        raise ValueError("Backup URL port must be between 1 and 65535")
    if not _allow_loopback_for_test and eff_port in _get_blocked_local_ports(data_dir):
        raise ValueError(f"Blocked backup target port: {eff_port}")

    unbracketed = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(unbracketed)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        _validate_backup_ip(
            ip_obj,
            allow_private=eff_private,
            allow_loopback_for_test=eff_loopback,
        )
        if scheme == "http" and not _is_private_or_cgnat_ip(ip_obj) and not (
            eff_loopback and _normalize_ip(ip_obj).is_loopback
        ):
            raise ValueError("Unencrypted http:// is not allowed for public backup targets")
    return val


def _validate_s3_bucket(raw_bucket: Any) -> str:
    raw = str(raw_bucket if raw_bucket is not None else "")
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("s3.bucket must not contain CR/LF or NUL characters")
    bucket = raw.strip()
    if not bucket:
        return ""
    if ".." in bucket or ".-" in bucket or "-." in bucket or not _S3_BUCKET_RE.match(bucket):
        raise ValueError(
            "s3.bucket must be 3-63 lowercase letters, digits, dots, or hyphens without '..' traversal"
        )
    return bucket


def _validate_s3_region(raw_region: Any) -> str:
    raw = str(raw_region if raw_region is not None else "")
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("s3.region must not contain CR/LF or NUL characters")
    region = raw.strip() or "us-east-1"
    if ".." in region or not _S3_REGION_RE.match(region):
        raise ValueError("s3.region must contain only lowercase letters, digits, and hyphens")
    return region


def _validate_s3_prefix(raw_prefix: Any) -> str:
    raw = str(raw_prefix if raw_prefix is not None else "")
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("s3.prefix must not contain CR/LF or NUL characters")
    prefix = raw.strip()
    if not prefix:
        return ""
    if len(prefix) > 256:
        raise ValueError("s3.prefix exceeds maximum length (256 characters)")
    if prefix.startswith("/") or "//" in prefix or not _S3_PREFIX_RE.match(prefix):
        raise ValueError("s3.prefix contains invalid characters or path syntax")
    for seg in prefix.split("/"):
        if seg in {".", ".."}:
            raise ValueError("s3.prefix must not contain '.' or '..' path traversal segments")
    return prefix


def validate_remote_backup_filename(filename: str) -> str:
    """Strictly validate a remote encrypted backup basename."""
    if not isinstance(filename, str):
        raise ValueError("Remote backup filename must be a string")
    if any(ch in filename for ch in ("\r", "\n", "\x00")) or any(ch.isspace() for ch in filename):
        raise ValueError("Remote backup filename contains invalid whitespace or control characters")
    if ".." in filename or not REMOTE_BACKUP_FILENAME_RE.match(filename):
        raise ValueError("Invalid remote backup filename")
    return filename


def save_backup_sync_config(data_dir: Path, payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("backup_sync payload must be an object")
    cur = load_backup_sync_config(data_dir)
    enabled = bool(payload.get("enabled", cur["enabled"]))
    interval_hours = max(1, min(720, int(payload.get("interval_hours", cur["interval_hours"]))))
    target = str(payload.get("target") or cur["target"]).strip().lower()
    if target not in _SUPPORTED_TARGETS:
        raise ValueError(f"target must be one of {_SUPPORTED_TARGETS}")

    def _keep_secret(new_val: Any, old_val: str) -> str:
        raw_s = str(new_val if new_val is not None else "")
        if any(ch in raw_s for ch in ("\r", "\n", "\x00")):
            raise ValueError("Secret fields must not contain CR/LF or NUL characters")
        s = raw_s.strip()
        return s or old_val

    passphrase = _keep_secret(payload.get("passphrase"), cur["passphrase"])
    if enabled and len(passphrase) < 8:
        raise ValueError("Backup encryption passphrase must be at least 8 characters")

    eff_private = _allow_private_backup()

    raw_wd = payload.get("webdav")
    wd_in: dict[str, Any] = raw_wd if isinstance(raw_wd, dict) else {}
    raw_wd_url = str(wd_in.get("url") if "url" in wd_in else cur["webdav"]["url"])
    if any(ch in raw_wd_url for ch in ("\r", "\n", "\x00")):
        raise ValueError("webdav.url must not contain CR/LF or NUL characters")
    wd_url = raw_wd_url.strip()
    if wd_url:
        _validate_backup_url(wd_url, allow_private=eff_private, data_dir=data_dir)
        validate_webhook_url(wd_url, allow_private=eff_private)
    wd_user = str(wd_in.get("username") if "username" in wd_in else cur["webdav"]["username"])
    if any(ch in wd_user for ch in ("\r", "\n", "\x00")):
        raise ValueError("webdav.username must not contain CR/LF or NUL characters")
    wd_user = wd_user.strip()
    wd_pass = _keep_secret(wd_in.get("password"), cur["webdav"]["password"])

    raw_s3 = payload.get("s3")
    s3_in: dict[str, Any] = raw_s3 if isinstance(raw_s3, dict) else {}
    raw_s3_ep = str(s3_in.get("endpoint") if "endpoint" in s3_in else cur["s3"]["endpoint"])
    if any(ch in raw_s3_ep for ch in ("\r", "\n", "\x00")):
        raise ValueError("s3.endpoint must not contain CR/LF or NUL characters")
    s3_ep = raw_s3_ep.strip()
    if s3_ep:
        _validate_backup_url(s3_ep, allow_private=eff_private, data_dir=data_dir)
        validate_webhook_url(s3_ep, allow_private=eff_private)
    s3_region = _validate_s3_region(s3_in.get("region") if "region" in s3_in else cur["s3"]["region"])
    s3_bucket = _validate_s3_bucket(s3_in.get("bucket") if "bucket" in s3_in else cur["s3"]["bucket"])
    s3_prefix = _validate_s3_prefix(s3_in.get("prefix") if "prefix" in s3_in else cur["s3"]["prefix"])
    s3_ak = _keep_secret(s3_in.get("access_key"), cur["s3"]["access_key"])
    s3_sk = _keep_secret(s3_in.get("secret_key"), cur["s3"]["secret_key"])

    raw_tg = payload.get("telegram")
    tg_in: dict[str, Any] = raw_tg if isinstance(raw_tg, dict) else {}
    tg_tok = _keep_secret(tg_in.get("bot_token"), cur["telegram"]["bot_token"])
    if tg_tok:
        tg_tok = validate_telegram_bot_token(tg_tok)
    raw_tg_cid = str(tg_in.get("chat_id") if "chat_id" in tg_in else cur["telegram"]["chat_id"])
    if any(ch in raw_tg_cid for ch in ("\r", "\n", "\x00")):
        raise ValueError("telegram.chat_id must not contain CR/LF or NUL characters")
    tg_cid = raw_tg_cid.strip()

    if enabled:
        if target == "webdav" and not wd_url:
            raise ValueError("WebDAV URL is required when backup sync is enabled")
        if target == "s3" and not (s3_ep and s3_bucket and s3_ak and s3_sk):
            raise ValueError("S3 endpoint, bucket, access_key, and secret_key are required")
        if target == "telegram" and not (tg_tok and tg_cid):
            raise ValueError("Telegram bot_token and chat_id are required")

    updated = {
        **cur,
        "enabled": enabled,
        "interval_hours": interval_hours,
        "target": target,
        "passphrase": passphrase,
        "webdav": {"url": wd_url, "username": wd_user, "password": wd_pass},
        "s3": {
            "endpoint": s3_ep,
            "region": s3_region,
            "bucket": s3_bucket,
            "prefix": s3_prefix,
            "access_key": s3_ak,
            "secret_key": s3_sk,
        },
        "telegram": {"bot_token": tg_tok, "chat_id": tg_cid},
    }
    write_secure_file(data_dir / BACKUP_SYNC_FILENAME, json.dumps(updated, indent=2) + "\n")
    return get_backup_sync_public_config(data_dir)


def _create_pinned_socket(pinned_ip: str, port: int, timeout: float) -> socket.socket:
    ip_obj = ipaddress.ip_address(pinned_ip)
    family = socket.AF_INET6 if isinstance(ip_obj, ipaddress.IPv6Address) else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        addr: tuple[Any, ...] = (pinned_ip, port, 0, 0) if family == socket.AF_INET6 else (pinned_ip, port)
        sock.connect(addr)
        return sock
    except BaseException:
        sock.close()
        raise


def _read_bounded_http_body(resp: http.client.HTTPResponse, max_bytes: int) -> bytes:
    content_length = resp.getheader("Content-Length")
    if content_length is not None:
        try:
            if int(content_length.strip()) > max_bytes:
                raise ValueError(f"Response Content-Length exceeds maximum size ({max_bytes} bytes)")
        except ValueError as exc:
            if "exceeds maximum size" in str(exc):
                raise
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"Response body exceeds maximum size ({max_bytes} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


def _pinned_http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = _TIMEOUT_SEC,
    max_bytes: int = MAX_BACKUP_ENVELOPE_BYTES,
    allow_private: bool | None = None,
    allow_loopback: bool = False,
    data_dir: Path | None = None,
    _allow_loopback_for_test: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    """Send an HTTP(S) request pinned to a validated DNS IP with zero redirects and strict size cap."""
    eff_method = method.strip().upper()
    if eff_method not in _ALLOWED_HTTP_METHODS:
        raise ValueError(f"Unsupported HTTP method: {eff_method!r}")
    eff_private = _allow_private_backup() if allow_private is None else bool(allow_private)
    eff_loopback = bool(allow_loopback or _allow_loopback_for_test)
    clean_url = _validate_backup_url(
        url,
        allow_private=eff_private,
        allow_loopback=allow_loopback,
        data_dir=data_dir,
        _allow_loopback_for_test=_allow_loopback_for_test,
    )
    parsed = urlsplit(clean_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    unbracketed = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    eff_port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)

    try:
        lit_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(unbracketed)
    except ValueError:
        lit_ip = None

    resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    if lit_ip is not None:
        resolved_ips.append(lit_ip)
    else:
        try:
            infos = socket.getaddrinfo(unbracketed, eff_port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise RuntimeError(f"DNS resolution failed for {unbracketed}: {exc}") from exc
        seen_ips: set[str] = set()
        for info in infos:
            addr_str = str(info[4][0]).split("%", 1)[0]
            if addr_str in seen_ips:
                continue
            seen_ips.add(addr_str)
            try:
                resolved_ips.append(ipaddress.ip_address(addr_str))
            except ValueError:
                continue
        if not resolved_ips:
            raise RuntimeError(f"No usable IP addresses resolved for {unbracketed}")

    # Validate EVERY resolved IP once before connecting (prevents DNS rebinding TOCTOU).
    for ip_obj in resolved_ips:
        _validate_backup_ip(
            ip_obj,
            allow_private=eff_private,
            allow_loopback_for_test=eff_loopback,
        )
        if scheme == "http" and not _is_private_or_cgnat_ip(ip_obj) and not (
            eff_loopback and _normalize_ip(ip_obj).is_loopback
        ):
            raise ValueError(f"Unencrypted http:// is not allowed for public IP {ip_obj}")

    req_headers: dict[str, str] = {}
    if headers:
        for k, v in headers.items():
            if any(ch in k or ch in v for ch in ("\r", "\n", "\x00")):
                raise ValueError("HTTP header must not contain CR/LF or NUL characters")
            if k.lower() in {"host", "connection"}:
                continue
            req_headers[k] = v

    # Belt-and-suspenders: never send credentials over unencrypted public http://.
    has_creds = any(k.lower() in {"authorization", "x-amz-date", "x-amz-security-token"} for k in req_headers)
    if has_creds and scheme == "http":
        for ip_obj in resolved_ips:
            if not _is_private_or_cgnat_ip(ip_obj) and not (
                eff_loopback and _normalize_ip(ip_obj).is_loopback
            ):
                raise ValueError("Refusing to send credentials over unencrypted public http://")

    req_headers["Host"] = _canonical_host_from_parsed(parsed)
    req_headers["Connection"] = "close"

    req_target = parsed.path or "/"
    if parsed.query:
        req_target = f"{req_target}?{parsed.query}"

    pinned_ip = str(resolved_ips[0])
    eff_timeout = max(1.0, min(60.0, float(timeout)))
    conn: http.client.HTTPConnection | None = None
    raw_sock: socket.socket | None = None
    try:
        raw_sock = _create_pinned_socket(pinned_ip, eff_port, eff_timeout)
        if scheme == "https":
            ssl_ctx = ssl.create_default_context()
            tls_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=unbracketed)
            raw_sock = tls_sock
            conn = http.client.HTTPSConnection(unbracketed, eff_port, timeout=eff_timeout, context=ssl_ctx)
            conn.sock = tls_sock
        else:
            conn = http.client.HTTPConnection(unbracketed, eff_port, timeout=eff_timeout)
            conn.sock = raw_sock
        raw_sock = None
        conn.request(eff_method, req_target, body=body, headers=req_headers)
        resp = conn.getresponse()
        status = int(resp.status)
        if 300 <= status < 400:
            raise RuntimeError(f"Redirects are blocked on backup requests (HTTP {status})")
        resp_headers = {str(k).lower(): str(v) for k, v in resp.getheaders()}
        resp_body = b"" if eff_method == "HEAD" else _read_bounded_http_body(resp, max_bytes)
        return status, resp_headers, resp_body
    except (ValueError, RuntimeError):
        raise
    except OSError as exc:
        raise RuntimeError(f"Backup request failed: {redact_sensitive_text(str(exc))}") from exc
    except http.client.HTTPException as exc:
        raise RuntimeError(f"Backup HTTP error: {redact_sensitive_text(str(exc))}") from exc
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
        if raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass


def pinned_http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = _TIMEOUT_SEC,
    max_bytes: int = MAX_BACKUP_ENVELOPE_BYTES,
    allow_private: bool | None = None,
    allow_loopback: bool = False,
    data_dir: Path | None = None,
    _allow_loopback_for_test: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    """Send an IP-pinned, zero-redirect, strictly bounded HTTP(S) request."""
    return _pinned_http_request(
        method,
        url,
        headers=headers,
        body=body,
        timeout=timeout,
        max_bytes=max_bytes,
        allow_private=allow_private,
        allow_loopback=allow_loopback,
        data_dir=data_dir,
        _allow_loopback_for_test=_allow_loopback_for_test,
    )


def _canonical_s3_query_string(query_params: dict[str, str] | list[tuple[str, str]]) -> str:
    pairs = list(query_params.items()) if isinstance(query_params, dict) else list(query_params)
    encoded = sorted(
        (quote(str(k), safe=_UNRESERVED_SAFE), quote(str(v), safe=_UNRESERVED_SAFE))
        for k, v in pairs
    )
    return "&".join(f"{k}={v}" for k, v in encoded)


def _build_s3_url(
    endpoint: str,
    bucket: str,
    object_key: str = "",
    query_params: dict[str, str] | None = None,
) -> str:
    """Build a canonical path-style S3 URL preserving any endpoint base path."""
    parsed = urlsplit(endpoint.strip())
    scheme = parsed.scheme.lower()
    host = _canonical_host_from_parsed(parsed)
    base_path = unquote(parsed.path).rstrip("/")
    clean_bucket = _validate_s3_bucket(bucket)
    parts = [seg for seg in base_path.split("/") if seg]
    parts.append(quote(clean_bucket, safe=_UNRESERVED_SAFE))
    clean_key = object_key.lstrip("/")
    if clean_key:
        parts.extend(quote(seg, safe=_UNRESERVED_SAFE) for seg in clean_key.split("/"))
    canonical_uri = "/" + "/".join(parts)
    if object_key.endswith("/") and not canonical_uri.endswith("/"):
        canonical_uri += "/"
    url = f"{scheme}://{host}{canonical_uri}"
    if query_params:
        qs = _canonical_s3_query_string(query_params)
        if qs:
            url = f"{url}?{qs}"
    return url


def _sigv4_sign_request(
    method: str,
    url: str,
    *,
    region: str,
    access_key: str,
    secret_key: str,
    body: bytes = b"",
    content_type: str = "",
    now_dt: datetime | None = None,
) -> tuple[str, dict[str, str]]:
    """Build pure-stdlib AWS SigV4 signed URL and headers for path-style S3 GET/PUT requests."""
    eff_method = method.strip().upper()
    if eff_method not in {"GET", "PUT", "HEAD"}:
        raise ValueError(f"Unsupported SigV4 method: {eff_method!r}")
    clean_region = _validate_s3_region(region)
    dt = now_dt or datetime.now(UTC)
    amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = dt.strftime("%Y%m%d")
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = _canonical_host_from_parsed(parsed)
    raw_path = parsed.path or "/"
    canonical_uri = quote(unquote(raw_path), safe="/-_.~")
    if not canonical_uri.startswith("/"):
        canonical_uri = "/" + canonical_uri
    canonical_qs = _canonical_s3_query_string(parse_qsl(parsed.query, keep_blank_values=True)) if parsed.query else ""
    payload_bytes = b"" if eff_method in {"GET", "HEAD"} else body
    payload_hash = hashlib.sha256(payload_bytes).hexdigest()
    canonical_headers = (
        f"host:{host}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = (
        f"{eff_method}\n{canonical_uri}\n{canonical_qs}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    )
    scope = f"{date_stamp}/{clean_region}/s3/aws4_request"
    string_to_sign = (
        f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
        f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
    )

    def _hmac(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(f"AWS4{secret_key}".encode(), date_stamp)
    k_region = _hmac(k_date, clean_region)
    k_service = _hmac(k_region, "s3")
    k_signing = _hmac(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    auth_header = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    signed_url = f"{scheme}://{host}{canonical_uri}"
    if canonical_qs:
        signed_url = f"{signed_url}?{canonical_qs}"
    headers: dict[str, str] = {
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": auth_header,
    }
    if content_type:
        headers["Content-Type"] = content_type
    return signed_url, headers


def _sigv4_sign_put(
    *,
    endpoint: str,
    region: str,
    bucket: str,
    object_key: str,
    access_key: str,
    secret_key: str,
    body: bytes,
    now_dt: datetime | None = None,
) -> tuple[str, dict[str, str]]:
    """Build pure-stdlib AWS SigV4 signed URL and headers for path-style S3 PUT."""
    url = _build_s3_url(endpoint, bucket, object_key)
    return _sigv4_sign_request(
        "PUT",
        url,
        region=region,
        access_key=access_key,
        secret_key=secret_key,
        body=body,
        content_type="application/json",
        now_dt=now_dt,
    )


def _http_send(
    url: str,
    data: bytes,
    headers: dict[str, str],
    method: str = "PUT",
    *,
    data_dir: Path | None = None,
    _allow_loopback_for_test: bool = False,
) -> None:
    status, _, _ = _pinned_http_request(
        method,
        url,
        headers=headers,
        body=data,
        timeout=_TIMEOUT_SEC,
        max_bytes=64 * 1024,
        data_dir=data_dir,
        _allow_loopback_for_test=_allow_loopback_for_test,
    )
    if not (200 <= status < 300):
        raise RuntimeError(f"Backup upload failed (HTTP {status})")


def _parse_safe_xml(
    raw: bytes,
    *,
    max_bytes: int = MAX_REMOTE_XML_BYTES,
    max_depth: int = MAX_REMOTE_XML_DEPTH,
    max_elements: int = MAX_REMOTE_XML_ELEMENTS,
) -> ET.Element:
    """Parse UTF-8 XML strictly with expat, forbidding DTDs, entities, non-UTF-8 BOMs, and bombs."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("XML payload must be bytes")
    raw_bytes = bytes(raw)
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"XML payload exceeds maximum size ({max_bytes} bytes)")
    if raw_bytes.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff")):
        raise ValueError("Unsupported XML BOM encoding (UTF-8 required)")
    if b"\x00" in raw_bytes:
        raise ValueError("XML payload must not contain NUL bytes")
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("XML payload is not valid UTF-8") from exc
    if not text.strip():
        raise ValueError("XML payload is empty")
    if _DOCTYPE_ENTITY_RE.search(text):
        raise ValueError("XML DOCTYPE/ENTITY declarations are forbidden")

    parser = expat.ParserCreate("utf-8", namespace_separator="}")
    if hasattr(parser, "SetParamEntityParsing"):
        parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    root: ET.Element | None = None
    stack: list[ET.Element] = []
    elem_count = 0

    def _forbid_doctype(*_args: Any) -> None:
        raise ValueError("XML DOCTYPE declarations are forbidden")

    def _forbid_entity(*_args: Any) -> None:
        raise ValueError("XML ENTITY declarations are forbidden")

    def _forbid_notation(*_args: Any) -> None:
        raise ValueError("XML NOTATION declarations are forbidden")

    def _forbid_external(*_args: Any) -> int:
        raise ValueError("XML external entity references are forbidden")

    def _on_start(name: str, attrs: dict[str, str]) -> None:
        nonlocal root, elem_count
        elem_count += 1
        if elem_count > max_elements:
            raise ValueError(f"XML element count exceeds limit ({max_elements})")
        if len(stack) + 1 > max_depth:
            raise ValueError(f"XML nesting depth exceeds limit ({max_depth})")
        el = ET.Element(name, attrs)
        if stack:
            stack[-1].append(el)
        else:
            root = el
        stack.append(el)

    def _on_end(_name: str) -> None:
        if stack:
            stack.pop()

    def _on_data(chunk: str) -> None:
        if stack:
            cur = stack[-1]
            cur.text = (cur.text or "") + chunk

    parser.StartDoctypeDeclHandler = _forbid_doctype
    parser.EndDoctypeDeclHandler = _forbid_doctype
    parser.EntityDeclHandler = _forbid_entity
    parser.UnparsedEntityDeclHandler = _forbid_entity
    parser.NotationDeclHandler = _forbid_notation
    parser.ExternalEntityRefHandler = _forbid_external
    parser.StartElementHandler = _on_start
    parser.EndElementHandler = _on_end
    parser.CharacterDataHandler = _on_data

    try:
        parser.Parse(text.encode("utf-8"), True)
    except ValueError:
        raise
    except expat.ExpatError as exc:
        raise ValueError(f"Malformed XML response: {exc}") from exc

    if root is None:
        raise ValueError("XML payload has no root element")
    return root


def _xml_local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower() if "}" in tag else tag.split(":", 1)[-1].lower()


def _normalize_timestamp(raw_ts: str) -> str:
    val = str(raw_ts or "").strip()
    if not val:
        return ""
    try:
        dt = datetime.fromisoformat(val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (TypeError, ValueError, IndexError):
        return val[:64]


def _extract_webdav_filename(href: str, base_url: str) -> str | None:
    """Validate WebDAV <D:href> is same-origin and under base path, returning only a safe basename."""
    raw = str(href or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00")) or any(ch.isspace() for ch in raw):
        return None
    if "\\" in raw or raw.startswith("//"):
        return None
    lower_raw = raw.lower()
    if "%2f" in lower_raw or "%5c" in lower_raw or "%00" in lower_raw:
        return None

    base_parsed = urlsplit(base_url)
    href_parsed = urlsplit(raw)
    if href_parsed.scheme or href_parsed.netloc:
        if href_parsed.scheme.lower() != base_parsed.scheme.lower():
            return None
        if href_parsed.username or href_parsed.password:
            return None
        if _canonical_host_from_parsed(href_parsed) != _canonical_host_from_parsed(base_parsed):
            return None

    clean_path = unquote(href_parsed.path)
    if "\\" in clean_path or "\x00" in clean_path or not clean_path.startswith("/"):
        return None
    if any(seg in {".", ".."} for seg in clean_path.split("/")):
        return None

    base_path = unquote(base_parsed.path or "/").rstrip("/")
    expected_prefix = f"{base_path}/"
    if not clean_path.startswith(expected_prefix):
        return None
    rel = clean_path[len(expected_prefix):]
    if not rel or "/" in rel or ".." in rel:
        return None
    if not REMOTE_BACKUP_FILENAME_RE.match(rel):
        return None
    return rel


def _build_webdav_headers(wd_cfg: dict[str, str], *, extra: dict[str, str] | None = None) -> dict[str, str]:
    hdrs: dict[str, str] = {}
    if extra:
        hdrs.update(extra)
    if wd_cfg.get("username"):
        cred = f"{wd_cfg['username']}:{wd_cfg.get('password', '')}".encode()
        hdrs["Authorization"] = "Basic " + base64.b64encode(cred).decode("ascii")
    return hdrs


def list_remote_backups(
    data_dir: Path,
    *,
    _allow_loopback_for_test: bool = False,
) -> dict[str, Any]:
    """List remote encrypted backups from WebDAV (PROPFIND) or S3 (ListObjectsV2)."""
    cfg = load_backup_sync_config(data_dir)
    target = cfg["target"]
    if target == "telegram":
        return {"ok": True, "supported": False, "target": "telegram", "items": []}

    eff_private = _allow_private_backup()
    items_by_name: dict[str, dict[str, Any]] = {}

    if target == "webdav":
        raw_url = cfg["webdav"]["url"].strip()
        if not raw_url:
            raise ValueError("WebDAV URL is not configured")
        base_url = _validate_backup_url(
            raw_url,
            allow_private=eff_private,
            data_dir=data_dir,
            _allow_loopback_for_test=_allow_loopback_for_test,
        )
        propfind_url = base_url.rstrip("/") + "/"
        hdrs = _build_webdav_headers(
            cfg["webdav"],
            extra={
                "Depth": "1",
                "Content-Type": "application/xml; charset=utf-8",
            },
        )
        req_xml = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:"><D:prop>'
            b"<D:getcontentlength/><D:getlastmodified/>"
            b"</D:prop></D:propfind>"
        )
        status, _, resp_body = _pinned_http_request(
            "PROPFIND",
            propfind_url,
            headers=hdrs,
            body=req_xml,
            max_bytes=MAX_REMOTE_XML_BYTES,
            allow_private=eff_private,
            data_dir=data_dir,
            _allow_loopback_for_test=_allow_loopback_for_test,
        )
        if not (200 <= status < 300):
            raise RuntimeError(f"WebDAV PROPFIND failed (HTTP {status})")
        root = _parse_safe_xml(resp_body, max_bytes=MAX_REMOTE_XML_BYTES)
        for el in root.iter():
            if _xml_local_tag(el.tag) != "response":
                continue
            href = ""
            size_bytes = 0
            last_mod = ""
            for child in el.iter():
                ltag = _xml_local_tag(child.tag)
                if ltag == "href" and not href and child.text:
                    href = child.text.strip()
                elif ltag == "getcontentlength" and child.text:
                    try:
                        size_bytes = max(0, int(child.text.strip()))
                    except ValueError:
                        size_bytes = 0
                elif ltag == "getlastmodified" and not last_mod and child.text:
                    last_mod = _normalize_timestamp(child.text)
            fname = _extract_webdav_filename(href, base_url)
            if fname and fname not in items_by_name:
                items_by_name[fname] = {
                    "filename": fname,
                    "size_bytes": size_bytes,
                    "last_modified": last_mod,
                }
                if len(items_by_name) >= MAX_REMOTE_ITEMS:
                    break
    elif target == "s3":
        s3 = cfg["s3"]
        ep_raw = s3["endpoint"].strip()
        if not (ep_raw and s3["bucket"] and s3["access_key"] and s3["secret_key"]):
            raise ValueError("S3 endpoint, bucket, access_key, and secret_key must be configured")
        ep = _validate_backup_url(
            ep_raw,
            allow_private=eff_private,
            data_dir=data_dir,
            _allow_loopback_for_test=_allow_loopback_for_test,
        )
        bucket = _validate_s3_bucket(s3["bucket"])
        region = _validate_s3_region(s3["region"])
        prefix = _validate_s3_prefix(s3["prefix"])
        if prefix and not prefix.endswith("/"):
            prefix += "/"
        list_url = _build_s3_url(
            ep,
            bucket,
            "",
            query_params={
                "delimiter": "/",
                "list-type": "2",
                "max-keys": str(MAX_REMOTE_ITEMS),
                "prefix": prefix,
            },
        )
        signed_url, hdrs = _sigv4_sign_request(
            "GET",
            list_url,
            region=region,
            access_key=s3["access_key"],
            secret_key=s3["secret_key"],
            body=b"",
        )
        status, _, resp_body = _pinned_http_request(
            "GET",
            signed_url,
            headers=hdrs,
            body=None,
            max_bytes=MAX_REMOTE_XML_BYTES,
            allow_private=eff_private,
            data_dir=data_dir,
            _allow_loopback_for_test=_allow_loopback_for_test,
        )
        if not (200 <= status < 300):
            raise RuntimeError(f"S3 ListObjectsV2 failed (HTTP {status})")
        root = _parse_safe_xml(resp_body, max_bytes=MAX_REMOTE_XML_BYTES)
        for el in root.iter():
            if _xml_local_tag(el.tag) != "contents":
                continue
            obj_key = ""
            size_bytes = 0
            last_mod = ""
            for child in el:
                ltag = _xml_local_tag(child.tag)
                if ltag == "key" and child.text:
                    obj_key = child.text.strip()
                elif ltag == "size" and child.text:
                    try:
                        size_bytes = max(0, int(child.text.strip()))
                    except ValueError:
                        size_bytes = 0
                elif ltag == "lastmodified" and child.text:
                    last_mod = _normalize_timestamp(child.text)
            if prefix and not obj_key.startswith(prefix):
                continue
            rel = obj_key[len(prefix):] if prefix else obj_key
            if not rel or "/" in rel or ".." in rel or not REMOTE_BACKUP_FILENAME_RE.match(rel):
                continue
            if rel not in items_by_name:
                items_by_name[rel] = {
                    "filename": rel,
                    "size_bytes": size_bytes,
                    "last_modified": last_mod,
                }
                if len(items_by_name) >= MAX_REMOTE_ITEMS:
                    break
    else:
        raise ValueError(f"Unsupported backup target: {target!r}")

    items = sorted(
        items_by_name.values(),
        key=lambda item: (item["last_modified"], item["filename"]),
        reverse=True,
    )
    return {"ok": True, "supported": True, "target": target, "items": items}


def download_remote_backup(
    data_dir: Path,
    filename: str,
    *,
    max_bytes: int = MAX_BACKUP_ENVELOPE_BYTES,
    _allow_loopback_for_test: bool = False,
) -> bytes:
    """Download a validated remote encrypted backup strictly from saved local config."""
    clean_name = validate_remote_backup_filename(filename)
    cfg = load_backup_sync_config(data_dir)
    target = cfg["target"]
    if target == "telegram":
        raise ValueError("Remote backup download is not supported for Telegram target")

    eff_private = _allow_private_backup()
    if target == "webdav":
        raw_url = cfg["webdav"]["url"].strip()
        if not raw_url:
            raise ValueError("WebDAV URL is not configured")
        base_url = _validate_backup_url(
            raw_url,
            allow_private=eff_private,
            data_dir=data_dir,
            _allow_loopback_for_test=_allow_loopback_for_test,
        )
        dl_url = base_url.rstrip("/") + "/" + quote(clean_name, safe="")
        hdrs = _build_webdav_headers(cfg["webdav"])
        status, _, body = _pinned_http_request(
            "GET",
            dl_url,
            headers=hdrs,
            body=None,
            max_bytes=max_bytes,
            allow_private=eff_private,
            data_dir=data_dir,
            _allow_loopback_for_test=_allow_loopback_for_test,
        )
        if not (200 <= status < 300):
            raise RuntimeError(f"WebDAV download failed (HTTP {status})")
        return body

    if target == "s3":
        s3 = cfg["s3"]
        ep_raw = s3["endpoint"].strip()
        if not (ep_raw and s3["bucket"] and s3["access_key"] and s3["secret_key"]):
            raise ValueError("S3 endpoint, bucket, access_key, and secret_key must be configured")
        ep = _validate_backup_url(
            ep_raw,
            allow_private=eff_private,
            data_dir=data_dir,
            _allow_loopback_for_test=_allow_loopback_for_test,
        )
        bucket = _validate_s3_bucket(s3["bucket"])
        region = _validate_s3_region(s3["region"])
        prefix = _validate_s3_prefix(s3["prefix"])
        if prefix and not prefix.endswith("/"):
            prefix += "/"
        obj_key = f"{prefix}{clean_name}"
        dl_url = _build_s3_url(ep, bucket, obj_key)
        signed_url, hdrs = _sigv4_sign_request(
            "GET",
            dl_url,
            region=region,
            access_key=s3["access_key"],
            secret_key=s3["secret_key"],
            body=b"",
        )
        status, _, body = _pinned_http_request(
            "GET",
            signed_url,
            headers=hdrs,
            body=None,
            max_bytes=max_bytes,
            allow_private=eff_private,
            data_dir=data_dir,
            _allow_loopback_for_test=_allow_loopback_for_test,
        )
        if not (200 <= status < 300):
            raise RuntimeError(f"S3 download failed (HTTP {status})")
        return body

    raise ValueError(f"Unsupported backup target: {target!r}")


def _build_multipart_telegram(chat_id: str, filename: str, file_bytes: bytes) -> tuple[bytes, str]:
    boundary = f"----RelayBox{secrets.token_hex(12)}"
    parts = [
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{chat_id}\r\n".encode(),
        (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{filename}\"\r\n"
            "Content-Type: application/json\r\n\r\n"
        ).encode()
        + file_bytes
        + f"\r\n--{boundary}--\r\n".encode(),
    ]
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def push_encrypted_backup(data_dir: Path, snapshot_obj: dict[str, Any]) -> dict[str, Any]:
    """Encrypt snapshot and push to configured target, updating last_backup_* status."""
    cfg = load_backup_sync_config(data_dir)
    if not cfg["passphrase"]:
        raise ValueError("Backup passphrase is not configured")
    raw_plain = json.dumps(snapshot_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    encrypted = encrypt_backup_bytes(raw_plain, cfg["passphrase"])
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    filename = f"relay-box-backup-{stamp}.enc.json"
    target = cfg["target"]
    try:
        eff_private = _allow_private_backup()
        if target == "webdav":
            base_url = _validate_backup_url(
                cfg["webdav"]["url"], allow_private=eff_private, data_dir=data_dir
            )
            url = base_url.rstrip("/") + "/" + quote(filename, safe="")
            hdrs = _build_webdav_headers(cfg["webdav"], extra={"Content-Type": "application/json"})
            _http_send(url, encrypted, hdrs, method="PUT", data_dir=data_dir)
        elif target == "s3":
            ep = _validate_backup_url(
                cfg["s3"]["endpoint"], allow_private=eff_private, data_dir=data_dir
            )
            bucket = _validate_s3_bucket(cfg["s3"]["bucket"])
            region = _validate_s3_region(cfg["s3"]["region"])
            prefix = _validate_s3_prefix(cfg["s3"]["prefix"])
            if prefix and not prefix.endswith("/"):
                prefix += "/"
            obj_key = f"{prefix}{filename}"
            url, hdrs = _sigv4_sign_put(
                endpoint=ep,
                region=region,
                bucket=bucket,
                object_key=obj_key,
                access_key=cfg["s3"]["access_key"],
                secret_key=cfg["s3"]["secret_key"],
                body=encrypted,
            )
            _http_send(url, encrypted, hdrs, method="PUT", data_dir=data_dir)
        else:
            tg_tok = validate_telegram_bot_token(cfg["telegram"]["bot_token"])
            tg_url = f"https://api.telegram.org/bot{tg_tok}/sendDocument"
            body, ctype = _build_multipart_telegram(cfg["telegram"]["chat_id"], filename, encrypted)
            _http_send(tg_url, body, {"Content-Type": ctype}, method="POST", data_dir=data_dir)

        cfg["last_backup_at"] = _iso_utc_now()
        cfg["last_backup_ok"] = True
        cfg["last_backup_error"] = ""
        write_secure_file(data_dir / BACKUP_SYNC_FILENAME, json.dumps(cfg, indent=2) + "\n")
        return {"ok": True, "target": target, "filename": filename, "bytes": len(encrypted)}
    except Exception as exc:
        err = redact_sensitive_text(str(exc))
        raw_tg_tok = str(cfg.get("telegram", {}).get("bot_token") or "")
        if raw_tg_tok:
            err = err.replace(raw_tg_tok, "<redacted>")
        cfg["last_backup_at"] = _iso_utc_now()
        cfg["last_backup_ok"] = False
        cfg["last_backup_error"] = err
        write_secure_file(data_dir / BACKUP_SYNC_FILENAME, json.dumps(cfg, indent=2) + "\n")
        raise RuntimeError(err) from exc


def maybe_run_scheduled_backup(
    data_dir: Path,
    snapshot_fn: Callable[[], dict[str, Any]],
    *,
    log_fn: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Run an encrypted backup push if enabled and interval_hours has elapsed."""
    cfg = load_backup_sync_config(data_dir)
    if not cfg["enabled"]:
        return {"action": "disabled"}
    last_at = cfg["last_backup_at"]
    if last_at:
        try:
            dt = datetime.fromisoformat(last_at)
            elapsed_h = (time.time() - dt.timestamp()) / 3600.0
            if elapsed_h < float(cfg["interval_hours"]):
                return {"action": "skipped"}
        except ValueError:
            pass
    try:
        res = push_encrypted_backup(data_dir, snapshot_fn())
        if log_fn is not None:
            log_fn(f"[backup_sync] Pushed encrypted backup ({res['target']}, {res['bytes']} bytes)")
        return {"action": "pushed", **res}
    except Exception as exc:
        if log_fn is not None:
            log_fn(f"[backup_sync] Backup failed: {exc}")
        return {"action": "failed", "error": str(exc)}
