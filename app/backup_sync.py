"""Scheduled encrypted backup push to WebDAV, S3-compatible storage, or Telegram."""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import json
import secrets
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from app.builder import write_secure_file
from app.notifier import _NoRedirectHandler, validate_webhook_url
from app.settings import redact_sensitive_text

BACKUP_SYNC_FILENAME = "backup_sync.json"
MAX_BACKUP_ENVELOPE_BYTES = 10 * 1024 * 1024  # 10 MiB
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

    # Portable fallback if libcrypto shared library is unavailable on the host.
    cmd = ["openssl", "enc", *(["-d"] if not encrypt else []), "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex(), "-nosalt"]
    proc = subprocess.run(cmd, input=data, capture_output=True, timeout=15, check=False)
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
        s = str(new_val if new_val is not None else "").strip()
        return s or old_val

    passphrase = _keep_secret(payload.get("passphrase"), cur["passphrase"])
    if enabled and len(passphrase) < 8:
        raise ValueError("Backup encryption passphrase must be at least 8 characters")

    raw_wd = payload.get("webdav")
    wd_in: dict[str, Any] = raw_wd if isinstance(raw_wd, dict) else {}
    wd_url = str(wd_in.get("url") if "url" in wd_in else cur["webdav"]["url"]).strip()
    if wd_url:
        validate_webhook_url(wd_url)
    wd_user = str(wd_in.get("username") if "username" in wd_in else cur["webdav"]["username"]).strip()
    wd_pass = _keep_secret(wd_in.get("password"), cur["webdav"]["password"])

    raw_s3 = payload.get("s3")
    s3_in: dict[str, Any] = raw_s3 if isinstance(raw_s3, dict) else {}
    s3_ep = str(s3_in.get("endpoint") if "endpoint" in s3_in else cur["s3"]["endpoint"]).strip()
    if s3_ep:
        validate_webhook_url(s3_ep)
    s3_region = str(s3_in.get("region") if "region" in s3_in else cur["s3"]["region"]).strip() or "us-east-1"
    s3_bucket = str(s3_in.get("bucket") if "bucket" in s3_in else cur["s3"]["bucket"]).strip()
    s3_prefix = str(s3_in.get("prefix") if "prefix" in s3_in else cur["s3"]["prefix"]).strip()
    s3_ak = _keep_secret(s3_in.get("access_key"), cur["s3"]["access_key"])
    s3_sk = _keep_secret(s3_in.get("secret_key"), cur["s3"]["secret_key"])

    raw_tg = payload.get("telegram")
    tg_in: dict[str, Any] = raw_tg if isinstance(raw_tg, dict) else {}
    tg_tok = _keep_secret(tg_in.get("bot_token"), cur["telegram"]["bot_token"])
    tg_cid = str(tg_in.get("chat_id") if "chat_id" in tg_in else cur["telegram"]["chat_id"]).strip()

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
    dt = now_dt or datetime.now(UTC)
    amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = dt.strftime("%Y%m%d")
    parsed = urlsplit(endpoint.rstrip("/"))
    host = parsed.netloc
    clean_key = object_key.lstrip("/")
    canonical_uri = f"/{quote(bucket, safe='')}/{quote(clean_key, safe='/')}"
    payload_hash = hashlib.sha256(body).hexdigest()
    canonical_headers = (
        f"host:{host}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = f"PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = (
        f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
        f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
    )

    def _hmac(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(f"AWS4{secret_key}".encode(), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, "s3")
    k_signing = _hmac(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    auth_header = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    url = f"{parsed.scheme}://{host}{canonical_uri}"
    headers = {
        "Content-Type": "application/json",
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": auth_header,
    }
    return url, headers


def _http_send(url: str, data: bytes, headers: dict[str, str], method: str = "PUT") -> None:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with opener.open(req, timeout=_TIMEOUT_SEC) as resp:
        resp.read(1024)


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
        if target == "webdav":
            base_url = validate_webhook_url(cfg["webdav"]["url"])
            url = base_url.rstrip("/") + "/" + filename
            hdrs = {"Content-Type": "application/json"}
            if cfg["webdav"]["username"]:
                cred = f"{cfg['webdav']['username']}:{cfg['webdav']['password']}".encode()
                hdrs["Authorization"] = "Basic " + base64.b64encode(cred).decode("ascii")
            _http_send(url, encrypted, hdrs, method="PUT")
        elif target == "s3":
            ep = validate_webhook_url(cfg["s3"]["endpoint"])
            prefix = cfg["s3"]["prefix"].lstrip("/")
            if prefix and not prefix.endswith("/"):
                prefix += "/"
            obj_key = f"{prefix}{filename}"
            url, hdrs = _sigv4_sign_put(
                endpoint=ep,
                region=cfg["s3"]["region"],
                bucket=cfg["s3"]["bucket"],
                object_key=obj_key,
                access_key=cfg["s3"]["access_key"],
                secret_key=cfg["s3"]["secret_key"],
                body=encrypted,
            )
            _http_send(url, encrypted, hdrs, method="PUT")
        else:
            tg_url = f"https://api.telegram.org/bot{cfg['telegram']['bot_token']}/sendDocument"
            body, ctype = _build_multipart_telegram(cfg["telegram"]["chat_id"], filename, encrypted)
            _http_send(tg_url, body, {"Content-Type": ctype}, method="POST")

        cfg["last_backup_at"] = _iso_utc_now()
        cfg["last_backup_ok"] = True
        cfg["last_backup_error"] = ""
        write_secure_file(data_dir / BACKUP_SYNC_FILENAME, json.dumps(cfg, indent=2) + "\n")
        return {"ok": True, "target": target, "filename": filename, "bytes": len(encrypted)}
    except Exception as exc:
        err = redact_sensitive_text(str(exc))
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
