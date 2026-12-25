"""Scheduled encrypted backup push to WebDAV, S3-compatible storage, or Telegram."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlsplit

from app.builder import write_secure_file
from app.notifier import _NoRedirectHandler, validate_webhook_url
from app.settings import redact_sensitive_text

BACKUP_SYNC_FILENAME = "backup_sync.json"
_PBKDF2_ITERS = 200_000
_SUPPORTED_TARGETS = ("webdav", "s3", "telegram")
_TIMEOUT_SEC = 20


def _iso_utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _mask(val: str) -> str:
    s = str(val or "").strip()
    if not s:
        return ""
    return "*" * len(s) if len(s) <= 8 else f"{s[:3]}***{s[-3:]}"


def _derive_keys(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        _PBKDF2_ITERS,
        dklen=64,
    )
    return material[:32], material[32:]


def encrypt_backup_bytes(plaintext: bytes, passphrase: str) -> bytes:
    """Encrypt bytes with AES-256-CBC (via openssl) + HMAC-SHA256 Encrypt-then-MAC JSON envelope."""
    pw = str(passphrase or "")
    if len(pw) < 8:
        raise ValueError("Backup encryption passphrase must be at least 8 characters")
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(pw, salt)
    proc = subprocess.run(
        [
            "openssl",
            "enc",
            "-aes-256-cbc",
            "-K",
            enc_key.hex(),
            "-iv",
            iv.hex(),
            "-nosalt",
        ],
        input=plaintext,
        capture_output=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"openssl encryption failed: {proc.stderr.decode('utf-8', errors='replace').strip()}")
    ciphertext = proc.stdout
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
    """Verify HMAC-SHA256 first, then decrypt AES-256-CBC backup envelope."""
    env = json.loads(envelope_bytes.decode("utf-8"))
    if not isinstance(env, dict) or env.get("v") != 1:
        raise ValueError("Unsupported backup envelope format")
    salt = base64.b64decode(env["salt"])
    iv = base64.b64decode(env["iv"])
    ciphertext = base64.b64decode(env["ct"])
    provided_mac = base64.b64decode(env["mac"])
    enc_key, mac_key = _derive_keys(str(passphrase or ""), salt)
    expected_mac = hmac.new(mac_key, salt + iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(provided_mac, expected_mac):
        raise ValueError("Backup authentication failed (wrong passphrase or corrupted file)")
    proc = subprocess.run(
        [
            "openssl",
            "enc",
            "-d",
            "-aes-256-cbc",
            "-K",
            enc_key.hex(),
            "-iv",
            iv.hex(),
            "-nosalt",
        ],
        input=ciphertext,
        capture_output=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError("openssl decryption failed")
    return proc.stdout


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
        return s if s else old_val

    passphrase = _keep_secret(payload.get("passphrase"), cur["passphrase"])
    if enabled and len(passphrase) < 8:
        raise ValueError("Backup encryption passphrase must be at least 8 characters")

    wd_in = payload.get("webdav") if isinstance(payload.get("webdav"), dict) else {}
    wd_url = str(wd_in.get("url") if "url" in wd_in else cur["webdav"]["url"]).strip()
    if wd_url:
        validate_webhook_url(wd_url)
    wd_user = str(wd_in.get("username") if "username" in wd_in else cur["webdav"]["username"]).strip()
    wd_pass = _keep_secret(wd_in.get("password"), cur["webdav"]["password"])

    s3_in = payload.get("s3") if isinstance(payload.get("s3"), dict) else {}
    s3_ep = str(s3_in.get("endpoint") if "endpoint" in s3_in else cur["s3"]["endpoint"]).strip()
    if s3_ep:
        validate_webhook_url(s3_ep)
    s3_region = str(s3_in.get("region") if "region" in s3_in else cur["s3"]["region"]).strip() or "us-east-1"
    s3_bucket = str(s3_in.get("bucket") if "bucket" in s3_in else cur["s3"]["bucket"]).strip()
    s3_prefix = str(s3_in.get("prefix") if "prefix" in s3_in else cur["s3"]["prefix"]).strip()
    s3_ak = _keep_secret(s3_in.get("access_key"), cur["s3"]["access_key"])
    s3_sk = _keep_secret(s3_in.get("secret_key"), cur["s3"]["secret_key"])

    tg_in = payload.get("telegram") if isinstance(payload.get("telegram"), dict) else {}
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
    dt = now_dt or datetime.now(timezone.utc)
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

    k_date = _hmac(f"AWS4{secret_key}".encode("utf-8"), date_stamp)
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
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{chat_id}\r\n".encode("utf-8"),
        (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{filename}\"\r\n"
            "Content-Type: application/json\r\n\r\n"
        ).encode("utf-8")
        + file_bytes
        + f"\r\n--{boundary}--\r\n".encode("utf-8"),
    ]
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def push_encrypted_backup(data_dir: Path, snapshot_obj: dict[str, Any]) -> dict[str, Any]:
    """Encrypt snapshot and push to configured target, updating last_backup_* status."""
    cfg = load_backup_sync_config(data_dir)
    if not cfg["passphrase"]:
        raise ValueError("Backup passphrase is not configured")
    raw_plain = json.dumps(snapshot_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    encrypted = encrypt_backup_bytes(raw_plain, cfg["passphrase"])
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"relay-box-backup-{stamp}.enc.json"
    target = cfg["target"]
    try:
        if target == "webdav":
            base_url = validate_webhook_url(cfg["webdav"]["url"])
            url = base_url.rstrip("/") + "/" + filename
            hdrs = {"Content-Type": "application/json"}
            if cfg["webdav"]["username"]:
                cred = f"{cfg['webdav']['username']}:{cfg['webdav']['password']}".encode("utf-8")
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
            dt = datetime.fromisoformat(last_at.replace("Z", "+00:00"))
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
