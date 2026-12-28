"""Pure-stdlib RFC 6238 TOTP 2FA with replay protection and single-use recovery codes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.builder import write_secure_file

TOTP_FILENAME = "totp.json"
RECOVERY_CODE_COUNT = 8
_RECOVERY_PBKDF2_ITERS = 100_000
_TOTP_LOCK = threading.Lock()


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Return a Base32-encoded secret (no padding) suitable for authenticator apps."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def _decode_base32_secret(secret: str) -> bytes:
    cleaned = "".join(str(secret or "").upper().split()).rstrip("=")
    if not cleaned:
        raise ValueError("Empty TOTP secret")
    padded = cleaned + "=" * (-len(cleaned) % 8)
    return base64.b32decode(padded, casefold=True)


def totp_code(
    secret: str,
    *,
    for_time: float | None = None,
    step: int = 30,
    digits: int = 6,
) -> str:
    """Compute an RFC 6238 TOTP code for the given Unix timestamp."""
    key = _decode_base32_secret(secret)
    ts = int(for_time if for_time is not None else time.time())
    counter = ts // int(step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)


def verify_totp_code(
    secret: str,
    code: str,
    *,
    for_time: float | None = None,
    step: int = 30,
    digits: int = 6,
    window: int = 1,
    last_used_step: int = -1,
) -> tuple[bool, int]:
    """Verify a TOTP code within +/- `window` steps, preventing replay of <= last_used_step."""
    candidate = "".join(ch for ch in str(code or "") if not ch.isspace())
    if not candidate.isdigit() or len(candidate) != digits:
        return False, last_used_step
    ts = int(for_time if for_time is not None else time.time())
    cur_step = ts // int(step)
    for delta in range(-window, window + 1):
        chk_step = cur_step + delta
        if chk_step < 0 or chk_step <= last_used_step:
            continue
        expected = totp_code(secret, for_time=chk_step * step, step=step, digits=digits)
        if hmac.compare_digest(candidate, expected):
            return True, chk_step
    return False, last_used_step


def build_otpauth_uri(
    secret: str,
    *,
    account: str = "admin",
    issuer: str = "relay-box",
) -> str:
    label = quote(f"{issuer}:{account}", safe=":")
    return f"otpauth://totp/{label}?secret={quote(secret)}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def _hash_recovery_code(code: str, salt_hex: str) -> str:
    norm = code.strip().upper().replace("-", "")
    return hashlib.pbkdf2_hmac(
        "sha256",
        norm.encode("utf-8"),
        bytes.fromhex(salt_hex),
        _RECOVERY_PBKDF2_ITERS,
    ).hex()


def _generate_recovery_codes() -> tuple[list[str], list[dict[str, str]]]:
    plain: list[str] = []
    hashed: list[dict[str, str]] = []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = secrets.token_hex(4).upper()
        formatted = f"{raw[:4]}-{raw[4:]}"
        salt_hex = secrets.token_hex(16)
        plain.append(formatted)
        hashed.append({"salt": salt_hex, "hash": _hash_recovery_code(formatted, salt_hex)})
    return plain, hashed


def _load_totp_raw(data_dir: Path) -> dict[str, Any]:
    path = data_dir / TOTP_FILENAME
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def get_totp_status(data_dir: Path) -> dict[str, Any]:
    raw = _load_totp_raw(data_dir)
    enabled = bool(raw.get("enabled") and raw.get("secret"))
    raw_recovery = raw.get("recovery_hashes")
    recovery: list[Any] = raw_recovery if isinstance(raw_recovery, list) else []
    return {
        "enabled": enabled,
        "pending_setup": bool(raw.get("pending_secret")),
        "recovery_codes_remaining": len(recovery) if enabled else 0,
    }


def start_totp_setup(data_dir: Path, *, account: str = "admin") -> dict[str, str]:
    with _TOTP_LOCK:
        raw = _load_totp_raw(data_dir)
        secret = generate_totp_secret()
        raw["pending_secret"] = secret
        write_secure_file(data_dir / TOTP_FILENAME, json.dumps(raw, indent=2) + "\n")
    return {
        "secret": secret,
        "otpauth_uri": build_otpauth_uri(secret, account=account),
    }


def enable_totp(data_dir: Path, code: str, *, for_time: float | None = None) -> list[str]:
    with _TOTP_LOCK:
        raw = _load_totp_raw(data_dir)
        pending = str(raw.get("pending_secret") or "").strip()
        if not pending:
            raise ValueError("Start 2FA setup first before enabling")
        ok, used_step = verify_totp_code(pending, code, for_time=for_time)
        if not ok:
            raise ValueError("Invalid verification code")
        plain_codes, hashed_codes = _generate_recovery_codes()
        payload = {
            "enabled": True,
            "secret": pending,
            "last_used_step": used_step,
            "recovery_hashes": hashed_codes,
        }
        write_secure_file(data_dir / TOTP_FILENAME, json.dumps(payload, indent=2) + "\n")
    return plain_codes


def verify_totp_or_recovery(
    data_dir: Path,
    code: str,
    *,
    for_time: float | None = None,
) -> bool:
    with _TOTP_LOCK:
        raw = _load_totp_raw(data_dir)
        if not raw.get("enabled") or not raw.get("secret"):
            return True
        secret = str(raw["secret"])
        last_step = int(raw.get("last_used_step", -1))
        ok, new_step = verify_totp_code(secret, code, for_time=for_time, last_used_step=last_step)
        if ok:
            raw["last_used_step"] = new_step
            write_secure_file(data_dir / TOTP_FILENAME, json.dumps(raw, indent=2) + "\n")
            return True

        # Check single-use recovery codes
        norm_input = str(code or "").strip().upper().replace("-", "")
        if len(norm_input) == 8:
            hashes = raw.get("recovery_hashes")
            if isinstance(hashes, list):
                for idx, item in enumerate(hashes):
                    if not isinstance(item, dict):
                        continue
                    salt_hex = str(item.get("salt") or "")
                    exp_hash = str(item.get("hash") or "")
                    if not salt_hex or not exp_hash:
                        continue
                    try:
                        cand_hash = _hash_recovery_code(norm_input, salt_hex)
                    except ValueError:
                        continue
                    if hmac.compare_digest(cand_hash, exp_hash):
                        hashes.pop(idx)
                        raw["recovery_hashes"] = hashes
                        write_secure_file(data_dir / TOTP_FILENAME, json.dumps(raw, indent=2) + "\n")
                        return True
        return False


def disable_totp(data_dir: Path) -> None:
    with _TOTP_LOCK:
        (data_dir / TOTP_FILENAME).unlink(missing_ok=True)


def reset_totp(data_dir: Path) -> bool:
    """Emergency CLI helper to remove totp.json; returns True if a file existed."""
    with _TOTP_LOCK:
        path = data_dir / TOTP_FILENAME
        if path.exists():
            path.unlink(missing_ok=True)
            return True
        return False
