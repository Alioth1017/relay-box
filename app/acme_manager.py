"""Built-in acme.sh AliDNS certificate issuance, validation, and auto-renewal manager."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.builder import write_secure_file
from app.dns_providers import (
    ALL_DNS_ENV_KEYS,
    DEFAULT_DNS_PROVIDER,
    DNS_PROVIDERS,
    collect_dns_secret_values,
    load_dns_credentials,
)
from app.platform_compat import (
    IS_WINDOWS,
    acquire_file_lock,
    open_nofollow_flags,
    reject_reparse_point,
    release_file_lock,
    secure_chmod_fd,
    secure_chmod_path,
    subprocess_kwargs,
)
from app.settings import (
    EMAIL_RE,
    HOSTNAME_LABEL_RE,
    REPO_ROOT,
    get_data_dir,
    load_settings,
    redact_sensitive_text,
)

SUPPORTED_CAS = ("letsencrypt", "zerossl")
DEFAULT_CA = "letsencrypt"
DEFAULT_RENEW_BEFORE_DAYS = 30
MIN_RENEW_BEFORE_DAYS = 7
MAX_RENEW_BEFORE_DAYS = 60
AUTO_RENEW_CHECK_INTERVAL_SECONDS = 12 * 3600
AUTO_RENEW_ERROR_COOLDOWN_SECONDS = 6 * 3600
ACME_SUBPROCESS_TIMEOUT_SECONDS = 180
MAX_JOB_LOG_LINES = 80
TLS_STATE_FILENAME = "tls_state.json"

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_ENV_CRED_RE = re.compile(
    r"((?:" + "|".join(re.escape(k) for k in ALL_DNS_ENV_KEYS) + r")\s*=\s*)[^\s\"']+",
    re.IGNORECASE,
)
_RESERVED_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "localhost", "invalid", "test")

_launch_lock = threading.Lock()
_state_lock = threading.Lock()
_active_data_dirs: set[str] = set()
_cert_info_lock = threading.Lock()
_cert_info_cache: dict[
    tuple[str, tuple[int, int, int] | None, tuple[int, int, int] | None],
    dict[str, Any],
] = {}


class AcmeJobBusyError(RuntimeError):
    """Raised when a certificate issuance or renewal job is already running."""


def _iso_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_iso(value: str) -> datetime | None:
    if not value:
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def find_acme_sh() -> Path | None:
    """Locate bundled or installed acme.sh script path."""
    candidates: list[Path] = []
    env_home = os.environ.get("ACME_SH_HOME", "").strip()
    if env_home:
        p = Path(env_home).expanduser()
        candidates.append(p if p.name == "acme.sh" and p.is_file() else p / "acme.sh")
    candidates.append(Path("/opt/acme.sh/acme.sh"))
    candidates.append(REPO_ROOT / "bin" / "acme.sh" / "acme.sh")
    candidates.append(Path.home() / ".acme.sh" / "acme.sh")
    which_hit = shutil.which("acme.sh")
    if which_hit:
        candidates.append(Path(which_hit))

    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


def parse_alidns_env(data_dir: Path) -> tuple[str, str, bool]:
    """Parse Ali_Key and Ali_Secret from data/alidns.env."""
    env_path = data_dir / "alidns.env"
    values: dict[str, str] = {}
    if env_path.is_file():
        try:
            for raw in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                values[k.strip()] = v.strip().strip('"').strip("'")
        except OSError:
            pass
    ali_key = values.get("Ali_Key", "")
    ali_secret = values.get("Ali_Secret", "")
    configured = bool(
        ali_key
        and ali_secret
        and not ali_key.startswith("PASTE_YOUR_")
        and not ali_secret.startswith("PASTE_YOUR_")
    )
    return ali_key, ali_secret, configured


def validate_issuable_domain(domain: str) -> tuple[bool, str]:
    """Validate whether a domain is eligible for ACME DNS-01 issuance."""
    val = str(domain or "").strip().lower().rstrip(".")
    if not val:
        return False, "empty"
    try:
        ipaddress.ip_address(val)
        return False, "ip_address"
    except ValueError:
        pass
    if val in {"localhost", "example.com", "relay.example.com"} or val.endswith(".example.com"):
        return False, "placeholder"
    if "." not in val or len(val) > 253:
        return False, "invalid"
    labels = val.split(".")
    if not all(HOSTNAME_LABEL_RE.match(part) for part in labels):
        return False, "invalid"
    return True, ""


def compute_wildcard_domain(domain: str) -> str:
    """Compute wildcard SAN corresponding to the given domain."""
    val = str(domain or "").strip().lower().rstrip(".")
    if not val:
        return ""
    if val.count(".") >= 2:
        return f"*.{val.split('.', 1)[1]}"
    return f"*.{val}"


def is_placeholder_acme_email(email: str) -> bool:
    """Return True if email is empty, malformed, or uses a reserved/placeholder domain rejected by CAs."""
    val = str(email or "").strip().lower()
    if not val or len(val) > 254 or not EMAIL_RE.match(val):
        return True
    _, _, host = val.rpartition("@")
    host = host.rstrip(".")
    if not host:
        return True
    return any(host == reserved or host.endswith(f".{reserved}") for reserved in _RESERVED_EMAIL_DOMAINS)


def resolve_effective_acme_email(email: str, domain: str) -> tuple[str, bool]:
    """Return (effective_email, used_fallback) substituting admin@<domain> for placeholder emails."""
    clean_email = str(email or "").strip()
    clean_domain = str(domain or "").strip().lower().rstrip(".")
    if is_placeholder_acme_email(clean_email) and clean_domain:
        return f"admin@{clean_domain}", True
    return clean_email, False


def has_tls_certs(data_dir: Path) -> bool:
    cert = data_dir / "certs" / "fullchain.pem"
    key = data_dir / "certs" / "privkey.pem"
    try:
        return cert.is_file() and key.is_file() and cert.stat().st_size > 0 and key.stat().st_size > 0
    except OSError:
        return False


def _cert_file_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    if st.st_size == 0:
        return None
    return (int(st.st_mtime_ns), int(st.st_size), int(st.st_ino))


def _compute_days_left(not_after_dt: datetime | None) -> int | None:
    if not_after_dt is None:
        return None
    delta = (not_after_dt - datetime.now(UTC)).total_seconds() / 86400.0
    return max(0, round(delta)) if delta >= 0 else int(delta)


def parse_cert_info(data_dir: Path) -> dict[str, Any]:
    """Inspect installed TLS certificate metadata via openssl (cached by file mtime_ns + size)."""
    cert_path = data_dir / "certs" / "fullchain.pem"
    key_path = data_dir / "certs" / "privkey.pem"
    empty: dict[str, Any] = {
        "installed": False,
        "subject": "",
        "issuer": "",
        "not_before": "",
        "not_after": "",
        "days_left": None,
    }
    cert_sig = _cert_file_sig(cert_path)
    key_sig = _cert_file_sig(key_path)
    if cert_sig is None or key_sig is None:
        return empty

    cache_key = (str(cert_path.resolve()), cert_sig, key_sig)
    with _cert_info_lock:
        cached = _cert_info_cache.get(cache_key)
    if cached is not None:
        out = {
            "installed": True,
            "subject": cached["subject"],
            "issuer": cached["issuer"],
            "not_before": cached["not_before"],
            "not_after": cached["not_after"],
            "days_left": _compute_days_left(cached["not_after_dt"]),
        }
        if cached.get("error"):
            out["error"] = cached["error"]
        return out

    try:
        proc = subprocess.run(
            [
                "openssl",
                "x509",
                "-in",
                str(cert_path),
                "-noout",
                "-subject",
                "-issuer",
                "-startdate",
                "-enddate",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            **subprocess_kwargs(),
        )
    except FileNotFoundError:
        return {
            **empty,
            "error": "openssl binary not found",
        }
    except subprocess.TimeoutExpired:
        return {
            **empty,
            "installed": True,
            "error": "Certificate inspection timed out",
        }
    if proc.returncode != 0:
        err_text = proc.stderr.strip() or "Failed to read certificate"
        return {
            **empty,
            "installed": True,
            "error": err_text,
        }

    cached_entry: dict[str, Any] = {
        "subject": "",
        "issuer": "",
        "not_before": "",
        "not_after": "",
        "not_after_dt": None,
        "error": "",
    }
    for line in proc.stdout.splitlines():
        if line.startswith("subject="):
            cached_entry["subject"] = line.split("=", 1)[1].strip()
        elif line.startswith("issuer="):
            cached_entry["issuer"] = line.split("=", 1)[1].strip()
        elif line.startswith("notBefore="):
            cached_entry["not_before"] = line.split("=", 1)[1].strip()
        elif line.startswith("notAfter="):
            val = line.split("=", 1)[1].strip()
            cached_entry["not_after"] = val
            try:
                cached_entry["not_after_dt"] = datetime.strptime(
                    val, "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=UTC)
            except ValueError:
                cached_entry["not_after_dt"] = None

    with _cert_info_lock:
        if len(_cert_info_cache) >= 16:
            _cert_info_cache.clear()
        _cert_info_cache[cache_key] = cached_entry

    return {
        "installed": True,
        "subject": cached_entry["subject"],
        "issuer": cached_entry["issuer"],
        "not_before": cached_entry["not_before"],
        "not_after": cached_entry["not_after"],
        "days_left": _compute_days_left(cached_entry["not_after_dt"]),
    }


def redact_acme_line(
    line: str,
    ali_key: str = "",
    ali_secret: str = "",
    *,
    extra_secrets: list[str] | tuple[str, ...] | None = None,
) -> str:
    """Strip ANSI codes and redact DNS credentials and sensitive tokens from a log line."""
    clean = _ANSI_RE.sub("", line).rstrip("\r\n")
    if ali_key:
        clean = clean.replace(ali_key, "<redacted>")
    if ali_secret:
        clean = clean.replace(ali_secret, "<redacted>")
    if extra_secrets:
        for secret_val in extra_secrets:
            s = str(secret_val or "").strip()
            if len(s) >= 6:
                clean = clean.replace(s, "<redacted>")
    clean = _ENV_CRED_RE.sub(r"\1<redacted>", clean)
    return redact_sensitive_text(clean)


def _default_job() -> dict[str, Any]:
    return {
        "state": "idle",
        "action": "",
        "domain": "",
        "provider": DEFAULT_DNS_PROVIDER,
        "ca": DEFAULT_CA,
        "wildcard": False,
        "started_at": "",
        "finished_at": "",
        "error": "",
        "logs": [],
    }


def _default_tls_state() -> dict[str, Any]:
    return {
        "auto_renew": True,
        "renew_before_days": DEFAULT_RENEW_BEFORE_DAYS,
        "ca": DEFAULT_CA,
        "wildcard": False,
        "sub_https": False,
        "admin_https": False,
        "acme_email": "",
        "last_auto_check_at": "",
        "last_auto_renew_error_at": "",
        "last_job": _default_job(),
    }


def _lock_path(data_dir: Path) -> Path:
    return data_dir / "acme" / ".acme.lock"


def _open_lock_nofollow(lock_file: Path):
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    reject_reparse_point(lock_file)
    flags = open_nofollow_flags(os.O_CREAT | os.O_RDWR)
    fd = os.open(lock_file, flags, 0o600)
    try:
        secure_chmod_fd(fd, 0o600)
        return os.fdopen(fd, "a+", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise


def _is_lock_held(data_dir: Path) -> bool:
    key = str(data_dir.resolve())
    with _launch_lock:
        if key in _active_data_dirs:
            return True
    lock_file = _lock_path(data_dir)
    if not lock_file.exists():
        return False
    try:
        with _open_lock_nofollow(lock_file) as fh:
            try:
                acquire_file_lock(fh, nonblocking=True)
            except BlockingIOError:
                return True
            else:
                release_file_lock(fh)
                return False
    except OSError:
        return False


def load_tls_state(data_dir: Path) -> dict[str, Any]:
    """Load persisted TLS issuance and auto-renewal state with stale-job recovery."""
    path = data_dir / TLS_STATE_FILENAME
    state = _default_tls_state()
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                if isinstance(raw.get("auto_renew"), bool):
                    state["auto_renew"] = raw["auto_renew"]
                rbd = raw.get("renew_before_days")
                if isinstance(rbd, int) and MIN_RENEW_BEFORE_DAYS <= rbd <= MAX_RENEW_BEFORE_DAYS:
                    state["renew_before_days"] = rbd
                ca_val = str(raw.get("ca") or "").strip().lower()
                if ca_val in SUPPORTED_CAS:
                    state["ca"] = ca_val
                if isinstance(raw.get("wildcard"), bool):
                    state["wildcard"] = raw["wildcard"]
                if isinstance(raw.get("sub_https"), bool):
                    state["sub_https"] = raw["sub_https"]
                if isinstance(raw.get("admin_https"), bool):
                    state["admin_https"] = raw["admin_https"]
                raw_email = str(raw.get("acme_email") or "").strip()
                state["acme_email"] = (
                    raw_email
                    if raw_email and EMAIL_RE.match(raw_email) and not is_placeholder_acme_email(raw_email)
                    else ""
                )
                state["last_auto_check_at"] = str(raw.get("last_auto_check_at") or "")
                state["last_auto_renew_error_at"] = str(raw.get("last_auto_renew_error_at") or "")
                raw_job = raw.get("last_job")
                if isinstance(raw_job, dict):
                    job = _default_job()
                    for field in ("state", "action", "domain", "provider", "ca", "started_at", "finished_at", "error"):
                        if field in raw_job and isinstance(raw_job[field], str):
                            job[field] = raw_job[field]
                    if isinstance(raw_job.get("wildcard"), bool):
                        job["wildcard"] = raw_job["wildcard"]
                    if isinstance(raw_job.get("logs"), list):
                        job["logs"] = [str(ln) for ln in raw_job["logs"][-MAX_JOB_LOG_LINES:]]
                    state["last_job"] = job
        except (OSError, json.JSONDecodeError):
            pass

    if state["last_job"]["state"] == "running" and not _is_lock_held(data_dir):
        state["last_job"]["state"] = "failed"
        state["last_job"]["finished_at"] = _iso_now()
        state["last_job"]["error"] = "Previous certificate task was interrupted"
        try:
            save_tls_state(data_dir, state)
        except OSError:
            pass

    return state


def save_tls_state(data_dir: Path, state_obj: dict[str, Any]) -> None:
    path = data_dir / TLS_STATE_FILENAME
    with _state_lock:
        write_secure_file(path, json.dumps(state_obj, indent=2, ensure_ascii=False) + "\n")


def _normalize_ca(ca: str | None) -> str:
    val = str(ca or "").strip().lower()
    if not val:
        return DEFAULT_CA
    if val not in SUPPORTED_CAS:
        raise ValueError(f"Unsupported CA: {ca!r} (expected one of {', '.join(SUPPORTED_CAS)})")
    return val


def is_sub_https_active(data_dir: Path) -> bool:
    """Return True iff subscription HTTPS is opted in and TLS cert/key files exist."""
    if not has_tls_certs(data_dir):
        return False
    return bool(load_tls_state(data_dir).get("sub_https", False))


def is_admin_https_active(data_dir: Path) -> bool:
    """Return True iff admin HTTPS is opted in and TLS cert/key files exist."""
    if not has_tls_certs(data_dir):
        return False
    return bool(load_tls_state(data_dir).get("admin_https", False))


def _assert_valid_cert_pair(data_dir: Path, label: str) -> None:
    if not has_tls_certs(data_dir):
        raise ValueError(f"Cannot enable {label} before a valid TLS certificate is installed")
    cert_path = data_dir / "certs" / "fullchain.pem"
    key_path = data_dir / "certs" / "privkey.pem"
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    except Exception as exc:
        raise ValueError(
            f"Cannot enable {label}: installed certificate/key is invalid ({exc})"
        ) from exc


def update_auto_renew_config(
    data_dir: Path,
    *,
    auto_renew: bool | None = None,
    renew_before_days: int | None = None,
    ca: str | None = None,
    wildcard: bool | None = None,
    sub_https: bool | None = None,
    admin_https: bool | None = None,
    acme_email: str | None = None,
) -> dict[str, Any]:
    """Update and persist TLS auto-renewal, Subscription HTTPS, Admin HTTPS, and ACME email preferences."""
    st = load_tls_state(data_dir)
    if auto_renew is not None:
        if not isinstance(auto_renew, bool):
            raise ValueError("auto_renew must be a boolean")
        st["auto_renew"] = auto_renew
    if renew_before_days is not None:
        if isinstance(renew_before_days, bool) or not isinstance(renew_before_days, int):
            raise ValueError("renew_before_days must be an integer")
        if not (MIN_RENEW_BEFORE_DAYS <= renew_before_days <= MAX_RENEW_BEFORE_DAYS):
            raise ValueError(
                f"renew_before_days must be between {MIN_RENEW_BEFORE_DAYS} and {MAX_RENEW_BEFORE_DAYS}"
            )
        st["renew_before_days"] = renew_before_days
    if ca is not None:
        st["ca"] = _normalize_ca(ca)
    if wildcard is not None:
        if not isinstance(wildcard, bool):
            raise ValueError("wildcard must be a boolean")
        st["wildcard"] = wildcard
    if sub_https is not None:
        if not isinstance(sub_https, bool):
            raise ValueError("sub_https must be a boolean")
        if sub_https:
            _assert_valid_cert_pair(data_dir, "Subscription HTTPS")
        st["sub_https"] = sub_https
    if admin_https is not None:
        if not isinstance(admin_https, bool):
            raise ValueError("admin_https must be a boolean")
        if admin_https:
            _assert_valid_cert_pair(data_dir, "Admin HTTPS")
        st["admin_https"] = admin_https
    if acme_email is not None:
        clean_email = str(acme_email).strip()
        if clean_email and not is_placeholder_acme_email(clean_email):
            st["acme_email"] = clean_email
    save_tls_state(data_dir, st)
    return st


def _load_domain_and_email(data_dir: Path) -> tuple[str, str]:
    settings_path = data_dir / "settings.json"
    if not settings_path.is_file():
        raise ValueError("settings.json not found; please configure domain first")
    s = load_settings(settings_path)
    domain = str(s.get("domain") or "").strip()
    email = str(s.get("acme_email") or "").strip()
    tls_st = load_tls_state(data_dir)
    mirrored_email = str(tls_st.get("acme_email") or "").strip()
    if is_placeholder_acme_email(email) and mirrored_email and not is_placeholder_acme_email(mirrored_email):
        email = mirrored_email
    elif email and not is_placeholder_acme_email(email) and email != mirrored_email:
        try:
            tls_st["acme_email"] = email
            save_tls_state(data_dir, tls_st)
        except OSError:
            pass
    if not email and domain:
        email = f"admin@{domain}"
    return domain, email


def _install_cert_atomically(src_fullchain: Path, src_privkey: Path, certs_dir: Path) -> None:
    if not src_fullchain.is_file() or not src_privkey.is_file():
        raise RuntimeError("acme.sh finished without producing certificate/key files")
    fullchain_pem = src_fullchain.read_text(encoding="utf-8")
    privkey_pem = src_privkey.read_text(encoding="utf-8")
    if "BEGIN CERTIFICATE" not in fullchain_pem or "PRIVATE KEY" not in privkey_pem:
        raise RuntimeError("Issued PEM files are invalid or incomplete")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(src_fullchain), keyfile=str(src_privkey))

    certs_dir.mkdir(parents=True, exist_ok=True)
    secure_chmod_path(certs_dir, 0o700, is_dir=True)
    dest_key = certs_dir / "privkey.pem"
    dest_cert = certs_dir / "fullchain.pem"
    write_secure_file(dest_key, privkey_pem.rstrip() + "\n")
    write_secure_file(dest_cert, fullchain_pem.rstrip() + "\n")
    secure_chmod_path(dest_key, 0o600)
    secure_chmod_path(dest_cert, 0o644)


def _run_step(
    cmd: list[str],
    *,
    env: dict[str, str],
    deadline: float,
    on_line: Callable[[str], None],
) -> int:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Certificate issuance timed out")

    proc = subprocess.Popen(
        cmd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        **subprocess_kwargs(),
    )

    timed_out = False

    def _kill_on_timeout() -> None:
        nonlocal timed_out
        timed_out = True
        try:
            proc.kill()
        except OSError:
            pass

    timer = threading.Timer(remaining, _kill_on_timeout)
    timer.daemon = True
    timer.start()
    try:
        assert proc.stdout is not None
        for raw in proc.stdout:
            on_line(raw)
        return proc.wait()
    finally:
        timer.cancel()
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        if timed_out:
            raise TimeoutError("Certificate issuance timed out")


def _rfc3986_quote(value: str) -> str:
    return quote(str(value), safe="-_.~")


def _probe_alidns_zone(domain: str, ali_key: str, ali_secret: str) -> str:
    """Probe Alibaba Cloud DNS API to surface exact auth/RAM/zone errors (empty string if OK)."""
    clean_domain = str(domain or "").strip().lower().rstrip(".")
    parts = [p for p in clean_domain.split(".") if p]
    if len(parts) < 2:
        return ""

    candidates = [".".join(parts[i:]) for i in range(len(parts) - 1)]
    saw_not_found = False

    for zone in candidates:
        params = {
            "AccessKeyId": ali_key,
            "Action": "DescribeDomainRecords",
            "DomainName": zone,
            "Format": "json",
            "SignatureMethod": "HMAC-SHA1",
            "SignatureNonce": uuid.uuid4().hex,
            "SignatureVersion": "1.0",
            "Timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "Version": "2015-01-09",
        }
        canonical_query = "&".join(
            f"{_rfc3986_quote(k)}={_rfc3986_quote(params[k])}" for k in sorted(params)
        )
        string_to_sign = f"GET&%2F&{_rfc3986_quote(canonical_query)}"
        digest = hmac.new(
            f"{ali_secret}&".encode(),
            string_to_sign.encode("utf-8"),
            hashlib.sha1,
        ).digest()
        sig = _rfc3986_quote(base64.b64encode(digest).decode("ascii"))
        url = f"https://alidns.aliyuncs.com/?Signature={sig}&{canonical_query}"

        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        body = ""
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                body = resp.read(65536).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(65536).decode("utf-8", errors="replace")
            except OSError:
                return redact_acme_line(f"AliDNS API HTTP {exc.code}", ali_key=ali_key, ali_secret=ali_secret)
        except Exception as exc:
            return redact_acme_line(f"AliDNS API unreachable: {exc}", ali_key=ali_key, ali_secret=ali_secret)

        if "PageNumber" in body:
            return ""
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        code = str(data.get("Code") or "").strip()
        msg = str(data.get("Message") or "").strip()
        if code == "InvalidDomainName.NoExist":
            saw_not_found = True
            continue
        if code or msg:
            detail = f"AliDNS API: {code} - {msg}" if (code and msg) else f"AliDNS API: {code or msg}"
            return redact_acme_line(detail, ali_key=ali_key, ali_secret=ali_secret)

    if saw_not_found:
        return "AliDNS API: InvalidDomainName.NoExist - Domain not found under this Alibaba Cloud account"
    return ""


def _pick_acme_error_line(lines: deque[str]) -> str:
    """Return the most informative trailing acme.sh line, skipping boilerplate debug hints."""
    for raw in reversed(lines):
        if "Please add '--debug'" in raw or "See: https://github.com/acmesh-official/" in raw:
            continue
        return raw
    return lines[-1] if lines else ""


def _build_acme_cmd(acme_sh: Path, acme_home_dir: Path, args: list[str]) -> list[str]:
    if IS_WINDOWS:
        raise ValueError("Automatic acme.sh certificate issuance is not supported on Windows")
    prefix = [str(acme_sh)] if os.access(acme_sh, os.X_OK) else ["/bin/sh", str(acme_sh)]
    return [
        *prefix,
        "--home",
        str(acme_sh.parent),
        "--config-home",
        str(acme_home_dir),
        "--cert-home",
        str(acme_home_dir),
        *args,
    ]


def _prepare_job_params(
    data_dir: Path,
    *,
    ca: str | None,
    wildcard: bool | None,
) -> tuple[Path, str, str, dict[str, str], str, str, str, bool]:
    if IS_WINDOWS:
        raise ValueError("Automatic acme.sh certificate issuance is not supported on Windows")
    acme_sh = find_acme_sh()
    if acme_sh is None:
        raise ValueError("acme.sh is not installed; unable to issue certificates automatically")

    dns_cfg = load_dns_credentials(data_dir)
    if not dns_cfg["configured"]:
        spec = DNS_PROVIDERS[dns_cfg["provider"]]
        raise ValueError(f"DNS credentials for {spec.name_en} are not configured")

    domain, email = _load_domain_and_email(data_dir)
    issuable, reason = validate_issuable_domain(domain)
    if not issuable:
        raise ValueError(f"Domain is not eligible for ACME DNS-01 issuance ({reason}): {domain!r}")

    st = load_tls_state(data_dir)
    resolved_ca = _normalize_ca(ca if ca is not None else st["ca"])
    resolved_wildcard = bool(wildcard) if wildcard is not None else bool(st["wildcard"])
    return (
        acme_sh,
        str(dns_cfg["provider"]),
        str(dns_cfg["acme_plugin"]),
        dict(dns_cfg["credentials"]),
        domain,
        email,
        resolved_ca,
        resolved_wildcard,
    )


def run_acme_certificate_job(
    data_dir: Path,
    *,
    ca: str | None = None,
    wildcard: bool | None = None,
    force: bool = False,
    action: str = "issue",
    log_callback: Callable[[str], None] | None = None,
    _already_registered_active: bool = False,
) -> dict[str, Any]:
    """Execute DNS-01 ACME issuance/renewal synchronously with cross-process lock."""
    data_key = str(data_dir.resolve())
    acme_dir = data_dir / "acme"
    acme_dir.mkdir(parents=True, exist_ok=True)
    try:
        secure_chmod_path(acme_dir, 0o700, is_dir=True)
    except OSError:
        pass

    lock_file = _lock_path(data_dir)
    fh = _open_lock_nofollow(lock_file)
    acquired = False
    st_ref: dict[str, Any] | None = None
    job_ref: dict[str, Any] | None = None
    log_buf: deque[str] = deque(maxlen=MAX_JOB_LOG_LINES)
    all_secrets: list[str] = []
    try:
        try:
            acquire_file_lock(fh, nonblocking=True)
            acquired = True
        except BlockingIOError as exc:
            raise AcmeJobBusyError("A certificate task is already running") from exc

        if not _already_registered_active:
            with _launch_lock:
                _active_data_dirs.add(data_key)

        (
            acme_sh,
            provider_id,
            acme_plugin,
            provider_creds,
            domain,
            email,
            resolved_ca,
            resolved_wildcard,
        ) = _prepare_job_params(data_dir, ca=ca, wildcard=wildcard)
        all_secrets = [v for v in provider_creds.values() if isinstance(v, str) and len(v.strip()) >= 6]
        ali_key = provider_creds.get("Ali_Key", "")
        ali_secret = provider_creds.get("Ali_Secret", "")

        st = load_tls_state(data_dir)
        st["ca"] = resolved_ca
        st["wildcard"] = resolved_wildcard
        job: dict[str, Any] = {
            "state": "running",
            "action": action,
            "domain": domain,
            "provider": provider_id,
            "ca": resolved_ca,
            "wildcard": resolved_wildcard,
            "started_at": _iso_now(),
            "finished_at": "",
            "error": "",
            "logs": [],
        }
        st["last_job"] = job
        st_ref = st
        job_ref = job
        save_tls_state(data_dir, st)

        last_flush = [time.monotonic()]

        def _flush_logs() -> None:
            job["logs"] = list(log_buf)
            st["last_job"] = job
            save_tls_state(data_dir, st)
            last_flush[0] = time.monotonic()

        def _emit(line: str, *, force_flush: bool = False) -> None:
            safe = redact_acme_line(
                line, ali_key=ali_key, ali_secret=ali_secret, extra_secrets=all_secrets
            )
            if not safe:
                return
            log_buf.append(safe)
            job["logs"] = list(log_buf)
            if log_callback is not None:
                try:
                    log_callback(f"[acme] {safe}")
                except Exception:
                    pass
            if force_flush or (time.monotonic() - last_flush[0]) >= 1.5:
                _flush_logs()

        # Credentials passed ONLY via subprocess env (never argv).
        env = dict(os.environ)
        for env_key, env_val in provider_creds.items():
            env[env_key] = env_val
        env["LE_WORKING_DIR"] = str(acme_sh.parent)
        env["LE_CONFIG_HOME"] = str(acme_dir)
        env["AUTO_UPGRADE"] = "0"

        domain_args = ["-d", domain]
        if resolved_wildcard:
            wc = compute_wildcard_domain(domain)
            if wc and wc != domain:
                domain_args.extend(["-d", wc])

        deadline = time.monotonic() + ACME_SUBPROCESS_TIMEOUT_SECONDS
        _emit(
            f"Starting {action} for {domain}"
            + (f" ({', '.join(domain_args)})" if resolved_wildcard else "")
            + f" using provider={provider_id} ({acme_plugin}) CA={resolved_ca}",
            force_flush=True,
        )

        # Step 1: Register account (best-effort; ZeroSSL uses email for free EAB registration).
        effective_email, email_fallback = resolve_effective_acme_email(email, domain)
        if email_fallback:
            _emit(
                f"Placeholder acme_email detected; using {effective_email} for ACME account registration",
                force_flush=True,
            )
        reg_cmd = _build_acme_cmd(
            acme_sh,
            acme_dir,
            ["--register-account", "-m", effective_email, "--server", resolved_ca],
        )
        reg_rc = _run_step(reg_cmd, env=env, deadline=deadline, on_line=_emit)
        _flush_logs()
        if reg_rc != 0:
            _emit(f"Account registration exited with code {reg_rc} (continuing)", force_flush=True)

        # Step 2: Issue certificate via whitelisted DNS-01 plugin.
        issue_args = [
            "--issue",
            "--dns",
            acme_plugin,
            *domain_args,
            "--server",
            resolved_ca,
            "--keylength",
            "2048",
        ]
        if force:
            issue_args.append("--force")
        issue_cmd = _build_acme_cmd(acme_sh, acme_dir, issue_args)
        issue_rc = _run_step(issue_cmd, env=env, deadline=deadline, on_line=_emit)
        _flush_logs()
        # acme.sh exit code 2 means cert already valid and not due for renewal (skip).
        if issue_rc != 0 and not (issue_rc == 2 and not force):
            if provider_id == "alidns":
                diag = _probe_alidns_zone(domain, ali_key, ali_secret)
                if diag:
                    _emit(diag, force_flush=True)
                    raise RuntimeError(f"acme.sh --issue failed (exit {issue_rc}): {diag}")
            tail = _pick_acme_error_line(log_buf)
            if tail:
                raise RuntimeError(f"acme.sh --issue failed (exit {issue_rc}): {tail}")
            raise RuntimeError(f"acme.sh --issue failed (exit {issue_rc})")

        # Step 3: Install to temp files, validate keypair, then atomically replace data/certs/.
        with tempfile.TemporaryDirectory(prefix="relay-acme-") as tmp:
            tmp_fullchain = Path(tmp) / "fullchain.pem"
            tmp_privkey = Path(tmp) / "privkey.pem"
            install_cmd = _build_acme_cmd(
                acme_sh,
                acme_dir,
                [
                    "--install-cert",
                    "-d",
                    domain,
                    "--fullchain-file",
                    str(tmp_fullchain),
                    "--key-file",
                    str(tmp_privkey),
                ],
            )
            install_rc = _run_step(install_cmd, env=env, deadline=deadline, on_line=_emit)
            _flush_logs()
            if install_rc != 0:
                raise RuntimeError(f"acme.sh --install-cert failed (exit {install_rc})")

            _install_cert_atomically(tmp_fullchain, tmp_privkey, data_dir / "certs")

        job["state"] = "succeeded"
        job["finished_at"] = _iso_now()
        job["error"] = ""
        st["last_auto_renew_error_at"] = ""
        _emit("Certificate validated and installed; sub_server will hot-reload within ~5s", force_flush=True)
        return dict(job)
    except AcmeJobBusyError:
        raise
    except Exception as exc:
        secrets_list = all_secrets or collect_dns_secret_values(data_dir)
        err_msg = redact_acme_line(str(exc), extra_secrets=secrets_list)
        try:
            st = st_ref if st_ref is not None else load_tls_state(data_dir)
            job = job_ref if job_ref is not None else dict(st.get("last_job") or _default_job())
            job["state"] = "failed"
            job["action"] = action
            job["finished_at"] = _iso_now()
            job["error"] = err_msg
            if log_callback is not None:
                try:
                    log_callback(f"[acme] ERROR: {err_msg}")
                except Exception:
                    pass
            logs = list(log_buf) if job_ref is not None else list(job.get("logs") or [])
            logs.append(f"ERROR: {err_msg}")
            job["logs"] = logs[-MAX_JOB_LOG_LINES:]
            st["last_job"] = job
            if action == "renew":
                st["last_auto_renew_error_at"] = _iso_now()
            save_tls_state(data_dir, st)
            return dict(job)
        except Exception:
            raise
    finally:
        if not _already_registered_active:
            with _launch_lock:
                _active_data_dirs.discard(data_key)
        if acquired:
            try:
                release_file_lock(fh)
            except OSError:
                pass
        fh.close()


def start_acme_job_async(
    data_dir: Path,
    *,
    ca: str | None = None,
    wildcard: bool | None = None,
    force: bool = False,
    action: str = "issue",
) -> dict[str, Any]:
    """Validate prerequisites and launch an async background issuance/renewal job."""
    data_key = str(data_dir.resolve())
    with _launch_lock:
        if data_key in _active_data_dirs:
            raise AcmeJobBusyError("A certificate task is already running")

        # Validate lock across processes before marking active.
        lock_file = _lock_path(data_dir)
        if lock_file.exists():
            try:
                with _open_lock_nofollow(lock_file) as fh:
                    try:
                        acquire_file_lock(fh, nonblocking=True)
                    except BlockingIOError as exc:
                        raise AcmeJobBusyError("A certificate task is already running") from exc
                    else:
                        release_file_lock(fh)
            except OSError:
                pass

        _, provider_id, _, _, domain, _, resolved_ca, resolved_wildcard = _prepare_job_params(
            data_dir, ca=ca, wildcard=wildcard
        )

        st = load_tls_state(data_dir)
        st["ca"] = resolved_ca
        st["wildcard"] = resolved_wildcard
        job: dict[str, Any] = {
            "state": "running",
            "action": action,
            "domain": domain,
            "provider": provider_id,
            "ca": resolved_ca,
            "wildcard": resolved_wildcard,
            "started_at": _iso_now(),
            "finished_at": "",
            "error": "",
            "logs": [f"Queued {action} for {domain} (provider={provider_id}, CA={resolved_ca})"],
        }
        st["last_job"] = job
        save_tls_state(data_dir, st)
        _active_data_dirs.add(data_key)

    def _stdout_log(line: str) -> None:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

    def _worker() -> None:
        try:
            run_acme_certificate_job(
                data_dir,
                ca=resolved_ca,
                wildcard=resolved_wildcard,
                force=force,
                action=action,
                log_callback=_stdout_log,
                _already_registered_active=True,
            )
        finally:
            with _launch_lock:
                _active_data_dirs.discard(data_key)

    thread = threading.Thread(target=_worker, name="acme-issue-job", daemon=True)
    thread.start()
    return dict(job)


def maybe_auto_renew_certificate(
    data_dir: Path,
    *,
    log_fn: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Check if installed cert is near expiry and auto-renew via AliDNS when eligible."""
    st = load_tls_state(data_dir)
    st["last_auto_check_at"] = _iso_now()
    save_tls_state(data_dir, st)

    if not st["auto_renew"]:
        return {"action": "skipped", "reason": "disabled"}
    if find_acme_sh() is None:
        return {"action": "skipped", "reason": "acme_unavailable"}
    dns_cfg = load_dns_credentials(data_dir)
    if not dns_cfg["configured"]:
        return {"action": "skipped", "reason": "dns_missing"}
    try:
        domain, _ = _load_domain_and_email(data_dir)
    except Exception:
        return {"action": "skipped", "reason": "settings_invalid"}
    issuable, reason = validate_issuable_domain(domain)
    if not issuable:
        return {"action": "skipped", "reason": f"domain_{reason}"}

    cert = parse_cert_info(data_dir)
    if not cert.get("installed"):
        return {"action": "skipped", "reason": "no_cert"}
    days_left = cert.get("days_left")
    if days_left is None or days_left > int(st["renew_before_days"]):
        return {"action": "skipped", "reason": "not_due", "days_left": days_left}

    err_at = _parse_iso(str(st.get("last_auto_renew_error_at") or ""))
    if err_at is not None:
        elapsed = (datetime.now(UTC) - err_at).total_seconds()
        if elapsed < AUTO_RENEW_ERROR_COOLDOWN_SECONDS:
            return {"action": "skipped", "reason": "error_cooldown"}

    if log_fn is not None:
        log_fn(
            f"[supervisor] TLS certificate for {domain} has {days_left} day(s) left "
            f"(threshold={st['renew_before_days']}); starting auto-renewal via {st['ca']}"
        )

    try:
        job = run_acme_certificate_job(
            data_dir,
            ca=st["ca"],
            wildcard=st["wildcard"],
            force=True,
            action="renew",
            log_callback=log_fn,
        )
    except AcmeJobBusyError:
        return {"action": "skipped", "reason": "busy"}

    if job.get("state") == "succeeded":
        return {"action": "renewed", "job": job}
    return {"action": "failed", "job": job}


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for issuing or renewing certificates using built-in acme.sh."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Issue or renew TLS certificates via AliDNS using bundled acme.sh."
    )
    parser.add_argument("--data-dir", type=Path, default=None, help="Runtime data directory")
    parser.add_argument(
        "--ca",
        choices=SUPPORTED_CAS,
        default=None,
        help="Certificate authority (default: saved preference or letsencrypt)",
    )
    parser.add_argument(
        "--wildcard",
        action="store_true",
        help="Also include wildcard SAN (*.<apex-domain>)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force renewal even if certificate is still valid",
    )
    args = parser.parse_args(argv)
    data_dir = get_data_dir(args.data_dir)
    wildcard_opt: bool | None = True if args.wildcard else None
    action = "renew" if args.force else "issue"

    try:
        job = run_acme_certificate_job(
            data_dir,
            ca=args.ca,
            wildcard=wildcard_opt,
            force=args.force,
            action=action,
            log_callback=lambda line: print(line, flush=True),
        )
    except AcmeJobBusyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if job.get("state") == "succeeded":
        cert = parse_cert_info(data_dir)
        print("=== Certificate Installed ===", flush=True)
        print(f"Subject: {cert.get('subject', '-')}", flush=True)
        print(f"Issuer:  {cert.get('issuer', '-')}", flush=True)
        print(f"Expires: {cert.get('not_after', '-')} ({cert.get('days_left', '-')}d left)", flush=True)
        return 0

    print(f"Error: {job.get('error') or 'Certificate issuance failed'}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
