"""SSRF-safe outbound Webhook & notification dispatcher with cooldown deduplication."""

from __future__ import annotations

import atexit
import ipaddress
import json
import os
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.builder import write_secure_file
from app.settings import (
    get_admin_enabled,
    get_admin_port,
    redact_sensitive_text,
    validate_telegram_bot_token,
)

NOTIFICATIONS_FILENAME = "notifications.json"
DEFAULT_COOLDOWN_MINUTES = 60
MIN_COOLDOWN_MINUTES = 1
MAX_COOLDOWN_MINUTES = 1440
HTTP_TIMEOUT_SECONDS = 8
MAX_RESPONSE_BYTES = 4096

EVENT_KEYS = (
    "sync_fallback",
    "sync_failed",
    "cert_expiring",
    "cert_renew_failed",
    "admin_lockout",
    "sub_governance",
    "sub_ip_limit",
    "node_failover",
    "backup_failed",
    "update_available",
)

CHANNEL_KEYS = ("telegram", "bark", "feishu", "wecom", "dingtalk", "webhook")

_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog"}
_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("fd00:ec2::254"),
}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_TG_CHAT_ID_RE = re.compile(r"^\d{1,20}$")
_MAX_ALLOWED_CHAT_IDS = 32
_cooldown_lock = threading.Lock()
_last_sent_at: dict[tuple[str, str], float] = {}
_notify_pool_lock = threading.Lock()
_notify_pool: ThreadPoolExecutor | None = None


def _allow_private_webhook() -> bool:
    return os.environ.get("ALLOW_PRIVATE_WEBHOOK", "").strip().lower() in {"1", "true", "yes"}


def _default_config() -> dict[str, Any]:
    return {
        "enabled": False,
        "cooldown_minutes": DEFAULT_COOLDOWN_MINUTES,
        "events": {
            "sync_fallback": True,
            "sync_failed": True,
            "cert_expiring": True,
            "cert_renew_failed": True,
            "admin_lockout": True,
            "sub_governance": True,
            "sub_ip_limit": True,
            "node_failover": True,
            "backup_failed": True,
            "update_available": False,
        },
        "channels": {
            "telegram": {
                "enabled": False,
                "bot_token": "",
                "chat_id": "",
                "bot_ops_enabled": False,
                "allowed_chat_ids": [],
                "bot_ops_token": "",
            },
            "bark": {"enabled": False, "url": ""},
            "feishu": {"enabled": False, "webhook_url": ""},
            "wecom": {"enabled": False, "webhook_url": ""},
            "dingtalk": {"enabled": False, "webhook_url": ""},
            "webhook": {"enabled": False, "url": "", "bearer_token": ""},
        },
    }


def _mask(value: str) -> str:
    val = str(value or "").strip()
    if not val:
        return ""
    if len(val) <= 8:
        return "*" * len(val)
    return f"{val[:4]}***{val[-4:]}"


def _mask_url(url: str) -> str:
    val = str(url or "").strip()
    if not val:
        return ""
    parsed = urlsplit(val)
    if not parsed.scheme or not parsed.hostname:
        return _mask(val)
    return f"{parsed.scheme}://{parsed.hostname}/***"


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    norm = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
    return bool(
        (isinstance(norm, ipaddress.IPv4Address) and norm in _CGNAT_NET)
        or norm.is_private
        or norm.is_loopback
        or norm.is_link_local
        or norm.is_multicast
        or norm.is_unspecified
        or norm.is_reserved
    )


def validate_webhook_url(url: str, *, allow_private: bool | None = None) -> str:
    """Validate outbound webhook URL strictly (https:// + SSRF IP blocking by default)."""
    val = str(url or "").strip()
    if not val:
        return ""
    if any(ch in val for ch in ("\r", "\n", "\x00")) or any(ch.isspace() for ch in val):
        raise ValueError("Webhook URL must not contain whitespace or control characters")
    parsed = urlsplit(val)
    scheme = parsed.scheme.lower()
    if allow_private is None:
        allow_private = _allow_private_webhook()

    if allow_private:
        if scheme not in {"http", "https"}:
            raise ValueError("Webhook URL must use https:// (or http:// when ALLOW_PRIVATE_WEBHOOK=true)")
    else:
        if scheme != "https":
            raise ValueError("Webhook URL must use https://")

    if parsed.username or parsed.password:
        raise ValueError("Webhook URL must not embed userinfo credentials")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Webhook URL is missing a hostname")
    if host in _METADATA_HOSTS:
        raise ValueError(f"Blocked webhook target metadata host: {host!r}")
    eff_port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)

    def _check_always_forbidden(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        norm = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
        if norm in _METADATA_IPS or norm.is_link_local or norm.is_unspecified or norm.is_multicast:
            raise ValueError(f"Blocked webhook target metadata/link-local IP: {ip_obj}")
        if norm.is_loopback and get_admin_enabled() and eff_port == get_admin_port():
            raise ValueError("Blocked webhook target pointing to local Admin Console port")

    if not allow_private:
        if host == "localhost" or host.endswith(".localhost"):
            raise ValueError("Blocked webhook target: localhost")
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            ip_obj = None
        if ip_obj is not None:
            if _is_forbidden_ip(ip_obj):
                raise ValueError(f"Blocked webhook target IP: {ip_obj}")
        else:
            try:
                infos = socket.getaddrinfo(host, None)
            except OSError as exc:
                raise ValueError(f"Unable to resolve webhook host {host!r}: {exc}") from exc
            for info in infos:
                addr_str = str(info[4][0]).split("%", 1)[0]
                try:
                    resolved = ipaddress.ip_address(addr_str)
                except ValueError:
                    continue
                if _is_forbidden_ip(resolved):
                    raise ValueError(f"Blocked webhook host resolving to private/local IP: {resolved}")
    else:
        if (host == "localhost" or host.endswith(".localhost")) and get_admin_enabled() and eff_port == get_admin_port():
            raise ValueError("Blocked webhook target pointing to local Admin Console port")
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            ip_obj = None
        if ip_obj is not None:
            _check_always_forbidden(ip_obj)
        else:
            try:
                infos = socket.getaddrinfo(host, None)
            except OSError:
                infos = []
            for info in infos:
                addr_str = str(info[4][0]).split("%", 1)[0]
                try:
                    resolved = ipaddress.ip_address(addr_str)
                except ValueError:
                    continue
                _check_always_forbidden(resolved)
    return val


def _normalize_allowed_chat_ids(raw: Any) -> list[str]:
    if raw is None:
        return []
    items: list[Any]
    if isinstance(raw, str):
        items = [part for part in re.split(r"[\s,;]+", raw.strip()) if part]
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError("telegram.allowed_chat_ids must be a list of numeric IDs or a comma-separated string")
    out: list[str] = []
    seen: set[str] = set()
    for entry in items:
        if isinstance(entry, bool) or not isinstance(entry, (str, int)):
            raise ValueError("telegram.allowed_chat_ids entries must be numeric user IDs")
        val = str(entry).strip()
        if not val:
            continue
        if not _TG_CHAT_ID_RE.match(val):
            raise ValueError(
                f"telegram.allowed_chat_ids entry must be a positive numeric DM user ID (1-20 digits), got {val!r}"
            )
        if val not in seen:
            seen.add(val)
            out.append(val)
            if len(out) > _MAX_ALLOWED_CHAT_IDS:
                raise ValueError(
                    f"telegram.allowed_chat_ids cannot exceed {_MAX_ALLOWED_CHAT_IDS} entries"
                )
    return out


def _post_json(
    url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    allow_private: bool | None = None,
    data_dir: Path | None = None,
) -> tuple[bool, str]:
    eff_private = _allow_private_webhook() if allow_private is None else bool(allow_private)
    safe_url = validate_webhook_url(url, allow_private=eff_private)
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req_headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json",
        "User-Agent": "relay-box-notifier/1.0",
    }
    if headers:
        req_headers.update(headers)
    from app.backup_sync import pinned_http_request

    try:
        status, _, _ = pinned_http_request(
            "POST",
            safe_url,
            headers=req_headers,
            body=data,
            timeout=HTTP_TIMEOUT_SECONDS,
            max_bytes=MAX_RESPONSE_BYTES,
            allow_private=eff_private,
            allow_loopback=eff_private,
            data_dir=data_dir,
        )
        if 200 <= status < 300:
            return True, ""
        return False, f"HTTP {status}"
    except Exception as exc:
        return False, redact_sensitive_text(str(exc))


def load_notifications_config(data_dir: Path) -> dict[str, Any]:
    """Load persisted notifications config with safe defaults."""
    cfg = _default_config()
    path = data_dir / NOTIFICATIONS_FILENAME
    if not path.is_file():
        return cfg
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return cfg
        if isinstance(raw.get("enabled"), bool):
            cfg["enabled"] = raw["enabled"]
        cd = raw.get("cooldown_minutes")
        if isinstance(cd, int) and not isinstance(cd, bool):
            cfg["cooldown_minutes"] = max(MIN_COOLDOWN_MINUTES, min(MAX_COOLDOWN_MINUTES, cd))
        raw_events = raw.get("events")
        if isinstance(raw_events, dict):
            for key in EVENT_KEYS:
                if isinstance(raw_events.get(key), bool):
                    cfg["events"][key] = raw_events[key]
        raw_channels = raw.get("channels")
        if isinstance(raw_channels, dict):
            for ch in CHANNEL_KEYS:
                src = raw_channels.get(ch)
                if not isinstance(src, dict):
                    continue
                if isinstance(src.get("enabled"), bool):
                    cfg["channels"][ch]["enabled"] = src["enabled"]
                for k in list(cfg["channels"][ch].keys()):
                    if k == "enabled":
                        continue
                    if ch == "telegram" and k == "bot_ops_enabled":
                        if isinstance(src.get(k), bool):
                            cfg["channels"][ch][k] = src[k]
                        continue
                    if ch == "telegram" and k == "allowed_chat_ids":
                        if k in src:
                            try:
                                cfg["channels"][ch][k] = _normalize_allowed_chat_ids(src[k])
                            except ValueError:
                                cfg["channels"][ch][k] = []
                        continue
                    if isinstance(src.get(k), str):
                        cfg["channels"][ch][k] = src[k].strip()
    except (OSError, json.JSONDecodeError):
        pass
    return cfg


def get_notifications_public_config(data_dir: Path) -> dict[str, Any]:
    """Return masked notification config suitable for Web Admin GET response."""
    cfg = load_notifications_config(data_dir)
    channels_out: dict[str, Any] = {}
    for ch, val in cfg["channels"].items():
        if ch == "telegram":
            channels_out[ch] = {
                "enabled": bool(val["enabled"]),
                "has_bot_token": bool(val["bot_token"]),
                "bot_token_masked": _mask(val["bot_token"]),
                "chat_id": val["chat_id"],
                "bot_ops_enabled": bool(val.get("bot_ops_enabled", False)),
                "allowed_chat_ids": list(val.get("allowed_chat_ids") or []),
                "has_bot_ops_token": bool(val.get("bot_ops_token")),
                "bot_ops_token_masked": _mask(val.get("bot_ops_token", "")),
            }
        elif ch == "bark":
            channels_out[ch] = {
                "enabled": bool(val["enabled"]),
                "has_url": bool(val["url"]),
                "url_masked": _mask_url(val["url"]),
            }
        elif ch in {"feishu", "wecom", "dingtalk"}:
            channels_out[ch] = {
                "enabled": bool(val["enabled"]),
                "has_webhook_url": bool(val["webhook_url"]),
                "webhook_url_masked": _mask_url(val["webhook_url"]),
            }
        elif ch == "webhook":
            channels_out[ch] = {
                "enabled": bool(val["enabled"]),
                "has_url": bool(val["url"]),
                "url_masked": _mask_url(val["url"]),
                "has_bearer_token": bool(val["bearer_token"]),
                "bearer_token_masked": _mask(val["bearer_token"]),
            }
    return {
        "enabled": bool(cfg["enabled"]),
        "cooldown_minutes": int(cfg["cooldown_minutes"]),
        "events": dict(cfg["events"]),
        "channels": channels_out,
        "allow_private_webhook": _allow_private_webhook(),
    }


def _clean_secret_input(incoming: Any, existing: str, label: str, *, is_url: bool = False) -> str:
    if incoming is None:
        return existing
    val = str(incoming).strip()
    if not val:
        return existing
    if any(ch in val for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"{label} must not contain control characters")
    if is_url:
        return validate_webhook_url(val)
    return val


def save_notifications_config(data_dir: Path, payload: Any) -> dict[str, Any]:
    """Validate and atomically save notification settings (preserving omitted secrets)."""
    if not isinstance(payload, dict):
        raise ValueError("notifications payload must be an object")

    existing = load_notifications_config(data_dir)
    updated = _default_config()
    updated["enabled"] = bool(payload.get("enabled", existing["enabled"]))

    raw_cd = payload.get("cooldown_minutes", existing["cooldown_minutes"])
    if isinstance(raw_cd, (bool, float)):
        raise ValueError("cooldown_minutes must be an integer")
    try:
        cd = int(raw_cd)
    except (TypeError, ValueError) as exc:
        raise ValueError("cooldown_minutes must be an integer") from exc
    if not (MIN_COOLDOWN_MINUTES <= cd <= MAX_COOLDOWN_MINUTES):
        raise ValueError(f"cooldown_minutes must be between {MIN_COOLDOWN_MINUTES} and {MAX_COOLDOWN_MINUTES}")
    updated["cooldown_minutes"] = cd

    in_events = payload.get("events")
    if isinstance(in_events, dict):
        for key in EVENT_KEYS:
            updated["events"][key] = bool(in_events.get(key, existing["events"][key]))
    else:
        updated["events"] = dict(existing["events"])

    raw_in_channels = payload.get("channels")
    in_channels: dict[str, Any] = raw_in_channels if isinstance(raw_in_channels, dict) else {}
    for ch in CHANNEL_KEYS:
        ex_ch = existing["channels"][ch]
        raw_src = in_channels.get(ch)
        src: dict[str, Any] = raw_src if isinstance(raw_src, dict) else {}
        ch_enabled = bool(src.get("enabled", ex_ch["enabled"]))
        if ch == "telegram":
            bot_token = _clean_secret_input(src.get("bot_token"), ex_ch["bot_token"], "telegram.bot_token")
            if bot_token:
                bot_token = validate_telegram_bot_token(bot_token)
            chat_id = str(src.get("chat_id") if "chat_id" in src else ex_ch["chat_id"]).strip()
            if any(c in chat_id for c in ("\r", "\n", "\x00")):
                raise ValueError("telegram.chat_id contains invalid characters")
            if "bot_ops_enabled" in src and not isinstance(src["bot_ops_enabled"], bool):
                raise ValueError("telegram.bot_ops_enabled must be a boolean")
            bot_ops_enabled = bool(src.get("bot_ops_enabled", ex_ch.get("bot_ops_enabled", False)))
            if "allowed_chat_ids" in src:
                allowed_chat_ids = _normalize_allowed_chat_ids(src["allowed_chat_ids"])
            else:
                allowed_chat_ids = list(ex_ch.get("allowed_chat_ids") or [])
            clear_ops_token = bool(src.get("clear_bot_ops_token", False))
            if clear_ops_token:
                bot_ops_token = ""
            else:
                bot_ops_token = _clean_secret_input(
                    src.get("bot_ops_token"),
                    str(ex_ch.get("bot_ops_token") or ""),
                    "telegram.bot_ops_token",
                )
            if bot_ops_token:
                bot_ops_token = validate_telegram_bot_token(bot_ops_token)
            if ch_enabled and (not bot_token or not chat_id):
                raise ValueError("Telegram requires bot_token and chat_id when enabled")
            if bot_ops_enabled:
                if not allowed_chat_ids:
                    raise ValueError(
                        "Telegram bot_ops_enabled requires at least one numeric allowed_chat_id"
                    )
                if not (bot_ops_token or bot_token):
                    raise ValueError(
                        "Telegram bot_ops_enabled requires bot_ops_token or bot_token"
                    )
            updated["channels"][ch] = {
                "enabled": ch_enabled,
                "bot_token": bot_token,
                "chat_id": chat_id,
                "bot_ops_enabled": bot_ops_enabled,
                "allowed_chat_ids": allowed_chat_ids,
                "bot_ops_token": bot_ops_token,
            }
        elif ch == "bark":
            url = _clean_secret_input(src.get("url"), ex_ch["url"], "bark.url", is_url=True)
            if ch_enabled and not url:
                raise ValueError("Bark requires url when enabled")
            updated["channels"][ch] = {"enabled": ch_enabled, "url": url}
        elif ch in {"feishu", "wecom", "dingtalk"}:
            url = _clean_secret_input(src.get("webhook_url"), ex_ch["webhook_url"], f"{ch}.webhook_url", is_url=True)
            if ch_enabled and not url:
                raise ValueError(f"{ch} requires webhook_url when enabled")
            updated["channels"][ch] = {"enabled": ch_enabled, "webhook_url": url}
        elif ch == "webhook":
            url = _clean_secret_input(src.get("url"), ex_ch["url"], "webhook.url", is_url=True)
            token = _clean_secret_input(src.get("bearer_token"), ex_ch["bearer_token"], "webhook.bearer_token")
            if ch_enabled and not url:
                raise ValueError("Custom webhook requires url when enabled")
            updated["channels"][ch] = {"enabled": ch_enabled, "url": url, "bearer_token": token}

    write_secure_file(
        data_dir / NOTIFICATIONS_FILENAME,
        json.dumps(updated, indent=2, ensure_ascii=False) + "\n",
    )
    return get_notifications_public_config(data_dir)


def _send_to_channel(ch: str, ch_cfg: dict[str, Any], event_type: str, title: str, body: str) -> tuple[bool, str]:
    safe_title = redact_sensitive_text(title)[:180]
    safe_body = redact_sensitive_text(body)[:2000]
    text_msg = f"[relay-box] {safe_title}\n{safe_body}" if safe_body else f"[relay-box] {safe_title}"

    if ch == "telegram":
        tg_tok = validate_telegram_bot_token(ch_cfg["bot_token"])
        url = f"https://api.telegram.org/bot{tg_tok}/sendMessage"
        return _post_json(
            url,
            {
                "chat_id": ch_cfg["chat_id"],
                "text": text_msg,
                "disable_web_page_preview": True,
            },
            allow_private=False,
        )
    if ch == "bark":
        return _post_json(
            ch_cfg["url"],
            {"title": f"relay-box: {safe_title}", "body": safe_body or safe_title, "group": "relay-box"},
        )
    if ch == "feishu":
        return _post_json(ch_cfg["webhook_url"], {"msg_type": "text", "content": {"text": text_msg}})
    if ch == "wecom":
        return _post_json(ch_cfg["webhook_url"], {"msgtype": "text", "text": {"content": text_msg}})
    if ch == "dingtalk":
        return _post_json(ch_cfg["webhook_url"], {"msgtype": "text", "text": {"content": text_msg}})
    if ch == "webhook":
        headers: dict[str, str] = {}
        if ch_cfg.get("bearer_token"):
            headers["Authorization"] = f"Bearer {ch_cfg['bearer_token']}"
        return _post_json(
            ch_cfg["url"],
            {"source": "relay-box", "event": event_type, "title": safe_title, "body": safe_body},
            headers=headers,
        )
    return False, f"Unknown channel {ch}"


def _check_and_mark_cooldown(event_type: str, dedupe_key: str, cooldown_minutes: int) -> bool:
    key = (event_type, dedupe_key or event_type)
    now = time.monotonic()
    cooldown_sec = max(60.0, cooldown_minutes * 60.0)
    with _cooldown_lock:
        last = _last_sent_at.get(key)
        if last is not None and (now - last) < cooldown_sec:
            return False
        _last_sent_at[key] = now
        if len(_last_sent_at) > 256:
            cutoff = now - (MAX_COOLDOWN_MINUTES * 60.0)
            for k in list(_last_sent_at.keys()):
                if _last_sent_at[k] < cutoff:
                    _last_sent_at.pop(k, None)
        return True


def reset_cooldowns_for_test() -> None:
    with _cooldown_lock:
        _last_sent_at.clear()


def dispatch_event(
    data_dir: Path,
    event_type: str,
    title: str,
    body: str,
    *,
    dedupe_key: str = "",
    force: bool = False,
) -> dict[str, dict[str, Any]]:
    """Send an alert event across all enabled channels (respecting cooldown unless force=True)."""
    cfg = load_notifications_config(data_dir)
    if not force:
        if not cfg["enabled"]:
            return {}
        if event_type in EVENT_KEYS and not cfg["events"].get(event_type, False):
            return {}
        if not _check_and_mark_cooldown(event_type, dedupe_key, int(cfg["cooldown_minutes"])):
            return {}

    results: dict[str, dict[str, Any]] = {}
    for ch in CHANNEL_KEYS:
        ch_cfg = cfg["channels"][ch]
        if not ch_cfg.get("enabled"):
            continue
        try:
            ok, err = _send_to_channel(ch, ch_cfg, event_type, title, body)
        except Exception as exc:
            ok, err = False, redact_sensitive_text(str(exc))
        # Ensure telegram tokens never leak in error messages.
        if ch == "telegram":
            for tok_key in ("bot_token", "bot_ops_token"):
                tok_val = str(ch_cfg.get(tok_key) or "")
                if tok_val:
                    err = err.replace(tok_val, "<redacted>")
        results[ch] = {"ok": ok, "error": err}
    return results


def _get_notify_pool() -> ThreadPoolExecutor:
    global _notify_pool
    with _notify_pool_lock:
        if _notify_pool is None:
            _notify_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="notify")
        return _notify_pool


def _shutdown_notify_pool() -> None:
    global _notify_pool
    with _notify_pool_lock:
        pool = _notify_pool
        _notify_pool = None
    if pool is not None:
        pool.shutdown(wait=False, cancel_futures=True)


atexit.register(_shutdown_notify_pool)


def dispatch_event_async(
    data_dir: Path,
    event_type: str,
    title: str,
    body: str,
    *,
    dedupe_key: str = "",
) -> None:
    """Fire-and-forget bounded worker dispatch so control-plane paths never stall or spawn storms."""
    try:
        _get_notify_pool().submit(
            dispatch_event,
            data_dir,
            event_type,
            title,
            body,
            dedupe_key=dedupe_key,
            force=False,
        )
    except RuntimeError:
        pass


def send_test_notification(data_dir: Path) -> dict[str, dict[str, Any]]:
    """Send a synchronous test alert across all enabled channels."""
    return dispatch_event(
        data_dir,
        "test",
        "Test Notification",
        "relay-box webhook alerting is configured and reachable.",
        force=True,
    )
