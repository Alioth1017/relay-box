"""Hardened Telegram Bot two-way operations module (DM numeric allowlist only)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any

from app.acme_manager import parse_cert_info
from app.audit_log import record_audit_event
from app.backup_sync import pinned_http_request
from app.cli import run_doctor_checks
from app.notifier import NOTIFICATIONS_FILENAME, load_notifications_config
from app.platform_compat import (
    atomic_replace_retry,
    open_nofollow_flags,
    reject_reparse_point,
    secure_chmod_fd,
    secure_chmod_path,
)
from app.quota_store import get_all_sub_usage
from app.settings import (
    get_sing_box_bin,
    get_state_file,
    load_settings,
    redact_sensitive_text,
    validate_telegram_bot_token,
)
from app.version import get_current_version

TG_API_BASE = "https://api.telegram.org"
TG_OFFSET_FILENAME = "tg_bot_offset.json"
TG_POLL_TIMEOUT_SECONDS = 10
TG_SOCKET_TIMEOUT_SECONDS = 15
TG_MAX_RESPONSE_BYTES = 1024 * 1024
TG_MAX_REPLY_CHARS = 3800
TG_CONFLICT_BACKOFF_STEPS = (30.0, 60.0, 300.0, 600.0)
TG_ERROR_BACKOFF_STEPS = (5.0, 15.0, 30.0, 60.0)
TG_CONFLICT_LOG_INTERVAL_SECONDS = 300.0

TG_ALLOWED_COMMANDS = frozenset({"/status", "/doctor", "/usage", "/sync", "/help"})
TG_USER_RATE_LIMIT = 5
TG_USER_RATE_WINDOW_SECONDS = 60.0
TG_SYNC_COOLDOWN_SECONDS = 60.0
TG_DOCTOR_COOLDOWN_SECONDS = 30.0
TG_START_SKEW_SECONDS = 30
TG_MAX_MESSAGE_AGE_SECONDS = 120

_BYTES_PER_GIB = 1024 * 1024 * 1024
_TG_CHAT_ID_RE = re.compile(r"^\d{1,20}$")
_CONTROL_WS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_REJECTED_UPDATE_KEYS = ("edited_message", "channel_post", "edited_channel_post")
_FORWARD_KEYS = (
    "forward_date",
    "forward_from",
    "forward_origin",
    "forward_sender_name",
    "forward_from_chat",
)

HttpFn = Callable[..., tuple[int, dict[str, str], bytes]]


def _token_fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def _offset_path(data_dir: Path) -> Path:
    return data_dir / "cache" / TG_OFFSET_FILENAME


def _sanitize_text(text: str, active_token: str, extra_secrets: Iterable[str] = ()) -> str:
    out = str(text or "")
    if active_token:
        out = out.replace(active_token, "<redacted>")
    for sec in extra_secrets:
        if sec:
            out = out.replace(sec, "<redacted>")
    out = redact_sensitive_text(out)
    if active_token:
        out = out.replace(active_token, "<redacted>")
    for sec in extra_secrets:
        if sec:
            out = out.replace(sec, "<redacted>")
    return out


def _sanitize_domain_prefix(data_dir: Path) -> str:
    domain = "relay-box"
    settings_path = data_dir / "settings.json"
    if settings_path.is_file():
        try:
            raw = json.loads(settings_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("domain"), str):
                candidate = raw["domain"].strip()
                if candidate:
                    domain = candidate
        except (OSError, json.JSONDecodeError):
            pass
    cleaned = _CONTROL_WS_RE.sub("", domain).strip()[:64]
    cleaned = cleaned.replace("[", "").replace("]", "")
    return cleaned or "relay-box"


def load_tg_bot_offset(data_dir: Path) -> dict[str, Any]:
    """Load persisted offset metadata safely using O_NOFOLLOW."""
    path = _offset_path(data_dir)
    try:
        reject_reparse_point(path)
        flags = open_nofollow_flags(os.O_RDONLY)
        fd = os.open(path, flags)
    except OSError:
        return {}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 16 * 1024:
            os.close(fd)
            return {}
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        return raw if isinstance(raw, dict) else {}
    except (OSError, json.JSONDecodeError, ValueError):
        return {}


def save_tg_bot_offset(
    data_dir: Path,
    offset: int,
    *,
    token_fp: str = "",
    updated_at: int | None = None,
) -> Path:
    """Atomically persist bot update offset at data_dir/cache/tg_bot_offset.json (0600)."""
    cache_dir = data_dir / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    try:
        secure_chmod_path(cache_dir, 0o700, is_dir=True)
    except OSError:
        pass
    target = _offset_path(data_dir)
    payload = {
        "offset": max(0, int(offset)),
        "token_fp": str(token_fp or "")[:32],
        "updated_at": int(time.time() if updated_at is None else updated_at),
    }
    encoded = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".tg_bot_offset.", dir=str(cache_dir))
    tmp_path = Path(tmp_name)
    try:
        secure_chmod_fd(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(encoded)
            fh.flush()
        atomic_replace_retry(tmp_path, target)
        secure_chmod_path(target, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return target


def _extract_numeric_id(value: Any) -> str | None:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    s = str(value).strip()
    if _TG_CHAT_ID_RE.match(s):
        return s
    return None


def _normalize_allowed_set(allowed_chat_ids: Iterable[str]) -> frozenset[str]:
    out: set[str] = set()
    for raw in allowed_chat_ids:
        cid = _extract_numeric_id(raw)
        if cid is not None:
            out.add(cid)
    return frozenset(out)


def _read_runtime_state() -> dict[str, Any]:
    state_file = get_state_file()
    if not state_file.is_file():
        return {}
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def format_help_reply() -> str:
    return (
        "Commands:\n"
        "/status - relay runtime summary\n"
        "/doctor - run health checks (30s cooldown)\n"
        "/usage - monthly subscription traffic\n"
        "/sync - trigger subscription sync (60s cooldown)\n"
        "/help - show this message"
    )


def format_status_reply(data_dir: Path) -> str:
    """Zero-secret plain-text status summary (never calls cmd_status stdout)."""
    state = _read_runtime_state()
    version = get_current_version()
    settings_path = data_dir / "settings.json"
    config_path = data_dir / "config.json"
    in_setup = bool(state.get("setup_mode")) or not settings_path.is_file() or not config_path.is_file()
    run_state = "setup" if in_setup else "running"

    region_count = 0
    protocols: list[str] = []
    if settings_path.is_file():
        try:
            s = load_settings(settings_path)
            regions = s.get("regions")
            region_count = len(regions) if isinstance(regions, list) else 0
            protocols.append("VLESS Reality")
            if s.get("public_hy2_enabled"):
                protocols.append("Hysteria2")
            if s.get("public_ws_enabled"):
                protocols.append("WS")
            if s.get("public_anytls_enabled"):
                protocols.append("AnyTLS")
            if s.get("public_tuic_enabled"):
                protocols.append("TUIC")
            if s.get("tun_enabled"):
                protocols.append("TUN")
        except Exception:
            pass

    cert_text = "not installed"
    try:
        cert = parse_cert_info(data_dir)
        if cert.get("installed"):
            days = cert.get("days_left")
            cert_text = f"{days}d left" if isinstance(days, int) else "installed"
    except Exception:
        cert_text = "unknown"

    last_sync_at = str(state.get("last_sync_at") or "never")
    last_sync_ok = state.get("last_sync_ok")
    if last_sync_ok is True:
        sync_status = f"ok ({last_sync_at})"
    elif last_sync_ok is False:
        sync_status = f"failed ({last_sync_at})"
    else:
        sync_status = last_sync_at

    proto_line = ", ".join(protocols) if protocols else "none"
    return (
        f"Status: {run_state} | Version: {version}\n"
        f"Regions: {region_count}\n"
        f"Protocols: {proto_line}\n"
        f"TLS cert: {cert_text}\n"
        f"Last sync: {sync_status}"
    )


def format_doctor_reply(data_dir: Path, sing_box_bin: Path | None = None) -> str:
    """Run structured run_doctor_checks() and render a concise plain-text report."""
    sb = sing_box_bin if sing_box_bin is not None else get_sing_box_bin()
    checks = run_doctor_checks(data_dir, sb, lang="en")
    lines: list[str] = []
    ok_cnt = 0
    warn_cnt = 0
    fail_cnt = 0
    for item in checks:
        status = str(item.get("status") or "unknown").lower()
        if status == "ok":
            tag = "OK"
            ok_cnt += 1
        elif status == "warn":
            tag = "WARN"
            warn_cnt += 1
        elif status == "fail":
            tag = "FAIL"
            fail_cnt += 1
        else:
            tag = status.upper()
        step = item.get("step", "?")
        name = str(item.get("name") or "").strip()
        detail = str(item.get("detail") or "").strip()
        # Avoid echoing raw egress IP addresses in step 6.
        if "returned egress IP:" in detail:
            detail = "Authenticated SOCKS5 egress check passed"
        lines.append(f"[{tag}] {step}. {name}: {detail}" if detail else f"[{tag}] {step}. {name}")
    header = f"Doctor: {ok_cnt} ok, {warn_cnt} warn, {fail_cnt} fail"
    return "\n".join([header, *lines])


def format_usage_reply(data_dir: Path) -> str:
    """Summarize per-subscription monthly traffic usage (no tokens/UUIDs/client IPs)."""
    usage_map = get_all_sub_usage(data_dir)
    subs: list[dict[str, Any]] = []
    pub_path = data_dir / "public_inbound.json"
    if pub_path.is_file():
        try:
            pub = json.loads(pub_path.read_text(encoding="utf-8"))
            raw_subs = pub.get("subscriptions")
            if isinstance(raw_subs, list):
                subs = [s for s in raw_subs if isinstance(s, dict)]
        except (OSError, json.JSONDecodeError):
            subs = []

    lines: list[str] = ["Monthly Traffic Usage:"]
    seen_ids: set[str] = set()

    if "default" in usage_map or not subs:
        u = usage_map.get("default", {})
        up_g = int(u.get("upload_bytes", 0)) / _BYTES_PER_GIB
        dn_g = int(u.get("download_bytes", 0)) / _BYTES_PER_GIB
        tot_g = int(u.get("total_bytes", 0)) / _BYTES_PER_GIB
        lines.append(f"- default: {tot_g:.2f} GiB (up {up_g:.2f} / down {dn_g:.2f})")
        seen_ids.add("default")

    for sub in subs:
        sid = str(sub.get("id") or "").strip()
        if not sid or sid in seen_ids:
            continue
        seen_ids.add(sid)
        name = _CONTROL_WS_RE.sub(" ", str(sub.get("name") or sid)).strip()[:40]
        state = "on" if sub.get("enabled", True) else "off"
        u = usage_map.get(sid, {})
        tot_g = int(u.get("total_bytes", 0)) / _BYTES_PER_GIB
        limit_gb = float(sub.get("traffic_limit_gb") or 0.0)
        cap_str = f" / {limit_gb:.1f} GB" if limit_gb > 0 else ""
        lines.append(f"- {name} ({sid}, {state}): {tot_g:.2f} GiB{cap_str}")

    for sid in sorted(usage_map.keys()):
        if sid in seen_ids:
            continue
        u = usage_map[sid]
        tot_g = int(u.get("total_bytes", 0)) / _BYTES_PER_GIB
        lines.append(f"- {sid}: {tot_g:.2f} GiB")

    return "\n".join(lines)


def _format_reply_with_prefix(data_dir: Path, body: str, active_token: str, extra_secrets: Iterable[str]) -> str:
    prefix = f"[{_sanitize_domain_prefix(data_dir)}]\n"
    full = prefix + _sanitize_text(body, active_token, extra_secrets)
    if len(full) > TG_MAX_REPLY_CHARS:
        return full[: TG_MAX_REPLY_CHARS - 3] + "..."
    return full


class TelegramBotOps:
    """Stateful long-polling Telegram ops bot with strict DM allowlist and replay protection."""

    def __init__(
        self,
        data_dir: Path,
        token: str,
        allowed_chat_ids: Iterable[str],
        *,
        sync_cb: Callable[[], str] | None = None,
        sing_box_bin: Path | None = None,
        extra_secrets: Iterable[str] = (),
        _http_fn: HttpFn | None = None,
        _now_fn: Callable[[], float] | None = None,
        _mono_fn: Callable[[], float] | None = None,
        log_fn: Callable[[str], None] | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.token = validate_telegram_bot_token(token)
        self.token_fp = _token_fingerprint(self.token)
        self.allowed_chat_ids = _normalize_allowed_set(allowed_chat_ids)
        self._sync_cb = sync_cb
        self._sing_box_bin = sing_box_bin if sing_box_bin is not None else get_sing_box_bin()
        self._extra_secrets = tuple(s for s in extra_secrets if s)
        self._http_fn: HttpFn = _http_fn if _http_fn is not None else pinned_http_request
        self._now_fn: Callable[[], float] = _now_fn if _now_fn is not None else time.time
        self._mono_fn: Callable[[], float] = _mono_fn if _mono_fn is not None else time.monotonic
        self._log_fn: Callable[[str], None] = log_fn if log_fn is not None else (lambda _m: None)

        self.start_ts = int(self._now_fn())
        self.offset: int | None = None
        self._bootstrapped = False
        self._conflict_idx = 0
        self._error_idx = 0
        self._last_conflict_log_at = -1e9
        self._last_sync_at = -1e9
        self._last_doctor_at = -1e9
        self._user_hits: dict[str, deque[float]] = {}
        self._user_rate_warned: dict[str, float] = {}
        self._executor_lock = threading.Lock()
        self._executor: ThreadPoolExecutor | None = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="tg-bot-ops",
        )
        self._active_future: Future[Any] | None = None
        self._active_op_name: str = ""

    def _log(self, msg: str) -> None:
        self._log_fn(_sanitize_text(msg, self.token, self._extra_secrets))

    def _api_call(
        self,
        method: str,
        payload: dict[str, Any],
        *,
        timeout: float = TG_SOCKET_TIMEOUT_SECONDS,
    ) -> tuple[int, dict[str, Any] | None, str]:
        url = f"{TG_API_BASE}/bot{self.token}/{method}"
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "relay-box-tg-bot/1.0",
        }
        try:
            status, _resp_headers, resp_bytes = self._http_fn(
                "POST",
                url,
                headers=headers,
                body=body,
                timeout=timeout,
                max_bytes=TG_MAX_RESPONSE_BYTES,
                allow_private=False,
            )
        except Exception as exc:
            return 0, None, _sanitize_text(str(exc), self.token, self._extra_secrets)

        parsed: dict[str, Any] | None = None
        try:
            obj = json.loads(resp_bytes.decode("utf-8", errors="replace"))
            if isinstance(obj, dict):
                parsed = obj
        except json.JSONDecodeError:
            parsed = None

        err = ""
        if status >= 400:
            desc = str(parsed.get("description") or "") if parsed else ""
            err = f"HTTP {status}" + (f": {desc}" if desc else "")
        elif parsed is not None and parsed.get("ok") is False:
            code = parsed.get("error_code")
            desc = str(parsed.get("description") or "API error")
            if isinstance(code, int) and code == 409:
                status = 409
            err = f"Telegram error {code}: {desc}" if code is not None else desc
        elif parsed is None:
            err = "Invalid JSON response from Telegram API"
        return status, parsed, _sanitize_text(err, self.token, self._extra_secrets)

    def _on_conflict(self) -> float:
        delay = TG_CONFLICT_BACKOFF_STEPS[min(self._conflict_idx, len(TG_CONFLICT_BACKOFF_STEPS) - 1)]
        self._conflict_idx = min(self._conflict_idx + 1, len(TG_CONFLICT_BACKOFF_STEPS) - 1)
        now_m = self._mono_fn()
        if (now_m - self._last_conflict_log_at) >= TG_CONFLICT_LOG_INTERVAL_SECONDS:
            self._last_conflict_log_at = now_m
            self._log(
                f"[tg_bot] 409 Conflict from getUpdates (another poller or webhook active); "
                f"backing off {delay:.0f}s (never calling deleteWebhook)"
            )
        return delay

    def _on_error(self, err: str) -> float:
        delay = TG_ERROR_BACKOFF_STEPS[min(self._error_idx, len(TG_ERROR_BACKOFF_STEPS) - 1)]
        self._error_idx = min(self._error_idx + 1, len(TG_ERROR_BACKOFF_STEPS) - 1)
        self._log(f"[tg_bot] API error: {err}; backing off {delay:.0f}s")
        return delay

    def _persist_offset(self, new_offset: int) -> bool:
        prev_offset = self.offset
        self.offset = int(new_offset)
        try:
            save_tg_bot_offset(
                self.data_dir,
                self.offset,
                token_fp=self.token_fp,
                updated_at=int(self._now_fn()),
            )
            return True
        except OSError as exc:
            self.offset = prev_offset
            self._log(f"[tg_bot] Failed to persist offset: {exc}")
            return False

    def bootstrap(self) -> float:
        """Drain offline backlog via getUpdates(offset=-1, timeout=0) and record start_ts."""
        self.start_ts = int(self._now_fn())
        status, parsed, err = self._api_call(
            "getUpdates",
            {"offset": -1, "timeout": 0, "allowed_updates": ["message"]},
            timeout=TG_SOCKET_TIMEOUT_SECONDS,
        )
        if status == 409:
            return self._on_conflict()
        if err or parsed is None:
            return self._on_error(err or "bootstrap failed")

        self._conflict_idx = 0
        self._error_idx = 0
        updates = parsed.get("result")
        max_uid: int | None = None
        if isinstance(updates, list):
            for upd in updates:
                if isinstance(upd, dict):
                    uid = upd.get("update_id")
                    if isinstance(uid, int) and not isinstance(uid, bool):
                        max_uid = uid if max_uid is None else max(max_uid, uid)

        saved = load_tg_bot_offset(self.data_dir)
        saved_offset = saved.get("offset")
        if max_uid is not None:
            self._persist_offset(max_uid + 1)
        elif (
            saved.get("token_fp") == self.token_fp
            and isinstance(saved_offset, int)
            and not isinstance(saved_offset, bool)
            and saved_offset >= 0
        ):
            self.offset = saved_offset
        else:
            self._persist_offset(0)

        self._bootstrapped = True
        return 0.0

    def send_message(self, chat_id: str, text: str) -> bool:
        """Send a plain-text redacted message (no parse_mode, disable_web_page_preview=True)."""
        safe_chat_id = _extract_numeric_id(chat_id)
        if safe_chat_id is None or safe_chat_id not in self.allowed_chat_ids:
            return False
        formatted = _format_reply_with_prefix(self.data_dir, text, self.token, self._extra_secrets)
        status, parsed, err = self._api_call(
            "sendMessage",
            {
                "chat_id": safe_chat_id,
                "text": formatted,
                "disable_web_page_preview": True,
            },
            timeout=TG_SOCKET_TIMEOUT_SECONDS,
        )
        if status == 409:
            self._on_conflict()
            return False
        if err or parsed is None:
            self._log(f"[tg_bot] sendMessage failed: {err}")
            return False
        return True

    def _authorize_update(self, update: Any) -> tuple[str, dict[str, Any]] | None:
        if not isinstance(update, dict):
            return None
        if any(k in update for k in _REJECTED_UPDATE_KEYS):
            return None
        msg = update.get("message")
        if not isinstance(msg, dict):
            return None
        if any(k in msg for k in _FORWARD_KEYS):
            return None
        chat = msg.get("chat")
        sender = msg.get("from")
        if not isinstance(chat, dict) or not isinstance(sender, dict):
            return None
        if chat.get("type") != "private":
            return None
        if sender.get("is_bot") is not False:
            return None
        chat_id = _extract_numeric_id(chat.get("id"))
        from_id = _extract_numeric_id(sender.get("id"))
        if chat_id is None or from_id is None or chat_id != from_id:
            return None
        if chat_id not in self.allowed_chat_ids:
            return None
        return chat_id, msg

    def _is_fresh_message(self, msg: dict[str, Any]) -> bool:
        msg_date = msg.get("date")
        if isinstance(msg_date, bool) or not isinstance(msg_date, int):
            return False
        now_ts = int(self._now_fn())
        if msg_date < self.start_ts - TG_START_SKEW_SECONDS:
            return False
        if msg_date > now_ts + TG_START_SKEW_SECONDS:
            return False
        return (now_ts - msg_date) <= TG_MAX_MESSAGE_AGE_SECONDS

    def _check_user_rate_limit(self, chat_id: str) -> bool:
        now_m = self._mono_fn()
        dq = self._user_hits.setdefault(chat_id, deque())
        cutoff = now_m - TG_USER_RATE_WINDOW_SECONDS
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= TG_USER_RATE_LIMIT:
            last_warn = self._user_rate_warned.get(chat_id, -1e9)
            if (now_m - last_warn) >= TG_USER_RATE_WINDOW_SECONDS:
                self._user_rate_warned[chat_id] = now_m
                self.send_message(chat_id, "Rate limit exceeded (max 5 commands / 60s). Please wait.")
            return False
        dq.append(now_m)
        return True

    def _submit_single_flight(self, op_name: str, chat_id: str, fn: Callable[[], str]) -> bool:
        with self._executor_lock:
            if self._executor is None:
                return False
            if self._active_future is not None and not self._active_future.done():
                self.send_message(chat_id, f"Busy: /{self._active_op_name} is already running. Try again shortly.")
                return False

            def _runner() -> None:
                try:
                    reply = fn()
                except Exception as exc:
                    reply = f"/{op_name} failed: {exc}"
                self.send_message(chat_id, reply)

            self._active_op_name = op_name
            self._active_future = self._executor.submit(_runner)
            return True

    def _dispatch_command(self, chat_id: str, cmd: str, *, wait_executor: bool = False) -> None:
        if cmd == "/help":
            self.send_message(chat_id, format_help_reply())
            return
        if cmd == "/status":
            self.send_message(chat_id, format_status_reply(self.data_dir))
            return
        if cmd == "/usage":
            self.send_message(chat_id, format_usage_reply(self.data_dir))
            return

        now_m = self._mono_fn()
        if cmd == "/doctor":
            elapsed = now_m - self._last_doctor_at
            if elapsed < TG_DOCTOR_COOLDOWN_SECONDS:
                wait_s = max(1, int(TG_DOCTOR_COOLDOWN_SECONDS - elapsed + 0.999))
                self.send_message(chat_id, f"/doctor is cooling down. Retry in {wait_s}s.")
                return
            self._last_doctor_at = now_m
            submitted = self._submit_single_flight(
                "doctor",
                chat_id,
                lambda: format_doctor_reply(self.data_dir, self._sing_box_bin),
            )
            if wait_executor and submitted:
                self._wait_active_future()
            return

        if cmd == "/sync":
            elapsed = now_m - self._last_sync_at
            if elapsed < TG_SYNC_COOLDOWN_SECONDS:
                wait_s = max(1, int(TG_SYNC_COOLDOWN_SECONDS - elapsed + 0.999))
                self.send_message(chat_id, f"/sync is cooling down. Retry in {wait_s}s.")
                return
            self._last_sync_at = now_m

            def _do_sync() -> str:
                if self._sync_cb is None:
                    record_audit_event(
                        self.data_dir,
                        "telegram_sync",
                        f"tg:{chat_id}",
                        "skipped: no sync callback configured",
                    )
                    return "Sync unavailable: no sync callback configured."
                try:
                    summary = str(self._sync_cb() or "Sync completed.")
                    record_audit_event(
                        self.data_dir,
                        "telegram_sync",
                        f"tg:{chat_id}",
                        _sanitize_text(summary, self.token, self._extra_secrets)[:240],
                    )
                    return summary
                except Exception as exc:
                    err_text = _sanitize_text(str(exc), self.token, self._extra_secrets)
                    record_audit_event(
                        self.data_dir,
                        "telegram_sync",
                        f"tg:{chat_id}",
                        f"failed: {err_text[:200]}",
                    )
                    return f"Sync failed: {err_text}"

            submitted = self._submit_single_flight("sync", chat_id, _do_sync)
            if wait_executor and submitted:
                self._wait_active_future()

    def _wait_active_future(self, timeout: float = 10.0) -> None:
        with self._executor_lock:
            fut = self._active_future
        if fut is not None:
            fut.result(timeout=timeout)

    def handle_updates(self, updates: list[Any], *, wait_executor: bool = False) -> int:
        """Process a batch of Telegram updates; persist offset BEFORE dispatching commands."""
        handled = 0
        ordered: list[tuple[int, dict[str, Any]]] = []
        for item in updates:
            if not isinstance(item, dict):
                continue
            uid = item.get("update_id")
            if isinstance(uid, bool) or not isinstance(uid, int):
                continue
            ordered.append((uid, item))
        ordered.sort(key=lambda pair: pair[0])

        for uid, upd in ordered:
            if self.offset is not None and uid < self.offset:
                continue
            # Persist offset BEFORE auth/dispatch to guarantee at-most-once handling across restarts.
            if not self._persist_offset(uid + 1):
                continue

            auth = self._authorize_update(upd)
            if auth is None:
                continue
            chat_id, msg = auth
            if not self._is_fresh_message(msg):
                continue
            raw_text = msg.get("text")
            if not isinstance(raw_text, str):
                continue
            parts = raw_text.strip().split()
            if not parts:
                continue
            cmd = parts[0].split("@", 1)[0].lower()
            if cmd not in TG_ALLOWED_COMMANDS:
                continue
            if not self._check_user_rate_limit(chat_id):
                continue
            self._dispatch_command(chat_id, cmd, wait_executor=wait_executor)
            handled += 1
        return handled

    def run_iteration(
        self,
        *,
        stop_event: threading.Event | None = None,
        timeout: int = TG_POLL_TIMEOUT_SECONDS,
        wait_executor: bool = False,
    ) -> float:
        """Run one bootstrap or getUpdates poll cycle. Returns backoff seconds (>0) on error."""
        if stop_event is not None and stop_event.is_set():
            return 0.0
        if not self.allowed_chat_ids:
            return 0.0
        if not self._bootstrapped:
            return self.bootstrap()

        payload: dict[str, Any] = {
            "timeout": max(0, int(timeout)),
            "allowed_updates": ["message"],
        }
        if self.offset is not None:
            payload["offset"] = self.offset

        status, parsed, err = self._api_call(
            "getUpdates",
            payload,
            timeout=max(TG_SOCKET_TIMEOUT_SECONDS, int(timeout) + 5),
        )
        if status == 409:
            return self._on_conflict()
        if err or parsed is None:
            return self._on_error(err or "getUpdates failed")

        self._conflict_idx = 0
        self._error_idx = 0
        updates = parsed.get("result")
        if isinstance(updates, list) and updates:
            self.handle_updates(updates, wait_executor=wait_executor)
        return 0.0

    def close(self) -> None:
        with self._executor_lock:
            ex = self._executor
            self._executor = None
        if ex is not None:
            ex.shutdown(wait=False, cancel_futures=True)


def run_tg_bot_iteration(
    bot: TelegramBotOps,
    *,
    stop_event: threading.Event | None = None,
    timeout: int = TG_POLL_TIMEOUT_SECONDS,
    wait_executor: bool = False,
) -> float:
    """Convenience wrapper executing a single polling iteration on a TelegramBotOps instance."""
    return bot.run_iteration(stop_event=stop_event, timeout=timeout, wait_executor=wait_executor)


def _file_sig(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
        return (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return None


def _resolve_active_tg_config(data_dir: Path) -> tuple[str, tuple[str, ...], tuple[str, ...]] | None:
    """Return (active_token, allowed_chat_ids, extra_secrets) when bot ops is enabled and valid."""
    cfg = load_notifications_config(data_dir)
    tg = cfg.get("channels", {}).get("telegram", {})
    if not isinstance(tg, dict) or not tg.get("bot_ops_enabled", False):
        return None
    raw_ops = str(tg.get("bot_ops_token") or "").strip()
    raw_notify = str(tg.get("bot_token") or "").strip()
    raw_active = raw_ops or raw_notify
    if not raw_active:
        return None
    try:
        active_token = validate_telegram_bot_token(raw_active)
    except ValueError:
        return None
    allowed = tuple(sorted(_normalize_allowed_set(tg.get("allowed_chat_ids") or [])))
    if not allowed:
        return None
    extras = tuple(s for s in (raw_ops, raw_notify) if s and s != active_token)
    return active_token, allowed, extras


def start_tg_bot_loop(
    data_dir: Path,
    stop_event: threading.Event,
    sync_cb: Callable[[], str],
    *,
    sing_box_bin: Path | None = None,
    log_fn: Callable[[str], None] | None = None,
) -> None:
    """Watch notifications.json and run TelegramBotOps only when enabled with valid config."""
    notif_path = data_dir / NOTIFICATIONS_FILENAME
    cached_sig: tuple[int, int] | None = None
    active_key: tuple[str, tuple[str, ...]] | None = None
    bot: TelegramBotOps | None = None

    try:
        while not stop_event.is_set():
            sig = _file_sig(notif_path)
            if sig != cached_sig or (sig is None and bot is not None):
                cached_sig = sig
                resolved = _resolve_active_tg_config(data_dir) if sig is not None else None
                if resolved is None:
                    if bot is not None:
                        bot.close()
                        bot = None
                        active_key = None
                        if log_fn is not None:
                            log_fn("[tg_bot] Disabled or incomplete config; stopping polling")
                else:
                    token, allowed, extras = resolved
                    new_key = (token, allowed)
                    if new_key != active_key:
                        if bot is not None:
                            bot.close()
                        bot = TelegramBotOps(
                            data_dir,
                            token,
                            allowed,
                            sync_cb=sync_cb,
                            sing_box_bin=sing_box_bin,
                            extra_secrets=extras,
                            log_fn=log_fn,
                        )
                        active_key = new_key
                        if log_fn is not None:
                            log_fn(f"[tg_bot] Started DM-only ops bot ({len(allowed)} allowed chat id(s))")

            if bot is None:
                if stop_event.wait(timeout=5.0):
                    return
                continue

            backoff = bot.run_iteration(stop_event=stop_event, timeout=TG_POLL_TIMEOUT_SECONDS)
            if backoff > 0.0 and stop_event.wait(timeout=backoff):
                return
    finally:
        if bot is not None:
            bot.close()
