"""Container entrypoint supervisor managing sing-box, sub_server, admin_server, and periodic sync."""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from app.acme_manager import AUTO_RENEW_CHECK_INTERVAL_SECONDS, maybe_auto_renew_certificate, parse_cert_info
from app.admin_auth import ensure_admin_credentials
from app.builder import (
    load_or_create_clash_api_secret,
    print_summary,
    sync_once,
    write_secure_file,
)
from app.clash_client import get_connections as clash_get_connections
from app.clash_client import summarize_subscription_ips
from app.health_guard import HealthGuard
from app.notifier import dispatch_event_async
from app.platform_compat import (
    atomic_replace_retry,
    open_nofollow_flags,
    reject_reparse_point,
    secure_chmod_fd,
    secure_chmod_path,
    strip_windows_verbatim_prefix,
    subprocess_kwargs,
    terminate_process_gracefully,
)
from app.quota_store import TrafficCollector, enforce_subscription_governance
from app.settings import (
    get_admin_enabled,
    get_admin_host,
    get_admin_port,
    get_data_dir,
    get_log_file,
    get_pid_file,
    get_runtime_dir,
    get_sing_box_bin,
    get_state_file,
    redact_sensitive_text,
)
from app.supervisor_control import SupervisorControlServer

LOG_MAX_BYTES = 512 * 1024
LOG_KEEP_LINES = 1000

BACKOFF_STEPS = (1.0, 2.0, 5.0, 15.0)
HEALTHY_RESET_SECONDS = 60.0


def _iso_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def redact_log_line(line: str) -> str:
    """Redact secret subscription tokens, query credentials, and URL auth from log lines."""
    return redact_sensitive_text(line)


class LogTee:
    """Thread-safe logger writing to stdout and a persistent bounded ring file handle."""

    def __init__(self, log_path: Path | None = None) -> None:
        self.log_path = log_path if log_path is not None else get_log_file()
        self._lock = threading.Lock()
        self._fh: Any = None
        self._size = 0
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def _ensure_open_unlocked(self) -> None:
        if self._fh is not None:
            return
        reject_reparse_point(self.log_path)
        flags = open_nofollow_flags(os.O_WRONLY | os.O_CREAT | os.O_APPEND)
        fd = os.open(self.log_path, flags, 0o600)
        try:
            secure_chmod_fd(fd, 0o600)
            self._size = os.fstat(fd).st_size
            self._fh = os.fdopen(fd, "ab", buffering=0)
        except BaseException:
            os.close(fd)
            raise

    def _close_unlocked(self) -> None:
        fh = self._fh
        self._fh = None
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass

    def close(self) -> None:
        with self._lock:
            self._close_unlocked()

    def __del__(self) -> None:
        try:
            self._close_unlocked()
        except Exception:
            pass

    def write(self, text: str) -> None:
        safe = redact_log_line(text.rstrip("\r\n"))
        if not safe:
            return
        line = safe + "\n"
        encoded = line.encode("utf-8", errors="replace")
        with self._lock:
            sys.stdout.write(line)
            sys.stdout.flush()
            try:
                self._ensure_open_unlocked()
                if self._fh is not None:
                    self._fh.write(encoded)
                    self._size += len(encoded)
                if self._size > LOG_MAX_BYTES:
                    self._truncate_unlocked()
            except OSError:
                self._close_unlocked()

    def _truncate_unlocked(self) -> None:
        self._close_unlocked()
        try:
            lines = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            kept_lines = lines[-LOG_KEEP_LINES:]
            max_keep_bytes = LOG_MAX_BYTES // 2
            kept_rev: list[str] = []
            total_bytes = 0
            for ln in reversed(kept_lines):
                ln_bytes = len(ln.encode("utf-8", errors="replace")) + 1
                if kept_rev and (total_bytes + ln_bytes) > max_keep_bytes:
                    break
                kept_rev.append(ln)
                total_bytes += ln_bytes
            kept_rev.reverse()
            trimmed = "\n".join(kept_rev) + ("\n" if kept_rev else "")
            trimmed_bytes = trimmed.encode("utf-8", errors="replace")
            fd, tmp_name = tempfile.mkstemp(prefix=".relay.log.", dir=str(self.log_path.parent))
            tmp_path = Path(tmp_name)
            try:
                secure_chmod_fd(fd, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(trimmed_bytes)
                reject_reparse_point(self.log_path)
                try:
                    atomic_replace_retry(tmp_path, self.log_path)
                except PermissionError:
                    tmp_path.unlink(missing_ok=True)
                    with open(self.log_path, "wb") as fh:
                        fh.write(trimmed_bytes)
                self._size = len(trimmed_bytes)
            except BaseException:
                tmp_path.unlink(missing_ok=True)
        except OSError:
            self._size = 0


def _write_state(state: dict[str, Any]) -> None:
    state_file = get_state_file()
    state_file.parent.mkdir(parents=True, exist_ok=True)
    reject_reparse_point(state_file)
    fd, tmp_name = tempfile.mkstemp(prefix=".relay-state.", dir=str(state_file.parent))
    tmp_path = Path(tmp_name)
    try:
        secure_chmod_fd(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2, ensure_ascii=False)
            f.write("\n")
        reject_reparse_point(state_file)
        atomic_replace_retry(tmp_path, state_file)
    except BaseException:
        tmp_path.unlink(missing_ok=True)


def _is_sub_server_enabled(data_dir: Path) -> bool:
    """Return True unless settings.json explicitly sets sub_server_enabled to False."""
    settings_path = data_dir / "settings.json"
    if not settings_path.is_file():
        return True
    try:
        raw = json.loads(settings_path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            val = raw.get("sub_server_enabled", True)
            return bool(val) if isinstance(val, bool) else True
    except (OSError, json.JSONDecodeError):
        pass
    return True


def _validate_external_singbox_url(url: str) -> tuple[str, int]:
    """Validate that an external sing-box control URL is strictly loopback plain HTTP."""
    if not isinstance(url, str) or not url:
        raise ValueError("External sing-box URL must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in url):
        raise ValueError("External sing-box URL must not contain whitespace or control characters")
    parsed = urlsplit(url)
    if parsed.scheme != "http":
        raise ValueError("External sing-box URL must use http scheme")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("External sing-box URL must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise ValueError("External sing-box URL must not contain query or fragment")
    if parsed.path not in ("", "/"):
        raise ValueError("External sing-box URL must not contain a path")
    host = parsed.hostname
    if not host or "%" in host:
        raise ValueError("External sing-box URL must specify a loopback IP host")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"External sing-box URL host must be 127.0.0.1 or ::1, got {host!r}") from exc
    if str(addr) not in ("127.0.0.1", "::1"):
        raise ValueError(f"External sing-box URL host must be 127.0.0.1 or ::1, got {host!r}")
    port = parsed.port
    if port is None or not (1 <= port <= 65535):
        raise ValueError("External sing-box URL must specify a valid port (1..65535)")
    return (str(addr), int(port))


class SingBoxRunner(Protocol):
    """Protocol implemented by both ManagedProcess and ExternalSingBoxRunner."""

    @property
    def pid(self) -> int | None: ...

    def start(self) -> None: ...

    def stop(self, timeout: float = 5.0) -> None: ...

    def restart(self, timeout: float = 5.0) -> None: ...

    def poll_and_recover(self) -> None: ...


class ExternalSingBoxRunner:
    """Controls a privileged sing-box daemon over loopback Bearer-authenticated HTTP."""

    def __init__(self, url: str, token: str, logger: Any) -> None:
        self._host, self._port = _validate_external_singbox_url(url)
        clean_token = str(token or "").strip()
        if not clean_token or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in clean_token):
            raise ValueError("External sing-box token must be non-empty without whitespace or control chars")
        self._token = clean_token
        self.url = url
        self.logger = logger
        self._pid: int | None = None
        self._lock = threading.Lock()

    @property
    def pid(self) -> int | None:
        with self._lock:
            return self._pid

    def _update_pid_from_payload(self, data: Any) -> None:
        if not isinstance(data, dict):
            return
        raw_pid = data.get("pid")
        running = data.get("running")
        if running is False:
            new_pid: int | None = None
        elif isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0:
            new_pid = raw_pid
        else:
            new_pid = None
        with self._lock:
            self._pid = new_pid

    def _request(self, method: str, path: str, timeout: float) -> dict[str, Any]:
        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection(self._host, self._port, timeout=timeout)
            headers = {"Authorization": f"Bearer {self._token}"}
            if method == "POST":
                headers["Content-Length"] = "0"
            conn.request(method, path, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(65536)
            if not (200 <= resp.status < 300):
                raise RuntimeError(
                    f"External sing-box {method} {path} returned HTTP {resp.status}"
                )
            data = json.loads(raw.decode("utf-8")) if raw else {}
            if not isinstance(data, dict):
                return {}
            self._update_pid_from_payload(data)
            return data
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

    def start(self) -> None:
        self.logger.write(f"[supervisor] Starting external sing-box via {self.url}")
        self._request("POST", "/singbox/start", timeout=15.0)

    def stop(self, timeout: float = 5.0) -> None:
        self.logger.write(f"[supervisor] Stopping external sing-box via {self.url}")
        try:
            self._request("POST", "/singbox/stop", timeout=max(float(timeout) + 5.0, 10.0))
        except (OSError, http.client.HTTPException, RuntimeError, ValueError) as exc:
            self.logger.write(f"[supervisor] WARNING: external sing-box stop failed: {exc}")
        finally:
            with self._lock:
                self._pid = None

    def restart(self, timeout: float = 5.0) -> None:
        self.logger.write(f"[supervisor] Restarting external sing-box via {self.url}")
        self._request("POST", "/singbox/restart", timeout=15.0)

    def poll_and_recover(self) -> None:
        try:
            self._request("GET", "/singbox/status", timeout=2.0)
        except (OSError, http.client.HTTPException, RuntimeError, ValueError) as exc:
            self.logger.write(f"[supervisor] WARNING: external sing-box status check failed: {exc}")


class ManagedProcess:
    """Supervises a single child process with stdout teeing and exponential restart backoff."""

    def __init__(self, name: str, cmd: list[str], cwd: Path, logger: LogTee) -> None:
        self.name = name
        self.cmd = cmd
        self.cwd = cwd
        self.logger = logger
        self.proc: subprocess.Popen[str] | None = None
        self.started_at = 0.0
        self.next_start_at = 0.0
        self.backoff_idx = 0
        self._reader: threading.Thread | None = None

    @property
    def pid(self) -> int | None:
        if self.proc is not None and self.proc.poll() is None:
            return int(self.proc.pid)
        return None

    def is_running(self) -> bool:
        return self.pid is not None

    def _stream_output(self, proc: subprocess.Popen[str]) -> None:
        if proc.stdout is None:
            return
        try:
            for raw in proc.stdout:
                self.logger.write(raw)
        except (ValueError, OSError):
            pass
        finally:
            try:
                proc.stdout.close()
            except OSError:
                pass

    def start(self) -> None:
        self.logger.write(f"[supervisor] Starting {self.name}: {' '.join(self.cmd)}")
        proc = subprocess.Popen(
            self.cmd,
            cwd=str(self.cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            **subprocess_kwargs(new_process_group=True),
        )
        self.proc = proc
        self.started_at = time.monotonic()
        reader = threading.Thread(
            target=self._stream_output,
            args=(proc,),
            name=f"log-{self.name}",
            daemon=True,
        )
        reader.start()
        self._reader = reader

    def stop(self, timeout: float = 5.0) -> None:
        proc = self.proc
        if proc is None:
            return
        if proc.poll() is None:
            self.logger.write(f"[supervisor] Stopping {self.name} (pid={proc.pid})")
            terminate_process_gracefully(proc, timeout=timeout)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        self.proc = None

    def restart(self, timeout: float = 5.0) -> None:
        self.stop(timeout=timeout)
        self.backoff_idx = 0
        self.next_start_at = 0.0
        self.start()

    def poll_and_recover(self) -> None:
        now = time.monotonic()
        if self.proc is None:
            if now >= self.next_start_at:
                self.start()
            return

        code = self.proc.poll()
        if code is None:
            return

        uptime = now - self.started_at
        if uptime >= HEALTHY_RESET_SECONDS:
            self.backoff_idx = 0
        delay = BACKOFF_STEPS[min(self.backoff_idx, len(BACKOFF_STEPS) - 1)]
        self.backoff_idx = min(self.backoff_idx + 1, len(BACKOFF_STEPS) - 1)
        self.logger.write(
            f"[supervisor] {self.name} exited with code {code} after {uptime:.1f}s; "
            f"restarting in {delay:.0f}s"
        )
        self.proc = None
        self.next_start_at = now + delay


def _ensure_data_dirs(data_dir: Path) -> None:
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        cache_dir = data_dir / "cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        certs_dir = data_dir / "certs"
        certs_dir.mkdir(parents=True, exist_ok=True)
        for d in (cache_dir, certs_dir):
            try:
                secure_chmod_path(d, 0o700, is_dir=True)
            except OSError:
                pass
        probe_fd, probe_name = tempfile.mkstemp(prefix=".write-check.", dir=str(data_dir))
        try:
            os.close(probe_fd)
        finally:
            Path(probe_name).unlink(missing_ok=True)
    except PermissionError as exc:
        sys.stderr.write(
            f"[supervisor] ERROR: Data directory '{data_dir}' is not writable ({exc}). "
            "If running with docker-compose.hardened.yml (UID/GID 10001:10001), run:\n"
            "  chown -R 10001:10001 ./data\n"
        )
        sys.stderr.flush()
        raise


def main() -> int:
    os.umask(0o077)
    data_dir = get_data_dir()
    sing_box_bin = get_sing_box_bin()
    admin_enabled = get_admin_enabled()
    admin_host = get_admin_host()
    admin_port = get_admin_port()
    pid_file = get_pid_file()
    state_file = get_state_file()
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        _ensure_data_dirs(data_dir)
    except PermissionError:
        return 1
    logger = LogTee()

    # Initialize admin credentials whenever admin console is enabled.
    if admin_enabled:
        creds = ensure_admin_credentials(data_dir)
        if creds["source"] == "generated":
            logger.write(
                f"[supervisor] Generated initial admin password -> {data_dir / 'admin_password.txt'} (0600)"
            )
        elif creds["source"] == "env":
            logger.write("[supervisor] Admin console password loaded from ADMIN_PASSWORD env var")

    settings_path = data_dir / "settings.json"
    repo_root = Path(strip_windows_verbatim_prefix(Path(__file__).resolve().parent.parent))
    py_exe = strip_windows_verbatim_prefix(sys.executable)

    state: dict[str, Any] = {
        "supervisor_pid": os.getpid(),
        "setup_mode": not settings_path.is_file(),
        "admin_enabled": admin_enabled,
        "admin_port": admin_port,
        "sing_box_pid": None,
        "sub_server_pid": None,
        "admin_server_pid": None,
        "last_sync_at": None,
        "last_sync_ok": None,
        "last_sync_error": "",
        "cache_fallback_tags": [],
    }

    sync_interval_min = 60

    def _emit_sync_summary(res) -> None:
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            print_summary(res)
        for line in buf.getvalue().splitlines():
            logger.write(line)

    if not state["setup_mode"]:
        logger.write(f"[supervisor] Initializing relay (data_dir={data_dir}, sing_box={sing_box_bin})")
        try:
            result = sync_once(data_dir, sing_box_bin)
            _emit_sync_summary(result)
            sync_interval_min = int(result.settings.get("sync_interval_minutes", 60))
            state["last_sync_at"] = _iso_now()
            state["last_sync_ok"] = True
            state["last_sync_error"] = ""
            state["cache_fallback_tags"] = list(result.cache_fallback_tags)
        except Exception as exc:
            logger.write(f"[supervisor] Initial sync failed: {exc}")
            state["last_sync_at"] = _iso_now()
            state["last_sync_ok"] = False
            state["last_sync_error"] = str(exc)
            # If no prior valid config exists, keep admin UI alive in setup mode so user can fix it.
            if not (data_dir / "config.json").is_file() or not (data_dir / "public_inbound.json").is_file():
                if admin_enabled:
                    logger.write("[supervisor] Entering Setup Mode because no valid config.json exists yet")
                    state["setup_mode"] = True
                else:
                    return 1
    else:
        if not admin_enabled:
            logger.write(
                f"[supervisor] Error: {settings_path} not found and ADMIN_ENABLED=false."
            )
            return 1
        logger.write(
            f"[supervisor] {settings_path} not found; starting in Web Setup Mode on {admin_host}:{admin_port}"
        )

    write_secure_file(pid_file, f"{os.getpid()}\n")

    stop_event = threading.Event()
    restart_sb_event = threading.Event()
    full_reload_event = threading.Event()
    resync_event = threading.Event()
    state_lock = threading.Lock()

    def _on_stop(_signum: int, _frame) -> None:
        stop_event.set()

    def _on_usr1(_signum: int, _frame) -> None:
        restart_sb_event.set()

    def _on_usr2(_signum: int, _frame) -> None:
        full_reload_event.set()

    def _on_hup(_signum: int, _frame) -> None:
        resync_event.set()

    for _sig_name, _handler in (
        ("SIGTERM", _on_stop),
        ("SIGINT", _on_stop),
        ("SIGUSR1", _on_usr1),
        ("SIGUSR2", _on_usr2),
        ("SIGHUP", _on_hup),
    ):
        _sig = getattr(signal, _sig_name, None)
        if _sig is not None:
            try:
                signal.signal(_sig, _handler)
            except (OSError, ValueError):
                pass

    control_server = SupervisorControlServer(
        runtime_dir=get_runtime_dir(),
        events={
            "reload_singbox": restart_sb_event,
            "full_reload": full_reload_event,
            "resync": resync_event,
            "shutdown": stop_event,
        },
    )
    try:
        control_server.start()
    except OSError as exc:
        logger.write(f"[supervisor] WARNING: Failed to start control server: {exc}")

    if os.environ.get("RELAY_STDIN_EOF_EXIT") == "1":
        def _stdin_eof_watcher() -> None:
            try:
                stdin_buf = getattr(sys.stdin, "buffer", None)
                if stdin_buf is None:
                    return
                while True:
                    chunk = stdin_buf.read(1)
                    if chunk == b"":
                        break
            except (OSError, ValueError):
                pass
            logger.write("[supervisor] stdin reached EOF; initiating shutdown")
            stop_event.set()

        threading.Thread(
            target=_stdin_eof_watcher,
            name="stdin-eof-watcher",
            daemon=True,
        ).start()

    ext_sb_url = os.environ.get("RELAY_EXTERNAL_SINGBOX_URL", "").strip()
    ext_sb_token = os.environ.get("RELAY_EXTERNAL_SINGBOX_TOKEN", "").strip()
    sing_box_proc: SingBoxRunner
    if bool(ext_sb_url) != bool(ext_sb_token):
        raise ValueError(
            "Both RELAY_EXTERNAL_SINGBOX_URL and RELAY_EXTERNAL_SINGBOX_TOKEN must be set together"
        )
    if ext_sb_url and ext_sb_token:
        sing_box_proc = ExternalSingBoxRunner(ext_sb_url, ext_sb_token, logger=logger)
        logger.write(f"[supervisor] Using external sing-box runner at {ext_sb_url}")
    else:
        sing_box_proc = ManagedProcess(
            "sing-box",
            [str(sing_box_bin), "run", "-c", str(data_dir / "config.json")],
            cwd=data_dir,
            logger=logger,
        )
    sub_server_proc = ManagedProcess(
        "sub_server",
        [py_exe, "-m", "app.sub_server", "--data-dir", str(data_dir)],
        cwd=repo_root,
        logger=logger,
    )
    admin_server_proc = ManagedProcess(
        "admin_server",
        [
            py_exe,
            "-m",
            "app.admin_server",
            "--data-dir",
            str(data_dir),
            "--host",
            admin_host,
            "--port",
            str(admin_port),
        ],
        cwd=repo_root,
        logger=logger,
    )

    last_state_json: str | None = None

    def _flush_state() -> None:
        nonlocal last_state_json
        with state_lock:
            state["sing_box_pid"] = sing_box_proc.pid
            state["sub_server_pid"] = sub_server_proc.pid
            state["admin_server_pid"] = admin_server_proc.pid if admin_enabled else None
            serialized = json.dumps(state, sort_keys=True, ensure_ascii=False)
            if serialized == last_state_json:
                return
            _write_state(dict(state))
            last_state_json = serialized

    def _run_sync_and_maybe_reload() -> None:
        nonlocal sync_interval_min
        with state_lock:
            if state["setup_mode"]:
                return
        try:
            res = sync_once(data_dir, sing_box_bin)
            _emit_sync_summary(res)
            with state_lock:
                sync_interval_min = int(res.settings.get("sync_interval_minutes", 60))
                state["last_sync_at"] = _iso_now()
                state["last_sync_ok"] = True
                state["last_sync_error"] = ""
                state["cache_fallback_tags"] = list(res.cache_fallback_tags)
            if res.cache_fallback_tags:
                tags_str = ", ".join(res.cache_fallback_tags)
                dispatch_event_async(
                    data_dir,
                    "sync_fallback",
                    "Subscription fallback to cache",
                    f"Regions using cached nodes: {tags_str}",
                    dedupe_key=tags_str,
                )
            if res.changed:
                logger.write("[supervisor] config.json changed; scheduling sing-box restart")
                restart_sb_event.set()
        except Exception as exc:
            logger.write(f"[supervisor] Sync failed: {exc}")
            dispatch_event_async(
                data_dir,
                "sync_failed",
                "Subscription sync failed",
                str(exc),
            )
            with state_lock:
                state["last_sync_at"] = _iso_now()
                state["last_sync_ok"] = False
                state["last_sync_error"] = str(exc)

    def _sync_loop() -> None:
        while not stop_event.is_set():
            with state_lock:
                interval = sync_interval_min
                in_setup = bool(state["setup_mode"])
            if in_setup or interval <= 0:
                if resync_event.wait(timeout=1.0):
                    resync_event.clear()
                    if not stop_event.is_set():
                        _run_sync_and_maybe_reload()
                continue

            cycle_start = time.monotonic()
            triggered = False
            while not stop_event.is_set():
                with state_lock:
                    cur_interval = sync_interval_min
                    cur_setup = bool(state["setup_mode"])
                if cur_setup or cur_interval <= 0:
                    break
                if (time.monotonic() - cycle_start) >= (cur_interval * 60.0):
                    triggered = True
                    break
                if resync_event.wait(timeout=1.0):
                    resync_event.clear()
                    triggered = True
                    break
            if stop_event.is_set():
                break
            if triggered:
                _run_sync_and_maybe_reload()

    def _tls_renew_loop() -> None:
        # Delay initial check so startup sync and admin console settle first.
        if stop_event.wait(timeout=60.0):
            return
        while not stop_event.is_set():
            with state_lock:
                in_setup = bool(state["setup_mode"])
            if not in_setup:
                try:
                    res = maybe_auto_renew_certificate(data_dir, log_fn=logger.write)
                    if res.get("action") == "renewed":
                        logger.write("[supervisor] TLS certificate auto-renewal succeeded")
                    elif res.get("action") == "failed":
                        err = (res.get("job") or {}).get("error") or "unknown error"
                        logger.write(f"[supervisor] TLS certificate auto-renewal failed: {err}")
                        dispatch_event_async(
                            data_dir,
                            "cert_renew_failed",
                            "TLS auto-renewal failed",
                            err,
                        )
                    elif res.get("action") == "skipped":
                        cert_info = parse_cert_info(data_dir)
                        days_left = cert_info.get("days_left")
                        if cert_info.get("installed") and isinstance(days_left, int) and days_left <= 30:
                            dispatch_event_async(
                                data_dir,
                                "cert_expiring",
                                "TLS certificate expiring soon",
                                f"Certificate expires in {days_left} day(s) (auto-renew skipped: {res.get('reason')}).",
                                dedupe_key=f"exp-{days_left}",
                            )
                except Exception as exc:
                    logger.write(f"[supervisor] TLS auto-renewal check error: {exc}")
            if stop_event.wait(timeout=AUTO_RENEW_CHECK_INTERVAL_SECONDS):
                return

    collector = TrafficCollector()

    def _file_sig(path: Path) -> tuple[int, int] | None:
        try:
            st = path.stat()
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def _telemetry_loop() -> None:
        cached_settings_sig: tuple[int, int] | None = None
        cached_clash_port = 0
        cached_secret_sig: tuple[int, int] | None = None
        cached_clash_secret = ""
        clash_secret_path = data_dir / "clash_api.json"
        if stop_event.wait(timeout=10.0):
            return
        while not stop_event.is_set():
            with state_lock:
                in_setup = bool(state["setup_mode"])
            if not in_setup:
                try:
                    s_sig = _file_sig(settings_path)
                    if s_sig != cached_settings_sig:
                        from app.settings import load_settings

                        s = load_settings(settings_path)
                        cached_clash_port = int(s.get("clash_api_port", 0) or 0)
                        cached_settings_sig = s_sig
                    if cached_clash_port > 0:
                        c_sig = _file_sig(clash_secret_path)
                        if c_sig != cached_secret_sig or not cached_clash_secret:
                            cached_clash_secret = load_or_create_clash_api_secret(data_dir)
                            cached_secret_sig = _file_sig(clash_secret_path)
                        snap = clash_get_connections(cached_clash_port, cached_clash_secret)
                        collector.record_connections_snapshot(data_dir, snap)
                        try:
                            pub_file = data_dir / "public_inbound.json"
                            if pub_file.is_file():
                                pub_obj = json.loads(pub_file.read_text(encoding="utf-8"))
                                ip_summary = summarize_subscription_ips(snap)
                                for sub in pub_obj.get("subscriptions") or []:
                                    if not isinstance(sub, dict) or not sub.get("enabled", True):
                                        continue
                                    sid = str(sub.get("id") or "")
                                    max_ips = int(sub.get("max_online_ips") or 0)
                                    cur_count = int((ip_summary.get(sid) or {}).get("online_ip_count") or 0)
                                    if sid and max_ips > 0 and cur_count > max_ips:
                                        sub_name = str(sub.get("name") or sid)
                                        dispatch_event_async(
                                            data_dir,
                                            "sub_ip_limit",
                                            f"Subscription '{sub_name}' online IP limit exceeded",
                                            f"Subscription '{sub_name}' ({sid}) online IPs exceeded limit: {cur_count}/{max_ips}",
                                            dedupe_key=f"sub_ip_limit:{sid}",
                                        )
                        except Exception:
                            pass
                except Exception:
                    pass
                try:
                    disabled = enforce_subscription_governance(data_dir, sing_box_bin)
                    if disabled:
                        ids = ", ".join(f"{e['id']}({e['reason']})" for e in disabled)
                        logger.write(f"[supervisor] Auto-paused subscriptions: {ids}; reloading sing-box")
                        restart_sb_event.set()
                except Exception as exc:
                    logger.write(f"[supervisor] Governance check error: {exc}")
            if stop_event.wait(timeout=60.0):
                return

    health_guard = HealthGuard()

    def _failover_loop() -> None:
        cached_settings_sig: tuple[int, int] | None = None
        cached_settings: dict[str, Any] | None = None
        cached_secret_sig: tuple[int, int] | None = None
        cached_clash_secret = ""
        clash_secret_path = data_dir / "clash_api.json"
        if stop_event.wait(timeout=20.0):
            return
        while not stop_event.is_set():
            sleep_sec = 60.0
            with state_lock:
                in_setup = bool(state["setup_mode"])
            if not in_setup:
                try:
                    s_sig = _file_sig(settings_path)
                    if s_sig != cached_settings_sig or cached_settings is None:
                        from app.settings import load_settings

                        cached_settings = load_settings(settings_path)
                        cached_settings_sig = s_sig
                    if cached_settings is not None:
                        sleep_sec = float(max(15, int(cached_settings.get("failover_interval_seconds", 60) or 60)))
                        clash_port = int(cached_settings.get("clash_api_port", 0) or 0)
                        if cached_settings.get("failover_enabled") and clash_port > 0:
                            c_sig = _file_sig(clash_secret_path)
                            if c_sig != cached_secret_sig or not cached_clash_secret:
                                cached_clash_secret = load_or_create_clash_api_secret(data_dir)
                                cached_secret_sig = _file_sig(clash_secret_path)
                            health_guard.check_once(
                                data_dir,
                                cached_settings,
                                cached_clash_secret,
                                log_fn=logger.write,
                            )
                except Exception as exc:
                    logger.write(f"[health_guard] Check error: {exc}")
            if stop_event.wait(timeout=sleep_sec):
                return

    def _backup_sync_loop() -> None:
        if stop_event.wait(timeout=90.0):
            return
        while not stop_event.is_set():
            with state_lock:
                in_setup = bool(state["setup_mode"])
            if not in_setup:
                try:
                    from app.backup_sync import build_backup_snapshot, maybe_run_scheduled_backup

                    res = maybe_run_scheduled_backup(
                        data_dir,
                        lambda: build_backup_snapshot(data_dir),
                        log_fn=logger.write,
                    )
                    if res.get("action") == "failed":
                        dispatch_event_async(
                            data_dir,
                            "backup_failed",
                            "Scheduled encrypted backup failed",
                            str(res.get("error") or "unknown error"),
                        )
                except Exception as exc:
                    logger.write(f"[backup_sync] Loop error: {exc}")
            if stop_event.wait(timeout=1800.0):
                return

    def _get_sing_box_stop_timeout() -> float:
        try:
            if settings_path.is_file():
                from app.settings import load_settings

                if bool(load_settings(settings_path).get("tun_enabled", False)):
                    return 10.0
        except Exception:
            pass
        return 5.0

    def _federation_loop() -> None:
        fed_path = data_dir / "federation.json"
        if stop_event.wait(timeout=30.0):
            return
        last_sync_mono = 0.0
        while not stop_event.is_set():
            sleep_sec = 60.0
            try:
                if fed_path.is_file():
                    from app.federation import load_federation_config, sync_federation

                    fed_cfg = load_federation_config(data_dir)
                    if fed_cfg.get("enabled", False):
                        interval_sec = max(300.0, float(fed_cfg.get("poll_interval_minutes", 15)) * 60.0)
                        now_mono = time.monotonic()
                        if last_sync_mono == 0.0 or (now_mono - last_sync_mono) >= interval_sec:
                            res = sync_federation(data_dir, allow_empty=True)
                            last_sync_mono = time.monotonic()
                            logger.write(
                                f"[federation] Sync complete: ok={res['ok']}, total_nodes={res['total_nodes']}, "
                                f"peer_nodes={res['peer_nodes']}"
                            )
            except Exception as exc:
                logger.write(f"[federation] Loop error: {exc}")
            if stop_event.wait(timeout=sleep_sec):
                return

    def _tg_bot_loop() -> None:
        from app.tg_bot import start_tg_bot_loop

        def _sync_cb() -> str:
            with state_lock:
                if state["setup_mode"]:
                    return "Sync skipped: relay is in setup mode."
            _run_sync_and_maybe_reload()
            with state_lock:
                ok = state.get("last_sync_ok")
                err = str(state.get("last_sync_error") or "")
                fallbacks = list(state.get("cache_fallback_tags") or [])
            if ok:
                if fallbacks:
                    return f"Sync OK (cache fallback: {', '.join(fallbacks)})"
                return "Sync OK."
            return f"Sync failed: {err}" if err else "Sync failed."

        start_tg_bot_loop(
            data_dir,
            stop_event,
            _sync_cb,
            sing_box_bin=sing_box_bin,
            log_fn=logger.write,
        )

    if admin_enabled:
        admin_server_proc.start()
    if not state["setup_mode"]:
        if os.environ.get("RELAY_SKIP_INITIAL_CORE_START") != "1":
            sing_box_proc.start()
        if _is_sub_server_enabled(data_dir):
            sub_server_proc.start()
    _flush_state()

    sync_thread = threading.Thread(target=_sync_loop, name="sync-loop", daemon=True)
    sync_thread.start()
    tls_renew_thread = threading.Thread(target=_tls_renew_loop, name="tls-renew-loop", daemon=True)
    tls_renew_thread.start()
    telemetry_thread = threading.Thread(target=_telemetry_loop, name="telemetry-loop", daemon=True)
    telemetry_thread.start()
    failover_thread = threading.Thread(target=_failover_loop, name="failover-loop", daemon=True)
    failover_thread.start()
    backup_sync_thread = threading.Thread(target=_backup_sync_loop, name="backup-sync-loop", daemon=True)
    backup_sync_thread.start()
    federation_thread = threading.Thread(target=_federation_loop, name="federation-loop", daemon=True)
    federation_thread.start()
    tg_bot_thread = threading.Thread(target=_tg_bot_loop, name="tg-bot-loop", daemon=True)
    tg_bot_thread.start()

    try:
        while not stop_event.is_set():
            if full_reload_event.is_set():
                full_reload_event.clear()
                if (
                    (data_dir / "settings.json").is_file()
                    and (data_dir / "config.json").is_file()
                    and (data_dir / "public_inbound.json").is_file()
                ):
                    with state_lock:
                        was_setup = bool(state["setup_mode"])
                        state["setup_mode"] = False
                        state["last_sync_at"] = _iso_now()
                        state["last_sync_ok"] = True
                        state["last_sync_error"] = ""
                    try:
                        from app.settings import load_settings

                        s = load_settings(data_dir / "settings.json")
                        with state_lock:
                            sync_interval_min = int(s.get("sync_interval_minutes", 60))
                    except Exception:
                        pass
                    if was_setup:
                        logger.write("[supervisor] Exiting Setup Mode; starting sing-box and sub_server")
                    else:
                        logger.write("[supervisor] Full reload requested; restarting sing-box and sub_server")
                    sing_box_proc.restart(timeout=_get_sing_box_stop_timeout())
                    if _is_sub_server_enabled(data_dir):
                        sub_server_proc.restart()
                    else:
                        sub_server_proc.stop()
                    _flush_state()

            if restart_sb_event.is_set():
                restart_sb_event.clear()
                with state_lock:
                    in_setup = bool(state["setup_mode"])
                if not in_setup:
                    try:
                        from app.settings import load_settings

                        s = load_settings(data_dir / "settings.json")
                        with state_lock:
                            sync_interval_min = int(s.get("sync_interval_minutes", 60))
                    except Exception:
                        pass
                    with state_lock:
                        state["last_sync_at"] = _iso_now()
                        state["last_sync_ok"] = True
                        state["last_sync_error"] = ""
                    sing_box_proc.restart(timeout=_get_sing_box_stop_timeout())
                    if not _is_sub_server_enabled(data_dir) and sub_server_proc.is_running():
                        sub_server_proc.stop()
                    _flush_state()

            if admin_enabled:
                admin_server_proc.poll_and_recover()
            with state_lock:
                in_setup = bool(state["setup_mode"])
            if not in_setup:
                sing_box_proc.poll_and_recover()
                if _is_sub_server_enabled(data_dir):
                    sub_server_proc.poll_and_recover()

            _flush_state()
            stop_event.wait(timeout=0.5)
    finally:
        control_server.stop()
        admin_server_proc.stop()
        sub_server_proc.stop()
        sing_box_proc.stop(timeout=_get_sing_box_stop_timeout())
        for p in (pid_file, state_file):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        logger.write("[supervisor] Shutdown complete")
        logger.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
