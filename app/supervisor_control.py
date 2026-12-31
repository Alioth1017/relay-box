"""Loopback authenticated HTTP control channel for supervisor reload/resync/shutdown."""

from __future__ import annotations

import hmac
import http.client
import json
import os
import secrets
import signal
import socketserver
import tempfile
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from app.platform_compat import (
    IS_WINDOWS,
    atomic_replace_retry,
    default_runtime_dir,
    open_nofollow_flags,
    reject_reparse_point,
    secure_chmod_fd,
    secure_chmod_path,
)

CONTROL_FILENAME = "relay-control.json"
VALID_ACTIONS = frozenset({"reload_singbox", "full_reload", "resync", "shutdown"})

_ACTION_TO_SIGNAL_NAME: dict[str, str] = {
    "reload_singbox": "SIGUSR1",
    "full_reload": "SIGUSR2",
    "resync": "SIGHUP",
    "shutdown": "SIGTERM",
}


def _resolve_runtime_dir(runtime_dir: Path | None = None) -> Path:
    if runtime_dir is not None:
        return runtime_dir
    env_dir = os.environ.get("RELAY_RUNTIME_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return default_runtime_dir()


def _is_shared_temp_dir(path: Path) -> bool:
    try:
        resolved = path.resolve()
        if resolved in {Path("/tmp").resolve(), Path(tempfile.gettempdir()).resolve()}:
            return True
        st = os.lstat(path)
        if not IS_WINDOWS and (st.st_mode & 0o1000):
            return True
    except OSError:
        return False
    return False


def _write_control_file(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not _is_shared_temp_dir(path.parent):
        try:
            secure_chmod_path(path.parent, 0o700, is_dir=True)
        except OSError:
            pass
    reject_reparse_point(path)
    encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    tmp_name: str | None = None
    for _ in range(8):
        candidate = path.parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
        flags = open_nofollow_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            fd = os.open(candidate, flags, 0o600)
        except FileExistsError:
            continue
        tmp_name = str(candidate)
        break
    if tmp_name is None:
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        secure_chmod_fd(fd, 0o600)
        try:
            fh = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise
        with fh:
            fh.write(encoded)
            fh.flush()
        reject_reparse_point(path)
        atomic_replace_retry(tmp_path, path)
        secure_chmod_path(path, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _read_control_file(path: Path) -> tuple[int, str] | None:
    reject_reparse_point(path)
    flags = open_nofollow_flags(os.O_RDONLY)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            raw = fh.read(8192)
    except OSError:
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    port = data.get("port")
    token = data.get("token")
    if (
        not isinstance(port, int)
        or isinstance(port, bool)
        or not (1 <= port <= 65535)
        or not isinstance(token, str)
        or not token
    ):
        return None
    return port, token


class _NoDnsThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that skips socket.getfqdn() reverse-DNS stalls on Windows."""

    daemon_threads = True

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host or "127.0.0.1")
        self.server_port = int(port)


class SupervisorControlServer:
    """Loopback-only Bearer-authenticated HTTP server replacing POSIX signals cross-platform."""

    def __init__(
        self,
        *,
        runtime_dir: Path | None = None,
        events: dict[str, threading.Event] | None = None,
        on_action: Callable[[str], Any] | None = None,
        token: str | None = None,
    ) -> None:
        self.runtime_dir = _resolve_runtime_dir(runtime_dir)
        self.control_path = self.runtime_dir / CONTROL_FILENAME
        self.token = token or secrets.token_hex(32)
        self._events = dict(events) if events is not None else {}
        self._on_action = on_action
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        control_self = self

        class _ControlHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, body: dict[str, Any], *, allow: str | None = None) -> None:
                payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                if allow is not None:
                    self.send_header("Allow", allow)
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)

            def _method_not_allowed(self) -> None:
                self._send_json(405, {"ok": False, "error": "method_not_allowed"}, allow="POST")

            def do_GET(self) -> None:
                self._method_not_allowed()

            def do_PUT(self) -> None:
                self._method_not_allowed()

            def do_DELETE(self) -> None:
                self._method_not_allowed()

            def do_PATCH(self) -> None:
                self._method_not_allowed()

            def do_HEAD(self) -> None:
                self._method_not_allowed()

            def do_OPTIONS(self) -> None:
                self._method_not_allowed()

            def do_POST(self) -> None:
                auth_header = self.headers.get("Authorization", "")
                scheme, _, presented = auth_header.partition(" ")
                if (
                    scheme.lower() != "bearer"
                    or not presented
                    or not hmac.compare_digest(presented.strip(), control_self.token)
                ):
                    self._send_json(401, {"ok": False, "error": "unauthorized"})
                    return

                clean_path = self.path.split("?", 1)[0]
                prefix = "/control/"
                if not clean_path.startswith(prefix):
                    self._send_json(404, {"ok": False, "error": "unknown_action"})
                    return
                action = clean_path[len(prefix) :]
                if action not in VALID_ACTIONS:
                    self._send_json(404, {"ok": False, "error": "unknown_action"})
                    return

                try:
                    ev = control_self._events.get(action)
                    if ev is not None:
                        ev.set()
                    if control_self._on_action is not None:
                        control_self._on_action(action)
                except Exception:
                    self._send_json(500, {"ok": False, "error": "handler_error"})
                    return

                self._send_json(200, {"ok": True, "action": action})

        return _ControlHandler

    def start(self) -> Path:
        """Bind 127.0.0.1:0, write control metadata atomically, and start the daemon thread."""
        with self._lock:
            if self._server is not None:
                return self.control_path
            server = _NoDnsThreadingHTTPServer(("127.0.0.1", 0), self._build_handler())
            server.daemon_threads = True
            port = int(server.server_address[1])
            payload = {
                "pid": os.getpid(),
                "port": port,
                "token": self.token,
            }
            try:
                _write_control_file(self.control_path, payload)
            except BaseException:
                server.server_close()
                raise
            thread = threading.Thread(
                target=server.serve_forever,
                name="supervisor-control",
                daemon=True,
            )
            self._server = server
            self._thread = thread
            self.port = port
            thread.start()
            return self.control_path

    def _cleanup_control_file(self) -> None:
        try:
            reject_reparse_point(self.control_path)
            flags = open_nofollow_flags(os.O_RDONLY)
            fd = os.open(self.control_path, flags)
            try:
                f_stat = os.fstat(fd)
                fh = os.fdopen(fd, "r", encoding="utf-8")
            except BaseException:
                os.close(fd)
                raise
            try:
                with fh:
                    data = json.loads(fh.read(8192))
            except (OSError, json.JSONDecodeError):
                return
            if not isinstance(data, dict):
                return
            owner_pid = data.get("pid")
            owner_token = data.get("token")
            if (
                owner_pid == os.getpid()
                and isinstance(owner_token, str)
                and hmac.compare_digest(owner_token, self.token)
            ):
                p_stat = os.lstat(self.control_path)
                if p_stat.st_dev == f_stat.st_dev and p_stat.st_ino == f_stat.st_ino:
                    self.control_path.unlink(missing_ok=True)
        except OSError:
            pass

    def stop(self) -> None:
        """Shut down the loopback server and unlink the control file if owned by this instance."""
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None
            self.port = 0
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except OSError:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        self._cleanup_control_file()


def _fallback_posix_signal(action: str, pid_file: Path) -> bool:
    sig_name = _ACTION_TO_SIGNAL_NAME.get(action)
    if not sig_name:
        return False
    sig = getattr(signal, sig_name, None)
    if sig is None:
        return False
    try:
        reject_reparse_point(pid_file)
        flags = open_nofollow_flags(os.O_RDONLY)
        fd = os.open(pid_file, flags)
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            raw_pid = fh.read(64).strip()
        pid = int(raw_pid)
        if pid <= 0:
            return False
        os.kill(pid, sig)
        return True
    except (OSError, ValueError):
        return False


def notify_supervisor(
    action: str,
    *,
    runtime_dir: Path | None = None,
    pid_file: Path | None = None,
    timeout: float = 2.0,
) -> bool:
    """Send a control action to the supervisor via loopback HTTP, falling back to POSIX signals."""
    if action not in VALID_ACTIONS:
        raise ValueError(f"Invalid supervisor control action: {action!r}")

    control_path = _resolve_runtime_dir(runtime_dir) / CONTROL_FILENAME
    info: tuple[int, str] | None = None
    try:
        info = _read_control_file(control_path)
    except OSError:
        info = None

    if info is not None:
        port, token = info
        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
            conn.request(
                "POST",
                f"/control/{action}",
                headers={"Authorization": f"Bearer {token}", "Content-Length": "0"},
            )
            resp = conn.getresponse()
            resp.read()
            if resp.status == 200:
                return True
            if resp.status in (401, 403, 404):
                return False
        except (OSError, http.client.HTTPException):
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

    if not IS_WINDOWS and pid_file is not None:
        return _fallback_posix_signal(action, pid_file)
    return False
