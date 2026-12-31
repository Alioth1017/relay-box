"""Cross-platform OS compatibility primitives for POSIX and Windows (stdlib only)."""

from __future__ import annotations

import ctypes
import errno
import importlib
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

IS_WINDOWS = sys.platform == "win32"
CREATE_NO_WINDOW = int(getattr(subprocess, "CREATE_NO_WINDOW", 0))
CREATE_NEW_PROCESS_GROUP = int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))

_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_SDDL_REVISION_1 = 1
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
_LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
_ERROR_ACCESS_DENIED = 5
_ERROR_SHARING_VIOLATION = 32
_ERROR_LOCK_VIOLATION = 33
_ERROR_IO_PENDING = 997
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259
_FILE_ATTRIBUTE_REPARSE_POINT = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))


class _WinOverlapped(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", ctypes.c_uint32),
        ("OffsetHigh", ctypes.c_uint32),
        ("hEvent", ctypes.c_void_p),
    ]


class _WinSidAndAttributes(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", ctypes.c_uint32),
    ]


class _WinTokenUser(ctypes.Structure):
    _fields_ = [
        ("User", _WinSidAndAttributes),
    ]


def _get_windll() -> Any:
    return getattr(ctypes, "windll", None)


def _get_win_kernel32() -> Any | None:
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None
    try:
        return win_dll("kernel32", use_last_error=True)
    except OSError:
        return None


def _get_win_last_error() -> int:
    get_last_err = getattr(ctypes, "get_last_error", None)
    if callable(get_last_err):
        return int(get_last_err())
    return 0


def _extract_fd(fh: Any) -> int:
    if isinstance(fh, int):
        return fh
    return int(fh.fileno())


def subprocess_kwargs(*, new_process_group: bool = False) -> dict[str, Any]:
    """Return platform-specific kwargs for subprocess.run/Popen (hides consoles on Windows)."""
    if IS_WINDOWS:
        flags = CREATE_NO_WINDOW
        if new_process_group:
            flags |= CREATE_NEW_PROCESS_GROUP
        if flags:
            return {"creationflags": flags}
    return {}


def secure_chmod_fd(fd: int, mode: int) -> None:
    """Apply POSIX mode bits to an open file descriptor; safe no-op on Windows."""
    if IS_WINDOWS:
        return
    fchmod = getattr(os, "fchmod", None)
    if callable(fchmod):
        fchmod(fd, mode)
    elif os.chmod in os.supports_fd:
        os.chmod(fd, mode)


def _current_windows_user_sid() -> str | None:
    windll = _get_windll()
    if windll is None:
        return None
    kernel32 = windll.kernel32
    advapi32 = windll.advapi32

    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    advapi32.OpenProcessToken.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.OpenProcessToken.restype = ctypes.c_int
    advapi32.GetTokenInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi32.GetTokenInformation.restype = ctypes.c_int
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.ConvertSidToStringSidW.restype = ctypes.c_int

    token = ctypes.c_void_p()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        return None
    try:
        needed = ctypes.c_uint32(0)
        advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            return None
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, _TOKEN_USER, buf, needed.value, ctypes.byref(needed)):
            return None
        token_user = _WinTokenUser.from_buffer(buf)
        if not token_user.User.Sid:
            return None
        sid_ptr = ctypes.c_void_p()
        if not advapi32.ConvertSidToStringSidW(token_user.User.Sid, ctypes.byref(sid_ptr)):
            return None
        try:
            sid_str = ctypes.wstring_at(sid_ptr)
            return sid_str or None
        finally:
            if sid_ptr.value:
                kernel32.LocalFree(sid_ptr)
    finally:
        if token.value:
            kernel32.CloseHandle(token)


def _apply_windows_protected_dacl(path: Path, *, is_dir: bool) -> None:
    windll = _get_windll()
    if windll is None:
        return
    sid_str = _current_windows_user_sid()
    if not sid_str:
        return

    kernel32 = windll.kernel32
    advapi32 = windll.advapi32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int
    advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_int),
    ]
    advapi32.GetSecurityDescriptorDacl.restype = ctypes.c_int
    advapi32.SetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_int,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.SetNamedSecurityInfoW.restype = ctypes.c_uint32

    sddl = (
        f"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid_str})"
        if is_dir
        else f"D:P(A;;FA;;;SY)(A;;FA;;;{sid_str})"
    )

    sd_ptr = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, _SDDL_REVISION_1, ctypes.byref(sd_ptr), None
    ):
        return
    try:
        dacl_present = ctypes.c_int(0)
        dacl_defaulted = ctypes.c_int(0)
        dacl_ptr = ctypes.c_void_p()
        if not advapi32.GetSecurityDescriptorDacl(
            sd_ptr, ctypes.byref(dacl_present), ctypes.byref(dacl_ptr), ctypes.byref(dacl_defaulted)
        ):
            return
        if not dacl_present.value:
            return
        sec_info = _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION
        advapi32.SetNamedSecurityInfoW(
            str(path), _SE_FILE_OBJECT, sec_info, None, None, dacl_ptr, None
        )
    finally:
        if sd_ptr.value:
            kernel32.LocalFree(sd_ptr)


def secure_chmod_path(path: Path, mode: int, *, is_dir: bool = False) -> None:
    """Restrict file/directory permissions via chmod on POSIX or protected NTFS DACL on Windows."""
    if not isinstance(path, (Path, str)):
        raise TypeError(f"Expected Path or str, got {type(path).__name__}")
    target = Path(path)
    if IS_WINDOWS:
        try:
            _apply_windows_protected_dacl(target, is_dir=is_dir)
        except OSError:
            pass
        return
    os.chmod(target, mode)


def open_nofollow_flags(base_flags: int) -> int:
    """OR os.O_NOFOLLOW into open() flags when supported by the platform."""
    return base_flags | int(getattr(os, "O_NOFOLLOW", 0))


def reject_reparse_point(path: Path) -> None:
    """Raise OSError(ELOOP) if path is a symlink (POSIX) or reparse point (Windows)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if IS_WINDOWS:
        attrs = int(getattr(st, "st_file_attributes", 0))
        if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError(errno.ELOOP, f"Refusing reparse point/symlink: {path}")
        return
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"Refusing reparse point/symlink: {path}")


def atomic_replace_retry(
    src: Path,
    dst: Path,
    *,
    retries: int = 6,
    base_delay: float = 0.015,
) -> None:
    """Atomically replace dst with src, retrying transient Windows AV/sharing locks."""
    if not IS_WINDOWS:
        os.replace(src, dst)
        return
    max_retries = max(0, int(retries))
    for attempt in range(max_retries + 1):
        try:
            os.replace(src, dst)
            return
        except (PermissionError, OSError) as exc:
            winerror = getattr(exc, "winerror", None)
            retryable = isinstance(exc, PermissionError) or winerror in (
                _ERROR_ACCESS_DENIED,
                _ERROR_SHARING_VIOLATION,
            )
            if not retryable or attempt >= max_retries:
                raise
            time.sleep(base_delay * (2**attempt))


def acquire_file_lock(fh: Any, *, nonblocking: bool = False) -> None:
    """Acquire an exclusive advisory lock on a file object or fd (POSIX flock / Win32 LockFileEx)."""
    fd = _extract_fd(fh)
    if not IS_WINDOWS:
        fcntl_mod = importlib.import_module("fcntl")
        flags = fcntl_mod.LOCK_EX | (fcntl_mod.LOCK_NB if nonblocking else 0)
        fcntl_mod.flock(fd, flags)
        return

    kernel32 = _get_win_kernel32()
    if kernel32 is None:
        raise OSError(errno.ENOSYS, "Windows kernel32 unavailable for file locking")
    msvcrt_mod = importlib.import_module("msvcrt")
    handle = msvcrt_mod.get_osfhandle(fd)
    kernel32.LockFileEx.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(_WinOverlapped),
    ]
    kernel32.LockFileEx.restype = ctypes.c_int

    lock_flags = _LOCKFILE_EXCLUSIVE_LOCK | (_LOCKFILE_FAIL_IMMEDIATELY if nonblocking else 0)
    overlapped = _WinOverlapped()
    ok = kernel32.LockFileEx(ctypes.c_void_p(handle), lock_flags, 0, 1, 0, ctypes.byref(overlapped))
    if not ok:
        err = _get_win_last_error()
        if nonblocking and err in (_ERROR_LOCK_VIOLATION, _ERROR_IO_PENDING):
            raise BlockingIOError(errno.EAGAIN, "File is already locked")
        raise OSError(errno.EACCES, f"LockFileEx failed (winerror={err})")


def release_file_lock(fh: Any) -> None:
    """Release an exclusive advisory lock acquired via acquire_file_lock."""
    fd = _extract_fd(fh)
    if not IS_WINDOWS:
        fcntl_mod = importlib.import_module("fcntl")
        fcntl_mod.flock(fd, fcntl_mod.LOCK_UN)
        return

    windll = _get_windll()
    if windll is None:
        return
    msvcrt_mod = importlib.import_module("msvcrt")
    handle = msvcrt_mod.get_osfhandle(fd)
    kernel32 = windll.kernel32
    kernel32.UnlockFileEx.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(_WinOverlapped),
    ]
    kernel32.UnlockFileEx.restype = ctypes.c_int

    overlapped = _WinOverlapped()
    kernel32.UnlockFileEx(ctypes.c_void_p(handle), 0, 1, 0, ctypes.byref(overlapped))


def is_pid_alive(pid: int) -> bool:
    """Return True if a process with the given positive PID appears to be running."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0 or (IS_WINDOWS and pid > 0xFFFFFFFF):
        return False
    if not IS_WINDOWS:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False

    kernel32 = _get_win_kernel32()
    if kernel32 is None:
        return False
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    kernel32.GetExitCodeProcess.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int

    handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
    if not handle:
        err = _get_win_last_error()
        return err == _ERROR_ACCESS_DENIED
    try:
        exit_code = ctypes.c_uint32(0)
        ok = kernel32.GetExitCodeProcess(ctypes.c_void_p(handle), ctypes.byref(exit_code))
        return bool(ok and exit_code.value == _STILL_ACTIVE)
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(handle))


def terminate_process_gracefully(proc: subprocess.Popen[Any], timeout: float = 5.0) -> None:
    """Terminate a child process gracefully, escalating to forced kill after timeout."""
    if proc.poll() is not None:
        return
    if IS_WINDOWS:
        ctrl_break = getattr(signal, "CTRL_BREAK_EVENT", None)
        if ctrl_break is not None:
            try:
                proc.send_signal(ctrl_break)
            except (OSError, ValueError):
                pass
            else:
                try:
                    proc.wait(timeout=timeout)
                    return
                except subprocess.TimeoutExpired:
                    pass
        try:
            proc.terminate()
        except OSError:
            return
        try:
            proc.wait(timeout=2.0)
        except (OSError, subprocess.TimeoutExpired):
            pass
        return

    try:
        proc.terminate()
    except OSError:
        return
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            return
        try:
            proc.wait(timeout=2.0)
        except (OSError, subprocess.TimeoutExpired):
            pass


def default_runtime_dir() -> Path:
    """Return the platform-appropriate runtime directory for ephemeral sockets/control files."""
    if IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
        return Path(base) / "relay-box" / "run"
    return Path("/tmp")


def default_sing_box_filename() -> str:
    """Return the platform-appropriate sing-box executable filename."""
    return "sing-box.exe" if IS_WINDOWS else "sing-box"


def strip_windows_verbatim_prefix(path: str | Path) -> str:
    """Strip Windows verbatim prefixes (`\\\\?\\C:\\...`, `\\\\?\\UNC\\...`) when < 260 chars."""
    raw = os.fspath(path)
    if not IS_WINDOWS:
        return raw
    if raw.startswith(("\\\\?\\UNC\\", "\\\\?\\unc\\")):
        stripped = "\\\\" + raw[8:]
        return stripped if len(stripped) < 260 else raw
    if raw.startswith("\\\\?\\"):
        rest = raw[4:]
        if (
            len(rest) >= 2
            and rest[0].isascii()
            and rest[0].isalpha()
            and rest[1] == ":"
            and len(rest) < 260
        ):
            return rest
    return raw
