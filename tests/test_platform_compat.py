"""Unit tests for cross-platform compatibility primitives and loopback supervisor control."""

from __future__ import annotations

import errno
import http.client
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from app import acme_manager, backup_sync, http_utils, platform_compat, supervisor_control, version


class TestPlatformCompat(unittest.TestCase):
    def test_subprocess_kwargs_posix_and_windows(self) -> None:
        with mock.patch.object(platform_compat, "IS_WINDOWS", False):
            self.assertEqual(platform_compat.subprocess_kwargs(), {})
        with (
            mock.patch.object(platform_compat, "IS_WINDOWS", True),
            mock.patch.object(platform_compat, "CREATE_NO_WINDOW", 0x08000000),
        ):
            self.assertEqual(
                platform_compat.subprocess_kwargs(),
                {"creationflags": 0x08000000},
            )

    def test_secure_chmod_fd_and_path_posix(self) -> None:
        if sys.platform == "win32":
            self.skipTest("POSIX permission bits test")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "secret.txt"
            fd = os.open(p, os.O_CREAT | os.O_RDWR, 0o644)
            try:
                platform_compat.secure_chmod_fd(fd, 0o600)
                self.assertEqual(stat.S_IMODE(os.fstat(fd).st_mode), 0o600)
            finally:
                os.close(fd)

            p.chmod(0o644)
            platform_compat.secure_chmod_path(p, 0o600)
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)

    def test_secure_chmod_path_invalid_type_and_windows_noop(self) -> None:
        with self.assertRaises(TypeError):
            platform_compat.secure_chmod_path(123, 0o600)  # type: ignore[arg-type]
        with (
            mock.patch.object(platform_compat, "IS_WINDOWS", True),
            mock.patch.object(platform_compat, "_apply_windows_protected_dacl", side_effect=OSError("nope")),
        ):
            platform_compat.secure_chmod_path(Path("/nonexistent-win-path"), 0o600)
            platform_compat.secure_chmod_fd(-1, 0o600)

    def test_open_nofollow_flags(self) -> None:
        expected = os.O_RDONLY | int(getattr(os, "O_NOFOLLOW", 0))
        self.assertEqual(platform_compat.open_nofollow_flags(os.O_RDONLY), expected)

    def test_reject_reparse_point_posix_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            platform_compat.reject_reparse_point(missing)

            real = Path(tmp) / "real.txt"
            real.write_text("ok", encoding="utf-8")
            platform_compat.reject_reparse_point(real)

            if sys.platform != "win32":
                link = Path(tmp) / "link.txt"
                link.symlink_to(real)
                with self.assertRaises(OSError) as ctx:
                    platform_compat.reject_reparse_point(link)
                self.assertEqual(ctx.exception.errno, errno.ELOOP)

    def test_reject_reparse_point_windows_attribute(self) -> None:
        fake_stat = mock.Mock()
        fake_stat.st_file_attributes = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))
        fake_stat.st_mode = stat.S_IFREG
        with (
            mock.patch.object(platform_compat, "IS_WINDOWS", True),
            mock.patch("os.lstat", return_value=fake_stat),
            self.assertRaises(OSError) as ctx,
        ):
            platform_compat.reject_reparse_point(Path("fake-reparse"))
        self.assertEqual(ctx.exception.errno, errno.ELOOP)

    def test_atomic_replace_retry_posix_and_windows_backoff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src.txt"
            dst = Path(tmp) / "dst.txt"
            src.write_text("new", encoding="utf-8")
            dst.write_text("old", encoding="utf-8")
            platform_compat.atomic_replace_retry(src, dst)
            self.assertEqual(dst.read_text(encoding="utf-8"), "new")

            src2 = Path(tmp) / "src2.txt"
            src2.write_text("retried", encoding="utf-8")
            real_replace = os.replace
            calls = [0]

            def flaky_replace(a: Path, b: Path) -> None:
                calls[0] += 1
                if calls[0] < 3:
                    raise PermissionError("sharing violation")
                real_replace(a, b)

            with (
                mock.patch.object(platform_compat, "IS_WINDOWS", True),
                mock.patch("os.replace", side_effect=flaky_replace),
                mock.patch("time.sleep") as sleep_mock,
            ):
                platform_compat.atomic_replace_retry(src2, dst, retries=4, base_delay=0.01)
            self.assertEqual(dst.read_text(encoding="utf-8"), "retried")
            self.assertEqual(calls[0], 3)
            self.assertEqual(sleep_mock.call_count, 2)

            src3 = Path(tmp) / "src3.txt"
            src3.write_text("fail", encoding="utf-8")
            with (
                mock.patch.object(platform_compat, "IS_WINDOWS", True),
                mock.patch("os.replace", side_effect=PermissionError("locked")),
                mock.patch("time.sleep"),
                self.assertRaises(PermissionError),
            ):
                platform_compat.atomic_replace_retry(src3, dst, retries=2, base_delay=0.001)

    def test_file_lock_contention_and_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "test.lock"
            with open(lock_path, "a+", encoding="utf-8") as fh1, open(lock_path, "a+", encoding="utf-8") as fh2:
                platform_compat.acquire_file_lock(fh1, nonblocking=True)
                try:
                    with self.assertRaises(BlockingIOError):
                        platform_compat.acquire_file_lock(fh2, nonblocking=True)
                finally:
                    platform_compat.release_file_lock(fh1)

                platform_compat.acquire_file_lock(fh2.fileno(), nonblocking=True)
                platform_compat.release_file_lock(fh2.fileno())

    def test_is_pid_alive(self) -> None:
        self.assertTrue(platform_compat.is_pid_alive(os.getpid()))
        self.assertFalse(platform_compat.is_pid_alive(0))
        self.assertFalse(platform_compat.is_pid_alive(-10))
        self.assertFalse(platform_compat.is_pid_alive(True))

    def test_terminate_process_gracefully(self) -> None:
        done_proc = mock.Mock()
        done_proc.poll.return_value = 0
        platform_compat.terminate_process_gracefully(done_proc)
        done_proc.terminate.assert_not_called()

        hanging = mock.Mock()
        hanging.poll.return_value = None
        hanging.wait.side_effect = [subprocess.TimeoutExpired("cmd", 1.0), 0]
        with mock.patch.object(platform_compat, "IS_WINDOWS", False):
            platform_compat.terminate_process_gracefully(hanging, timeout=0.01)
        hanging.terminate.assert_called_once()
        hanging.kill.assert_called_once()

    def test_defaults_posix_and_windows(self) -> None:
        with mock.patch.object(platform_compat, "IS_WINDOWS", False):
            self.assertEqual(platform_compat.default_runtime_dir(), Path("/tmp"))
            self.assertEqual(platform_compat.default_sing_box_filename(), "sing-box")
        with (
            mock.patch.object(platform_compat, "IS_WINDOWS", True),
            mock.patch.dict(os.environ, {"LOCALAPPDATA": "/fake/localappdata"}, clear=False),
        ):
            self.assertEqual(
                platform_compat.default_runtime_dir(),
                Path("/fake/localappdata") / "relay-box" / "run",
            )
            self.assertEqual(platform_compat.default_sing_box_filename(), "sing-box.exe")


class TestSupervisorControl(unittest.TestCase):
    def test_control_server_roundtrip_auth_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runtime_dir = Path(tmp)
            seen: list[str] = []
            ev = threading.Event()
            srv = supervisor_control.SupervisorControlServer(
                runtime_dir=runtime_dir,
                events={"reload_singbox": ev},
                on_action=seen.append,
            )
            control_path = srv.start()
            try:
                self.assertTrue(control_path.is_file())
                if sys.platform != "win32":
                    self.assertEqual(stat.S_IMODE(control_path.stat().st_mode), 0o600)

                meta = json.loads(control_path.read_text(encoding="utf-8"))
                self.assertEqual(meta["pid"], os.getpid())
                self.assertEqual(meta["port"], srv.port)
                self.assertEqual(len(meta["token"]), 64)

                # Invalid action rejected with ValueError
                with self.assertRaises(ValueError):
                    supervisor_control.notify_supervisor("bogus", runtime_dir=runtime_dir)

                # Valid authenticated action triggers callback & event
                ok = supervisor_control.notify_supervisor("reload_singbox", runtime_dir=runtime_dir)
                self.assertTrue(ok)
                self.assertTrue(ev.is_set())
                self.assertEqual(seen, ["reload_singbox"])

                # Wrong token -> 401
                conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=2.0)
                conn.request(
                    "POST",
                    "/control/reload_singbox",
                    headers={"Authorization": "Bearer wrong", "Content-Length": "0"},
                )
                resp = conn.getresponse()
                resp.read()
                conn.close()
                self.assertEqual(resp.status, 401)

                # Unknown action with valid token -> 404
                conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=2.0)
                conn.request(
                    "POST",
                    "/control/nonexistent",
                    headers={"Authorization": f"Bearer {srv.token}", "Content-Length": "0"},
                )
                resp = conn.getresponse()
                resp.read()
                conn.close()
                self.assertEqual(resp.status, 404)

                # GET -> 405
                conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=2.0)
                conn.request("GET", "/control/reload_singbox")
                resp = conn.getresponse()
                resp.read()
                conn.close()
                self.assertEqual(resp.status, 405)

                # Tampered token in control file -> notify_supervisor returns False
                tampered = dict(meta, token="0" * 64)
                control_path.write_text(json.dumps(tampered), encoding="utf-8")
                self.assertFalse(supervisor_control.notify_supervisor("resync", runtime_dir=runtime_dir))
                # Restore original so stop() unlinks it cleanly
                control_path.write_text(json.dumps(meta), encoding="utf-8")
            finally:
                srv.stop()

            self.assertFalse(control_path.exists())

    def test_notify_supervisor_posix_signal_fallback(self) -> None:
        if sys.platform == "win32":
            self.skipTest("POSIX signal fallback test")
        with tempfile.TemporaryDirectory() as tmp:
            runtime_dir = Path(tmp) / "run"
            pid_file = Path(tmp) / "supervisor.pid"
            pid_file.write_text("42424\n", encoding="utf-8")
            with (
                mock.patch.object(supervisor_control, "IS_WINDOWS", False),
                mock.patch("os.kill") as kill_mock,
            ):
                ok = supervisor_control.notify_supervisor(
                    "resync",
                    runtime_dir=runtime_dir,
                    pid_file=pid_file,
                )
            self.assertTrue(ok)
            kill_mock.assert_called_once_with(42424, signal.SIGHUP)

    def test_stop_does_not_unlink_foreign_control_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runtime_dir = Path(tmp)
            srv = supervisor_control.SupervisorControlServer(runtime_dir=runtime_dir)
            control_path = srv.start()
            control_path.write_text(json.dumps({"pid": 999999, "port": 12345, "token": "other"}), encoding="utf-8")
            srv.stop()
            self.assertTrue(control_path.exists())


class TestOwnedModuleWindowsCompat(unittest.TestCase):
    def test_backup_sync_refuses_cli_key_fallback_on_windows(self) -> None:
        with (
            mock.patch.object(backup_sync, "IS_WINDOWS", True),
            mock.patch.object(backup_sync, "_load_libcrypto", return_value=None),
            mock.patch("subprocess.run") as run_mock,
            self.assertRaises(RuntimeError) as ctx,
        ):
            backup_sync._aes_256_cbc_evp(b"secret", b"k" * 32, b"i" * 16, encrypt=True)
        self.assertIn("refusing insecure CLI key fallback on Windows", str(ctx.exception))
        run_mock.assert_not_called()

    def test_version_detect_deploy_mode_desktop(self) -> None:
        with mock.patch.dict(os.environ, {"RELAY_DEPLOY_MODE": "desktop"}, clear=False):
            self.assertEqual(version.detect_deploy_mode(), "desktop")

    def test_acme_manager_missing_openssl_and_windows_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            certs_dir = data_dir / "certs"
            certs_dir.mkdir(parents=True)
            (certs_dir / "fullchain.pem").write_text("dummy cert", encoding="utf-8")
            (certs_dir / "privkey.pem").write_text("dummy key", encoding="utf-8")
            with mock.patch("subprocess.run", side_effect=FileNotFoundError("openssl")):
                info = acme_manager.parse_cert_info(data_dir)
            self.assertFalse(info["installed"])
            self.assertIn("openssl", info.get("error", "").lower())

            with (
                mock.patch.object(acme_manager, "IS_WINDOWS", True),
                self.assertRaises(ValueError) as ctx1,
            ):
                acme_manager._build_acme_cmd(Path("acme.sh"), data_dir / "acme", ["--issue"])
            self.assertIn("Windows", str(ctx1.exception))

            with (
                mock.patch.object(acme_manager, "IS_WINDOWS", True),
                self.assertRaises(ValueError) as ctx2,
            ):
                acme_manager._prepare_job_params(data_dir, ca="letsencrypt", wildcard=False)
            self.assertIn("Windows", str(ctx2.exception))

    def test_strip_windows_verbatim_prefix(self) -> None:
        with mock.patch.object(platform_compat, "IS_WINDOWS", True):
            self.assertEqual(
                platform_compat.strip_windows_verbatim_prefix(r"\\?\C:\Users\demo\python.exe"),
                r"C:\Users\demo\python.exe",
            )
            self.assertEqual(
                platform_compat.strip_windows_verbatim_prefix(r"\\?\UNC\server\share\dir"),
                r"\\server\share\dir",
            )
            self.assertEqual(
                platform_compat.strip_windows_verbatim_prefix(r"\\?\Volume{1234}\file"),
                r"\\?\Volume{1234}\file",
            )
            long_drive = r"\\?\C:" + "\\" + ("a" * 260)
            self.assertEqual(
                platform_compat.strip_windows_verbatim_prefix(long_drive),
                long_drive,
            )
        with mock.patch.object(platform_compat, "IS_WINDOWS", False):
            self.assertEqual(
                platform_compat.strip_windows_verbatim_prefix(r"\\?\C:\Users\demo\python.exe"),
                r"\\?\C:\Users\demo\python.exe",
            )

    def test_http_servers_skip_reverse_dns_on_bind(self) -> None:
        from http.server import BaseHTTPRequestHandler

        with mock.patch("socket.getfqdn", side_effect=AssertionError("getfqdn should not be called")):
            srv = http_utils.PooledHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
            try:
                self.assertEqual(srv.server_name, "127.0.0.1")
            finally:
                srv.server_close()

            with tempfile.TemporaryDirectory() as tmp:
                ctrl = supervisor_control.SupervisorControlServer(runtime_dir=Path(tmp))
                ctrl.start()
                try:
                    self.assertGreater(ctrl.port, 0)
                finally:
                    ctrl.stop()


if __name__ == "__main__":
    unittest.main()
