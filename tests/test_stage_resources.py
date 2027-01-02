"""Offline unit tests for desktop/scripts/stage_resources.py."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import re
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any


def _load_stage_module() -> Any:
    script_path = Path(__file__).resolve().parents[1] / "desktop" / "scripts" / "stage_resources.py"
    spec = importlib.util.spec_from_file_location("stage_resources", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_manifest_module() -> Any:
    script_path = Path(__file__).resolve().parents[1] / "desktop" / "scripts" / "generate_updater_manifest.py"
    spec = importlib.util.spec_from_file_location("generate_updater_manifest", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


SR = _load_stage_module()
GUM = _load_manifest_module()


class TestStageResources(unittest.TestCase):
    def test_constants_and_targets(self) -> None:
        lock_path = Path(__file__).resolve().parents[1] / "sing-box.lock.json"
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        self.assertEqual(SR.SING_BOX_VERSION, lock["version"])
        self.assertEqual(SR.WINTUN_VERSION, "0.14.1")
        self.assertIn("test", SR.TRIM_STDLIB_DIRS)
        self.assertIn("tkinter", SR.TRIM_STDLIB_DIRS)
        expected_triples = {
            "aarch64-apple-darwin": "darwin-arm64",
            "x86_64-apple-darwin": "darwin-amd64",
            "x86_64-pc-windows-msvc": "windows-amd64",
            "x86_64-unknown-linux-gnu": "linux-amd64",
        }
        self.assertEqual(set(SR.TARGET_MAP.keys()), set(expected_triples.keys()))
        for triple, plat_key in expected_triples.items():
            self.assertEqual(
                SR.TARGET_MAP[triple].sing_box_sha256,
                lock["archives"][plat_key]["sha256"],
                f"lockfile digest mismatch for {triple}",
            )
        self.assertTrue(SR.TARGET_MAP["x86_64-pc-windows-msvc"].needs_wintun)
        self.assertFalse(SR.TARGET_MAP["aarch64-apple-darwin"].needs_wintun)

    def test_verify_sha256_strict_and_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "artifact.bin"
            payload = b"relay-box-test-payload"
            sample.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()

            SR.verify_sha256(sample, digest)
            SR.verify_sha256(sample, digest.upper())

            with self.assertRaises(ValueError):
                SR.verify_sha256(sample, "")
            SR.verify_sha256(sample, "", allow_unpinned=True)

            with self.assertRaises(ValueError):
                SR.verify_sha256(sample, "not-a-digest")
            with self.assertRaises(ValueError):
                SR.verify_sha256(sample, "0" * 64)

    def test_safe_extract_tar_accepts_valid_and_blocks_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            good_tar = tmp_path / "good.tar.gz"
            with tarfile.open(good_tar, "w:gz") as tf:
                data = b"hello world"
                info = tarfile.TarInfo("pkg/file.txt")
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            dest = tmp_path / "out"
            SR.safe_extract_tar(good_tar, dest)
            self.assertEqual((dest / "pkg" / "file.txt").read_bytes(), b"hello world")

            # Traversal entry
            bad_tar = tmp_path / "bad.tar"
            with tarfile.open(bad_tar, "w") as tf:
                data = b"pwned"
                info = tarfile.TarInfo("../evil.txt")
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            with self.assertRaises(ValueError):
                SR.safe_extract_tar(bad_tar, tmp_path / "out_bad")

            # Absolute path entry
            abs_tar = tmp_path / "abs.tar"
            with tarfile.open(abs_tar, "w") as tf:
                data = b"pwned"
                info = tarfile.TarInfo("/etc/passwd")
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            with self.assertRaises(ValueError):
                SR.safe_extract_tar(abs_tar, tmp_path / "out_abs")

            # Escaping symlink entry
            sym_tar = tmp_path / "sym.tar"
            with tarfile.open(sym_tar, "w") as tf:
                info = tarfile.TarInfo("sub/link")
                info.type = tarfile.SYMTYPE
                info.linkname = "../../outside"
                tf.addfile(info)
            with self.assertRaises(ValueError):
                SR.safe_extract_tar(sym_tar, tmp_path / "out_sym")

    def test_safe_extract_zip_accepts_valid_and_blocks_traversal_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            good_zip = tmp_path / "good.zip"
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("bin/app.txt", "ok")
            dest = tmp_path / "out"
            SR.safe_extract_zip(good_zip, dest)
            self.assertEqual((dest / "bin" / "app.txt").read_text(encoding="utf-8"), "ok")

            bad_zip = tmp_path / "bad.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../escape.txt", "nope")
            with self.assertRaises(ValueError):
                SR.safe_extract_zip(bad_zip, tmp_path / "out_bad")

            sym_zip = tmp_path / "sym.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                zi = zipfile.ZipInfo("link")
                zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(zi, "../outside")
            with self.assertRaises(ValueError):
                SR.safe_extract_zip(sym_zip, tmp_path / "out_sym")

    def test_trim_python_tree_removes_bloat_and_keeps_core(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            py_dir = Path(tmp) / "python"
            stdlib = py_dir / "lib" / "python3.12"
            keep_file = stdlib / "json" / "__init__.py"
            keep_file.parent.mkdir(parents=True)
            keep_file.write_text("# keep\n", encoding="utf-8")

            (py_dir / "include" / "python3.12").mkdir(parents=True)
            for bloat in ("test", "idlelib", "tkinter", "turtledemo", "ensurepip", "venv", "lib2to3"):
                d = stdlib / bloat
                d.mkdir(parents=True)
                (d / "dummy.py").write_text("", encoding="utf-8")
            pycache = stdlib / "json" / "__pycache__"
            pycache.mkdir()
            (pycache / "__init__.cpython-312.pyc").write_bytes(b"pyc")
            stray_pyc = stdlib / "stray.pyc"
            stray_pyc.write_bytes(b"pyc")

            removed = SR.trim_python_tree(py_dir)
            self.assertTrue(len(removed) >= 9)
            self.assertTrue(keep_file.is_file())
            self.assertFalse((py_dir / "include").exists())
            self.assertFalse(pycache.exists())
            self.assertFalse(stray_pyc.exists())
            for bloat in ("test", "idlelib", "tkinter", "turtledemo", "ensurepip", "venv", "lib2to3"):
                self.assertFalse((stdlib / bloat).exists(), f"{bloat} should have been removed")

    def test_stage_app_sources_skips_caches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "app" / "__pycache__").mkdir(parents=True)
            (repo / "app" / "main.py").write_text("print('hi')\n", encoding="utf-8")
            (repo / "app" / "main.pyc").write_bytes(b"pyc")
            (repo / "app" / ".DS_Store").write_bytes(b"ds")
            (repo / "app" / "__pycache__" / "main.cpython-312.pyc").write_bytes(b"pyc")
            (repo / "requirements.txt").write_text("PyYAML==6.0.2\n", encoding="utf-8")

            dest = Path(tmp) / "staged"
            SR.stage_app_sources(repo, dest)
            self.assertTrue((dest / "app" / "main.py").is_file())
            self.assertTrue((dest / "requirements.txt").is_file())
            self.assertFalse((dest / "app" / "__pycache__").exists())
            self.assertFalse((dest / "app" / "main.pyc").exists())
            self.assertFalse((dest / "app" / ".DS_Store").exists())

    def test_cli_dry_run_and_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "src-tauri"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = SR.main(["--target", "aarch64-apple-darwin", "--out-dir", str(out_dir), "--dry-run"])
            self.assertEqual(rc, 0)
            self.assertIn(f"sing-box-{SR.SING_BOX_VERSION}", buf.getvalue())

            # --check fails when empty
            self.assertEqual(
                SR.main(["--target", "aarch64-apple-darwin", "--out-dir", str(out_dir), "--check"]),
                1,
            )

            # Populate expected items and confirm --check succeeds
            fake_sb = Path(tmp) / "sing-box"
            fake_sb.write_bytes(b"#!/bin/sh\n")
            target = SR.TARGET_MAP["aarch64-apple-darwin"]
            SR.stage_dev_singbox(fake_sb, out_dir / "binaries", target)
            (out_dir / "resources" / "backend" / "app").mkdir(parents=True)
            (out_dir / "resources" / "backend" / "requirements.txt").write_text("", encoding="utf-8")
            (out_dir / "resources" / "python").mkdir(parents=True)
            self.assertEqual(
                SR.main(["--target", "aarch64-apple-darwin", "--out-dir", str(out_dir), "--check"]),
                0,
            )

    def test_all_targets_have_pinned_sha256_and_encoded_python_url(self) -> None:
        hex64 = re.compile(r"^[0-9a-f]{64}$")
        self.assertEqual(SR.PYTHON_STANDALONE_TAG, "20261215")
        self.assertEqual(SR.PYTHON_VERSION, "3.12.16")
        self.assertRegex(SR.SEGNO_WHEEL_SHA256, hex64)
        self.assertTrue(SR.SEGNO_WHEEL_URL.startswith("https://"))

        for triple, spec in SR.TARGET_MAP.items():
            self.assertRegex(spec.sing_box_sha256, hex64, f"sing-box digest invalid for {triple}")
            self.assertRegex(spec.python_sha256, hex64, f"python digest invalid for {triple}")
            self.assertRegex(spec.pyyaml_wheel_sha256, hex64, f"pyyaml digest invalid for {triple}")
            self.assertTrue(spec.pyyaml_wheel_url.startswith("https://"), f"pyyaml url invalid for {triple}")
            self.assertIn("%2B", spec.python_url, f"python_url must encode '+' as %2B for {triple}")
            self.assertNotIn("+", spec.python_url, f"python_url has raw '+' for {triple}")
            if spec.needs_wintun:
                self.assertRegex(spec.wintun_sha256, hex64, f"wintun digest invalid for {triple}")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = SR.main(["--target", triple, "--dry-run"])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertNotIn("UNPINNED", out, f"dry-run showed UNPINNED for {triple}:\n{out}")
            self.assertIn("pyyaml:", out)
            self.assertIn("segno:", out)

    def test_install_wheel_to_site_packages_posix_and_windows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            wheel = tmp_path / "demo-1.0.0-py3-none-any.whl"
            with zipfile.ZipFile(wheel, "w") as zf:
                zf.writestr("demo/__init__.py", "VALUE = 42\n")

            posix_py = tmp_path / "py_posix"
            (posix_py / "lib" / "python3.12").mkdir(parents=True)
            sp_posix = SR.install_wheel_to_site_packages(wheel, posix_py, is_windows=False)
            self.assertEqual(sp_posix, posix_py / "lib" / "python3.12" / "site-packages")
            self.assertTrue((sp_posix / "demo" / "__init__.py").is_file())

            win_py = tmp_path / "py_win"
            sp_win = SR.install_wheel_to_site_packages(wheel, win_py, is_windows=True)
            self.assertEqual(sp_win, win_py / "Lib" / "site-packages")
            self.assertTrue((sp_win / "demo" / "__init__.py").is_file())

    def test_helper_staging_require_helper_and_print_singbox_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "src-tauri"
            fake_helper = tmp_path / "relay-box-helper"
            fake_helper.write_bytes(b"helper-binary")
            fake_sb = tmp_path / "sing-box"
            sb_bytes = b"sing-box-binary-content"
            fake_sb.write_bytes(sb_bytes)

            # --stage-helper-only stages helper without requiring full tree
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = SR.main(
                    [
                        "--target",
                        "aarch64-apple-darwin",
                        "--out-dir",
                        str(out_dir),
                        "--helper-bin",
                        str(fake_helper),
                        "--stage-helper-only",
                    ]
                )
            self.assertEqual(rc, 0)
            staged_helper = out_dir / "binaries" / "relay-box-helper-aarch64-apple-darwin"
            self.assertTrue(staged_helper.is_file())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(staged_helper.stat().st_mode) & 0o755, 0o755)

            # Populate rest of tree and test --check --require-helper
            target = SR.TARGET_MAP["aarch64-apple-darwin"]
            SR.stage_dev_singbox(fake_sb, out_dir / "binaries", target)
            (out_dir / "resources" / "backend" / "app").mkdir(parents=True)
            (out_dir / "resources" / "backend" / "requirements.txt").write_text("", encoding="utf-8")
            (out_dir / "resources" / "python").mkdir(parents=True)
            self.assertEqual(
                SR.main(["--target", "aarch64-apple-darwin", "--out-dir", str(out_dir), "--check", "--require-helper"]),
                0,
            )

            # Remove helper -> --require-helper fails while plain --check still passes
            staged_helper.unlink()
            self.assertEqual(
                SR.main(["--target", "aarch64-apple-darwin", "--out-dir", str(out_dir), "--check"]),
                0,
            )
            self.assertEqual(
                SR.main(["--target", "aarch64-apple-darwin", "--out-dir", str(out_dir), "--check", "--require-helper"]),
                1,
            )

            # --print-singbox-sha256 prints exact digest
            sha_buf = io.StringIO()
            with redirect_stdout(sha_buf):
                rc = SR.main(["--target", "aarch64-apple-darwin", "--out-dir", str(out_dir), "--print-singbox-sha256"])
            self.assertEqual(rc, 0)
            self.assertEqual(sha_buf.getvalue().strip(), hashlib.sha256(sb_bytes).hexdigest())

    def test_generate_updater_manifest_signed_unsigned_and_mixed_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            notes_file = tmp_path / "notes.md"
            notes_file.write_text("Release notes\n" + ("A" * 4500), encoding="utf-8")

            # 1. Mixed signed/unsigned assets must be rejected to protect tauri-plugin-updater
            mixed = tmp_path / "mixed"
            mixed.mkdir()
            (mixed / "relay-box_2.2.0_aarch64.app.tar.gz").write_bytes(b"mac-arm")
            (mixed / "relay-box_2.2.0_aarch64.app.tar.gz.sig").write_text("  SIG_MAC_ARM  \n", encoding="utf-8")
            (mixed / "relay-box_2.2.0_x64.dmg").write_bytes(b"mac-x64-dmg")
            with self.assertRaises(ValueError):
                GUM.generate_manifest(version="v2.2.0", assets_dir=mixed, repo="Alioth1017/relay-box")

            # 2. All-signed manifest succeeds with --require-signed
            signed = tmp_path / "signed"
            signed.mkdir()
            (signed / "relay-box_2.2.0_aarch64.app.tar.gz").write_bytes(b"mac-arm")
            (signed / "relay-box_2.2.0_aarch64.app.tar.gz.sig").write_text("  SIG_MAC_ARM  \n", encoding="utf-8")
            (signed / "relay-box_2.2.0_aarch64.dmg").write_bytes(b"mac-arm-dmg")
            (signed / "relay-box_2.2.0_x64.app.tar.gz").write_bytes(b"mac-x64")
            (signed / "relay-box_2.2.0_x64.app.tar.gz.sig").write_text("SIG_MAC_X64\n", encoding="utf-8")
            (signed / "relay-box_2.2.0_x64-setup.exe").write_bytes(b"win-exe")
            (signed / "relay-box_2.2.0_x64-setup.exe.sig").write_text("SIG_WIN_X64\n", encoding="utf-8")
            (signed / "relay-box_2.2.0_amd64.AppImage").write_bytes(b"linux-appimage")
            (signed / "relay-box_2.2.0_amd64.AppImage.sig").write_text("SIG_LINUX_X64\n", encoding="utf-8")
            out_signed = tmp_path / "latest-signed.json"
            rc = GUM.main(
                [
                    "--version",
                    "v2.2.0",
                    "--assets-dir",
                    str(signed),
                    "--repo",
                    "Alioth1017/relay-box",
                    "--output",
                    str(out_signed),
                    "--notes-file",
                    str(notes_file),
                    "--require-signed",
                ]
            )
            self.assertEqual(rc, 0)
            payload = json.loads(out_signed.read_text(encoding="utf-8"))
            self.assertEqual(payload["version"], "2.2.0")
            self.assertLessEqual(len(payload["notes"]), 4000)
            self.assertRegex(payload["pub_date"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
            self.assertEqual(
                payload["platforms"]["darwin-aarch64"],
                {
                    "url": "https://github.com/Alioth1017/relay-box/releases/download/v2.2.0/relay-box_2.2.0_aarch64.app.tar.gz",
                    "signature": "SIG_MAC_ARM",
                },
            )
            self.assertEqual(
                payload["platforms"]["windows-x86_64"],
                {
                    "url": "https://github.com/Alioth1017/relay-box/releases/download/v2.2.0/relay-box_2.2.0_x64-setup.exe",
                    "signature": "SIG_WIN_X64",
                },
            )

            # 3. All-unsigned fallback succeeds without --require-signed and fails with it
            unsigned = tmp_path / "unsigned"
            unsigned.mkdir()
            (unsigned / "relay-box_2.2.0_aarch64.dmg").write_bytes(b"mac-arm-dmg")
            (unsigned / "relay-box_2.2.0_x64.dmg").write_bytes(b"mac-x64-dmg")
            (unsigned / "relay-box_2.2.0_x64-setup.exe").write_bytes(b"win-exe")
            (unsigned / "relay-box_2.2.0_amd64.AppImage").write_bytes(b"linux-appimage")
            outside = tmp_path / "secret.AppImage"
            outside.write_bytes(b"outside")
            if hasattr(os, "symlink"):
                os.symlink(outside, unsigned / "relay-box_2.2.0_x86_64.AppImage")

            out_unsigned = tmp_path / "latest-unsigned.json"
            self.assertEqual(
                GUM.main(
                    [
                        "--version",
                        "v2.2.0",
                        "--assets-dir",
                        str(unsigned),
                        "--repo",
                        "Alioth1017/relay-box",
                        "--output",
                        str(out_unsigned),
                    ]
                ),
                0,
            )
            up = json.loads(out_unsigned.read_text(encoding="utf-8"))["platforms"]
            for key in ("darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64"):
                self.assertNotIn("signature", up[key])
            with self.assertRaises(ValueError):
                GUM.generate_manifest(
                    version="v2.2.0",
                    assets_dir=unsigned,
                    repo="Alioth1017/relay-box",
                    require_signed=True,
                )

            # Invalid repo slug and version rejected
            with self.assertRaises(ValueError):
                GUM.generate_manifest(version="2.2.0", assets_dir=unsigned, repo="../evil/repo")
            with self.assertRaises(ValueError):
                GUM.generate_manifest(version="not-a-ver", assets_dir=unsigned, repo="Alioth1017/relay-box")


if __name__ == "__main__":
    unittest.main()
