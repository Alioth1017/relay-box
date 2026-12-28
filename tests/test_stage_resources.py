"""Offline unit tests for desktop/scripts/stage_resources.py."""

from __future__ import annotations

import hashlib
import importlib.util
import io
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


SR = _load_stage_module()


class TestStageResources(unittest.TestCase):
    def test_constants_and_targets(self) -> None:
        self.assertEqual(SR.SING_BOX_VERSION, "1.14.9")
        self.assertEqual(SR.WINTUN_VERSION, "0.14.1")
        self.assertIn("test", SR.TRIM_STDLIB_DIRS)
        self.assertIn("tkinter", SR.TRIM_STDLIB_DIRS)
        expected_triples = {
            "aarch64-apple-darwin",
            "x86_64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "x86_64-unknown-linux-gnu",
        }
        self.assertEqual(set(SR.TARGET_MAP.keys()), expected_triples)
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
            self.assertIn("sing-box-1.14.9", buf.getvalue())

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


if __name__ == "__main__":
    unittest.main()
