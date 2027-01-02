#!/usr/bin/env python3
"""Stage desktop build resources (sing-box, python-build-standalone, wintun, app sources).

Pure Python 3.12 stdlib script enforcing SHA-256 verification and ZipSlip-safe
archive extraction. Supports offline `--dry-run`, `--check`, and `--dev-singbox`
workflows for local development and unit testing.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

SING_BOX_LOCK_PATH = Path(__file__).resolve().parents[2] / "sing-box.lock.json"
WINTUN_VERSION = "0.14.1"
# Astral `python-build-standalone` release tag format (YYYYMMDD).
PYTHON_STANDALONE_TAG = "20261215"
PYTHON_VERSION = "3.12.16"
SEGNO_WHEEL_URL = "https://files.pythonhosted.org/packages/27/7c/abc460494640767edfce9c920da3e03df22327fc5e3d51c7857f50fd89c4/segno-1.6.1-py3-none-any.whl"
SEGNO_WHEEL_SHA256 = "e90c6ff82c633f757a96d4b1fb06cc932589b5237f33be653f52252544ac64df"

TRIM_STDLIB_DIRS: tuple[str, ...] = (
    "test",
    "idlelib",
    "tkinter",
    "turtledemo",
    "ensurepip",
    "venv",
    "lib2to3",
    "include",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_STABLE_VER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_IGNORED_COPY_NAMES = frozenset({"__pycache__", ".DS_Store"})
_IGNORED_COPY_SUFFIXES = (".pyc", ".pyo")


def load_sing_box_lock(lock_path: Path = SING_BOX_LOCK_PATH) -> tuple[str, dict[str, dict[str, str]]]:
    """Load and validate sing-box version and archive hashes from `sing-box.lock.json`."""
    raw = json.loads(lock_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid sing-box lockfile format in {lock_path}")
    version = raw.get("version")
    if not isinstance(version, str) or not _STABLE_VER_RE.match(version):
        raise ValueError(f"Invalid sing-box version in {lock_path}: {version!r}")
    archives = raw.get("archives")
    if not isinstance(archives, dict):
        raise ValueError(f"Missing 'archives' mapping in {lock_path}")
    validated: dict[str, dict[str, str]] = {}
    for plat, entry in archives.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid archive entry for {plat!r} in {lock_path}")
        ext = entry.get("ext")
        sha = entry.get("sha256")
        if ext not in {"tar.gz", "zip"}:
            raise ValueError(f"Invalid archive ext for {plat!r} in {lock_path}: {ext!r}")
        if not isinstance(sha, str) or not _HEX64_RE.match(sha):
            raise ValueError(f"Invalid archive sha256 for {plat!r} in {lock_path}: {sha!r}")
        validated[str(plat)] = {"ext": str(ext), "sha256": sha}
    return version, validated


SING_BOX_VERSION, _SING_BOX_ARCHIVES = load_sing_box_lock()


@dataclass(frozen=True)
class TargetSpec:
    """Download and staging metadata for one Rust target triple."""

    triple: str
    sing_box_platform: str
    sing_box_archive_ext: str
    sing_box_exe: str
    python_triple: str
    python_archive_ext: str
    needs_wintun: bool = False
    sing_box_sha256: str = ""
    python_sha256: str = ""
    wintun_sha256: str = ""
    pyyaml_wheel_url: str = ""
    pyyaml_wheel_sha256: str = ""

    @property
    def sing_box_url(self) -> str:
        name = f"sing-box-{SING_BOX_VERSION}-{self.sing_box_platform}.{self.sing_box_archive_ext}"
        return f"https://github.com/SagerNet/sing-box/releases/download/v{SING_BOX_VERSION}/{name}"

    @property
    def python_url(self) -> str:
        name = (
            f"cpython-{PYTHON_VERSION}%2B{PYTHON_STANDALONE_TAG}"
            f"-{self.python_triple}-install_only_stripped.{self.python_archive_ext}"
        )
        return (
            "https://github.com/astral-sh/python-build-standalone/releases/download/"
            f"{PYTHON_STANDALONE_TAG}/{name}"
        )

    @property
    def wintun_url(self) -> str:
        return f"https://www.wintun.net/builds/wintun-{WINTUN_VERSION}.zip"


TARGET_MAP: dict[str, TargetSpec] = {
    "aarch64-apple-darwin": TargetSpec(
        triple="aarch64-apple-darwin",
        sing_box_platform="darwin-arm64",
        sing_box_archive_ext="tar.gz",
        sing_box_exe="sing-box",
        python_triple="aarch64-apple-darwin",
        python_archive_ext="tar.gz",
        sing_box_sha256=_SING_BOX_ARCHIVES["darwin-arm64"]["sha256"],
        python_sha256="608715a9847420a9928bdf8d2fb8138b85fdd688880a5f957c25513160597255",
        pyyaml_wheel_url="https://files.pythonhosted.org/packages/a8/0c/38374f5bb272c051e2a69281d71cba6fdb983413e6758b84482905e29a5d/PyYAML-6.0.2-cp312-cp312-macosx_11_0_arm64.whl",
        pyyaml_wheel_sha256="ce826d6ef20b1bc864f0a68340c8b3287705cae2f8b4b1d932177dcc76721725",
    ),
    "x86_64-apple-darwin": TargetSpec(
        triple="x86_64-apple-darwin",
        sing_box_platform="darwin-amd64",
        sing_box_archive_ext="tar.gz",
        sing_box_exe="sing-box",
        python_triple="x86_64-apple-darwin",
        python_archive_ext="tar.gz",
        sing_box_sha256=_SING_BOX_ARCHIVES["darwin-amd64"]["sha256"],
        python_sha256="c6383b7e07bfda82bde259e716b1a66b57e794601bc883c4a60a14d5685fa995",
        pyyaml_wheel_url="https://files.pythonhosted.org/packages/86/0c/c581167fc46d6d6d7ddcfb8c843a4de25bdd27e4466938109ca68492292c/PyYAML-6.0.2-cp312-cp312-macosx_10_9_x86_64.whl",
        pyyaml_wheel_sha256="c70c95198c015b85feafc136515252a261a84561b7b1d51e3384e0655ddf25ab",
    ),
    "x86_64-pc-windows-msvc": TargetSpec(
        triple="x86_64-pc-windows-msvc",
        sing_box_platform="windows-amd64",
        sing_box_archive_ext="zip",
        sing_box_exe="sing-box.exe",
        python_triple="x86_64-pc-windows-msvc",
        python_archive_ext="tar.gz",
        needs_wintun=True,
        sing_box_sha256=_SING_BOX_ARCHIVES["windows-amd64"]["sha256"],
        python_sha256="51ce1061f62891598a63d3adefd55d4e6381ac82f2d2dbc7fe352511789831da",
        wintun_sha256="07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
        pyyaml_wheel_url="https://files.pythonhosted.org/packages/0c/e8/4f648c598b17c3d06e8753d7d13d57542b30d56e6c2dedf9c331ae56312e/PyYAML-6.0.2-cp312-cp312-win_amd64.whl",
        pyyaml_wheel_sha256="7e7401d0de89a9a855c839bc697c079a4af81cf878373abd7dc625847d25cbd8",
    ),
    "x86_64-unknown-linux-gnu": TargetSpec(
        triple="x86_64-unknown-linux-gnu",
        sing_box_platform="linux-amd64",
        sing_box_archive_ext="tar.gz",
        sing_box_exe="sing-box",
        python_triple="x86_64-unknown-linux-gnu",
        python_archive_ext="tar.gz",
        sing_box_sha256=_SING_BOX_ARCHIVES["linux-amd64"]["sha256"],
        python_sha256="482ab7e324d42b0701f9ae88a8a86e9591b84a9a89d69e91d760796474609aad",
        pyyaml_wheel_url="https://files.pythonhosted.org/packages/b9/2b/614b4752f2e127db5cc206abc23a8c19678e92b23c3db30fc86ab731d3bd/PyYAML-6.0.2-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
        pyyaml_wheel_sha256="80bab7bfc629882493af4aa31a4cfa43a4c57c83813253626916b8c7ada83476",
    ),
}


def compute_sha256(path: Path) -> str:
    """Return the lowercase hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_sha256(path: Path, expected: str, *, allow_unpinned: bool = False) -> None:
    """Verify a file's SHA-256 digest using constant-time comparison.

    Raises `ValueError` when `expected` is missing (unless `allow_unpinned=True`),
    malformed, or does not match the actual digest.
    """
    normalized = expected.strip().lower()
    if not normalized:
        if allow_unpinned:
            return
        raise ValueError(f"Missing pinned SHA-256 digest for {path.name}")
    if not _HEX64_RE.match(normalized):
        raise ValueError(f"Invalid SHA-256 digest format for {path.name}: {expected!r}")
    actual = compute_sha256(path)
    if not hmac.compare_digest(actual, normalized):
        raise ValueError(
            f"SHA-256 mismatch for {path.name}: expected {normalized}, got {actual}"
        )


def _validate_archive_member_path(raw_name: str, dest_root: Path) -> Path:
    """Validate an archive member path against ZipSlip traversal attacks."""
    if "\x00" in raw_name:
        raise ValueError(f"Archive entry contains NUL byte: {raw_name!r}")
    posix_view = raw_name.replace("\\", "/")
    win_path = PureWindowsPath(raw_name)
    posix_path = PurePosixPath(posix_view)
    if posix_path.is_absolute() or win_path.is_absolute() or win_path.drive:
        raise ValueError(f"Archive entry uses absolute path: {raw_name!r}")
    if ".." in posix_path.parts or ".." in win_path.parts:
        raise ValueError(f"Archive entry contains path traversal: {raw_name!r}")
    target = (dest_root / Path(*posix_path.parts)).resolve()
    if target != dest_root and not target.is_relative_to(dest_root):
        raise ValueError(f"Archive entry escapes destination: {raw_name!r}")
    return target


def _validate_link_target(link_name: str, link_path: Path, dest_root: Path) -> None:
    """Ensure a tar symlink or hardlink cannot escape `dest_root`."""
    if "\x00" in link_name:
        raise ValueError(f"Archive link contains NUL byte: {link_name!r}")
    posix_view = link_name.replace("\\", "/")
    if PurePosixPath(posix_view).is_absolute() or PureWindowsPath(link_name).drive:
        raise ValueError(f"Archive link uses absolute target: {link_name!r}")
    resolved = (link_path.parent / posix_view).resolve()
    if resolved != dest_root and not resolved.is_relative_to(dest_root):
        raise ValueError(f"Archive link escapes destination: {link_name!r}")


def safe_extract_tar(archive_path: Path, dest_dir: Path) -> list[Path]:
    """Extract a tar archive safely, blocking traversal and escaping links."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = dest_dir.resolve()
    extracted: list[Path] = []
    with tarfile.open(archive_path, mode="r:*") as tf:
        members = tf.getmembers()
        for member in members:
            target = _validate_archive_member_path(member.name, dest_root)
            if member.issym() or member.islnk():
                if member.issym():
                    _validate_link_target(member.linkname, target, dest_root)
                else:
                    link_target = _validate_archive_member_path(member.linkname, dest_root)
                    if link_target != dest_root and not link_target.is_relative_to(dest_root):
                        raise ValueError(f"Hardlink escapes destination: {member.linkname!r}")
            elif not (member.isfile() or member.isdir()):
                raise ValueError(f"Unsupported tar entry type for {member.name!r}")

        def _reject_symlink_parents(path: Path) -> None:
            cur = path.parent
            while cur != dest_root and cur != cur.parent:
                if cur.is_symlink():
                    raise ValueError(f"Refusing to traverse symlink parent: {cur}")
                cur = cur.parent

        # Pass 1: extract directories and regular files only.
        for member in members:
            target = _validate_archive_member_path(member.name, dest_root)
            _reject_symlink_parents(target)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                extracted.append(target)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                _reject_symlink_parents(target)
                src = tf.extractfile(member)
                if src is None:
                    raise ValueError(f"Unable to read tar member: {member.name!r}")
                with src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                if os.name != "nt":
                    mode = member.mode & 0o777
                    if mode:
                        os.chmod(target, mode)
                extracted.append(target)

        # Pass 2: create symlinks and hardlinks with re-validated targets.
        for member in members:
            target = _validate_archive_member_path(member.name, dest_root)
            _reject_symlink_parents(target)
            if member.issym():
                _validate_link_target(member.linkname, target, dest_root)
                target.parent.mkdir(parents=True, exist_ok=True)
                _reject_symlink_parents(target)
                if target.exists() or target.is_symlink():
                    target.unlink()
                os.symlink(member.linkname, target)
                extracted.append(target)
            elif member.islnk():
                link_src = _validate_archive_member_path(member.linkname, dest_root)
                _reject_symlink_parents(link_src)
                if link_src.is_symlink():
                    raise ValueError(f"Hardlink source must not be a symlink: {member.linkname!r}")
                target.parent.mkdir(parents=True, exist_ok=True)
                _reject_symlink_parents(target)
                if target.exists() or target.is_symlink():
                    target.unlink()
                os.link(link_src, target)
                extracted.append(target)
    return extracted


def safe_extract_zip(archive_path: Path, dest_dir: Path) -> list[Path]:
    """Extract a zip archive safely, blocking traversal and symlinks."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = dest_dir.resolve()
    extracted: list[Path] = []
    with zipfile.ZipFile(archive_path, mode="r") as zf:
        infos = zf.infolist()
        for info in infos:
            _validate_archive_member_path(info.filename, dest_root)
            unix_mode = info.external_attr >> 16
            if stat.S_ISLNK(unix_mode):
                raise ValueError(f"Zip archive contains disallowed symlink: {info.filename!r}")

        for info in infos:
            target = _validate_archive_member_path(info.filename, dest_root)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                extracted.append(target)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, mode="r") as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                if os.name != "nt":
                    mode = (info.external_attr >> 16) & 0o777
                    if mode:
                        os.chmod(target, mode)
                extracted.append(target)
    return extracted


def trim_python_tree(python_dir: Path) -> list[Path]:
    """Remove unused stdlib directories, `__pycache__`, and `*.pyc` files."""
    removed: list[Path] = []
    root_include = python_dir / "include"
    if "include" in TRIM_STDLIB_DIRS and root_include.exists():
        shutil.rmtree(root_include)
        removed.append(root_include)

    stdlib_roots: list[Path] = []
    lib_dir = python_dir / "lib"
    if lib_dir.is_dir():
        for child in sorted(lib_dir.iterdir()):
            if child.is_dir() and child.name.startswith("python"):
                stdlib_roots.append(child)
    win_lib_dir = python_dir / "Lib"
    if win_lib_dir.is_dir():
        stdlib_roots.append(win_lib_dir)

    for stdlib_root in stdlib_roots:
        for dirname in TRIM_STDLIB_DIRS:
            candidate = stdlib_root / dirname
            if candidate.exists():
                if candidate.is_dir():
                    shutil.rmtree(candidate)
                else:
                    candidate.unlink()
                removed.append(candidate)

        for current_root, dirnames, filenames in os.walk(stdlib_root, topdown=True):
            current_path = Path(current_root)
            for dname in list(dirnames):
                if dname == "__pycache__":
                    cache_dir = current_path / dname
                    shutil.rmtree(cache_dir)
                    removed.append(cache_dir)
                    dirnames.remove(dname)
            for fname in filenames:
                if fname.endswith(_IGNORED_COPY_SUFFIXES):
                    pyc_path = current_path / fname
                    pyc_path.unlink()
                    removed.append(pyc_path)
    return removed


def _ignore_copy(_src: str, names: list[str]) -> set[str]:
    ignored: set[str] = set()
    for name in names:
        if name in _IGNORED_COPY_NAMES or name.endswith(_IGNORED_COPY_SUFFIXES):
            ignored.add(name)
    return ignored


def stage_app_sources(repo_root: Path, dest_dir: Path) -> None:
    """Copy `app/` and `requirements.txt` into `dest_dir`, skipping caches."""
    src_app = repo_root / "app"
    src_req = repo_root / "requirements.txt"
    if not src_app.is_dir():
        raise FileNotFoundError(f"Missing app directory: {src_app}")
    if not src_req.is_file():
        raise FileNotFoundError(f"Missing requirements.txt: {src_req}")

    dest_dir.mkdir(parents=True, exist_ok=True)
    dst_app = dest_dir / "app"
    if dst_app.exists():
        shutil.rmtree(dst_app)
    shutil.copytree(src_app, dst_app, ignore=_ignore_copy)
    shutil.copy2(src_req, dest_dir / "requirements.txt")


def _staged_singbox_path(binaries_dir: Path, target: TargetSpec) -> Path:
    suffix = ".exe" if target.sing_box_exe.endswith(".exe") else ""
    return binaries_dir / f"sing-box-{target.triple}{suffix}"


def _staged_helper_path(binaries_dir: Path, target: TargetSpec) -> Path:
    suffix = ".exe" if target.sing_box_exe.endswith(".exe") else ""
    return binaries_dir / f"relay-box-helper-{target.triple}{suffix}"


def install_wheel_to_site_packages(wheel_path: Path, python_dir: Path, *, is_windows: bool) -> Path:
    """Extract a Python wheel into `site-packages` without executing target Python or pip."""
    if not wheel_path.is_file():
        raise FileNotFoundError(f"Wheel file not found: {wheel_path}")
    if is_windows:
        site_packages = python_dir / "Lib" / "site-packages"
    else:
        lib_dir = python_dir / "lib"
        py_subdir: Path | None = None
        if lib_dir.is_dir():
            for child in sorted(lib_dir.iterdir()):
                if child.is_dir() and re.match(r"^python3\.\d+$", child.name):
                    py_subdir = child
                    break
        if py_subdir is None:
            py_subdir = lib_dir / "python3.12"
        site_packages = py_subdir / "site-packages"
    site_packages.mkdir(parents=True, exist_ok=True)
    safe_extract_zip(wheel_path, site_packages)
    return site_packages


def stage_dev_singbox(dev_singbox: Path, binaries_dir: Path, target: TargetSpec) -> Path:
    """Copy a local development `sing-box` binary into the Tauri sidecar slot."""
    if not dev_singbox.is_file():
        raise FileNotFoundError(f"Development sing-box binary not found: {dev_singbox}")
    binaries_dir.mkdir(parents=True, exist_ok=True)
    dst = _staged_singbox_path(binaries_dir, target)
    shutil.copy2(dev_singbox, dst)
    if os.name != "nt":
        os.chmod(dst, 0o755)
    return dst


def stage_helper_bin(helper_bin: Path, binaries_dir: Path, target: TargetSpec) -> Path:
    """Copy a compiled `relay-box-helper` binary into the Tauri sidecar slot."""
    if not helper_bin.is_file():
        raise FileNotFoundError(f"Helper binary not found: {helper_bin}")
    binaries_dir.mkdir(parents=True, exist_ok=True)
    dst = _staged_helper_path(binaries_dir, target)
    shutil.copy2(helper_bin, dst)
    if os.name != "nt":
        os.chmod(dst, 0o755)
    return dst


def download_file(url: str, dest: Path) -> None:
    """Download an HTTPS resource to `dest`."""
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS download URL: {url}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "relay-box-stage-resources/3.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, dest.open("wb") as fh:
        shutil.copyfileobj(resp, fh)


def _find_extracted_file(root: Path, filename: str) -> Path:
    for match in root.rglob(filename):
        if match.is_file():
            return match
    raise FileNotFoundError(f"Could not find {filename!r} inside {root}")


def check_staged_resources(out_dir: Path, target: TargetSpec, *, require_helper: bool = False) -> list[str]:
    """Return missing staged resource paths relative to `out_dir`."""
    missing: list[str] = []
    binaries_dir = out_dir / "binaries"
    resources_dir = out_dir / "resources"
    expected: list[Path] = [
        _staged_singbox_path(binaries_dir, target),
        resources_dir / "backend" / "app",
        resources_dir / "backend" / "requirements.txt",
        resources_dir / "python",
    ]
    if require_helper:
        expected.append(_staged_helper_path(binaries_dir, target))
    if target.needs_wintun:
        expected.append(resources_dir / "wintun.dll")
    for path in expected:
        if not path.exists():
            missing.append(str(path.relative_to(out_dir)))
    return missing


def _stage_downloaded_resources(
    out_dir: Path,
    target: TargetSpec,
    *,
    allow_unpinned: bool,
    include_singbox: bool,
) -> None:
    binaries_dir = out_dir / "binaries"
    resources_dir = out_dir / "resources"
    with tempfile.TemporaryDirectory(prefix="relay-box-stage-") as tmp:
        tmp_dir = Path(tmp)
        if include_singbox:
            if not target.sing_box_sha256 and not allow_unpinned:
                raise ValueError(
                    f"Missing pinned SHA-256 for sing-box ({target.triple}); pass --allow-unpinned to override"
                )
            sb_archive = tmp_dir / f"sing-box.{target.sing_box_archive_ext}"
            download_file(target.sing_box_url, sb_archive)
            verify_sha256(sb_archive, target.sing_box_sha256, allow_unpinned=allow_unpinned)
            sb_extract = tmp_dir / "sb"
            if target.sing_box_archive_ext == "zip":
                safe_extract_zip(sb_archive, sb_extract)
            else:
                safe_extract_tar(sb_archive, sb_extract)
            sb_bin = _find_extracted_file(sb_extract, target.sing_box_exe)
            stage_dev_singbox(sb_bin, binaries_dir, target)

        if not target.python_sha256 and not allow_unpinned:
            raise ValueError(
                f"Missing pinned SHA-256 for python-build-standalone ({target.triple}); "
                "pass --allow-unpinned to override"
            )
        py_archive = tmp_dir / f"python.{target.python_archive_ext}"
        download_file(target.python_url, py_archive)
        verify_sha256(py_archive, target.python_sha256, allow_unpinned=allow_unpinned)
        py_dest = resources_dir / "python"
        if py_dest.exists():
            shutil.rmtree(py_dest)
        safe_extract_tar(py_archive, tmp_dir / "py")
        py_root = tmp_dir / "py" / "python"
        if not py_root.is_dir():
            py_root = tmp_dir / "py"
        shutil.copytree(py_root, py_dest)
        trim_python_tree(py_dest)

        is_windows = target.triple == "x86_64-pc-windows-msvc"
        if not target.pyyaml_wheel_url:
            raise ValueError(f"Missing PyYAML wheel URL for {target.triple}")
        if not target.pyyaml_wheel_sha256 and not allow_unpinned:
            raise ValueError(
                f"Missing pinned SHA-256 for PyYAML wheel ({target.triple}); pass --allow-unpinned to override"
            )
        pyyaml_wheel = tmp_dir / "pyyaml.whl"
        download_file(target.pyyaml_wheel_url, pyyaml_wheel)
        verify_sha256(pyyaml_wheel, target.pyyaml_wheel_sha256, allow_unpinned=allow_unpinned)
        install_wheel_to_site_packages(pyyaml_wheel, py_dest, is_windows=is_windows)

        if not SEGNO_WHEEL_SHA256 and not allow_unpinned:
            raise ValueError("Missing pinned SHA-256 for segno wheel; pass --allow-unpinned to override")
        segno_wheel = tmp_dir / "segno.whl"
        download_file(SEGNO_WHEEL_URL, segno_wheel)
        verify_sha256(segno_wheel, SEGNO_WHEEL_SHA256, allow_unpinned=allow_unpinned)
        install_wheel_to_site_packages(segno_wheel, py_dest, is_windows=is_windows)

        if target.needs_wintun:
            if not target.wintun_sha256 and not allow_unpinned:
                raise ValueError(
                    f"Missing pinned SHA-256 for wintun ({target.triple}); pass --allow-unpinned to override"
                )
            wt_archive = tmp_dir / "wintun.zip"
            download_file(target.wintun_url, wt_archive)
            verify_sha256(wt_archive, target.wintun_sha256, allow_unpinned=allow_unpinned)
            wt_extract = tmp_dir / "wintun"
            safe_extract_zip(wt_archive, wt_extract)
            wt_dll = wt_extract / "wintun" / "bin" / "amd64" / "wintun.dll"
            if not wt_dll.is_file():
                wt_dll = _find_extracted_file(wt_extract, "wintun.dll")
            resources_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(wt_dll, resources_dir / "wintun.dll")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Stage relay-box desktop build resources.")
    parser.add_argument(
        "--target",
        required=True,
        choices=sorted(TARGET_MAP.keys()),
        help="Rust target triple to stage resources for.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Path to repository root.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "src-tauri",
        help="Output base directory containing binaries/ and resources/.",
    )
    parser.add_argument(
        "--dev-singbox",
        type=Path,
        default=None,
        help="Use a local sing-box binary instead of downloading.",
    )
    parser.add_argument(
        "--helper-bin",
        type=Path,
        default=None,
        help="Stage a compiled relay-box-helper binary into binaries/.",
    )
    parser.add_argument(
        "--stage-helper-only",
        action="store_true",
        help="Only stage --helper-bin into binaries/ and exit.",
    )
    parser.add_argument(
        "--require-helper",
        action="store_true",
        help="Require staged relay-box-helper sidecar when running --check.",
    )
    parser.add_argument(
        "--print-singbox-sha256",
        action="store_true",
        help="Print lowercase hex SHA-256 of the staged sing-box sidecar and exit.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify staged resources exist without modifying disk.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned download URLs and staging paths without writing files.",
    )
    parser.add_argument(
        "--allow-unpinned",
        action="store_true",
        help="Allow downloading artifacts whose SHA-256 digest is not yet pinned.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    target = TARGET_MAP[args.target]
    repo_root: Path = args.repo_root.resolve()
    out_dir: Path = args.out_dir.resolve()

    if args.print_singbox_sha256:
        sb_path = _staged_singbox_path(out_dir / "binaries", target)
        if not sb_path.is_file():
            print(f"MISSING: {sb_path}", file=sys.stderr)
            return 1
        print(compute_sha256(sb_path))
        return 0

    if args.stage_helper_only:
        if args.helper_bin is None:
            print("ERROR: --stage-helper-only requires --helper-bin", file=sys.stderr)
            return 2
        dst = stage_helper_bin(args.helper_bin.resolve(), out_dir / "binaries", target)
        print(f"Staged helper binary for {target.triple}: {dst}")
        return 0

    if args.check:
        missing = check_staged_resources(out_dir, target, require_helper=args.require_helper)
        if missing:
            for item in missing:
                print(f"MISSING: {item}", file=sys.stderr)
            return 1
        print(f"OK: all staged resources present for {target.triple}")
        return 0

    if args.dry_run:
        print(f"Target: {target.triple}")
        print(f"Repo root: {repo_root}")
        print(f"Out dir: {out_dir}")
        if args.dev_singbox is not None:
            print(f"sing-box: local {args.dev_singbox} -> {_staged_singbox_path(out_dir / 'binaries', target)}")
        else:
            print(f"sing-box: {target.sing_box_url} (sha256={target.sing_box_sha256 or 'UNPINNED'})")
        print(f"python: {target.python_url} (sha256={target.python_sha256 or 'UNPINNED'})")
        print(f"pyyaml: {target.pyyaml_wheel_url} (sha256={target.pyyaml_wheel_sha256 or 'UNPINNED'})")
        print(f"segno: {SEGNO_WHEEL_URL} (sha256={SEGNO_WHEEL_SHA256 or 'UNPINNED'})")
        if args.helper_bin is not None:
            print(f"helper: local {args.helper_bin} -> {_staged_helper_path(out_dir / 'binaries', target)}")
        if target.needs_wintun:
            print(f"wintun: {target.wintun_url} (sha256={target.wintun_sha256 or 'UNPINNED'})")
        print(f"backend: {repo_root / 'app'} -> {out_dir / 'resources' / 'backend'}")
        return 0

    stage_app_sources(repo_root, out_dir / "resources" / "backend")
    if args.dev_singbox is not None:
        stage_dev_singbox(args.dev_singbox, out_dir / "binaries", target)
    if args.helper_bin is not None:
        stage_helper_bin(args.helper_bin.resolve(), out_dir / "binaries", target)
    _stage_downloaded_resources(
        out_dir,
        target,
        allow_unpinned=args.allow_unpinned,
        include_singbox=args.dev_singbox is None,
    )
    print(f"Staged desktop resources for {target.triple} into {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
