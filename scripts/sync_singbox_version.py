#!/usr/bin/env python3
"""Synchronize and validate the pinned sing-box version from sing-box.lock.json across the repo."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

LOCK_FILENAME = "sing-box.lock.json"
REQUIRED_PLATFORMS: tuple[str, ...] = (
    "darwin-arm64",
    "darwin-amd64",
    "windows-amd64",
    "linux-amd64",
    "linux-arm64",
)
STABLE_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_ARCHIVE_EXTS = frozenset({"tar.gz", "zip"})


def load_and_validate_lock(repo_root: Path) -> dict[str, Any]:
    """Load and strictly validate `<repo_root>/sing-box.lock.json`."""
    lock_path = repo_root / LOCK_FILENAME
    if not lock_path.is_file():
        raise FileNotFoundError(f"Missing lockfile: {lock_path}")

    raw = json.loads(lock_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{LOCK_FILENAME} must contain a JSON object")

    version = raw.get("version")
    if not isinstance(version, str) or not STABLE_SEMVER_RE.match(version):
        raise ValueError(f"Invalid sing-box version in {LOCK_FILENAME}: {version!r}")

    channel = raw.get("channel")
    if channel != "stable":
        raise ValueError(f"Unsupported channel in {LOCK_FILENAME}: {channel!r} (expected 'stable')")

    upstream_repo = raw.get("upstream_repo")
    if not isinstance(upstream_repo, str) or not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", upstream_repo):
        raise ValueError(f"Invalid upstream_repo in {LOCK_FILENAME}: {upstream_repo!r}")

    ghcr_image = raw.get("ghcr_image")
    if not isinstance(ghcr_image, str) or not ghcr_image.startswith("ghcr.io/"):
        raise ValueError(f"Invalid ghcr_image in {LOCK_FILENAME}: {ghcr_image!r}")

    archives = raw.get("archives")
    if not isinstance(archives, dict):
        raise ValueError(f"{LOCK_FILENAME} 'archives' must be a JSON object")

    missing = [plat for plat in REQUIRED_PLATFORMS if plat not in archives]
    if missing:
        raise ValueError(f"{LOCK_FILENAME} missing required archive entries: {', '.join(missing)}")

    for plat in REQUIRED_PLATFORMS:
        entry = archives[plat]
        if not isinstance(entry, dict):
            raise ValueError(f"{LOCK_FILENAME} archives[{plat!r}] must be an object")
        ext = entry.get("ext")
        if ext not in ALLOWED_ARCHIVE_EXTS:
            raise ValueError(f"{LOCK_FILENAME} archives[{plat!r}].ext invalid: {ext!r}")
        sha256 = entry.get("sha256")
        if not isinstance(sha256, str) or not HEX64_RE.match(sha256):
            raise ValueError(f"{LOCK_FILENAME} archives[{plat!r}].sha256 invalid: {sha256!r}")

    return raw


def _sync_rules(version: str) -> list[tuple[str, list[tuple[str, str, int, str]]]]:
    """Return `(relative_path, [(regex, replacement, expected_count, label), ...])`."""
    return [
        (
            "Dockerfile",
            [
                (
                    r"(?m)^ARG SING_BOX_VERSION=[0-9]+\.[0-9]+\.[0-9]+$",
                    f"ARG SING_BOX_VERSION={version}",
                    1,
                    "Dockerfile ARG SING_BOX_VERSION",
                ),
            ],
        ),
        (
            "docker-compose.yml",
            [
                (
                    r"SING_BOX_VERSION: \$\{SING_BOX_VERSION:-[0-9]+\.[0-9]+\.[0-9]+\}",
                    f"SING_BOX_VERSION: ${{SING_BOX_VERSION:-{version}}}",
                    1,
                    "docker-compose.yml SING_BOX_VERSION",
                ),
            ],
        ),
        (
            "docker-compose.tun.yml",
            [
                (
                    r"SING_BOX_VERSION: \$\{SING_BOX_VERSION:-[0-9]+\.[0-9]+\.[0-9]+\}",
                    f"SING_BOX_VERSION: ${{SING_BOX_VERSION:-{version}}}",
                    1,
                    "docker-compose.tun.yml SING_BOX_VERSION",
                ),
            ],
        ),
        (
            "docker-compose.hardened.yml",
            [
                (
                    r"SING_BOX_VERSION: \$\{SING_BOX_VERSION:-[0-9]+\.[0-9]+\.[0-9]+\}",
                    f"SING_BOX_VERSION: ${{SING_BOX_VERSION:-{version}}}",
                    1,
                    "docker-compose.hardened.yml SING_BOX_VERSION",
                ),
            ],
        ),
        (
            ".env.example",
            [
                (
                    r"(?m)^SING_BOX_VERSION=[0-9]+\.[0-9]+\.[0-9]+$",
                    f"SING_BOX_VERSION={version}",
                    1,
                    ".env.example SING_BOX_VERSION",
                ),
            ],
        ),
        (
            "data/baremetal.env.example",
            [
                (
                    r"(?m)^SING_BOX_VERSION=[0-9]+\.[0-9]+\.[0-9]+$",
                    f"SING_BOX_VERSION={version}",
                    1,
                    "data/baremetal.env.example SING_BOX_VERSION",
                ),
            ],
        ),
        (
            "scripts/baremetal.sh",
            [
                (
                    r'(?m)^DEFAULT_SING_BOX_VERSION="[0-9]+\.[0-9]+\.[0-9]+"$',
                    f'DEFAULT_SING_BOX_VERSION="{version}"',
                    1,
                    "scripts/baremetal.sh DEFAULT_SING_BOX_VERSION",
                ),
            ],
        ),
        (
            "README.md",
            [
                (
                    r"sing--box-v[0-9]+\.[0-9]+\.[0-9]+-2ea44f",
                    f"sing--box-v{version}-2ea44f",
                    1,
                    "README.md sing-box badge",
                ),
                (
                    r"sing-box v[0-9]+\.[0-9]+\.[0-9]+",
                    f"sing-box v{version}",
                    3,
                    "README.md sing-box references",
                ),
                (
                    r"(\|\s*`SING_BOX_VERSION`\s*\|\s*`)[0-9]+\.[0-9]+\.[0-9]+(`)",
                    rf"\g<1>{version}\g<2>",
                    1,
                    "README.md SING_BOX_VERSION table default",
                ),
            ],
        ),
        (
            "README.zh-CN.md",
            [
                (
                    r"sing--box-v[0-9]+\.[0-9]+\.[0-9]+-2ea44f",
                    f"sing--box-v{version}-2ea44f",
                    1,
                    "README.zh-CN.md sing-box badge",
                ),
                (
                    r"sing-box v[0-9]+\.[0-9]+\.[0-9]+",
                    f"sing-box v{version}",
                    3,
                    "README.zh-CN.md sing-box references",
                ),
                (
                    r"(\|\s*`SING_BOX_VERSION`\s*\|\s*`)[0-9]+\.[0-9]+\.[0-9]+(`)",
                    rf"\g<1>{version}\g<2>",
                    1,
                    "README.zh-CN.md SING_BOX_VERSION table default",
                ),
            ],
        ),
        (
            "docs/index.html",
            [
                (
                    r"sing-box v[0-9]+\.[0-9]+\.[0-9]+",
                    f"sing-box v{version}",
                    3,
                    "docs/index.html sing-box references",
                ),
            ],
        ),
        (
            "docs/main.js",
            [
                (
                    r"sing-box v[0-9]+\.[0-9]+\.[0-9]+",
                    f"sing-box v{version}",
                    2,
                    "docs/main.js sing-box references",
                ),
            ],
        ),
        (
            "docs/ios/index.html",
            [
                (
                    r"sing-box v[0-9]+\.[0-9]+\.[0-9]+",
                    f"sing-box v{version}",
                    4,
                    "docs/ios/index.html sing-box references",
                ),
            ],
        ),
        (
            "ios/README.md",
            [
                (
                    r"sing--box%20v[0-9]+\.[0-9]+\.[0-9]+-indigo",
                    f"sing--box%20v{version}-indigo",
                    1,
                    "ios/README.md sing-box badge",
                ),
                (
                    r"sing-box v[0-9]+\.[0-9]+\.[0-9]+",
                    f"sing-box v{version}",
                    2,
                    "ios/README.md sing-box references",
                ),
            ],
        ),
        (
            "ios/THIRD_PARTY_NOTICES.md",
            [
                (
                    r"(https://github\.com/SagerNet/sing-box \(`v)[0-9]+\.[0-9]+\.[0-9]+(`\))",
                    rf"\g<1>{version}\g<2>",
                    1,
                    "ios/THIRD_PARTY_NOTICES.md sing-box version",
                ),
            ],
        ),
        (
            "ios/RelayBoxAppTests/LibboxIntegrationTests.swift",
            [
                (
                    r'(#expect\(version == ")[0-9]+\.[0-9]+\.[0-9]+("\))',
                    rf"\g<1>{version}\g<2>",
                    1,
                    "ios/RelayBoxAppTests/LibboxIntegrationTests.swift LibboxVersion expectation",
                ),
            ],
        ),
        (
            "ios/docs/architecture/ARCHITECTURE.md",
            [
                (
                    r"sing-box v[0-9]+\.[0-9]+\.[0-9]+",
                    f"sing-box v{version}",
                    2,
                    "ios/docs/architecture/ARCHITECTURE.md sing-box references",
                ),
            ],
        ),
        (
            "ios/docs/architecture/BUILD_AND_SIGNING.md",
            [
                (
                    r"sing-box v[0-9]+\.[0-9]+\.[0-9]+",
                    f"sing-box v{version}",
                    1,
                    "ios/docs/architecture/BUILD_AND_SIGNING.md sing-box reference",
                ),
            ],
        ),
        (
            "ios/docs/external/app-store-description.md",
            [
                (
                    r"sing-box v[0-9]+\.[0-9]+\.[0-9]+",
                    f"sing-box v{version}",
                    5,
                    "ios/docs/external/app-store-description.md sing-box references",
                ),
            ],
        ),
        (
            "ios/docs/external/support-site/index.html",
            [
                (
                    r"sing-box v[0-9]+\.[0-9]+\.[0-9]+",
                    f"sing-box v{version}",
                    1,
                    "ios/docs/external/support-site/index.html sing-box reference",
                ),
            ],
        ),
    ]


def sync_singbox_versions(repo_root: Path, *, check_only: bool = False) -> list[str]:
    """Check or synchronize all derived sing-box version references against `sing-box.lock.json`."""
    lock = load_and_validate_lock(repo_root)
    version = str(lock["version"])
    changed: list[str] = []
    staged: list[tuple[Path, str]] = []

    for rel_path, rules in _sync_rules(version):
        file_path = repo_root / rel_path
        if not file_path.is_file():
            raise FileNotFoundError(f"Missing target file for sing-box sync: {file_path}")
        original = file_path.read_text(encoding="utf-8")
        updated = original
        for pattern, replacement, expected_count, label in rules:
            updated, count = re.subn(pattern, replacement, updated)
            if count != expected_count:
                raise RuntimeError(
                    f"Failed to sync {label} in {rel_path}: expected {expected_count} match(es), got {count}"
                )
        if updated != original:
            changed.append(rel_path)
            staged.append((file_path, updated))

    if not check_only:
        for file_path, updated in staged:
            file_path.write_text(updated, encoding="utf-8")

    return changed


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Synchronize or validate sing-box version references from sing-box.lock.json."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Exit non-zero if any derived file has drifted.")
    mode.add_argument("--apply", action="store_true", help="Update derived files to match sing-box.lock.json.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root directory.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()
    try:
        lock = load_and_validate_lock(repo_root)
        changed = sync_singbox_versions(repo_root, check_only=bool(args.check))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    version = lock["version"]
    if args.check:
        if changed:
            print(f"DRIFT: {len(changed)} file(s) out of sync with {LOCK_FILENAME} (v{version}):", file=sys.stderr)
            for rel in changed:
                print(f"  - {rel}", file=sys.stderr)
            return 1
        print(f"OK: all sing-box references match {LOCK_FILENAME} (v{version}).")
        return 0

    if changed:
        print(f"Updated {len(changed)} file(s) to sing-box v{version}:")
        for rel in changed:
            print(f"  - {rel}")
    else:
        print(f"OK: already in sync with {LOCK_FILENAME} (v{version}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
