#!/usr/bin/env python3
"""Generate a Tauri v2 updater manifest (`latest.json`) from staged release assets.

Pure Python 3.12 stdlib script supporting both signed updater bundles (with `.sig`
sidecar files) and unsigned fallback installer entries for read-only update checks.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SEMVER_RE = re.compile(r"^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$")
MAX_NOTES_LEN = 4000
MAX_SIG_BYTES = 65536


def _validate_repo(repo: str) -> str:
    cleaned = repo.strip()
    if not REPO_RE.match(cleaned):
        raise ValueError(f"Invalid GitHub repo slug: {repo!r} (expected owner/repo)")
    return cleaned


def _normalize_version(raw: str) -> tuple[str, str]:
    """Return `(bare_semver, v_tag)` after strict SemVer validation."""
    cleaned = raw.strip()
    match = SEMVER_RE.match(cleaned)
    if not match:
        raise ValueError(f"Invalid SemVer version: {raw!r}")
    bare = match.group(1)
    return bare, f"v{bare}"


def _safe_regular_assets(assets_dir: Path) -> dict[str, Path]:
    """Collect regular, non-symlink direct children of `assets_dir` safely."""
    if not assets_dir.is_dir():
        raise FileNotFoundError(f"Assets directory not found: {assets_dir}")
    root = assets_dir.resolve()
    assets: dict[str, Path] = {}
    for entry in sorted(assets_dir.iterdir(), key=lambda p: p.name):
        name = entry.name
        if not name or "/" in name or "\\" in name or ".." in name or "\x00" in name:
            continue
        if entry.is_symlink() or not entry.is_file():
            continue
        resolved = entry.resolve()
        if resolved.parent != root or not resolved.is_relative_to(root):
            continue
        assets[name] = resolved
    return assets


def _read_signature(sig_path: Path, assets_root: Path) -> str:
    if sig_path.is_symlink() or not sig_path.is_file():
        raise ValueError(f"Invalid signature file: {sig_path.name}")
    resolved = sig_path.resolve()
    if resolved.parent != assets_root or not resolved.is_relative_to(assets_root):
        raise ValueError(f"Signature file escapes assets directory: {sig_path.name}")
    size = resolved.stat().st_size
    if size == 0 or size > MAX_SIG_BYTES:
        raise ValueError(f"Signature file {sig_path.name} has invalid size: {size}")
    sig = resolved.read_text(encoding="utf-8").strip()
    if not sig:
        raise ValueError(f"Signature file is empty: {sig_path.name}")
    return sig


def _match_darwin_arch(lower_name: str, arch_tokens: tuple[str, ...]) -> bool:
    return any(tok in lower_name for tok in arch_tokens)


def _select_platform_candidates(names: list[str], platform_key: str) -> tuple[list[str], list[str]]:
    """Return `(preferred_updater_assets, fallback_installer_assets)` for a platform."""
    updater: list[str] = []
    fallback: list[str] = []

    if platform_key == "darwin-aarch64":
        arch_tokens = ("aarch64", "arm64")
        for name in names:
            low = name.lower()
            if low.endswith(".app.tar.gz") and _match_darwin_arch(low, arch_tokens):
                updater.append(name)
            elif low.endswith(".dmg") and _match_darwin_arch(low, arch_tokens):
                fallback.append(name)
    elif platform_key == "darwin-x86_64":
        arch_tokens = ("x86_64", "amd64", "x64")
        for name in names:
            low = name.lower()
            if "aarch64" in low or "arm64" in low:
                continue
            if low.endswith(".app.tar.gz") and _match_darwin_arch(low, arch_tokens):
                updater.append(name)
            elif low.endswith(".dmg") and _match_darwin_arch(low, arch_tokens):
                fallback.append(name)
    elif platform_key == "windows-x86_64":
        setup_exes: list[str] = []
        generic_exes: list[str] = []
        for name in names:
            low = name.lower()
            if "aarch64" in low or "arm64" in low:
                continue
            if low.endswith((".nsis.zip", "_setup.exe", "-setup.exe")):
                updater.append(name)
                if low.endswith(".exe"):
                    setup_exes.append(name)
            elif low.endswith(".exe"):
                generic_exes.append(name)
        fallback = setup_exes + generic_exes
    elif platform_key == "linux-x86_64":
        for name in names:
            low = name.lower()
            if "aarch64" in low or "arm64" in low:
                continue
            if low.endswith(".appimage"):
                updater.append(name)
                fallback.append(name)
    return updater, fallback


def _download_url(repo: str, tag: str, filename: str) -> str:
    encoded = urllib.parse.quote(filename, safe="-_.~")
    return f"https://github.com/{repo}/releases/download/{tag}/{encoded}"


def _truncate_notes(raw: str, limit: int = MAX_NOTES_LEN) -> str:
    cleaned = raw.strip()
    if len(cleaned) <= limit:
        return cleaned
    ellipsis = "\n..."
    return cleaned[: limit - len(ellipsis)].rstrip() + ellipsis


def generate_manifest(
    *,
    version: str,
    assets_dir: Path,
    repo: str,
    notes: str = "",
    pub_date: str | None = None,
    require_signed: bool = False,
) -> dict[str, Any]:
    """Build a Tauri v2 `latest.json` payload dictionary."""
    safe_repo = _validate_repo(repo)
    bare_ver, tag = _normalize_version(version)
    assets_root = assets_dir.resolve()
    assets = _safe_regular_assets(assets_dir)
    non_sig_names = [name for name in sorted(assets.keys()) if not name.lower().endswith(".sig")]

    platforms: dict[str, dict[str, str]] = {}
    unsigned_platforms: list[str] = []
    signed_count = 0
    for platform_key in ("darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64"):
        updater_candidates, fallback_candidates = _select_platform_candidates(non_sig_names, platform_key)

        chosen_signed: tuple[str, str] | None = None
        for candidate in updater_candidates:
            sig_name = f"{candidate}.sig"
            if sig_name in assets:
                sig_text = _read_signature(assets[sig_name], assets_root)
                chosen_signed = (candidate, sig_text)
                break

        if chosen_signed is not None:
            filename, sig_text = chosen_signed
            platforms[platform_key] = {
                "url": _download_url(safe_repo, tag, filename),
                "signature": sig_text,
            }
            signed_count += 1
        elif fallback_candidates:
            unsigned_platforms.append(platform_key)
            if not require_signed:
                filename = fallback_candidates[0]
                platforms[platform_key] = {
                    "url": _download_url(safe_repo, tag, filename),
                }

    if require_signed and unsigned_platforms:
        raise ValueError(
            "Missing updater .sig files for platform(s): " + ", ".join(unsigned_platforms)
        )
    if signed_count > 0 and unsigned_platforms:
        raise ValueError(
            "Refusing to emit mixed signed/unsigned updater manifest; missing .sig for: "
            + ", ".join(unsigned_platforms)
        )

    timestamp = pub_date or dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "version": bare_ver,
        "notes": _truncate_notes(notes),
        "pub_date": timestamp,
        "platforms": platforms,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate Tauri v2 updater manifest (latest.json).")
    parser.add_argument("--version", required=True, help="Release tag or SemVer (e.g. v3.0.0 or 3.0.0).")
    parser.add_argument("--assets-dir", type=Path, required=True, help="Directory containing release artifacts.")
    parser.add_argument("--repo", required=True, help="GitHub repository slug (owner/repo).")
    parser.add_argument("--output", type=Path, required=True, help="Output path for latest.json.")
    parser.add_argument("--notes-file", type=Path, default=None, help="Optional Markdown release notes file.")
    parser.add_argument(
        "--require-signed",
        action="store_true",
        help="Fail unless every discovered platform has a signed updater .sig file.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    notes = ""
    if args.notes_file is not None:
        if not args.notes_file.is_file():
            print(f"ERROR: notes file not found: {args.notes_file}", file=sys.stderr)
            return 1
        notes = args.notes_file.read_text(encoding="utf-8")

    try:
        manifest = generate_manifest(
            version=args.version,
            assets_dir=args.assets_dir,
            repo=args.repo,
            notes=notes,
            require_signed=args.require_signed,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Generated updater manifest for {manifest['version']} ({len(manifest['platforms'])} platforms) -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
