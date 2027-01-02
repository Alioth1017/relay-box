#!/usr/bin/env python3
"""Prepare a relay-box release: archive [Unreleased] in CHANGELOG.md and bump all version refs."""

from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from extract_changelog import (  # noqa: E402
    DEFAULT_REPO_SLUG,
    SECTION_HEADER_RE,
    build_release_notes,
    normalize_version,
    parse_changelog,
    validate_repo_versions,
)

LOCAL_CARGO_PACKAGES = (
    "relay-box-desktop",
    "relay-box-helper",
    "relay-box-ipc",
    "relay-box-sysproxy",
)


def _replace_required(text: str, pattern: str, replacement: str, label: str) -> str:
    new_text, count = re.subn(pattern, replacement, text, count=1)
    if count != 1:
        raise RuntimeError(f"Failed to update {label} (expected 1 match, got {count})")
    return new_text


def _update_cargo_lock_workspace_versions(text: str, bare: str) -> str:
    """Update `version = "..."` only for the 4 local workspace crates in Cargo.lock."""
    updated = text
    for pkg in LOCAL_CARGO_PACKAGES:
        pat = rf'(?ms)(^\[\[package\]\]\r?\nname\s*=\s*"{re.escape(pkg)}"\r?\nversion\s*=\s*")[^"]+("(?!\r?\nsource\s*=))'
        updated = _replace_required(updated, pat, rf"\g<1>{bare}\g<2>", f"desktop/Cargo.lock ({pkg})")
    return updated


def _update_changelog_text(
    text: str,
    tag: str,
    release_date: str,
    *,
    allow_empty: bool,
    repo_slug: str = DEFAULT_REPO_SLUG,
) -> str:
    sections = parse_changelog(text)
    if "Unreleased" not in sections:
        raise ValueError("CHANGELOG.md is missing '## [Unreleased]'")
    if tag in sections:
        raise ValueError(f"CHANGELOG.md already contains section '## [{tag}]'")

    unreleased_body = sections["Unreleased"][1].strip()
    if not unreleased_body and not allow_empty:
        raise ValueError(
            "CHANGELOG.md '## [Unreleased]' section is empty. "
            "Add release notes under [Unreleased] first, or pass --allow-empty."
        )

    prev_tag = next((k for k in sections if k != "Unreleased"), "")
    matches = list(SECTION_HEADER_RE.finditer(text))
    unreleased_match = next(m for m in matches if m.group("label").strip() == "Unreleased")
    unreleased_idx = matches.index(unreleased_match)
    next_start = matches[unreleased_idx + 1].start() if unreleased_idx + 1 < len(matches) else len(text)

    entry_body = unreleased_body or "### Changed\n- Maintenance release."
    replacement_block = (
        f"## [Unreleased]\n\n"
        f"## [{tag}] - {release_date}\n\n"
        f"{entry_body}\n\n"
    )
    updated = text[: unreleased_match.start()] + replacement_block + text[next_start:]

    # Update [Unreleased] compare link
    unreleased_link_re = re.compile(r"^\[Unreleased\]:\s*https://github\.com/[^\s]+$", re.MULTILINE)
    new_unreleased_link = f"[Unreleased]: https://github.com/{repo_slug}/compare/{tag}...HEAD"
    if unreleased_link_re.search(updated):
        updated = unreleased_link_re.sub(new_unreleased_link, updated, count=1)
    else:
        updated = updated.rstrip() + f"\n\n{new_unreleased_link}\n"

    # Insert [tag] compare link right above [prev_tag] (or below [Unreleased])
    if prev_tag:
        new_tag_link = f"[{tag}]: https://github.com/{repo_slug}/compare/{prev_tag}...{tag}"
        prev_link_re = re.compile(rf"^\[{re.escape(prev_tag)}\]:\s*https://github\.com/[^\s]+$", re.MULTILINE)
        m_prev = prev_link_re.search(updated)
        if m_prev:
            updated = updated[: m_prev.start()] + new_tag_link + "\n" + updated[m_prev.start() :]
        else:
            updated = updated.rstrip() + f"\n{new_tag_link}\n"
    else:
        new_tag_link = f"[{tag}]: https://github.com/{repo_slug}/releases/tag/{tag}"
        updated = updated.rstrip() + f"\n{new_tag_link}\n"

    return updated


def bump_release(
    version: str,
    *,
    repo_root: Path,
    release_date: str | None = None,
    dry_run: bool = False,
    allow_empty: bool = False,
) -> dict[str, Any]:
    """Archive [Unreleased] into `version` and synchronize all version references."""
    tag = normalize_version(version)
    bare = tag[1:]
    date_str = release_date or dt.date.today().isoformat()
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", date_str):
        raise ValueError(f"Invalid release date {date_str!r} (expected YYYY-MM-DD)")

    changelog_path = repo_root / "CHANGELOG.md"
    if not changelog_path.is_file():
        raise FileNotFoundError(f"CHANGELOG.md not found at {changelog_path}")

    new_changelog = _update_changelog_text(
        changelog_path.read_text(encoding="utf-8"),
        tag,
        date_str,
        allow_empty=allow_empty,
    )

    version_targets: list[tuple[Path, str, str, str]] = [
        (
            repo_root / "app" / "__init__.py",
            r'(__version__\s*=\s*")[^"]+(")',
            rf"\g<1>{bare}\g<2>",
            "app/__init__.py",
        ),
        (
            repo_root / "app" / "web" / "index.html",
            r'(id="sidebar-version-text">)v[^<]+(</span>)',
            rf"\g<1>{tag}\g<2>",
            "app/web/index.html",
        ),
        (
            repo_root / "docs" / "index.html",
            r'(class="footer-meta mono">)v[0-9][^·\s]*(\s*·)',
            rf"\g<1>{tag}\g<2>",
            "docs/index.html",
        ),
        (
            repo_root / "docs" / "ios" / "index.html",
            r'(class="meta-pill">)v[0-9][^·\s]*(\s*·)',
            rf"\g<1>{tag}\g<2>",
            "docs/ios/index.html",
        ),
        (
            repo_root / "README.md",
            r"(release-)v[0-9][^\s\"')-]+(-0b847a)",
            rf"\g<1>{tag}\g<2>",
            "README.md",
        ),
        (
            repo_root / "README.zh-CN.md",
            r"(release-)v[0-9][^\s\"')-]+(-0b847a)",
            rf"\g<1>{tag}\g<2>",
            "README.zh-CN.md",
        ),
        (
            repo_root / "desktop" / "Cargo.toml",
            r'(?ms)(^\[workspace\.package\][^\[]*?^version\s*=\s*")[^"]+(")',
            rf"\g<1>{bare}\g<2>",
            "desktop/Cargo.toml",
        ),
        (
            repo_root / "desktop" / "src-tauri" / "tauri.conf.json",
            r'("version"\s*:\s*")[^"]+(")',
            rf"\g<1>{bare}\g<2>",
            "desktop/src-tauri/tauri.conf.json",
        ),
        (
            repo_root / "ios" / "Config" / "Version.xcconfig",
            r"(?m)(^MARKETING_VERSION\s*=\s*)[^\s]+",
            rf"\g<1>{bare}",
            "ios/Config/Version.xcconfig",
        ),
        (
            repo_root / "ios" / "docs" / "external" / "README.md",
            r"(\(`)v[0-9][^\s`]*(`\))",
            rf"\g<1>{tag}\g<2>",
            "ios/docs/external/README.md",
        ),
        (
            repo_root / "ios" / "docs" / "external" / "app-store-description.md",
            r"(?m)^(##? (?:App Store Listing Draft|What's New) \()v[0-9][^\s)]*(\))$",
            rf"\g<1>{tag}\g<2>",
            "ios/docs/external/app-store-description.md",
        ),
        (
            repo_root / "ios" / "docs" / "external" / "support-site" / "index.html",
            r"(Support Center · )v[0-9][^·\s<]*(\s*·)",
            rf"\g<1>{tag}\g<2>",
            "ios/docs/external/support-site/index.html",
        ),
    ]

    staged_writes: list[tuple[Path, str]] = [(changelog_path, new_changelog)]
    for path, pat, repl, label in version_targets:
        if not path.is_file():
            raise FileNotFoundError(f"Missing version file: {path}")
        updated = _replace_required(path.read_text(encoding="utf-8"), pat, repl, label)
        staged_writes.append((path, updated))

    cargo_lock_path = repo_root / "desktop" / "Cargo.lock"
    if cargo_lock_path.is_file():
        updated_lock = _update_cargo_lock_workspace_versions(cargo_lock_path.read_text(encoding="utf-8"), bare)
        staged_writes.append((cargo_lock_path, updated_lock))

    if not dry_run:
        for path, content in staged_writes:
            path.write_text(content, encoding="utf-8")
        errors = validate_repo_versions(repo_root)
        if errors:
            raise RuntimeError("Post-bump validation failed: " + "; ".join(errors))
        notes = build_release_notes(tag, changelog_path=changelog_path, repo_root=repo_root)
    else:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            tmp_cl = Path(td) / "CHANGELOG.md"
            tmp_cl.write_text(new_changelog, encoding="utf-8")
            notes = build_release_notes(tag, changelog_path=tmp_cl, repo_root=repo_root)

    return {
        "tag": tag,
        "version": bare,
        "date": date_str,
        "dry_run": dry_run,
        "files": [str(p.relative_to(repo_root)) for p, _ in staged_writes],
        "release_notes": notes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bump relay-box version and archive CHANGELOG.md.")
    parser.add_argument("version", help="New SemVer version (e.g. 0.8.2 or v0.8.2)")
    parser.add_argument("--date", help="Override release date (YYYY-MM-DD)")
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without modifying files")
    parser.add_argument("--allow-empty", action="store_true", help="Allow archiving an empty [Unreleased] section")
    parser.add_argument("--repo-root", type=Path, default=None, help="Repository root path")
    args = parser.parse_args(argv)

    repo_root = (args.repo_root or Path(__file__).resolve().parent.parent).resolve()
    try:
        result = bump_release(
            args.version,
            repo_root=repo_root,
            release_date=args.date,
            dry_run=args.dry_run,
            allow_empty=args.allow_empty,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    tag = result["tag"]
    prefix = "[DRY RUN] Would update" if result["dry_run"] else "Updated"
    print(f"{prefix} {len(result['files'])} files for {tag} ({result['date']}):")
    for rel in result["files"]:
        print(f"  - {rel}")
    print("\n--- Release Notes Preview ---")
    print(result["release_notes"].rstrip())
    print("-----------------------------")
    if not result["dry_run"]:
        print("\nNext steps:")
        print("  git add -A")
        print(f'  git commit -m "chore(release): bump version to {tag}"')
        print(f'  git tag -a {tag} -m "Release {tag}"')
        print(f"  git push origin main {tag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
