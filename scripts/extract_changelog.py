#!/usr/bin/env python3
"""Extract release notes from CHANGELOG.md (with git-log fallback) and validate version sync."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

DEFAULT_REPO_SLUG = "Alioth1017/relay-box"
SEMVER_RE = re.compile(r"^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$")
SECTION_HEADER_RE = re.compile(r"^##\s+\[(?P<label>[^\]\n]+)\](?:\s*-\s*(?P<date>\d{4}-\d{2}-\d{2}))?\s*$", re.MULTILINE)
REF_LINK_RE = re.compile(r"^\[[^\]]+\]:\s*https?://\S+\s*$", re.MULTILINE)
CONV_COMMIT_RE = re.compile(r"^(?P<type>[a-zA-Z]+)(?:\([^)]+\))?(?P<bang>!)?:\s*(?P<desc>.+)$")

TYPE_TO_SECTION = {
    "feat": "Added",
    "perf": "Performance",
    "security": "Security",
    "fix": "Fixed",
    "refactor": "Changed",
    "style": "Changed",
    "docs": "Changed",
    "chore": "Changed",
}
SECTION_ORDER = ("Added", "Performance", "Security", "Fixed", "Changed")


def normalize_version(raw: str) -> str:
    """Validate SemVer string and return a `v`-prefixed tag (e.g. `v0.8.1`)."""
    cleaned = str(raw or "").strip()
    m = SEMVER_RE.match(cleaned)
    if not m:
        raise ValueError(f"Invalid SemVer version: {raw!r}")
    return f"v{m.group(1)}"


def _strip_ref_links(body: str) -> str:
    lines = body.splitlines()
    while lines and (not lines[-1].strip() or REF_LINK_RE.match(lines[-1].strip())):
        lines.pop()
    return "\n".join(lines).strip()


def parse_changelog(text: str) -> dict[str, tuple[str, str]]:
    """Parse CHANGELOG.md into `{label: (date, body)}` preserving document order."""
    matches = list(SECTION_HEADER_RE.finditer(text))
    sections: dict[str, tuple[str, str]] = {}
    for idx, match in enumerate(matches):
        label = match.group("label").strip()
        date = (match.group("date") or "").strip()
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        body = _strip_ref_links(text[start:end])
        sections[label] = (date, body)
    return sections


def find_previous_tag(
    version: str,
    known_versions: list[str] | None = None,
    repo_root: Path | None = None,
) -> str:
    """Return the previous release tag before `version`, or empty string if none exists."""
    target = normalize_version(version)
    if known_versions:
        ver_list = [v for v in known_versions if v.lower() != "unreleased"]
        if target in ver_list:
            idx = ver_list.index(target)
            if idx + 1 < len(ver_list):
                return ver_list[idx + 1]
    if repo_root is None:
        return ""
    proc = subprocess.run(
        ["git", "tag", "--sort=-v:refname"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return ""
    tags = [t.strip() for t in proc.stdout.splitlines() if t.strip().startswith("v")]
    if target in tags:
        idx = tags.index(target)
        return tags[idx + 1] if idx + 1 < len(tags) else ""
    return tags[0] if tags else ""


def fallback_from_git(version: str, prev_tag: str, repo_root: Path) -> str:
    """Generate grouped Markdown notes from git log when CHANGELOG.md lacks `version`."""
    target = normalize_version(version)
    rev_range = f"{prev_tag}..{target}" if prev_tag else target
    proc = subprocess.run(
        ["git", "log", rev_range, "--no-merges", "--format=%s"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return ""

    grouped: dict[str, list[str]] = {sec: [] for sec in SECTION_ORDER}
    for raw_line in proc.stdout.splitlines():
        subj = raw_line.strip()
        if not subj:
            continue
        if re.match(r"^chore\(release\):\s*bump version\b", subj, re.IGNORECASE):
            continue
        m = CONV_COMMIT_RE.match(subj)
        if m:
            ctype = m.group("type").lower()
            desc = m.group("desc").strip()
            section = TYPE_TO_SECTION.get(ctype, "Changed")
            grouped[section].append(f"- {desc}")
        else:
            grouped["Changed"].append(f"- {subj}")

    blocks: list[str] = []
    for section in SECTION_ORDER:
        items = grouped[section]
        if items:
            blocks.append(f"### {section}\n" + "\n".join(items))
    return "\n\n".join(blocks).strip()


def build_release_notes(
    version: str,
    *,
    changelog_path: Path,
    repo_root: Path,
    include_upgrade_footer: bool = True,
    repo_slug: str = DEFAULT_REPO_SLUG,
) -> str:
    """Build final release notes Markdown for `version`."""
    tag = normalize_version(version)
    sections: dict[str, tuple[str, str]] = {}
    if changelog_path.is_file():
        sections = parse_changelog(changelog_path.read_text(encoding="utf-8"))

    known_versions = list(sections.keys())
    prev_tag = find_previous_tag(tag, known_versions=known_versions, repo_root=repo_root)

    body = sections[tag][1] if tag in sections and sections[tag][1] else fallback_from_git(tag, prev_tag, repo_root)

    if not body:
        body = f"Release {tag}."

    if not include_upgrade_footer:
        return body + "\n"

    image_ref = f"ghcr.io/{repo_slug.lower()}:{tag}"
    footer_lines = [
        "### Docker Image & Upgrade",
        f"- Multi-arch image (`linux/amd64`, `linux/arm64`): `{image_ref}`",
        "```bash",
        "docker compose -f docker-compose.ghcr.yml pull && docker compose -f docker-compose.ghcr.yml up -d",
        "```",
        "",
        "### Desktop Client & Checksums",
        "- Windows/macOS/Linux installers and `SHA256SUMS.txt` are on the GitHub Release page.",
        "- Unsigned first run: macOS `xattr -cr /Applications/RelayBox.app`; Windows SmartScreen **More info -> Run anyway**.",
    ]
    if prev_tag:
        compare_url = f"https://github.com/{repo_slug}/compare/{prev_tag}...{tag}"
        footer_lines.append(f"**Full Changelog**: [{prev_tag}...{tag}]({compare_url})")
    else:
        tag_url = f"https://github.com/{repo_slug}/releases/tag/{tag}"
        footer_lines.append(f"**Release Tag**: [{tag}]({tag_url})")

    return body.rstrip() + "\n\n---\n\n" + "\n".join(footer_lines) + "\n"


def _extract_single(path: Path, pattern: str, label: str, errors: list[str]) -> str | None:
    if not path.is_file():
        errors.append(f"Missing file: {path}")
        return None
    text = path.read_text(encoding="utf-8")
    m = re.search(pattern, text)
    if not m:
        errors.append(f"Could not find {label} in {path}")
        return None
    return m.group(1).strip()


def validate_repo_versions(repo_root: Path) -> list[str]:
    """Validate version consistency across repo files and CHANGELOG.md."""
    errors: list[str] = []
    app_ver = _extract_single(
        repo_root / "app" / "__init__.py",
        r'__version__\s*=\s*"([^"]+)"',
        "__version__",
        errors,
    )
    if app_ver is None:
        return errors

    try:
        expected_tag = normalize_version(app_ver)
    except ValueError as exc:
        errors.append(str(exc))
        return errors
    expected_bare = expected_tag[1:]

    checks = [
        (
            repo_root / "app" / "web" / "index.html",
            r'id="sidebar-version-text">v([^<]+)</span>',
            "sidebar-version-text",
        ),
        (
            repo_root / "docs" / "index.html",
            r'class="footer-meta mono">v([0-9][^·\s]*)\s*·',
            "docs footer version",
        ),
        (
            repo_root / "docs" / "ios" / "index.html",
            r'class="meta-pill">v([0-9][^·\s]*)\s*·',
            "docs/ios/index.html version",
        ),
        (
            repo_root / "README.md",
            r"release-v([0-9][^\s\"')-]+)-0b847a",
            "README.md release badge",
        ),
        (
            repo_root / "README.zh-CN.md",
            r"release-v([0-9][^\s\"')-]+)-0b847a",
            "README.zh-CN.md release badge",
        ),
        (
            repo_root / "desktop" / "Cargo.toml",
            r'(?ms)^\[workspace\.package\][^\[]*?^version\s*=\s*"([^"]+)"',
            "desktop/Cargo.toml workspace version",
        ),
        (
            repo_root / "ios" / "Config" / "Version.xcconfig",
            r"(?m)^MARKETING_VERSION\s*=\s*([^\s]+)",
            "ios/Config/Version.xcconfig MARKETING_VERSION",
        ),
        (
            repo_root / "ios" / "docs" / "external" / "README.md",
            r"\(`v([0-9][^\s`]*)`\)",
            "ios/docs/external/README.md version",
        ),
        (
            repo_root / "ios" / "docs" / "external" / "support-site" / "index.html",
            r"Support Center · v([0-9][^·\s<]*)\s*·",
            "ios/docs/external/support-site/index.html version",
        ),
    ]
    for path, pat, label in checks:
        found = _extract_single(path, pat, label, errors)
        if found is not None and found != expected_bare:
            errors.append(f"Version mismatch in {label}: found {found!r}, expected {expected_bare!r}")

    tauri_conf_path = repo_root / "desktop" / "src-tauri" / "tauri.conf.json"
    if not tauri_conf_path.is_file():
        errors.append(f"Missing file: {tauri_conf_path}")
    else:
        try:
            tauri_conf = json.loads(tauri_conf_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Invalid JSON in {tauri_conf_path}: {exc}")
        else:
            found_tauri = tauri_conf.get("version") if isinstance(tauri_conf, dict) else None
            if not isinstance(found_tauri, str) or not found_tauri.strip():
                errors.append(f"Could not find desktop/src-tauri/tauri.conf.json version in {tauri_conf_path}")
            elif found_tauri.strip() != expected_bare:
                errors.append(
                    f"Version mismatch in desktop/src-tauri/tauri.conf.json version: "
                    f"found {found_tauri.strip()!r}, expected {expected_bare!r}"
                )

    changelog_path = repo_root / "CHANGELOG.md"
    if not changelog_path.is_file():
        errors.append(f"Missing CHANGELOG.md at {changelog_path}")
        return errors

    sections = parse_changelog(changelog_path.read_text(encoding="utf-8"))
    if "Unreleased" not in sections:
        errors.append("CHANGELOG.md is missing the '## [Unreleased]' section")
    if expected_tag not in sections:
        errors.append(f"CHANGELOG.md is missing an entry for '## [{expected_tag}]'")
    elif not sections[expected_tag][1]:
        errors.append(f"CHANGELOG.md section '## [{expected_tag}]' is empty")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Extract release notes from CHANGELOG.md and validate versions.")
    parser.add_argument("--version", help="Release version tag (e.g. v0.8.1 or 0.8.1)")
    parser.add_argument("--output", type=Path, help="Write extracted Markdown to this file instead of stdout")
    parser.add_argument("--no-footer", action="store_true", help="Omit Docker upgrade & Full Changelog footer")
    parser.add_argument("--changelog", type=Path, default=None, help="Path to CHANGELOG.md")
    parser.add_argument("--repo-root", type=Path, default=None, help="Repository root path")
    parser.add_argument("--validate", action="store_true", help="Validate CHANGELOG.md and version sync")
    args = parser.parse_args(argv)

    repo_root = (args.repo_root or Path(__file__).resolve().parent.parent).resolve()
    changelog_path = (args.changelog or (repo_root / "CHANGELOG.md")).resolve()

    if args.validate:
        errors = validate_repo_versions(repo_root)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print("OK: CHANGELOG.md and all version references are in sync.")
        if not args.version:
            return 0

    if not args.version:
        parser.error("Provide --version <tag> or --validate")

    notes = build_release_notes(
        args.version,
        changelog_path=changelog_path,
        repo_root=repo_root,
        include_upgrade_footer=not args.no_footer,
    )
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(notes, encoding="utf-8")
    else:
        sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
