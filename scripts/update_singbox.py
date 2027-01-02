#!/usr/bin/env python3
"""Check SagerNet/sing-box upstream releases, verify hashes & GHCR readiness, and prepare Mode B bumps."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from extract_changelog import SECTION_HEADER_RE, parse_changelog, validate_repo_versions  # noqa: E402
from release import bump_release  # noqa: E402
from sync_singbox_version import (  # noqa: E402
    HEX64_RE,
    LOCK_FILENAME,
    REQUIRED_PLATFORMS,
    load_and_validate_lock,
    sync_singbox_versions,
)

STABLE_TAG_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
PLATFORM_ARCHIVE_EXT: dict[str, str] = {
    "darwin-arm64": "tar.gz",
    "darwin-amd64": "tar.gz",
    "windows-amd64": "zip",
    "linux-amd64": "tar.gz",
    "linux-arm64": "tar.gz",
}
REQUIRED_GHCR_PLATFORMS: tuple[str, ...] = ("linux/amd64", "linux/arm64")
USER_AGENT = "relay-box-singbox-updater/1.0"
OCI_ACCEPT_HEADER = (
    "application/vnd.oci.image.index.v1+json, "
    "application/vnd.docker.distribution.manifest.list.v2+json"
)


def parse_stable_semver(raw: str) -> tuple[int, int, int]:
    """Parse strict stable SemVer (`X.Y.Z` or `vX.Y.Z`), rejecting prereleases and metadata."""
    cleaned = str(raw or "").strip()
    m = STABLE_TAG_RE.match(cleaned)
    if not m:
        raise ValueError(f"Not a stable SemVer version: {raw!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def classify_bump(old_ver: str, new_ver: str) -> str:
    """Classify upgrade from `old_ver` to `new_ver` as none/patch/minor/major."""
    old_t = parse_stable_semver(old_ver)
    new_t = parse_stable_semver(new_ver)
    if new_t <= old_t:
        return "none"
    if new_t[0] > old_t[0]:
        return "major"
    if new_t[1] > old_t[1]:
        return "minor"
    return "patch"


def _github_get_json(url: str, *, token: str = "") -> dict[str, Any]:
    if not url.startswith("https://api.github.com/"):
        raise ValueError(f"Refusing non-GitHub API URL: {url}")
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
    }
    if token.strip():
        headers["Authorization"] = f"Bearer {token.strip()}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Unexpected JSON payload from {url}")
    return data


def fetch_upstream_release(repo: str, version: str | None = None, *, token: str = "") -> dict[str, Any]:
    """Fetch a stable upstream GitHub Release (latest or pinned version)."""
    if version:
        norm = ".".join(str(x) for x in parse_stable_semver(version))
        url = f"https://api.github.com/repos/{repo}/releases/tags/v{norm}"
    else:
        url = f"https://api.github.com/repos/{repo}/releases/latest"

    release = _github_get_json(url, token=token)
    if release.get("draft"):
        raise ValueError(f"Upstream release {release.get('tag_name')!r} is a draft")
    if release.get("prerelease"):
        raise ValueError(f"Upstream release {release.get('tag_name')!r} is a prerelease")
    tag_name = str(release.get("tag_name") or "").strip()
    parse_stable_semver(tag_name)
    return release


def _extract_api_sha256(asset: dict[str, Any]) -> str:
    raw_digest = asset.get("digest")
    if not isinstance(raw_digest, str) or not raw_digest.strip():
        return ""
    val = raw_digest.strip().lower()
    val = val.removeprefix("sha256:")
    if not HEX64_RE.match(val):
        raise ValueError(f"Malformed GitHub API digest for {asset.get('name')!r}: {raw_digest!r}")
    return val


def stream_download_sha256(url: str, *, timeout: int = 180) -> str:
    """Stream an HTTPS GitHub release asset directly into SHA-256 without creating temp files."""
    if not url.startswith("https://github.com/"):
        raise ValueError(f"Refusing non-GitHub download URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    digest = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def resolve_release_archives(
    release: dict[str, Any],
    version: str,
    *,
    verify_download: bool = True,
) -> dict[str, dict[str, str]] | None:
    """Resolve and verify all required platform archives for `version`.

    Returns `None` when any required asset has not been published yet so callers defer gracefully.
    """
    raw_assets = release.get("assets")
    if not isinstance(raw_assets, list):
        return None
    asset_map: dict[str, dict[str, Any]] = {}
    for item in raw_assets:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            asset_map[item["name"]] = item

    staged_assets: list[tuple[str, str, str, str, str]] = []
    for plat in REQUIRED_PLATFORMS:
        ext = PLATFORM_ARCHIVE_EXT[plat]
        expected_name = f"sing-box-{version}-{plat}.{ext}"
        asset = asset_map.get(expected_name)
        if asset is None:
            return None
        dl_url = str(asset.get("browser_download_url") or "").strip()
        if not dl_url.startswith("https://github.com/"):
            raise ValueError(f"Invalid download URL for {expected_name}: {dl_url!r}")
        api_sha = _extract_api_sha256(asset)
        staged_assets.append((plat, ext, expected_name, dl_url, api_sha))

    resolved: dict[str, dict[str, str]] = {}
    for plat, ext, expected_name, dl_url, api_sha in staged_assets:
        if verify_download or not api_sha:
            actual_sha = stream_download_sha256(dl_url)
            if api_sha and not hmac.compare_digest(actual_sha, api_sha):
                raise ValueError(
                    f"SHA-256 mismatch for {expected_name}: API digest={api_sha}, downloaded={actual_sha}"
                )
            final_sha = actual_sha
        else:
            final_sha = api_sha
        resolved[plat] = {"ext": ext, "sha256": final_sha}
    return resolved


def check_ghcr_multiarch_ready(
    image: str,
    version: str,
    required_platforms: tuple[str, ...] = REQUIRED_GHCR_PLATFORMS,
) -> tuple[bool, list[str]]:
    """Verify the GHCR OCI image index for `v<version>` includes all required platforms."""
    if not image.startswith("ghcr.io/"):
        raise ValueError(f"Expected ghcr.io image reference, got {image!r}")
    repo_path = image[len("ghcr.io/") :].strip("/")
    if "/" not in repo_path:
        raise ValueError(f"Invalid GHCR repository path: {image!r}")
    norm_ver = ".".join(str(x) for x in parse_stable_semver(version))

    token_url = f"https://ghcr.io/token?service=ghcr.io&scope=repository:{repo_path}:pull"
    token_req = urllib.request.Request(token_url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(token_req, timeout=20) as resp:
            tok_payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return False, []
    token = str(tok_payload.get("token") or "").strip()
    if not token:
        return False, []

    manifest_url = f"https://ghcr.io/v2/{repo_path}/manifests/v{norm_ver}"
    manifest_req = urllib.request.Request(
        manifest_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": OCI_ACCEPT_HEADER,
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(manifest_req, timeout=20) as resp:
            index = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        exc.close()
        return False, []
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return False, []

    found_set: set[str] = set()
    manifests = index.get("manifests")
    if isinstance(manifests, list):
        for entry in manifests:
            if not isinstance(entry, dict):
                continue
            plat = entry.get("platform")
            if not isinstance(plat, dict):
                continue
            os_name = str(plat.get("os") or "")
            arch = str(plat.get("architecture") or "")
            if os_name and arch and os_name != "unknown" and arch != "unknown":
                found_set.add(f"{os_name}/{arch}")
    found = sorted(found_set)
    ready = all(req in found_set for req in required_platforms)
    return ready, found


def compute_next_relay_patch_version(repo_root: Path) -> str:
    """Compute the next `relay-box` patch tag (`vA.B.(C+1)`) from `app/__init__.py`."""
    init_path = repo_root / "app" / "__init__.py"
    text = init_path.read_text(encoding="utf-8")
    m = re.search(r'__version__\s*=\s*"([^"]+)"', text)
    if not m:
        raise RuntimeError(f"Could not read __version__ from {init_path}")
    major, minor, patch = parse_stable_semver(m.group(1))
    return f"v{major}.{minor}.{patch + 1}"


def _insert_singbox_changelog_entry(changelog_text: str, old_sb: str, new_sb: str) -> str:
    bullet = (
        f"- Upgrade bundled `sing-box` from `v{old_sb}` to `v{new_sb}` across "
        "Docker, Desktop, bare-metal, and iOS `Libbox.xcframework`."
    )
    sections = parse_changelog(changelog_text)
    if "Unreleased" not in sections:
        raise ValueError("CHANGELOG.md is missing '## [Unreleased]'")
    if bullet in sections["Unreleased"][1]:
        return changelog_text

    matches = list(SECTION_HEADER_RE.finditer(changelog_text))
    unrel_match = next(m for m in matches if m.group("label").strip() == "Unreleased")
    unrel_idx = matches.index(unrel_match)
    next_start = matches[unrel_idx + 1].start() if unrel_idx + 1 < len(matches) else len(changelog_text)
    unrel_body = sections["Unreleased"][1].strip()

    if not unrel_body:
        new_body = f"### Changed\n{bullet}"
    elif re.search(r"(?m)^###\s+Changed\s*$", unrel_body):
        new_body = re.sub(
            r"(?m)(^###\s+Changed\s*$)",
            rf"\1\n{bullet}",
            unrel_body,
            count=1,
        )
    else:
        new_body = f"{unrel_body}\n\n### Changed\n{bullet}"

    replacement = f"## [Unreleased]\n\n{new_body}\n\n"
    return changelog_text[: unrel_match.start()] + replacement + changelog_text[next_start:]


def prepare_auto_release(
    repo_root: Path,
    old_sb: str,
    new_sb: str,
    *,
    release_date: str | None = None,
) -> dict[str, Any]:
    """Update `[Unreleased]` changelog, bump relay-box patch version, and verify zero drift."""
    old_norm = ".".join(str(x) for x in parse_stable_semver(old_sb))
    new_norm = ".".join(str(x) for x in parse_stable_semver(new_sb))
    next_tag = compute_next_relay_patch_version(repo_root)

    changelog_path = repo_root / "CHANGELOG.md"
    updated_cl = _insert_singbox_changelog_entry(
        changelog_path.read_text(encoding="utf-8"),
        old_norm,
        new_norm,
    )
    changelog_path.write_text(updated_cl, encoding="utf-8")

    result = bump_release(next_tag, repo_root=repo_root, release_date=release_date)
    version_errors = validate_repo_versions(repo_root)
    if version_errors:
        raise RuntimeError("Post-release version validation failed: " + "; ".join(version_errors))
    drift = sync_singbox_versions(repo_root, check_only=True)
    if drift:
        raise RuntimeError("Post-release sing-box sync drift detected: " + ", ".join(drift))
    return result


def render_pr_body(
    old_ver: str,
    new_ver: str,
    bump_kind: str,
    release_url: str,
    archives: dict[str, dict[str, str]],
    next_relay_version: str,
) -> str:
    """Render Markdown PR body summarizing the automated sing-box bump and Mode B policy."""
    if bump_kind == "patch":
        policy_line = (
            f"Mode B policy: **patch** upgrade — will auto-merge when Backend, Desktop, and iOS gates all pass "
            f"(and auto-tag `{next_relay_version}` when `RELEASE_BOT_TOKEN` is configured)."
        )
    else:
        policy_line = (
            f"Mode B policy: **{bump_kind}** upgrade — requires manual review and merge even when all CI gates pass."
        )

    lines = [
        f"## Upgrade `sing-box` `v{old_ver}` → `v{new_ver}`",
        "",
        policy_line,
        "",
        f"- Upstream release: {release_url}",
        f"- Bump classification: `{bump_kind}`",
        "- Readiness verified: all 5 desktop/bare-metal archives + GHCR multi-arch (`linux/amd64`, `linux/arm64`)",
        "",
        "### Verified SHA-256 Digests",
        "",
        "| Platform | Archive | SHA-256 |",
        "| --- | --- | --- |",
    ]
    for plat in REQUIRED_PLATFORMS:
        entry = archives[plat]
        fname = f"sing-box-{new_ver}-{plat}.{entry['ext']}"
        lines.append(f"| `{plat}` | `{fname}` | `{entry['sha256']}` |")
    lines.append("")
    return "\n".join(lines)


def _write_github_outputs(path: Path | None, values: dict[str, str]) -> None:
    if path is None:
        return
    with path.open("a", encoding="utf-8") as fh:
        for k, v in values.items():
            fh.write(f"{k}={v}\n")


def _write_lockfile(repo_root: Path, lock: dict[str, Any], version: str, archives: dict[str, dict[str, str]]) -> None:
    updated = {
        "version": version,
        "channel": str(lock.get("channel") or "stable"),
        "upstream_repo": str(lock["upstream_repo"]),
        "ghcr_image": str(lock["ghcr_image"]),
        "archives": {plat: {"ext": archives[plat]["ext"], "sha256": archives[plat]["sha256"]} for plat in REQUIRED_PLATFORMS},
    }
    lock_path = repo_root / LOCK_FILENAME
    lock_path.write_text(json.dumps(updated, indent=2) + "\n", encoding="utf-8")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check and apply upstream sing-box updates (Mode B).")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Check upstream status read-only and print JSON.")
    mode.add_argument("--apply", action="store_true", help="Verify upstream release, update lockfile, and sync repo.")
    mode.add_argument(
        "--prepare-auto-release",
        action="store_true",
        help="Add CHANGELOG entry and bump relay-box patch version after auto-merge.",
    )
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--version", default=None, help="Optional specific target sing-box version (e.g. 1.14.12).")
    parser.add_argument(
        "--trust-api-digest",
        action="store_true",
        help="Skip streaming archive download when GitHub API digest is present (testing/local use only).",
    )
    parser.add_argument("--github-output", type=Path, default=None, help="Append key=value outputs to this file.")
    parser.add_argument("--pr-body-file", type=Path, default=None, help="Write Markdown PR body to this path.")
    parser.add_argument("--old-version", default=None, help="Previous sing-box version for --prepare-auto-release.")
    parser.add_argument("--new-version", default=None, help="New sing-box version for --prepare-auto-release.")
    parser.add_argument("--date", default=None, help="Override release date (YYYY-MM-DD) for --prepare-auto-release.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()
    token = os.environ.get("GITHUB_TOKEN", "")

    if args.prepare_auto_release:
        if not args.old_version or not args.new_version:
            parser.error("--prepare-auto-release requires --old-version and --new-version")
        try:
            res = prepare_auto_release(repo_root, args.old_version, args.new_version, release_date=args.date)
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        _write_github_outputs(args.github_output, {"next_tag": res["tag"]})
        print(res["tag"])
        return 0

    try:
        lock = load_and_validate_lock(repo_root)
        old_ver = str(lock["version"])
        upstream_repo = str(lock["upstream_repo"])
        ghcr_image = str(lock["ghcr_image"])
        release = fetch_upstream_release(upstream_repo, version=args.version or None, token=token)
        tag_name = str(release["tag_name"])
        new_ver = ".".join(str(x) for x in parse_stable_semver(tag_name))
        bump_kind = classify_bump(old_ver, new_ver)
        release_url = str(release.get("html_url") or f"https://github.com/{upstream_repo}/releases/tag/v{new_ver}")
        next_relay_version = compute_next_relay_patch_version(repo_root)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if bump_kind == "none":
        payload = {
            "updated": False,
            "deferred": False,
            "old_version": old_ver,
            "new_version": new_ver,
            "bump_kind": "none",
            "reason": "already_up_to_date",
        }
        _write_github_outputs(
            args.github_output,
            {
                "updated": "false",
                "deferred": "false",
                "old_version": old_ver,
                "new_version": new_ver,
                "bump_kind": "none",
                "next_relay_version": next_relay_version,
            },
        )
        print(json.dumps(payload, indent=2))
        return 0

    ghcr_ready, ghcr_platforms = check_ghcr_multiarch_ready(ghcr_image, new_ver)
    try:
        archives = resolve_release_archives(
            release,
            new_ver,
            verify_download=bool(args.apply and not args.trust_api_digest),
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    assets_ready = archives is not None
    if args.check:
        payload = {
            "updated": False,
            "deferred": not (ghcr_ready and assets_ready),
            "old_version": old_ver,
            "new_version": new_ver,
            "bump_kind": bump_kind,
            "release_url": release_url,
            "assets_ready": assets_ready,
            "ghcr_ready": ghcr_ready,
            "ghcr_platforms": ghcr_platforms,
            "next_relay_version": next_relay_version,
        }
        print(json.dumps(payload, indent=2))
        return 0

    if not assets_ready or not ghcr_ready:
        reason = "missing_release_assets" if not assets_ready else "ghcr_multiarch_not_ready"
        payload = {
            "updated": False,
            "deferred": True,
            "old_version": old_ver,
            "new_version": new_ver,
            "bump_kind": bump_kind,
            "assets_ready": assets_ready,
            "ghcr_ready": ghcr_ready,
            "ghcr_platforms": ghcr_platforms,
            "reason": reason,
        }
        _write_github_outputs(
            args.github_output,
            {
                "updated": "false",
                "deferred": "true",
                "old_version": old_ver,
                "new_version": new_ver,
                "bump_kind": bump_kind,
                "next_relay_version": next_relay_version,
            },
        )
        print(json.dumps(payload, indent=2))
        return 0

    assert archives is not None
    try:
        _write_lockfile(repo_root, lock, new_ver, archives)
        changed_files = sync_singbox_versions(repo_root, check_only=False)
        if args.pr_body_file is not None:
            args.pr_body_file.parent.mkdir(parents=True, exist_ok=True)
            args.pr_body_file.write_text(
                render_pr_body(old_ver, new_ver, bump_kind, release_url, archives, next_relay_version),
                encoding="utf-8",
            )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    _write_github_outputs(
        args.github_output,
        {
            "updated": "true",
            "deferred": "false",
            "old_version": old_ver,
            "new_version": new_ver,
            "bump_kind": bump_kind,
            "next_relay_version": next_relay_version,
        },
    )
    print(
        json.dumps(
            {
                "updated": True,
                "deferred": False,
                "old_version": old_ver,
                "new_version": new_ver,
                "bump_kind": bump_kind,
                "release_url": release_url,
                "next_relay_version": next_relay_version,
                "changed_files": [LOCK_FILENAME, *changed_files],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
