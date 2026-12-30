#!/usr/bin/env python3
"""Generate a same-origin latest-release manifest for GitHub Pages."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_REPO = "Alioth1017/relay-box"
ASSET_SUFFIXES = (
    "darwin-aarch64.dmg",
    "darwin-x86_64.dmg",
    "windows-x86_64_setup.exe",
    "linux-x86_64.deb",
    "linux-x86_64.AppImage",
    "SHA256SUMS.txt",
)
TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def build_manifest_from_release(release: dict[str, Any], repo: str = DEFAULT_REPO) -> dict[str, Any]:
    """Extract a safe, trimmed download manifest from a GitHub Release API payload."""
    if not REPO_RE.match(repo):
        raise ValueError(f"Invalid repository slug: {repo!r}")

    tag_name = str(release.get("tag_name") or "").strip()
    if not TAG_RE.match(tag_name):
        raise ValueError(f"Invalid or missing release tag_name: {tag_name!r}")

    allowed_prefix = f"https://github.com/{repo}/releases/download/"
    raw_assets = release.get("assets")
    assets_out: dict[str, dict[str, Any]] = {}

    if isinstance(raw_assets, list):
        for item in raw_assets:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            url = item.get("browser_download_url")
            if not isinstance(name, str) or not isinstance(url, str):
                continue
            if not url.startswith(allowed_prefix):
                continue
            matched_suffix = next((suffix for suffix in ASSET_SUFFIXES if name.endswith(suffix)), None)
            if not matched_suffix or matched_suffix in assets_out:
                continue
            raw_size = item.get("size")
            size = int(raw_size) if isinstance(raw_size, int) and not isinstance(raw_size, bool) and raw_size >= 0 else 0
            assets_out[matched_suffix] = {
                "name": name,
                "url": url,
                "size": size,
            }

    published_at = release.get("published_at")
    return {
        "tag": tag_name,
        "published_at": published_at if isinstance(published_at, str) else "",
        "html_url": f"https://github.com/{repo}/releases/tag/{tag_name}",
        "assets": assets_out,
    }


def fetch_latest_release(repo: str, token: str | None = None, timeout: int = 15) -> dict[str, Any]:
    """Fetch the latest published GitHub Release JSON via the REST API."""
    if not REPO_RE.match(repo):
        raise ValueError(f"Invalid repository slug: {repo!r}")

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "relay-box-pages-builder",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    clean_token = (token or "").strip()
    if clean_token:
        headers["Authorization"] = f"Bearer {clean_token}"

    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/releases/latest",
        headers=headers,
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("GitHub Release API returned a non-object payload")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate docs/latest-release.json from GitHub Releases.")
    parser.add_argument("--repo", default=DEFAULT_REPO, help="GitHub repository slug (owner/name)")
    parser.add_argument("--output", type=Path, default=Path("docs/latest-release.json"), help="Output JSON path")
    parser.add_argument("--timeout", type=int, default=15, help="HTTP request timeout in seconds")
    parser.add_argument(
        "--allow-missing",
        action="store_true",
        help="Warn and exit 0 if the latest release cannot be fetched",
    )
    args = parser.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    try:
        release = fetch_latest_release(args.repo, token=token, timeout=args.timeout)
        manifest = build_manifest_from_release(release, repo=args.repo)
    except (OSError, urllib.error.URLError, ValueError, json.JSONDecodeError) as exc:
        if args.allow_missing:
            print(f"WARNING: skipping Pages release manifest generation: {exc}", file=sys.stderr)
            return 0
        print(f"ERROR: failed to generate Pages release manifest: {exc}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = args.output.with_suffix(args.output.suffix + ".tmp")
    tmp_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(args.output)
    print(f"Wrote {args.output} ({manifest['tag']}, {len(manifest['assets'])} assets)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
