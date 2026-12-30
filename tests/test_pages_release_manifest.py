"""Unit tests for scripts/generate_pages_release_manifest.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import generate_pages_release_manifest as gprm  # noqa: E402


class TestPagesReleaseManifest(unittest.TestCase):
    def test_build_manifest_matches_known_assets_and_ignores_others(self) -> None:
        base = "https://github.com/Alioth1017/relay-box/releases/download/v3.2.0"
        release = {
            "tag_name": "v3.2.0",
            "published_at": "2026-12-30T10:50:00Z",
            "assets": [
                {"name": "relay-box_3.2.0_darwin-aarch64.dmg", "browser_download_url": f"{base}/relay-box_3.2.0_darwin-aarch64.dmg", "size": 86000000},
                {"name": "relay-box_3.2.0_darwin-x86_64.dmg", "browser_download_url": f"{base}/relay-box_3.2.0_darwin-x86_64.dmg", "size": 88000000},
                {"name": "relay-box_3.2.0_windows-x86_64_setup.exe", "browser_download_url": f"{base}/relay-box_3.2.0_windows-x86_64_setup.exe", "size": 74000000},
                {"name": "relay-box_3.2.0_linux-x86_64.deb", "browser_download_url": f"{base}/relay-box_3.2.0_linux-x86_64.deb", "size": 71000000},
                {"name": "relay-box_3.2.0_linux-x86_64.AppImage", "browser_download_url": f"{base}/relay-box_3.2.0_linux-x86_64.AppImage", "size": 95000000},
                {"name": "SHA256SUMS.txt", "browser_download_url": f"{base}/SHA256SUMS.txt", "size": 512},
                {"name": "relay-box_3.2.0_windows-x86_64_setup.exe.sig", "browser_download_url": f"{base}/relay-box_3.2.0_windows-x86_64_setup.exe.sig", "size": 256},
                {"name": "latest.json", "browser_download_url": f"{base}/latest.json", "size": 1024},
            ],
        }
        manifest = gprm.build_manifest_from_release(release)
        self.assertEqual(manifest["tag"], "v3.2.0")
        self.assertEqual(manifest["published_at"], "2026-12-30T10:50:00Z")
        self.assertEqual(manifest["html_url"], "https://github.com/Alioth1017/relay-box/releases/tag/v3.2.0")
        self.assertEqual(set(manifest["assets"].keys()), set(gprm.ASSET_SUFFIXES))
        self.assertEqual(manifest["assets"]["darwin-aarch64.dmg"]["size"], 86000000)

    def test_build_manifest_rejects_foreign_urls(self) -> None:
        release = {
            "tag_name": "v3.2.0",
            "assets": [
                {
                    "name": "relay-box_3.2.0_darwin-aarch64.dmg",
                    "browser_download_url": "https://evil.example.com/relay-box_3.2.0_darwin-aarch64.dmg",
                    "size": 123,
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/other/repo/releases/download/v3.2.0/SHA256SUMS.txt",
                    "size": 456,
                },
            ],
        }
        manifest = gprm.build_manifest_from_release(release)
        self.assertEqual(manifest["assets"], {})

    def test_build_manifest_rejects_invalid_or_missing_tag(self) -> None:
        with self.assertRaises(ValueError):
            gprm.build_manifest_from_release({"assets": []})
        with self.assertRaises(ValueError):
            gprm.build_manifest_from_release({"tag_name": "not-a-version", "assets": []})

    def test_cli_allow_missing_exits_zero_without_writing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "latest-release.json"
            with mock.patch.object(gprm, "fetch_latest_release", side_effect=OSError("offline")):
                rc = gprm.main(["--output", str(out), "--allow-missing"])
            self.assertEqual(rc, 0)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
