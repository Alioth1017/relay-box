"""Offline unit tests for sing-box.lock.json sync and Mode B updater scripts."""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from typing import Self
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import extract_changelog as ec  # noqa: E402
import sync_singbox_version as ssv  # noqa: E402
import update_singbox as usb  # noqa: E402


class _FakeHTTPResponse:
    def __init__(self, payload: bytes) -> None:
        self._buf = io.BytesIO(payload)

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        return None


def _copy_sync_fixture(dest: Path) -> None:
    files = [
        "sing-box.lock.json",
        "Dockerfile",
        "docker-compose.yml",
        "docker-compose.tun.yml",
        "docker-compose.hardened.yml",
        ".env.example",
        "data/baremetal.env.example",
        "scripts/baremetal.sh",
        "README.md",
        "README.zh-CN.md",
        "docs/index.html",
        "docs/main.js",
        "docs/ios/index.html",
        "ios/README.md",
        "ios/THIRD_PARTY_NOTICES.md",
        "ios/RelayBoxAppTests/LibboxIntegrationTests.swift",
        "ios/docs/architecture/ARCHITECTURE.md",
        "ios/docs/architecture/BUILD_AND_SIGNING.md",
        "ios/docs/external/README.md",
        "ios/docs/external/app-store-description.md",
        "ios/docs/external/support-site/index.html",
    ]
    for rel in files:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / rel, target)


def _copy_release_fixture(dest: Path) -> None:
    _copy_sync_fixture(dest)
    extra = [
        "CHANGELOG.md",
        "app/__init__.py",
        "app/web/index.html",
        "desktop/Cargo.toml",
        "desktop/Cargo.lock",
        "desktop/src-tauri/tauri.conf.json",
        "ios/Config/Version.xcconfig",
    ]
    for rel in extra:
        src = REPO_ROOT / rel
        if src.is_file():
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)


class TestSingBoxSyncAndUpdater(unittest.TestCase):
    def test_lockfile_and_repo_sync_clean(self) -> None:
        lock = ssv.load_and_validate_lock(REPO_ROOT)
        self.assertEqual(lock["channel"], "stable")
        self.assertRegex(lock["version"], r"^\d+\.\d+\.\d+$")
        for plat in ssv.REQUIRED_PLATFORMS:
            self.assertRegex(lock["archives"][plat]["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(ssv.sync_singbox_versions(REPO_ROOT, check_only=True), [])

    def test_sync_detects_and_repairs_drift_across_all_targets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _copy_sync_fixture(root)
            lock_path = root / ssv.LOCK_FILENAME
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
            lock["version"] = "1.14.99"
            lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")

            drifted = ssv.sync_singbox_versions(root, check_only=True)
            self.assertIn("Dockerfile", drifted)
            self.assertIn("docker-compose.yml", drifted)
            self.assertIn("scripts/baremetal.sh", drifted)
            self.assertIn("README.md", drifted)
            self.assertIn("docs/index.html", drifted)
            self.assertIn("docs/ios/index.html", drifted)
            self.assertIn("ios/RelayBoxAppTests/LibboxIntegrationTests.swift", drifted)

            changed = ssv.sync_singbox_versions(root, check_only=False)
            self.assertEqual(changed, drifted)
            self.assertEqual(ssv.sync_singbox_versions(root, check_only=True), [])

            self.assertIn("ARG SING_BOX_VERSION=1.14.99", (root / "Dockerfile").read_text(encoding="utf-8"))
            self.assertIn("SING_BOX_VERSION: ${SING_BOX_VERSION:-1.14.99}", (root / "docker-compose.yml").read_text(encoding="utf-8"))
            self.assertIn('DEFAULT_SING_BOX_VERSION="1.14.99"', (root / "scripts/baremetal.sh").read_text(encoding="utf-8"))
            self.assertIn("sing--box-v1.14.99-2ea44f", (root / "README.md").read_text(encoding="utf-8"))
            self.assertIn("sing-box v1.14.99", (root / "docs/index.html").read_text(encoding="utf-8"))
            self.assertIn("sing-box v1.14.99", (root / "docs/ios/index.html").read_text(encoding="utf-8"))
            self.assertIn(
                '#expect(version == "1.14.99")',
                (root / "ios/RelayBoxAppTests/LibboxIntegrationTests.swift").read_text(encoding="utf-8"),
            )

    def test_classify_bump_and_semver_guards(self) -> None:
        self.assertEqual(usb.classify_bump("1.14.11", "1.14.12"), "patch")
        self.assertEqual(usb.classify_bump("1.14.11", "1.15.0"), "minor")
        self.assertEqual(usb.classify_bump("1.14.11", "2.0.0"), "major")
        self.assertEqual(usb.classify_bump("1.14.11", "1.14.11"), "none")
        self.assertEqual(usb.classify_bump("1.14.11", "1.14.10"), "none")

        for bad in ("1.15.0-beta.1", "1.14", "v1.14.12-rc1", "", "latest"):
            with self.assertRaises(ValueError):
                usb.parse_stable_semver(bad)

    def test_resolve_release_archives_missing_and_digest_mismatch(self) -> None:
        ver = "1.14.12"
        payloads = {
            plat: f"archive-bytes-{plat}".encode()
            for plat in ssv.REQUIRED_PLATFORMS
        }
        digests = {
            plat: hashlib.sha256(data).hexdigest()
            for plat, data in payloads.items()
        }

        def make_assets(exclude: set[str] | None = None, override_digest: dict[str, str] | None = None) -> list[dict[str, str]]:
            items: list[dict[str, str]] = []
            for plat in ssv.REQUIRED_PLATFORMS:
                if exclude and plat in exclude:
                    continue
                ext = usb.PLATFORM_ARCHIVE_EXT[plat]
                name = f"sing-box-{ver}-{plat}.{ext}"
                dig = (override_digest or {}).get(plat, digests[plat])
                items.append(
                    {
                        "name": name,
                        "browser_download_url": f"https://github.com/SagerNet/sing-box/releases/download/v{ver}/{name}",
                        "digest": f"sha256:{dig}",
                    }
                )
            return items

        # Missing linux-arm64 -> defer (None) without downloading any archive
        with mock.patch("update_singbox.urllib.request.urlopen", side_effect=AssertionError("must not download")):
            self.assertIsNone(usb.resolve_release_archives({"assets": make_assets(exclude={"linux-arm64"})}, ver))

        # Non-GitHub URL rejected
        bad_assets = make_assets()
        bad_assets[0]["browser_download_url"] = "https://evil.example/file.tar.gz"
        with self.assertRaises(ValueError):
            usb.resolve_release_archives({"assets": bad_assets}, ver, verify_download=False)

        # Matching streamed download succeeds
        def fake_urlopen(req, timeout=180):
            url = req.full_url
            for plat in ssv.REQUIRED_PLATFORMS:
                if f"-{plat}." in url:
                    return _FakeHTTPResponse(payloads[plat])
            raise AssertionError(f"Unexpected URL: {url}")

        with mock.patch("update_singbox.urllib.request.urlopen", side_effect=fake_urlopen):
            resolved = usb.resolve_release_archives({"assets": make_assets()}, ver, verify_download=True)
        assert resolved is not None
        for plat in ssv.REQUIRED_PLATFORMS:
            self.assertEqual(resolved[plat]["sha256"], digests[plat])

        # Digest mismatch raises ValueError
        mismatch_assets = make_assets(override_digest={"windows-amd64": "0" * 64})
        with mock.patch("update_singbox.urllib.request.urlopen", side_effect=fake_urlopen), self.assertRaises(ValueError):
            usb.resolve_release_archives({"assets": mismatch_assets}, ver, verify_download=True)

    def test_check_ghcr_multiarch_ready(self) -> None:
        def fake_open_factory(index_payload: bytes | None, status: int = 200):
            def _open(req, timeout=20):
                if req.full_url.startswith("https://ghcr.io/token?"):
                    return _FakeHTTPResponse(json.dumps({"token": "anon-tok"}).encode("utf-8"))
                if status == 404 or index_payload is None:
                    raise urllib.error.HTTPError(req.full_url, 404, "Not Found", hdrs=None, fp=None)  # type: ignore[arg-type]
                return _FakeHTTPResponse(index_payload)

            return _open

        full_index = json.dumps(
            {
                "manifests": [
                    {"platform": {"os": "linux", "architecture": "amd64"}},
                    {"platform": {"os": "linux", "architecture": "arm64"}},
                    {"platform": {"os": "unknown", "architecture": "unknown"}},
                ]
            }
        ).encode("utf-8")
        with mock.patch("update_singbox.urllib.request.urlopen", side_effect=fake_open_factory(full_index)):
            ready, plats = usb.check_ghcr_multiarch_ready("ghcr.io/sagernet/sing-box", "1.14.12")
        self.assertTrue(ready)
        self.assertEqual(plats, ["linux/amd64", "linux/arm64"])

        amd_only = json.dumps({"manifests": [{"platform": {"os": "linux", "architecture": "amd64"}}]}).encode("utf-8")
        with mock.patch("update_singbox.urllib.request.urlopen", side_effect=fake_open_factory(amd_only)):
            ready, plats = usb.check_ghcr_multiarch_ready("ghcr.io/sagernet/sing-box", "1.14.12")
        self.assertFalse(ready)
        self.assertEqual(plats, ["linux/amd64"])

        with mock.patch("update_singbox.urllib.request.urlopen", side_effect=fake_open_factory(None, status=404)):
            ready, plats = usb.check_ghcr_multiarch_ready("ghcr.io/sagernet/sing-box", "1.14.12")
        self.assertFalse(ready)
        self.assertEqual(plats, [])

    def test_prepare_auto_release_preserves_existing_unreleased_and_validates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _copy_release_fixture(root)

            # Simulate prior bump of sing-box lockfile + synced files to 1.14.12
            lock_path = root / ssv.LOCK_FILENAME
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
            lock["version"] = "1.14.12"
            lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
            ssv.sync_singbox_versions(root, check_only=False)

            init_text = (root / "app" / "__init__.py").read_text(encoding="utf-8")
            ver_m = re.search(r'__version__\s*=\s*"([^"]+)"', init_text)
            assert ver_m is not None
            major, minor, patch = usb.parse_stable_semver(ver_m.group(1))
            expected_tag = f"v{major}.{minor}.{patch + 1}"

            # Seed an existing [Unreleased] entry and ensure it is preserved
            cl_path = root / "CHANGELOG.md"
            cl_orig = cl_path.read_text(encoding="utf-8")
            cur_tag = f"v{major}.{minor}.{patch}"
            unrel_idx = cl_orig.index("## [Unreleased]")
            cur_idx = cl_orig.index(f"## [{cur_tag}]")
            seeded = (
                cl_orig[:unrel_idx]
                + "## [Unreleased]\n\n### Fixed\n- Keep existing unreleased fix.\n\n"
                + cl_orig[cur_idx:]
            )
            cl_path.write_text(seeded, encoding="utf-8")

            res = usb.prepare_auto_release(root, "1.14.11", "1.14.12", release_date="2026-12-31")
            self.assertEqual(res["tag"], expected_tag)
            self.assertEqual(ec.validate_repo_versions(root), [])
            self.assertEqual(ssv.sync_singbox_versions(root, check_only=True), [])

            cl_after = cl_path.read_text(encoding="utf-8")
            self.assertIn(f"## [{expected_tag}] - 2026-12-31", cl_after)
            self.assertIn("- Keep existing unreleased fix.", cl_after)
            self.assertIn("Upgrade bundled `sing-box` from `v1.14.11` to `v1.14.12`", cl_after)
            self.assertIn(
                f'class="meta-pill">{expected_tag} · sing-box v1.14.12 ·',
                (root / "docs" / "ios" / "index.html").read_text(encoding="utf-8"),
            )


if __name__ == "__main__":
    unittest.main()
