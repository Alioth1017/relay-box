"""Tests for CHANGELOG.md extraction, version sync validation, and release helper."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import extract_changelog as ec  # noqa: E402
import release as rel  # noqa: E402

EXPECTED_TAGS = [
    "v0.8.1",
    "v0.8.0",
    "v0.7.0",
    "v0.6.0",
    "v0.5.3",
    "v0.5.2",
    "v0.5.1",
    "v0.5.0",
    "v0.4.0",
    "v0.3.0",
    "v0.2.1",
    "v0.2.0",
    "v0.1.0",
]


class TestChangelogAndRelease(unittest.TestCase):
    def test_real_changelog_parses_all_releases_and_unreleased(self) -> None:
        text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        sections = ec.parse_changelog(text)
        self.assertIn("Unreleased", sections)
        for tag in EXPECTED_TAGS:
            self.assertIn(tag, sections, f"Missing {tag} in CHANGELOG.md")
            date, body = sections[tag]
            self.assertRegex(date, r"^\d{4}-\d{2}-\d{2}$")
            self.assertTrue(body.strip(), f"Empty body for {tag}")
            self.assertNotIn("[Unreleased]:", body)

    def test_validate_repo_versions_passes(self) -> None:
        self.assertEqual(ec.validate_repo_versions(REPO_ROOT), [])

    def test_build_release_notes_v081_under_console_limit(self) -> None:
        notes = ec.build_release_notes(
            "v0.8.1",
            changelog_path=REPO_ROOT / "CHANGELOG.md",
            repo_root=REPO_ROOT,
        )
        self.assertIn("### Performance", notes)
        self.assertIn("### Security", notes)
        self.assertIn("### Fixed", notes)
        self.assertIn("ghcr.io/alioth1017/relay-box:v0.8.1", notes)
        self.assertIn("**Full Changelog**: [v0.8.0...v0.8.1]", notes)
        self.assertLessEqual(len(notes), 4000)

    def test_fallback_from_git_grouping_logic_mocked(self) -> None:
        from unittest import mock

        fake_log = "\n".join(
            [
                "feat(api): add metrics endpoint",
                "perf: cache compiled templates",
                "security: block link-local redirects",
                "fix: handle empty payload",
                "docs: clarify setup steps",
                "chore(release): bump version to v0.2.0",
            ]
        )
        completed = subprocess.CompletedProcess(args=["git"], returncode=0, stdout=fake_log, stderr="")
        with mock.patch("extract_changelog.subprocess.run", return_value=completed):
            notes = ec.fallback_from_git("v0.2.0", "v0.1.0", REPO_ROOT)
        self.assertIn("### Added\n- add metrics endpoint", notes)
        self.assertIn("### Performance\n- cache compiled templates", notes)
        self.assertIn("### Security\n- block link-local redirects", notes)
        self.assertIn("### Fixed\n- handle empty payload", notes)
        self.assertIn("### Changed\n- clarify setup steps", notes)
        self.assertNotIn("bump version", notes)

    @unittest.skipIf(shutil.which("git") is None, "git not available in runtime environment")
    def test_fallback_from_git_groups_conventional_commits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = {
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "a.txt").write_text("1", encoding="utf-8")
            subprocess.run(["git", "add", "a.txt"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "feat: initial"], cwd=root, env=env, check=True)
            subprocess.run(["git", "tag", "v0.1.0"], cwd=root, check=True)

            commits = [
                "feat(api): add metrics endpoint",
                "perf: cache compiled templates",
                "security: block link-local redirects",
                "fix: handle empty payload",
                "docs: clarify setup steps",
                "chore(release): bump version to v0.2.0",
            ]
            for idx, msg in enumerate(commits):
                (root / "a.txt").write_text(str(idx + 2), encoding="utf-8")
                subprocess.run(["git", "add", "a.txt"], cwd=root, check=True)
                subprocess.run(["git", "commit", "-q", "-m", msg], cwd=root, env=env, check=True)
            subprocess.run(["git", "tag", "v0.2.0"], cwd=root, check=True)

            notes = ec.build_release_notes(
                "v0.2.0",
                changelog_path=root / "MISSING.md",
                repo_root=root,
            )
            self.assertIn("### Added\n- add metrics endpoint", notes)
            self.assertIn("### Performance\n- cache compiled templates", notes)
            self.assertIn("### Security\n- block link-local redirects", notes)
            self.assertIn("### Fixed\n- handle empty payload", notes)
            self.assertIn("### Changed\n- clarify setup steps", notes)
            self.assertNotIn("bump version", notes)
            self.assertIn("**Full Changelog**: [v0.1.0...v0.2.0]", notes)

    def _copy_release_fixture(self, dest: Path) -> None:
        files = [
            "CHANGELOG.md",
            "README.md",
            "README.zh-CN.md",
            "app/__init__.py",
            "app/web/index.html",
            "docs/index.html",
            "docs/ios/index.html",
            "desktop/Cargo.toml",
            "desktop/src-tauri/tauri.conf.json",
            "ios/Config/Version.xcconfig",
            "ios/docs/external/README.md",
            "ios/docs/external/app-store-description.md",
            "ios/docs/external/support-site/index.html",
        ]
        for rel_path in files:
            target = dest / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / rel_path, target)
        cargo_lock = REPO_ROOT / "desktop" / "Cargo.lock"
        if cargo_lock.is_file():
            target = dest / "desktop" / "Cargo.lock"
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cargo_lock, target)

    def test_validate_repo_versions_catches_desktop_mismatches(self) -> None:
        import re as _re

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._copy_release_fixture(root)
            self.assertEqual(ec.validate_repo_versions(root), [])

            cur_ver_m = _re.search(r'__version__\s*=\s*"([^"]+)"', (root / "app" / "__init__.py").read_text(encoding="utf-8"))
            assert cur_ver_m is not None
            cur_ver = cur_ver_m.group(1)

            cargo_toml = root / "desktop" / "Cargo.toml"
            orig_cargo = cargo_toml.read_text(encoding="utf-8")
            cargo_toml.write_text(orig_cargo.replace(f'version = "{cur_ver}"', 'version = "9.9.9"', 1), encoding="utf-8")
            errors = ec.validate_repo_versions(root)
            self.assertTrue(any("desktop/Cargo.toml workspace version" in e for e in errors), errors)
            cargo_toml.write_text(orig_cargo, encoding="utf-8")

            tauri_conf = root / "desktop" / "src-tauri" / "tauri.conf.json"
            orig_tauri = tauri_conf.read_text(encoding="utf-8")
            tauri_conf.write_text(orig_tauri.replace(f'"version": "{cur_ver}"', '"version": "8.8.8"', 1), encoding="utf-8")
            errors = ec.validate_repo_versions(root)
            self.assertTrue(any("desktop/src-tauri/tauri.conf.json version" in e for e in errors), errors)
            tauri_conf.write_text(orig_tauri, encoding="utf-8")

            ios_ver = root / "ios" / "Config" / "Version.xcconfig"
            orig_ios = ios_ver.read_text(encoding="utf-8")
            ios_ver.write_text(orig_ios.replace(f"MARKETING_VERSION = {cur_ver}", "MARKETING_VERSION = 7.7.7", 1), encoding="utf-8")
            errors = ec.validate_repo_versions(root)
            self.assertTrue(any("ios/Config/Version.xcconfig MARKETING_VERSION" in e for e in errors), errors)
            ios_ver.write_text(orig_ios, encoding="utf-8")

            docs_ios = root / "docs" / "ios" / "index.html"
            orig_docs_ios = docs_ios.read_text(encoding="utf-8")
            docs_ios.write_text(orig_docs_ios.replace(f"v{cur_ver}", "v6.6.6", 1), encoding="utf-8")
            errors = ec.validate_repo_versions(root)
            self.assertTrue(any("docs/ios/index.html version" in e for e in errors), errors)

    def test_release_script_dry_run_and_actual_bump(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._copy_release_fixture(root)

            cl = root / "CHANGELOG.md"
            original_cl = cl.read_text(encoding="utf-8")
            import re as _re
            cur_ver_m = _re.search(r'__version__\s*=\s*"([^"]+)"', (root / "app" / "__init__.py").read_text(encoding="utf-8"))
            assert cur_ver_m is not None
            cur_ver = cur_ver_m.group(1)
            cur_tag = f"v{cur_ver}"
            # Normalize [Unreleased] to empty first so the test works both between and during releases
            cur_idx = original_cl.index(f"## [{cur_tag}]")
            unrel_idx = original_cl.index("## [Unreleased]")
            empty_cl = original_cl[:unrel_idx] + "## [Unreleased]\n\n" + original_cl[cur_idx:]
            cl.write_text(empty_cl, encoding="utf-8")

            # Empty [Unreleased] rejected unless --allow-empty
            with self.assertRaises(ValueError):
                rel.bump_release("99.0.0", repo_root=root, dry_run=True)

            seeded_cl = empty_cl.replace(
                "## [Unreleased]\n\n",
                "## [Unreleased]\n\n### Added\n- Automated changelog verification.\n\n",
                1,
            )
            cl.write_text(seeded_cl, encoding="utf-8")

            # Dry run leaves files untouched
            dry_res = rel.bump_release("99.0.0", repo_root=root, release_date="2026-12-26", dry_run=True)
            self.assertTrue(dry_res["dry_run"])
            self.assertEqual(cl.read_text(encoding="utf-8"), seeded_cl)
            self.assertIn(f'__version__ = "{cur_ver}"', (root / "app" / "__init__.py").read_text(encoding="utf-8"))
            self.assertIn("Automated changelog verification.", dry_res["release_notes"])

            # Actual bump updates all version files (including desktop Cargo/Tauri/Cargo.lock) and validates
            res = rel.bump_release("99.0.0", repo_root=root, release_date="2026-12-26", dry_run=False)
            self.assertEqual(res["tag"], "v99.0.0")
            self.assertEqual(ec.validate_repo_versions(root), [])
            self.assertIn('version = "99.0.0"', (root / "desktop" / "Cargo.toml").read_text(encoding="utf-8"))
            self.assertIn('"version": "99.0.0"', (root / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
            self.assertIn("MARKETING_VERSION = 99.0.0", (root / "ios" / "Config" / "Version.xcconfig").read_text(encoding="utf-8"))
            self.assertIn('class="meta-pill">v99.0.0 ·', (root / "docs" / "ios" / "index.html").read_text(encoding="utf-8"))
            lock_path = root / "desktop" / "Cargo.lock"
            if lock_path.is_file():
                lock_text = lock_path.read_text(encoding="utf-8")
                for pkg in rel.LOCAL_CARGO_PACKAGES:
                    self.assertRegex(
                        lock_text,
                        rf'(?ms)^\[\[package\]\]\r?\nname\s*=\s*"{pkg}"\r?\nversion\s*=\s*"99\.0\.0"',
                    )
            updated_cl = cl.read_text(encoding="utf-8")
            self.assertIn("## [v99.0.0] - 2026-12-26", updated_cl)
            self.assertIn("[Unreleased]: https://github.com/Alioth1017/relay-box/compare/v99.0.0...HEAD", updated_cl)
            self.assertIn(f"[v99.0.0]: https://github.com/Alioth1017/relay-box/compare/{cur_tag}...v99.0.0", updated_cl)


if __name__ == "__main__":
    unittest.main()
