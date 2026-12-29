# Release Security Checklist

Run every item below before archiving for App Store / TestFlight distribution or publishing a release commit.

## 1. Automated Readiness Gates

Run all 12 checks, the unsigned iOS multi-target build, and the Mac Catalyst test suite:

```bash
./scripts/verify-release-readiness.sh --with-build
```

Verify every gate reports `✅ OK`, including:
- `Libbox.xcframework` contains all 3 slices and is gitignored.
- `ProfileRepository.swift` retains `#if !DEBUG` Release isolation.
- `VPNManager.swift` passes zero plaintext passwords over XPC.
- `RelayBoxPacketTunnel` and `RelayBoxWidgets` target boundaries are clean (including isolation of remote gateway modules).
- Zero sensitive fields appear in `RBLogger` calls and zero `privacy: .public` logs exist.
- All 7 localizations have 100% key and format-specifier parity (348 keys), zero missing `L()` calls, and zero unused keys.
- Zero raw `Form`, legacy modifiers, unsafe casts, `print()`, or force unwraps exist.
- All 8 build configurations use `SWIFT_STRICT_CONCURRENCY = complete` (0 `targeted`).
- Public-repo privacy checks pass: zero tracked `xcuserdata`, zero `/Users/` paths, zero hardcoded `DEVELOPMENT_TEAM`, zero private key blocks or tokens, `Config/LocalSigning.xcconfig` gitignored, and zero CJK characters in `README.md` or `docs/**`.
- Gate 12 confirms zero legacy brand residue across all iOS targets, project files, and config.

## 2. Clean Local Developer Data Before Archive

```bash
./scripts/clean-before-archive.sh
```

Confirm the script removes:
- `./build`
- Runtime files in `~/Library/Group Containers/<APP_GROUP_ID>/`: `servers.json`, `subscriptions.json`, `rules.json`, `custom_rule_sets.json`, `remote_nodes.json`, `current_tunnel_snapshot.json`, `singbox_config.json`, `cache.db`, `command.sock`, and `singbox-*` directories.

## 3. Build Configuration & Fresh-Device Verification

- [ ] Confirm Archive uses the **Release** configuration (not Debug).
- [ ] Confirm `Config/LocalSigning.xcconfig` contains the intended release `DEVELOPMENT_TEAM`, `APP_BUNDLE_IDENTIFIER`, `APP_GROUP_IDENTIFIER`, and `APP_STORE_ID`.
- [ ] Install the Release build on a clean device (or wiped container) and confirm:
  - [ ] No developer test servers or subscriptions appear on first launch.
  - [ ] The server list starts empty.
  - [ ] Adding a node stores secrets in Keychain and connects cleanly through `RelayBoxPacketTunnel`.

## 4. Inspect Built Artifacts

For an `.ipa`:

```bash
unzip -l MyApp.ipa | grep -E '(servers|subscriptions|rules|custom_rule_sets|remote_nodes|singbox_config)\.json|cache\.db|command\.sock' || echo "Clean"
```

For a macOS `.app`:

```bash
find /path/to/RelayBoxApp.app -name "*.json" | grep -E '(servers|subscriptions|rules|custom_rule_sets|remote_nodes|singbox_config)' || echo "Clean"
```

## 5. Public Repository Pre-Push Check

- [ ] Confirm `git status --short` shows no unintended untracked files or `Config/LocalSigning.xcconfig`.
- [ ] Confirm `git log -n 5 --format="%h %an <%ae> | %s"` uses your GitHub noreply email only.
- [ ] Confirm all referenced links in `README.md` and `docs/**` resolve cleanly.
