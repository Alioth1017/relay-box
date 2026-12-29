# Build & Signing Guide

This guide covers building the upstream `sing-box` kernel, configuring local code signing without committing private metadata, and running automated checks and tests.

## 1. Prerequisites

- **macOS** 15.0 or later
- **Xcode** 16.4 or later (iOS 18.0+ SDK)
- **Go** 1.24 or later (used to install `gomobile` / `gobind` and compile `Libbox.xcframework`)
- **Python 3** (used by `scripts/build-libbox.sh` and `scripts/verify-release-readiness.sh`)

## 2. Building `Libbox.xcframework`

`Frameworks/Libbox.xcframework` is excluded from Git. Build it locally:

```bash
./scripts/build-libbox.sh
```

What the script does:
1. Installs `github.com/sagernet/gomobile` and `gobind` `v0.1.13` if missing.
2. Clones `SagerNet/sing-box v1.14.11` (override with `SING_BOX_VERSION=<tag>`), falling back to the GitHub API tarball if cloning fails.
3. Patches `service/powerreport/device_darwin.m` so `TARGET_OS_MACCATALYST` builds cleanly alongside iOS.
4. Runs `gomobile bind` with lean iOS build tags (`with_gvisor`, `with_quic`, `with_wireguard`, `with_utls`, `with_clash_api`, `with_dhcp`, `grpcnotrace`, `http2legacy`, `badlinkname`, `tfogo_checklinkname0`) for:
   - `ios-arm64`
   - `ios-arm64-simulator`
   - `ios-arm64-maccatalyst`
5. Atomically stages and replaces `Frameworks/Libbox.xcframework` and prints slice metadata.

To build only specific slices during local iteration:

```bash
LIBBOX_PLATFORMS="ios/arm64,iossimulator/arm64" ./scripts/build-libbox.sh
```

## 3. Externalized Signing & Bundle Identifiers

All signing teams and bundle identifiers are driven by Xcode configuration files so the repository contains zero personal Apple Developer metadata.

| File | Tracked | Purpose |
|------|---------|---------|
| `Config/Signing.xcconfig` | Yes | Public defaults (`DEVELOPMENT_TEAM` empty, `APP_BUNDLE_IDENTIFIER = io.github.alioth1017.relaybox.ios`, `APP_GROUP_IDENTIFIER = group.$(APP_BUNDLE_IDENTIFIER)`, `APP_STORE_ID` empty) |
| `Config/LocalSigning.xcconfig.example` | Yes | Template for local developer overrides |
| `Config/LocalSigning.xcconfig` | No (gitignored) | Automatically included via `#include? "LocalSigning.xcconfig"` when present |

### Setting Up Local Device Signing

```bash
cp Config/LocalSigning.xcconfig.example Config/LocalSigning.xcconfig
```

Update `Config/LocalSigning.xcconfig`:

```xcconfig
DEVELOPMENT_TEAM = YOUR_APPLE_TEAM_ID
APP_BUNDLE_IDENTIFIER = com.example.relaybox
APP_GROUP_IDENTIFIER = group.$(APP_BUNDLE_IDENTIFIER)
APP_STORE_ID =
```

How variables flow across targets:
- **Xcode Targets**: `$(APP_BUNDLE_IDENTIFIER)`, `$(APP_BUNDLE_IDENTIFIER)Tests`, `$(APP_BUNDLE_IDENTIFIER).PacketTunnel`, `$(APP_BUNDLE_IDENTIFIER).Widgets`.
- **Entitlements**: `$(APP_GROUP_IDENTIFIER)` and `$(TeamIdentifierPrefix)$(APP_BUNDLE_IDENTIFIER)` (iCloud KVS).
- **Info.plists**: `RBAppGroupIdentifier`, `RBAppStoreID`, `RBKeychainService`, `RBControlWidgetKind`, and URL type name `$(APP_BUNDLE_IDENTIFIER).url`.
- **Swift Runtime**: `AppConfig`, `WidgetStateStore`, and `VPNControlWidget` read these keys from `Bundle.main` with safe fallback defaults when unexpanded.

Verify effective build settings at any time:

```bash
xcodebuild -project RelayBoxMobile.xcodeproj -scheme RelayBoxApp -showBuildSettings \
  | grep -E '^[[:space:]]*(DEVELOPMENT_TEAM|PRODUCT_BUNDLE_IDENTIFIER|APP_GROUP_IDENTIFIER|APP_STORE_ID) =' \
  | sort -u
```

## 4. Building & Running Tests via CLI

Run all 11 readiness gates only:

```bash
./scripts/verify-release-readiness.sh
```

Run all gates, an unsigned iOS build across all 3 app/extension targets, and the full Mac Catalyst test suite (18 suites, 99 tests):

```bash
./scripts/verify-release-readiness.sh --with-build
```

Run the iOS build directly:

```bash
xcodebuild -project RelayBoxMobile.xcodeproj \
  -scheme RelayBoxApp \
  -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO build
```

Run the Mac Catalyst tests directly:

```bash
xcodebuild -project RelayBoxMobile.xcodeproj \
  -scheme RelayBoxApp \
  -destination 'platform=macOS,variant=Mac Catalyst' \
  CODE_SIGNING_ALLOWED=NO \
  IPHONEOS_DEPLOYMENT_TARGET=18.0 \
  MACOSX_DEPLOYMENT_TARGET=15.0 test
```

## 5. Troubleshooting

- **`Missing Libbox slice`**: Re-run `./scripts/build-libbox.sh` and ensure `Frameworks/Libbox.xcframework` contains all three slices.
- **Signing / provisioning errors in Xcode**: Ensure `Config/LocalSigning.xcconfig` contains a valid Team ID and a unique `APP_BUNDLE_IDENTIFIER` with App Group, Network Extension, and iCloud KVS capabilities enabled on your developer account.
- **Verify `LocalSigning.xcconfig` is ignored**: Run `git check-ignore -v Config/LocalSigning.xcconfig`.
