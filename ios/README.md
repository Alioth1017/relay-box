# RelayBox iOS

![Platform](https://img.shields.io/badge/platform-iOS%2018.0%2B%20%7C%20iPadOS%2018.0%2B-blue)
![Core](https://img.shields.io/badge/core-sing--box%20v1.14.11-indigo)
![Concurrency](https://img.shields.io/badge/Swift%206-strict%20concurrency%20complete-brightgreen)
![License](https://img.shields.io/badge/license-GPL--3.0--or--later-orange)

A native **SwiftUI** proxy client and lightweight self-hosted **`relay-box` Gateway Companion** for **iOS 18.0+** and **iPadOS 18.0+**, powered by upstream **[SagerNet/sing-box v1.14.11](https://github.com/SagerNet/sing-box)** (`Libbox.xcframework`). Mac Catalyst is retained solely for fast local and CI unit testing; desktop macOS users should use the Tauri client under [`../desktop/`](../desktop/).

> **Licensing Scope**: Because `ios/` links `Libbox.xcframework` (`GPL-3.0-or-later`) in-process, this subdirectory is licensed under [`LICENSE`](./LICENSE) (`GPL-3.0-or-later`). The root `relay-box` server (`app/`) and `desktop/` client remain MIT-licensed.

## Key Features

- **Thin `NEPacketTunnelProvider`**: `RelayBoxPacketTunnel` delegates TUN lifecycle, routing, DNS, and outbound transport directly to `sing-box v1.14.11` with `oomKiller` enabled for Network Extension memory stability.
- **Full `relay-box` Protocol Parity (11 Protocols)**: VLESS (XTLS-Reality / Vision), VMess, Trojan, Shadowsocks, Hysteria2 (**with `mport` port hopping** via `server_ports` + `hop_interval`), **AnyTLS**, TUIC v5, WireGuard, SOCKS5, and HTTP/HTTPS.
- **High-Fidelity Import & Deep Links**: Zero-dependency parsing for `sing-box` JSON (including `sub_custom_rules` and HTTPS `.srs` `rule_set` entries up to 16 sets), Clash/Mihomo YAML, Surge `.conf`, and Base64 share-link feeds, plus confirmation-gated `relaybox://import`, `relaybox://add`, and `relaybox://pair` deep links.
- **Lightweight Remote Gateway Management**: Pair self-hosted `relay-box` servers over HTTPS with constant-time ASN.1 DER **SPKI SHA-256** pinning (byte-identical to `desktop/` and OpenSSL), ephemeral zero-cookie sessions with redirects blocked, Keychain-isolated admin passwords, 2FA TOTP, status/version/cert/quota cards, remote `Sync` and 7-step `Doctor`, one-click subscription sync into the local VPN, and `SFSafariViewController` Web Console handoff.
- **Native Apple Ecosystem & 7 Languages**: System, Light, Dark, and True Black OLED themes (WCAG AA contrast verified), iOS 18 Control Center toggle, Home/Lock Screen widgets, Dynamic Island Live Activity, App Intents, and full 7-language parity (`en`, `zh-Hans`, `zh-Hant`, `ja`, `ko`, `es`, `ru`).

## Quick Start

### Prerequisites
- macOS 15.0+
- Xcode 16.4+ (iOS 18.0+ SDK)
- Go 1.24+ (for `gomobile` compilation of `Libbox.xcframework`)
- Python 3.12+ (for contract fixtures and readiness verification)

### 1. Build `Libbox.xcframework`
```bash
./ios/scripts/build-libbox.sh
```

### 2. Generate Cross-Language Contract Fixtures & Verify
```bash
python3 ios/scripts/generate-contract-fixtures.py
./ios/scripts/verify-release-readiness.sh --with-build
```

All 12 gates verify slice presence, `#if !DEBUG` Release isolation, minimal XPC launch options, `RelayBoxPacketTunnel` / `RelayBoxWidgets` boundaries (including remote management isolation), zero sensitive `RBLogger` fields, 7-language parity, strict Swift concurrency (`complete`), public-repo hygiene, English-first docs, and zero legacy brand residue.

## TestFlight Internal Testing SOP (Personal Apple Developer Account)

1. **Apple Developer Portal** — register 3 App IDs sharing one App Group (`group.<your.bundle.id>`):
   - `<your.bundle.id>`: enable **App Groups** + **Network Extensions (Packet Tunnel)**
   - `<your.bundle.id>.PacketTunnel`: enable **App Groups** + **Network Extensions (Packet Tunnel)**
   - `<your.bundle.id>.Widgets`: enable **App Groups**
2. **App Store Connect**:
   - Create an iOS app bound to `<your.bundle.id>`.
   - Under **Pricing and Availability**, **uncheck Mainland China** (distribute outside Mainland China only).
   - Under **TestFlight -> Internal Testing**, create an internal group (up to 100 members, no App Review required).
3. **Configure Local Signing** (gitignored):
   ```bash
   cp ios/Config/LocalSigning.xcconfig.example ios/Config/LocalSigning.xcconfig
   # Edit DEVELOPMENT_TEAM, APP_BUNDLE_IDENTIFIER, APP_GROUP_IDENTIFIER, APP_STORE_ID
   ```
4. **Clean & Archive**:
   ```bash
   ./ios/scripts/clean-before-archive.sh
   ```
   Open `ios/RelayBoxMobile.xcodeproj` in Xcode, select **Release** + **Any iOS Device (arm64)**, run **Product -> Archive**, verify zero test JSONs exist inside the bundle, and upload to TestFlight (`ITSAppUsesNonExemptEncryption` is set to `NO`).

> **Future App Store Submission Note**: Apple Guideline 5.4 requires VPN (`NEPacketTunnelProvider`) apps distributed on the App Store (or external TestFlight) to be submitted by an **Organization** Apple Developer account. Switching later only requires updating `LocalSigning.xcconfig`, adding App Store Connect privacy labels/screenshots, and documenting the self-hosted `relay-box` companion use case in App Review Notes.

## Versioning

`ios/Config/Version.xcconfig` is the single source of truth for `MARKETING_VERSION` and `CURRENT_PROJECT_VERSION` across all 4 targets and is synchronized automatically by `scripts/release.py`.

## Further Documentation
- [Documentation Index](./docs/README.md)
- [Architecture Overview](./docs/architecture/ARCHITECTURE.md)
- [Build & Signing Guide](./docs/architecture/BUILD_AND_SIGNING.md)
- [Security Architecture](./docs/security/SECURITY_ARCHITECTURE.md)
- [Release Security Checklist](./docs/security/RELEASE_CHECKLIST.md)
- [Third-Party Notices](./THIRD_PARTY_NOTICES.md)
