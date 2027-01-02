# App Store Listing Draft (v3.3.0)

## App Name (8/30)

RelayBox

## Subtitle (25/30)

Rule-based sing-box proxy

## Promotional Text (150/170)

Powered by sing-box v1.14.11 with AnyTLS, Hysteria2 port hopping, SPKI-pinned relay-box gateway control, and zero-tracking on-device Keychain privacy.

## Keywords (95/100)

VPN,Proxy,sing-box,AnyTLS,VLESS,VMess,Trojan,Shadowsocks,Hysteria2,TUIC,WireGuard,Rules,Gateway

## Description

RelayBox is a native, privacy-first proxy client and self-hosted relay-box gateway companion for iPhone and iPad, powered by upstream sing-box v1.14.11. Configure flexible routing rules, monitor live throughput, manage multi-protocol profiles, and pair your own relay-box gateway securely — entirely on your device.

Note: RelayBox is strictly a client-side utility ("bring your own server"). It does not provide, sell, or include VPN servers or proxy subscriptions.

## Key Features

- **Upstream sing-box Core**: Thin `NEPacketTunnelProvider` powered by sing-box v1.14.11 with low-memory stability, `oomKiller`, and seamless hot reload.
- **11-Protocol Parity**: VLESS (XTLS-Reality / Vision), VMess, Trojan, Shadowsocks, Hysteria2 (with `mport` port hopping via `server_ports` + `hop_interval`), AnyTLS, TUIC v5, WireGuard, SOCKS5, and HTTP/HTTPS.
- **Lightweight Remote Gateway Companion**: Pair self-hosted `relay-box` servers over HTTPS with constant-time ASN.1 DER **SPKI SHA-256** pinning, ephemeral zero-cookie sessions (redirects disabled), Keychain-isolated admin passwords, 2FA TOTP, status/certificate/quota monitoring, remote `Sync` & 7-step `Doctor`, one-click subscription import, and `SFSafariViewController` Web Console handoff.
- **High-Fidelity Import & Routing**: Import share links, sing-box JSON (with `sub_custom_rules` and HTTPS-only `.srs` rule sets up to 16 sets), Clash/Mihomo YAML, Surge `.conf`, and Base64 feeds via clipboard, on-device QR scanner, or confirmation-gated `relaybox://` deep links.
- **Live Monitoring & Diagnostics**: Real-time speed sparklines, active connection inspection, redacted logs, URLTest latency probing, LAN proxy sharing, opt-in masked Exit IP checks, STUN NAT probes, and Network Quality diagnostics.
- **Native Apple Ecosystem**: System, Light, Dark, and True Black OLED themes (WCAG AA contrast verified); iOS 18 Control Center toggle; Home and Lock Screen widgets; Dynamic Island Live Activity; and Siri / Shortcuts App Intents.
- **7 Languages**: English, Simplified Chinese, Traditional Chinese, Japanese, Korean, Spanish, and Russian.
- **Privacy First**: Zero analytics, zero ad SDKs, `NSPrivacyTracking = false`, ephemeral HTTP sessions, and `ThisDeviceOnly` Keychain isolation for server credentials, WARP keys, and remote gateway passwords.

## What's New (v3.2.2)

- Unified upstream core to sing-box v1.14.11 with seamless node switching and hot reload.
- Added full AnyTLS protocol support and Hysteria2 `mport` port hopping (`server_ports` + `hop_interval`).
- Added Lightweight Remote Gateway Management with constant-time SPKI SHA-256 certificate pinning, 2FA TOTP, remote `Sync`/`Doctor`, and one-click subscription sync.
- Added Apple Privacy Manifests (`PrivacyInfo.xcprivacy`) across all 3 targets and refreshed full-bleed vector App Icons.

## Live URLs (GitHub Pages)

- **Support URL**: `https://alioth1017.github.io/relay-box/ios/`
- **Privacy Policy URL**: `https://alioth1017.github.io/relay-box/ios/privacy.html`
- **Terms of Service URL**: `https://alioth1017.github.io/relay-box/ios/terms.html`
- **Marketing URL**: `https://alioth1017.github.io/relay-box/`

## App Store Connect Configuration

- **Primary Category**: Utilities (Secondary: Developer Tools)
- **Pricing**: Free
- **Availability**: Uncheck Mainland China (distribute outside Mainland China only)
- **Age Rating**: 4+ (no objectionable content, gambling, or unrestricted web access)
- **App Privacy (Nutrition Label)**: **Data Not Collected** (`NSPrivacyTracking = false`, zero analytics/ad SDKs)
- **Export Compliance**: `ITSAppUsesNonExemptEncryption = false` (exempt standard TLS/networking client)

## App Review Notes (Guideline 5.4 VPN Compliance)

> **Important Account Note**: Per Apple Guideline 5.4, apps providing `NEPacketTunnelProvider` VPN functionality on the App Store or External TestFlight must be submitted from an **Organization** Apple Developer account. Personal accounts may use **TestFlight Internal Testing** (up to 100 testers, no App Review required).

Suggested App Review Notes when submitting from an Organization account:

```text
RelayBox is a client-side network utility and companion app for users who operate their own self-hosted relay-box gateway (open source at https://github.com/Alioth1017/relay-box). It does NOT sell, bundle, or provide any VPN servers or proxy subscriptions.

How it uses NEPacketTunnelProvider (Guideline 5.4):
- RelayBox uses Apple's standard Network Extension (NEPacketTunnelProvider) to establish an on-device packet tunnel powered by sing-box v1.14.11 solely to user-configured servers.
- The app displays the standard iOS VPN permission prompt on first connect and processes all traffic strictly in device memory.

Privacy & Security:
- Zero analytics, zero ad SDKs, zero tracking (PrivacyInfo.xcprivacy included in app, PacketTunnel, and Widgets targets).
- All server credentials, WARP keys, and remote gateway admin passwords are stored exclusively in the iOS Keychain with ThisDeviceOnly accessibility.
- Optional remote gateway pairing uses HTTPS with constant-time ASN.1 DER SPKI SHA-256 certificate pinning and ephemeral zero-cookie sessions.

Test Account / Demo Instructions:
- On first launch the app starts completely empty with no bundled servers or test endpoints.
- Reviewers can inspect the full UI immediately: Home, Proxies, Config Options, More -> Remote Nodes, Monitor, and Settings.
- Importing any valid sing-box JSON, Clash YAML, or share link via "+" enables local tunnel connection testing against the reviewer's own endpoint.
```
