# Security Architecture

Security and user privacy are primary design invariants for RelayBox iOS. This document summarizes the controls enforced in code and verified by automated checks.

## 1. Secret Storage & Isolation

- **Keychain-only credentials**: Server secrets (passwords, UUIDs, WireGuard private keys) and `warp_private_key` are isolated in iOS Keychain via `KeychainSecretStore`.
- **Accessibility class**: Items use `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, keeping secrets device-bound and excluded from unencrypted backups and cross-device Keychain sync.
- **No plaintext plist or cloud leaks**:
  - `ProfileRepository` strips secret fields before writing metadata JSON files to the App Group container and migrates any legacy inline secrets into Keychain.
  - `warp_private_key` is never written to `UserDefaults`.
  - Zero iCloud KVS or cloud sync usage: `ubiquity-kvstore-identifier` is not requested in entitlements, and all configuration data stays 100% device-local.

## 2. Inter-Process & XPC Minimization

- **Minimal tunnel launch options**: `VPNManager.startVPNTunnel(options:)` passes only `snapshot_id` and running mode. No plaintext passwords or raw configs cross XPC.
- **Extension isolation**:
  - `RelayBoxPacketTunnel` excludes `ConfigManager`, `ProfileImportParser`, `ShareLinkParser`, `DeepLinkParser`, `TunnelCommandService`, `VPNAppIntents`, `KeychainSecretStore`, `RelayBoxRemoteClient`, `RelayBoxRemoteNodeStore`, `RelayBoxASN1SPKI`, and `RelayBoxRemoteNode`.
  - `RelayBoxWidgets` excludes all configuration repositories, parsers, `TunnelCommandService`, remote gateway modules, `KeychainSecretStore`, and `Libbox`. It reads only non-sensitive display metadata via `WidgetSharedState.swift`.
- **Local IPC only**: `TunnelCommandService` communicates with `RelayBoxPacketTunnel` over the App Group Unix domain socket (`command.sock`) — no localhost HTTP API listener is opened.

## 3. Network Privacy & Input Limits

- **Ephemeral HTTP sessions**: `SubscriptionService`, `ExitIPCheckService`, `WARPRegistrationService`, and `RelayBoxRemoteClient` use `URLSessionConfiguration.ephemeral` with cookies and URL caches disabled (`RelayBoxRemoteClient` also blocks all HTTP redirects and keeps sessions in actor memory only).
- **SPKI certificate pinning**: Self-hosted `relay-box` remote management enforces strict WebPKI by default, or constant-time ASN.1 DER `subjectPublicKeyInfo` SHA-256 leaf pinning (`RelayBoxASN1SPKI`, byte-identical to OpenSSL and `desktop/`). Admin passwords are stored solely in Keychain (`remote_node_pwd.<UUID>`).
- **Opt-in external requests**: Exit IP checks, WARP registration, and STUN NAT probes are triggered only by explicit user action.
- **Zero telemetry**: No third-party analytics, crash-reporting, or advertising SDKs are linked.
- **Import safety**: `ProfileImportParser` enforces a 5 MB payload cap plus node and rule count caps. Custom remote `.srs` rule sets enforce HTTPS-only URLs and a 16-entry cap.
- **Confirmation-gated deep links**: `relaybox://` links (`import`, `add`, `pair`) require explicit user confirmation before importing profiles or pairing a gateway. `relaybox://pair` strictly requires HTTPS without embedded credentials and rejects secret query parameters (`password`, `token`, `cookie`, `secret`).

## 4. Logging & Redaction

- **Private OSLog default**: `privacy: .public` is banned across all production targets.
- **No sensitive fields in logs**: `RBLogger` calls are statically scanned against sensitive identifiers (`wgPrivateKey`, `warpPrivateKey`, `privateKey`, `password`, `uuid`, `realityPublicKey`, `shareLink`, `url.absoluteString`, `exitIP`, `secretStore`).
- **Numeric Keychain errors**: `KeychainSecretStore` logs numeric `OSStatus` codes only.
- **Config & URL redaction**:
  - `SingBoxConfigBuilder.redactSecrets(in:)` recursively masks sensitive keys before displaying compiled JSON.
  - `AppGroupStorage.redactedHost(for:)` strips paths, query tokens, and fragments before logging URLs.
  - `TunnelCommandService` strips ANSI sequences and redacts credentials/tokens from kernel logs.

## 5. Release Isolation & Public-Repo Hygiene

- **Release data isolation**: `ProfileRepository` keeps `#if !DEBUG` guards so Release builds never read or migrate local developer `servers.json` or `subscriptions.json`.
- **Minimized entitlements & ATS**: Unused Network Extension capabilities (`dns-settings`, `relay`, `dns-proxy`, `app-proxy-provider`, `content-filter-provider`, `allow-vpn`), `com.apple.security.network.server` on the main app, unused `NSBonjourServices`, `NSAllowsArbitraryLoads`, and unused `processing` background modes are forbidden by automated checks. App Transport Security (ATS) is enforced by default.
- **Git hygiene**: `.gitignore` blocks runtime data, `Frameworks/Libbox.xcframework/`, `Config/LocalSigning.xcconfig`, certificates, private keys, and `.env*` files.
- **Automated gate**: `scripts/verify-release-readiness.sh` runs 12 static, target-boundary, localization, concurrency, privacy, brand-hygiene, and documentation-language checks (plus optional full build and test execution via `--with-build`).
