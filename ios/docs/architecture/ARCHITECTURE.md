# Architecture Overview

RelayBox iOS is a native Apple VPN client built on SwiftUI and upstream `SagerNet/sing-box v1.14.11` (`Libbox.xcframework`). The architecture separates configuration editing, read-only runtime snapshots, tunnel execution, and system extensions into explicit boundaries.

## 1. Targets & Process Boundaries

| Target | Platform | Role | Allowed Shared Layer |
|--------|----------|------|----------------------|
| `RelayBoxApp` | iOS 18+, iPadOS, Mac Catalyst | Main UI, parsing (11 protocols including `AnyTLS` and Hysteria2 `mport`), subscription sync, config compilation, Keychain secret store, SPKI-pinned remote gateway management, monitoring, diagnostics | Full `Shared/` and `Shared/Services/` |
| `RelayBoxPacketTunnel` | iOS 18+, iPadOS, Mac Catalyst | Thin `NEPacketTunnelProvider` running `sing-box v1.14.11` | Read-only snapshot, models, rule engines, `SingBoxConfigBuilder`, `AppGroupStorage` |
| `RelayBoxWidgets` | iOS 18+ | Control Center toggle, Home/Lock Screen widgets, Live Activity | `WidgetSharedState.swift` only (zero credentials, zero `Libbox`) |
| `RelayBoxAppTests` | Mac Catalyst (unit/integration) | 22 suites including real `LibboxCheckConfig` cross-language contract tests and ASN.1 SPKI/remote client tests | `@testable import RelayBoxApp` |

`scripts/verify-release-readiness.sh` enforces these boundaries automatically so main-app-only services (`ConfigManager`, `ProfileRepository`, `KeychainSecretStore`, `ShareLinkParser`, `ProfileImportParser`, `TunnelCommandService`, `VPNAppIntents`, `RelayBoxRemoteClient`, `RelayBoxRemoteNodeStore`, `RelayBoxASN1SPKI`, `RelayBoxRemoteNode`) never leak into extensions.

## 2. Configuration Snapshot & Tunnel Lifecycle

```text
SwiftUI Views
    │  (user intent)
    ▼
ConfigManager facade ──► ProfileRepository ──► App Group JSON (protected, atomic)
                     └── KeychainSecretStore (server credentials & WARP private key)
    │
    ▼
VPNManager.connect() ──► SnapshotCompiler ──► TunnelConfigurationSnapshot (v2)
                                          └── singbox_config.json (LibboxCheckConfig validated)
    │
    ▼  startVPNTunnel(options: ["snapshot_id": ..., "mode": ...])
PacketTunnelProvider ──► SingBoxTunnelEngine ──► LibboxCommandServer (oomKiller enabled)
                                             └── SingBoxPlatformInterface
```

- **Read-only tunnel**: `PacketTunnelProvider` reads the snapshot and `singbox_config.json` from the App Group container and never mutates stored profiles or preferences.
- **Minimal XPC surface**: `startVPNTunnel(options:)` transfers only `snapshot_id` and running mode — never plaintext passwords or server credentials.
- **Graceful memory management**: `SingBoxTunnelEngine` configures `LibboxSetup` with `oomKiller` enabled to stay within Network Extension memory limits.

## 3. Hot Reload & Live Control Plane

1. `RuntimeCoordinator` observes configuration, routing mode, and server selection changes in the main app.
2. When the tunnel is active, `VPNManager.requestTunnelHotReload(reason:)` recompiles the v2 snapshot and `singbox_config.json`, writes them atomically, and notifies the extension via `sendProviderMessage`.
3. For real-time telemetry and seamless node switching, `TunnelCommandService` connects to the App Group Unix domain socket (`command.sock`) via `LibboxCommandClient` with lazy `LibboxSetup` and zero exposed HTTP API ports.
4. Capabilities exposed over `command.sock`:
   - Live upload/download throughput, memory, and goroutine metrics.
   - Active connection inspection and per-connection or bulk close.
   - ANSI-stripped, secret-redacted kernel logs.
   - Seamless outbound selection and `Auto (URLTest)` latency probing.
   - Manual STUN NAT type diagnostics.

## 4. Routing Modes & Rule Engines

| Mode | Semantics |
|------|-----------|
| `Configuration` | Rule-based routing via compiled sing-box route rules, regional presets, and optional remote `.srs` rule sets |
| `Proxy` | Global proxy routing overriding rule matches |
| `Direct` | Keeps the VPN session active while routing default traffic directly |

All runtime rule evaluation and DNS routing are delegated directly to upstream `sing-box` inside `RelayBoxPacketTunnel`.

## 5. Persistence Layers

| Store | Contents | Protection |
|-------|----------|------------|
| App Group JSON | `servers.json` (metadata only), `subscriptions.json`, `rules.json`, `custom_rule_sets.json`, `remote_nodes.json` (metadata only), `current_tunnel_snapshot.json`, `singbox_config.json` | Atomic writes with `completeFileProtectionUntilFirstUserAuthentication` |
| iOS Keychain (`KeychainSecretStore`) | Server passwords/secrets, `warp_private_key`, and remote gateway admin passwords (`remote_node_pwd.<UUID>`) | `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` |
| App Group `UserDefaults` | Running mode, UI preferences, `TunnelDiagnosticsStore`, non-sensitive `WidgetVPNState` | No secrets stored |

Storage is 100% device-local (zero iCloud KVS or cloud sync entitlements). Release builds (`#if !DEBUG`) strictly skip migrating legacy local developer data files.

## 6. Concurrency & UI Design System

- **Swift 6 strict concurrency**: All 8 build configurations across all 4 targets compile with `SWIFT_STRICT_CONCURRENCY = complete` (0 `targeted`, 0 warnings).
- **Zero unsafe patterns**: Production targets disallow `print()`, `try!`, `as!`, `fatalError()`, `URL(string:)!`, `.data(using: .utf8)!`, `baseAddress!`, and `privacy: .public` logging.
- **Design System**: `HiddifyTheme.swift` and `HiddifyComponents.swift` provide semantic palette tokens across System, Light, Dark, and True Black OLED modes, verified by automated WCAG AA contrast tests (`Phase14ThemeContrastTests`).

## 7. Key Files

| Path | Responsibility |
|------|----------------|
| `RelayBoxPacketTunnel/PacketTunnelProvider.swift` | Thin `NEPacketTunnelProvider` entry point |
| `RelayBoxPacketTunnel/SingBoxTunnelEngine.swift` | Serialized `LibboxSetup` and `LibboxCommandServer` lifecycle |
| `RelayBoxPacketTunnel/SingBoxPlatformInterface.swift` | `LibboxPlatformInterfaceProtocol` and command handler implementation |
| `RelayBoxApp/Shared/AppConfig.swift` | `Info.plist`-backed App Group, Keychain service, App Store ID, and sing-box defaults |
| `RelayBoxApp/Shared/AppGroupStorage.swift` | `RBLogger`, protected atomic file I/O, host redaction, diagnostics store |
| `RelayBoxApp/Shared/SingBoxConfigBuilder.swift` | Upstream `sing-box 1.14` config compiler, validator, and recursive secret redactor |
| `RelayBoxApp/Shared/TunnelConfigurationSnapshot.swift` | Snapshot v2 compilation and atomic persistence |
| `RelayBoxApp/Shared/ShareLinkParser.swift` | Multi-protocol URI import/export and confirmation-gated `DeepLinkParser` |
| `RelayBoxApp/Shared/ProfileImportParser.swift` | Zero-dependency sing-box JSON, Clash YAML, Surge `.conf`, and Base64 parser |
| `RelayBoxApp/Shared/Services/ProfileRepository.swift` | Release-isolated persistence repository with Keychain secret splitting |
| `RelayBoxApp/Shared/Services/KeychainSecretStore.swift` | Keychain wrapper logging numeric `OSStatus` only |
| `RelayBoxApp/Shared/Services/RuntimeCoordinator.swift` | Centralized runtime orchestration and hot-reload coordination |
| `RelayBoxApp/Shared/Services/TunnelCommandService.swift` | `LibboxCommandClient` IPC service over `command.sock` |
| `RelayBoxApp/Shared/Services/WARPRegistrationService.swift` | Opt-in Curve25519 Cloudflare WARP registration (ephemeral `URLSession`) |
| `RelayBoxApp/Shared/Services/ExitIPCheckService.swift` | Opt-in masked Exit IP lookup (ephemeral `URLSession`) |
| `RelayBoxApp/Shared/Services/RelayBoxASN1SPKI.swift` | Zero-dependency DER ASN.1 `subjectPublicKeyInfo` SHA-256 extractor and constant-time matcher |
| `RelayBoxApp/Shared/Services/RelayBoxRemoteNodeStore.swift` | Main-app-only remote gateway metadata store with Keychain password separation |
| `RelayBoxApp/Shared/Services/RelayBoxRemoteClient.swift` | Main-app-only actor for SPKI-pinned HTTPS sessions (login/2FA, status, sync, doctor, export) |
| `RelayBoxApp/App/RemoteNodes/RelayBoxNodesView.swift` | Remote gateway management UI, TOFU pin confirmation, 7-step doctor sheet, and Safari console handoff |
| `RelayBoxApp/Shared/WidgetSharedState.swift` | Non-sensitive App Group state shared with `RelayBoxWidgets` |
| `RelayBoxApp/App/DesignSystem/HiddifyTheme.swift` | Theme tokens, dynamic UIKit/SwiftUI sync, and OLED palette |
| `RelayBoxApp/App/DesignSystem/HiddifyComponents.swift` | Shared cards, rows, scaffolds, buttons, and flag helper |
