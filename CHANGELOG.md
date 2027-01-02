# Changelog

All notable changes to **relay-box** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [v3.3.0] - 2027-01-02

### Added
- **Desktop Native Single-Subscription Auto Failover (`app/builder.py`, `app/clash_client.py`, `desktop/src-tauri/src/commands.rs`, `tray.rs`)**: Emitted `<hop_tag>-auto` (`urltest`, `3m`, `tolerance: 50`, `idle_timeout: "30m"`) in `desktop_client_mode` for multi-candidate regions with underlying `resolved_now` unwrapping and tray region-switch auto-node reset.
- **6-Layer Redacted Diagnostic Bundle & Live Log Controls (`desktop/`, `ios/`, `app/settings.py`)**: Added dynamic `warn`/`info`/`debug` core log levels, 6-section redacted diagnostic export (`local_export_diagnostics` + system tray action on Desktop; `DiagnosticBundleExporter` + persistent rotating App Group `app.log`/`tunnel.log` + pre-disconnect `CommandLog` flush + Home/Settings/Monitor shortcuts on iOS), 200-line helper stderr buffer, 1000-line Desktop log buffer, and `ALL/ERROR/WARN/INFO/DEBUG` filter pills, keyword search, and severity highlighting.
- **Offline Geo Assets & Selectable Rule-Set Sources (`app/geo_assets.py`, `app/rulesets.py`, `ios/RelayBoxApp/Shared/GeoAssetManager.swift`)**: Bundled offline `.srs` baselines (`geoip-cn`, `geosite-cn`, `geosite-geolocation-not-cn`, `geosite-category-ads-all`) across server/desktop and iOS with `SagerNet` / `MetaCubeX` source switching and background/manual refresh.
- **Automated `sing-box` Lockfile Sync (`sing-box.lock.json`, `scripts/update_singbox.py`, `scripts/sync_singbox_version.py`, `.github/workflows/sync-singbox.yml`)**: Centralized upstream `sing-box` version and SHA-256 archive pins in `sing-box.lock.json` with automated sync and cross-repo verification.
- **iOS Hiddify-Aligned UX, Latency-Prioritized Pool & Encrypted Backup (`ios/`)**: Reorganized iOS navigation, Live Activity session traffic display, localized technical terms (`gVisor`, `MTU`), AES-GCM encrypted backup/restore, quick node switcher, latency-prioritized 32-node compiled pool, `idle_timeout: "30m"`, customizable `urlTestURL` probe presets (`gstatic`/`cloudflare`/`apple`), and 485-key 7-language parity.

### Fixed
- **Windows Full Console Startup & Verbatim Paths (`desktop/src-tauri/src/supervisor.rs`, `desktop/crates/sysproxy/src/windows.rs`, `desktop/src-tauri/Cargo.toml`)**: Resolved local `admin_server` startup timeout on Windows (`\\?\` verbatim path stripping and console handoff) and added standalone `tokio/signal` feature for isolated `tauri build` release compiles.
- **Outbound Node Selection Consistency (`app/builder.py`, `app/admin_server.py`, `desktop/`, `ios/`)**: Enabled `interrupt_exist_connections: true` on all `selector` outbounds, scoped iOS `auto` pool to active subscription, enforced default selector tag over stale `cache.db`, accepted both `PUT` and `POST` on `/api/proxies/select`, and restarted `sing-box` when selecting an unpooled desktop node.
- **TUN Custom DNS Bootstrap & Desktop QR / Deep Links (`app/builder.py`, `desktop/ui/qr.mjs`, `app/portal.py`, `app/federation.py`)**: Removed incompatible `detour: "direct"` DNS field on `sing-box 1.14.11` in favor of IP-literal `bootstrap-dns`, upgraded zero-`innerHTML` QR generator to full ISO/IEC 18004 `v1..v30`, and unified `relaybox://` pairing links.

## [v3.2.2] - 2026-12-31

### Changed
- **iOS Proxies Subscription Filter Strip (`ios/RelayBoxApp/App/Proxies/HiddifyProxiesView.swift`)**: Hide the top filter pill strip when only 0 or 1 node source exists (eliminating the redundant lone `All Profiles` / `全部节点` pill), and display `[All (N)]` + per-subscription pills + `[Local Nodes (N)]` synced with Home's active profile when 2 or more sources are configured.

### Fixed
- **iOS Custom Back Button & Swipe-Back Navigation (`ios/RelayBoxApp/App/DesignSystem/HiddifyNavigationChrome.swift`, `ios/RelayBoxApp/App/RemoteNodes/RelayBoxNodesView.swift`)**: Replaced `@Environment(\.dismiss)`-only back actions with a deterministic `@MainActor` `UINavigationController` pop proxy (with stale/in-flight tap guards and modal sheet fallback), added `.navigationBarBackButtonHidden(true)`, persisted the interactive swipe-back delegate across multi-level pops via weak-keyed `NSMapTable`, expanded leading button hit targets to `44x44`, and aligned `RelayBoxNodesView` with `hidesTabBar: !embedded`.
- **Signed Desktop Auto-Updater Release Overlay (`.github/workflows/release.yml`)**: Carried forward the `RELAY_UPDATER_PUBKEY` Tauri updater overlay fix into the published `v3.2.2` multi-platform release (macOS, Windows, Linux, and Docker).

## [v3.2.1] - 2026-12-30

### Added
- **Signed Cross-Platform Auto-Updater (`desktop/scripts/sign_macos_bundle.sh`, `desktop/src-tauri/build.rs`, `.github/workflows/release.yml`)**: Enabled Ed25519-signed Tauri v2 updater builds with embedded `RELAY_UPDATER_PUBKEY`, macOS signed/notarized `.app.tar.gz` + `.sig` archives (`COPYFILE_DISABLE=1`), and `--require-signed` enforcement in `latest.json` across macOS (`arm64`/`x64`), Windows (`x64`), and Linux (`x64`).
- **GitHub Pages Cross-Platform Download Hub (`docs/`, `scripts/generate_pages_release_manifest.py`, `.github/workflows/pages.yml`)**: Added a 4-platform download section (`macOS`, `Windows`, `Linux`, `iOS`) with OS auto-highlighting and a 3-tier rate-limit-free release manifest (`latest-release.json`) automatically refreshed on Pages deploys and Release completion.

### Fixed
- **Release Artifact Collection (`.github/workflows/release.yml`)**: Fixed `copy_first()` to iterate across all glob candidates instead of checking only the first argument.

## [v3.2.0] - 2026-12-30

### Added
- **Desktop Multi-Subscription Manager (`desktop/src-tauri/src/supervisor.rs`, `commands.rs`, `desktop/ui/`)**: Added full local multi-subscription CRUD (`local_list_subscriptions`, `local_add_subscription`, `local_save_subscription_item`, `local_delete_subscription`) with automatic unique tag slugging, collision-free `lan_port` allocation, optional node regex filtering, enable/disable switches (enforcing at least one active subscription), and two-step delete confirmation.
- **Browse-First Region & Node UX with 2-Column Grid (`desktop/ui/desktop.mjs`, `desktop.css`, `index.html`)**: Redesigned the Local Core layout with a compact inline-telemetry hero bar, 3-column equal-height quick controls, and a full-width Region & Node card; separated region browsing (`viewingRegion`) from live outbound switching so clicking a region pill previews and probes its nodes without interrupting active traffic (double-click pill, click a node, or click "Use region" to switch).
- **System Tray Lifecycle & Startup Preferences (`desktop/src-tauri/src/tray.rs`, `lib.rs`, `config.rs`)**: Added close-to-tray macOS Dock hide/restore (`ActivationPolicy::Accessory`/`Regular`), bilingual tray menus with nested per-region node submenus, quick actions (`Sync Subscription`, `Copy Proxy Env Command`), `auto_connect`, `start_minimized` (`--minimized` autostart), and persisted routing mode / active region / system proxy restoration.
- **Optimistic Desktop UI & Outdated Helper Detection (`desktop/ui/desktop.mjs`, `desktop/src-tauri/src/commands.rs`)**: Added race-free optimistic updates (`mutationEpoch` / `inflightMutations`) with atomic rollback across connect, routing mode, region/node switches, system proxy, and TUN controls; added automatic `helper_outdated` detection (length, SHA-256, and macOS quarantine check) with a 1-click "Update Helper" button.
- **Desktop-to-Console Theme & Language Sync (`app/admin_server.py`, `app/web/js/core.mjs`, `app/web/app.js`, `app/web/app.css`)**: Passed allowlisted `theme` and `lang` parameters through `/api/desktop/exchange` plus live `window.__relayApplyDesktopPrefs` updates and aligned full-console sidebar styling with the Desktop shell.

### Fixed
- **Privileged TUN Helper `EPERM` on macOS (`desktop/helper/src/runner.rs`, `desktop/src-tauri/src/commands.rs`)**: Fixed `sing-box check` privilege dropping by executing `setgroups` → `setgid` → `setuid` inside a single `pre_exec` closure while still root (replacing `Command::uid`/`gid`), added a trusted Unix `PATH` for `sing-box run`, and stripped `com.apple.quarantine` during macOS helper installation.
- **Single-Active Node Highlighting & Candidate Delays (`desktop/src-tauri/src/commands.rs`, `supervisor.rs`, `desktop/ui/`)**: Resolved the single live active outbound per region from Clash `active_now` instead of highlighting every node in the `top_n` pool, stopped copying group delay onto non-active nodes, removed jitter-causing numeric `ms` labels from region pills (moved to tooltips with static active dots), clamped `top_n` to `1..=5`, and fixed duplicate `#node-list` DOM IDs.
- **Core Restart & Log Rotation Reliability (`app/supervisor.py`, `app/routes/settings.py`, `desktop/src-tauri/src/core_manager.rs`)**: Added `RELAY_SKIP_INITIAL_CORE_START`, `skip_reload` settings updates with rollback on failed TUN toggle, `restart_singbox_if_active()` so stopped cores remain stopped, 15s TUN capability caching, and 5 MB `relay.log` rotation.

## [v3.1.0] - 2026-12-30

### Added
- **Native iOS / iPadOS Client (`ios/`, `RelayBoxMobile.xcodeproj`)**: Integrated the SwiftUI + `Libbox.xcframework` (`sing-box v1.14.11`) client into the monorepo as `RelayBox` (`GPL-3.0-or-later` scoped under `ios/LICENSE`; root server and `desktop/` remain MIT) with `ios/Config/Version.xcconfig` as the single version source of truth, opaque AppIcons, `ITSAppUsesNonExemptEncryption = false`, and 12 automated readiness/security gates (`ios/scripts/verify-release-readiness.sh`).
- **AnyTLS & Hysteria2 Port Hopping (`mport`) Parity (`ios/RelayBoxApp/Shared/`)**: Added full `AnyTLS` support (`anytls://` URI parsing/export, sing-box JSON, Clash YAML, outbound builder, and editor UI), fixed Hysteria2 `mport` silent drop when `server_port` is omitted in `sing-box 1.14` JSON, added HTTPS `.srs` `rule_set` extraction, `relaybox://` (`import`/`add`/`pair`) confirmation-gated deep links, `relaybox` UA/portal/export integration on the server, and cross-language Python-to-`LibboxCheckConfig` contract tests (`ios/scripts/generate-contract-fixtures.py`).
- **Lightweight SPKI-Pinned Remote Gateway Management (`ios/RelayBoxApp/Shared/Services/RelayBoxRemoteClient.swift`, `RelayBoxASN1SPKI.swift`, `RelayBoxNodesView.swift`)**: Added self-hosted `relay-box` pairing over HTTPS with constant-time ASN.1 DER `subjectPublicKeyInfo` SHA-256 pinning (byte-identical to OpenSSL and `desktop/`), ephemeral in-memory sessions with redirects disabled, Keychain-isolated passwords, 2FA TOTP, status/cert/quota cards, remote `Sync`/`Doctor`, one-click subscription sync, and `SFSafariViewController` Web Console handoff across all 7 localizations.
- **iOS CI & Version Sync (`.github/workflows/ios-ci.yml`, `scripts/release.py`, `scripts/extract_changelog.py`)**: Added path-filtered macOS CI with `Libbox.xcframework` caching, contract fixture generation, and 12-gate build/test verification; wired `ios/Config/Version.xcconfig` into release bumping, version validation, and containerized `ci.yml` mounts.

### Changed
- **Desktop Client Name Aligned to `RelayBox`**: Renamed desktop `productName` (`RelayBox.app` / Windows `RelayBox`), window/console titles, UI brand copy, tray tooltip/menu items, DMG volume name, and macOS installation docs to `RelayBox` (matching the iOS client) while keeping internal identifiers, binaries, data directories, Keychain service names, and release archive filenames unchanged; updated `relay-box-helper` IPC peer allowlist to accept both `RelayBox` and legacy `relay-box` paths.
- **Unified `sing-box` Baseline to `v1.14.11`**: Upgraded `sing-box` from `1.14.9` to `1.14.11` across `Dockerfile`, `scripts/baremetal.sh`, Compose templates, `.env.example`, `desktop/scripts/stage_resources.py` (with official SHA-256 digests), tests, and documentation.

## [v3.0.0] - 2026-12-29

### Added
- **Cross-Platform Compatibility Layer & Desktop Runtime (`app/platform_compat.py`, `app/supervisor_control.py`, `app/supervisor.py`)**: Added stdlib-only POSIX/Windows OS abstractions (DACL/mode hardening, file locks, process inspection, `CREATE_NO_WINDOW`), `ExternalSingBoxRunner` for externally managed desktop `sing-box` cores, `clash_mode` routing rules (`Rule`/`Global`/`Direct`), dual-stack TUN defaults, and desktop control IPC.
- **Tauri v2 Desktop Client & Zero-Build UI (`desktop/src-tauri/`, `desktop/ui/`, `desktop/crates/sysproxy/`)**: Added cross-platform desktop app for Windows, macOS, and Linux bundling a local `sing-box` core and Python runtime, native OS system proxy toggling with exit cleanup, 0ms region and routing-mode switching, multi-node remote gateway controller with TLS **SPKI certificate pinning**, and a bilingual zero-build UI with strict zero-`innerHTML` CSP.
- **Privileged 3-OS TUN Helper (`desktop/helper/`, `desktop/crates/ipc/`)**: Added `relay-box-helper` daemon with OS-native service manifests (macOS `utun` `LaunchDaemon`, Windows Wintun Service, Linux `systemd` unit with `CAP_NET_ADMIN` / `ProtectSystem=strict`), length-prefixed IPC framing, AST-level TUN config sanitization, and automatic DNS backup/crash recovery.
- **Native Desktop Lifecycle & Signed Auto-Updater (`desktop/src-tauri/src/tray.rs`, `keychain.rs`, `updater.rs`)**: Added dynamic three-state tray icons (`idle`/`proxy`/`tun`), OS Keychain credential storage, single-instance locking, launch-at-login (`autostart`), and Ed25519-verified Tauri v2 auto-updater (gated on compile-time `RELAY_UPDATER_PUBKEY`).
- **Unified Release, Pinned Staging & Desktop CI (`.github/workflows/desktop-ci.yml`, `.github/workflows/release.yml`, `desktop/scripts/stage_resources.py`)**: Added SHA-256-verified, ZipSlip-safe resource staging for `sing-box`, `python-build-standalone`, and `wintun`; cross-OS Rust matrix CI (`ubuntu-22.04`, `macos-latest`, `windows-latest`) with `desktop/ui/` XSS/i18n gates; `python-windows-test` in `ci.yml`; and unified `release.yml` publishing GHCR images, desktop installers, `SHA256SUMS.txt`, and updater manifests.

### Security
- **3-Gate Fail-Closed Desktop Auth & IPC Peer Auth (`app/admin_auth.py`, `desktop/crates/ipc/src/peer_auth.rs`)**: Restricted desktop bootstrap token auth (`load_desktop_auth_token`) and single-use exchange codes behind loopback/fail-closed gates, and enforced OS peer-credential verification on privileged helper IPC sockets/named pipes before accepting TUN commands.

### Changed
- **Documentation, Homepage & Static Analysis (`README.md`, `README.zh-CN.md`, `docs/`, `pyproject.toml`)**: Updated bilingual READMEs and GitHub Pages homepage to highlight the Tauri v2 Desktop Client alongside the server gateway (checksum verification, unsigned first-run steps, helper elevation notes), switched release badges to `release.yml` with a new `Desktop CI` badge, and expanded `mypy` coverage to 39 modules (including `app/platform_compat.py` and `app/supervisor_control.py`).

### Fixed
- **Cross-Platform CI & Updater Stability (`app/builder.py`, `app/fetcher.py`, `desktop/src-tauri/src/updater.rs`, `tests/`)**: Fixed Windows path/socket/test compatibility across the Python backend and test suite, resolved signed-updater startup panics and shutdown races, added missing tray icon assets, and pinned `ubuntu-24.04` for Playwright CI runs.

## [v2.2.0] - 2026-12-28

### Added
- **Structured Custom Client Rules (`app/settings.py`, `app/sub_exporter.py`, `app/web/js/regions.mjs`)**: Added backward-compatible `sub_custom_rules` (up to 100 rules across `domain`, `domain_suffix`, `domain_keyword`, and `ip_cidr` with `proxy`/`direct`/`reject` policies) compiled safely to Clash/Mihomo, `sing-box` 1.14, Surge, and Loon while keeping `sub_rule_template` strictly `"minimal" | "cn_direct"`. Rejects `domain_regex`, `/0` CIDRs, CRLF/`[MITM]` injection, and Unicode line breaks.
- **Hysteria2 Port Hopping (`mport`) & Read-Only Firewall Templates (`app/settings.py`, `app/sub_exporter.py`, `app/parsers/`, `app/web/js/regions.mjs`)**: Added single contiguous range config (`public_hy2_mport_enabled`, `public_hy2_mport_start`, `public_hy2_mport_end`, `public_hy2_hop_interval`) with overlap checks across all relay/admin ports, cross-format export (`?mport=start-end` URI, quoted Clash `ports` + integer `hop-interval`, Surge `port-hopping`, `sing-box` colon `server_ports: ["start:end"]` + `"Ns"`, Loon primary port only), round-trip URI/Clash parsing, and client-side IPv4+IPv6 `iptables`/`ip6tables`/`nftables` templates with rollback commands and Docker bridge warnings.
- **Client-Side WireGuard `.conf` Import (`app/web/js/wg_import.mjs`, `tests/wg_import.test.mjs`)**: Added zero-backend pure-ESM parser (`<= 16 KiB` / `200` lines) preserving Base64 `=` padding, normalizing dual-stack `Address` CIDRs, bracketed `[ipv6]:port`, and Cloudflare WARP `Reserved` (CSV/JSON/Base64), rejecting multi-`[Peer]`/duplicate keys, and stripping/warning on dangerous `wg-quick` hooks (`PreUp`/`PostUp`/`PreDown`/`PostDown`/`Table`/`SaveConfig`).
- **Telegram Bot Two-Way Ops (`app/tg_bot.py`, `app/supervisor.py`, `app/notifier.py`)**: Added opt-in DM-only long-polling ops bot (`/status`, `/doctor`, `/usage`, `/sync`, `/help`) inside `supervisor` with optional independent `bot_ops_token`, strict numeric allowlist, private-chat/non-bot/non-forward guards, startup backlog drain + `0600` offset persistence before dispatch, `409 Conflict` exponential backoff without `deleteWebhook`, single-flight cooldowns/rate limiting, `telegram_sync` audit logging (`actor=tg:<id>`), and zero-secret plain-text replies (no `parse_mode`, 3800-char cap).
- **Interactive Live SVG Topology (`app/routes/settings.py`, `app/web/js/dashboard.mjs`)**: Exposed `detour_exit` on `/api/status` upstreams and upgraded `.topology-svg` to a layered real-time SVG built purely via `document.createElementNS` (zero `innerHTML`, zero `<foreignObject>`, zero new timers, capped aggregation for large fleets).
- **CI Browser & JS Unit Gates (`tests/ui_smoke.py`, `tests/test_v22.py`, `.github/workflows/ci.yml`)**: Added `node --test tests/wg_import.test.mjs`, pinned CI-only Playwright headless Chromium UI smoke testing against isolated `relay-box:ci` containers (zero outbound network, no `networkidle`), and hardened-mode `tg_bot_offset.json` (`0600`) + `/js/wg_import.mjs` (`200`) E2E checks.

### Fixed
- **Double `JSON.stringify` & Keep-Alive Desync (`app/web/js/regions.mjs`, `app/web/js/dashboard.mjs`, `app/routes/telemetry.py`)**: Fixed `POST /api/probe/sni` and `POST /api/failover/check` passing pre-stringified bodies to `api()` and added `_drain_optional_body()` to `_handle_failover_check`.
- **WireGuard PSK Diff Redaction, Audit Event & Settings Gzip (`app/config_history.py`, `app/routes/auth.py`, `app/routes/settings.py`)**: Masked `pre_shared_key` alongside `preshared_key` in config diffs, recorded `"password_change"` audit events (plus `settings_save`, `notifications_save`), and disabled gzip on `GET /api/settings`.
- **Telegram Token Validation & Pinned-IP Notifier (`app/settings.py`, `app/notifier.py`, `app/backup_sync.py`)**: Enforced strict `TELEGRAM_BOT_TOKEN_RE` across notifier, backup sync, and bot ops; stripped raw tokens from all error strings; routed `notifier._post_json` through `pinned_http_request`.
- **Rollback TUN Gate, Fetcher Hardening & Server-Side WireGuard Validation (`app/routes/settings.py`, `app/fetcher.py`, `app/settings.py`)**: Unified `check_tun_activation_allowed()` across save, restore, and history rollback; blocked dynamic `clash_api_port`, dotfiles (`.notifications.json.tmp`), and `tg_bot_offset.json` in `fetcher.py`; normalized bare WireGuard `local_address` IPs to explicit CIDRs, stripped IPv6 brackets, and blocked DNS-resolved loopback/metadata/reserved exit hosts without echoing private keys.
- **SSE Log Stream Lifecycle (`app/web/app.js`, `app/web/js/core.mjs`, `app/routes/settings.py`)**: Called `stopLogSse()` on tab switch and logout, and added session-revocation checks in the server SSE loop.

## [v2.1.0] - 2026-12-28

### Added
- **Hardened Non-Root / Read-Only Deployment (`Dockerfile`, `docker-compose.hardened.yml`, `app/supervisor.py`)**: Prepared `relay` (`10001:10001`, `HOME=/tmp`, `a+rX` on `/opt/relay-box` and `/opt/acme.sh`) while preserving default root runtime for zero-breaking upgrades; added opt-in `docker-compose.hardened.yml` (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `tmpfs /tmp`) and actionable `/data` writability diagnostics.
- **Persistent Session Revocation (`app/admin_auth.py`, `app/admin_server.py`, `app/routes/auth.py`)**: Persisted revoked session digests to `data/revoked_sessions.json` (`0600`, max `128 KiB` / `1024` entries, real expiry clamping, expired pruning, unlink when empty, non-blocking persist lock, fail-safe on corrupt/oversized/symlink files); rotates `session_secret` on overflow instead of evicting valid revocations and clears the file on password change.
- **Per-Subscription Routing & Daily Traffic Filtering (`app/builder.py`, `app/routes/subscriptions.py`, `app/routes/backup.py`, `app/routes/telemetry.py`, `app/web/js/export.mjs`, `app/web/js/dashboard.mjs`)**: Added `route_rule_ids` (`null` inherit all / `[]` none / subset) using an inverted loop (`<= 50` public smart rules, `block` covering all inbound users to prevent bypass), inactive rule indicators, backup preservation, and validated `sub_id` filtering with lightweight `subscriptions` list on `GET /api/telemetry/daily`.
- **Node Inspector Cache, Failover Remark History & Candidate Delay (`app/routes/settings.py`, `app/health_guard.py`, `app/routes/telemetry.py`, `app/web/js/regions.mjs`)**: Fixed Node Inspector to read `cache/<tag>.json` instead of `.txt`, persisted `candidate_remarks`, `from_remark`, and `to_remark` in `failover_state.json`, exposed failover history in `#region-nodes-dialog`, and added allowlisted `candidate` probing to `POST /api/proxies/delay`.
- **Async Federation Sync (`app/federation.py`, `app/routes/federation.py`, `app/web/js/federation.mjs`)**: Added single-flight `start_federation_sync_async()` guarded by `O_NOFOLLOW` + `fcntl.LOCK_NB` `.fed_sync.lock` (`0600`) with anti-resurrection config recheck before cache writes/pruning; `POST /api/federation/sync` returns `202` with UI polling, `#fed-peer-clear-token` (`clear_metrics_token`), and `truncated` warning badge.
- **Remote Encrypted Backup Browse & Restore (`app/backup_sync.py`, `app/routes/backup.py`, `app/web/js/tls.mjs`)**: Added `GET /api/backup/sync/remote` and `POST /api/backup/sync/restore` for WebDAV (`PROPFIND`) and S3 (`ListObjectsV2` with SigV4 GET canonicalization) using IP-pinned `http.client` (no redirects, `<= 512 KiB` XML, `<= 10 MiB` download), zero-dependency UTF-8 Expat XML parsing forbidding DTD/entities/non-UTF-8 BOMs/depth `> 32`/elements `> 10_000`, strict basename validation, mandatory explicit passphrase entry, `dry_run` preview, and shared restore gates (`supported: false` on Telegram).

### Security
- **Scoped Public `direct` DNS & Private-IP Guard (`app/builder.py`, `app/settings.py`)**: Automatically emits `action: "resolve"` plus private/link-local/CGNAT rejection before public `outbound: "direct"` smart rules without impacting proxy traffic or GeoDNS, plus optional global `public_resolve_private_block` toggle (default `false`).
- **IPv6 `/64` Prefix Normalization (`app/clash_client.py`)**: Aggregates IPv6 client addresses by `/64` prefix and unwraps IPv4-mapped IPv6 addresses to avoid RFC 8981 privacy-address false positives in `sub_ip_limit`.
- **Expanded Blacklist & Unified Audit Actors (`app/fetcher.py`, `app/routes/settings.py`, `app/routes/backup.py`)**: Blocked `federation/`, `revoked_sessions.json`, `sub_surge.conf`, and `sub_loon.conf` from `file://` fetching, unified `_audit_actor()` across settings and backup routes, and added `record_audit_event()` on backup/remote restores.

### Changed
- **Expanded Static Type Checking (`app/routes/_base.py`, `pyproject.toml`, `.github/workflows/ci.yml`)**: Added `TYPE_CHECKING`-only `_RouteMixinBase`, cleaned `# type: ignore[attr-defined]` in `app/routes/federation.py`, expanded `mypy` coverage across core modules and all 7 route mixins, and added `docker-compose.hardened.yml` validation to CI.

## [v2.0.0] - 2026-12-28

### Added
- **Unified Multi-Format Subscription Exporter (`app/sub_exporter.py`)**: Extracted normalized 6-format generation (`v2rayn`, `shadowrocket`, `clash`, `singbox`, `surge`, `loon`) with deterministic tag deduplication, reserved-name avoidance (`auto`/`direct`/`block`/`proxy`/`reject`), and strict Surge/Loon INI delimiter/control-character sanitization.
- **Encrypted Backup UI Restore & Legacy Compatibility (`app/backup_sync.py`, `app/routes/backup.py`)**: Added unified `build_backup_snapshot()` (`schema_version: 1` + `tls_prefs`), legacy scheduled backup (`version: 1` / `tls_state`) restoration that strips runtime `last_job` state, local `.enc.json` upload/decrypt/preview (`dry_run: true`) in **TLS & Logs**, in-process OpenSSL `libcrypto` EVP AES-256-CBC decryption (avoiding argv key exposure), HMAC-before-decrypt validation, and strict `10 MiB` / PBKDF2 `iter` bounds checks.
- **Trusted Reverse-Proxy SSO Authentication (`app/admin_auth.py`, `app/admin_server.py`, `app/routes/auth.py`)**: Added fail-closed pure-env SSO (`ADMIN_TRUSTED_PROXIES`, `ADMIN_SSO_USER_HEADER`, `ADMIN_SSO_ALLOWED_USERS`, `ADMIN_SSO_TRUST_PROTO`, `ADMIN_SSO_DISABLE_PASSWORD_LOGIN`) with IPv4-mapped IPv6 normalization, `/0` rejection, header-smuggling guards (`403`), unified `_is_effective_https()` handling for `Origin`/`Secure`/HSTS, real-IP `X-Forwarded-For` extraction, instant per-request SSO revocation, logout loop prevention (`relay_sso_logged_out`), and `POST /api/sso/login`.
- **Lightweight Multi-Node Federation Hub (`app/federation.py`, `app/routes/federation.py`, `app/web/js/federation.mjs`)**: Added read-only multi-peer aggregation with isolated `data/federation/` bundles, opt-in Bearer-authenticated & rate-limited `GET /fed-status` on `sub_server` (plus compatibility with `v1.2.0` Prometheus `/metrics`), pinned-IP SSRF-safe HTTP fetching with zero redirects, self-loop blocking (`X-Relay-Box-Federation: 1`), node sanitization/quotas, immediate cache purge on `401`/`403`/`404`, 24h cache fallback on timeout/`5xx`, Dashboard fleet panel, and Export federation controls.
- **Opt-In Linux Transparent Gateway / TUN Mode (`docker-compose.tun.yml`)**: Added isolated Linux-only Compose deployment (`network_mode: host`, `cap_drop: [ALL]`, `cap_add: [NET_ADMIN]`, `/dev/net/tun`, pinned `ADMIN_HOST`, no `ports:`/`sysctls:`), 3-gate `check_tun_environment()`, fail-closed validation (`dns_mode=custom`, reserved `tun` tag, safe iface/CIDR rules, `ADMIN_HOST=0.0.0.0` guard), `in-tun`-scoped `hijack-dns`, `route_rules` inheritance when `tun_outbound="auto"`, 10s graceful `sing-box` shutdown, `doctor` Step 7, and collapsible UI panel (`#tun-disclosure`).

### Security
- Expanded `SENSITIVE_DATA_FILES`/`DIRS` in `app/fetcher.py` (`federation.json`, `backup_sync.json`, `totp.json`, `metrics_token.json`, `failover_state.json`, `history/`), enforced `allowed_file_root` in `GET /api/regions/<tag>/nodes`, redacted `/portal/<token>` in `redact_sensitive_text()`, and isolated `/portal/` subscription links from spoofed `Host` headers.
- Added bounded per-IP Bearer failure rate limiting (`429`) to `/fed-status` and `/metrics`, plus incremental `mypy` static type checks in `pyproject.toml` and `.github/workflows/ci.yml`.

## [v1.2.0] - 2026-12-28

### Added
- **Custom Split DNS (`DoH` / `DoT` / `UDP`)**: Added `dns_mode` (`local`/`custom`), `dns_remote`, `dns_direct` (automatic `.cn` and common Chinese domain split routing), and `dns_strategy` (`prefer_ipv4`/`prefer_ipv6`/`ipv4_only`/`ipv6_only`) with SSRF validation in `settings.py`, typed `sing-box v1.14.9` DNS config generation in `builder.py`, and Web Admin Global & Auth controls.
- **Public AnyTLS & TUIC v5 Inbounds**: Added opt-in TLS-backed `anytls` (TCP `20823`) and `tuic` v5 (UDP `20824`, configurable `bbr`/`cubic`/`new_reno` congestion control) public inbounds with port-conflict validation, strong per-subscription credential isolation, and full client exports across URI/v2rayN, Clash YAML, `sing-box` JSON, Surge 5+ (`tuic-v5`), and Loon (`TUIC`).
- **Upstream Node Inspector & Pin / Block Overrides**: Added per-region `pinned_nodes` and `blocked_nodes`, `GET/PUT /api/regions/<tag>/nodes` (with `?refresh=1`, atomic rollback, history snapshots, and audit logging), and a native Web Admin Node Inspector modal for filtering and toggling pin/block overrides.
- **Subscription Online IP Audit & Soft Limit**: Added `source_ip` tracking and search in live connections, `max_online_ips` (`0–100`) per custom subscription, `sub_ip_limit` Webhook alerts, online IP badges in Web Admin, Prometheus gauge `relay_box_subscription_online_ips`, and a matching Grafana dashboard panel (`deploy/monitoring/grafana-dashboard.json`).

## [v1.1.0] - 2026-12-28

### Added
- **Config History, Redacted Diff & One-Click Rollback (`app/config_history.py`)**: Added `schema_version` (`1`) validation in `settings.json`, automatic deduplicated snapshots (0700/0600, max 20 entries) on settings saves, rollbacks, and backup restores, redacted unified diff preview (`GET /api/settings/history/<id>/diff`), one-click rollback (`POST /api/settings/history/<id>/rollback`) with audit logging, and a collapsible Web Admin diff viewer.
- **Shadowrocket, Surge & Loon Export Formats + Deep-Link Import**: Added native `sub_surge.conf` (Hysteria2) and `sub_loon.conf` (VLESS-Reality, Hysteria2, VLESS+WS) generators, `?format=shadowrocket|surge|loon` + UA auto-detection in `sub_server`, `deep_links` (`clash://`, `sing-box://`, `shadowrocket://`, `surge://`, `loon://`) in `/api/export`, Web Admin quick-import buttons, and zero-JS quick-import buttons in Guest Portal.
- **Grafana & Prometheus Monitoring Pack (`deploy/monitoring/`)**: Added ready-to-import `grafana-dashboard.json` (schemaVersion 39), `prometheus-alerts.yml` (6 alert rules), and scrape setup guide.

### Changed
- **Zero-Regression Modularization**: Split `app/admin_server.py` (3,678 → ~960 lines) into 6 domain route mixins under `app/routes/` (`auth`, `settings`, `subscriptions`, `tls`, `telemetry`, `backup`), and split `app/web/app.js` (4,013 → ~360 lines) into zero-build native browser ES Modules under `app/web/js/*.mjs`. Bumped CI Node.js check to Node 22 covering all `.mjs` modules.

## [v1.0.0] - 2026-12-25

### Added
- **CI Live-Container E2E Smoke Test (`tests/e2e_smoke.py`)**: Automated isolated container verification covering Setup Mode, DNS-rebinding `Host` (`421`) & `Origin` (`403`) guards, Active Mode healthcheck, `/metrics`, `/sub` gzip/ETag, `/portal`, and HTTP/1.1 keep-alive logout behavior.
- **Supply-Chain Security**: Enabled Buildx `sbom: true` and `provenance: mode=max` plus advisory Trivy (`HIGH`/`CRITICAL`) vulnerability scanning in `docker-publish.yml`, and added i18n parity + full repo mounts to `ci.yml`.
- **One-Line Installer & Panel/NAS Templates**: Added `scripts/install.sh` (`--mode docker|baremetal`, safe `0600` `.env` initialization) and ready-to-use templates in `deploy/` for **1Panel**, **CasaOS**, **Synology Container Manager**, and **Unraid**.

### Fixed
- **Python Lint & CI Enforcement**: Added repository-wide Ruff configuration (`pyproject.toml`), resolved all Python lint warnings across `app/`, `scripts/`, and `tests/`, enforced `ruff check` (`ruff==0.17.8`) in `ci.yml`, and fixed missing repo mounts in the CI container unit-test step.

## [v0.10.0] - 2026-12-25

### Added
- **Daily Traffic Trends & Active Connection Audit**: Added `sub_daily_usage` (90-day retention) in `metrics.db`, `GET /api/telemetry/daily`, `GET /api/connections`, and `DELETE /api/connections/<id>` with search and one-click disconnect in the Web Admin console.
- **Prometheus `/metrics` Endpoint (`app/prometheus_metrics.py`)**: Opt-in, Bearer-token-authenticated Prometheus 0.0.4 exporter covering uptime, active connections, rates, failover health, subscription quota usage, and TLS cert expiry (`GET /api/metrics/config`, `POST /api/metrics/rotate`).
- **Guest Subscription Portal (`app/portal.py`)**: Opt-in, zero-JS read-only `/portal/<token>` status page on `sub_server` with strict CSP, non-executable SVG QR, usage bar, expiry date, and client feed URLs.
- **TOTP 2FA & Audit Log (`app/totp.py`, `app/audit_log.py`)**: Pure-stdlib RFC 6238 two-factor authentication with replay protection, 8 PBKDF2-hashed recovery codes, two-step login flow, `relay-cli reset-2fa` emergency recovery, and a redacted 500-event SQLite audit log (`GET /api/audit`).
- **Scheduled Encrypted Off-site Backup (`app/backup_sync.py`)**: Authenticated Encrypt-then-MAC (`AES-256-CBC` + `HMAC-SHA256`) backup push to **WebDAV**, **S3-compatible** (pure-stdlib SigV4), or **Telegram** with SSRF guards and `backup_failed` alerts.
- **Live SSE Log Streaming**: Added bounded (max 4 concurrent streams) `GET /api/logs/stream` Server-Sent Events endpoint with automatic fallback to polling.

## [v0.9.0] - 2026-12-25

### Added
- **Auto-Failover Health Guard (`app/health_guard.py`)**: Background health checks via loopback `clash_api` for multi-candidate (`top_n > 1`) regions; switches to the fastest healthy candidate after consecutive failures, stays stable without auto-failback, persists `failover_state.json`, emits `node_failover` alerts, and adds `POST /api/failover/check` + Telemetry status panel.
- **Native `.srs` Rule-Sets (`app/rulesets.py`)**: Built-in SagerNet binary rule-set presets (`OpenAI`, `Anthropic`, `Gemini`, `Netflix`, `Disney+`, `YouTube`, `Ads`, `CN`), SSRF-validated custom HTTPS `.srs`/`.json` rule-sets, and `"block"` (`action: reject`) routing rule target.
- **Extended `exit_nodes` chaining**: Added **`wireguard`** (`sing-box v1.14.9` `endpoints` with `detour` chaining and full private/PSK redaction) and single-node **`uri`** static exits alongside `socks` / `http`.
- **CDN-friendly VLESS + WS inbound**: Optional public WebSocket inbound supporting both standalone TLS (`0.0.0.0:20822`) and reverse-proxy plain WS (`127.0.0.1`) modes, with isolated multi-subscription exports across `v2rayN`, Clash, and `sing-box`.
- **Reality SNI Self-Check**: SSRF-safe `POST /api/probe/sni` probe validating TLS 1.3, HTTP/2 ALPN, latency, and redirect status directly from the Web Admin console.

## [v0.8.1] - 2026-12-25

### Highlights
Major performance, security-hardening, and reliability release covering HTTP/1.1 serving, caching, `sing-box` tuning, and keep-alive framing fixes.

### Performance
- Added stdlib `PooledHTTPServer` (`app/http_utils.py`) with bounded lazy daemon workers, `request_queue_size=128`, non-blocking `503` overload guard, and `TCP_NODELAY`.
- Added HTTP/1.1 keep-alive, pre-gzipped payload caches, and variant-aware ETags (`Vary: User-Agent, Accept-Encoding`) across `sub_server` and `admin_server`, raising `sub_server` throughput from **141 → 1,622 req/s** and cutting common admin endpoints from **~45ms → <1ms**.
- Replaced threaded port probes with zero-thread `selectors.DefaultSelector` in `tcp_open_many()`, and added mtime/size/inode-keyed caches for `settings.json`, `logs`, `export`, `upstreams`, and SQLite quota reads.
- Tuned `sing-box v1.14.9` (`sniff.timeout="300ms"`, `reuse_addr=True`, `urltest.idle_timeout="30m"`, `dns.cache_capacity=8192`, persistent `cache_file`) and optimized CLI startup (`relay-cli healthcheck` ~180–200ms).
- Pre-compiled Python bytecode in Docker image (`compileall`), switched SPA scripts to `defer`, and added `content-visibility: auto` / `contain` CSS hints.

### Security
- Added DNS-rebinding `Host` validation (`421 Misdirected Request`), `Sec-Fetch-Site: cross-site` / `Origin` enforcement (`403`) on all mutations including login/logout, and server-side session revocation on `POST /api/logout`.
- Tightened CSP (`base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'`), added `Permissions-Policy` and TLS `HSTS`, added security headers to `sub_server`, and disabled gzip on `/api/backup` and `/api/auth`.
- Hardened TLS context options, overlength password rejection before PBKDF2, outbound/proxy/webhook/Namecheap SSRF guards, SS plugin option sanitization, and GitHub release URL pinning.
- Replaced SVG `innerHTML` QR rendering with non-executable `<img src="data:image/svg+xml,...">`, removed unpinned `unpkg.com` polyfill from GitHub Pages, set `chmod 700` on `cache/` + `umask(0o077)` in `supervisor`, and opened `.acme.lock` with `O_NOFOLLOW` (`0600`).

### Fixed
- Fixed HTTP/1.1 keep-alive frame desynchronization (`501 Unsupported method ('{}GET')`) when endpoints did not consume a request body by draining optional logout bodies and setting `Connection: close` whenever unread bytes remain.
- Silenced benign `ConnectionResetError` / `BrokenPipeError` / `ConnectionAbortedError` / `TimeoutError` tracebacks on abrupt client disconnects in `PooledHTTPServer`.

## [v0.8.0] - 2026-12-25

### Highlights
Added static exit detour chaining, optional public Hysteria2 UDP inbound, and scoped domain routing rules.

### Added
- Static `socks` / `http` exit nodes (`exit_nodes`) with per-region `detour_exit` chaining in Web Admin and `sing-box` config generation.
- Optional public **Hysteria2** UDP inbound (`20821`) gated behind an installed TLS certificate, with isolated per-subscription credentials and share links.
- Custom domain routing rules (`route_rules`) with secret redaction in `/api/config/preview` and selector validation in `/api/proxies/select`.

## [v0.7.0] - 2026-12-25

### Highlights
Introduced live `clash_api` telemetry, online candidate node switching, and SQLite-backed subscription quota governance.

### Added
- Loopback-only `clash_api` client (`127.0.0.1:20891`) powering live throughput charts, connection tracking, and per-region delay probing in Web Admin.
- `top_n` candidate selector groups enabling online node switching without restarting `sing-box`.
- Built-in `sqlite3` WAL store (`data/metrics.db`) for subscription traffic accounting, `Subscription-Userinfo` headers, expiry dates, monthly traffic caps, and automatic disablement.

## [v0.6.0] - 2026-12-24

### Highlights
Expanded DNS-01 TLS automation to 8 providers, added SSRF-safe alerting webhooks, smart UA-adaptive subscriptions, and launched the bilingual GitHub Pages site.

### Added
- Multi-provider DNS-01 registry supporting AliDNS, Cloudflare, Tencent Cloud (TC3), DNSPod, AWS Route53, Huawei Cloud, GoDaddy, and Namecheap.
- SSRF-safe notification engine (Webhook, Telegram, Bark) with event cooldowns and test delivery in Web Admin.
- Smart `User-Agent` format auto-detection in `sub_server` (`v2rayN`, Clash/Mihomo, `sing-box`) with LRU caching and `Profile-Title` / `ETag` headers.
- Public-inbound private-IP blocking and optional CN direct routing templates.
- Bilingual GitHub Pages homepage (`docs/`) defaulting to English, with automated Pages deployment workflow.

### Performance
- Concurrent upstream subscription prefetching with URL deduplication (bounded to 4 workers).

## [v0.5.3] - 2026-12-20

### Fixed
- Hardened authentication concurrency with bounded auth slots and added cross-process `.sync.lock` synchronization.
- Fixed SOCKS streaming behavior, IPv6 URL formatting, and minor runtime edge cases.

## [v0.5.2] - 2026-12-20

### Security
- Added progressive per-IP and global login brute-force lockout protection with persistent lockout state and CLI unlock command.
- Hardened SSRF checks, subscription parsers, redirect handling, log redaction, and container privilege defaults (`cap_drop: ALL`, `no-new-privileges:true`).

## [v0.5.1] - 2026-12-20

### Changed
- Added the **Luminous Prism Relay** brand icon (`favicon.svg`, `favicon.ico`, `apple-touch-icon.png`).
- Refined the Web Admin UI with the Teal-Cyan Aurora theme and balanced console layout.

## [v0.5.0] - 2026-12-20

### Highlights
Major UX and subscription overhaul with isolated multi-subscription exports, opt-in subscription HTTPS, node probing, and backup/restore.

### Added
- Multi-subscription downstream exports with isolated per-subscription VLESS UUIDs and hot-reloadable registry.
- Independent opt-in subscription HTTPS toggle (`sub_https`), decoupled from TLS certificate issuance.
- Node probing, click-to-pick preview modal, admin password change flow, multi-format exports (`v2rayN`, Clash, `sing-box`), backup/restore, and `acme_email` persistence.

### Changed
- Streamlined console layout with unified 3-zone subscription cards, collapsible disclosures, full-width upstreams table, and full-bleed QR modal.

## [v0.4.0] - 2026-12-20

### Added
- Opt-in Web Admin Console HTTPS toggle with automatic HTTP-to-HTTPS redirect when certificates are installed.

### Changed
- Removed redundant `acme` sidecar container, legacy root v2rayN SQLite scripts, duplicate templates, and dead imports/CSS/i18n keys.

## [v0.3.0] - 2026-12-20

### Added
- In-console AliDNS TLS certificate issuance supporting **Let's Encrypt** (default) and **ZeroSSL**, with automatic renewal before expiry.

### Fixed
- Installed `coreutils` in the Docker image for nanosecond `SignatureNonce` required by `dns_ali.sh`.
- Preserved `acme.sh` failure logs with AliDNS API error diagnosis and auto-fallback for placeholder `acme_email` values.

## [v0.2.1] - 2026-12-20

### Changed
- Added compact GitHub badge and repository links beside the language toggle across the console and login screen.

## [v0.2.0] - 2026-12-20

### Added
- Full bilingual (`en` / `zh-CN`) support across the Web Admin UI, API errors, and README documentation.
- GitHub Release version update checker, release workflow, and in-console update dialog.
- Deep Teal console redesign featuring topology SVG, segmented controls, inline QR codes, sticky save bar, ANSI-stripped log viewer, Setup Mode access host prompt, and mobile UX polish.

### Security & Fixed
- Hardened `fetcher`, sanitized `sing-box` JSON fields, validated domains, added admin request timeouts and secret redaction.
- Enforced `[hidden] { display: none !important; }` so the login view hides reliably after authentication.

## [v0.1.0] - 2026-12-20

### Added
- Initial release of **relay-box** (renamed from initial sing-box relay prototype).
- Multi-protocol subscription parsing, per-region LAN mixed HTTP/SOCKS5 ports, and single-port public VLESS + Reality inbound.
- Embedded Python Web Admin UI, Setup Mode recovery, `relay-cli`, and local file denylist / `ADMIN_PORT` collision guards.
- Multi-arch Docker image publishing (`linux/amd64`, `linux/arm64` on GHCR), GitHub Actions CI, and cross-platform bare-metal deployment (`systemd` / `launchd`).

[Unreleased]: https://github.com/Alioth1017/relay-box/compare/v3.3.0...HEAD
[v3.3.0]: https://github.com/Alioth1017/relay-box/compare/v3.2.2...v3.3.0
[v3.2.2]: https://github.com/Alioth1017/relay-box/compare/v3.2.1...v3.2.2
[v3.2.1]: https://github.com/Alioth1017/relay-box/compare/v3.2.0...v3.2.1
[v3.2.0]: https://github.com/Alioth1017/relay-box/compare/v3.1.0...v3.2.0
[v3.1.0]: https://github.com/Alioth1017/relay-box/compare/v3.0.0...v3.1.0
[v3.0.0]: https://github.com/Alioth1017/relay-box/compare/v2.2.0...v3.0.0
[v2.2.0]: https://github.com/Alioth1017/relay-box/compare/v2.1.0...v2.2.0
[v2.1.0]: https://github.com/Alioth1017/relay-box/compare/v2.0.0...v2.1.0
[v2.0.0]: https://github.com/Alioth1017/relay-box/compare/v1.2.0...v2.0.0
[v1.2.0]: https://github.com/Alioth1017/relay-box/compare/v1.1.0...v1.2.0
[v1.1.0]: https://github.com/Alioth1017/relay-box/compare/v1.0.0...v1.1.0
[v1.0.0]: https://github.com/Alioth1017/relay-box/compare/v0.10.0...v1.0.0
[v0.10.0]: https://github.com/Alioth1017/relay-box/compare/v0.9.0...v0.10.0
[v0.9.0]: https://github.com/Alioth1017/relay-box/compare/v0.8.1...v0.9.0
[v0.8.1]: https://github.com/Alioth1017/relay-box/compare/v0.8.0...v0.8.1
[v0.8.0]: https://github.com/Alioth1017/relay-box/compare/v0.7.0...v0.8.0
[v0.7.0]: https://github.com/Alioth1017/relay-box/compare/v0.6.0...v0.7.0
[v0.6.0]: https://github.com/Alioth1017/relay-box/compare/v0.5.3...v0.6.0
[v0.5.3]: https://github.com/Alioth1017/relay-box/compare/v0.5.2...v0.5.3
[v0.5.2]: https://github.com/Alioth1017/relay-box/compare/v0.5.1...v0.5.2
[v0.5.1]: https://github.com/Alioth1017/relay-box/compare/v0.5.0...v0.5.1
[v0.5.0]: https://github.com/Alioth1017/relay-box/compare/v0.4.0...v0.5.0
[v0.4.0]: https://github.com/Alioth1017/relay-box/compare/v0.3.0...v0.4.0
[v0.3.0]: https://github.com/Alioth1017/relay-box/compare/v0.2.1...v0.3.0
[v0.2.1]: https://github.com/Alioth1017/relay-box/compare/v0.2.0...v0.2.1
[v0.2.0]: https://github.com/Alioth1017/relay-box/compare/v0.1.0...v0.2.0
[v0.1.0]: https://github.com/Alioth1017/relay-box/releases/tag/v0.1.0
