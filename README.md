<p align="center">
  <img src="assets/icon.svg" alt="relay-box icon" width="88" height="88" />
</p>

<h1 align="center">relay-box</h1>

<p align="center"><strong>English</strong> | <a href="README.zh-CN.md">简体中文</a> | <a href="https://alioth1017.github.io/relay-box/">Project Homepage</a> | <a href="CHANGELOG.md">Changelog</a></p>

<p align="center">Self-hosted multi-region <code>sing-box</code> relay, 6-format subscription hub, and <strong>Cross-Platform Desktop Client (Tauri v2)</strong>. Server gateway includes multi-protocol public inbounds (VLESS + Reality, Hysteria2 + port hopping, WS, AnyTLS, TUIC), WireGuard / static exit chaining, 8-provider DNS-01 HTTPS, async multi-node federation, Telegram Bot two-way ops, and a standalone Web Admin console. Desktop app brings local <code>sing-box</code>, OS system proxy, privileged 3-OS TUN, 0ms region switching, and SPKI-pinned remote node control to <strong>Windows, macOS, and Linux</strong>.</p>

<p align="center">
  <a href="https://github.com/Alioth1017/relay-box/actions/workflows/ci.yml"><img src="https://github.com/Alioth1017/relay-box/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Alioth1017/relay-box/actions/workflows/desktop-ci.yml"><img src="https://github.com/Alioth1017/relay-box/actions/workflows/desktop-ci.yml/badge.svg" alt="Desktop CI" /></a>
  <a href="https://github.com/Alioth1017/relay-box/actions/workflows/ios-ci.yml"><img src="https://github.com/Alioth1017/relay-box/actions/workflows/ios-ci.yml/badge.svg" alt="iOS CI" /></a>
  <a href="https://github.com/Alioth1017/relay-box/actions/workflows/release.yml"><img src="https://github.com/Alioth1017/relay-box/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/release-v3.0.0-0b847a" alt="Release" />
  <img src="https://img.shields.io/badge/sing--box-v1.14.11-2ea44f" alt="sing-box" />
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20iOS-informational" alt="Platform" />
</p>

---

## Architecture

Turn any networked host (**Linux / macOS Intel `x86_64` / Apple Silicon `arm64` / NAS**) into an unattended multi-region proxy gateway with zero `docker.sock` access or external database dependencies:

```text
[Desktop Client]   ──(Tauri v2 / Sysproxy / TUN)────▶ [relay-box-helper (3-OS TUN)] ──▶ [Local sing-box | 0ms Region / Mode]
                                                  └──▶ [SPKI-pinned Remote Nodes]    ──▶ [OS Keychain | Dynamic Tray | Updater]
[LAN / Linux TUN]  ──(mixed auth / rb-tun0)─────────▶ [relay-box :20810-2081N / tun] ──▶ [Regions (+ WG / socks / http / uri exits)]
[Public clients]   ──(Reality / Hy2+mport / WS /    ▶ [relay-box :20820-:20824]      ──▶ [Per-sub creds + scoped direct DNS guard]
                      AnyTLS / TUIC v5)
[Subs & Peers]     ──(6 formats / portal / fed)─────▶ [sub_server :20880]            ──▶ [v2rayN / Clash / sing-box / Surge / Loon / SR]
[Control Plane]    ──(Admin UI / SSO / 2FA / Bot)───▶ [admin UI :20890 | tg_bot]     ──▶ [127.0.0.1:20891 clash_api / ACME / WebDAV & S3]
```

**Typical use cases**:
- Use the **Tauri v2 Desktop Client** on Windows, macOS, or Linux for one-click system proxy or privileged TUN routing, instant Rule/Global/Direct mode switching, 0ms region changes, and SPKI-pinned remote control of self-hosted `relay-box` gateways.
- Run a unified LAN or Linux transparent gateway (`docker-compose.tun.yml`) offering authenticated per-region HTTP/SOCKS5 ports with scoped domain routing (`route_rules` + `.srs` rule-sets).
- Expose VLESS + Reality (`20820/tcp`) alongside optional Hysteria2 (`20821/udp` with `mport` port hopping), VLESS + WS (`20822/tcp`), AnyTLS (`20823/tcp`), and TUIC v5 (`20824/udp`), with isolated per-subscription credentials, expiry dates, and monthly traffic quotas.
- Chain any region through static `socks`, `http`, single-node `uri`, or **WireGuard** exits (with one-click client-side `.conf` paste import) without hand-editing JSON.
- Aggregate upstream subscriptions and up to 16 peer `relay-box` nodes into token-protected, 6-format HTTPS feeds with fail-safe caching and zero-downtime hot reload.

---

## Key Features

### Cross-Platform Desktop Client (Tauri v2)
- **Local `sing-box` & OS system proxy**: Zero-build desktop UI paired with a Rust/Tauri v2 shell, bundled Python runtime and `sing-box`, and native OS system proxy toggling with automatic cleanup on exit.
- **Privileged 3-OS TUN (`relay-box-helper`)**: Dedicated helper daemon running with minimal OS privileges — macOS `utun` `LaunchDaemon`, Windows Wintun Service, and Linux `systemd` unit (`CAP_NET_ADMIN`) — protected by IPC peer authentication, length-prefixed framing, AST config sanitization, and DNS crash recovery.
- **0ms region switching & routing modes**: Switch regions and `Rule` / `Global` / `Direct` modes instantly through `clash_api` without restarting `sing-box`.
- **Multi-node remote controller**: Manage remote `relay-box` gateways directly from the desktop app using TLS **SPKI certificate pinning** and **OS Keychain** credential storage.
- **Native desktop lifecycle**: Dynamic status tray icons (`idle` / `proxy` / `tun`), single-instance lock, launch-at-login (`autostart`), bilingual UI (`en` / `zh-CN`), and **Ed25519 signed auto-updater** (enabled on signed releases carrying `RELAY_UPDATER_PUBKEY`).

### Native iOS / iPadOS Client (`ios/`)
- **SwiftUI + `Libbox.xcframework` (`sing-box v1.14.11`)**: Thin `NEPacketTunnelProvider` with `oomKiller`, `command.sock` live telemetry/0ms switching, Control Center widget, Home/Lock Screen widgets, Dynamic Island Live Activity, and App Intents (`GPL-3.0-or-later` scoped under [`ios/LICENSE`](ios/LICENSE); server and `desktop/` remain MIT).
- **Full `relay-box` Protocol Parity**: Includes **AnyTLS**, **Hysteria2 `mport` port hopping** (`server_ports` + `hop_interval`), `sub_custom_rules` & HTTPS `.srs` import, `relaybox://` deep links (`import` / `add` / `pair`), and cross-language contract tests validated against real `LibboxCheckConfig`.
- **Lightweight Remote Gateway Companion**: Pairs self-hosted `relay-box` servers over HTTPS with constant-time ASN.1 DER **SPKI SHA-256** pinning (byte-identical to `desktop/`), ephemeral in-memory sessions, Keychain credential isolation, 2FA TOTP, status/cert/quota monitoring, `Sync`/`Doctor`, one-click subscription pull, and `SFSafariViewController` console access. See [`ios/README.md`](ios/README.md) for TestFlight build & signing instructions.

### Multi-Protocol Relay, Chaining & Smart Routing
- **Single-container, zero external DB**: Bundles `sing-box v1.14.11`, `acme.sh v3.1.0`, `PyYAML`, `segno`, and a lightweight Python `supervisor` (`sqlite3` WAL for telemetry, quotas, and audit history).
- **5 public inbounds + Linux TUN**: VLESS + Reality + Vision (`20820/tcp`), optional **Hysteria2** (`20821/udp`) with **single-range port hopping (`mport`)** and copy-only IPv4+IPv6 `iptables`/`ip6tables`/`nftables` templates, **VLESS + WS** (`20822/tcp` TLS or reverse-proxy), **AnyTLS** (`20823/tcp`), **TUIC v5** (`20824/udp`), and opt-in Linux `rb-tun0` transparent gateway.
- **Static exit chaining & WireGuard `.conf` import**: Configure `socks`, `http`, `uri`, or **`wireguard`** endpoints (`exit_nodes`, SSRF-checked with DNS resolution guards and CIDR normalization) and bind any region via `detour_exit`. Paste standard WireGuard `.conf` profiles directly in the browser (`app/web/js/wg_import.mjs`, zero backend upload, strips dangerous `PreUp`/`PostUp`/`PreDown`/`PostDown` hooks).
- **Scoped server & client routing**:
  - Server-side `route_rules` support 9 built-in SagerNet binary `.srs` presets (`OpenAI`, `Anthropic`, `Gemini`, `Netflix`, `Disney+`, `YouTube`, `Ads`, `CN`), custom HTTPS `.srs`/`.json` rule-sets, and `"block"` (`action: reject`).
  - Per-subscription `route_rule_ids` (`inherit` / `none` / subset) use an inverted loop (`<= 50` public smart rules); `block` rules automatically cover all inbound users to prevent region-switch bypass.
  - Public `direct` rules automatically prepend `action: "resolve"` plus private, link-local, CGNAT, and NAT64 rejection (plus optional global `public_resolve_private_block`).
  - Structured **`sub_custom_rules`** (up to 100 entries across `domain`, `domain_suffix`, `domain_keyword`, `ip_cidr` × `proxy`/`direct`/`reject`) compile safely into Clash, `sing-box` 1.14, Surge, and Loon while rejecting `domain_regex`, `/0` CIDRs, and INI/YAML injections.
- **Concurrent fetch, `top_n` switching & auto-failover**: Prefetches distinct upstream URLs concurrently with `data/cache/<tag>.json` fallback; `top_n` (`1–5`) creates `selector` groups for online switching and non-flapping auto-failover with persisted `from_remark`/`to_remark` history.

### 6-Format Subscription Hub, Quotas & Async Federation
- **6 downstream formats**: Auto-detects `User-Agent` (or `?format=`) for **v2rayN** Base64, **Clash / Mihomo** YAML, **`sing-box` 1.14** JSON, **Surge 5+**, **Loon**, and **Shadowrocket**, emitting `Profile-Title`, `Content-Disposition`, `ETag`, `Subscription-Userinfo`, and inline SVG QR codes.
- **Hy2 port hopping format parity**: Automatically formats `mport` as `?mport=start-end` (URI), quoted `ports` + integer `hop-interval` (Clash), `port-hopping` (Surge 5+), and colon `server_ports: ["start:end"]` + `"Ns"` (`sing-box` 1.14, verified via `sing-box check`), while keeping Loon on the primary port for safety.
- **Strong isolation, quotas & IPv6 `/64` audit**: Custom subscriptions get independent VLESS UUIDs / passwords, optional `expires_at` dates, monthly `traffic_limit_gb` caps, and `max_online_ips` monitoring normalized by IPv6 `/64` prefix to prevent RFC 8981 privacy-address false positives.
- **Guest Portal**: Opt-in zero-JS read-only `/portal/<token>` page for sharing subscription health, expiry, and usage safely.
- **Async multi-node federation**: Aggregate up to 16 peer `relay-box` nodes into isolated `data/federation/` bundles with pinned-IP SSRF guards, zero redirects, self-loop protection (`X-Relay-Box-Federation: 1`), single-flight async sync (`POST /api/federation/sync` returning `202`), anti-resurrection config rechecks, `clear_metrics_token`, `truncated` badges, and opt-in Bearer-authenticated `GET /fed-status`.

### Observability, Automation & Two-Way Ops
- **Live SVG topology & Node Inspector**: Dashboard renders a pure-DOM (`document.createElementNS`, zero `innerHTML`) layered SVG topology showing enabled inbounds, live hub throughput, region delay/failover/`detour_exit` links, and peer badges; Node Inspector supports Pin/Block overrides, cached `cache/<tag>.json` reads, active-candidate delay probing, and failover history.
- **Telemetry, logs & Prometheus**: 30-sample sparkline, 90-day daily traffic trend filterable by `sub_id`, live connection audit with one-click disconnect, **7-step Doctor** diagnostics, SSE redacted log stream (auto-closed on tab switch/logout/revocation), redacted 500-event SQLite audit log, and opt-in Bearer-authenticated `/metrics`.
- **8-provider DNS-01 HTTPS**: Built-in `acme.sh` supports **AliDNS**, **Cloudflare**, **Tencent Cloud (TC3)**, **DNSPod**, **AWS Route53**, **Huawei Cloud**, **GoDaddy**, and **Namecheap** (Let's Encrypt / ZeroSSL, optional wildcard, 30-day auto-renewal, manual PEM upload, independent HTTPS toggles for `sub_server` and Web Admin).
- **SSRF-safe alerts & Telegram Bot two-way ops**: 6 alert channels (**Telegram**, **Bark**, **Feishu**, **WeCom**, **DingTalk**, custom **Webhook**) with cooldown deduplication and pinned-IP HTTPS dispatch. Opt-in **Telegram Bot** runs inside `supervisor` (`/status`, `/doctor`, `/usage`, `/sync`, `/help`) with DM-only numeric allowlist, optional dedicated `bot_ops_token` (prevents `409 Conflict` across fleets), `0600` offset persistence (`data/cache/tg_bot_offset.json`), startup backlog drain, cooldown/rate limits, `telegram_sync` audit logging, and zero-secret plain-text replies.
- **Encrypted off-site backups & remote restore**: Scheduled Encrypt-then-MAC (`AES-256-CBC` via in-process `libcrypto.so.3` EVP + `HMAC-SHA256`) backups to WebDAV, S3-compatible (SigV4), or Telegram; supports local `.enc.json` preview (`dry_run`) plus **WebDAV / S3 remote browse, pull & explicit-passphrase restore** (`10 MiB` cap, zero redirects, safe UTF-8 Expat XML parser, shared TUN/schema/audit gates).

### Defense-in-Depth Security & Flexible Deployment
- **Admin security defaults**: Dedicated admin port bound to `127.0.0.1:20890` by default; `HttpOnly; SameSite=Strict` cookies, CSRF protection, progressive brute-force lockout, **TOTP 2FA** (RFC 6238 + recovery codes + `relay-cli reset-2fa`), fail-closed **reverse-proxy SSO** (`ADMIN_TRUSTED_PROXIES`, `ADMIN_SSO_*`), `0600` persisted session revocations (`data/revoked_sessions.json`, max `128 KiB` / `1024` entries with `session_secret` rotation on overflow), and `compress=False` on `GET /api/settings`.
- **SSRF & secret hygiene**: Dynamic `clash_api_port` blocking, dotfile rejection in `fetcher.py`, strict `TELEGRAM_BOT_TOKEN_RE` validation with explicit token stripping, redacted config history diffs (incl. `pre_shared_key`), and public inbound anti-pivoting rules rejecting private, link-local, CGNAT, and NAT64 IPs.
- **Deployment options**: Standard Docker Compose, **hardened non-root read-only** (`docker-compose.hardened.yml`, `10001:10001`, `read_only: true`, `cap_drop: [ALL]`), **Linux TUN** (`docker-compose.tun.yml`), one-line installer (`scripts/install.sh`), NAS templates ([`deploy/`](deploy/README.md): 1Panel, CasaOS, Synology, Unraid), and cross-platform bare-metal (`scripts/baremetal.sh`).

### Supported Formats & Protocols

| Category | Supported |
| :--- | :--- |
| **Upstream subscription formats** | Base64 share links (standard / URL-safe, padding-tolerant), plain URI lists, native `sing-box` JSON, Clash / Mihomo YAML, local `file://` files |
| **Downstream export formats** | `v2rayN` Base64, Clash / Mihomo YAML, `sing-box` 1.14 JSON, Surge 5+, Loon, Shadowrocket (auto-selected by `User-Agent` or `?format=`) |
| **Outbound & exit protocols** | `anytls`, `vless` (Reality / TLS + `tcp`/`ws`/`grpc`/`http`/`httpupgrade`), `hysteria2` (`hy2` + `mport`), `tuic`, `trojan`, `vmess`, `shadowsocks` (`ss`), plus `socks` / `http` / `wireguard` / `uri` detour exits |
| **Public inbounds** | VLESS + Reality (`TCP 20820`), opt. Hysteria2 (`UDP 20821` + `mport`), opt. VLESS+WS (`TCP 20822`), opt. AnyTLS (`TCP 20823`), opt. TUIC v5 (`UDP 20824`), opt. Linux TUN (`rb-tun0`) |
| **LAN inbound** | `mixed` (HTTP + SOCKS5 on the same port with authentication, configurable via `lan_listen`) |

### Web Admin Console (5 Views)

| View | Capabilities |
| :--- | :--- |
| **Dashboard** | Live layered SVG topology, throughput sparkline, 90-day daily traffic (`sub_id` filter), connection audit, failover status, fleet summary, **7-step Doctor** check |
| **Regions & Subs** | Per-region subscription URLs, regex filters, `top_n` (`1–5`), `detour_exit`, live parse preview, Node Inspector (Pin/Block, delay probe, failover history), atomic rollback |
| **Global & Auth** | Domain, Reality SNI (+ self-check), sync interval, `sub_custom_rules`, public protocol toggles (incl. Hy2 `mport` + firewall templates), **WireGuard `.conf` import**, **route_rules**, **TUN**, **TOTP 2FA**, **Bot Ops**, **Backup Sync**, **Config History** |
| **Export** | 6-format switcher, isolated custom subscriptions (`route_rule_ids`, expiry, quotas, max online IPs), `/portal/<token>`, **async federation** manager, SVG QR codes, collapsed rotation controls |
| **TLS & Logs** | 8 DNS-01 providers, Let's Encrypt / ZeroSSL + wildcard, auto-renewal & independent HTTPS toggles, manual PEM upload, SSE live redacted logs & keyword filter |

---

## Option 1: Desktop Client (Windows / macOS / Linux)

Download the prebuilt installer for your platform from [GitHub Releases](https://github.com/Alioth1017/relay-box/releases) along with `SHA256SUMS.txt`.

### 1. Download & Verify Checksums (`SHA256SUMS.txt`)

```bash
# macOS
shasum -a 256 -c SHA256SUMS.txt --ignore-missing

# Linux
sha256sum -c SHA256SUMS.txt --ignore-missing
```

```powershell
# Windows (PowerShell)
Get-FileHash .\relay-box_*.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

### 2. Unsigned First-Run Guidance

If your downloaded build is not yet code-signed by a platform certificate authority:
- **macOS (`.dmg`)**: Drag `relay-box.app` to `/Applications`, then clear the Gatekeeper quarantine attribute before first launch:
  ```bash
  xattr -cr /Applications/relay-box.app
  ```
- **Windows (`.exe`)**: If Microsoft Defender SmartScreen displays a prompt, click **More info** -> **Run anyway**.
- **Linux (`.deb` / `.AppImage`)**: Install `.deb` with `sudo apt install ./relay-box_*.deb`, or make the AppImage executable:
  ```bash
  chmod +x ./relay-box_*.AppImage
  ./relay-box_*.AppImage
  ```

### 3. Optional: Privileged TUN Helper Installation

System proxy mode works without elevated permissions. To enable full-device **TUN mode**, install `relay-box-helper` from the desktop app (or follow the platform elevation prompt):
- **macOS**: Installs the `io.github.alioth1017.relay-box-helper` `LaunchDaemon` via `osascript` administrator prompt.
- **Linux**: Installs the `systemd` service/socket (`CAP_NET_ADMIN`) via `pkexec`.
- **Windows**: Install/register the Wintun helper service from an elevated **Administrator** shell.

> In-app auto-install updates require a signed release build configured with `RELAY_UPDATER_PUBKEY`; unsigned builds check for new versions and link directly to GitHub Releases.

---

## Option 2: Docker Compose (Server Gateway, Recommended)

### 1. Standard Start (GHCR or Local Build)

```bash
cp .env.example .env
# Optional: set ADMIN_PASSWORD in .env, or leave empty to auto-generate ./data/admin_password.txt (0600)
# Set LAN_BIND_IP / ADMIN_BIND_IP to your LAN IP only when needed from other LAN devices

# Choice A: Pull multi-arch prebuilt image from GHCR (linux/amd64, linux/arm64)
docker compose -f docker-compose.ghcr.yml up -d

# Choice B: Build locally
docker compose up -d --build

# Retrieve the auto-generated initial password (if ADMIN_PASSWORD is unset):
cat data/admin_password.txt
```

Open **`http://127.0.0.1:20890`**, sign in, add at least one region subscription under **Regions & Subs**, and click **Save & Apply**.

### 2. Optional: Hardened Non-Root / Read-Only Container

[docker-compose.hardened.yml](docker-compose.hardened.yml) runs `relay-box` as UID/GID `10001:10001` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and `tmpfs /tmp`. The default `Dockerfile` remains root so existing `0:0` `./data` deployments upgrade seamlessly.

```bash
chown -R 10001:10001 ./data
docker compose -f docker-compose.hardened.yml up -d
```

### 3. Optional: Linux Transparent Gateway / TUN Mode

[docker-compose.tun.yml](docker-compose.tun.yml) is **Linux-only** (`network_mode: host`, `cap_drop: [ALL]`, `cap_add: [NET_ADMIN]`, `/dev/net/tun`, pinned `ADMIN_HOST=${ADMIN_BIND_IP:-127.0.0.1}`, no `ports:`/`sysctls:`).

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -I DOCKER-USER -i rb-tun0 -j ACCEPT && sudo iptables -I DOCKER-USER -o rb-tun0 -j ACCEPT
docker compose -f docker-compose.tun.yml up -d
```

Switch `dns_mode` to `custom` before enabling TUN in **Global & Auth**. Leave `tun_auto_route` disabled on public VPS hosts to prevent SSH lockouts.

### 4. Auto-Issue & Renew HTTPS Certificates (8 DNS-01 Providers)

1. Set your real public `domain` in **Global & Auth**.
2. In **TLS & Logs**, choose your DNS provider (`AliDNS`, `Cloudflare`, `Tencent Cloud`, `DNSPod`, `AWS Route53`, `Huawei Cloud`, `GoDaddy`, or `Namecheap`) and save credentials.
3. Select **Let's Encrypt** (default) or **ZeroSSL**, optionally enable wildcard SAN (`*.example.com`), and click **Issue Certificate**.
4. Auto-renewal checks every 12 hours and renews within 30 days of expiry; enable HTTPS independently for subscriptions and Web Admin.

```bash
./scripts/docker-issue-cert.sh --wildcard --ca zerossl --force
```

### 5. Common Container Commands

| Command | Description |
| :--- | :--- |
| `docker compose exec relay relay-cli sync` | Fetch subscriptions, validate config, and reload `sing-box` if changed |
| `docker compose exec relay relay-cli status` | Show process states, admin URL, ports, upstreams, TLS cert, and subscription URLs |
| `docker compose exec relay relay-cli doctor` | Run the **7-step** health check (config, ports, TLS, auth, unauth 404, egress IP, TUN) |
| `docker compose exec relay relay-cli reset-2fa` | Emergency CLI reset for TOTP two-factor authentication |
| `docker compose exec relay relay-cli healthcheck` | Container healthcheck command (Setup Mode aware) |

---

## Option 3: Cross-Platform Bare-Metal (Linux / macOS, No Docker)

Runs the exact same engine, Web Admin console, and `supervisor` directly via [scripts/baremetal.sh](scripts/baremetal.sh):

```bash
./scripts/baremetal.sh install          # Create .venv, install deps, fetch sing-box
./scripts/baremetal.sh run              # Foreground smoke run
./scripts/baremetal.sh install-service  # Linux systemd / macOS launchd + caffeinate
./scripts/baremetal.sh doctor           # 7-step health check
```

Bare-metal defaults bind Web Admin to `127.0.0.1:20890` and store runtime PID/state/logs in `data/.runtime`.

---

## Ports & Firewall Guide

| Port (default) | Protocol / Purpose | Expose publicly? | Notes |
| :--- | :--- | :--- | :--- |
| **TCP `20820`** | VLESS + Reality + Vision | **Yes** | Primary single-port public entry shared by all regions |
| **UDP `20821`** | Hysteria2 (QUIC/HTTP3) | **Optional** | Off by default; requires TLS cert and UDP mapping. For `mport` hopping, apply the generated host `iptables`/`ip6tables`/`nftables` DNAT rules (**never** map wide UDP ranges in Docker Compose; check `userland-proxy: false` in bridge mode) |
| **TCP `20822`** | VLESS + WebSocket | **Optional** | Off by default; standalone TLS or `127.0.0.1` reverse-proxy mode |
| **TCP `20823`** | AnyTLS | **Optional** | Off by default; requires TLS cert |
| **UDP `20824`** | TUIC v5 | **Optional** | Off by default; requires TLS cert |
| **TCP `20880`** | Subscription HTTP/HTTPS | **Optional** | Expose only if refreshing client feeds or `/portal/<token>` / `/fed-status` remotely |
| `20890` | Web Admin console | **Never expose directly** | Defaults to `127.0.0.1`; access via LAN/VPN or trusted reverse-proxy SSO |
| `127.0.0.1:20891` | Internal `clash_api` | **Loopback only** | Random Bearer secret (`clash_api.json`); set `clash_api_port: 0` to disable |
| `20810–20819` | LAN `mixed` (HTTP/SOCKS5) | **Never expose** | For trusted LAN clients only |

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `RELAY_DATA_DIR` | `/data` / `./data` | Persistent data directory |
| `RELAY_RUNTIME_DIR` | `/tmp` / `data/.runtime` | Ephemeral PID, state JSON, and bounded log directory |
| `SING_BOX_VERSION` | `1.14.11` | `sing-box` version for build or bare-metal install |
| `PUBLIC_VLESS_PORT` | `20820` | Public VLESS-Reality TCP port |
| `PUBLIC_HY2_PORT` / `PUBLIC_WS_PORT` | `20821` / `20822` | Optional Hy2 UDP and VLESS+WS TCP ports |
| `PUBLIC_ANYTLS_PORT` / `PUBLIC_TUIC_PORT` | `20823` / `20824` | Optional AnyTLS TCP and TUIC v5 UDP ports |
| `SUB_PORT` / `ADMIN_PORT` | `20880` / `20890` | Subscription server and Web Admin ports |
| `ADMIN_ENABLED` | `true` | Enable or disable embedded Web Admin |
| `ADMIN_HOST` | `0.0.0.0` (Docker) / `127.0.0.1` | Web Admin process bind address |
| `ADMIN_BIND_IP` / `LAN_BIND_IP` | `127.0.0.1` | Host bind IPs in Docker Compose |
| `ADMIN_PASSWORD` | empty (auto-generated) | Fixed password; writes `data/admin_password.txt` if unset |
| `ADMIN_TRUSTED_PROXIES` | empty | Trusted reverse-proxy CIDRs for SSO / client IP (never add Cloudflare public edge ranges) |
| `ADMIN_SSO_USER_HEADER` / `ADMIN_SSO_ALLOWED_USERS` | empty | Fail-closed reverse-proxy SSO header and allowlist |
| `ADMIN_SSO_TRUST_PROTO` / `ADMIN_SSO_DISABLE_PASSWORD_LOGIN` | `false` | Optional trusted `X-Forwarded-Proto` and SSO-only login mode |
| `ALLOW_PRIVATE_WEBHOOK` / `ALLOW_PRIVATE_BACKUP` | `false` | Opt-in private/LAN targets for webhooks or WebDAV/S3 backups (metadata and admin/clash ports stay blocked) |
| `ALLOW_PUBLIC_ADMIN_IN_TUN_MODE` | `false` | Override `ADMIN_HOST=0.0.0.0` safety block when TUN is enabled |
| `UPDATE_CHECK_ENABLED` | `true` | Set `false` to disable outbound GitHub Releases update checks |
| `GHCR_OWNER` / `IMAGE_TAG` | `alioth1017` / `latest` | Used by [docker-compose.ghcr.yml](docker-compose.ghcr.yml) |

---

## Testing & CI

```bash
# Static quality, type checks & desktop workspace tests
uvx ruff check app scripts tests
uvx --with types-PyYAML mypy
node --test tests/wg_import.test.mjs
python3 scripts/extract_changelog.py --validate
cargo test --manifest-path desktop/Cargo.toml --workspace

# Full containerized unit tests (real sing-box v1.14.11, PyYAML, segno)
docker run --rm --entrypoint python3 -v "$PWD:/app" -w /app relay-box:local -W default -m unittest discover -s tests -v

# Dual-pass E2E (standard + 10001:10001 read-only hardened mode)
python3 tests/e2e_smoke.py --image relay-box:local
```

- **CI** ([.github/workflows/ci.yml](.github/workflows/ci.yml)): Runs `ruff`, `mypy` (39 source files), `py_compile`, changelog/version validation, JS syntax & `node --test tests/wg_import.test.mjs`, Compose validations, containerized unit tests, a **pinned Playwright headless Chromium UI smoke test** (`tests/ui_smoke.py`), and **`python-windows-test`** (Python 3.12 unit test suite on `windows-latest`).
- **Desktop CI** ([.github/workflows/desktop-ci.yml](.github/workflows/desktop-ci.yml)): Runs desktop UI syntax checks, `en`/`zh-CN` i18n parity, zero-`innerHTML` enforcement, plus `cargo fmt`, `cargo clippy -D warnings`, and `cargo test --manifest-path desktop/Cargo.toml --workspace` across `ubuntu-22.04`, `macos-latest`, and `windows-latest`.
- **Unified Release** ([.github/workflows/release.yml](.github/workflows/release.yml)): Triggered on `v*` tags to build and publish multi-arch Docker images (`linux/amd64`, `linux/arm64` on GHCR), cross-platform Tauri v2 desktop installers (Windows, macOS, Linux), `SHA256SUMS.txt`, optional Ed25519 updater manifest (`latest.json`), and the GitHub Release.

---

## Security & Git Hygiene

Sensitive files, virtualenvs, and runtime state are ignored by `.gitignore` and must never be committed:
- `.env`, `.venv/`, `data/*` (except `data/*.example.*`)
- `admin.json`, `admin_lockout.json`, `admin_password.txt`, `revoked_sessions.json`, `totp.json`, `alidns.env`, `dns_creds.json`, `notifications.json`, `backup_sync.json`, `clash_api.json`, `metrics.db*`, `auth.json`, `public_inbound.json`, `config.json`, `sub.txt`, `sub_clash.yaml`, `sub_singbox.json`, `sub_surge.conf`, `sub_loon.conf`, `share_links.txt`, `tls_state.json`, `settings.json`, `tg_bot_offset.json`, `federation/`, `certs/`, `acme/`, `cache/`, `subs/`, `logs/`, `bin/`

---

## Disclaimer & License

- Intended for networking research, personal learning, and authorized infrastructure testing. Please comply with applicable local laws.
- Released under the [MIT License](LICENSE).
