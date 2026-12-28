<p align="center">
  <img src="assets/icon.svg" alt="relay-box icon" width="88" height="88" />
</p>

<h1 align="center">relay-box</h1>

<p align="center"><strong>English</strong> | <a href="README.zh-CN.md">简体中文</a> | <a href="https://alioth1017.github.io/relay-box/">Project Homepage</a> | <a href="CHANGELOG.md">Changelog</a></p>

<p align="center">Self-hosted multi-region <code>sing-box</code> relay &amp; subscription hub featuring multi-protocol subscription parsing, single-port VLESS + Reality &amp; optional Hysteria2 routing, static exit detour chaining, 8-provider DNS-01 HTTPS, live telemetry with quotas, and a standalone Web Admin console. Supports both <strong>Docker</strong> (multi-arch GHCR images or local build) and <strong>cross-platform bare-metal</strong> deployment (Linux <code>systemd</code> / macOS <code>launchd</code>).</p>

<p align="center">
  <a href="https://github.com/Alioth1017/relay-box/actions/workflows/ci.yml"><img src="https://github.com/Alioth1017/relay-box/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Alioth1017/relay-box/actions/workflows/docker-publish.yml"><img src="https://github.com/Alioth1017/relay-box/actions/workflows/docker-publish.yml/badge.svg" alt="Publish Docker Image" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/release-v2.1.0-0b847a" alt="Release" />
  <img src="https://img.shields.io/badge/sing--box-v1.14.9-2ea44f" alt="sing-box" />
  <img src="https://img.shields.io/badge/platform-linux%2Famd64%20%7C%20linux%2Farm64%20%7C%20macOS-informational" alt="Platform" />
</p>

---

## Architecture

Turn any networked host (**Linux / macOS Intel `x86_64` / Apple Silicon `arm64` / NAS**) into a reusable proxy relay gateway:

```text
[LAN clients]    ──(mixed HTTP/SOCKS5 + auth)─────▶ [relay-box :20810-2081N] ──▶ [Upstream subscriptions (+ optional detour exit)]
[Public clients] ──(VLESS+Reality / opt. Hy2 UDP)─▶ [relay-box :20820 / :20821] ▶ [UUID/password routing + private-IP guard]
[Client subs]    ──(HTTPS + token + UA format)────▶ [sub_server :20880]       ──▶ [v2rayN / Clash & Mihomo / sing-box + Userinfo]
[Web Admin UI]   ──(separate port + CSRF/session)─▶ [admin UI   :20890]       ──▶ [Loopback clash_api :20891 / 8-DNS TLS / Alerts]
```

**Typical use cases**:
- Use a home router, NAS, or Mac as a unified egress gateway offering per-region HTTP/SOCKS5 ports on your LAN with scoped domain routing (`route_rules`).
- Expose a **single public port (`20820` TCP)** with VLESS + Reality — and optionally **`20821` UDP** with Hysteria2 — distributing multiple regions with isolated per-subscription credentials, expiry dates, and monthly traffic caps.
- Chain upstream subscriptions through static residential/ISP `socks` or `http` exit nodes (`detour_exit`) without touching raw JSON.
- Aggregate upstream subscriptions into token-protected HTTPS feeds that auto-adapt format by client `User-Agent` (`v2rayN`, Clash/Mihomo, `sing-box`) with automatic fail-safe caching.

---

## Key Features

- **Batteries included, zero `docker.sock` access**: Ships `sing-box v1.14.9`, `acme.sh v3.1.0`, `coreutils`, `PyYAML`, `segno` (SVG QR codes), and a lightweight Python `supervisor` in a single container for `linux/amd64` and `linux/arm64`. Zero external database/Redis dependencies (built-in `sqlite3` WAL for telemetry & quotas).
- **Concurrent upstream parsing & fail-safe cache**: Prefetches distinct upstream URLs concurrently (bounded to 4 workers with URL deduplication), supports per-region `sub_url` or shared `default_sub_url` with `node_regex` / `exclude_regex` filtering and protocol priority ordering, falls back to `data/cache/<tag>.json` on fetch failure, and restarts `sing-box` only when `config.json` actually changes.
- **8-provider DNS-01 HTTPS & zero-downtime hot-reload**: Bundles `acme.sh` directly inside `relay-box` (no sidecar container needed) with whitelisted DNS-01 plugins: **AliDNS**, **Cloudflare**, **Tencent Cloud (TC3)**, **DNSPod**, **AWS Route53**, **Huawei Cloud**, **GoDaddy**, and **Namecheap**. Supports one-click issuance (**Let's Encrypt** default / **ZeroSSL**, optional wildcard), auto-renewal 30 days before expiry, manual PEM upload, and independent HTTPS toggles for `sub_server` and Web Admin.
- **Smart subscriptions, quotas & isolated access (`v0.6`–`v0.7`)**:
  - Auto-detects client format via `User-Agent` (`v2rayN` Base64, Clash/Mihomo YAML, or `sing-box` JSON), honors `?format=`, applies `sub_rule_template` (`minimal` / `cn_direct`), and emits `Profile-Title`, `Content-Disposition`, `ETag`, and `Subscription-Userinfo`.
  - Custom downstream subscriptions support independent VLESS UUIDs (and Hysteria2 passwords), optional `expires_at` dates, and monthly `traffic_limit_gb` caps; `supervisor` automatically pauses expired/over-quota feeds, revokes credentials, and dispatches alerts.
- **Live telemetry & online node switching (`v0.7`)**:
  - Loopback-only `experimental.clash_api` (`127.0.0.1:20891`, random 64-hex secret in `data/clash_api.json`) powers real-time throughput, active connections, 30-sample SVG trend sparkline, and latency probes — never exposed directly to browsers.
  - Set `top_n` (`1–5`) per region to generate a `selector` group and switch active upstream candidates online without restarting `sing-box`.
- **Advanced networking (`v0.8`–`v0.9`)**:
  - **Static exit node detour chaining**: Configure `socks`, `http`, **`wireguard`** (`sing-box` `endpoints`), or single-node **`uri`** exit nodes (`exit_nodes`, blocking loopback/unspecified/link-local/metadata targets) and bind any region via `detour_exit`.
  - **Optional Hysteria2 UDP & VLESS+WS (CDN) public inbounds**: Enable `UDP 20821` (Hysteria2) or `VLESS + WS` (`20822` standalone TLS or `127.0.0.1` reverse-proxy mode) with per-subscription isolation, plus an SSRF-safe Reality SNI self-check (`POST /api/probe/sni`).
  - **Smart domain routing & `.srs` rule-sets (`route_rules`)**: Domain-suffix rules, 9 built-in SagerNet binary `.srs` presets (`OpenAI`, `Anthropic`, `Gemini`, `Netflix`, `Disney+`, `YouTube`, `Ads`, `CN`), custom HTTPS `.srs`/`.json` rule-sets, and `"block"` (`action: reject`).
  - **Auto-Failover health guard (`v0.9`)**: Periodically probes `top_n > 1` selector regions via `clash_api`, switches to the fastest healthy candidate after consecutive failures, stays stable without flapping, and emits `node_failover` alerts.
- **Observability, sharing & security (`v0.10`–`v1.0`)**:
  - **Daily trends, live connections & audit log**: 90-day `sub_daily_usage` trend chart, active connection search with one-click disconnect, bounded SSE live logs (`GET /api/logs/stream`), and a redacted 500-event SQLite audit log.
  - **Prometheus `/metrics` & Guest Portal**: Opt-in Bearer-authenticated Prometheus 0.0.4 exporter, and an opt-in zero-JS read-only `/portal/<token>` subscription status page.
  - **TOTP 2FA & encrypted off-site backups**: Pure-stdlib RFC 6238 2FA (recovery codes + `relay-cli reset-2fa`), scheduled Encrypt-then-MAC (`AES-256-CBC` + `HMAC-SHA256`) backups to WebDAV, S3-compatible (SigV4), or Telegram, local `.enc.json` upload/decrypt/preview (`dry_run`), plus **remote encrypted backup browse, pull & restore** (`GET /api/backup/sync/remote`, `POST /api/backup/sync/restore`, WebDAV/S3 only with pinned-IP SSRF guards, zero redirects, safe UTF-8 Expat XML parsing, `10 MiB` cap, and mandatory explicit passphrase input) in **TLS & Logs**.
  - **Per-subscription routing, scoped DNS guard & IPv6 `/64` normalization**: Custom subscriptions support `route_rule_ids` (`inherit` / `none` / custom subset) using an inverted rule loop (`<= 50` public smart rules, `block` covers all inbound users to prevent bypass), automatic `action: resolve` + private/link-local/CGNAT rejection on public `direct` rules (plus optional `public_resolve_private_block`), lightweight daily traffic `sub_id` filtering, and IPv6 `/64` prefix aggregation for `sub_ip_limit`.
  - **Trusted reverse-proxy SSO & persistent revocation**: Fail-closed env-only SSO (`ADMIN_TRUSTED_PROXIES`, `ADMIN_SSO_USER_HEADER`, `ADMIN_SSO_ALLOWED_USERS`, optional `ADMIN_SSO_TRUST_PROTO` and `ADMIN_SSO_DISABLE_PASSWORD_LOGIN`), header-smuggling protection, unified HTTPS proxy detection (`Origin`, `Secure` cookies, HSTS), instant per-request revocation, `POST /api/sso/login`, and `0600` persisted session revocations (`data/revoked_sessions.json`, max 1024 entries with secret rotation on overflow). *Security note*: `Cf-Access-Authenticated-User-Email` is only safe behind a private `cloudflared` tunnel IP — never add Cloudflare public edge ranges to `ADMIN_TRUSTED_PROXIES`.
  - **Lightweight multi-node federation (async read-only hub)**: Aggregate up to 16 peer `relay-box` nodes into an isolated 6-format merged feed under `data/federation/` with pinned-IP SSRF guards, zero redirects, self-loop protection (`X-Relay-Box-Federation: 1`), node sanitization, single-flight async sync (`POST /api/federation/sync` returning `202`, anti-resurrection config recheck, `.fed_sync.lock`), `clear_metrics_token`, `truncated` warning badge, opt-in Bearer-authenticated `GET /fed-status` on `sub_server` (and `v1.2.0` `/metrics` compatibility), and a Dashboard fleet status card.
  - **Opt-in hardened non-root & read-only deployment (`docker-compose.hardened.yml`)**: Separate Compose file running as UID/GID `10001:10001` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and `tmpfs /tmp` (default `Dockerfile` stays root for zero-breaking upgrades on existing `0:0` `./data` directories).
  - **Opt-in Linux TUN / transparent gateway (`docker-compose.tun.yml`)**: Separate Linux-only host-networked Compose file (`cap_drop: [ALL]`, `cap_add: [NET_ADMIN]`, `/dev/net/tun`, pinned `ADMIN_HOST`, no `ports:`/`sysctls:`) with 3-gate runtime checks, mandatory `dns_mode="custom"`, and `in-tun`-scoped `hijack-dns`. Not supported on Docker Desktop macOS/Windows.
  - **Telegram Bot two-way ops (unreleased `v2.2.0` features)**: Opt-in DM-only bot in `supervisor` (`/status`, `/doctor`, `/usage`, `/sync`, `/help`) supporting an optional independent `bot_ops_token` (to avoid `409 Conflict` across federated nodes), strict numeric user ID allowlist, `0600` offset persistence (`data/cache/tg_bot_offset.json`), cooldown/rate limits, and zero-secret plain-text replies.
  - **Structured client rules, Hy2 port hopping & WG `.conf` import (`v2.2.0` unreleased)**: Add up to 100 safe `sub_custom_rules` (`domain`/`domain_suffix`/`domain_keyword`/`ip_cidr` × `proxy`/`direct`/`reject`) compiled across Clash, `sing-box`, Surge, and Loon; configure single-range Hysteria2 port hopping (`mport`) with read-only IPv4+IPv6 firewall templates (*do not map wide UDP ranges in Docker Compose; check `userland-proxy: false` for bridge mode*); import WireGuard `.conf` profiles purely client-side (`app/web/js/wg_import.mjs`); view a layered real-time SVG topology on the Dashboard; and verify UI regressions via the pinned Playwright CI gate (`tests/ui_smoke.py`).
  - **One-line installer & NAS/panel templates**: Use [`scripts/install.sh`](scripts/install.sh) (`--mode docker|baremetal`) or ready-to-use templates in [`deploy/`](deploy/README.md) (**1Panel**, **CasaOS**, **Synology**, **Unraid**).
- **SSRF-safe Webhook alerts (`v0.6`)**: Supports **Telegram**, **Bark**, **Feishu**, **WeCom**, **DingTalk**, and custom Bearer-authenticated **Webhook** endpoints with event toggles, cooldown deduplication, HTTPS-only enforcement, redirect blocking, and private/metadata/CGNAT IP rejection.
- **Strong security defaults**: Dedicated admin port bound to `127.0.0.1:20890` by default; password login, `HttpOnly; SameSite=Strict` cookies, CSRF protection, progressive login lockout, anti-pivoting public inbound rules rejecting private/link-local/CGNAT IPs, `cap_drop: ALL`, `no-new-privileges: true`, and redacted logs. Reality private keys and `clash_api` secrets are never sent to the browser.

### Supported Formats & Protocols

| Category | Supported |
| :--- | :--- |
| **Upstream subscription formats** | Base64 share links (standard / URL-safe, padding-tolerant), plain URI lists, native `sing-box` JSON, Clash / Mihomo YAML, local `file://` files |
| **Downstream export formats** | `v2rayN` Base64 (`sub.txt`), Clash / Mihomo YAML (`sub_clash.yaml`), `sing-box` JSON (`sub_singbox.json`), auto-selected by `User-Agent` or `?format=` |
| **Outbound protocols** | `anytls`, `vless` (Reality / TLS + `tcp` / `ws` / `grpc` / `http` / `httpupgrade`), `hysteria2` (`hy2`), `tuic`, `trojan`, `vmess`, `shadowsocks` (`ss`, SIP002 & legacy Base64), plus static `socks` / `http` detour exits |
| **Public inbound** | VLESS + Reality + Vision (`TCP 20820`), optional Hysteria2 (`UDP 20821`, requires TLS cert) |
| **LAN inbound** | `mixed` (HTTP + SOCKS5 on the same port with authentication, configurable via `lan_listen`) |

### Web Admin Console Views

| View | Capabilities |
| :--- | :--- |
| **Dashboard** | Runtime mode & PIDs, live throughput/connections & 30-sample SVG trend sparkline, port reachability, TLS cert expiry, online `top_n` candidate switching, active upstreams table, and 6-step **Doctor** check |
| **Regions & Subs** | Add/edit/remove regions, subscription URLs, regex filters, `top_n` (`1–5`) candidates, `detour_exit` binding, **live parse preview**, atomic save with rollback |
| **Global & Auth** | Domain, Reality SNI, sync interval, `sub_rule_template`, `clash_api_port`, optional **Hysteria2** settings, **Static Exit Nodes**, **Smart Domain Routing** rules, LAN `mixed` credentials |
| **Export** | Format switcher (`v2rayN` / `Clash` / `sing-box`), custom downstream subscriptions with **expiry dates & monthly traffic quotas**, one-click copy, **SVG QR codes**, and collapsed key/token/UUID rotation |
| **TLS & Logs** | 8 DNS-01 providers, one-click cert issuance (**Let's Encrypt** / **ZeroSSL** + wildcard), auto-renewal & independent HTTPS toggles, **Webhook Alerting**, manual PEM upload, redacted live logs & keyword filter |

---

## Option 1: Docker Compose (Recommended)

### 1. Configure & Start

```bash
cp .env.example .env
# Optional: set ADMIN_PASSWORD in .env, or leave empty to auto-generate ./data/admin_password.txt (0600)
# To access proxies or the admin UI from other LAN devices, set LAN_BIND_IP / ADMIN_BIND_IP to your LAN IP
# If enabling Hysteria2 UDP inbound later, uncomment the PUBLIC_HY2_PORT UDP mapping in docker-compose*.yml

# Choice A: Pull multi-arch prebuilt image from GHCR (linux/amd64, linux/arm64)
docker compose -f docker-compose.ghcr.yml up -d
# Override GHCR_OWNER or IMAGE_TAG in .env when using a fork or pinning a release

# Choice B: Build locally
docker compose up -d --build

# Retrieve the auto-generated initial password (if ADMIN_PASSWORD is unset):
cat data/admin_password.txt
```

Open **`http://127.0.0.1:20890`** (or `<ADMIN_BIND_IP>:20890`), sign in, add at least one region subscription URL under **Regions & Subs**, and click **Save & Apply**. The supervisor validates the config and starts `sing-box` and `sub_server` automatically.

> **Config-file initialization**: You may also copy `data/settings.example.json` to `data/settings.json` (`chmod 600`) and edit it before starting.

### 2. (Optional) Auto-Issue & Renew HTTPS Certificates (8 DNS-01 Providers)

`relay-box` bundles `acme.sh` directly — no extra `acme` sidecar container is required:

1. In **Global & Auth**, set `domain` to your real public domain (and optionally `acme_email`; placeholder emails fall back automatically to `admin@<domain>`).
2. In **TLS & Logs**, select your DNS provider (`AliDNS`, `Cloudflare`, `Tencent Cloud`, `DNSPod`, `AWS Route53`, `Huawei Cloud`, `GoDaddy`, or `Namecheap`) and save its API credentials.
3. Choose **Let's Encrypt** (default) or **ZeroSSL**, optionally enable wildcard SAN (`*.example.com`), and click **Issue Certificate**.
4. **Auto-renewal** (enabled by default) checks every 12 hours and renews certificates within 30 days of expiry. Toggle HTTPS separately for subscriptions and Web Admin once issued.

You can also trigger issuance from the CLI (executes inside the running `relay` container) or paste `fullchain.pem` / `privkey.pem` directly in the Web UI:

```bash
./scripts/docker-issue-cert.sh
# Include wildcard (*.example.com), switch CA, or force renewal:
./scripts/docker-issue-cert.sh --wildcard --ca zerossl --force
```

### 3. Common Container Commands

| Command | Description |
| :--- | :--- |
| `docker compose exec relay relay-cli sync` | Fetch subscriptions, validate config, and reload `sing-box` if changed (`--force-reload` / `--no-reload`) |
| `docker compose exec relay relay-cli status` | Show process states, admin URL, listening ports, active upstreams, TLS cert, and subscription URLs |
| `docker compose exec relay relay-cli doctor` | Run the 6-step health check (config syntax, ports, TLS cert, auth, unauth rejection, egress IP) |
| `docker compose exec relay relay-cli healthcheck` | Container healthcheck command (Setup Mode aware) |
| `docker compose restart relay` | Restart the relay container |

> **macOS host sleep note**: Containers cannot prevent the macOS host from sleeping. Disable automatic sleep in System Settings or run `caffeinate -s` on the host.

### 4. (Optional) Hardened Non-Root / Read-Only Container

Use [docker-compose.hardened.yml](docker-compose.hardened.yml) to run `relay-box` as non-root (`10001:10001`) with a read-only root filesystem (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `tmpfs /tmp`). The default `Dockerfile` remains root so existing `0:0` `./data` deployments and `docker-compose.tun.yml` upgrade without interruption.

One-time migration command before switching an existing root-owned `./data` directory:

```bash
chown -R 10001:10001 ./data
docker compose -f docker-compose.hardened.yml up -d
```

### 5. (Optional) Linux Transparent Gateway / TUN Mode

Use the standalone [docker-compose.tun.yml](docker-compose.tun.yml) on **Linux hosts only** (not supported on Docker Desktop macOS/Windows). It runs with `network_mode: host`, `cap_drop: [ALL]`, `cap_add: [NET_ADMIN]`, `/dev/net/tun`, and pins `ADMIN_HOST=${ADMIN_BIND_IP:-127.0.0.1}` with no `ports:` or `sysctls:`.

One-time Linux host prerequisites (2 lines):

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -I DOCKER-USER -i rb-tun0 -j ACCEPT && sudo iptables -I DOCKER-USER -o rb-tun0 -j ACCEPT
docker compose -f docker-compose.tun.yml up -d
```

Enable TUN inside **Global & Auth → Transparent Gateway (TUN)** after switching `dns_mode` to `custom`. Leave `tun_auto_route` disabled on public VPS hosts to avoid SSH lockouts.

---

## Option 2: Cross-Platform Bare-Metal (Linux / macOS, No Docker)

Runs the exact same subscription engine, Web Admin console, and `supervisor` directly on **Linux (`systemd`)** or **macOS (`launchd` + `caffeinate`)** via [scripts/baremetal.sh](scripts/baremetal.sh):

```bash
# 1. Create .venv, install requirements.txt, download sing-box for your OS/arch, and initialize directories
./scripts/baremetal.sh install

# 2. Foreground smoke run
./scripts/baremetal.sh run

# 3. Install & start system service (Linux: systemd, macOS: launchd + caffeinate)
./scripts/baremetal.sh install-service
```

Bare-metal safety defaults:
- Web Admin binds to `ADMIN_HOST=127.0.0.1` (`ADMIN_PORT=20890`) by default; customize via `data/baremetal.env`.
- Supervisor PID, state JSON, and bounded log file live in `RELAY_RUNTIME_DIR` (default `data/.runtime`) instead of `/tmp`.
- Optional `lan_listen` in `settings.json` restricts LAN `mixed` inbound listen address (default `0.0.0.0`).

Common commands:

```bash
./scripts/baremetal.sh status            # Show status and subscription URLs
./scripts/baremetal.sh doctor            # Run 6-step health check
./scripts/baremetal.sh sync --reload     # Sync subscriptions and reload
./scripts/baremetal.sh logs 200          # Follow rolling runtime log
./scripts/baremetal.sh restart           # Restart service (also supports start / stop)
./scripts/baremetal.sh uninstall-service # Remove installed service
```

---

## Ports & Firewall Guide

| Port (default) | Protocol / Purpose | Expose publicly? | Notes |
| :--- | :--- | :--- | :--- |
| **TCP `20820`** | VLESS + Reality + Vision | **Yes** | Single public proxy entry shared by all regions |
| **UDP `20821`** | Hysteria2 (QUIC/HTTP3) | **Optional** | Disabled by default; enable in Global & Auth after installing TLS cert and uncommenting the Compose UDP mapping |
| **TCP `20880`** | Subscription HTTP/HTTPS | **Optional** | Only needed if refreshing client subscriptions outside your LAN |
| `20890` | Web Admin console | **Never expose directly** | Defaults to `127.0.0.1`; restrict to LAN or VPN |
| `20891` | Internal `clash_api` | **Loopback only** | Bound strictly to `127.0.0.1` with random Bearer secret (`clash_api.json`); set `clash_api_port: 0` to disable |
| `20810–20819` | LAN `mixed` (HTTP/SOCKS5) | **Never expose** | For trusted LAN clients only |

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `RELAY_DATA_DIR` | `/data` (Docker) / `./data` (bare-metal) | Persistent data directory |
| `RELAY_RUNTIME_DIR` | `/tmp` (Docker) / `data/.runtime` (bare-metal) | Ephemeral PID, state JSON, and bounded log directory |
| `SING_BOX_VERSION` | `1.14.9` | `sing-box` version for Docker build or bare-metal install |
| `PUBLIC_VLESS_PORT` | `20820` | Public VLESS-Reality TCP port |
| `PUBLIC_HY2_PORT` | `20821` | Optional Hysteria2 UDP port (must match `settings.json` and Compose mapping) |
| `SUB_PORT` | `20880` | Subscription server port |
| `ADMIN_ENABLED` | `true` | Enable or disable the embedded Web Admin console |
| `ADMIN_HOST` | `0.0.0.0` (Docker) / `127.0.0.1` (bare-metal) | Web Admin process bind address |
| `ADMIN_BIND_IP` | `127.0.0.1` | Host port bind IP for Web Admin in Docker Compose |
| `LAN_BIND_IP` | `127.0.0.1` | Host port bind IP for LAN `mixed` ports in Docker Compose |
| `ADMIN_PORT` | `20890` | Web Admin listen port |
| `ADMIN_PASSWORD` | empty (auto-generated) | Fixed admin password; writes `data/admin_password.txt` if unset |
| `ALLOW_PRIVATE_WEBHOOK` | `false` | Set `true` only if outbound notification webhooks intentionally target private/LAN HTTP(S) hosts |
| `UPDATE_CHECK_ENABLED` | `true` | Set `false` to disable outbound GitHub Releases update checks in Web Admin |
| `GHCR_OWNER` / `IMAGE_TAG` | `alioth1017` / `latest` | Used by [docker-compose.ghcr.yml](docker-compose.ghcr.yml) |

---

## Testing & Automated Releases

### Running Tests

```bash
# Host unit tests (PyYAML / segno / sing-box assertions skip automatically if absent)
python3 -m unittest discover -s tests -v

# Full suite inside Docker (includes Clash YAML, SVG QR codes, and Linux sing-box check)
docker run --rm --entrypoint python3 -v "$PWD:/app" -w /app relay-box:local -W default -m unittest discover -s tests -v
```

### CI & Multi-Arch GHCR Publishing

- **CI** ([.github/workflows/ci.yml](.github/workflows/ci.yml)): Runs Python / Shell / JS syntax checks, Compose config validation, Docker image build, and the full containerized unit test suite on pushes to `main` and pull requests.
- **Image publish** ([.github/workflows/docker-publish.yml](.github/workflows/docker-publish.yml)): Builds and pushes `linux/amd64` + `linux/arm64` images to `ghcr.io/<owner>/relay-box` on `v*` tag pushes (injecting `RELAY_VERSION` and creating a GitHub Release automatically) or manual `workflow_dispatch`. After the first publish, change visibility to **Public** under **Packages → `relay-box` → Package settings**.

---

## Security & Git Hygiene

Sensitive files, virtualenvs, and runtime state are ignored by `.gitignore` and must never be committed:
- `.env`, `.venv/`, `data/*` (except `data/settings.example.json`, `data/alidns.env.example`, and `data/baremetal.env.example`)
- `data/baremetal.env`, `data/.runtime/`
- `admin.json`, `admin_lockout.json`, `admin_password.txt`, `alidns.env`, `dns_creds.json`, `notifications.json`, `clash_api.json`, `metrics.db`, `metrics.db-wal`, `metrics.db-shm`, `auth.json`, `public_inbound.json`, `config.json`, `sub.txt`, `sub_clash.yaml`, `sub_singbox.json`, `share_links.txt`, `tls_state.json`, `settings.json`, `certs/`, `acme/`, `cache/`, `subs/`, `logs/`, `bin/`

---

## Disclaimer & License

- Intended for networking research, personal learning, and authorized infrastructure testing. Please comply with applicable local laws.
- Released under the [MIT License](LICENSE).
