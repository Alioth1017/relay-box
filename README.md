# relay-box

**English** | [简体中文](README.zh-CN.md)

Self-hosted multi-region `sing-box` relay & subscription hub featuring multi-protocol subscription parsing, single-port VLESS + Reality routing, AliDNS auto-HTTPS certificates, and a standalone Web Admin console. Supports both **Docker** (multi-arch GHCR images or local build) and **cross-platform bare-metal** deployment (Linux `systemd` / macOS `launchd`).

[![CI](https://github.com/Alioth1017/relay-box/actions/workflows/ci.yml/badge.svg)](https://github.com/Alioth1017/relay-box/actions/workflows/ci.yml)
[![Publish Docker Image](https://github.com/Alioth1017/relay-box/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/Alioth1017/relay-box/actions/workflows/docker-publish.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![sing-box](https://img.shields.io/badge/sing--box-v1.14.9-2ea44f)
![Platform](https://img.shields.io/badge/platform-linux%2Famd64%20%7C%20linux%2Farm64%20%7C%20macOS-informational)

---

## Architecture

Turn any networked host (**Linux / macOS Intel `x86_64` / Apple Silicon `arm64` / NAS**) into a reusable proxy relay gateway:

```text
[LAN clients]    ──(mixed HTTP/SOCKS5 + auth)─────▶ [relay-box :20810-2081N] ──▶ [Upstream subscriptions]
[Public clients] ──(VLESS + Reality + Vision)─────▶ [relay-box :20820]       ──▶ [Routed per region UUID]
[v2rayN sub]     ──(HTTPS + token path auth)──────▶ [sub_server :20880]
[Web Admin UI]   ──(separate port + CSRF/session)─▶ [admin UI   :20890]      ──▶ [Zero-JSON setup / preview / export]
```

**Typical use cases**:
- Use a home router, NAS, or Mac as a unified egress gateway offering per-region HTTP/SOCKS5 ports on your LAN.
- Expose a **single public port (`20820`)** with VLESS + Reality and distribute multiple regions using distinct user UUIDs.
- Periodically aggregate upstream subscriptions into a single token-protected HTTPS `v2rayN` endpoint with automatic fail-safe caching.

---

## Key Features

- **Batteries included, zero `docker.sock` access**: Ships `sing-box v1.14.9`, `acme.sh v3.1.0` (`dns_ali`), `coreutils`, `PyYAML`, `segno` (SVG QR codes), and a lightweight Python `supervisor` in a single container for `linux/amd64` and `linux/arm64`.
- **Direct upstream subscription parsing**: Supports per-region `sub_url` entries as well as a shared `default_sub_url` with `node_regex` / `exclude_regex` filtering and protocol priority ordering.
- **Fail-safe cache & graceful reloads**: Falls back to `data/cache/<tag>.json` when an upstream fetch fails; restarts `sing-box` only when `config.json` actually changes.
- **Built-in AliDNS HTTPS & zero-downtime hot-reload**: Bundles `acme.sh` directly inside `relay-box` (no separate `acme` sidecar container needed). Supports one-click issuance in the Web UI (**Let's Encrypt** default / **ZeroSSL**, optional wildcard), automatic renewal 30 days before expiry, and manual PEM upload; `sub_server` reloads certificates within ~5 seconds.
- **Standalone Web Admin console (default `:20890`)**:
  - Built-in **English / 简体中文** toggle on both the sign-in screen and top bar (including localized API responses and Doctor checks).
  - Enters **Setup Mode** automatically when `data/settings.json` does not exist, letting you finish initialization in the browser and auto-start the relay.
  - **Strong security defaults**: Dedicated port bound to `127.0.0.1` by default; password login, `HttpOnly; SameSite=Strict` cookies, CSRF protection, and login rate limiting; Reality private keys are never sent to the browser.

### Supported Formats & Protocols

| Category | Supported |
| :--- | :--- |
| **Subscription formats** | Base64 share links (standard / URL-safe, padding-tolerant), plain URI lists, native `sing-box` JSON, Clash / Mihomo YAML, local `file://` files |
| **Outbound protocols** | `anytls`, `vless` (Reality / TLS + `tcp` / `ws` / `grpc` / `http` / `httpupgrade`), `hysteria2` (`hy2`), `tuic`, `trojan`, `vmess`, `shadowsocks` (`ss`, SIP002 & legacy Base64) |
| **Public inbound** | VLESS + Reality + Vision (single port, per-region routing by UUID) |
| **LAN inbound** | `mixed` (HTTP + SOCKS5 on the same port with authentication, configurable via `lan_listen`) |

### Web Admin Console Views

| View | Capabilities |
| :--- | :--- |
| **Dashboard** | Runtime mode & PIDs, port reachability, TLS certificate expiry, last sync status, active upstreams table, and 6-step **Doctor** check |
| **Regions & Subs** | Add/edit/remove regions, subscription URLs & regex rules, **live parse preview**, atomic save with rollback on validation failure |
| **Global & Auth** | Domain, Reality SNI, sync interval, LAN `mixed` credentials, and public port configuration |
| **Export** | One-click copy for subscription & share links, **SVG QR codes**, and token/UUID rotation |
| **TLS & Logs** | AliDNS RAM credentials, one-click cert issuance (**Let's Encrypt** / **ZeroSSL** + wildcard), auto-renewal toggle, manual `fullchain.pem` / `privkey.pem` upload, redacted live logs & keyword filter |

---

## Option 1: Docker Compose (Recommended)

### 1. Configure & Start

```bash
cp .env.example .env
# Optional: set ADMIN_PASSWORD in .env, or leave empty to auto-generate ./data/admin_password.txt (0600)
# To access proxies or the admin UI from other LAN devices, set LAN_BIND_IP / ADMIN_BIND_IP to your LAN IP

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
>
> **Migrating from legacy macOS native mode**: Copy your existing `auth.json`, `public_inbound.json`, and `certs/` into `data/` to keep existing Reality keys, UUIDs, and subscription tokens intact.

### 2. (Optional) Auto-Issue & Renew HTTPS Certificates via AliDNS

`relay-box` bundles `acme.sh` directly — no extra `acme` sidecar container is required:

1. In **Global & Auth**, set `domain` to your real public domain (and optionally `acme_email`; placeholder emails fall back automatically to `admin@<domain>`).
2. In **TLS & Logs**, save your Alibaba Cloud RAM credentials (`Ali_Key` / `Ali_Secret`).
3. Choose **Let's Encrypt** (default) or **ZeroSSL**, optionally enable wildcard SAN (`*.example.com`), and click **Issue Certificate**.
4. **Auto-renewal** (enabled by default) checks every 12 hours and renews certificates within 30 days of expiry.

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

## Option 3: Legacy macOS Native (`v2rayN` SQLite Sync)

Legacy scripts (`relay.sh`, `sync_from_v2rayn.py`, `sub_server.py`, `issue_cert.sh`, `reload_tls.sh`) remain in the repository root with unchanged behavior:

```bash
chmod +x relay.sh issue_cert.sh reload_tls.sh sub_server.py sync_from_v2rayn.py
./relay.sh init
./relay.sh install-sing-box
./relay.sh sync
./relay.sh install-services
./relay.sh status
```

Operations: `./relay.sh sync --reload`, `./relay.sh doctor`, `./relay.sh issue-cert [--wildcard]`, `./relay.sh restart`, `./relay.sh uninstall-services`.

---

## Ports & Firewall Guide

| Port (default) | Protocol / Purpose | Expose publicly? | Notes |
| :--- | :--- | :--- | :--- |
| **TCP `20820`** | VLESS + Reality + Vision | **Yes** | Single public proxy entry shared by all regions |
| **TCP `20880`** | Subscription HTTP/HTTPS | **Optional** | Only needed if refreshing `v2rayN` outside your LAN |
| `20890` | Web Admin console | **Never expose directly** | Defaults to `127.0.0.1`; restrict to LAN or VPN |
| `20810–20819` | LAN `mixed` (HTTP/SOCKS5) | **Never expose** | For trusted LAN clients only |

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `RELAY_DATA_DIR` | `/data` (Docker) / `./data` (bare-metal) | Persistent data directory |
| `RELAY_RUNTIME_DIR` | `/tmp` (Docker) / `data/.runtime` (bare-metal) | Ephemeral PID, state JSON, and bounded log directory |
| `SING_BOX_VERSION` | `1.14.9` | `sing-box` version for Docker build or bare-metal install |
| `ADMIN_ENABLED` | `true` | Enable or disable the embedded Web Admin console |
| `ADMIN_HOST` | `0.0.0.0` (Docker) / `127.0.0.1` (bare-metal) | Web Admin process bind address |
| `ADMIN_BIND_IP` | `127.0.0.1` | Host port bind IP for Web Admin in Docker Compose |
| `LAN_BIND_IP` | `127.0.0.1` | Host port bind IP for LAN `mixed` ports in Docker Compose |
| `ADMIN_PORT` | `20890` | Web Admin listen port |
| `ADMIN_PASSWORD` | empty (auto-generated) | Fixed admin password; writes `data/admin_password.txt` if unset |
| `UPDATE_CHECK_ENABLED` | `true` | Set `false` to disable outbound GitHub Releases update checks in Web Admin |
| `GHCR_OWNER` / `IMAGE_TAG` | `alioth1017` / `latest` | Used by [docker-compose.ghcr.yml](docker-compose.ghcr.yml) |

---

## Testing & Automated Releases

### Running Tests

```bash
# Host unit tests (PyYAML / segno / sing-box assertions skip automatically if absent)
python3 -m unittest discover -s tests -v

# Full suite inside Docker (includes Clash YAML, SVG QR codes, and Linux sing-box check)
docker run --rm --entrypoint python3 -v "$PWD/tests:/opt/relay-box/tests:ro" relay-box:local -m unittest discover -s tests -v
```

### CI & Multi-Arch GHCR Publishing

- **CI** ([.github/workflows/ci.yml](.github/workflows/ci.yml)): Runs Python / Shell / JS syntax checks, Compose config validation, Docker image build, and the full containerized unit test suite on pushes to `main` and pull requests.
- **Image publish** ([.github/workflows/docker-publish.yml](.github/workflows/docker-publish.yml)): Builds and pushes `linux/amd64` + `linux/arm64` images to `ghcr.io/<owner>/relay-box` on `v*` tag pushes (injecting `RELAY_VERSION` and creating a GitHub Release automatically) or manual `workflow_dispatch`. After the first publish, change visibility to **Public** under **Packages → `relay-box` → Package settings**.

---

## Security & Git Hygiene

Sensitive files, virtualenvs, and runtime state are ignored by `.gitignore` and must never be committed:
- `.env`, `.venv/`, `data/*` (except `data/settings.example.json`, `data/alidns.env.example`, and `data/baremetal.env.example`)
- `data/baremetal.env`, `data/.runtime/`
- `admin.json`, `admin_password.txt`, `alidns.env`, `auth.json`, `public_inbound.json`, `config.json`, `sub.txt`, `share_links.txt`, `settings.json`, `certs/`, `logs/`, `bin/`

---

## Disclaimer & License

- Intended for networking research, personal learning, and authorized infrastructure testing. Please comply with applicable local laws.
- Released under the [MIT License](LICENSE).
