<p align="center">
  <img src="assets/icon.svg" alt="relay-box icon" width="88" height="88" />
</p>

<h1 align="center">relay-box</h1>

<p align="center"><a href="README.md">English</a> | <strong>简体中文</strong> | <a href="https://alioth1017.github.io/relay-box/">项目主页</a> | <a href="CHANGELOG.md">更新日志</a></p>

<p align="center">基于 <code>sing-box</code> 的多地区中转、6 格式订阅汇聚网关与 <strong>跨平台桌面客户端（Tauri v2）</strong>。服务端支持多协议公网入站（VLESS + Reality、Hysteria2 端口跳跃、WS、AnyTLS、TUIC）、WireGuard 与静态出口链式代理、8 家 DNS-01 自动 HTTPS、异步多机联邦、Telegram Bot 双向运维及独立 Web 控制台；桌面端覆盖 <strong>Windows / macOS / Linux</strong>，提供本地 <code>sing-box</code>、系统代理、三平台特权 TUN、0ms 地区切换与 SPKI 证书锁定远程纳管。</p>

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

## 架构概览

将任意联网主机（**Linux / macOS Intel `x86_64` / Apple Silicon `arm64` / NAS**）部署为无人值守的多地区代理中转网关，零 `docker.sock` 与外部数据库依赖：

```text
[桌面客户端]     ──(Tauri v2 / 系统代理 / TUN)───────▶ [relay-box-helper (三平台 TUN)] ──▶ [本地 sing-box | 0ms 地区与模式切换]
                                                  └──▶ [SPKI 锁定远端节点控制器]       ──▶ [系统钥匙串 | 动态托盘 | 自动更新]
[局域网 / TUN]   ──(mixed 认证 / rb-tun0)─────────▶ [relay-box :20810-2081N / tun] ──▶ [上游地区 (+ WG / socks / http / uri 出口)]
[公网客户端]     ──(Reality / Hy2+mport / WS /    ▶ [relay-box :20820-:20824]      ──▶ [独立凭据分流 + 公网 direct DNS 护栏]
                    AnyTLS / TUIC v5)
[订阅与联邦节点] ──(6 格式 / 访客页 / fed-status)──▶ [sub_server :20880]            ──▶ [v2rayN / Clash / sing-box / Surge / Loon / SR]
[控制面]         ──(后台 / SSO / 2FA / Bot 运维)───▶ [admin UI :20890 | tg_bot]     ──▶ [127.0.0.1:20891 clash_api / ACME / WebDAV & S3]
```

**典型场景**：
- 在 Windows、macOS 或 Linux 上直接使用 **Tauri v2 桌面客户端**：一键开启系统代理或特权 TUN、实时切换规则/全局/直连模式与 0ms 切换地区，并通过 SPKI 证书锁定远程纳管多台自建节点。
- 家庭软路由 / NAS / Mac 作为统一出口网关，提供带账密认证的分地区 HTTP/SOCKS5 代理，并支持 Linux 透明网关（`docker-compose.tun.yml`）与精细域名分流（`route_rules` + `.srs` 规则集）。
- 对外开放 VLESS + Reality（`20820/tcp`）及可选 Hysteria2（`20821/udp` 支持 `mport` 端口跳跃）、VLESS + WS（`20822/tcp`）、AnyTLS（`20823/tcp`）、TUIC v5（`20824/udp`），按订阅强隔离凭据、有效期与月度流量配额。
- 零手写 JSON 将任意地区串联至静态 `socks`、`http`、`uri` 或 **WireGuard** 落地出口（支持浏览器纯前端一键粘贴 `.conf` 导入）。
- 并发拉取上游订阅并可选聚合最多 16 台联邦节点，对外输出带 Token 保护、故障自动兜底的 6 格式 HTTPS 订阅。

---

## 核心特性

### 跨平台桌面客户端（Tauri v2）
- **本地 `sing-box` 与系统代理**：零构建桌面 UI 搭配 Rust/Tauri v2 壳，内嵌精简 Python 运行时与 `sing-box`，原生切换 OS 系统代理并在退出时自动清理恢复。
- **三平台特权 TUN（`relay-box-helper`）**：独立最小权限守护进程——macOS `utun` `LaunchDaemon`、Windows Wintun Service 与 Linux `systemd`（`CAP_NET_ADMIN`）——具备 IPC 对端鉴权、长度前缀帧协议、AST 配置净化与 DNS 崩溃恢复。
- **0ms 地区切换与模式控制**：通过 `clash_api` 免重启即时切换出口地区与 `规则 / 全局 / 直连`（`Rule` / `Global` / `Direct`）模式。
- **多节点远程控制器**：通过 TLS **SPKI 公钥指纹锁定**与 **OS 钥匙串（Keychain）**安全保存凭据，在同一桌面窗口远程纳管多台 `relay-box` 节点。
- **原生桌面生命周期**：动态托盘图标（空闲/系统代理/TUN 三态）、单实例锁、开机自启、中英文双语界面以及 **Ed25519 签名自动更新**（随构建注入 `RELAY_UPDATER_PUBKEY` 启用）。

### 原生 iOS / iPadOS 客户端（`ios/`）
- **SwiftUI + `Libbox.xcframework`（`sing-box v1.14.11`）**：薄 `NEPacketTunnelProvider`（启用 `oomKiller`）、`command.sock` 实时监控与 0ms 热切节点、控制中心/桌面/锁屏小组件、灵动岛 Live Activity 与 App Intents（`ios/` 独立适用 [`ios/LICENSE`](ios/LICENSE) `GPL-3.0-or-later`，服务端与 `desktop/` 维持 MIT）。
- **全量协议对齐**：完整支持 **`AnyTLS`**、**Hysteria2 `mport` 端口跳跃**（`server_ports` + `hop_interval`）、`sub_custom_rules` 与 HTTPS `.srs` 导入、`relaybox://` 安全深链（`import` / `add` / `pair`），以及基于真实 `LibboxCheckConfig` 的跨语言契约测试。
- **轻量远程网关管理**：通过 HTTPS + 纯 Swift ASN.1 DER **SPKI SHA-256** 公钥锁定（与桌面端字节一致）、`.ephemeral` 内存会话与 Keychain 凭据隔离管理自建 `relay-box` 服务端，支持 2FA TOTP、状态/证书/配额展示、一键 `Sync`/`Doctor`、一键拉取订阅热重载及 `SFSafariViewController` 打开完整控制台；TestFlight 签名与构建说明见 [`ios/README.md`](ios/README.md)。

### 多协议中转、链式出口与智能路由
- **单容器开箱即用**：内置 `sing-box v1.14.11`、`acme.sh v3.1.0`、`PyYAML`、`segno` 与轻量 Python `supervisor`，观测/配额/审计直接基于内置 `sqlite3` WAL。
- **5 类公网入站 + Linux TUN**：VLESS + Reality + Vision（`20820/tcp`）、可选 **Hysteria2**（`20821/udp`，支持**单连续区间 `mport` 端口跳跃**与只读 IPv4+IPv6 `iptables`/`ip6tables`/`nftables` 模板）、**VLESS + WS**（`20822/tcp` 独立 TLS 或反代）、**AnyTLS**（`20823/tcp`）、**TUIC v5**（`20824/udp`）与可选 Linux `rb-tun0` 透明网关。
- **静态落地出口与 WireGuard `.conf` 导入**：支持 `socks`、`http`、`uri` 与 **`wireguard`** 出口（`exit_nodes`，自动规范化 CIDR 并做 DNS SSRF 防护）；前端独立模块 `app/web/js/wg_import.mjs` 纯本地解析 `.conf`（私钥不经导入接口，自动剥离并警告 `PreUp`/`PostUp`/`PreDown`/`PostDown` 钩子）。
- **精细化服务端与客户端双层分流**：
  - 服务端 `route_rules` 内置 9 个 SagerNet 二进制 `.srs` 预设（OpenAI、Anthropic、Gemini、Netflix、Disney+、YouTube、广告拦截、CN），支持自定义 HTTPS `.srs`/`.json` 与 `"block"`（`action: reject`）。
  - 订阅级 `route_rule_ids`（继承全部 / 不使用 / 自定义子集）采用反转规则循环保持公网智能规则 `<= 50` 条，`block` 自动覆盖全部入站用户防止切地区绕过。
  - 公网命中 `direct` 的规则自动前置 `action: "resolve"` 与私网/链路本地/CGNAT/NAT64 拦截（另提供可选全局 `public_resolve_private_block`）。
  - 结构化 **`sub_custom_rules`**（上限 100 条，`domain`/`domain_suffix`/`domain_keyword`/`ip_cidr` × `proxy`/`direct`/`reject`）统一编译至 Clash、`sing-box` 1.14、Surge 与 Loon，严禁 `domain_regex`、`/0` 与 INI/YAML 节逃逸。
- **并发容错与自动故障转移**：4 并发预取并缓存 `data/cache/<tag>.json`；`top_n`（`1–5`）支持免重启在线切换候选节点、防抖动故障转移巡检及持久化 `from_remark`/`to_remark` 切换历史。

### 6 格式订阅枢纽、配额管控与异步联邦
- **6 格式自适应导出**：按 `User-Agent` 或 `?format=` 输出 **v2rayN** Base64、**Clash / Mihomo** YAML、**`sing-box` 1.14** JSON、**Surge 5+**、**Loon**、**Shadowrocket**，附带 `Profile-Title`、`Content-Disposition`、`ETag`、`Subscription-Userinfo` 与 SVG 二维码。
- **Hy2 端口跳跃语法精确对齐**：自动输出 URI `?mport=start-end`、Clash 加引号 `ports` + 整数 `hop-interval`、Surge 5+ `port-hopping` 与 **`sing-box` 1.14 冒号 `server_ports: ["start:end"]` + `"Ns"`**（已通过真实 `sing-box check`）；Loon 暂保主端口导出确保兼容。
- **强隔离配额与 IPv6 `/64` 归一化**：自定义订阅分配独立 VLESS UUID / 密码、到期时间与月度流量配额；`max_online_ips` 按 IPv6 `/64` 前缀归一化，避免隐私地址轮换误报。
- **访客自助页**：默认关闭的零 JS 只读 `/portal/<token>` 状态页，安全展示订阅剩余流量与到期信息。
- **异步多机联邦**：聚合最多 16 台 `relay-box` 节点至独立 `data/federation/` 6 格式合并订阅，内置固定 IP SSRF 防护、禁重定向、防自我环路（`X-Relay-Box-Federation: 1`）、单飞异步同步（`POST /api/federation/sync` 返回 `202`）、防删除复活复检、`clear_metrics_token`、`truncated` 告警徽章与默认关闭的 Bearer `GET /fed-status`。

### 可观测性、自动化与双向运维
- **分层实时 SVG 拓扑与节点审查**：首页拓扑图 100% 采用 `document.createElementNS`（零 `innerHTML`），实时展示入站协议、中心速率、地区延迟/故障/`detour_exit` 链式标识及联邦 Peer 徽章；节点审查弹窗支持置顶/屏蔽、命中缓存、`candidate` 单点测速与故障历史。
- **监控、审计与 7 项体检**：30 点实时速率图、90 天按 `sub_id` 筛选的每日流量趋势、活跃连接审计与一键断开、**Doctor 7 项体检**、切页/登出/吊销即停的脱敏 SSE 日志、500 条 SQLite 操作审计与 Bearer `/metrics`。
- **8 家 DNS-01 自动 HTTPS**：内置 `acme.sh` 支持 **阿里云 AliDNS**、**Cloudflare**、**腾讯云（TC3）**、**DNSPod**、**AWS Route53**、**华为云**、**GoDaddy**、**Namecheap**（Let's Encrypt / ZeroSSL、可选泛域名、到期前 30 天自动续期、手动 PEM 上传、订阅端与管理端独立 HTTPS 开关）。
- **SSRF 安全告警与 Telegram Bot 双向运维**：支持 **Telegram**、**Bark**、**飞书**、**企业微信**、**钉钉**、自定义 **Webhook**（冷却防抖 + 固定 IP HTTPS）；内置默认关闭的私聊 **Telegram Bot**（运行于 `supervisor`，支持 `/status`、`/doctor`、`/usage`、`/sync`、`/help`），强制纯数字私聊白名单、可选独立 `bot_ops_token`（避开多节点 `409 Conflict`）、`0600` offset 持久化（`data/cache/tg_bot_offset.json`）、离线积压丢弃、冷却限流、`telegram_sync` 审计日志与无密纯文本回复。
- **加密异地备份与远端拉取恢复**：进程内 `libcrypto.so.3` EVP `AES-256-CBC` + `HMAC-SHA256` 定时推送至 WebDAV、S3 兼容（SigV4）或 Telegram；支持本地 `.enc.json` `dry_run` 预览及 **WebDAV / S3 远端列表浏览、拉取与显式口令恢复**（`10 MiB` 上限、禁重定向、零依赖安全 UTF-8 Expat XML 解析、复用 TUN 门禁与审计记录）。

### 纵深安全与灵活部署
- **控制台安全默认**：管理端默认绑定 `127.0.0.1:20890`；`HttpOnly; SameSite=Strict` 会话、CSRF 防护、渐进式防爆破、**TOTP 2FA**（RFC 6238 + 恢复码 + `relay-cli reset-2fa`）、Fail-Closed **可信反代 SSO**（`ADMIN_TRUSTED_PROXIES`、`ADMIN_SSO_*`）、`0600` 持久化吊销列表（`data/revoked_sessions.json`，上限 **`128 KiB` / `1024` 条**，溢出自动轮换 `session_secret` 防复活），以及 `GET /api/settings` 禁用 gzip。
- **SSRF 与凭据卫生**：动态封禁 `clash_api_port`、`fetcher.py` 拦截点文件、严格校验 `TELEGRAM_BOT_TOKEN_RE` 并在报错中剔除原始 token、配置历史 diff 脱敏（含 `pre_shared_key`）及公网防内网/链路本地/CGNAT/NAT64 穿透规则。
- **全场景部署**：标准 Docker Compose、**非 root 只读加固**（`docker-compose.hardened.yml`，`10001:10001` + `read_only: true` + `cap_drop: [ALL]`）、**Linux 透明网关 TUN**（`docker-compose.tun.yml`）、一键脚本（`scripts/install.sh`）、NAS 模板（[`deploy/`](deploy/README.md)：1Panel、CasaOS、群晖、Unraid）与裸金属脚本（`scripts/baremetal.sh`）。

### 支持的订阅格式与节点协议

| 类别 | 支持项 |
| :--- | :--- |
| **上游订阅格式** | Base64 分享链接（兼容标准 / URL-safe 与缺 `=`）、明文 URI 列表、原生 `sing-box` JSON、Clash / Mihomo YAML、`file://` 本地文件 |
| **下游导出格式** | `v2rayN` Base64、Clash / Mihomo YAML、`sing-box` 1.14 JSON、Surge 5+、Loon、Shadowrocket（支持 `User-Agent` 自适应或 `?format=`） |
| **出站与落地协议** | `anytls`、`vless`（Reality / TLS + `tcp`/`ws`/`grpc`/`http`/`httpupgrade`）、`hysteria2`（`hy2` + `mport`）、`tuic`、`trojan`、`vmess`、`shadowsocks`（`ss`），以及 `socks` / `http` / `wireguard` / `uri` 出口 |
| **公网入站** | VLESS + Reality（`TCP 20820`）、可选 Hysteria2（`UDP 20821` + `mport`）、可选 VLESS+WS（`TCP 20822`）、可选 AnyTLS（`TCP 20823`）、可选 TUIC v5（`UDP 20824`）、可选 Linux TUN（`rb-tun0`） |
| **局域网入站** | `mixed`（HTTP + SOCKS5 同端口账密认证，可通过 `lan_listen` 控制监听地址） |

### Web 控制台 5 大视图

| 视图 | 主要能力 |
| :--- | :--- |
| **概览仪表盘** | 实时分层 SVG 拓扑图、速率曲线、按 `sub_id` 筛选的 90 天每日流量趋势、活跃连接审计、故障转移状态、联邦舰队卡、**Doctor 7 项体检** |
| **地区与订阅** | 订阅 URL、正则筛选、`top_n`（`1–5`）、`detour_exit`、实时解析预览、节点审查（置顶/屏蔽、单点测速、故障历史）与原子回滚 |
| **全局与账密** | 域名、Reality SNI（+ 自检）、同步间隔、`sub_custom_rules`、公网多协议开关（含 Hy2 `mport` 与防火墙模板）、**WireGuard `.conf` 导入**、**智能分流规则**、**TUN**、**TOTP 2FA**、**Bot 运维**、**加密备份同步**与**配置历史** |
| **客户端导出** | 6 格式切换、强隔离自定义订阅（`route_rule_ids`、有效期、配额、在线 IP 上限）、`/portal/<token>`、**异步多机联邦**、SVG 二维码与折叠轮换入口 |
| **证书与日志** | 8 家 DNS-01 服务商、Let's Encrypt / ZeroSSL + 泛域名、自动续期与独立 HTTPS 开关、手动上传 PEM、SSE 脱敏实时日志与关键词过滤 |

---

## 方式一：桌面客户端（Windows / macOS / Linux）

前往 [GitHub Releases](https://github.com/Alioth1017/relay-box/releases) 下载对应平台安装包及 `SHA256SUMS.txt` 校验文件。

### 1. 下载与 `SHA256SUMS.txt` 完整性校验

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

### 2. 未签名构建首次启动说明

若当前下载的安装包尚未进行平台商业代码签名：
- **macOS（`.dmg`）**：将 `relay-box.app` 拖入 `/Applications` 后，执行以下命令清除隔离属性再启动：
  ```bash
  xattr -cr /Applications/relay-box.app
  ```
- **Windows（`.exe`）**：若出现 Microsoft Defender SmartScreen 提示，点击 **「更多信息」->「仍要运行」**。
- **Linux（`.deb` / `.AppImage`）**：`.deb` 可执行 `sudo apt install ./relay-box_*.deb`；`.AppImage` 需先赋予执行权限：
  ```bash
  chmod +x ./relay-box_*.AppImage
  ./relay-box_*.AppImage
  ```

### 3. （可选）安装三平台特权 TUN 助手

系统代理模式无需提权即可使用；如需开启全局 **TUN 模式**，可在桌面端按提示安装 `relay-box-helper`：
- **macOS**：通过 `osascript` 弹窗授权安装 `io.github.alioth1017.relay-box-helper` `LaunchDaemon`。
- **Linux**：通过 `pkexec` 提权安装 `systemd` service/socket（`CAP_NET_ADMIN`）。
- **Windows**：在**管理员（Administrator）**终端执行 Wintun helper 服务安装。

> 应用内一键静默更新仅在注入 `RELAY_UPDATER_PUBKEY` 的正式签名构建中启用；未签名版本检测到新版本后将引导跳转至 GitHub Releases 下载。

---

## 方式二：Docker 容器部署（服务端网关，推荐）

### 1. 标准启动（GHCR 预构建 / 本地构建）

```bash
cp .env.example .env
# 可选：设置 ADMIN_PASSWORD，留空则自动生成随机密码至 ./data/admin_password.txt (0600)
# 仅在需局域网其他设备访问时修改 LAN_BIND_IP / ADMIN_BIND_IP

# 选项 A：拉取 GHCR 多架构预构建镜像（linux/amd64、linux/arm64）
docker compose -f docker-compose.ghcr.yml up -d

# 选项 B：本地构建启动
docker compose up -d --build

# 查看自动生成的初始密码（若未设置 ADMIN_PASSWORD）
cat data/admin_password.txt
```

浏览器访问 **`http://127.0.0.1:20890`**，登录后在「地区与订阅」添加至少 1 个地区并点击 **「保存并应用」**。

### 2. （可选）非 root 只读根文件系统加固部署

[docker-compose.hardened.yml](docker-compose.hardened.yml) 以 `10001:10001` 非 root 与只读根文件系统（`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`、`tmpfs /tmp`）运行。默认 `Dockerfile` 保持 root，确保现有 `0:0` `./data` 目录零破坏升级。

```bash
chown -R 10001:10001 ./data
docker compose -f docker-compose.hardened.yml up -d
```

### 3. （可选）Linux 透明网关 / 旁路由模式（TUN）

[docker-compose.tun.yml](docker-compose.tun.yml) **仅限 Linux 宿主机**（`network_mode: host`、`cap_drop: [ALL]`、`cap_add: [NET_ADMIN]`、`/dev/net/tun`、绑定 `ADMIN_HOST=${ADMIN_BIND_IP:-127.0.0.1}`，无 `ports:`/`sysctls:`）。

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -I DOCKER-USER -i rb-tun0 -j ACCEPT && sudo iptables -I DOCKER-USER -o rb-tun0 -j ACCEPT
docker compose -f docker-compose.tun.yml up -d
```

在 **「全局与账密」** 将 `dns_mode` 切为 `custom` 后再开启 TUN；公网 VPS 请勿随意开启 `tun_auto_route` 以防 SSH 失联。

### 4. 8 家 DNS-01 自动签发与续期 HTTPS 证书

1. 在「全局与账密」填入真实公网域名；
2. 在「证书与日志」选择 DNS 服务商（`AliDNS`、`Cloudflare`、`腾讯云`、`DNSPod`、`AWS Route53`、`华为云`、`GoDaddy` 或 `Namecheap`）并保存凭据；
3. 选择 **Let's Encrypt**（默认）或 **ZeroSSL**，按需勾选泛域名，点击 **「一键签发证书」**；
4. 自动续期每 12 小时巡检，到期前 30 天续签；签发后可独立开关订阅端与管理端 HTTPS。

```bash
./scripts/docker-issue-cert.sh --wildcard --ca zerossl --force
```

### 5. 容器常用运维命令

| 命令 | 说明 |
| :--- | :--- |
| `docker compose exec relay relay-cli sync` | 立即拉取订阅、校验配置并按需重载 `sing-box` |
| `docker compose exec relay relay-cli status` | 查看进程状态、管理后台、监听端口、生效上游、证书与订阅地址 |
| `docker compose exec relay relay-cli doctor` | 一键 **7 项体检**（配置、端口、TLS、鉴权、未鉴权 404、出口 IP、TUN） |
| `docker compose exec relay relay-cli reset-2fa` | 紧急重置 TOTP 两步验证 |
| `docker compose exec relay relay-cli healthcheck` | 容器健康检查命令（自动兼容 Setup Mode） |

---

## 方式三：跨平台裸金属部署（Linux / macOS，无需 Docker）

通过 [scripts/baremetal.sh](scripts/baremetal.sh) 直接运行同一套引擎与控制台：

```bash
./scripts/baremetal.sh install          # 创建 .venv、安装依赖、下载 sing-box
./scripts/baremetal.sh run              # 前台试运行
./scripts/baremetal.sh install-service  # 注册 Linux systemd / macOS launchd + caffeinate
./scripts/baremetal.sh doctor           # 7 项体检
```

默认将管理后台绑定至 `127.0.0.1:20890`，运行时 PID/状态/日志隔离于 `data/.runtime`。

---

## 端口说明与防火墙建议

| 端口（默认） | 协议 / 用途 | 是否映射公网 | 说明 |
| :--- | :--- | :--- | :--- |
| **TCP `20820`** | VLESS + Reality + Vision | **必须映射** | 公网代理唯一主入口，全部地区共用 |
| **UDP `20821`** | Hysteria2（QUIC/HTTP3） | **按需映射** | 默认关闭；需先有 TLS 证书并取消注释 UDP 映射。开启 `mport` 端口跳跃时请使用控制台生成的宿主机 `iptables`/`ip6tables`/`nftables` DNAT 规则（**切勿**在 Docker Compose 映射万级 UDP 端口段；bridge 模式注意 `userland-proxy: false`） |
| **TCP `20822`** | VLESS + WebSocket | **按需映射** | 默认关闭；独立 TLS 或 `127.0.0.1` 反代模式 |
| **TCP `20823`** | AnyTLS | **按需映射** | 默认关闭；需先安装 TLS 证书 |
| **UDP `20824`** | TUIC v5 | **按需映射** | 默认关闭；需先安装 TLS 证书 |
| **TCP `20880`** | 订阅 HTTP/HTTPS 服务 | **按需映射** | 仅需在公网刷新订阅或访问 `/portal/<token>` / `/fed-status` 时映射 |
| `20890` | Web 配置控制台 | **严禁直接暴露公网** | 默认仅绑定 `127.0.0.1`；建议走局域网 / VPN / 可信反代 SSO |
| `127.0.0.1:20891` | 内部 `clash_api` | **仅限回环** | 启用随机 Bearer 密钥（`clash_api.json`）；设为 `0` 可关闭 |
| `20810–20819` | 局域网 `mixed`（HTTP/SOCKS5） | **严禁映射** | 仅限可信局域网内设备使用 |

---

## 关键环境变量

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `RELAY_DATA_DIR` | `/data` / `./data` | 持久化数据目录 |
| `RELAY_RUNTIME_DIR` | `/tmp` / `data/.runtime` | 运行时 PID、状态 JSON 与滚动日志目录 |
| `SING_BOX_VERSION` | `1.14.11` | 构建镜像或裸金属安装时的 `sing-box` 版本 |
| `PUBLIC_VLESS_PORT` | `20820` | 公网 VLESS-Reality TCP 端口 |
| `PUBLIC_HY2_PORT` / `PUBLIC_WS_PORT` | `20821` / `20822` | 可选 Hy2 UDP 与 VLESS+WS TCP 端口 |
| `PUBLIC_ANYTLS_PORT` / `PUBLIC_TUIC_PORT` | `20823` / `20824` | 可选 AnyTLS TCP 与 TUIC v5 UDP 端口 |
| `SUB_PORT` / `ADMIN_PORT` | `20880` / `20890` | 订阅服务与 Web 后台端口 |
| `ADMIN_ENABLED` | `true` | 是否启用内置 Web 控制台 |
| `ADMIN_HOST` | `0.0.0.0`（容器）/ `127.0.0.1` | Web 后台进程监听地址 |
| `ADMIN_BIND_IP` / `LAN_BIND_IP` | `127.0.0.1` | Docker Compose 宿主机绑定地址 |
| `ADMIN_PASSWORD` | 空（自动生成） | 固定管理密码；留空写入 `data/admin_password.txt` |
| `ADMIN_TRUSTED_PROXIES` | 空 | 可信反代 CIDR（切勿填入 Cloudflare 公网回源 IP 段） |
| `ADMIN_SSO_USER_HEADER` / `ADMIN_SSO_ALLOWED_USERS` | 空 | Fail-Closed 反代 SSO 请求头与允许用户白名单 |
| `ADMIN_SSO_TRUST_PROTO` / `ADMIN_SSO_DISABLE_PASSWORD_LOGIN` | `false` | 可选信任 `X-Forwarded-Proto` 与仅 SSO 登录模式 |
| `ALLOW_PRIVATE_WEBHOOK` / `ALLOW_PRIVATE_BACKUP` | `false` | 按需允许内网/私有目标（元数据与后台/clash 端口永久封禁） |
| `ALLOW_PUBLIC_ADMIN_IN_TUN_MODE` | `false` | 强制允许 TUN 模式下 `ADMIN_HOST=0.0.0.0` |
| `UPDATE_CHECK_ENABLED` | `true` | 设为 `false` 禁用 GitHub Releases 更新检查 |
| `GHCR_OWNER` / `IMAGE_TAG` | `alioth1017` / `latest` | 仅 [docker-compose.ghcr.yml](docker-compose.ghcr.yml) 使用 |

---

## 测试与 CI

```bash
# 静态检查、类型校验、JS 单测与桌面端 Rust 工作区测试
uvx ruff check app scripts tests
uvx --with types-PyYAML mypy
node --test tests/wg_import.test.mjs
python3 scripts/extract_changelog.py --validate
cargo test --manifest-path desktop/Cargo.toml --workspace

# 容器内全量单元测试（真实 sing-box v1.14.11、PyYAML、segno）
docker run --rm --entrypoint python3 -v "$PWD:/app" -w /app relay-box:local -W default -m unittest discover -s tests -v

# 双 pass E2E（标准 + 10001:10001 只读加固模式）
python3 tests/e2e_smoke.py --image relay-box:local
```

- **CI**（[.github/workflows/ci.yml](.github/workflows/ci.yml)）：自动运行 `ruff`、`mypy`（39 个核心源文件）、`py_compile`、更新日志与版本一致性校验、JS 语法与 `node --test tests/wg_import.test.mjs`、Compose 校验、容器内单测、基于**锁定版本 Playwright Chromium** 的无头浏览器回归门禁（`tests/ui_smoke.py`），以及 **`python-windows-test`**（`windows-latest` 上的 Python 3.12 全量单测）。
- **桌面端 CI**（[.github/workflows/desktop-ci.yml](.github/workflows/desktop-ci.yml)）：自动检查桌面 UI 语法、`en`/`zh-CN` i18n 键一致性、零 `innerHTML` 安全门禁，并在 `ubuntu-22.04`、`macos-latest`、`windows-latest` 三平台矩阵执行 `cargo fmt`、`cargo clippy -D warnings` 与 `cargo test --manifest-path desktop/Cargo.toml --workspace`。
- **统一发布**（[.github/workflows/release.yml](.github/workflows/release.yml)）：推送 `v*` 标签自动构建推送 `linux/amd64` + `linux/arm64` GHCR 镜像、打包三平台 Tauri v2 桌面安装包、生成 `SHA256SUMS.txt` 与可选 Ed25519 更新清单（`latest.json`），并创建 GitHub Release。

---

## 安全与 Git 提交说明

以下包含密钥、虚拟环境或运行状态的文件/目录已被 `.gitignore` 排除，**切勿提交到远程仓库**：
- `.env`、`.venv/`、`data/*`（仅保留 `data/*.example.*`）
- `admin.json`、`admin_lockout.json`、`admin_password.txt`、`revoked_sessions.json`、`totp.json`、`alidns.env`、`dns_creds.json`、`notifications.json`、`backup_sync.json`、`clash_api.json`、`metrics.db*`、`auth.json`、`public_inbound.json`、`config.json`、`sub.txt`、`sub_clash.yaml`、`sub_singbox.json`、`sub_surge.conf`、`sub_loon.conf`、`share_links.txt`、`tls_state.json`、`settings.json`、`tg_bot_offset.json`、`federation/`、`certs/`、`acme/`、`cache/`、`subs/`、`logs/`、`bin/`

---

## 免责声明与许可

- 本项目仅供网络研究、个人学习与合法内网/跨境运维测试使用，请遵守当地法律法规。
- 本项目采用 [MIT License](LICENSE) 开源许可。
