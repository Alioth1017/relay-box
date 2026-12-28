<p align="center">
  <img src="assets/icon.svg" alt="relay-box icon" width="88" height="88" />
</p>

<h1 align="center">relay-box</h1>

<p align="center"><a href="README.md">English</a> | <strong>简体中文</strong> | <a href="https://alioth1017.github.io/relay-box/">项目主页</a> | <a href="CHANGELOG.md">更新日志</a></p>

<p align="center">基于 <code>sing-box</code> 的多地区中转与订阅汇聚服务：内置多协议订阅并发解析、单端口 VLESS + Reality 与可选 Hysteria2 分流、静态落地出口链式代理、8 家 DNS-01 自动 HTTPS 证书、实时流量观测与订阅配额管控，以及独立 Web 配置控制台。支持 <strong>Docker 容器</strong>（GHCR 多架构预构建镜像 / 本地构建）与 <strong>跨平台裸金属</strong>（Linux <code>systemd</code> / macOS <code>launchd</code>）部署。</p>

<p align="center">
  <a href="https://github.com/Alioth1017/relay-box/actions/workflows/ci.yml"><img src="https://github.com/Alioth1017/relay-box/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Alioth1017/relay-box/actions/workflows/docker-publish.yml"><img src="https://github.com/Alioth1017/relay-box/actions/workflows/docker-publish.yml/badge.svg" alt="Publish Docker Image" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/release-v2.2.0-0b847a" alt="Release" />
  <img src="https://img.shields.io/badge/sing--box-v1.14.9-2ea44f" alt="sing-box" />
  <img src="https://img.shields.io/badge/platform-linux%2Famd64%20%7C%20linux%2Farm64%20%7C%20macOS-informational" alt="Platform" />
</p>

---

## 架构概览

将任意一台联网主机（**Linux / macOS Intel `x86_64` / Apple Silicon `arm64` / NAS**）配置为可复用的代理中转网关：

```text
[局域网客户端] ──(mixed HTTP/SOCKS5 + 账密认证)──▶ [relay-box :20810-2081N] ──▶ [上游订阅 (+ 可选静态落地 detour)]
[公网客户端]   ──(VLESS+Reality / 可选 Hy2 UDP)──▶ [relay-box :20820 / :20821] ▶ [UUID/密码分流 + 私网防回环拦截]
[客户端订阅]   ──(HTTPS + Token + UA 自适应)─────▶ [订阅服务  :20880]       ──▶ [v2rayN / Clash & Mihomo / sing-box + 用量头]
[Web 配置后台] ──(独立端口 + 密码/CSRF 鉴权)─────▶ [管理界面  :20890]       ──▶ [回环 clash_api :20891 / 8 家 DNS 证书 / 告警]
```

**典型场景**：
- 家庭软路由 / NAS / Mac 作为统一出口网关，为局域网设备提供按地区分流的 HTTP/SOCKS5 代理，并支持针对 `auto` 流量的智能域名分流（`route_rules`）。
- 拥有一台公网入口机，通过**单个 `20820` TCP 端口**（VLESS + Reality）—— 以及可选 **`20821` UDP 端口**（Hysteria2）—— 按独立凭据分发多地区节点，并支持设置到期时间与月度流量配额。
- 在 Web 后台零手写 JSON 将上游节点链式转发至静态住宅/ISP `socks` / `http` 落地出口（`detour_exit`）。
- 定时并发拉取上游订阅并汇聚成带 Token 保护的 HTTPS 订阅，按客户端 `User-Agent` 自动下发对应格式并在上游故障时自动回退本地缓存。

---

## 核心特性

- **开箱即用，零 `docker.sock` 与外部库依赖**：单容器内置 `sing-box v1.14.9`、`acme.sh v3.1.0`、`coreutils`、`PyYAML`、`segno`（SVG 二维码）与轻量 Python `supervisor`，支持 `linux/amd64` 与 `linux/arm64`；历史速率与订阅用量直接基于内置 `sqlite3` WAL（`data/metrics.db`）。
- **并发拉取解析与容错缓存**：并发预取去重后的上游订阅 URL（上限 4 并发），支持每地区独立 `sub_url` 或共享 `default_sub_url` + 正则筛选与协议优先级排序；上游故障自动回退 `data/cache/<tag>.json`，仅在 `config.json` 发生实质变化时平滑重载 `sing-box`。
- **8 家 DNS-01 自动 HTTPS 与零停机热重载**：内置 `acme.sh`（无需额外 `acme` sidecar），白名单支持 **阿里云 AliDNS**、**Cloudflare**、**腾讯云（TC3）**、**DNSPod**、**AWS Route53**、**华为云**、**GoDaddy**、**Namecheap**。支持一键签发（默认 **Let's Encrypt** / 可切 **ZeroSSL**、可选泛域名）、到期前 30 天自动续期、手动 PEM 上传，以及订阅端 / 管理端独立 HTTPS 开关。
- **智能订阅、配额管控与强隔离分发（`v0.6`–`v0.7`）**：
  - 依据客户端 `User-Agent` 自动返回 `v2rayN` Base64、Clash/Mihomo YAML 或 `sing-box` JSON（亦支持 `?format=` 显式指定），支持 `sub_rule_template`（`minimal` / `cn_direct`），并输出 `Profile-Title`、`Content-Disposition`、`ETag` 与 `Subscription-Userinfo`。
  - 自定义下游订阅分配独立 VLESS UUID（及 Hysteria2 密码），支持设置 `expires_at` 到期时间与 `traffic_limit_gb` 月度配额；`supervisor` 自动暂停到期或超额订阅、吊销凭据并触发告警。
- **实时观测与在线切换候选节点（`v0.7`）**：
  - 仅绑定回环地址的 `experimental.clash_api`（`127.0.0.1:20891`，随机 64 位密钥存 `data/clash_api.json`）提供实时上下行速率、连接数、30 点 SVG 趋势图与延迟测速，永不直接暴露给浏览器。
  - 每地区可配置 `top_n`（`1–5`）生成 `selector` 组，在仪表盘内免重启在线切换候选上游节点。
- **进阶网络能力（`v0.8`–`v0.9`）**：
  - **静态落地出口链式代理**：支持 `socks`、`http`、**`wireguard`**（`sing-box` `endpoints`）与单条 **`uri`** 出口节点（`exit_nodes`，自动阻止回环 / 未指定 / 链路本地 / 元数据地址），按地区通过 `detour_exit` 一键串联。
  - **可选 Hysteria2 UDP 与 VLESS+WS（CDN 友好）入站**：支持 `UDP 20821`（Hysteria2）与 `VLESS + WS`（`20822` 独立 TLS 或 `127.0.0.1` 反代模式），接入多订阅隔离，并提供 SSRF 安全的 Reality SNI 自检按钮（`POST /api/probe/sni`）。
  - **智能域名分流与原生 `.srs` 规则集（`route_rules`）**：内置 9 个 SagerNet `.srs` 预设（OpenAI、Anthropic、Gemini、Netflix、Disney+、YouTube、广告拦截、国内域名/IP），支持自定义 HTTPS `.srs`/`.json` 规则集与 `"block"`（`action: reject`）。
  - **自动故障转移巡检（`v0.9`）**：经回环 `clash_api` 定时探活 `top_n > 1` 地区，连续失败后切到最快健康候选节点并保持稳定（不抖动回切），派发 `node_failover` 告警。
- **可观测性、分享与公网级安全（`v0.10`–`v1.0`）**：
  - **每日趋势、连接审计与操作审计日志**：90 天 `sub_daily_usage` 趋势图、活跃连接搜索与一键断开、有界 SSE 实时日志流（`GET /api/logs/stream`）以及自动脱敏的 500 条 SQLite 审计日志。
  - **Prometheus `/metrics` 与访客订阅状态页**：默认关闭的 Bearer Token 鉴权 Prometheus 指标端点，以及零 JS 只读 `/portal/<token>` 自助状态页。
  - **TOTP 2FA、加密异地备份与远端拉取恢复**：纯标准库 RFC 6238 两步验证（一次性恢复码 + `relay-cli reset-2fa`）、Encrypt-then-MAC（`AES-256-CBC` + `HMAC-SHA256`）定时推送至 WebDAV、S3 兼容（SigV4）或 Telegram，支持本地 `.enc.json` 上传解密与 `dry_run` 预览，并新增 **WebDAV / S3 远端加密备份浏览、拉取与恢复**（`GET /api/backup/sync/remote`、`POST /api/backup/sync/restore`，内置固定 IP SSRF 防护、禁重定向、安全 UTF-8 Expat XML 解析、`10 MiB` 上限，且强制显式输入解密口令）。
  - **订阅级差异化路由、公网精准 DNS 防护与 IPv6 `/64` 归一化**：自定义订阅支持 `route_rule_ids`（继承全部 / 禁用智能规则 / 自定义子集），通过反转规则循环保持公网智能规则恒定 `<= 50` 条（`block` 规则自动覆盖全部入站用户防绕过）；命中 `direct` 的公网规则自动前置 `action: resolve` + 私网/链路本地/CGNAT 拦截（另提供可选开关 `public_resolve_private_block`）；每日流量趋势支持轻量 `sub_id` 筛选；`sub_ip_limit` 按 IPv6 `/64` 前缀归一化防隐私地址误报。
  - **可信反代 SSO 鉴权与持久化会话吊销**：纯环境变量 Fail-Closed SSO（`ADMIN_TRUSTED_PROXIES`、`ADMIN_SSO_USER_HEADER`、`ADMIN_SSO_ALLOWED_USERS`，可选 `ADMIN_SSO_TRUST_PROTO`、`ADMIN_SSO_DISABLE_PASSWORD_LOGIN`）、Header 走私拦截、反代 HTTPS 统一判定（`Origin`、`Secure` Cookie、HSTS）、每次请求实时吊销、`POST /api/sso/login`，以及 `0600` 持久化吊销列表（`data/revoked_sessions.json`，上限 1024 条，溢出时轮换 `session_secret` 避免旧 Cookie 复活）。*安全提示*：`Cf-Access-Authenticated-User-Email` 仅可配合私网 `cloudflared` 隧道 IP 使用，切勿将 Cloudflare 公网回源 IP 段加入 `ADMIN_TRUSTED_PROXIES`。
  - **轻量多机联邦聚合（异步只读 Hub）**：支持聚合最多 16 台 `relay-box` 节点输出独立 `data/federation/` 6 格式合并订阅，内置固定 IP SSRF 防护、禁重定向、防自我环路（`X-Relay-Box-Federation: 1`）、节点级清洗、单飞异步同步（`POST /api/federation/sync` 返回 `202`、落盘前复检防已删节点复活、`.fed_sync.lock`）、`clear_metrics_token`、`truncated` 截断警示徽章、`sub_server` 默认关闭的 Bearer 鉴权 `GET /fed-status`（兼容 `v1.2.0` `/metrics`）及仪表盘舰队状态卡。
  - **可选非 root 只读加固部署（`docker-compose.hardened.yml`）**：独立 Compose 文件启用 `10001:10001`、`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true` 与 `tmpfs /tmp`（默认 `Dockerfile` 保持 root，确保现有 `0:0` `./data` 目录零破坏升级）。
  - **可选 Linux 透明网关 / 旁路由模式（`docker-compose.tun.yml`）**：独立的 Linux 专用 Compose 文件（`network_mode: host`、`cap_drop: [ALL]`、`cap_add: [NET_ADMIN]`、`/dev/net/tun`、强制绑定 `ADMIN_HOST`，不含 `ports:`/`sysctls:`），配备 3 重环境门禁、强制 `dns_mode="custom"` 及仅限 `in-tun` 的 `hijack-dns`（不支持 macOS/Windows Docker Desktop）。
  - **Telegram Bot 双向运维（未发布 `v2.2.0` 特性）**：运行于 `supervisor` 的默认关闭私聊运维 Bot（`/status`、`/doctor`、`/usage`、`/sync`、`/help`），支持可选独立 `bot_ops_token`（避免多节点联邦 `409 Conflict`）、纯数字 ID 白名单、`0600` 偏移持久化（`data/cache/tg_bot_offset.json`）、冷却/限流与纯文本零密钥输出。
  - **结构化客户端分流、Hy2 端口跳跃与 WG `.conf` 导入（`v2.2.0` 未发布）**：支持最多 100 条结构化 `sub_custom_rules`（`domain`/`domain_suffix`/`domain_keyword`/`ip_cidr` × `proxy`/`direct`/`reject`），统一编译至 Clash、`sing-box`、Surge 与 Loon；支持单连续区间 Hysteria2 端口跳跃（`mport`）及只读 IPv4+IPv6 防火墙模板（*切勿在 Docker Compose 映射万级 UDP 端口段；bridge 模式注意 `userland-proxy: false`*）；纯前端解析导入 WireGuard `.conf`（`app/web/js/wg_import.mjs`）；首页原地升级分层实时 SVG 拓扑图；CI 新增锁定版本 Playwright 无头浏览器回归门禁（`tests/ui_smoke.py`）。
  - **一键安装与生态模板**：提供 [`scripts/install.sh`](scripts/install.sh)（`--mode docker|baremetal`）与 [`deploy/`](deploy/README.md) 下的 **1Panel**、**CasaOS**、**群晖**、**Unraid** 部署模板。
- **SSRF 防护 Webhook 告警（`v0.6`）**：支持 **Telegram**、**Bark**、**飞书**、**企业微信**、**钉钉** 与自定义 Bearer **Webhook**，具备事件开关、冷却防抖、默认强制 HTTPS、禁重定向以及私网 / 元数据 / CGNAT IP 拦截。
- **默认收口的安全边界**：管理后台独立端口默认仅绑定 `127.0.0.1:20890`；密码登录 + `HttpOnly; SameSite=Strict` 会话 + CSRF 校验 + 渐进式防暴力破解锁定、公网入站拒绝私网 / 链路本地 / CGNAT IP、`cap_drop: ALL`、`no-new-privileges: true` 及日志敏感信息自动脱敏。Reality 私钥与 `clash_api` 密钥永不下发前端。

### 支持的订阅格式与节点协议

| 类别 | 支持项 |
| :--- | :--- |
| **上游订阅格式** | Base64 分享链接（兼容标准 / URL-safe 与缺 `=`）、明文 URI 列表、原生 `sing-box` JSON、Clash / Mihomo YAML、`file://` 本地文件 |
| **下游导出格式** | `v2rayN` Base64（`sub.txt`）、Clash / Mihomo YAML（`sub_clash.yaml`）、`sing-box` JSON（`sub_singbox.json`），支持按 `User-Agent` 自动识别或 `?format=` 指定 |
| **出站协议** | `anytls`、`vless`（Reality / TLS + `tcp` / `ws` / `grpc` / `http` / `httpupgrade`）、`hysteria2`（`hy2`）、`tuic`、`trojan`、`vmess`、`shadowsocks`（`ss`，SIP002 & 旧版 Base64），以及静态 `socks` / `http` 落地出口 |
| **公网入站** | VLESS + Reality + Vision（`TCP 20820`）、可选 Hysteria2（`UDP 20821`，需先安装 TLS 证书） |
| **局域网入站** | `mixed`（HTTP + SOCKS5 同端口，带账密认证，可通过 `lan_listen` 控制监听地址） |

### Web 控制台 5 大视图

| 视图 | 主要能力 |
| :--- | :--- |
| **概览仪表盘** | 运行模式 / 进程 PID、实时上下行速率与 30 点 SVG 趋势图、端口连通性、TLS 证书剩余天数、`top_n` 候选节点在线切换、生效上游表与 **Doctor 6 项体检** |
| **地区与订阅** | 可视化增删地区、订阅 URL、正则筛选、`top_n`（`1–5`）候选数量、`detour_exit` 绑定、**测试解析预览**、原子保存与失败自动回滚 |
| **全局与账密** | 域名、Reality SNI、同步间隔、`sub_rule_template`、`clash_api_port`、可选 **Hysteria2** 参数、**静态落地出口**、**智能域名分流**、局域网 `mixed` 认证账密 |
| **客户端导出** | 多格式切换（`v2rayN` / `Clash` / `sing-box`）、自定义下游订阅（支持**到期时间与月度流量配额**）、一键复制、**SVG 二维码** 与默认折叠的高危轮换入口 |
| **证书与日志** | 8 家 DNS-01 服务商、一键签发（**Let's Encrypt** / **ZeroSSL** + 泛域名）、自动续期与独立 HTTPS 开关、**Webhook 告警**、手动上传 PEM、实时脱敏日志与关键词过滤 |

---

## 方式一：Docker 容器部署（推荐）

### 1. 准备环境变量并启动

```bash
cp .env.example .env
# 可选：在 .env 中设置 ADMIN_PASSWORD=你的密码，留空则自动生成随机密码到 ./data/admin_password.txt (0600)
# 若需在局域网其他设备访问代理/后台，按需将 LAN_BIND_IP / ADMIN_BIND_IP 设为宿主机局域网 IP
# 如后续开启 Hysteria2 UDP 入站，取消注释 docker-compose*.yml 中的 PUBLIC_HY2_PORT UDP 端口映射

# 选项 A：直接拉取 GHCR 多架构预构建镜像（linux/amd64、linux/arm64）
docker compose -f docker-compose.ghcr.yml up -d
# 如使用 fork 仓库或锁定版本，可在 .env 中设置 GHCR_OWNER 与 IMAGE_TAG

# 选项 B：本地构建启动
docker compose up -d --build

# 若未手动设置 ADMIN_PASSWORD，查看自动生成的初始后台密码：
cat data/admin_password.txt
```

浏览器打开 **`http://127.0.0.1:20890`**（或你设置的 `ADMIN_BIND_IP:20890`），登录后进入「地区与订阅」填入至少 1 个地区的订阅 URL 并点击 **「保存并应用」**，容器将自动完成校验并拉起 `sing-box` 与订阅服务。

> **偏好文件初始化**：也可先 `cp data/settings.example.json data/settings.json && chmod 600 data/settings.json` 编辑后再启动。

### 2. （可选）8 家 DNS-01 自动签发与续期 HTTPS 证书

`relay-box` 已内置 `acme.sh`，**无需再启动单独的 `acme` sidecar 容器**：

1. 在 Web 后台「全局与账密」填写你的真实公网域名（可选修改 `acme_email`，若保留占位邮箱签发时会自动回退为 `admin@<域名>`）；
2. 在「证书与日志」选择 DNS 服务商（`AliDNS`、`Cloudflare`、`腾讯云`、`DNSPod`、`AWS Route53`、`华为云`、`GoDaddy` 或 `Namecheap`）并保存 API 凭据；
3. 选择 **Let's Encrypt**（默认）或 **ZeroSSL**，按需勾选泛域名（`*.example.com`），点击 **「一键签发证书」**；
4. **到期自动续期**（默认开启）会每 12 小时检查一次，在证书剩余有效期 ≤ 30 天时自动续期；签发后可分别开关订阅端与管理端 HTTPS。

也可以通过命令行调用运行中的 `relay` 容器签发，或在 Web 后台直接粘贴上传 `fullchain.pem` / `privkey.pem`：

```bash
./scripts/docker-issue-cert.sh
# 同时签发通配符证书、切换 CA 或强制续期：
./scripts/docker-issue-cert.sh --wildcard --ca zerossl --force
```

### 3. 容器常用运维命令

| 命令 | 说明 |
| :--- | :--- |
| `docker compose exec relay relay-cli sync` | 立即拉取订阅、校验配置并按需重载 `sing-box`（支持 `--force-reload` / `--no-reload`） |
| `docker compose exec relay relay-cli status` | 查看进程状态、管理后台、监听端口、当前生效上游、证书与订阅地址 |
| `docker compose exec relay relay-cli doctor` | 一键 6 项自检（配置语法、进程端口、TLS 证书、订阅鉴权、未鉴权拦截、代理出口 IP） |
| `docker compose exec relay relay-cli healthcheck` | Docker 健康检查命令（自动兼容 Setup Mode） |
| `docker compose restart relay` | 重启中转容器 |

> **macOS 宿主机防休眠提醒**：若容器运行在 macOS（Docker Desktop / OrbStack / Colima）上，容器内无法阻止宿主机休眠，请在系统设置中关闭自动睡眠，或在宿主机运行 `caffeinate -s`。

### 4. （可选）非 root 只读根文件系统加固部署

使用独立的 [docker-compose.hardened.yml](docker-compose.hardened.yml) 以非 root 用户（`10001:10001`）与只读根文件系统（`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`、`tmpfs /tmp`）运行。默认 `Dockerfile` 保持 root 运行，确保现有 `0:0` 属主 `./data` 目录与 `docker-compose.tun.yml` 零破坏升级。

从存量 root 属主 `./data` 目录切换前执行一次迁移命令：

```bash
chown -R 10001:10001 ./data
docker compose -f docker-compose.hardened.yml up -d
```

### 5. （可选）Linux 透明网关 / 旁路由模式（TUN）

使用独立的 [docker-compose.tun.yml](docker-compose.tun.yml) 部署，**仅支持 Linux 宿主机**（不支持 Docker Desktop macOS/Windows）。该文件采用 `network_mode: host`、`cap_drop: [ALL]`、`cap_add: [NET_ADMIN]`、`/dev/net/tun`，显式绑定 `ADMIN_HOST=${ADMIN_BIND_IP:-127.0.0.1}` 且不包含 `ports:` 与 `sysctls:`。

Linux 宿主机一次性前置配置（2 行）：

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -I DOCKER-USER -i rb-tun0 -j ACCEPT && sudo iptables -I DOCKER-USER -o rb-tun0 -j ACCEPT
docker compose -f docker-compose.tun.yml up -d
```

启动后在后台 **「全局与账密 → 透明网关 (TUN)」** 中将 `dns_mode` 切换为 `custom` 再启用。公网 VPS 请勿随意开启 `tun_auto_route`，以免导致 SSH 失联。

---

## 方式二：跨平台裸金属部署（无需 Docker，Linux / macOS）

复用同一套订阅解析引擎、Web 配置控制台与 `supervisor`，通过 [scripts/baremetal.sh](scripts/baremetal.sh) 在 **Linux（`systemd`）** 或 **macOS（`launchd` + `caffeinate`）** 上直接运行：

```bash
# 1. 创建 .venv、安装 requirements.txt、下载对应平台/架构的 sing-box 并初始化目录
./scripts/baremetal.sh install

# 2. 前台试运行
./scripts/baremetal.sh run

# 3. 安装并启动系统常驻服务（Linux: systemd，macOS: launchd + caffeinate）
./scripts/baremetal.sh install-service
```

裸金属默认安全策略：
- Web 管理后台默认仅监听 `ADMIN_HOST=127.0.0.1`（`ADMIN_PORT=20890`），可在 `data/baremetal.env` 中按需调整。
- 进程 PID、状态与滚动日志默认隔离在 `RELAY_RUNTIME_DIR`（默认 `data/.runtime`），避免污染 `/tmp`。
- 如需限制局域网 `mixed` 端口监听地址，可在 `settings.json` 中设置可选字段 `lan_listen`（默认 `0.0.0.0`）。

常用运维命令：

```bash
./scripts/baremetal.sh status            # 查看状态与订阅地址
./scripts/baremetal.sh doctor            # 6 项自检
./scripts/baremetal.sh sync --reload     # 手动同步订阅并重载
./scripts/baremetal.sh logs 200          # 实时查看滚动日志
./scripts/baremetal.sh restart           # 重启常驻服务（另支持 start / stop）
./scripts/baremetal.sh uninstall-service # 卸载常驻服务
```

---

## 端口说明与防火墙建议

| 端口（默认） | 协议 / 用途 | 是否映射公网 | 说明 |
| :--- | :--- | :--- | :--- |
| **TCP `20820`** | VLESS + Reality + Vision | **必须映射** | 公网代理唯一主入口，全部地区共用 |
| **UDP `20821`** | Hysteria2（QUIC/HTTP3） | **按需映射** | 默认关闭；安装 TLS 证书后在「全局与账密」开启，并取消注释 Compose 中的 UDP 映射 |
| **TCP `20880`** | 订阅 HTTP/HTTPS 服务 | **按需映射** | 仅需在公网刷新客户端订阅时映射 |
| `20890` | Web 配置控制台 | **严禁直接暴露公网** | 默认仅绑定 `127.0.0.1`；内网访问按需改为局域网 IP |
| `20891` | 内部 `clash_api` | **仅限回环** | 严格绑定 `127.0.0.1` 并启用随机 Bearer 密钥（`clash_api.json`）；设为 `0` 可关闭 |
| `20810–20819` | 局域网 `mixed`（HTTP/SOCKS5） | **严禁映射** | 仅限局域网内设备使用 |

---

## 关键环境变量与目录说明

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `RELAY_DATA_DIR` | `/data`（容器）/ `./data`（裸金属） | 持久化数据目录 |
| `RELAY_RUNTIME_DIR` | `/tmp`（容器）/ `data/.runtime`（裸金属） | 运行时 PID、状态 JSON 与滚动日志目录 |
| `SING_BOX_VERSION` | `1.14.9` | 构建镜像或裸金属安装时的 `sing-box` 版本 |
| `PUBLIC_VLESS_PORT` | `20820` | 公网 VLESS-Reality TCP 端口 |
| `PUBLIC_HY2_PORT` | `20821` | 可选 Hysteria2 UDP 端口（需与 `settings.json` 及 Compose 映射一致） |
| `SUB_PORT` | `20880` | 订阅服务端口 |
| `ADMIN_ENABLED` | `true` | 是否启用内置 Web 配置控制台 |
| `ADMIN_HOST` | `0.0.0.0`（容器内）/ `127.0.0.1`（裸金属） | Web 后台进程监听地址 |
| `ADMIN_BIND_IP` | `127.0.0.1` | Docker Compose 宿主机端口绑定地址（后台） |
| `LAN_BIND_IP` | `127.0.0.1` | Docker Compose 宿主机端口绑定地址（局域网代理） |
| `ADMIN_PORT` | `20890` | Web 配置控制台端口 |
| `ADMIN_PASSWORD` | 空（自动生成） | 固定管理后台密码；留空则写入 `data/admin_password.txt` |
| `ALLOW_PRIVATE_WEBHOOK` | `false` | 仅在确需向内网/私有地址推送 Webhook 告警时设为 `true` |
| `UPDATE_CHECK_ENABLED` | `true` | 设为 `false` 可禁用管理后台对 GitHub Releases 的更新检查 |
| `GHCR_OWNER` / `IMAGE_TAG` | `alioth1017` / `latest` | 仅 [docker-compose.ghcr.yml](docker-compose.ghcr.yml) 使用 |

---

## 测试与自动化发布

### 运行测试

```bash
# 宿主机单元测试（若未安装 PyYAML / segno 或 sing-box，对应断言会自动跳过）
python3 -m unittest discover -s tests -v

# 容器内完整单元测试（含 Clash YAML、SVG 二维码与 Linux sing-box check）
docker run --rm --entrypoint python3 -v "$PWD:/app" -w /app relay-box:local -W default -m unittest discover -s tests -v
```

### CI 与 GHCR 多架构镜像发布

- **CI**（[.github/workflows/ci.yml](.github/workflows/ci.yml)）：推送 `main` 或发起 PR 时自动执行 Python / Shell / JS 语法检查、Compose 配置校验、Docker 镜像构建与容器内全量单元测试。
- **自动发布镜像**（[.github/workflows/docker-publish.yml](.github/workflows/docker-publish.yml)）：推送 `v*` 语义化标签（会自动注入 `RELAY_VERSION` 并创建 GitHub Release）或在 Actions 页面手动触发，会自动构建并推送 `linux/amd64` + `linux/arm64` 镜像至 `ghcr.io/<owner>/relay-box`。首次发布后请在 GitHub **Packages → `relay-box` → Package settings** 将可见性设为 **Public**。

---

## 安全与 Git 提交说明

以下包含密钥、虚拟环境或运行状态的文件/目录已被 `.gitignore` 排除，**切勿提交到远程仓库**：
- `.env`、`.venv/`、`data/*`（仅保留 `data/settings.example.json`、`data/alidns.env.example` 与 `data/baremetal.env.example`）
- `data/baremetal.env`、`data/.runtime/`
- `admin.json`、`admin_lockout.json`、`admin_password.txt`、`alidns.env`、`dns_creds.json`、`notifications.json`、`clash_api.json`、`metrics.db`、`metrics.db-wal`、`metrics.db-shm`、`auth.json`、`public_inbound.json`、`config.json`、`sub.txt`、`sub_clash.yaml`、`sub_singbox.json`、`share_links.txt`、`tls_state.json`、`settings.json`、`certs/`、`acme/`、`cache/`、`subs/`、`logs/`、`bin/`

---

## 免责声明与许可

- 本项目仅供网络研究、个人学习与合法内网/跨境运维测试使用，请遵守当地法律法规。
- 本项目采用 [MIT License](LICENSE) 开源许可。
