# relay-box

[English](README.md) | **简体中文**

基于 `sing-box` 的多地区中转与订阅汇聚服务：内置多协议订阅解析、单端口 VLESS + Reality 分流、AliDNS 自动 HTTPS 证书与独立 Web 配置控制台。支持 **Docker 容器**（GHCR 多架构预构建镜像 / 本地构建）与 **跨平台裸金属**（Linux `systemd` / macOS `launchd`）部署。

[![CI](https://github.com/Alioth1017/relay-box/actions/workflows/ci.yml/badge.svg)](https://github.com/Alioth1017/relay-box/actions/workflows/ci.yml)
[![Publish Docker Image](https://github.com/Alioth1017/relay-box/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/Alioth1017/relay-box/actions/workflows/docker-publish.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![sing-box](https://img.shields.io/badge/sing--box-v1.14.9-2ea44f)
![Platform](https://img.shields.io/badge/platform-linux%2Famd64%20%7C%20linux%2Farm64%20%7C%20macOS-informational)

---

## 架构概览

将任意一台联网主机（**Linux / macOS Intel `x86_64` / Apple Silicon `arm64` / NAS**）配置为可复用的代理中转网关：

```text
[局域网客户端] ──(mixed HTTP/SOCKS5 + 账密认证)──▶ [relay-box :20810-2081N] ──▶ [上游订阅节点 (多协议)]
[公网客户端]   ──(VLESS + Reality + Vision)───────▶ [relay-box :20820]       ──▶ [按地区 UUID 自动分流]
[v2rayN 订阅]  ──(HTTPS + Token 路径鉴权)─────────▶ [订阅服务  :20880]
[Web 配置后台] ──(独立端口 + 密码/CSRF 鉴权)───────▶ [管理界面  :20890]       ──▶ [零手写 JSON / 预览 / 导出]
```

**典型场景**：
- 家庭软路由 / NAS / Mac 作为统一出口网关，为局域网设备提供按地区分流的 HTTP/SOCKS5 代理。
- 拥有一台公网入口机，通过**单个 `20820` 端口**（VLESS + Reality）配合多地区 UUID 统一分发各地区上游节点。
- 定时拉取上游订阅并自动汇总成一条带 Token 路径保护的 `v2rayN` HTTPS 订阅，上游故障自动回退本地缓存。

---

## 核心特性

- **开箱即用，零 `docker.sock` 依赖**：单容器内置 `sing-box v1.14.9`、`acme.sh v3.1.0`（`dns_ali`）、`coreutils`、`PyYAML`、`segno`（SVG 二维码）与轻量 Python `supervisor`，支持 `linux/amd64` 与 `linux/arm64`。
- **直接解析上游订阅**：支持每地区独立 `sub_url`，也支持 `default_sub_url` + `node_regex` / `exclude_regex` 正则筛选与协议优先级排序。
- **容错缓存与平滑重载**：上游订阅拉取失败自动回退至 `data/cache/<tag>.json`；仅当 `config.json` 发生实质变化时才优雅重启 `sing-box`。
- **内置 AliDNS HTTPS 与零停机热重载**：`relay-box` 自身已集成 `acme.sh`（无需额外 `acme` sidecar 容器）。支持 Web 后台一键签发（默认 **Let's Encrypt** / 可切 **ZeroSSL**、可选泛域名）、到期前 30 天自动续期以及手动粘贴上传 PEM，`sub_server` 每 5 秒检测变动自动热生效。
- **Web 配置控制台（默认 `:20890`）**：
  - 内置 **简体中文 / English** 一键切换（登录页与顶栏均支持，后端 API 提示与 Doctor 体检同步本地化）。
  - 首次未配置 `data/settings.json` 时自动进入 **引导模式（Setup Mode）**，浏览器完成初始化即可自动拉起中转与订阅服务。
  - **强安全边界**：独立端口默认仅绑定 `127.0.0.1`；密码登录 + `HttpOnly; SameSite=Strict` 会话 + CSRF 校验 + 登录限流；Reality 私钥永不下发前端。

### 支持的订阅格式与节点协议

| 类别 | 支持项 |
| :--- | :--- |
| **订阅格式** | Base64 分享链接（兼容标准 / URL-safe 与缺 `=`）、明文 URI 列表、原生 `sing-box` JSON、Clash / Mihomo YAML、`file://` 本地文件 |
| **出站协议** | `anytls`、`vless`（Reality / TLS + `tcp` / `ws` / `grpc` / `http` / `httpupgrade`）、`hysteria2`（`hy2`）、`tuic`、`trojan`、`vmess`、`shadowsocks`（`ss`，SIP002 & 旧版 Base64） |
| **公网入站** | VLESS + Reality + Vision（单端口按用户 UUID 分流至各地区或自动测速） |
| **局域网入站** | `mixed`（HTTP + SOCKS5 同端口，带账密认证，可通过 `lan_listen` 控制监听地址） |

### Web 控制台 5 大视图

| 视图 | 主要能力 |
| :--- | :--- |
| **概览仪表盘** | 运行模式 / 进程 PID、监听端口连通性、TLS 证书剩余天数、最近同步状态、当前生效上游表、一键 **Doctor 6 项体检** |
| **地区与订阅** | 可视化增删地区、订阅 URL 与正则配置、**测试解析预览**、事务安全保存与失败自动回滚 |
| **全局与账密** | 域名、Reality SNI、同步间隔、局域网 `mixed` 认证账密与公网端口配置 |
| **客户端导出** | 一键复制订阅链接 / 分享链接、**SVG 二维码**、订阅 Token 与公网 UUID 安全轮换 |
| **证书与日志** | AliDNS RAM 凭据配置、一键签发证书（**Let's Encrypt** / **ZeroSSL** + 泛域名）、自动续期开关、手动上传 `fullchain.pem` / `privkey.pem`、实时脱敏日志与关键词过滤 |

---

## 方式一：Docker 容器部署（推荐）

### 1. 准备环境变量并启动

```bash
cp .env.example .env
# 可选：在 .env 中设置 ADMIN_PASSWORD=你的密码，留空则自动生成随机密码到 ./data/admin_password.txt (0600)
# 若需在局域网其他设备访问代理/后台，按需将 LAN_BIND_IP / ADMIN_BIND_IP 设为宿主机局域网 IP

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
>
> **从 macOS 原生版迁移**：将根目录原有的 `auth.json`、`public_inbound.json` 与 `certs/` 复制到 `data/` 下，容器会保留原有 Reality 密钥、UUID 与订阅 Token，下游客户端无需重新导入。

### 2. （可选）AliDNS 自动签发与续期 HTTPS 证书

`relay-box` 已内置 `acme.sh`，**无需再启动单独的 `acme` sidecar 容器**：

1. 在 Web 后台「全局与账密」填写你的真实公网域名（可选修改 `acme_email`，若保留占位邮箱签发时会自动回退为 `admin@<域名>`）；
2. 在「证书与日志」保存阿里云 RAM 凭据（`Ali_Key` / `Ali_Secret`）；
3. 选择 **Let's Encrypt**（默认）或 **ZeroSSL**，按需勾选泛域名（`*.example.com`），点击 **「一键签发证书」**；
4. **到期自动续期**（默认开启）会每 12 小时检查一次，在证书剩余有效期 ≤ 30 天时自动续期。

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

## 方式三：macOS 原生部署（旧版 `v2rayN` SQLite 同步）

仓库根目录保留了原有的 `v2rayN` SQLite 同步脚本（`relay.sh`、`sync_from_v2rayn.py`、`sub_server.py`、`issue_cert.sh`、`reload_tls.sh`），行为不变：

```bash
chmod +x relay.sh issue_cert.sh reload_tls.sh sub_server.py sync_from_v2rayn.py
./relay.sh init
./relay.sh install-sing-box
./relay.sh sync
./relay.sh install-services
./relay.sh status
```

常用运维：`./relay.sh sync --reload`、`./relay.sh doctor`、`./relay.sh issue-cert [--wildcard]`、`./relay.sh restart`、`./relay.sh uninstall-services`。

---

## 端口说明与防火墙建议

| 端口（默认） | 协议 / 用途 | 是否映射公网 | 说明 |
| :--- | :--- | :--- | :--- |
| **TCP `20820`** | VLESS + Reality + Vision | **必须映射** | 公网代理唯一入口，全部地区共用 |
| **TCP `20880`** | 订阅 HTTP/HTTPS 服务 | **按需映射** | 仅需在公网刷新 `v2rayN` 订阅时映射 |
| `20890` | Web 配置控制台 | **严禁直接暴露公网** | 默认仅绑定 `127.0.0.1`；内网访问按需改为局域网 IP |
| `20810–20819` | 局域网 `mixed`（HTTP/SOCKS5） | **严禁映射** | 仅限局域网内设备使用 |

---

## 关键环境变量与目录说明

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `RELAY_DATA_DIR` | `/data`（容器）/ `./data`（裸金属） | 持久化数据目录 |
| `RELAY_RUNTIME_DIR` | `/tmp`（容器）/ `data/.runtime`（裸金属） | 运行时 PID、状态 JSON 与滚动日志目录 |
| `SING_BOX_VERSION` | `1.14.9` | 构建镜像或裸金属安装时的 `sing-box` 版本 |
| `ADMIN_ENABLED` | `true` | 是否启用内置 Web 配置控制台 |
| `ADMIN_HOST` | `0.0.0.0`（容器内）/ `127.0.0.1`（裸金属） | Web 后台进程监听地址 |
| `ADMIN_BIND_IP` | `127.0.0.1` | Docker Compose 宿主机端口绑定地址（后台） |
| `LAN_BIND_IP` | `127.0.0.1` | Docker Compose 宿主机端口绑定地址（局域网代理） |
| `ADMIN_PORT` | `20890` | Web 配置控制台端口 |
| `ADMIN_PASSWORD` | 空（自动生成） | 固定管理后台密码；留空则写入 `data/admin_password.txt` |
| `UPDATE_CHECK_ENABLED` | `true` | 设为 `false` 可禁用管理后台对 GitHub Releases 的更新检查 |
| `GHCR_OWNER` / `IMAGE_TAG` | `alioth1017` / `latest` | 仅 [docker-compose.ghcr.yml](docker-compose.ghcr.yml) 使用 |

---

## 测试与自动化发布

### 运行测试

```bash
# 宿主机单元测试（若未安装 PyYAML / segno 或 sing-box，对应断言会自动跳过）
python3 -m unittest discover -s tests -v

# 容器内完整单元测试（含 Clash YAML、SVG 二维码与 Linux sing-box check）
docker run --rm --entrypoint python3 -v "$PWD/tests:/opt/relay-box/tests:ro" relay-box:local -m unittest discover -s tests -v
```

### CI 与 GHCR 多架构镜像发布

- **CI**（[.github/workflows/ci.yml](.github/workflows/ci.yml)）：推送 `main` 或发起 PR 时自动执行 Python / Shell / JS 语法检查、Compose 配置校验、Docker 镜像构建与容器内全量单元测试。
- **自动发布镜像**（[.github/workflows/docker-publish.yml](.github/workflows/docker-publish.yml)）：推送 `v*` 语义化标签（会自动注入 `RELAY_VERSION` 并创建 GitHub Release）或在 Actions 页面手动触发，会自动构建并推送 `linux/amd64` + `linux/arm64` 镜像至 `ghcr.io/<owner>/relay-box`。首次发布后请在 GitHub **Packages → `relay-box` → Package settings** 将可见性设为 **Public**。

---

## 安全与 Git 提交说明

以下包含密钥、虚拟环境或运行状态的文件/目录已被 `.gitignore` 排除，**切勿提交到远程仓库**：
- `.env`、`.venv/`、`data/*`（仅保留 `data/settings.example.json`、`data/alidns.env.example` 与 `data/baremetal.env.example`）
- `data/baremetal.env`、`data/.runtime/`
- `admin.json`、`admin_password.txt`、`alidns.env`、`auth.json`、`public_inbound.json`、`config.json`、`sub.txt`、`share_links.txt`、`settings.json`、`certs/`、`logs/`、`bin/`

---

## 免责声明与许可

- 本项目仅供网络研究、个人学习与合法内网/跨境运维测试使用，请遵守当地法律法规。
- 本项目采用 [MIT License](LICENSE) 开源许可。
