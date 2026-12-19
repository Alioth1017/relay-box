# relay-box

基于 `sing-box` 的多地区中转与订阅汇聚服务：支持 Docker 容器（本地构建 / GHCR 多架构镜像）与跨平台裸金属部署（Linux `systemd` / macOS `launchd`），内置多协议订阅解析、单端口 VLESS-Reality 分流、AliDNS 自动 HTTPS 与独立 Web 配置控制台。

将任意一台联网机器（**Linux / macOS Intel `x86_64` / Apple Silicon `arm64` / NAS**）配置为可复用的代理中转机：

```text
[局域网客户端] ──(mixed HTTP/SOCKS5 + 账密认证)──▶ [中转机 :20810-2081N] ──▶ [上游订阅节点 (多协议)]
[公网客户端]   ──(VLESS + Reality + Vision)───────▶ [中转机 :20820]       ──▶ [自动分流到各地区节点]
[v2rayN 订阅]  ──(HTTPS + Token 路径鉴权)─────────▶ [订阅服务 :20880]
[Web 配置后台] ──(独立端口 + 密码/CSRF 鉴权)───────▶ [管理界面 :20890]     ──▶ [零手写 JSON / 预览 / 导出]
```

## 特性

- **Docker 容器化开箱即用**：内置 `sing-box v1.14.9`、`PyYAML`、`segno`（SVG 二维码）与轻量 Python `supervisor`，支持 `linux/amd64` 与 `linux/arm64`，零 `docker.sock` 依赖。
- **独立 Web 配置控制台（`:20890`）**：
  - **首次引导模式（Setup Mode）**：未创建 `data/settings.json` 时容器不退出，直接打开浏览器即可完成初始化并自动启动中转。
  - **5 大视图**：概览仪表盘（含 6 项一键 `Doctor` 体检）、地区与订阅管理（含**测试解析预览**与事务安全保存/回滚）、全局与局域网账密、客户端导出（含 SVG 二维码与 Token/UUID 轮换）、TLS 证书（AliDNS 凭据 + 手动 PEM 上传热生效）与实时脱敏日志。
  - **强安全边界**：独立端口绑定 `ADMIN_BIND_IP`（默认 `127.0.0.1`），绝不与 `:20880` 订阅端口混用；密码登录 + `HttpOnly; SameSite=Strict` 会话 + CSRF 校验 + 登录限流；Reality 私钥永不下发前端。
- **直接解析上游订阅链接**：支持 **每地区独立 `sub_url`**（也支持 `default_sub_url` + `node_regex` 正则筛选），完全解耦本地 `v2rayN`。
- **全格式与全协议支持**：
  - 订阅格式：Base64 分享链接（兼容标准/URL-safe 与缺 `=`）、明文 URI 列表、原生 `sing-box` JSON、Clash/Mihomo YAML、`file://` 本地文件。
  - 节点协议：`anytls`、`vless`（Reality / TLS + tcp/ws/grpc/http/httpupgrade）、`hysteria2` / `hy2`、`tuic`、`trojan`、`vmess`、`shadowsocks` / `ss`（SIP002 & 旧版 Base64）。
- **容错缓存与 TLS 热重载**：上游订阅故障自动回退至 `/data/cache/<tag>.json`；仅当 `config.json` 哈希变化时才优雅重启 `sing-box`；`sub_server` 每 5 秒检测证书变动自动热重载。

---

## 方式一：Docker 容器部署（推荐）

### 1. 零手写 JSON 启动（Web 引导模式）

```bash
cp .env.example .env
# 可选：在 .env 中设置 ADMIN_PASSWORD=你的密码，或留空自动生成随机密码到 ./data/admin_password.txt
# 若需在局域网其他设备访问代理/后台，按需将 LAN_BIND_IP / ADMIN_BIND_IP 设为宿主机局域网 IP

# 选项 A：本地构建启动
docker compose up -d --build

# 选项 B：直接拉取 GHCR 多架构预构建镜像（amd64 / arm64）
docker compose -f docker-compose.ghcr.yml up -d
# 如使用 fork 仓库或指定版本，可在 .env 中设置 GHCR_OWNER 与 IMAGE_TAG

# 查看自动生成的初始后台密码（若未在 .env 指定 ADMIN_PASSWORD）：
cat data/admin_password.txt
```

浏览器打开 **`http://127.0.0.1:20890`**（或你设置的 `ADMIN_BIND_IP:20890`），登录后在「地区与订阅」填入各地区订阅 URL 并点击 **「保存并应用」**，容器将自动完成校验并拉起 `sing-box` 与订阅服务。

> **若更偏好配置文件初始化**：也可先 `cp data/settings.example.json data/settings.json && chmod 600 data/settings.json` 并编辑后启动。
>
> **从 macOS 原生版迁移**：将根目录原有的 `auth.json`、`public_inbound.json` 与 `certs/` 复制到 `data/` 下，容器启动后会保留原有 Reality 密钥、UUID 与订阅 Token，下游客户端无需重新导入。

### 2. （可选）签发并自动续期 HTTPS 订阅证书（AliDNS）

在 Web 后台「证书与日志」页面填写阿里云 RAM 凭据（或在 `data/alidns.env` 中配置 `Ali_Key` / `Ali_Secret`）后，在宿主机执行：

```bash
./scripts/docker-issue-cert.sh
# 如需同时签发通配符证书（*.example.com）：
./scripts/docker-issue-cert.sh --wildcard
```

也可直接在 Web 后台「证书与日志」手动粘贴上传 `fullchain.pem` 与 `privkey.pem`，`sub_server` 会在约 5 秒内自动热生效。

### 3. 容器常用运维命令

| 命令 | 说明 |
| :--- | :--- |
| `docker compose exec relay relay-cli sync` | 立即拉取上游订阅、校验配置并按需重载 `sing-box`（可加 `--force-reload` 或 `--no-reload`） |
| `docker compose exec relay relay-cli status` | 查看进程状态、管理后台、监听端口、当前生效上游、证书与订阅地址 |
| `docker compose exec relay relay-cli doctor` | 一键 6 项自检（配置语法、进程端口、TLS 证书、订阅鉴权、未鉴权拦截、代理出口 IP） |
| `docker compose exec relay relay-cli healthcheck` | Docker 健康检查命令（自动兼容 Setup Mode） |
| `docker compose restart relay` | 重启中转容器 |

### 4. macOS 宿主机防休眠提醒

若容器运行在 macOS（Docker Desktop / OrbStack / Colima）上，容器内无法阻止宿主机休眠，请确保在 macOS 系统设置中关闭自动睡眠，或在宿主机运行 `caffeinate -s`。

---

## 方式二：跨平台裸金属部署（无需 Docker，Linux / macOS）

复用同一套订阅解析引擎、Web 配置控制台与 `supervisor`，通过 [scripts/baremetal.sh](scripts/baremetal.sh) 在 **Linux（`systemd`）** 或 **macOS（`launchd` + `caffeinate`）** 上直接运行：

```bash
# 1. 创建 .venv、安装 requirements.txt、下载对应平台/架构的 sing-box 并初始化目录
./scripts/baremetal.sh install

# 2. 前台试运行（或直接安装为系统常驻服务）
./scripts/baremetal.sh run
./scripts/baremetal.sh install-service
```

裸金属默认安全策略：
- Web 管理后台默认仅监听 `ADMIN_HOST=127.0.0.1`（`ADMIN_PORT=20890`），可在 `data/baremetal.env` 中按需调整。
- 进程 PID、状态与滚动日志默认隔离在 `RELAY_RUNTIME_DIR`（默认 `data/.runtime`），避免污染 `/tmp`。
- 如需限制局域网 `mixed` 端口监听地址，可在 `settings.json` 中设置可选字段 `lan_listen`（默认 `0.0.0.0`）。

常用运维命令：`./scripts/baremetal.sh status`、`doctor`、`sync [--reload]`、`logs [行数]`、`start|stop|restart`、`uninstall-service`。

---

## 方式三：macOS 原生部署（保留原有 `v2rayN` SQLite 同步方案）

原有脚本（`relay.sh`、`sync_from_v2rayn.py`、`sub_server.py`、`issue_cert.sh`、`reload_tls.sh`）保留在仓库根目录，行为不变：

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

## 端口说明

| 端口（默认） | 协议 / 用途 | 是否映射公网 | 说明 |
| :--- | :--- | :--- | :--- |
| **TCP `20820`** | VLESS + Reality + Vision | **必须映射** | 公网代理唯一入口，全部地区共用 |
| **TCP `20880`** | 订阅 HTTP/HTTPS 服务 | **按需映射** | 仅需在公网刷新 `v2rayN` 订阅时映射 |
| `20890` | Web 配置控制台 | **严禁直接暴露公网** | 默认仅绑定 `127.0.0.1`；内网访问按需改为局域网 IP |
| `20810–20819` | 局域网 `mixed`（HTTP/SOCKS5） | **严禁映射** | 仅限局域网内设备使用 |

---

## 运行测试

```bash
# 宿主机单元测试（PyYAML / segno 未安装时会跳过对应断言）
python3 -m unittest discover -s tests -v

# 容器内完整单元测试（含 Clash YAML、SVG 二维码与 Linux sing-box check）
docker run --rm --entrypoint python3 -v "$PWD/tests:/opt/relay-box/tests:ro" relay-box:local -m unittest discover -s tests -v
```

---

## 安全与 Git 提交说明

以下包含密钥、虚拟环境或运行状态的文件/目录已被 `.gitignore` 排除，**切勿提交到远程仓库**：
- `.env`、`.venv/`、`data/*`（仅保留 `data/settings.example.json`、`data/alidns.env.example` 与 `data/baremetal.env.example`）
- `data/baremetal.env`、`data/.runtime/`
- `admin.json`、`admin_password.txt`、`alidns.env`、`auth.json`、`public_inbound.json`、`config.json`、`sub.txt`、`share_links.txt`、`settings.json`、`certs/`、`logs/`、`bin/`

---

## License

本项目采用 [MIT License](LICENSE) 开源许可。
