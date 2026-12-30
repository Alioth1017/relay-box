// relay-box GitHub Pages interactive script & bilingual i18n (v2.2.0)

// Lightweight zero-dependency popover fallback when native popover API is missing
if (!Object.hasOwn(HTMLElement.prototype, 'popover')) {
  document.addEventListener('click', (e) => {
    const trigger = e.target.closest('[popovertarget]');
    if (!trigger) return;
    const target = document.getElementById(trigger.getAttribute('popovertarget'));
    if (!target) return;
    target.classList.toggle('is-popover-open');
    target.hidden = !target.classList.contains('is-popover-open');
  });
}

const I18N = {
  'zh-CN': {
    'meta.title': 'relay-box: 多地区 sing-box 中转网关与跨平台桌面客户端',
    'meta.desc': '自建 sing-box 中转网关与 Windows / macOS / Linux 跨平台 Tauri v2 桌面客户端：三平台特权 TUN、SPKI 证书锁定远程纳管、5 类公网协议、6 格式订阅、8 家 DNS-01 HTTPS 与 Telegram Bot 运维。',
    'skip_link': '跳转到主要内容',
    'nav.aria': '主导航',
    'nav.menu': '菜单',
    'nav.download': '下载',
    'nav.topology': '架构',
    'nav.capabilities': '特性',
    'nav.console': '控制台',
    'nav.deploy': '部署',
    'nav.ports': '端口',
    'lang.aria': '语言切换',
    'theme.toggle': '切换深浅色主题',
    'github.aria': 'GitHub 仓库',
    'hero.title': '一个网关，掌控多地区中转与联邦',
    'hero.subtitle': '基于 sing-box 的自建中转网关与 Tauri v2 桌面客户端：三平台特权 TUN、5 类公网协议、6 格式订阅与 SPKI 锁定远程控制。',
    'hero.cta': '快速部署',
    'hero.cta_download': '下载客户端',
    'dl.title': '下载 RelayBox 客户端',
    'dl.desc': '基于 sing-box v1.14.11 的 macOS、Windows、Linux 与 iOS 原生客户端，支持本地代理、特权 TUN、多订阅管理与 SPKI 证书锁定远程纳管。',
    'dl.all_releases': '全部版本',
    'dl.recommended': '当前系统',
    'dl.macos_desc': '支持菜单栏托盘驻留、utun LaunchDaemon 特权助手、多订阅管理与深浅色主题同步。',
    'dl.macos_arm': 'macOS Apple Silicon (.dmg)',
    'dl.macos_intel': 'macOS Intel (.dmg)',
    'dl.win_desc': 'NSIS 安装包，支持系统代理崩溃自动还原、Wintun 三层 TUN 助手服务与系统凭据管理器。',
    'dl.win_x64': 'Windows x64 (.exe)',
    'dl.linux_desc': '提供 Debian 安装包与便携 AppImage，内置 systemd CAP_NET_ADMIN 助手与钥匙串支持。',
    'dl.linux_deb': 'Linux Debian/Ubuntu (.deb)',
    'dl.linux_appimage': 'Linux 便携版 (.AppImage)',
    'dl.ios_desc': '基于 Network Extension 本机运行，支持 AnyTLS、Hysteria2 mport、.srs 规则集与 SPKI 锁定远程管理。',
    'dl.ios_support': 'iOS 支持与常见问题',
    'dl.ios_guide': 'TestFlight 与构建指南',
    'dl.footnote': '安装前建议通过 SHA256SUMS.txt 校验安装包完整性。未签名构建首次运行：macOS 请清除隔离属性，Windows SmartScreen 选择「更多信息 → 仍要运行」。',
    'dl.verify_link': '查看校验与首次启动命令',
    'topo.tablist_aria': '中转流量路径',
    'topo.tab_public': '公网多协议入站',
    'topo.tab_lan': '局域网与 TUN 网关',
    'topo.tab_sub': '订阅与多机联邦',
    'topo.tab_admin': '控制台、SSO 与 2FA',
    'topo.tab_ops': 'Bot 运维与加密备份',
    'topo.core_public': ':20820-:20824 · 5 inbounds',
    'topo.core_lan': ':20810+ · rb-tun0',
    'topo.core_sub': ':20880 · 6 formats & mesh',
    'topo.core_admin': ':20890 · SSO & TOTP 2FA',
    'topo.core_ops': 'tg_bot · WebDAV / S3',
    'topo.desc_public': '5 类可选公网协议（VLESS + Reality、Hysteria2 含 mport 端口跳跃、WS、AnyTLS、TUIC v5）按订阅隔离凭据，并自动对 direct 规则前置 DNS 解析与私网/CGNAT/NAT64 拦截。',
    'topo.desc_lan': '局域网设备接入 20810-20819 的 mixed（HTTP/SOCKS5 认证）端口；Linux 宿主机还可启用独立 docker-compose.tun.yml 透明网关，搭配自定义 DNS 与 .srs 规则集分流。',
    'topo.desc_sub': 'sub_server 在 20880 端口按 UA 自适应导出 6 种订阅格式，支持 /portal/<token> 只读状态页、IPv6 /64 在线 IP 审计，以及最多 16 台联邦节点的 202 异步聚合。',
    'topo.desc_admin': '独立 Web 控制台默认绑定 127.0.0.1:20890，支持 TOTP 2FA、可信反代 SSO、0600 持久化会话吊销（128 KiB / 1024 条）与跨进程 sync_lock 原子回滚。',
    'topo.desc_ops': 'supervisor 内置私聊白名单 Telegram Bot（/status、/doctor、/usage、/sync），并支持 WebDAV/S3 加密备份远端浏览、拉取与显式口令恢复（Expat 安全 XML，<= 10 MiB）。',
    'svg.client_public': '公网客户端',
    'svg.client_lan': '局域网与 Linux TUN',
    'svg.client_sub': '6 格式客户端与联邦节点',
    'svg.client_admin': '管理浏览器 / SSO',
    'svg.client_ops': 'Telegram 私聊 / 备份',
    'svg.right_upstreams': '上游地区与 WG 出口',
    'svg.right_cache': '故障转移与双层分流',
    'svg.right_sub': '6 格式枢纽与 16 节点联邦',
    'svg.right_acme': '8 家 DNS-01、2FA 与 SSO',
    'svg.right_ops': '加密异地备份与审计',
    'cap.title': '面向长期无人值守运维的完整能力',
    'cap.desc': '订阅解析、分流规则、证书续期、双向 Bot 运维与纵深安全收进单个轻量化服务，零外部数据库依赖。',
    'cap.1_title': '5 类公网协议与 Hy2 端口跳跃',
    'cap.1_body': '支持 VLESS + Reality、Hysteria2（单区间 mport 端口跳跃与双栈防火墙模板）、VLESS + WS、AnyTLS、TUIC v5 与可选 Linux TUN 透明网关，全程零手写 JSON。',
    'cap.2_title': 'WireGuard 链式出口与精准双层分流',
    'cap.2_body': '浏览器纯前端粘贴导入 WireGuard .conf 串联静态出口，结合 9 个 .srs 预设、订阅级 route_rule_ids，并将最多 100 条结构化 sub_custom_rules 安全编译至 4 大客户端格式。',
    'cap.3_title': '6 格式订阅枢纽与异步多机联邦',
    'cap.3_body': '按 User-Agent 自动输出 v2rayN、Clash、sing-box、Surge、Loon 与 Shadowrocket，内置到期/配额管控、IPv6 /64 在线 IP 审计、只读 /portal 与 16 节点异步联邦聚合。',
    'cap.4_title': '实时 SVG 拓扑与 Telegram Bot 运维',
    'cap.4_body': '控制台内实时查看吞吐速率、故障切换历史与候选测速。可选开启私聊白名单 Bot（支持独立轮询 Token），执行 /status、/doctor、/usage、/sync 并返回无密纯文本结果。',
    'cap.5_title': '8 家 DNS-01 自动 HTTPS 与远端解密恢复',
    'cap.5_body': '内置 acme.sh 覆盖 8 家 DNS API 自动签发与续期泛域名证书，订阅与管理端 HTTPS 独立开关；支持浏览、拉取并预览 WebDAV / S3 加密备份，显式输入口令后原子恢复。',
    'cap.6_title': '非 root 只读加固与严密访问控制',
    'cap.6_body': '默认启用 127.0.0.1 后台绑定、TOTP 2FA、Fail-Closed 反代 SSO、持久化会话吊销与动态 SSRF 防护，并提供可选非 root 只读 docker-compose.hardened.yml。',
    'cap.7_title': '跨平台桌面客户端与三平台特权 TUN',
    'cap.7_body': '基于 Tauri v2 在 Windows、macOS 与 Linux 运行本地 sing-box，支持系统代理退出清理、0ms 地区与规则/全局/直连切换，以及 relay-box-helper（LaunchDaemon / Wintun / systemd CAP_NET_ADMIN）。',
    'cap.8_title': 'SPKI 远程节点控制与原生桌面体验',
    'cap.8_body': '通过 TLS SPKI 公钥锁定与 OS 钥匙串凭据统一纳管多台远端节点，内置三态动态托盘、单实例锁、开机自启与 Ed25519 签名自动更新。',
    'console.title': '零手写 JSON 的内置 Web 控制台',
    'console.desc': '五个精简视图覆盖实时拓扑、解析预览、多格式订阅、证书与 Bot 运维、加密备份与日志审计，支持中英文一键切换。',
    'console.tablist_aria': 'Web 控制台视图',
    'console.tab_dash': '概览与 7 项体检',
    'console.tab_regions': '地区、出口与分流',
    'console.tab_subs': '订阅与多机联邦',
    'console.tab_tls': '证书、SSO 与 Bot',
    'console.tab_logs': '日志与异地备份',
    'console.mock_dash_title': '实时拓扑、流量趋势与 Doctor 7 项体检',
    'console.mock_reg_title': '节点审查、WireGuard 导入与智能分流',
    'console.mock_sub_title': '6 格式订阅、配额管控与异步联邦',
    'console.mock_tls_title': 'DNS-01 证书、访问安全与 Telegram Bot 运维',
    'console.mock_log_title': '脱敏 SSE 日志、操作审计与远端备份恢复',
    'mock.dash_k1': '实时观测',
    'mock.dash_k2': '公网入口',
    'mock.dash_k3': '证书与联邦',
    'mock.dash_v3': 'Let\'s Encrypt 剩余 82 天，3 台 Peer 在线',
    'mock.doc_1': 'sing-box 配置语法校验',
    'mock.doc_2': '守护进程与端口连通性',
    'mock.doc_3': 'TLS 证书链与剩余天数',
    'mock.doc_4': '带 Token 订阅鉴权拉取',
    'mock.doc_5': '未鉴权路径 404 拦截',
    'mock.doc_6': '局域网代理出口 IP 探测',
    'mock.doc_7': 'Linux TUN 能力与 DNS 门禁',
    'mock.pass': '通过',
    'mock.reg_jp': '节点审查：置顶/屏蔽、缓存命中、单点测速与故障历史',
    'mock.reg_us': 'WireGuard .conf 纯前端导入（自动剥离 PreUp/PostUp）',
    'mock.reg_rules': 'direct 规则自动 DNS 解析与私网/CGNAT/NAT64 拦截',
    'mock.reg_custom': '最多 100 条结构化规则编译至 Clash / sing-box / Surge / Loon',
    'mock.reg_note': '每次保存均在跨进程 sync_lock 保护下执行 sing-box check，失败自动原子回滚，不中断现有在线流量。',
    'mock.sub_default': '默认汇总订阅',
    'mock.sub_team': 'Team 协作订阅',
    'mock.sub_active': '订阅级 route_rule_ids，按 IPv6 /64 审计在线 IP',
    'mock.sub_fed': '多机联邦 Hub',
    'mock.sub_fed_state': '202 异步同步，防删除复活，支持 /fed-status',
    'mock.sub_note': '每条自定义订阅拥有独立凭据并支持继承或筛选规则；block 拦截规则会自动覆盖该订阅下的所有地区入站用户。',
    'mock.tls_k1': 'CA 与 DNS 服务商',
    'mock.tls_v1': '8 家 DNS API，LE / ZeroSSL，可选泛域名',
    'mock.tls_k2': '管理端安全',
    'mock.tls_v2': 'TOTP 2FA，反代 SSO，128 KiB 持久化吊销',
    'mock.tls_k3': 'Telegram Bot 运维',
    'mock.tls_v3': '私聊白名单，支持独立轮询 Token',
    'mock.tls_sw1': '订阅端与管理端 HTTPS 独立开关',
    'mock.tls_sw2': '/status、/doctor、/usage、/sync、/help（纯文本无密）',
    'mock.tls_sw3': '6 渠道固定 IP HTTPS 告警与冷却防抖',
    'mock.enabled': '已开启',
    'mock.optional': '按需开启',
    'mock.supported': '已支持',
    'mock.log_note': '切页、退出登录或会话吊销时 SSE 日志流立即断开；WebDAV / S3 远端加密备份需显式输入解密口令后方可执行预览或原子恢复。',
    'deploy.title': '按需选择安全部署方式',
    'deploy.desc': '支持在 Windows、macOS 与 Linux 直接安装 Tauri v2 桌面客户端，或使用 GHCR 镜像、非 root 只读加固、Linux TUN、一键脚本及裸金属部署服务端网关。',
    'deploy.tablist_aria': '部署方式',
    'deploy.tab_desktop': '桌面客户端',
    'deploy.tab_ghcr': 'Docker (GHCR)',
    'deploy.tab_hardened': '非 root 只读加固',
    'deploy.tab_tun': 'Linux TUN 网关',
    'deploy.tab_install': '一键安装脚本',
    'deploy.tab_bare': '裸金属部署',
    'deploy.releases_link': 'GitHub Releases 下载页',
    'deploy.note_desktop': '下载对应安装包与 SHA256SUMS.txt 校验。未签名构建：Windows SmartScreen 选择「更多信息」「仍要运行」。特权 TUN 助手按系统通过 osascript（macOS）、pkexec（Linux）或管理员终端（Windows）安装。',
    'deploy.note_ghcr': '启动后访问 http://127.0.0.1:20890，在引导模式填入至少 1 条地区订阅 URL 并保存应用即可启动中转。',
    'deploy.note_hardened': '以 UID/GID 10001 运行，开启 read_only: true、cap_drop: [ALL]、no-new-privileges:true 与 tmpfs /tmp，已通过双 pass E2E 回归。',
    'deploy.note_tun': '仅限 Linux 宿主机。采用 network_mode: host、cap_add: [NET_ADMIN] 与 /dev/net/tun，启用前需先将 dns_mode 设为 custom。',
    'deploy.note_install': '仓库 deploy/ 目录同步内置 1Panel、CasaOS、群晖与 Unraid 开箱即用模板。',
    'deploy.note_bare': '自动创建独立 .venv、下载对应平台架构的 sing-box 并注册 systemd（Linux）或 launchd + caffeinate（macOS）。',
    'copy.desktop': '复制桌面端校验与启动命令',
    'copy.ghcr': '复制 GHCR 部署命令',
    'copy.hardened': '复制加固部署命令',
    'copy.tun': '复制 Linux TUN 部署命令',
    'copy.install': '复制一键安装命令',
    'copy.bare': '复制裸金属部署命令',
    'copy.ok': '已复制',
    'copy.fail': '复制失败',
    'proto.formats_title': '6 种下游订阅格式',
    'proto.formats_body': 'v2rayN Base64、Clash / Mihomo YAML、sing-box 1.14 JSON、Surge 5+、Loon 与 Shadowrocket，支持 User-Agent 自动识别与 ETag 缓存。',
    'proto.outbound_title': '出站与链式出口协议',
    'proto.outbound_body': 'anytls, vless, hysteria2 (+mport), tuic, trojan, vmess, shadowsocks + socks/http/wireguard/uri 出口',
    'proto.public_title': '公网入站协议',
    'proto.public_body': 'VLESS + Reality (20820)、可选 Hysteria2 (20821 + mport)、WS (20822)、AnyTLS (20823)、TUIC v5 (20824) 与 Linux TUN。',
    'proto.lan_title': '桌面端、局域网入站与质量门禁',
    'proto.lan_body': 'Tauri v2 桌面端（Windows / macOS / Linux，三平台特权 TUN）与按地区认证 mixed 端口，经 ruff、mypy（39 文件）、node --test、cargo test、双 pass E2E 与 Playwright CI 全量把关。',
    'ports.title': '默认最小暴露面的端口边界',
    'ports.desc': '公网通常仅需开放主入口端口，其余可选协议默认关闭，管理后台、内部 API 与局域网代理默认不面向公网暴露。',
    'ports.caption': 'relay-box 默认端口与防火墙映射建议',
    'ports.col_port': '默认端口',
    'ports.col_proto': '协议与用途',
    'ports.col_expose': '是否映射公网',
    'ports.col_note': '说明',
    'ports.r1_proto': 'VLESS + Reality + Vision',
    'ports.r1_expose': '必须映射',
    'ports.r1_note': '公网主入口，全部地区共用',
    'ports.r5_proto': 'Hysteria2（QUIC/H3 + mport）',
    'ports.r5_expose': '按需映射',
    'ports.r5_note': '需先安装 TLS 证书；mport 跳跃请使用宿主机 DNAT 模板，切勿在 Compose 映射万级范围',
    'ports.r6_proto': 'VLESS + WebSocket（CDN）',
    'ports.r6_expose': '按需映射',
    'ports.r6_note': '独立 TLS 或 127.0.0.1 反代模式',
    'ports.r7_proto': 'AnyTLS',
    'ports.r7_expose': '按需映射',
    'ports.r7_note': '默认关闭；需先安装 TLS 证书',
    'ports.r8_proto': 'TUIC v5',
    'ports.r8_expose': '按需映射',
    'ports.r8_note': '默认关闭；需先安装 TLS 证书',
    'ports.r2_proto': '订阅 HTTP/HTTPS 服务',
    'ports.r2_expose': '按需映射',
    'ports.r2_note': '仅需在公网刷新订阅、访问 /portal 或 /fed-status 时映射',
    'ports.r3_proto': 'Web 配置控制台',
    'ports.r3_expose': '严禁公网暴露',
    'ports.r3_note': '默认绑定 127.0.0.1；建议走局域网、VPN 或可信反代 SSO',
    'ports.r9_proto': '内部 clash_api',
    'ports.r9_expose': '仅限回环',
    'ports.r9_note': '随机 Bearer 密钥（clash_api.json）；设为 0 可关闭',
    'ports.r4_proto': '局域网 mixed (HTTP/SOCKS5)',
    'ports.r4_expose': '严禁公网暴露',
    'ports.r4_note': '仅限可信局域网内设备使用，支持账密认证',
    'footer.readme_zh': '中文文档',
    'footer.readme_en': 'English Docs',
    'footer.ios_support': 'iOS 支持',
  },
  en: {
    'meta.title': 'relay-box: Multi-region sing-box relay & cross-platform desktop client',
    'meta.desc': 'Self-hosted sing-box relay gateway and Tauri v2 desktop client for Windows, macOS, and Linux with privileged 3-OS TUN, SPKI-pinned remote control, 5 public inbounds, 6-format subscriptions, 8-provider DNS-01 HTTPS, and Telegram Bot ops.',
    'skip_link': 'Skip to main content',
    'nav.aria': 'Primary navigation',
    'nav.menu': 'Menu',
    'nav.download': 'Download',
    'nav.topology': 'Topology',
    'nav.capabilities': 'Features',
    'nav.console': 'Console',
    'nav.deploy': 'Deploy',
    'nav.ports': 'Ports',
    'lang.aria': 'Language switcher',
    'theme.toggle': 'Toggle color theme',
    'github.aria': 'GitHub repository',
    'hero.title': 'One gateway for every region, protocol, and peer',
    'hero.subtitle': 'Self-hosted sing-box relay gateway and Tauri v2 desktop client with 3-OS TUN, 5 public protocols, 6-format subscriptions, and SPKI-pinned remote control.',
    'hero.cta': 'Quick deploy',
    'hero.cta_download': 'Download App',
    'dl.title': 'Download RelayBox App',
    'dl.desc': 'Native clients for macOS, Windows, Linux, and iOS powered by sing-box v1.14.11 — local proxy, privileged TUN, multi-subscription manager, and SPKI-pinned remote control.',
    'dl.all_releases': 'All releases',
    'dl.recommended': 'Your OS',
    'dl.macos_desc': 'Menu bar tray lifecycle, utun LaunchDaemon helper, multi-subscription manager, and native dark/light theme.',
    'dl.macos_arm': 'macOS Apple Silicon (.dmg)',
    'dl.macos_intel': 'macOS Intel (.dmg)',
    'dl.win_desc': 'NSIS installer with automatic system proxy recovery, Wintun L3 TUN helper service, and OS Credential Manager support.',
    'dl.win_x64': 'Windows x64 (.exe)',
    'dl.linux_desc': 'Available as Debian package or portable AppImage with systemd CAP_NET_ADMIN helper and Secret Service Keychain.',
    'dl.linux_deb': 'Linux Debian/Ubuntu (.deb)',
    'dl.linux_appimage': 'Linux Portable (.AppImage)',
    'dl.ios_desc': 'On-device Network Extension with AnyTLS, Hysteria2 mport, .srs rule sets, and SPKI-pinned remote server companion.',
    'dl.ios_support': 'iOS Support & FAQ',
    'dl.ios_guide': 'TestFlight & Build Guide',
    'dl.footnote': 'Verify downloads with SHA256SUMS.txt before installing. On unsigned first launch, clear Gatekeeper quarantine on macOS or choose "More info → Run anyway" in Windows SmartScreen.',
    'dl.verify_link': 'View checksum & first-run commands',
    'topo.tablist_aria': 'Relay traffic paths',
    'topo.tab_public': 'Public Multi-Protocol',
    'topo.tab_lan': 'LAN & Linux TUN',
    'topo.tab_sub': 'Subs & Federation',
    'topo.tab_admin': 'Admin, SSO & 2FA',
    'topo.tab_ops': 'Bot Ops & Backup',
    'topo.core_public': ':20820-:20824 · 5 inbounds',
    'topo.core_lan': ':20810+ · rb-tun0',
    'topo.core_sub': ':20880 · 6 formats & mesh',
    'topo.core_admin': ':20890 · SSO & TOTP 2FA',
    'topo.core_ops': 'tg_bot · WebDAV / S3',
    'topo.desc_public': 'Five optional public protocols (VLESS + Reality, Hysteria2 with mport hopping, WS, AnyTLS, and TUIC v5) isolate every subscription by credential and guard direct rules against private-IP DNS bypass.',
    'topo.desc_lan': 'LAN devices connect to authenticated mixed (HTTP/SOCKS5) ports 20810-20819; Linux hosts can also run docker-compose.tun.yml transparent gateway mode with custom DNS and .srs routing.',
    'topo.desc_sub': 'sub_server serves six UA-adaptive formats on port 20880 with read-only /portal/<token> status pages, IPv6 /64 online IP audits, and 202 async aggregation across up to 16 peers.',
    'topo.desc_admin': 'The standalone Web Admin binds to 127.0.0.1:20890 by default with TOTP 2FA, fail-closed reverse-proxy SSO, 0600 persisted revocations (128 KiB / 1024 entries), and atomic rollback under sync_lock.',
    'topo.desc_ops': 'supervisor runs an opt-in DM-only Telegram Bot (/status, /doctor, /usage, /sync) alongside WebDAV and S3 encrypted backup browsing, pull, and explicit-passphrase restore (Expat XML, <= 10 MiB).',
    'svg.client_public': 'Public clients',
    'svg.client_lan': 'LAN & Linux TUN',
    'svg.client_sub': '6-format clients & peers',
    'svg.client_admin': 'Admin browser / SSO',
    'svg.client_ops': 'Telegram DM / Backup',
    'svg.right_upstreams': 'Upstreams & WG exits',
    'svg.right_cache': 'Failover & split DNS',
    'svg.right_sub': '6-format hub & 16-peer mesh',
    'svg.right_acme': '8-DNS ACME, 2FA & SSO',
    'svg.right_ops': 'Encrypted backup & audit',
    'cap.title': 'Everything needed for unattended relay operations',
    'cap.desc': 'Parsing, routing, certificate automation, two-way bot control, and defense-in-depth hardening run inside one compact service with zero external databases.',
    'cap.1_title': 'Five public protocols and Hy2 port hopping',
    'cap.1_body': 'Serve VLESS + Reality, Hysteria2 with single-range mport hopping and IPv4/IPv6 firewall templates, VLESS + WS, AnyTLS, TUIC v5, or an opt-in Linux TUN gateway with zero manual JSON.',
    'cap.2_title': 'WireGuard exit chaining and scoped routing',
    'cap.2_body': 'Paste standard WireGuard .conf profiles purely client-side to chain static exits, combine 9 .srs rule-sets with per-subscription route_rule_ids, and compile structured sub_custom_rules across four client formats.',
    'cap.3_title': 'Six-format subscriptions and async federation',
    'cap.3_body': 'Auto-adapt feeds for v2rayN, Clash, sing-box, Surge, Loon, and Shadowrocket with expiry, traffic quotas, IPv6 /64 online IP audits, read-only /portal pages, and 16-peer async federation.',
    'cap.4_title': 'Live SVG topology and Telegram Bot ops',
    'cap.4_body': 'Inspect live throughput, region failover history, and candidate latency right in the console. Run DM-only /status, /doctor, /usage, and /sync commands via Telegram with strict numeric allowlists and redacted replies.',
    'cap.5_title': '8-provider DNS-01 HTTPS and encrypted restore',
    'cap.5_body': 'Issue and auto-renew wildcard certificates across eight DNS APIs with separate subscription and admin HTTPS switches. Browse, pull, and preview WebDAV or S3 AES-256-CBC backups using explicit passphrase confirmation.',
    'cap.6_title': 'Hardened non-root runtime and strict SSO',
    'cap.6_body': 'Protect access with TOTP 2FA, fail-closed reverse-proxy SSO, persisted session revocations, dynamic SSRF guards, and an optional non-root read-only Compose file (UID 10001, cap_drop: ALL).',
    'cap.7_title': 'Cross-platform desktop client and 3-OS TUN',
    'cap.7_body': 'Run local sing-box on Windows, macOS, and Linux via Tauri v2 with system proxy cleanup, 0ms region and Rule/Global/Direct switching, and relay-box-helper (macOS LaunchDaemon, Windows Wintun, Linux systemd CAP_NET_ADMIN).',
    'cap.8_title': 'SPKI remote control and native lifecycle',
    'cap.8_body': 'Manage multiple remote relay-box servers with TLS SPKI pinning and OS Keychain credentials, plus dynamic status tray icons, single-instance locking, launch-at-login, and Ed25519 signed updates.',
    'console.title': 'Zero-JSON Web Admin console',
    'console.desc': 'Five focused views cover live topology, upstream parsing, multi-format distribution, DNS-01 TLS, Telegram Bot ops, and encrypted backup restore in English or Chinese.',
    'console.tablist_aria': 'Web Admin console views',
    'console.tab_dash': 'Dashboard & Doctor',
    'console.tab_regions': 'Regions & Routing',
    'console.tab_subs': 'Subs & Federation',
    'console.tab_tls': 'TLS, SSO & Bot Ops',
    'console.tab_logs': 'Logs & Backup',
    'console.mock_dash_title': 'Live topology, traffic trends, and 7-step Doctor check',
    'console.mock_reg_title': 'Node Inspector, WireGuard import, and smart routing',
    'console.mock_sub_title': 'Six-format feeds, quotas, and async federation',
    'console.mock_tls_title': 'DNS-01 HTTPS, access security, and Telegram Bot ops',
    'console.mock_log_title': 'Redacted SSE logs, audit history, and remote backup restore',
    'mock.dash_k1': 'Live telemetry',
    'mock.dash_k2': 'Public entry',
    'mock.dash_k3': 'TLS & Fleet',
    'mock.dash_v3': 'Let\'s Encrypt, 82 days · 3 peers online',
    'mock.doc_1': 'sing-box config syntax check',
    'mock.doc_2': 'Daemon PIDs and port reachability',
    'mock.doc_3': 'TLS certificate chain and expiry',
    'mock.doc_4': 'Token-authenticated subscription fetch',
    'mock.doc_5': 'Unauthenticated path 404 blocking',
    'mock.doc_6': 'LAN proxy egress IP probe',
    'mock.doc_7': 'Linux TUN capability and DNS gate',
    'mock.pass': 'Pass',
    'mock.reg_jp': 'Node Inspector: Pin/Block, candidate delay probe, failover remarks',
    'mock.reg_us': 'WireGuard .conf paste import (client-side, strips PreUp/PostUp)',
    'mock.reg_rules': 'Scoped direct DNS resolve guard + private/CGNAT/NAT64 reject',
    'mock.reg_custom': 'Up to 100 structured rules compiled to Clash, sing-box, Surge, Loon',
    'mock.reg_note': 'Every save validates with sing-box check under a cross-process sync_lock and rolls back atomically on error without dropping active traffic.',
    'mock.sub_default': 'Default combined feed',
    'mock.sub_team': 'Team shared feed',
    'mock.sub_active': 'Scoped route_rule_ids · IPv6 /64 IP audit',
    'mock.sub_fed': 'Federation mesh',
    'mock.sub_fed_state': 'Async 202 sync · anti-resurrection · /fed-status',
    'mock.sub_note': 'Each custom subscription uses isolated credentials and inherits or selects specific routing rules. Blocking rules automatically cover every regional inbound user.',
    'mock.tls_k1': 'CA and DNS providers',
    'mock.tls_v1': '8 DNS APIs, LE / ZeroSSL, wildcard',
    'mock.tls_k2': 'Admin security',
    'mock.tls_v2': 'TOTP 2FA, proxy SSO, 128 KiB revocation',
    'mock.tls_k3': 'Telegram Bot ops',
    'mock.tls_v3': 'DM allowlist, dedicated token option',
    'mock.tls_sw1': 'Independent HTTPS toggles for subscriptions & Web Admin',
    'mock.tls_sw2': '/status, /doctor, /usage, /sync, /help (zero-secret plain text)',
    'mock.tls_sw3': '6 SSRF-safe channels with pinned-IP HTTPS and cooldowns',
    'mock.enabled': 'On',
    'mock.optional': 'Opt-in',
    'mock.supported': 'Ready',
    'mock.log_note': 'SSE log streams stop immediately on tab switch, logout, or session revocation. Remote WebDAV and S3 backups require explicit passphrase entry before preview or atomic restore.',
    'deploy.title': 'Deploy your way with safe defaults',
    'deploy.desc': 'Install the Tauri v2 desktop app on Windows, macOS, or Linux, or run the server gateway with GHCR images, non-root hardening, Linux TUN, one-line setup, or bare metal.',
    'deploy.tablist_aria': 'Deployment method',
    'deploy.tab_desktop': 'Desktop Client',
    'deploy.tab_ghcr': 'Docker (GHCR)',
    'deploy.tab_hardened': 'Hardened Non-Root',
    'deploy.tab_tun': 'Linux TUN Gateway',
    'deploy.tab_install': 'One-Line Installer',
    'deploy.tab_bare': 'Bare-metal',
    'deploy.releases_link': 'GitHub Releases',
    'deploy.note_desktop': 'Download installers and SHA256SUMS.txt. Unsigned builds: Windows SmartScreen (More info, Run anyway). Privileged TUN helper uses osascript (macOS), pkexec (Linux), or elevated Administrator shell (Windows).',
    'deploy.note_ghcr': 'Open http://127.0.0.1:20890 after startup, add at least one region subscription URL in Setup Mode, and click Save & Apply.',
    'deploy.note_hardened': 'Runs as UID/GID 10001 with read_only: true, cap_drop: [ALL], no-new-privileges:true, and tmpfs /tmp. Verified in E2E smoke tests.',
    'deploy.note_tun': 'Linux hosts only. Uses network_mode: host, cap_add: [NET_ADMIN], /dev/net/tun, and requires dns_mode="custom" before activation.',
    'deploy.note_install': 'Also includes ready-to-use NAS and panel templates under deploy/ for 1Panel, CasaOS, Synology, and Unraid.',
    'deploy.note_bare': 'Creates an isolated .venv, fetches sing-box for your OS/arch, and registers systemd (Linux) or launchd + caffeinate (macOS).',
    'copy.desktop': 'Copy desktop verification commands',
    'copy.ghcr': 'Copy GHCR deploy commands',
    'copy.hardened': 'Copy hardened deploy commands',
    'copy.tun': 'Copy Linux TUN deploy commands',
    'copy.install': 'Copy installer commands',
    'copy.bare': 'Copy bare-metal commands',
    'copy.ok': 'Copied',
    'copy.fail': 'Copy failed',
    'proto.formats_title': 'Six downstream formats',
    'proto.formats_body': 'v2rayN Base64, Clash / Mihomo YAML, sing-box 1.14 JSON, Surge 5+, Loon, and Shadowrocket with User-Agent auto-detection and ETag caching.',
    'proto.outbound_title': 'Outbound and exit protocols',
    'proto.outbound_body': 'anytls, vless, hysteria2 (+mport), tuic, trojan, vmess, shadowsocks + socks/http/wireguard/uri exits',
    'proto.public_title': 'Public inbounds',
    'proto.public_body': 'VLESS + Reality (20820), optional Hysteria2 (20821 + mport), WS (20822), AnyTLS (20823), TUIC v5 (20824), and Linux TUN.',
    'proto.lan_title': 'Desktop client, LAN inbound, and quality gates',
    'proto.lan_body': 'Tauri v2 desktop app (Windows, macOS, Linux) with privileged 3-OS TUN plus authenticated LAN mixed ports, verified by ruff, mypy (39 files), node --test, cargo test, dual-pass E2E, and Playwright CI.',
    'ports.title': 'Minimal attack surface by default',
    'ports.desc': 'Only the primary public entry port is required externally. Optional protocols stay disabled until enabled, while admin, API, and LAN proxies remain private.',
    'ports.caption': 'relay-box default ports and firewall guidance',
    'ports.col_port': 'Default port',
    'ports.col_proto': 'Protocol and purpose',
    'ports.col_expose': 'Public exposure',
    'ports.col_note': 'Notes',
    'ports.r1_proto': 'VLESS + Reality + Vision',
    'ports.r1_expose': 'Required',
    'ports.r1_note': 'Primary single-port entry shared by all regions',
    'ports.r5_proto': 'Hysteria2 (QUIC/H3 + mport)',
    'ports.r5_expose': 'Optional',
    'ports.r5_note': 'Requires TLS cert; use host DNAT templates for mport (never map wide ranges in Compose)',
    'ports.r6_proto': 'VLESS + WebSocket (CDN)',
    'ports.r6_expose': 'Optional',
    'ports.r6_note': 'Standalone TLS or 127.0.0.1 reverse-proxy mode',
    'ports.r7_proto': 'AnyTLS',
    'ports.r7_expose': 'Optional',
    'ports.r7_note': 'Off by default; requires TLS certificate',
    'ports.r8_proto': 'TUIC v5',
    'ports.r8_expose': 'Optional',
    'ports.r8_note': 'Off by default; requires TLS certificate',
    'ports.r2_proto': 'Subscription HTTP/HTTPS server',
    'ports.r2_expose': 'Optional',
    'ports.r2_note': 'Expose only for remote feeds, /portal, or /fed-status',
    'ports.r3_proto': 'Web Admin console',
    'ports.r3_expose': 'Never expose',
    'ports.r3_note': 'Defaults to 127.0.0.1; use LAN, VPN, or trusted proxy SSO',
    'ports.r9_proto': 'Internal clash_api',
    'ports.r9_expose': 'Loopback only',
    'ports.r9_note': 'Random Bearer secret (clash_api.json); set 0 to disable',
    'ports.r4_proto': 'LAN mixed (HTTP/SOCKS5)',
    'ports.r4_expose': 'Never expose',
    'ports.r4_note': 'Trusted LAN clients only with username/password auth',
    'footer.readme_zh': '中文文档',
    'footer.readme_en': 'English Docs',
    'footer.ios_support': 'iOS Support',
  },
};

function readStorage(key) {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStorage(key, val) {
  try {
    localStorage.setItem(key, val);
  } catch {}
}

let currentLang = (() => {
  const saved = readStorage('rb_site_lang');
  return saved === 'zh-CN' || saved === 'en' ? saved : 'en';
})();

let activeRoute = 'public';
let lastCopyMessage = '';
const copyTimers = new WeakMap();

function t(key) {
  return I18N[currentLang]?.[key] ?? I18N.en[key] ?? key;
}

function syncTableLabels() {
  const table = document.getElementById('ports-table');
  if (!table) return;
  table.style.setProperty('--label-1', JSON.stringify(t('ports.col_port')));
  table.style.setProperty('--label-2', JSON.stringify(t('ports.col_proto')));
  table.style.setProperty('--label-3', JSON.stringify(t('ports.col_expose')));
  table.style.setProperty('--label-4', JSON.stringify(t('ports.col_note')));
}

function applyLanguage(lang) {
  currentLang = lang === 'zh-CN' ? 'zh-CN' : 'en';
  document.documentElement.lang = currentLang;
  writeStorage('rb_site_lang', currentLang);

  document.title = t('meta.title');
  const descMeta = document.querySelector('meta[name="description"]');
  if (descMeta) descMeta.setAttribute('content', t('meta.desc'));

  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.getAttribute('data-i18n');
    el.textContent = t(key);
  });

  document.querySelectorAll('[data-i18n-aria-label]').forEach((el) => {
    const key = el.getAttribute('data-i18n-aria-label');
    el.setAttribute('aria-label', t(key));
  });

  document.querySelectorAll('.lang-btn').forEach((btn) => {
    btn.setAttribute('aria-pressed', String(btn.dataset.lang === currentLang));
  });

  syncTableLabels();
  setTopologyRoute(activeRoute);
  updateHeaderLayout(true);
}

// Theme toggle (light / dark override persisted)
function getEffectiveTheme() {
  const explicit = document.documentElement.dataset.theme;
  if (explicit === 'light' || explicit === 'dark') return explicit;
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function syncThemeAria() {
  const btn = document.getElementById('theme-toggle');
  if (!btn) return;
  const eff = getEffectiveTheme();
  btn.setAttribute('aria-pressed', String(eff === 'dark'));
}

function initTheme() {
  const btn = document.getElementById('theme-toggle');
  if (btn) {
    btn.addEventListener('click', () => {
      const next = getEffectiveTheme() === 'dark' ? 'light' : 'dark';
      document.documentElement.dataset.theme = next;
      writeStorage('rb_site_theme', next);
      syncThemeAria();
    });
  }
  const mq = window.matchMedia('(prefers-color-scheme: dark)');
  if (typeof mq.addEventListener === 'function') {
    mq.addEventListener('change', syncThemeAria);
  }
  syncThemeAria();
}

// Header layout measurement & popover nav
const header = document.getElementById('site-header');
const headerInner = header?.querySelector('.header-inner');
const siteMenu = document.getElementById('site-menu');

function updateHeaderLayout(force = false) {
  if (!header || !headerInner || !siteMenu) return;
  const wasOpen = !header.classList.contains('is-wide') && siteMenu.matches(':popover-open');
  if (wasOpen && !force) return;

  header.classList.add('is-measuring');
  header.classList.add('is-wide');
  siteMenu.removeAttribute('popover');

  const fits = headerInner.scrollWidth <= headerInner.clientWidth + 1;

  if (fits) {
    siteMenu.removeAttribute('popover');
  } else {
    header.classList.remove('is-wide');
    siteMenu.setAttribute('popover', 'auto');
    if (wasOpen && typeof siteMenu.showPopover === 'function') {
      try {
        siteMenu.showPopover();
      } catch (e) {}
    }
  }

  requestAnimationFrame(() => header.classList.remove('is-measuring'));
}

function initHeader() {
  if (!header) return;
  const onScroll = () => {
    header.classList.toggle('is-scrolled', window.scrollY > 12);
  };
  onScroll();
  window.addEventListener('scroll', onScroll, { passive: true });

  if (window.ResizeObserver && headerInner && siteMenu) {
    let roRaf = 0;
    const ro = new ResizeObserver(() => {
      if (roRaf) return;
      roRaf = requestAnimationFrame(() => {
        roRaf = 0;
        updateHeaderLayout(false);
      });
    });
    ro.observe(header);
    ro.observe(siteMenu);
  }
  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(() => updateHeaderLayout(true));
  }
  updateHeaderLayout(true);

  siteMenu.querySelectorAll('a[href^="#"]').forEach((link) => {
    link.addEventListener('click', () => {
      if (!header.classList.contains('is-wide') && siteMenu.matches(':popover-open')) {
        try {
          siteMenu.hidePopover();
        } catch (e) {}
      }
    });
  });

  const navLinks = Array.from(siteMenu.querySelectorAll('a[href^="#"]'));
  const targets = navLinks
    .map((a) => ({ link: a, el: document.querySelector(a.getAttribute('href')) }))
    .filter((item) => item.el);

  if (window.IntersectionObserver && targets.length) {
    const navObserver = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            const id = `#${entry.target.id}`;
            navLinks.forEach((a) => {
              if (a.getAttribute('href') === id) {
                a.setAttribute('aria-current', 'page');
              } else {
                a.removeAttribute('aria-current');
              }
            });
          }
        }
      },
      { rootMargin: '-35% 0px -55% 0px' }
    );
    targets.forEach((item) => navObserver.observe(item.el));
  }
}

// Interactive 5-Path Topology Route Selector
function setTopologyRoute(route) {
  activeRoute = route;
  const svg = document.getElementById('topology-svg');
  const caption = document.getElementById('topology-caption');
  const corePort = document.getElementById('svg-core-port');
  if (svg) svg.setAttribute('data-active-route', route);
  if (caption) caption.textContent = t(`topo.desc_${route}`);
  if (corePort) corePort.textContent = t(`topo.core_${route}`);

  const topoTabs = document.querySelectorAll('.topology-tablist .tab-btn');
  topoTabs.forEach((tab) => {
    const selected = tab.dataset.route === route;
    tab.setAttribute('aria-selected', String(selected));
    tab.toggleAttribute('focusgroupstart', selected);
  });
}

function initTopologyTabs() {
  const tablist = document.querySelector('.topology-tablist');
  if (!tablist) return;
  const tabs = Array.from(tablist.querySelectorAll('.tab-btn'));

  function selectTab(tab) {
    if (!tab || !tab.dataset.route) return;
    setTopologyRoute(tab.dataset.route);
    tab.scrollIntoView({ block: 'nearest', inline: 'nearest', container: 'nearest' });
  }

  tabs.forEach((tab, idx) => {
    tab.addEventListener('click', () => selectTab(tab));
    tab.addEventListener('keydown', (e) => {
      if (Object.hasOwn(HTMLElement.prototype, 'focusGroup')) return;
      let nextIdx = idx;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = tabs.length - 1;
      else return;
      e.preventDefault();
      tabs[nextIdx].focus();
      selectTab(tabs[nextIdx]);
    });
  });
}

// Accessible Tab Groups with hidden="until-found"
function initTabGroups() {
  document.querySelectorAll('.tabs-shell').forEach((shell) => {
    const tabs = Array.from(shell.querySelectorAll('.tablist > .tab-btn'));
    const panels = Array.from(shell.querySelectorAll('.tab-panels-stack > [role="tabpanel"]'));

    panels.forEach((panel, i) => {
      if (i > 0) panel.hidden = 'until-found';
    });

    function activate(tab) {
      const targetId = tab.id;
      tabs.forEach((btn) => {
        const selected = btn === tab;
        btn.setAttribute('aria-selected', String(selected));
        btn.toggleAttribute('focusgroupstart', selected);
      });
      panels.forEach((panel) => {
        const match = panel.getAttribute('aria-labelledby') === targetId;
        if (match) {
          panel.removeAttribute('hidden');
          panel.setAttribute('tabindex', '0');
        } else {
          panel.hidden = 'until-found';
          panel.removeAttribute('tabindex');
        }
      });
      tab.scrollIntoView({ block: 'nearest', inline: 'nearest', container: 'nearest' });
    }

    tabs.forEach((tab, idx) => {
      tab.addEventListener('click', () => activate(tab));
      tab.addEventListener('keydown', (e) => {
        if (Object.hasOwn(HTMLElement.prototype, 'focusGroup')) return;
        let nextIdx = idx;
        if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
        else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (e.key === 'Home') nextIdx = 0;
        else if (e.key === 'End') nextIdx = tabs.length - 1;
        else return;
        e.preventDefault();
        tabs[nextIdx].focus();
        activate(tabs[nextIdx]);
      });
    });

    panels.forEach((panel) => {
      panel.addEventListener('beforematch', () => {
        const tabId = panel.getAttribute('aria-labelledby');
        const tab = tabs.find((b) => b.id === tabId);
        if (tab) activate(tab);
      });
    });
  });
}

// Copy Button
function legacyCopy(text) {
  const previousFocus = document.activeElement;
  const field = Object.assign(document.createElement('textarea'), { value: text });
  field.setAttribute('readonly', '');
  field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
  document.body.append(field);
  field.select();
  try {
    return document.execCommand('copy');
  } finally {
    field.remove();
    previousFocus?.focus({ preventScroll: true });
  }
}

function reportCopy(button, ok) {
  const tip = button.nextElementSibling;
  clearTimeout(copyTimers.get(button));
  button.removeAttribute('data-copied');
  button.removeAttribute('data-failed');
  let message = ok ? t('copy.ok') : t('copy.fail');
  if (message === lastCopyMessage) message += '\u00A0';
  lastCopyMessage = message;
  if (tip) tip.textContent = '';
  void button.offsetWidth;
  button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
  if (tip) requestAnimationFrame(() => { tip.textContent = message; });
  copyTimers.set(button, setTimeout(() => {
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');
    if (tip) tip.textContent = '';
  }, 2000));
}

async function copyFromTarget(button, target) {
  if (!button || !target) return;
  const text = target.matches('input, textarea') ? target.value : target.innerText.trim();
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    reportCopy(button, true);
  } catch {
    if (legacyCopy(text)) {
      reportCopy(button, true);
    } else {
      reportCopy(button, false);
    }
  }
}

function initCopyButtons() {
  if ('CommandEvent' in window) {
    document.addEventListener('command', (event) => {
      if (event.command === '--copy') {
        copyFromTarget(event.source, event.target);
      }
    }, true);
  } else {
    document.addEventListener('click', (event) => {
      if (event.defaultPrevented) return;
      const button = event.target.closest('button[command="--copy"]');
      if (!button) return;
      const target = document.getElementById(button.getAttribute('commandfor'));
      if (target) copyFromTarget(button, target);
    });
  }
}

function detectVisitorPlatform() {
  const hint = String(
    navigator.userAgentData?.platform || navigator.platform || navigator.userAgent || ''
  ).toLowerCase();
  const ua = String(navigator.userAgent || '').toLowerCase();
  if (/iphone|ipad|ipod/.test(ua) || (hint.includes('mac') && navigator.maxTouchPoints > 1)) {
    return 'ios';
  }
  if (hint.includes('mac') || ua.includes('macintosh')) return 'macos';
  if (hint.includes('win') || ua.includes('windows')) return 'windows';
  if ((hint.includes('linux') || ua.includes('linux')) && !ua.includes('android')) return 'linux';
  return null;
}

function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '';
  if (n < 1024 * 1024) return `${Math.max(1, Math.round(n / 1024))} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

const RELEASE_CACHE_KEY = 'rb_latest_release_v1';
const RELEASE_CACHE_TTL_MS = 10 * 60 * 1000;
const ALLOWED_DL_PREFIX = 'https://github.com/Alioth1017/relay-box/releases/download/';
const RELEASE_SUFFIXES = [
  'darwin-aarch64.dmg',
  'darwin-x86_64.dmg',
  'windows-x86_64_setup.exe',
  'linux-x86_64.deb',
  'linux-x86_64.AppImage',
  'SHA256SUMS.txt',
];

function parseSemver(tag) {
  const m = String(tag || '').trim().match(/^v?(\d+)\.(\d+)\.(\d+)/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return pa[i] > pb[i] ? 1 : -1;
  }
  return 0;
}

function applyReleaseManifest(manifest) {
  if (!manifest || typeof manifest !== 'object') return false;
  const tag = typeof manifest.tag === 'string' ? manifest.tag.trim() : '';
  if (!parseSemver(tag)) return false;

  const pill = document.getElementById('dl-version-pill');
  if (pill) pill.textContent = tag;

  const allLink = document.getElementById('dl-all-releases-link');
  if (allLink) allLink.title = tag;

  const assets = manifest.assets && typeof manifest.assets === 'object' ? manifest.assets : {};
  document.querySelectorAll('[data-release-asset]').forEach((el) => {
    const suffix = el.getAttribute('data-release-asset');
    if (!suffix) return;
    const entry = assets[suffix];
    if (!entry || typeof entry !== 'object') return;
    const url = typeof entry.url === 'string' ? entry.url : '';
    if (url.startsWith(ALLOWED_DL_PREFIX)) {
      el.setAttribute('href', url);
    }
    const sizeEl = document.querySelector(`[data-asset-size="${suffix}"]`);
    if (sizeEl && entry.size > 0) {
      sizeEl.textContent = formatBytes(entry.size);
    }
  });
  return true;
}

function normalizeGithubApiRelease(data) {
  const tag = typeof data?.tag_name === 'string' ? data.tag_name.trim() : '';
  if (!parseSemver(tag)) return null;
  const rawAssets = Array.isArray(data?.assets) ? data.assets : [];
  const assets = {};
  for (const item of rawAssets) {
    if (!item || typeof item.name !== 'string' || typeof item.browser_download_url !== 'string') continue;
    if (!item.browser_download_url.startsWith(ALLOWED_DL_PREFIX)) continue;
    const suffix = RELEASE_SUFFIXES.find((s) => item.name.endsWith(s));
    if (!suffix || assets[suffix]) continue;
    const size = Number(item.size);
    assets[suffix] = {
      name: item.name,
      url: item.browser_download_url,
      size: Number.isFinite(size) && size >= 0 ? size : 0,
    };
  }
  return { tag, assets };
}

function readCachedApiRelease() {
  try {
    const raw = sessionStorage.getItem(RELEASE_CACHE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed.ts !== 'number' || !parsed.manifest) return null;
    if (Date.now() - parsed.ts > RELEASE_CACHE_TTL_MS) return null;
    return parsed.manifest;
  } catch {
    return null;
  }
}

function writeCachedApiRelease(manifest) {
  try {
    sessionStorage.setItem(RELEASE_CACHE_KEY, JSON.stringify({ ts: Date.now(), manifest }));
  } catch {}
}

async function fetchJsonWithTimeout(url, options, timeoutMs) {
  const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
  try {
    const res = await fetch(url, { ...options, signal: ctrl?.signal });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function hydrateLatestRelease() {
  const pill = document.getElementById('dl-version-pill');
  const footerMeta = document.querySelector('.footer-meta');
  const fallbackMatch = footerMeta?.textContent?.match(/v[0-9]+\.[0-9]+\.[0-9]+/);
  const footerTag = fallbackMatch ? fallbackMatch[0] : '';
  if (pill && footerTag) {
    pill.textContent = footerTag;
  }

  // Tier 1: Same-origin manifest generated during Pages deploy (0 GitHub API calls).
  let appliedTag = '';
  const staticManifest = await fetchJsonWithTimeout('./latest-release.json', { cache: 'no-cache' }, 4000);
  if (staticManifest && applyReleaseManifest(staticManifest)) {
    appliedTag = staticManifest.tag;
  }

  // Tier 2: Only hit GitHub REST API if static manifest is missing or older than footer version.
  const needsApiCheck = !appliedTag || (footerTag && compareSemver(footerTag, appliedTag) > 0);
  if (!needsApiCheck) return;

  const cached = readCachedApiRelease();
  if (cached && (!appliedTag || compareSemver(cached.tag, appliedTag) > 0)) {
    applyReleaseManifest(cached);
    return;
  }

  const apiData = await fetchJsonWithTimeout(
    'https://api.github.com/repos/Alioth1017/relay-box/releases/latest',
    { headers: { Accept: 'application/vnd.github+json' } },
    6000
  );
  const apiManifest = normalizeGithubApiRelease(apiData);
  if (apiManifest) {
    writeCachedApiRelease(apiManifest);
    if (!appliedTag || compareSemver(apiManifest.tag, appliedTag) > 0) {
      applyReleaseManifest(apiManifest);
    }
  }
}

function initDownloads() {
  const os = detectVisitorPlatform();
  if (os) {
    const card = document.querySelector(`.dl-card[data-platform="${os}"]`);
    if (card) {
      card.classList.add('is-recommended');
      const badge = card.querySelector('.dl-rec-badge');
      if (badge) badge.hidden = false;
    }
  }
  hydrateLatestRelease();
}

document.querySelectorAll('.lang-btn').forEach((btn) => {
  btn.addEventListener('click', () => applyLanguage(btn.dataset.lang));
});

initTheme();
initTopologyTabs();
initTabGroups();
initCopyButtons();
applyLanguage(currentLang);
initDownloads();
initHeader();
