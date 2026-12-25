// relay-box GitHub Pages interactive script & bilingual i18n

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
    'meta.title': 'relay-box: 多地区 sing-box 中转与订阅汇聚服务',
    'meta.desc': '基于 sing-box 的开源代理中转网关：并发多协议订阅解析、VLESS + Reality / Hysteria2 分流、静态落地出口链式代理、8 家 DNS-01 自动 HTTPS、实时流量配额与独立 Web 控制台。',
    'skip_link': '跳转到主要内容',
    'nav.aria': '主导航',
    'nav.menu': '菜单',
    'nav.topology': '架构',
    'nav.capabilities': '特性',
    'nav.console': '控制台',
    'nav.deploy': '部署',
    'nav.ports': '端口',
    'lang.aria': '语言切换',
    'theme.toggle': '切换深浅色主题',
    'github.aria': 'GitHub 仓库',
    'hero.title': '一台主机，掌控多地区中转与订阅',
    'hero.subtitle': '基于 sing-box 的开源代理中转网关：VLESS + Reality / 可选 Hysteria2 分流、静态落地出口链式代理、8 家 DNS-01 自动 HTTPS、实时流量配额与独立 Web 控制台。',
    'hero.cta': '快速部署',
    'topo.tablist_aria': '中转流量路径',
    'topo.tab_public': '公网单端口分流',
    'topo.tab_lan': '局域网多端口出口',
    'topo.tab_sub': 'HTTPS 订阅汇聚',
    'topo.tab_admin': '独立管理后台',
    'topo.core_public': ':20820 · UUID routing',
    'topo.core_lan': ':20810+ · mixed auth',
    'topo.core_sub': ':20880 · token HTTPS',
    'topo.core_admin': ':20890 · CSRF & lock',
    'topo.desc_public': '单端口 TCP 20820（VLESS + Reality + Vision）依据客户端 UUID 自动路由至对应地区或 auto 测速组，无需为每个地区开放多个公网端口。',
    'topo.desc_lan': '局域网设备连接 20810-20819 的 mixed（HTTP/SOCKS5 复用 + 账密认证）端口，按端口直达对应地区上游，上游故障时自动回退本地缓存。',
    'topo.desc_sub': 'sub_server 在 20880 端口提供带 Token 路径保护的 HTTPS 订阅，非授权路径返回 404，并每 5 秒检测证书变动实现零停机热加载。',
    'topo.desc_admin': '独立管理后台默认仅绑定 127.0.0.1:20890，提供配置预览、AliDNS 证书签发与原子回滚；所有写入均受跨进程 sync_lock 与配置校验保护。',
    'svg.client_public': '公网客户端',
    'svg.client_lan': '局域网设备',
    'svg.client_sub': 'v2rayN / 移动端',
    'svg.client_admin': '管理员浏览器',
    'svg.right_upstreams': '多地区上游节点',
    'svg.right_cache': '容错缓存与测速',
    'svg.right_acme': '多商 DNS-01 自动证书',
    'svg.right_guard': '校验与原子回滚',
    'cap.title': '为长期稳定运行而设计的每个细节',
    'cap.desc': '把订阅解析、配置校验、证书续期与安全隔离收进一个轻量化服务，减少手工维护 JSON 与排障成本。',
    'cap.1_title': '并发汇聚、域名分流与链式落地',
    'cap.1_body': '并发预取 Base64、URI、Clash YAML 与 sing-box JSON 订阅并支持本地缓存兜底。可将地区串联至静态 socks/http 落地出口，为 auto 流量配置域名分流，并在面板在线切换 top_n 候选节点。',
    'cap.2_title': 'VLESS + Reality、可选 Hysteria2 与配额管控',
    'cap.2_body': '公网单端口 TCP 20820 与可选 UDP 20821（Hysteria2）均支持强隔离凭据。按 User-Agent 自动适配订阅格式，借助内置 sqlite3 WAL 统计用量并在到期或超额时自动暂停吊销。',
    'cap.3_title': '8 家 DNS-01 自动证书与 Webhook 告警',
    'cap.3_body': '内置 acme.sh 支持 AliDNS、Cloudflare、腾讯云、DNSPod、Route53、华为云、GoDaddy 与 Namecheap，到期前 30 天自动续期并可独立开关 HTTPS；支持 Telegram、Bark、飞书、企微、钉钉与 Webhook SSRF 安全告警。',
    'cap.4_title': '默认收口的安全边界',
    'cap.4_body': '管理端口默认仅绑定 127.0.0.1:20890，clash_api 仅限回环 20891 并配随机密钥；采用 HttpOnly SameSite=Strict、CSRF、防暴力破解锁定、公网入站拒绝私网/CGNAT IP、cap_drop: ALL 及日志自动脱敏。',
    'console.title': '零手写 JSON 的内置 Web 控制台',
    'console.desc': '首次启动自动进入引导模式，五个工作视图覆盖配置初始化、解析预览、多订阅分发、证书运维与故障排查，支持中英文一键切换。',
    'console.tablist_aria': 'Web 控制台视图',
    'console.tab_dash': '概览与体检',
    'console.tab_regions': '地区与订阅',
    'console.tab_subs': '自定义订阅',
    'console.tab_tls': '证书与 HTTPS',
    'console.tab_logs': '日志与备份',
    'console.mock_dash_title': '概览仪表盘与 Doctor 6 项体检',
    'console.mock_reg_title': '地区订阅与解析预览',
    'console.mock_sub_title': '默认订阅与强隔离自定义订阅',
    'console.mock_tls_title': '8 家 DNS-01 证书签发与独立 HTTPS 开关',
    'console.mock_log_title': '脱敏日志流与配置备份恢复',
    'mock.dash_k1': '实时观测',
    'mock.dash_k2': '公网入口',
    'mock.dash_k3': 'TLS 证书',
    'mock.dash_v3': 'Let\'s Encrypt，剩余 68 天',
    'mock.doc_1': 'sing-box 配置语法校验',
    'mock.doc_2': '守护进程与端口连通性',
    'mock.doc_3': 'TLS 证书链与剩余天数',
    'mock.doc_4': '带 Token 订阅鉴权拉取',
    'mock.doc_5': '未鉴权路径 404 拦截',
    'mock.doc_6': '局域网代理出口 IP 探测',
    'mock.pass': '通过',
    'mock.reg_auto': 'urltest 自动测速（复用全地区节点）',
    'mock.reg_note': '保存前自动执行 sing-box check 与跨进程同步锁保护；校验失败时原子回滚，不中断当前在线连接。',
    'mock.sub_default': '默认汇总订阅',
    'mock.sub_team': 'Team 协作订阅',
    'mock.sub_guest': '访客临时订阅',
    'mock.sub_active': '启用中，含用量头与二维码',
    'mock.sub_paused': '到期或超额自动暂停吊销',
    'mock.sub_note': '每条自定义订阅拥有独立 VLESS UUID 与 Token 轮换入口；高危轮换选项默认折叠，避免误操作导致现有客户端断线。',
    'mock.tls_k1': 'CA 与域名选项',
    'mock.tls_v1': 'Let\'s Encrypt / ZeroSSL，可选泛域名',
    'mock.tls_k2': '自动续期策略',
    'mock.tls_v2': '每 12 小时巡检，到期前 30 天续签',
    'mock.tls_k3': '热加载周期',
    'mock.tls_v3': 'sub_server 每 5 秒无感热重载',
    'mock.tls_sw1': '订阅服务启用 HTTPS（独立开关）',
    'mock.tls_sw2': '管理端页面启用 HTTPS（签发后手动勾选）',
    'mock.tls_sw3': '手动粘贴上传 fullchain.pem / privkey.pem',
    'mock.enabled': '已开启',
    'mock.optional': '按需开启',
    'mock.supported': '已支持',
    'mock.log_note': '实时日志自动隐藏订阅 Token 与敏感凭据，支持关键词过滤；导入 JSON 备份后自动同步管理端 HTTPS 状态并提示跳转。',
    'deploy.title': '三步启动，容器与裸金属共用同一套引擎',
    'deploy.desc': '提供 linux/amd64 与 linux/arm64 多架构 GHCR 预构建镜像，也支持通过 scripts/baremetal.sh 直接部署为 Linux systemd 或 macOS launchd 服务。',
    'deploy.tablist_aria': '部署方式',
    'deploy.tab_ghcr': 'Docker (GHCR 预构建)',
    'deploy.tab_local': 'Docker (本地构建)',
    'deploy.tab_bare': 'Linux / macOS 裸金属',
    'deploy.note_ghcr': '启动后访问 http://127.0.0.1:20890，在引导模式填入至少 1 条地区订阅 URL 并保存应用即可启动中转。',
    'deploy.note_local': '镜像内置 sing-box v1.14.9 与 acme.sh v3.1.0，零 docker.sock 权限需求，默认启用 cap_drop: ALL。',
    'deploy.note_bare': '自动创建独立 .venv、下载对应系统架构的 sing-box 并注册 systemd（Linux）或 launchd + caffeinate（macOS）。',
    'copy.ghcr': '复制 GHCR 部署命令',
    'copy.local': '复制本地构建命令',
    'copy.bare': '复制裸金属部署命令',
    'copy.ok': '已复制',
    'copy.fail': '复制失败',
    'proto.formats_title': '支持的订阅格式',
    'proto.formats_body': 'Base64 分享链接（兼容 URL-safe 与缺 = 填充）、明文 URI 列表、原生 sing-box JSON、Clash / Mihomo YAML、本地 file:// 文件。',
    'proto.outbound_title': '出站协议与路由',
    'proto.outbound_body': 'anytls, vless, hysteria2, tuic, trojan, vmess, shadowsocks + 静态 socks/http 落地出口与域名分流规则',
    'proto.public_title': '公网入站',
    'proto.public_body': 'VLESS + Reality + Vision（TCP 20820）与可选 Hysteria2（UDP 20821），按订阅独立隔离凭据。',
    'proto.lan_title': '局域网入站',
    'proto.lan_body': 'mixed（HTTP + SOCKS5 同端口复用，账密认证），可通过 lan_listen 精确限制监听网卡。',
    'ports.title': '清晰的端口边界与防火墙策略',
    'ports.desc': '遵循最小暴露面原则，除公网单端口入口外，管理界面与局域网代理默认不面向公网暴露。',
    'ports.caption': 'relay-box 默认端口与防火墙映射建议',
    'ports.col_port': '默认端口',
    'ports.col_proto': '协议与用途',
    'ports.col_expose': '是否映射公网',
    'ports.col_note': '说明',
    'ports.r1_proto': 'VLESS + Reality + Vision',
    'ports.r1_expose': '必须映射',
    'ports.r1_note': '公网代理唯一主入口，全部地区共用',
    'ports.r5_proto': 'Hysteria2（可选 QUIC/H3）',
    'ports.r5_expose': '按需映射',
    'ports.r5_note': '默认关闭；需先安装 TLS 证书并取消注释 Compose 中的 UDP 映射',
    'ports.r2_proto': '订阅 HTTP/HTTPS 服务',
    'ports.r2_expose': '按需映射',
    'ports.r2_note': '仅需在公网刷新 v2rayN 等客户端订阅时映射',
    'ports.r3_proto': 'Web 配置控制台',
    'ports.r3_expose': '严禁公网暴露',
    'ports.r3_note': '默认仅绑定 127.0.0.1；内网访问按需改为局域网 IP 或经 VPN 访问',
    'ports.r4_proto': '局域网 mixed (HTTP/SOCKS5)',
    'ports.r4_expose': '严禁公网暴露',
    'ports.r4_note': '仅限可信局域网内设备使用，支持账密认证',
    'footer.readme_zh': '中文文档',
    'footer.readme_en': 'English Docs',
  },
  en: {
    'meta.title': 'relay-box: Multi-region sing-box relay & subscription hub',
    'meta.desc': 'Self-hosted sing-box relay gateway with concurrent multi-protocol parsing, VLESS + Reality / Hysteria2 routing, detour exit chaining, 8-provider DNS-01 HTTPS, live telemetry, and Web Admin.',
    'skip_link': 'Skip to main content',
    'nav.aria': 'Primary navigation',
    'nav.menu': 'Menu',
    'nav.topology': 'Topology',
    'nav.capabilities': 'Features',
    'nav.console': 'Console',
    'nav.deploy': 'Deploy',
    'nav.ports': 'Ports',
    'lang.aria': 'Language switcher',
    'theme.toggle': 'Toggle color theme',
    'github.aria': 'GitHub repository',
    'hero.title': 'One host for every region and subscription',
    'hero.subtitle': 'Self-hosted sing-box relay gateway with VLESS + Reality / Hysteria2 routing, static exit chaining, 8-provider DNS-01 HTTPS, live telemetry with quotas, and a standalone Web Admin console.',
    'hero.cta': 'Quick deploy',
    'topo.tablist_aria': 'Relay traffic paths',
    'topo.tab_public': 'Public VLESS :20820',
    'topo.tab_lan': 'LAN mixed :20810+',
    'topo.tab_sub': 'Subscription :20880',
    'topo.tab_admin': 'Web Admin :20890',
    'topo.core_public': ':20820 · UUID routing',
    'topo.core_lan': ':20810+ · mixed auth',
    'topo.core_sub': ':20880 · token HTTPS',
    'topo.core_admin': ':20890 · CSRF & lock',
    'topo.desc_public': 'Single public TCP port 20820 (VLESS + Reality + Vision) routes each client UUID to its assigned region or auto urltest group, avoiding multiple open ports.',
    'topo.desc_lan': 'LAN devices connect to authenticated mixed (HTTP/SOCKS5) ports 20810-20819 mapped per region, with automatic cache fallback when an upstream fails.',
    'topo.desc_sub': 'sub_server serves token-protected HTTPS subscriptions on port 20880, returns 404 on unauthorized paths, and hot-reloads renewed certificates every 5 seconds.',
    'topo.desc_admin': 'The standalone admin UI binds to 127.0.0.1:20890 by default with parse preview, AliDNS certificate issuance, cross-process sync_lock, and atomic rollback.',
    'svg.client_public': 'Public clients',
    'svg.client_lan': 'LAN devices',
    'svg.client_sub': 'v2rayN / Mobile',
    'svg.client_admin': 'Admin browser',
    'svg.right_upstreams': 'Region upstreams',
    'svg.right_cache': 'Cache & urltest',
    'svg.right_acme': '8-provider DNS-01 HTTPS',
    'svg.right_guard': 'Validation & rollback',
    'cap.title': 'Built for unattended, reliable operation',
    'cap.desc': 'Subscription parsing, syntax checks, certificate renewal, and security boundaries live inside one compact service so you never hand-edit JSON.',
    'cap.1_title': 'Concurrent aggregation, routing & exit chaining',
    'cap.1_body': 'Prefetches Base64, URI, Clash YAML, and sing-box JSON feeds concurrently with cache fallback. Chain regions through static socks/http exit nodes, route domains for auto traffic, and switch top_n candidates online.',
    'cap.2_title': 'VLESS + Reality, optional Hysteria2 & quotas',
    'cap.2_body': 'Expose single-port TCP 20820 plus optional UDP 20821 (Hysteria2) with isolated credentials. Auto-adapt subscription format by User-Agent, enforce expiry and monthly traffic caps via sqlite3 WAL, and auto-revoke on breach.',
    'cap.3_title': '8-provider DNS-01 HTTPS & Webhook alerts',
    'cap.3_body': 'Bundles acme.sh for AliDNS, Cloudflare, Tencent, DNSPod, Route53, Huawei, GoDaddy, and Namecheap with auto-renewal and separate HTTPS toggles. SSRF-safe alerts support Telegram, Bark, Feishu, WeCom, DingTalk, and Webhooks.',
    'cap.4_title': 'Hardened security defaults out of the box',
    'cap.4_body': 'Binds admin to 127.0.0.1:20890 and clash_api to loopback 20891 with random secrets, HttpOnly SameSite=Strict cookies, CSRF, brute-force lockout, private/CGNAT IP rejection on public inbounds, cap_drop: ALL, and redacted logs.',
    'console.title': 'Zero-JSON Web Admin console',
    'console.desc': 'Enters Setup Mode automatically on first boot. Five focused views handle onboarding, parse previews, custom subscriptions, TLS automation, and logs in English or Chinese.',
    'console.tablist_aria': 'Web Admin console views',
    'console.tab_dash': 'Dashboard & Doctor',
    'console.tab_regions': 'Regions & Subs',
    'console.tab_subs': 'Custom Subscriptions',
    'console.tab_tls': 'TLS & HTTPS',
    'console.tab_logs': 'Logs & Backup',
    'console.mock_dash_title': 'Overview dashboard and 6-step Doctor check',
    'console.mock_reg_title': 'Region subscriptions and live parse preview',
    'console.mock_sub_title': 'Default feed and strongly isolated subscriptions',
    'console.mock_tls_title': '8-provider DNS-01 issuance & independent HTTPS',
    'console.mock_log_title': 'Redacted log stream and backup restore',
    'mock.dash_k1': 'Live telemetry',
    'mock.dash_k2': 'Public entry',
    'mock.dash_k3': 'TLS certificate',
    'mock.dash_v3': 'Let\'s Encrypt, 68 days left',
    'mock.doc_1': 'sing-box config syntax check',
    'mock.doc_2': 'Daemon PIDs and port reachability',
    'mock.doc_3': 'TLS certificate chain and expiry',
    'mock.doc_4': 'Token-authenticated subscription fetch',
    'mock.doc_5': 'Unauthenticated path 404 blocking',
    'mock.doc_6': 'LAN proxy egress IP probe',
    'mock.pass': 'Pass',
    'mock.reg_auto': 'urltest auto latency (reuses all regions)',
    'mock.reg_note': 'Runs sing-box check under a cross-process sync_lock before saving, and rolls back atomically on error without dropping active traffic.',
    'mock.sub_default': 'Default combined feed',
    'mock.sub_team': 'Team shared feed',
    'mock.sub_guest': 'Guest temporary feed',
    'mock.sub_active': 'Active · Userinfo & QR',
    'mock.sub_paused': 'Auto-pauses on expiry/cap',
    'mock.sub_note': 'Each custom subscription uses a unique VLESS UUID. Destructive key and token rotation controls stay collapsed by default to avoid accidental outages.',
    'mock.tls_k1': 'CA and SAN options',
    'mock.tls_v1': 'Let\'s Encrypt / ZeroSSL, optional wildcard',
    'mock.tls_k2': 'Auto-renewal schedule',
    'mock.tls_v2': 'Checks every 12h, renews within 30 days',
    'mock.tls_k3': 'Hot reload interval',
    'mock.tls_v3': 'sub_server reloads certs every 5s',
    'mock.tls_sw1': 'Enable HTTPS for subscriptions (separate toggle)',
    'mock.tls_sw2': 'Enable HTTPS for Web Admin (opt-in after issue)',
    'mock.tls_sw3': 'Manual PEM upload (fullchain / privkey)',
    'mock.enabled': 'On',
    'mock.optional': 'Opt-in',
    'mock.supported': 'Ready',
    'mock.log_note': 'Live logs redact subscription tokens and secrets automatically with keyword filtering. JSON backup restore keeps admin HTTPS state synchronized.',
    'deploy.title': 'Deploy in minutes on Docker or bare metal',
    'deploy.desc': 'Use multi-arch linux/amd64 and linux/arm64 GHCR images, or install directly as a Linux systemd or macOS launchd service with scripts/baremetal.sh.',
    'deploy.tablist_aria': 'Deployment method',
    'deploy.tab_ghcr': 'Docker (GHCR)',
    'deploy.tab_local': 'Docker (Local build)',
    'deploy.tab_bare': 'Linux / macOS Bare-metal',
    'deploy.note_ghcr': 'Open http://127.0.0.1:20890 after startup, add at least one region subscription URL in Setup Mode, and click Save & Apply.',
    'deploy.note_local': 'Bundles sing-box v1.14.9 and acme.sh v3.1.0 with zero docker.sock access and cap_drop: ALL enabled by default.',
    'deploy.note_bare': 'Creates an isolated .venv, fetches sing-box for your OS/arch, and registers systemd (Linux) or launchd + caffeinate (macOS).',
    'copy.ghcr': 'Copy GHCR deploy commands',
    'copy.local': 'Copy local build commands',
    'copy.bare': 'Copy bare-metal commands',
    'copy.ok': 'Copied',
    'copy.fail': 'Copy failed',
    'proto.formats_title': 'Subscription formats',
    'proto.formats_body': 'Base64 share links (URL-safe and padding-tolerant), plain URI lists, native sing-box JSON, Clash / Mihomo YAML, and local file:// paths.',
    'proto.outbound_title': 'Outbound & routing',
    'proto.outbound_body': 'anytls, vless, hysteria2, tuic, trojan, vmess, shadowsocks + static socks/http detour exits & domain route_rules',
    'proto.public_title': 'Public inbound',
    'proto.public_body': 'VLESS + Reality + Vision (TCP 20820) and optional Hysteria2 (UDP 20821), isolated per subscription.',
    'proto.lan_title': 'LAN inbound',
    'proto.lan_body': 'Authenticated mixed (HTTP + SOCKS5) ports per region, restrictable via lan_listen.',
    'ports.title': 'Clear port boundaries by default',
    'ports.desc': 'Designed for a minimal attack surface: only the single public entry port is required externally, while admin and LAN proxies stay private.',
    'ports.caption': 'relay-box default ports and firewall guidance',
    'ports.col_port': 'Default port',
    'ports.col_proto': 'Protocol and purpose',
    'ports.col_expose': 'Public exposure',
    'ports.col_note': 'Notes',
    'ports.r1_proto': 'VLESS + Reality + Vision',
    'ports.r1_expose': 'Required',
    'ports.r1_note': 'Single public proxy entry shared by all regions',
    'ports.r5_proto': 'Hysteria2 (optional QUIC/H3)',
    'ports.r5_expose': 'Optional',
    'ports.r5_note': 'Off by default; requires TLS cert and uncommenting UDP mapping',
    'ports.r2_proto': 'Subscription HTTP/HTTPS server',
    'ports.r2_expose': 'Optional',
    'ports.r2_note': 'Expose only when refreshing v2rayN or mobile feeds remotely',
    'ports.r3_proto': 'Web Admin console',
    'ports.r3_expose': 'Never expose',
    'ports.r3_note': 'Binds to 127.0.0.1 by default; use LAN IP or VPN for remote access',
    'ports.r4_proto': 'LAN mixed (HTTP/SOCKS5)',
    'ports.r4_expose': 'Never expose',
    'ports.r4_note': 'For trusted LAN clients only with username/password auth',
    'footer.readme_zh': '中文文档',
    'footer.readme_en': 'English Docs',
  },
};

let currentLang = document.documentElement.lang === 'zh-CN' ? 'zh-CN' : 'en';
let activeRoute = 'public';
let lastCopyMessage = '';
const copyTimers = new WeakMap();

function t(key) {
  return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
}

function applyLanguage(lang) {
  currentLang = lang === 'zh-CN' ? 'zh-CN' : 'en';
  document.documentElement.lang = currentLang;
  try {
    localStorage.setItem('rb_site_lang', currentLang);
  } catch (e) {}

  document.title = t('meta.title');
  const descMeta = document.querySelector('meta[name="description"]');
  if (descMeta) descMeta.setAttribute('content', t('meta.desc'));

  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.getAttribute('data-i18n');
    if (key) el.textContent = t(key);
  });

  document.querySelectorAll('[data-i18n-aria-label]').forEach((el) => {
    const key = el.getAttribute('data-i18n-aria-label');
    if (key) el.setAttribute('aria-label', t(key));
  });

  document.querySelectorAll('.lang-btn').forEach((btn) => {
    btn.setAttribute('aria-pressed', String(btn.dataset.lang === currentLang));
  });

  // Sync responsive table stacked labels
  const portsTable = document.getElementById('ports-table');
  if (portsTable) {
    portsTable.style.setProperty('--label-1', JSON.stringify(t('ports.col_port')));
    portsTable.style.setProperty('--label-2', JSON.stringify(t('ports.col_proto')));
    portsTable.style.setProperty('--label-3', JSON.stringify(t('ports.col_expose')));
    portsTable.style.setProperty('--label-4', JSON.stringify(t('ports.col_note')));
  }

  // Re-sync dynamic topology caption & core label
  setTopologyRoute(activeRoute);

  // Re-measure responsive header width after translation change
  requestAnimationFrame(() => updateHeaderLayout(true));
}

// Theme switcher
function initTheme() {
  const toggle = document.getElementById('theme-toggle');
  if (!toggle) return;
  toggle.addEventListener('click', () => {
    const explicit = document.documentElement.dataset.theme;
    const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
    const isDark = explicit ? explicit === 'dark' : prefersDark;
    const next = isDark ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem('rb_site_theme', next);
    } catch (e) {}
  });
}

// Responsive Navbar (MWG navbar pattern)
const header = document.getElementById('site-header');
const headerInner = header ? header.querySelector('.header-inner') : null;
const siteMenu = document.getElementById('site-menu');
let lastHeaderWidth = 0;

function updateHeaderLayout(forceRemeasure = false) {
  if (!header || !headerInner || !siteMenu) return;
  const width = header.getBoundingClientRect().width;
  const currentlyWide = header.classList.contains('is-wide');
  if (!forceRemeasure && !currentlyWide && width <= lastHeaderWidth) {
    return;
  }
  lastHeaderWidth = width;

  const wasOpen = !currentlyWide && siteMenu.matches(':popover-open');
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
    const ro = new ResizeObserver(() => updateHeaderLayout(false));
    ro.observe(header);
    ro.observe(siteMenu);
  }
  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(() => updateHeaderLayout(true));
  }
  updateHeaderLayout(true);

  // Close mobile popover menu on anchor click & update aria-current on scroll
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

// Interactive Topology Route Selector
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

// Accessible Tab Groups (MWG tabs pattern with hidden="until-found")
function initTabGroups() {
  document.querySelectorAll('.tabs-shell').forEach((shell) => {
    const tabs = Array.from(shell.querySelectorAll('.tablist > .tab-btn'));
    const panels = Array.from(shell.querySelectorAll('.tab-panels-stack > [role="tabpanel"]'));

    // Upgrade non-active panels to hidden="until-found" progressively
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

// Copy Button (MWG copy-button pattern)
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

// Language switcher listeners
document.querySelectorAll('.lang-btn').forEach((btn) => {
  btn.addEventListener('click', () => applyLanguage(btn.dataset.lang));
});

initTheme();
initTopologyTabs();
initTabGroups();
initCopyButtons();
applyLanguage(currentLang);
initHeader();
