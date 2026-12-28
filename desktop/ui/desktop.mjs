import { applyI18n, normalizeLang, t } from "./i18n.mjs";

const tauriInvoke = window.__TAURI__?.core?.invoke;
const tauriListen = window.__TAURI__?.event?.listen;
const IS_TAURI = typeof tauriInvoke === "function";

const STORAGE_THEME_KEY = "relay-box-desktop-theme";
const STORAGE_LANG_KEY = "relay-box-desktop-lang";
const MAX_LOG_LINES = 500;
const POLL_INTERVAL_MS = 2500;

const previewState = {
  local: {
    running: true,
    setup_mode: false,
    connected: true,
    core_mode: "user",
    admin_port: 21890,
    lan_auto_port: 21810,
    routing_mode: "rule",
    active_region: "auto",
    regions: [
      { tag: "us", remark: "relay-US", delay_ms: 112 },
      { tag: "jp", remark: "relay-JP", delay_ms: 48 },
      { tag: "sg", remark: "relay-SG", delay_ms: 66 },
      { tag: "de", remark: "relay-DE", delay_ms: 184 }
    ],
    system_proxy_enabled: false,
    tun_enabled: false,
    tun_capability: {
      capable: false,
      helper_installed: false,
      reason: "M2 privileged helper is not installed yet."
    },
    up_bps: 184320,
    down_bps: 2457600,
    active_conns: 14,
    version: "2.2.0",
    last_error: ""
  },
  nodes: [
    {
      id: "node-1",
      name: "Tokyo VPS",
      url: "https://tokyo.example.com:20890",
      pinned_spki_sha256: "9b2f7c1e4a6d8e02f3a1c5b7d9e0f2a4c6b8d0e2f4a6c8e0b2d4f6a8c0e2b4d6",
      has_saved_credential: true,
      connected: false,
      status: null
    },
    {
      id: "node-2",
      name: "Frankfurt Edge",
      url: "https://fra.example.com:20890",
      pinned_spki_sha256: "",
      has_saved_credential: false,
      connected: true,
      status: {
        running: true,
        regions_count: 6,
        version: "2.2.0",
        cert_expires: "2027-03-14"
      }
    }
  ],
  prefs: {
    theme: "auto",
    lang: "en"
  }
};

const state = {
  data: null,
  selectedId: "local",
  theme: "auto",
  lang: "en",
  autostartEnabled: false,
  busyLocal: false,
  busyHelper: false,
  busyUpdater: false,
  updaterResult: null,
  logsOpen: false,
  logs: [],
  doctorByNode: new Map(),
  probeResult: null,
  pendingRemoveId: null,
  pollTimer: null
};

const $ = (id) => document.getElementById(id);

function tr(key, vars) {
  return t(key, vars, state.lang);
}

function detectTunDriver() {
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes("win")) return "Wintun";
  if (ua.includes("mac")) return "utun";
  return "Linux TUN";
}

function formatRate(bps) {
  const n = Math.max(0, Number(bps) || 0);
  if (n < 1024) return `${Math.round(n)} B/s`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB/s`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB/s`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB/s`;
}

function formatHostname(rawUrl) {
  try {
    return new URL(rawUrl).host;
  } catch {
    return String(rawUrl || "");
  }
}

function isValidHttpUrl(raw, httpsOnly = false) {
  try {
    const u = new URL(String(raw || "").trim());
    if (httpsOnly) return u.protocol === "https:";
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

function extractErrorMessage(err) {
  if (!err) return "Unknown error";
  if (typeof err === "string") return err;
  if (typeof err.message === "string" && err.message) return err.message;
  return String(err);
}

function showToast(message, variant = "ok") {
  const region = $("toast-region");
  if (!region) return;
  const el = document.createElement("div");
  el.className = `toast toast-${variant}`;
  el.setAttribute("role", "status");
  el.textContent = message;
  region.appendChild(el);
  while (region.children.length > 4) {
    region.firstElementChild?.remove();
  }
  window.setTimeout(() => {
    el.remove();
  }, 3400);
}

async function ipcCall(cmd, args = {}) {
  if (IS_TAURI) {
    return tauriInvoke(cmd, args);
  }
  return previewInvoke(cmd, args);
}

function previewInvoke(cmd, args) {
  switch (cmd) {
    case "desktop_get_state":
      return structuredClone(previewState);
    case "local_quick_connect":
      previewState.local.setup_mode = false;
      previewState.local.running = true;
      previewState.local.connected = true;
      previewState.local.last_error = "";
      return structuredClone(previewState.local);
    case "local_set_connected":
      previewState.local.connected = Boolean(args.connected);
      previewState.local.running = Boolean(args.connected);
      if (!args.connected) {
        previewState.local.up_bps = 0;
        previewState.local.down_bps = 0;
        previewState.local.active_conns = 0;
        previewState.local.system_proxy_enabled = false;
      } else {
        previewState.local.up_bps = 184320;
        previewState.local.down_bps = 2457600;
        previewState.local.active_conns = 14;
      }
      return structuredClone(previewState.local);
    case "local_switch_region":
      previewState.local.active_region = String(args.target || "auto");
      return structuredClone(previewState.local);
    case "local_set_routing_mode":
      previewState.local.routing_mode = String(args.mode || "rule");
      return structuredClone(previewState.local);
    case "local_set_system_proxy":
      previewState.local.system_proxy_enabled = Boolean(args.enabled);
      return structuredClone(previewState.local);
    case "local_set_tun":
      if (args.enabled && !previewState.local.tun_capability?.capable) {
        throw new Error(previewState.local.tun_capability?.reason || "TUN helper unavailable");
      }
      previewState.local.tun_enabled = Boolean(args.enabled);
      return structuredClone(previewState.local);
    case "helper_status":
      return {
        ...structuredClone(previewState.local.tun_capability),
        socket_path: "/var/run/relay-box/helper.sock",
        install_supported: true
      };
    case "helper_install":
      previewState.local.tun_capability = {
        capable: true,
        platform_ok: true,
        dev_tun_ok: true,
        cap_net_admin_ok: true,
        helper_installed: true,
        reason: ""
      };
      return {
        ...structuredClone(previewState.local.tun_capability),
        socket_path: "/var/run/relay-box/helper.sock",
        install_supported: true
      };
    case "helper_uninstall":
      previewState.local.tun_enabled = false;
      previewState.local.tun_capability = {
        capable: false,
        platform_ok: true,
        dev_tun_ok: false,
        cap_net_admin_ok: false,
        helper_installed: false,
        reason: "Privileged TUN helper is not installed."
      };
      return {
        ...structuredClone(previewState.local.tun_capability),
        socket_path: "/var/run/relay-box/helper.sock",
        install_supported: true
      };
    case "local_get_logs":
      return {
        lines: [
          "[preview] sing-box core started (user mode, version 2.2.0)",
          `[preview] mixed inbound listening on 127.0.0.1:${previewState.local.lan_auto_port}`,
          `[preview] active clash_mode=${previewState.local.routing_mode} desktop-out=${previewState.local.active_region}`,
          "[preview] subscription synced: 4 regions available"
        ]
      };
    case "open_full_console":
      return { opened: true, nodeId: args.nodeId || "local" };
    case "node_probe_cert": {
      const host = formatHostname(args.url || "https://node.example.com:20890");
      return {
        subject: `CN=${host}`,
        issuer: `CN=${host} (self-signed preview)`,
        not_after: "2027-12-28T00:00:00Z",
        spki_sha256: "3d8a1c7f2e90b456d123a8f0c9e4b2a17f6e5d4c3b2a1908f7e6d5c4b3a29180",
        trusted_by_webpki: false
      };
    }
    case "node_add": {
      const created = {
        id: `node-${Date.now()}`,
        name: String(args.name || "Node"),
        url: String(args.url || ""),
        pinned_spki_sha256: String(args.pinnedSpkiSha256 || ""),
        connected: false,
        status: null
      };
      previewState.nodes.push(created);
      return structuredClone(created);
    }
    case "node_remove":
      previewState.nodes = previewState.nodes.filter((n) => n.id !== args.nodeId);
      return { removed: true };
    case "node_login": {
      const target = previewState.nodes.find((n) => n.id === args.nodeId);
      if (target) {
        target.connected = true;
        if (args.rememberInKeychain) target.has_saved_credential = true;
        target.status = {
          running: true,
          regions_count: 4,
          version: "3.0.0",
          cert_expires: "2027-12-28"
        };
      }
      return { ok: true, node: target ? structuredClone(target) : null, keychain_error: null };
    }
    case "node_unlock_from_keychain": {
      const target = previewState.nodes.find((n) => n.id === args.nodeId);
      if (!target || !target.has_saved_credential) {
        throw new Error("No saved password found in OS Keychain for this node.");
      }
      target.connected = true;
      target.status = {
        running: true,
        regions_count: 4,
        version: "3.0.0",
        cert_expires: "2027-12-28"
      };
      return { ok: true, node: structuredClone(target) };
    }
    case "node_forget_keychain": {
      const target = previewState.nodes.find((n) => n.id === args.nodeId);
      if (target) target.has_saved_credential = false;
      return { ok: true, node: target ? structuredClone(target) : null };
    }
    case "get_autostart":
      return Boolean(previewState.prefs.autostart);
    case "set_autostart":
      previewState.prefs.autostart = Boolean(args.enabled);
      return Boolean(previewState.prefs.autostart);
    case "updater_check":
      return {
        configured: false,
        current_version: "3.0.0",
        latest_version: "3.0.0",
        update_available: false,
        release_notes: null,
        download_url: null,
        message: "You are up to date (v3.0.0)."
      };
    case "updater_install":
      throw new Error("In-app auto-install requires a signed release build with RELAY_UPDATER_PUBKEY; please download the update from GitHub Releases.");
    case "node_refresh": {
      const target = previewState.nodes.find((n) => n.id === args.nodeId);
      return target ? structuredClone(target) : null;
    }
    case "node_sync":
      return { ok: true };
    case "node_doctor":
      return {
        checks: [
          { name: "sing-box core", status: "ok", detail: "Running v2.2.0" },
          { name: "TLS certificate", status: "warn", detail: "Self-signed certificate pinned via SPKI" },
          { name: "Outbound latency", status: "ok", detail: "4/4 regions reachable" }
        ]
      };
    case "node_import_sub_to_local":
      return { ok: true };
    case "save_prefs":
      previewState.prefs = { theme: args.theme, lang: args.lang };
      return { ok: true };
    default:
      throw new Error(`Unsupported command: ${cmd}`);
  }
}

function applyTheme(theme) {
  const value = theme === "light" || theme === "dark" ? theme : "auto";
  state.theme = value;
  if (value === "auto") {
    document.documentElement.removeAttribute("data-theme");
  } else {
    document.documentElement.setAttribute("data-theme", value);
  }
  document.querySelectorAll("[data-set-theme]").forEach((btn) => {
    const active = btn.getAttribute("data-set-theme") === value;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-pressed", String(active));
  });
}

function applyLang(lang) {
  state.lang = normalizeLang(lang);
  applyI18n(document, state.lang);
  document.querySelectorAll("[data-set-lang]").forEach((btn) => {
    const active = btn.getAttribute("data-set-lang") === state.lang;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-pressed", String(active));
  });
  render();
}

async function persistPrefs() {
  try {
    localStorage.setItem(STORAGE_THEME_KEY, state.theme);
    localStorage.setItem(STORAGE_LANG_KEY, state.lang);
  } catch {
    // ignore storage errors in restricted webviews
  }
  try {
    await ipcCall("save_prefs", { theme: state.theme, lang: state.lang });
  } catch {
    // non-fatal preference save error
  }
}

function getSelectedNode() {
  if (state.selectedId === "local") return null;
  return (state.data?.nodes || []).find((n) => n.id === state.selectedId) || null;
}

function modeLabel(mode) {
  if (mode === "global") return tr("mode.global");
  if (mode === "direct") return tr("mode.direct");
  return tr("mode.rule");
}

function createLockIcon() {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", "node-badge-lock");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.5");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  const rect = document.createElementNS(ns, "rect");
  rect.setAttribute("x", "3.2");
  rect.setAttribute("y", "7.2");
  rect.setAttribute("width", "9.6");
  rect.setAttribute("height", "6.2");
  rect.setAttribute("rx", "1.5");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", "M5.4 7.2V5.3a2.6 2.6 0 0 1 5.2 0v1.9");
  svg.appendChild(rect);
  svg.appendChild(path);
  return svg;
}

function renderRail() {
  const local = state.data?.local;
  const nodes = state.data?.nodes || [];

  const navLocal = $("nav-local");
  const isLocalActive = state.selectedId === "local";
  navLocal.classList.toggle("is-active", isLocalActive);
  if (isLocalActive) navLocal.setAttribute("aria-current", "page");
  else navLocal.removeAttribute("aria-current");

  const localDot = $("rail-local-dot");
  localDot.className = "status-dot";
  if (local?.last_error) localDot.classList.add("is-danger");
  else if (local?.connected) localDot.classList.add("is-ok");
  else if (local?.setup_mode) localDot.classList.add("is-warn");

  const localPill = $("rail-local-pill");
  if (local?.setup_mode) {
    localPill.textContent = tr("mode.setup");
    localPill.className = "pill pill-xs pill-warn-soft";
  } else {
    localPill.textContent = modeLabel(local?.routing_mode);
    localPill.className = local?.connected ? "pill pill-xs pill-accent" : "pill pill-xs";
  }

  const localMeta = $("rail-local-meta");
  localMeta.textContent = local?.connected
    ? `${tr("status.connected")} · :${local.lan_auto_port || 21810}`
    : (local?.setup_mode ? tr("status.setup") : tr("status.stopped"));

  const list = $("node-list");
  const empty = $("node-list-empty");
  list.replaceChildren();
  empty.hidden = nodes.length > 0;

  for (const node of nodes) {
    const li = document.createElement("li");
    const btn = document.createElement("button");
    btn.type = "button";
    const active = state.selectedId === node.id;
    btn.className = active ? "rail-item is-active" : "rail-item";
    if (active) btn.setAttribute("aria-current", "page");
    btn.addEventListener("click", () => {
      state.selectedId = node.id;
      render();
    });

    const dot = document.createElement("span");
    dot.className = "status-dot";
    dot.setAttribute("aria-hidden", "true");
    if (node.connected) {
      dot.classList.add(node.status?.running === false ? "is-warn" : "is-ok");
    }

    const body = document.createElement("span");
    body.className = "rail-item-body";
    const title = document.createElement("span");
    title.className = "rail-item-title";
    title.textContent = node.name || formatHostname(node.url);
    const meta = document.createElement("span");
    meta.className = "rail-item-meta mono";
    const host = formatHostname(node.url);
    const count = node.status?.regions_count ?? node.status?.regions?.length;
    meta.textContent = count != null
      ? `${host} · ${tr("remote.regions_count", { count })}`
      : host;
    body.appendChild(title);
    body.appendChild(meta);

    btn.appendChild(dot);
    btn.appendChild(body);
    if (!node.connected) {
      btn.appendChild(createLockIcon());
    }
    li.appendChild(btn);
    list.appendChild(li);
  }
}

function renderLocalView() {
  const local = state.data?.local;
  if (!local) return;

  const isSetup = Boolean(local.setup_mode);
  const isConnected = Boolean(local.connected);
  const port = local.lan_auto_port || 21810;
  const modeText = local.core_mode === "helper_tun" ? tr("local.mode_tun") : tr("local.mode_user");

  const statusPill = $("local-status-pill");
  if (state.busyLocal) {
    statusPill.textContent = tr("status.starting");
    statusPill.className = "pill pill-accent";
  } else if (isSetup) {
    statusPill.textContent = tr("status.setup");
    statusPill.className = "pill pill-warn-soft";
  } else if (local.last_error && !isConnected) {
    statusPill.textContent = tr("status.error");
    statusPill.className = "pill pill-danger-soft";
  } else if (isConnected) {
    statusPill.textContent = `${tr("status.connected")} · ${modeText}`;
    statusPill.className = "pill pill-ok-soft";
  } else {
    statusPill.textContent = tr("status.stopped");
    statusPill.className = "pill";
  }

  $("local-subtitle").textContent = isSetup
    ? tr("local.subtitle_setup")
    : (isConnected ? tr("local.subtitle_running", { mode: modeText }) : tr("local.subtitle_stopped"));

  const errBanner = $("local-error-banner");
  if (local.last_error) {
    $("local-error-text").textContent = local.last_error;
    errBanner.hidden = false;
  } else {
    errBanner.hidden = true;
  }

  $("local-onboarding").hidden = !isSetup;
  $("local-hero").hidden = isSetup;
  $("local-controls").hidden = isSetup;
  $("local-toggles").hidden = isSetup;

  // Hero card
  const heroCard = $("local-hero");
  const heroInd = $("hero-indicator");
  heroCard.classList.toggle("is-connected", isConnected);
  heroInd.classList.toggle("is-connected", isConnected && !state.busyLocal);
  heroInd.classList.toggle("is-busy", state.busyLocal);
  $("hero-title").textContent = isConnected
    ? tr("local.hero_connected_title")
    : tr("local.hero_stopped_title");
  $("hero-desc").textContent = isConnected
    ? tr("local.hero_connected_desc", { port, version: local.version || "—" })
    : tr("local.hero_stopped_desc", { port });

  const toggleBtn = $("btn-local-toggle");
  toggleBtn.disabled = state.busyLocal;
  toggleBtn.classList.toggle("is-connected", isConnected);
  $("btn-local-toggle-label").textContent = state.busyLocal
    ? (isConnected ? tr("local.disconnecting") : tr("local.connecting"))
    : (isConnected ? tr("local.disconnect") : tr("local.connect"));

  // Routing mode segmented buttons
  const activeMode = local.routing_mode || "rule";
  document.querySelectorAll("[data-routing-mode]").forEach((btn) => {
    const active = btn.getAttribute("data-routing-mode") === activeMode;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-pressed", String(active));
    btn.disabled = state.busyLocal;
  });

  // Region selector pills
  const regionBox = $("region-pills");
  regionBox.replaceChildren();
  const activeRegion = local.active_region || "auto";
  const makeRegionPill = (target, label, delayMs = null) => {
    const b = document.createElement("button");
    b.type = "button";
    const active = activeRegion === target;
    b.className = active ? "region-pill is-active" : "region-pill";
    b.setAttribute("aria-pressed", String(active));
    b.disabled = state.busyLocal;
    const lbl = document.createElement("span");
    lbl.textContent = label;
    b.appendChild(lbl);
    if (typeof delayMs === "number" && Number.isFinite(delayMs) && delayMs > 0) {
      const d = document.createElement("span");
      d.className = "region-delay";
      if (delayMs < 100) d.classList.add("is-fast");
      else if (delayMs < 200) d.classList.add("is-mid");
      else d.classList.add("is-slow");
      d.textContent = tr("local.delay_ms", { ms: Math.round(delayMs) });
      b.appendChild(d);
    }
    b.addEventListener("click", () => onSwitchRegion(target));
    return b;
  };
  regionBox.appendChild(makeRegionPill("auto", tr("local.region_auto")));
  const regions = Array.isArray(local.regions) ? local.regions : [];
  for (const r of regions) {
    if (!r || !r.tag) continue;
    regionBox.appendChild(makeRegionPill(r.tag, r.remark || r.tag, r.delay_ms));
  }
  regionBox.appendChild(makeRegionPill("direct", tr("local.region_direct")));

  // System Proxy card
  $("sysproxy-desc").textContent = tr("local.sysproxy_desc", { port });
  const sysBtn = $("toggle-sysproxy");
  sysBtn.setAttribute("aria-checked", String(Boolean(local.system_proxy_enabled)));
  sysBtn.disabled = state.busyLocal;

  // TUN card
  const driver = detectTunDriver();
  const tunCap = local.tun_capability || {};
  const tunCapable = Boolean(tunCap.capable);
  const helperInstalled = Boolean(tunCap.helper_installed);
  const tunBadge = $("tun-badge");
  const helperPill = $("tun-helper-pill");
  const helperBtn = $("btn-helper-action");
  const tunCard = $("tun-card");
  const tunBtn = $("toggle-tun");
  tunCard.classList.toggle("is-disabled", !tunCapable);
  if (tunCapable) {
    tunBadge.textContent = tr("local.tun_badge_capable", { driver });
    tunBadge.className = local.tun_enabled ? "pill pill-xs pill-ok-soft" : "pill pill-xs pill-accent";
    $("tun-desc").textContent = tr("local.tun_desc");
    tunCard.removeAttribute("title");
  } else {
    tunBadge.textContent = tr("local.tun_badge_unavailable", { driver });
    tunBadge.className = "pill pill-xs pill-warn-soft";
    const reason = tunCap.reason || tr("local.tun_helper_hint");
    $("tun-desc").textContent = reason;
    tunCard.setAttribute("title", reason);
  }
  if (helperPill) {
    if (helperInstalled && tunCapable) {
      helperPill.textContent = tr("local.helper_ready");
      helperPill.className = "pill pill-xs pill-ok-soft";
    } else if (helperInstalled) {
      helperPill.textContent = tr("local.helper_installed");
      helperPill.className = "pill pill-xs pill-accent";
    } else {
      helperPill.textContent = tr("local.helper_not_installed");
      helperPill.className = "pill pill-xs pill-warn-soft";
    }
  }
  if (helperBtn) {
    helperBtn.disabled = state.busyHelper || state.busyLocal;
    if (state.busyHelper) {
      helperBtn.textContent = helperInstalled ? tr("local.helper_uninstalling") : tr("local.helper_installing");
    } else {
      helperBtn.textContent = helperInstalled ? tr("local.helper_uninstall") : tr("local.helper_install");
    }
  }
  tunBtn.setAttribute("aria-checked", String(Boolean(local.tun_enabled)));
  tunBtn.disabled = state.busyLocal || (!tunCapable && !local.tun_enabled);

  // Telemetry strip
  $("metric-up").textContent = formatRate(local.up_bps);
  $("metric-down").textContent = formatRate(local.down_bps);
  $("metric-conns").textContent = String(Math.max(0, Number(local.active_conns) || 0));
  $("metric-port").textContent = String(port);

  renderLogs();
}

function renderLogs() {
  $("btn-logs-toggle").setAttribute("aria-expanded", String(state.logsOpen));
  $("logs-actions").hidden = !state.logsOpen;
  $("logs-panel").hidden = !state.logsOpen;
  $("logs-count-pill").textContent = tr("local.logs_lines", { count: state.logs.length });

  const output = $("logs-output");
  const empty = $("logs-empty");
  empty.hidden = state.logs.length > 0;
  output.hidden = state.logs.length === 0;
  output.replaceChildren();
  for (const line of state.logs) {
    const div = document.createElement("div");
    div.className = "log-line";
    div.textContent = line;
    output.appendChild(div);
  }
  if (state.logsOpen && $("logs-autoscroll").checked) {
    output.scrollTop = output.scrollHeight;
  }
}

function appendLogLine(line) {
  if (!line) return;
  state.logs.push(String(line));
  if (state.logs.length > MAX_LOG_LINES) {
    state.logs.splice(0, state.logs.length - MAX_LOG_LINES);
  }
  if (state.logsOpen) {
    renderLogs();
  } else {
    $("logs-count-pill").textContent = tr("local.logs_lines", { count: state.logs.length });
  }
}

function renderRemoteView(node) {
  $("remote-title").textContent = node.name || formatHostname(node.url);
  $("remote-url").textContent = node.url || "";

  const statusPill = $("remote-status-pill");
  if (node.connected) {
    statusPill.textContent = tr("status.unlocked");
    statusPill.className = "pill pill-ok-soft";
  } else {
    statusPill.textContent = tr("status.locked");
    statusPill.className = "pill pill-warn-soft";
  }

  const pinPill = $("remote-pin-pill");
  if (node.pinned_spki_sha256) {
    pinPill.textContent = tr("remote.pinned_badge");
    pinPill.className = "pill pill-xs pill-ok-soft";
    pinPill.hidden = false;
  } else {
    pinPill.textContent = tr("remote.unpinned_badge");
    pinPill.className = "pill pill-xs pill-accent";
    pinPill.hidden = false;
  }

  const locked = !node.connected;
  $("remote-unlock").hidden = !locked;
  $("remote-dashboard").hidden = locked;
  $("btn-remote-sync").disabled = locked;
  $("btn-remote-doctor").disabled = locked;
  $("btn-remote-import").disabled = locked;
  $("btn-remote-refresh").disabled = locked;

  const hasSaved = Boolean(node.has_saved_credential);
  const kcUnlockBtn = $("btn-remote-keychain-unlock");
  const kcForgetBtn = $("btn-remote-keychain-forget");
  if (kcUnlockBtn) kcUnlockBtn.hidden = !hasSaved;
  if (kcForgetBtn) kcForgetBtn.hidden = !hasSaved;

  if (!locked) {
    const st = node.status || {};
    $("remote-kpi-status").textContent = st.running === false ? tr("status.offline") : tr("status.online");
    const count = st.regions_count ?? (Array.isArray(st.regions) ? st.regions.length : null);
    $("remote-kpi-regions").textContent = count != null ? String(count) : tr("remote.unknown");
    $("remote-kpi-version").textContent = st.version || tr("remote.unknown");
    $("remote-kpi-cert").textContent = node.pinned_spki_sha256
      ? tr("remote.cert_pinned_short")
      : tr("remote.cert_webpki_short");

    const checks = state.doctorByNode.get(node.id) || [];
    const list = $("remote-doctor-list");
    list.replaceChildren();
    $("remote-doctor-empty").hidden = checks.length > 0;
    for (const c of checks) {
      const li = document.createElement("li");
      li.className = "doctor-row";
      const main = document.createElement("div");
      main.className = "doctor-row-main";
      const name = document.createElement("span");
      name.className = "doctor-row-name";
      name.textContent = c.name || c.id || "Check";
      const detail = document.createElement("span");
      detail.className = "doctor-row-detail mono";
      detail.textContent = c.detail || c.message || "";
      main.appendChild(name);
      if (detail.textContent) main.appendChild(detail);

      const badge = document.createElement("span");
      const rawStatus = String(c.status || (c.ok ? "ok" : "fail")).toLowerCase();
      if (rawStatus === "ok" || rawStatus === "pass") {
        badge.className = "pill pill-xs pill-ok-soft";
        badge.textContent = tr("remote.doctor_ok");
      } else if (rawStatus === "warn" || rawStatus === "warning") {
        badge.className = "pill pill-xs pill-warn-soft";
        badge.textContent = tr("remote.doctor_warn");
      } else {
        badge.className = "pill pill-xs pill-danger-soft";
        badge.textContent = tr("remote.doctor_fail");
      }

      li.appendChild(main);
      li.appendChild(badge);
      list.appendChild(li);
    }
  }
}

function render() {
  if (!state.data) return;
  $("preview-banner").hidden = IS_TAURI;

  const selectedNode = getSelectedNode();
  if (state.selectedId !== "local" && !selectedNode) {
    state.selectedId = "local";
  }

  renderRail();
  renderNativeControls();

  const showLocal = state.selectedId === "local";
  $("view-local").hidden = !showLocal;
  $("view-remote").hidden = showLocal;
  if (showLocal) {
    renderLocalView();
  } else if (selectedNode) {
    renderRemoteView(selectedNode);
  }
}

async function refreshState() {
  try {
    const next = await ipcCall("desktop_get_state");
    if (next && typeof next === "object") {
      state.data = next;
      render();
    }
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onToggleLocalConnect() {
  if (state.busyLocal || !state.data?.local) return;
  const targetConnected = !state.data.local.connected;
  state.busyLocal = true;
  render();
  try {
    await ipcCall("local_set_connected", { connected: targetConnected });
    await refreshState();
    showToast(targetConnected ? tr("toast.connected") : tr("toast.disconnected"), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    state.busyLocal = false;
    render();
  }
}

async function onSwitchRoutingMode(mode) {
  if (state.busyLocal || !state.data?.local) return;
  if (state.data.local.routing_mode === mode) return;
  try {
    await ipcCall("local_set_routing_mode", { mode });
    state.data.local.routing_mode = mode;
    render();
    showToast(tr("toast.routing_updated", { mode: modeLabel(mode) }), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onSwitchRegion(target) {
  if (state.busyLocal || !state.data?.local) return;
  try {
    await ipcCall("local_switch_region", { target });
    state.data.local.active_region = target;
    render();
    const label = target === "auto"
      ? tr("local.region_auto")
      : (target === "direct" ? tr("local.region_direct") : target);
    showToast(tr("toast.region_updated", { target: label }), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onToggleSysProxy() {
  if (!state.data?.local) return;
  const next = !state.data.local.system_proxy_enabled;
  try {
    await ipcCall("local_set_system_proxy", { enabled: next });
    state.data.local.system_proxy_enabled = next;
    render();
    showToast(next ? tr("toast.sysproxy_on") : tr("toast.sysproxy_off"), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onToggleTun() {
  if (!state.data?.local) return;
  const next = !state.data.local.tun_enabled;
  try {
    await ipcCall("local_set_tun", { enabled: next });
    state.data.local.tun_enabled = next;
    render();
    showToast(next ? tr("toast.tun_on") : tr("toast.tun_off"), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onHelperAction() {
  if (state.busyHelper || !state.data?.local) return;
  const installed = Boolean(state.data.local.tun_capability?.helper_installed);
  state.busyHelper = true;
  render();
  try {
    const cmd = installed ? "helper_uninstall" : "helper_install";
    await ipcCall(cmd);
    await refreshState();
    showToast(installed ? tr("toast.helper_uninstalled") : tr("toast.helper_installed"), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    state.busyHelper = false;
    render();
  }
}

async function onOpenConsole(nodeId) {
  try {
    await ipcCall("open_full_console", { nodeId });
    if (!IS_TAURI) {
      showToast(tr("toast.console_opened", { target: nodeId }), "warn");
    }
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onRefreshLogs() {
  try {
    const res = await ipcCall("local_get_logs", { lines: 200 });
    state.logs = Array.isArray(res?.lines) ? res.lines.slice(-MAX_LOG_LINES) : [];
    renderLogs();
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onOnboardingSubmit(ev) {
  ev.preventDefault();
  const input = $("onboarding-sub-url");
  const errEl = $("onboarding-error");
  const subUrl = input.value.trim();
  errEl.hidden = true;
  if (!isValidHttpUrl(subUrl, false)) {
    errEl.textContent = tr("local.sub_url_invalid");
    errEl.hidden = false;
    input.focus();
    return;
  }
  const btn = $("btn-onboarding-connect");
  btn.disabled = true;
  btn.textContent = tr("local.connecting");
  try {
    await ipcCall("local_quick_connect", { subUrl });
    input.value = "";
    await refreshState();
    showToast(tr("toast.quick_connected"), "ok");
  } catch (err) {
    errEl.textContent = extractErrorMessage(err);
    errEl.hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = tr("local.paste_connect");
  }
}

async function onPasteSubUrl() {
  try {
    const text = await navigator.clipboard.readText();
    if (text) {
      $("onboarding-sub-url").value = text.trim();
      $("onboarding-error").hidden = true;
    }
  } catch {
    showToast(tr("toast.paste_failed"), "warn");
  }
}

function openAddNodeDialog() {
  state.probeResult = null;
  $("add-node-name").value = "";
  $("add-node-url").value = "";
  $("probe-result").hidden = true;
  $("probe-pin-checkbox").checked = false;
  $("add-node-error").hidden = true;
  const dialog = $("add-node-dialog");
  if (typeof dialog.showModal === "function") dialog.showModal();
  $("add-node-name").focus();
}

async function onProbeCert() {
  const urlInput = $("add-node-url");
  const errEl = $("add-node-error");
  const url = urlInput.value.trim();
  errEl.hidden = true;
  if (!isValidHttpUrl(url, true)) {
    errEl.textContent = tr("dialog.err_url_invalid");
    errEl.hidden = false;
    urlInput.focus();
    return;
  }
  const btn = $("btn-probe-cert");
  btn.disabled = true;
  btn.textContent = tr("dialog.probing");
  try {
    const cert = await ipcCall("node_probe_cert", { url });
    state.probeResult = { url, cert };
    $("probe-subject").textContent = cert.subject || "—";
    $("probe-issuer").textContent = cert.issuer || "—";
    $("probe-expiry").textContent = cert.not_after || "—";
    $("probe-spki").textContent = cert.spki_sha256 || "—";
    const badge = $("probe-trust-badge");
    if (cert.trusted_by_webpki) {
      badge.textContent = tr("dialog.probe_trusted");
      badge.className = "pill pill-xs pill-ok-soft";
    } else {
      badge.textContent = tr("dialog.probe_untrusted");
      badge.className = "pill pill-xs pill-warn-soft";
    }
    $("probe-pin-checkbox").checked = false;
    $("probe-result").hidden = false;
  } catch (err) {
    state.probeResult = null;
    $("probe-result").hidden = true;
    errEl.textContent = extractErrorMessage(err);
    errEl.hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = tr("dialog.probe_btn");
  }
}

async function onAddNodeSubmit(ev) {
  ev.preventDefault();
  const name = $("add-node-name").value.trim();
  const url = $("add-node-url").value.trim();
  const errEl = $("add-node-error");
  errEl.hidden = true;

  if (!name) {
    errEl.textContent = tr("dialog.err_name_required");
    errEl.hidden = false;
    $("add-node-name").focus();
    return;
  }
  if (!isValidHttpUrl(url, true)) {
    errEl.textContent = tr("dialog.err_url_invalid");
    errEl.hidden = false;
    $("add-node-url").focus();
    return;
  }
  if (!state.probeResult || state.probeResult.url !== url) {
    errEl.textContent = tr("dialog.err_probe_required");
    errEl.hidden = false;
    return;
  }
  const cert = state.probeResult.cert;
  const pinChecked = $("probe-pin-checkbox").checked;
  if (!cert.trusted_by_webpki && !pinChecked) {
    errEl.textContent = tr("dialog.err_pin_required");
    errEl.hidden = false;
    return;
  }

  const btn = $("btn-submit-add-node");
  btn.disabled = true;
  btn.textContent = tr("dialog.adding");
  try {
    const pinnedSpkiSha256 = pinChecked ? (cert.spki_sha256 || "") : "";
    const created = await ipcCall("node_add", { name, url, pinnedSpkiSha256 });
    $("add-node-dialog").close();
    await refreshState();
    if (created?.id) state.selectedId = created.id;
    render();
    showToast(tr("toast.node_added", { name }), "ok");
  } catch (err) {
    errEl.textContent = extractErrorMessage(err);
    errEl.hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = tr("dialog.submit_add");
  }
}

function renderNativeControls() {
  const autoBtn = $("toggle-autostart");
  if (autoBtn) {
    autoBtn.setAttribute("aria-checked", String(Boolean(state.autostartEnabled)));
  }
  const checkBtn = $("btn-check-updates");
  const installBtn = $("btn-install-update");
  const statusEl = $("updater-status");
  if (checkBtn) {
    checkBtn.disabled = state.busyUpdater;
    checkBtn.textContent = state.busyUpdater ? tr("nav.checking_updates") : tr("nav.check_updates");
  }
  const res = state.updaterResult;
  if (installBtn) {
    const canInstall = Boolean(res?.configured && res?.update_available);
    installBtn.hidden = !canInstall;
    installBtn.disabled = state.busyUpdater;
  }
  if (statusEl) {
    if (res && res.message) {
      statusEl.textContent = res.message;
      statusEl.className = "rail-update-status";
      if (res.error) statusEl.classList.add("is-danger");
      else if (res.update_available) statusEl.classList.add("is-warn");
      else statusEl.classList.add("is-ok");
      statusEl.hidden = false;
    } else {
      statusEl.hidden = true;
    }
  }
}

async function refreshAutostart() {
  try {
    const enabled = await ipcCall("get_autostart");
    state.autostartEnabled = Boolean(enabled);
    renderNativeControls();
  } catch {
    // non-fatal on unsupported platforms
  }
}

async function onToggleAutostart() {
  const next = !state.autostartEnabled;
  try {
    const actual = await ipcCall("set_autostart", { enabled: next });
    state.autostartEnabled = Boolean(actual);
    renderNativeControls();
    showToast(state.autostartEnabled ? tr("toast.autostart_on") : tr("toast.autostart_off"), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onCheckUpdates() {
  if (state.busyUpdater) return;
  state.busyUpdater = true;
  renderNativeControls();
  try {
    const res = await ipcCall("updater_check");
    state.updaterResult = res || null;
  } catch (err) {
    state.updaterResult = { message: extractErrorMessage(err), error: true, update_available: false, configured: false };
  } finally {
    state.busyUpdater = false;
    renderNativeControls();
  }
}

async function onInstallUpdate() {
  if (state.busyUpdater) return;
  const installBtn = $("btn-install-update");
  state.busyUpdater = true;
  if (installBtn) {
    installBtn.disabled = true;
    installBtn.textContent = tr("nav.installing_update");
  }
  try {
    await ipcCall("updater_install");
    showToast(tr("toast.update_installed"), "ok");
    state.updaterResult = {
      configured: true,
      update_available: false,
      message: tr("toast.update_installed")
    };
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    state.busyUpdater = false;
    if (installBtn) installBtn.textContent = tr("nav.install_update");
    renderNativeControls();
  }
}

async function onRemoteUnlockSubmit(ev) {
  ev.preventDefault();
  const node = getSelectedNode();
  if (!node) return;
  const pwInput = $("remote-password");
  const totpInput = $("remote-totp");
  const rememberInput = $("remote-remember-keychain");
  const errEl = $("remote-unlock-error");
  const password = pwInput.value;
  const totpCode = totpInput.value.trim();
  const rememberInKeychain = Boolean(rememberInput?.checked);
  errEl.hidden = true;

  if (!password) {
    errEl.textContent = tr("remote.password_required");
    errEl.hidden = false;
    pwInput.focus();
    return;
  }

  const btn = $("btn-remote-unlock");
  btn.disabled = true;
  btn.textContent = tr("remote.unlocking");
  try {
    const res = await ipcCall("node_login", {
      nodeId: node.id,
      password,
      totpCode,
      rememberInKeychain
    });
    await refreshState();
    if (res?.keychain_error) {
      showToast(tr("toast.keychain_warning", { msg: res.keychain_error }), "warn");
    } else {
      showToast(tr("toast.node_unlocked", { name: node.name }), "ok");
    }
  } catch (err) {
    errEl.textContent = extractErrorMessage(err);
    errEl.hidden = false;
  } finally {
    // Password is never retained in JS memory or DOM after submission
    pwInput.value = "";
    totpInput.value = "";
    if (rememberInput) rememberInput.checked = false;
    pwInput.type = "password";
    $("btn-remote-pw-toggle").textContent = tr("remote.pw_show");
    btn.disabled = false;
    btn.textContent = tr("remote.unlock_btn");
  }
}

async function onRemoteKeychainUnlock() {
  const node = getSelectedNode();
  if (!node) return;
  const totpInput = $("remote-totp");
  const errEl = $("remote-unlock-error");
  const btn = $("btn-remote-keychain-unlock");
  errEl.hidden = true;
  btn.disabled = true;
  btn.textContent = tr("remote.unlocking");
  try {
    await ipcCall("node_unlock_from_keychain", {
      nodeId: node.id,
      totpCode: totpInput.value.trim()
    });
    totpInput.value = "";
    await refreshState();
    showToast(tr("toast.node_unlocked", { name: node.name }), "ok");
  } catch (err) {
    errEl.textContent = extractErrorMessage(err);
    errEl.hidden = false;
    await refreshState();
  } finally {
    btn.disabled = false;
    btn.textContent = tr("remote.unlock_keychain");
  }
}

async function onRemoteKeychainForget() {
  const node = getSelectedNode();
  if (!node) return;
  const btn = $("btn-remote-keychain-forget");
  btn.disabled = true;
  try {
    await ipcCall("node_forget_keychain", { nodeId: node.id });
    await refreshState();
    showToast(tr("toast.keychain_forgotten"), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    btn.disabled = false;
  }
}

async function onRemoteRefresh() {
  const node = getSelectedNode();
  if (!node) return;
  try {
    await ipcCall("node_refresh", { nodeId: node.id });
    await refreshState();
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onRemoteSync() {
  const node = getSelectedNode();
  if (!node) return;
  try {
    await ipcCall("node_sync", { nodeId: node.id });
    await refreshState();
    showToast(tr("toast.node_synced", { name: node.name }), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onRemoteDoctor() {
  const node = getSelectedNode();
  if (!node) return;
  const btn = $("btn-remote-doctor");
  btn.disabled = true;
  try {
    const res = await ipcCall("node_doctor", { nodeId: node.id });
    const checks = Array.isArray(res) ? res : (Array.isArray(res?.checks) ? res.checks : []);
    state.doctorByNode.set(node.id, checks);
    renderRemoteView(node);
    showToast(tr("toast.node_doctor_done", { count: checks.length }), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    btn.disabled = !node.connected;
  }
}

async function onRemoteImport() {
  const node = getSelectedNode();
  if (!node) return;
  try {
    await ipcCall("node_import_sub_to_local", { nodeId: node.id });
    await refreshState();
    showToast(tr("toast.node_imported", { name: node.name }), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

function openRemoveDialog() {
  const node = getSelectedNode();
  if (!node) return;
  state.pendingRemoveId = node.id;
  $("confirm-remove-desc").textContent = tr("dialog.remove_desc", { name: node.name || formatHostname(node.url) });
  $("confirm-remove-dialog").showModal();
}

async function onConfirmRemove() {
  const nodeId = state.pendingRemoveId;
  if (!nodeId) return;
  const node = (state.data?.nodes || []).find((n) => n.id === nodeId);
  const name = node?.name || nodeId;
  try {
    await ipcCall("node_remove", { nodeId });
    state.doctorByNode.delete(nodeId);
    state.pendingRemoveId = null;
    $("confirm-remove-dialog").close();
    state.selectedId = "local";
    await refreshState();
    showToast(tr("toast.node_removed", { name }), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

function bindEvents() {
  $("nav-local").addEventListener("click", () => {
    state.selectedId = "local";
    render();
  });

  $("btn-open-add-node").addEventListener("click", openAddNodeDialog);
  $("toggle-autostart")?.addEventListener("click", onToggleAutostart);
  $("btn-check-updates")?.addEventListener("click", onCheckUpdates);
  $("btn-install-update")?.addEventListener("click", onInstallUpdate);

  document.querySelectorAll("[data-set-theme]").forEach((btn) => {
    btn.addEventListener("click", () => {
      applyTheme(btn.getAttribute("data-set-theme"));
      persistPrefs();
    });
  });

  document.querySelectorAll("[data-set-lang]").forEach((btn) => {
    btn.addEventListener("click", () => {
      applyLang(btn.getAttribute("data-set-lang"));
      persistPrefs();
    });
  });

  $("btn-local-console").addEventListener("click", () => onOpenConsole("local"));
  $("btn-local-toggle").addEventListener("click", onToggleLocalConnect);
  $("onboarding-form").addEventListener("submit", onOnboardingSubmit);
  $("btn-onboarding-paste").addEventListener("click", onPasteSubUrl);

  document.querySelectorAll("[data-routing-mode]").forEach((btn) => {
    btn.addEventListener("click", () => onSwitchRoutingMode(btn.getAttribute("data-routing-mode")));
  });

  $("toggle-sysproxy").addEventListener("click", onToggleSysProxy);
  $("toggle-tun").addEventListener("click", onToggleTun);
  $("btn-helper-action")?.addEventListener("click", onHelperAction);

  $("btn-logs-toggle").addEventListener("click", () => {
    state.logsOpen = !state.logsOpen;
    renderLogs();
    if (state.logsOpen && state.logs.length === 0) {
      onRefreshLogs();
    }
  });
  $("btn-logs-refresh").addEventListener("click", onRefreshLogs);
  $("btn-logs-clear").addEventListener("click", () => {
    state.logs = [];
    renderLogs();
  });

  // Remote node actions
  $("btn-remote-refresh").addEventListener("click", onRemoteRefresh);
  $("btn-remote-sync").addEventListener("click", onRemoteSync);
  $("btn-remote-doctor").addEventListener("click", onRemoteDoctor);
  $("btn-remote-import").addEventListener("click", onRemoteImport);
  $("btn-remote-console").addEventListener("click", () => {
    const node = getSelectedNode();
    if (node) onOpenConsole(node.id);
  });
  $("btn-remote-remove").addEventListener("click", openRemoveDialog);
  $("remote-unlock-form").addEventListener("submit", onRemoteUnlockSubmit);
  $("btn-remote-keychain-unlock")?.addEventListener("click", onRemoteKeychainUnlock);
  $("btn-remote-keychain-forget")?.addEventListener("click", onRemoteKeychainForget);
  $("btn-remote-pw-toggle").addEventListener("click", () => {
    const pw = $("remote-password");
    const isHidden = pw.type === "password";
    pw.type = isHidden ? "text" : "password";
    $("btn-remote-pw-toggle").textContent = isHidden ? tr("remote.pw_hide") : tr("remote.pw_show");
  });

  // Add Node Dialog
  $("btn-probe-cert").addEventListener("click", onProbeCert);
  $("add-node-form").addEventListener("submit", onAddNodeSubmit);
  $("btn-copy-spki").addEventListener("click", async () => {
    const spki = $("probe-spki").textContent;
    if (!spki || spki === "—") return;
    try {
      await navigator.clipboard.writeText(spki);
      showToast(tr("toast.copied"), "ok");
    } catch {
      showToast(tr("toast.copy_failed"), "warn");
    }
  });
  $("btn-close-add-dialog").addEventListener("click", () => $("add-node-dialog").close());
  $("btn-cancel-add-node").addEventListener("click", () => $("add-node-dialog").close());
  $("add-node-url").addEventListener("input", () => {
    if (state.probeResult && state.probeResult.url !== $("add-node-url").value.trim()) {
      state.probeResult = null;
      $("probe-result").hidden = true;
    }
  });

  // Confirm Remove Dialog
  $("btn-close-remove-dialog").addEventListener("click", () => $("confirm-remove-dialog").close());
  $("btn-cancel-remove").addEventListener("click", () => $("confirm-remove-dialog").close());
  $("btn-confirm-remove").addEventListener("click", onConfirmRemove);

  // Close dialogs on backdrop click
  for (const id of ["add-node-dialog", "confirm-remove-dialog"]) {
    const dialog = $(id);
    dialog.addEventListener("click", (ev) => {
      if (ev.target === dialog) dialog.close();
    });
  }
}

async function init() {
  let savedTheme = null;
  let savedLang = null;
  try {
    savedTheme = localStorage.getItem(STORAGE_THEME_KEY);
    savedLang = localStorage.getItem(STORAGE_LANG_KEY);
  } catch {
    // ignore storage errors
  }

  bindEvents();
  applyTheme(savedTheme || "auto");
  applyLang(savedLang || "en");

  await refreshState();
  await refreshAutostart();

  const prefs = state.data?.prefs;
  if (prefs) {
    if (!savedTheme && prefs.theme) applyTheme(prefs.theme);
    if (!savedLang && prefs.lang) applyLang(prefs.lang);
  }

  if (IS_TAURI && typeof tauriListen === "function") {
    try {
      await tauriListen("local-log", (event) => {
        const line = event?.payload?.line;
        if (typeof line === "string") appendLogLine(line);
      });
      await tauriListen("state-changed", (event) => {
        if (event?.payload && typeof event.payload === "object" && state.data) {
          state.data.local = event.payload;
          render();
        } else {
          refreshState();
        }
      });
    } catch {
      // event listener unavailable
    }
    state.pollTimer = window.setInterval(() => {
      if (!document.hidden && !state.busyLocal) {
        refreshState();
      }
    }, POLL_INTERVAL_MS);
  }
}

init();
