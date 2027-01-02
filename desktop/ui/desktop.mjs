import { applyI18n, normalizeLang, t } from "./i18n.mjs";
import { makeQrModel } from "./qr.mjs";

const tauriInvoke = window.__TAURI__?.core?.invoke;
const tauriListen = window.__TAURI__?.event?.listen;
const IS_TAURI = typeof tauriInvoke === "function";

const STORAGE_THEME_KEY = "relay-box-desktop-theme";
const STORAGE_LANG_KEY = "relay-box-desktop-lang";
const MAX_LOG_LINES = 1000;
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
    resolved_region: "us",
    active_node_name: "anytls-us-01",
    active_node_protocol: "anytls",
    active_node_server: "us.example.com:23876",
    regions: [
      {
        tag: "us",
        remark: "relay-US",
        delay_ms: 112,
        protocol: "anytls",
        server: "us.example.com",
        server_port: 23876,
        active_node: "anytls-us-01",
        active_candidate: "us#1",
        selector_group: "us",
        selectable_count: 3,
        total_nodes: 3,
        top_n: 5,
        nodes: [
          { remark: "anytls-us-01", protocol: "anytls", server: "us.example.com", server_port: 23876, status: "selected", selected: true, pinned: false, candidate_tag: "us#1", delay_ms: 112 },
          { remark: "vl-reality-us-02", protocol: "vless", server: "us2.example.com", server_port: 443, status: "selected", selected: false, pinned: false, candidate_tag: "us#2", delay_ms: 138 },
          { remark: "hy2-us-03", protocol: "hysteria2", server: "us3.example.com", server_port: 8443, status: "selected", selected: false, pinned: false, candidate_tag: "us#3", delay_ms: 156 }
        ]
      },
      {
        tag: "jp",
        remark: "relay-JP",
        delay_ms: 48,
        protocol: "vless",
        server: "jp.example.com",
        server_port: 443,
        active_node: "vl-tokyo-01",
        active_candidate: "jp",
        selector_group: "jp",
        selectable_count: 1,
        total_nodes: 2,
        top_n: 1,
        nodes: [
          { remark: "vl-tokyo-01", protocol: "vless", server: "jp.example.com", server_port: 443, status: "selected", selected: true, pinned: false, candidate_tag: "jp", delay_ms: 48 },
          { remark: "anytls-osaka-02", protocol: "anytls", server: "jp2.example.com", server_port: 8443, status: "candidate", selected: false, pinned: false, candidate_tag: "", delay_ms: null }
        ]
      },
      { tag: "sg", remark: "relay-SG", delay_ms: 66, protocol: "vless", server: "", server_port: null, active_node: "", active_candidate: "", selector_group: "", selectable_count: 0, total_nodes: 0, top_n: 1, nodes: [] },
      { tag: "de", remark: "relay-DE", delay_ms: 184, protocol: "anytls", server: "", server_port: null, active_node: "", active_candidate: "", selector_group: "", selectable_count: 0, total_nodes: 0, top_n: 1, nodes: [] }
    ],
    system_proxy_enabled: false,
    tun_enabled: false,
    log_level: "info",
    helper_outdated: false,
    tun_capability: {
      capable: false,
      helper_installed: false,
      reason: "Privileged TUN helper is not installed yet."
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
    lang: "en",
    auto_connect: true,
    start_minimized: false
  }
};

const previewSubscriptions = [
  { tag: "us", remark: "relay-US", sub_url: "https://sub-us.example.com/demo", enabled: true, top_n: 5, node_regex: "", lan_port: 21811 },
  { tag: "jp", remark: "relay-JP", sub_url: "https://sub-jp.example.com/demo", enabled: true, top_n: 1, node_regex: "JP|Tokyo", lan_port: 21812 },
  { tag: "sg", remark: "relay-SG", sub_url: "https://sub-sg.example.com/demo", enabled: true, top_n: 1, node_regex: "", lan_port: 21813 },
  { tag: "de", remark: "relay-DE", sub_url: "https://sub-de.example.com/demo", enabled: true, top_n: 1, node_regex: "", lan_port: 21814 }
];

const state = {
  data: null,
  selectedId: "local",
  theme: "auto",
  lang: "en",
  autostartEnabled: false,
  autoConnect: true,
  startMinimized: false,
  busyLocal: false,
  busyHelper: false,
  busyProbe: false,
  busySync: false,
  busyUpgradePool: false,
  busyUpdater: false,
  busySubSubmit: false,
  subscriptions: [],
  editingSubTag: null,
  pendingDeleteSubTag: null,
  deleteConfirmTimer: null,
  updaterResult: null,
  viewingRegion: null,
  nodesExpanded: null,
  logsOpen: false,
  logFilter: "all",
  logQuery: "",
  logs: [],
  doctorByNode: new Map(),
  probeResult: null,
  pendingRemoveId: null,
  pollTimer: null,
  lastRefreshAt: 0,
  mutationEpoch: 0,
  inflightMutations: 0,
  pendingKeys: new Set()
};

function beginOptimistic(key) {
  state.mutationEpoch += 1;
  state.inflightMutations += 1;
  if (key) state.pendingKeys.add(key);
}

function endOptimistic(key) {
  state.inflightMutations = Math.max(0, state.inflightMutations - 1);
  if (key) state.pendingKeys.delete(key);
}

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

const copyTimers = new WeakMap();

function legacyCopyText(text) {
  const previousFocus = document.activeElement;
  const field = document.createElement("textarea");
  field.value = text;
  field.setAttribute("readonly", "");
  field.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
  document.body.append(field);
  field.select();
  try {
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    field.remove();
    if (previousFocus && typeof previousFocus.focus === "function") {
      previousFocus.focus({ preventScroll: true });
    }
  }
}

async function copyTextWithFeedback(button, text, okMsgKey = "toast.copied") {
  if (!text) return false;
  let ok = false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      ok = true;
    } else {
      ok = legacyCopyText(text);
    }
  } catch {
    ok = legacyCopyText(text);
  }
  if (button) {
    clearTimeout(copyTimers.get(button));
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");
    button.setAttribute(ok ? "data-copied" : "data-failed", "");
    copyTimers.set(button, window.setTimeout(() => {
      button.removeAttribute("data-copied");
      button.removeAttribute("data-failed");
    }, 1800));
  }
  showToast(ok ? tr(okMsgKey) : tr("toast.copy_failed"), ok ? "ok" : "warn");
  return ok;
}

function buildTerminalProxyCommand(port) {
  const p = Number(port) || 21810;
  if (navigator.userAgent.toLowerCase().includes("win")) {
    return `set http_proxy=http://127.0.0.1:${p} && set https_proxy=http://127.0.0.1:${p}`;
  }
  return `export https_proxy=http://127.0.0.1:${p} http_proxy=http://127.0.0.1:${p} all_proxy=socks5://127.0.0.1:${p}`;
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
      previewState.local.resolved_region = previewState.local.active_region === "auto"
        ? (previewState.local.regions[0]?.tag || "")
        : previewState.local.active_region;
      {
        const reg = previewState.local.regions.find((r) => r.tag === previewState.local.resolved_region);
        previewState.local.active_node_name = reg?.active_node || "";
        previewState.local.active_node_protocol = reg?.protocol || "";
        previewState.local.active_node_server = reg?.server
          ? (reg.server_port ? `${reg.server}:${reg.server_port}` : reg.server)
          : "";
      }
      return structuredClone(previewState.local);
    case "local_select_node": {
      const reg = previewState.local.regions.find((r) => r.tag === args.regionTag);
      if (reg && Array.isArray(reg.nodes)) {
        for (const n of reg.nodes) {
          n.selected = n.remark === args.nodeRemark;
        }
        reg.active_node = String(args.nodeRemark || "");
        previewState.local.active_region = reg.tag;
        previewState.local.resolved_region = reg.tag;
        previewState.local.active_node_name = reg.active_node;
        const chosen = reg.nodes.find((n) => n.selected);
        if (chosen) {
          previewState.local.active_node_protocol = chosen.protocol || "";
          previewState.local.active_node_server = chosen.server
            ? (chosen.server_port ? `${chosen.server}:${chosen.server_port}` : chosen.server)
            : "";
        }
      }
      return structuredClone(previewState.local);
    }
    case "local_probe_delays":
      return structuredClone(previewState.local);
    case "local_sync_subscription":
      return {
        view: structuredClone(previewState.local),
        changed: false,
        regions_count: previewState.local.regions.length,
        cache_fallback_tags: []
      };
    case "local_get_subscription":
      return {
        sub_url: "https://sub.example.com/demo",
        region_count: previewState.local.regions.length,
        default_region_tag: previewState.local.regions[0]?.tag || "us",
        top_n: previewState.local.regions[0]?.top_n || 5
      };
    case "local_update_subscription":
      previewState.local.setup_mode = false;
      return structuredClone(previewState.local);
    case "local_list_subscriptions":
      return structuredClone(previewSubscriptions);
    case "local_add_subscription": {
      const slugBase = String(args.remark || "sub").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "sub";
      let tag = slugBase;
      let i = 2;
      while (previewSubscriptions.some((s) => s.tag === tag)) {
        tag = `${slugBase}-${i++}`;
      }
      const nextPort = 21811 + previewSubscriptions.length;
      const item = {
        tag,
        remark: String(args.remark || tag),
        sub_url: String(args.subUrl || ""),
        enabled: true,
        top_n: 5,
        node_regex: String(args.nodeRegex || ""),
        lan_port: nextPort
      };
      previewSubscriptions.push(item);
      previewState.local.regions.push({
        tag: item.tag,
        remark: item.remark,
        delay_ms: null,
        protocol: "",
        server: "",
        server_port: null,
        active_node: "",
        active_candidate: "",
        selector_group: "",
        selectable_count: 0,
        total_nodes: 0,
        top_n: 5,
        nodes: []
      });
      previewState.local.setup_mode = false;
      return structuredClone(previewState.local);
    }
    case "local_save_subscription_item": {
      const item = previewSubscriptions.find((s) => s.tag === args.tag);
      if (!item) throw new Error(`subscription '${args.tag}' not found`);
      if (args.enabled === false && previewSubscriptions.filter((s) => s.enabled && s.tag !== item.tag).length === 0) {
        throw new Error("At least one subscription must remain enabled");
      }
      if (args.remark != null && String(args.remark).trim()) item.remark = String(args.remark).trim();
      if (args.subUrl != null && String(args.subUrl).trim()) item.sub_url = String(args.subUrl).trim();
      if (typeof args.enabled === "boolean") item.enabled = args.enabled;
      if (typeof args.topN === "number") item.top_n = Math.min(5, Math.max(1, args.topN));
      if (args.nodeRegex != null) item.node_regex = String(args.nodeRegex).trim();
      const regIdx = previewState.local.regions.findIndex((r) => r.tag === item.tag);
      if (!item.enabled && regIdx >= 0) {
        previewState.local.regions.splice(regIdx, 1);
      } else if (item.enabled && regIdx < 0) {
        previewState.local.regions.push({
          tag: item.tag,
          remark: item.remark,
          delay_ms: null,
          protocol: "",
          server: "",
          server_port: null,
          active_node: "",
          active_candidate: "",
          selector_group: "",
          selectable_count: 0,
          total_nodes: 0,
          top_n: item.top_n,
          nodes: []
        });
      } else if (regIdx >= 0) {
        previewState.local.regions[regIdx].remark = item.remark;
        previewState.local.regions[regIdx].top_n = item.top_n;
      }
      return structuredClone(previewState.local);
    }
    case "local_delete_subscription": {
      if (previewSubscriptions.length <= 1) throw new Error("Cannot delete the last subscription");
      const idx = previewSubscriptions.findIndex((s) => s.tag === args.tag);
      if (idx < 0) throw new Error(`subscription '${args.tag}' not found`);
      const othersEnabled = previewSubscriptions.some((s, i) => i !== idx && s.enabled);
      if (!othersEnabled) throw new Error("At least one enabled subscription must remain");
      previewSubscriptions.splice(idx, 1);
      const regIdx = previewState.local.regions.findIndex((r) => r.tag === args.tag);
      if (regIdx >= 0) previewState.local.regions.splice(regIdx, 1);
      if (previewState.local.active_region === args.tag) previewState.local.active_region = "auto";
      return structuredClone(previewState.local);
    }
    case "local_upgrade_node_pool": {
      const reg = previewState.local.regions.find((r) => r.tag === args.regionTag);
      if (reg) {
        reg.top_n = Math.min(5, Math.max(1, Number(args.topN) || 5));
        reg.selectable_count = reg.nodes.length;
        reg.nodes.forEach((n, idx) => {
          n.candidate_tag = `${reg.tag}#${idx + 1}`;
        });
      }
      return structuredClone(previewState.local);
    }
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
      if (args.enabled && previewState.local.system_proxy_enabled) {
        previewState.local.system_proxy_enabled = false;
      }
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
      previewState.local.helper_outdated = false;
      return {
        ...structuredClone(previewState.local.tun_capability),
        helper_outdated: false,
        socket_path: "/var/run/relay-box/helper.sock",
        install_supported: true
      };
    case "helper_uninstall":
      previewState.local.tun_enabled = false;
      previewState.local.helper_outdated = false;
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
    case "local_set_log_level": {
      const level = String(args.level || "info").toLowerCase();
      previewState.local.log_level = ["warn", "info", "debug"].includes(level) ? level : "info";
      return structuredClone(previewState.local);
    }
    case "local_export_diagnostics": {
      const filename = `relaybox-desktop-diagnostics-preview-${Date.now()}.log`;
      return {
        path: `preview/${filename}`,
        filename,
        bytes: 1024
      };
    }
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
      previewState.prefs = {
        ...previewState.prefs,
        theme: args.theme,
        lang: args.lang,
        auto_connect: args.autoConnect ?? previewState.prefs.auto_connect,
        start_minimized: args.startMinimized ?? previewState.prefs.start_minimized
      };
      return { ok: true, prefs: structuredClone(previewState.prefs) };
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
    await ipcCall("save_prefs", {
      theme: state.theme,
      lang: state.lang,
      autoConnect: Boolean(state.autoConnect),
      startMinimized: Boolean(state.startMinimized)
    });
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

function getViewedRegion(local) {
  const regions = Array.isArray(local?.regions) ? local.regions : [];
  const activeRegion = local?.active_region || "auto";
  const resolvedTag = local?.resolved_region || (activeRegion === "auto" ? (regions[0]?.tag || "") : activeRegion);
  if (state.viewingRegion) {
    const found = regions.find((r) => r && r.tag === state.viewingRegion);
    if (found) return found;
  }
  if (resolvedTag && resolvedTag !== "direct") {
    return regions.find((r) => r && r.tag === resolvedTag) || null;
  }
  return null;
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

  const subtitleEl = $("local-subtitle");
  if (subtitleEl) {
    subtitleEl.textContent = isSetup
      ? tr("local.subtitle_setup")
      : (isConnected ? tr("local.subtitle_running", { mode: modeText }) : tr("local.subtitle_stopped"));
  }

  const errBanner = $("local-error-banner");
  if (local.last_error) {
    $("local-error-text").textContent = local.last_error;
    errBanner.hidden = false;
  } else {
    errBanner.hidden = true;
  }

  $("local-onboarding").hidden = !isSetup;
  $("local-hero").hidden = isSetup;
  const quickRow = $("local-quick-row");
  if (quickRow) quickRow.hidden = isSetup;
  const nodesCard = $("local-nodes-card");
  if (nodesCard) nodesCard.hidden = isSetup;
  const syncBtnHeader = $("btn-local-sync");
  const editSubBtnHeader = $("btn-local-edit-sub");
  if (syncBtnHeader) {
    syncBtnHeader.hidden = isSetup;
    syncBtnHeader.disabled = state.busySync || state.busyLocal;
    syncBtnHeader.textContent = state.busySync ? tr("local.syncing_sub") : tr("local.sync_sub");
  }
  if (editSubBtnHeader) {
    editSubBtnHeader.hidden = isSetup;
    editSubBtnHeader.disabled = state.busySync || state.busyLocal;
  }
  const mobileQrBtnHeader = $("btn-local-mobile-qr");
  if (mobileQrBtnHeader) {
    mobileQrBtnHeader.hidden = isSetup;
    mobileQrBtnHeader.disabled = state.busySync || state.busyLocal;
  }

  // Hero card with inline live telemetry
  const heroCard = $("local-hero");
  const heroInd = $("hero-indicator");
  const heroNodePill = $("hero-node-pill");
  const heroMetrics = $("hero-metrics");
  const heroDesc = $("hero-desc");
  heroCard.classList.toggle("is-connected", isConnected);
  heroInd.classList.toggle("is-connected", isConnected && !state.busyLocal);
  heroInd.classList.toggle("is-busy", state.busyLocal);
  $("hero-title").textContent = isConnected
    ? tr("local.hero_connected_title")
    : tr("local.hero_stopped_title");
  if (heroNodePill) {
    const showNodePill = isConnected && Boolean(local.active_node_name) && local.active_region !== "direct";
    heroNodePill.hidden = !showNodePill;
    heroNodePill.textContent = showNodePill ? local.active_node_name : "";
    heroNodePill.title = showNodePill ? local.active_node_name : "";
  }
  if (heroMetrics) heroMetrics.hidden = !isConnected;
  if (heroDesc) {
    heroDesc.hidden = isConnected;
    if (!isConnected) heroDesc.textContent = tr("local.hero_stopped_desc", { port });
  }

  const toggleBtn = $("btn-local-toggle");
  toggleBtn.disabled = state.busyLocal;
  toggleBtn.classList.toggle("is-connected", isConnected);
  $("btn-local-toggle-label").textContent = state.busyLocal
    ? (isConnected ? tr("local.disconnecting") : tr("local.connecting"))
    : (isConnected ? tr("local.disconnect") : tr("local.connect"));

  // Routing mode segmented buttons
  const activeMode = local.routing_mode || "rule";
  const routingPending = state.pendingKeys.has("routing");
  document.querySelectorAll("[data-routing-mode]").forEach((btn) => {
    const active = btn.getAttribute("data-routing-mode") === activeMode;
    btn.classList.toggle("is-active", active);
    btn.classList.toggle("is-pending", active && routingPending);
    btn.setAttribute("aria-pressed", String(active));
    btn.disabled = false;
  });

  // Region selector pills (click region to preview nodes; double-click or button to switch live traffic)
  const regionBox = $("region-pills");
  regionBox.replaceChildren();
  const activeRegion = local.active_region || "auto";
  const regions = Array.isArray(local.regions) ? local.regions : [];
  const resolvedTag = local.resolved_region || (activeRegion === "auto" ? (regions[0]?.tag || "") : activeRegion);
  if (state.viewingRegion && !regions.some((r) => r && r.tag === state.viewingRegion)) {
    state.viewingRegion = null;
  }
  const viewedRegObj = getViewedRegion(local);
  const viewedTag = viewedRegObj?.tag || "";
  const isLiveRegion = (tag) => activeRegion !== "direct" && tag === resolvedTag;

  const makeSpecialPill = (target, label) => {
    const b = document.createElement("button");
    b.type = "button";
    const active = activeRegion === target;
    b.className = active ? "region-pill is-active" : "region-pill";
    b.setAttribute("aria-pressed", String(active));
    b.disabled = state.busyLocal;
    const lbl = document.createElement("span");
    lbl.textContent = label;
    b.appendChild(lbl);
    b.addEventListener("click", () => {
      if (target === "auto" && activeRegion === "auto") {
        state.viewingRegion = null;
        render();
        return;
      }
      onSwitchRegion(target);
    });
    return b;
  };

  const makeRegionPill = (r) => {
    const target = r.tag;
    const label = r.remark || r.tag;
    const delayMs = r.delay_ms;
    const b = document.createElement("button");
    b.type = "button";
    const live = isLiveRegion(target);
    const viewing = viewedTag === target;
    const directActive = activeRegion === target;
    if (directActive && viewing) {
      b.className = "region-pill is-active";
    } else if (state.viewingRegion === target && viewing && live) {
      b.className = "region-pill is-viewing is-live-region";
    } else if (viewing && !live) {
      b.className = "region-pill is-viewing";
    } else if (live) {
      b.className = "region-pill is-live-region";
    } else {
      b.className = "region-pill";
    }
    b.setAttribute("aria-pressed", String(viewing || directActive));
    b.disabled = state.busyLocal;
    const tipParts = [];
    if (typeof delayMs === "number" && Number.isFinite(delayMs) && delayMs > 0) {
      tipParts.push(tr("local.delay_ms", { ms: Math.round(delayMs) }));
    }
    if (live) {
      tipParts.push(
        activeRegion === "auto"
          ? tr("local.region_auto_resolved_tip", { region: label })
          : tr("local.region_live_tip")
      );
    }
    tipParts.push(tr("local.region_browse_tip"));
    b.title = tipParts.join(" · ");
    if (live) {
      const dot = document.createElement("span");
      dot.className = "region-live-dot";
      dot.setAttribute("aria-hidden", "true");
      b.appendChild(dot);
    }
    const lbl = document.createElement("span");
    lbl.textContent = label;
    b.appendChild(lbl);
    b.addEventListener("click", () => {
      state.viewingRegion = target;
      state.nodesExpanded = true;
      render();
    });
    b.addEventListener("dblclick", () => onSwitchRegion(target));
    return b;
  };

  regionBox.appendChild(makeSpecialPill("auto", tr("local.region_auto")));
  for (const r of regions) {
    if (!r || !r.tag) continue;
    regionBox.appendChild(makeRegionPill(r));
  }
  regionBox.appendChild(makeSpecialPill("direct", tr("local.region_direct")));

  // Probe delays button
  const probeBtn = $("btn-probe-delays");
  if (probeBtn) {
    probeBtn.disabled = state.busyLocal || state.busyProbe || !isConnected;
    probeBtn.textContent = state.busyProbe ? tr("local.probing_delays") : tr("local.probe_delays");
  }

  // Active / previewed node summary bar & 2-column node grid
  const activeNodeBar = $("active-node-bar");
  const toggleNodesBtn = $("btn-nodes-toggle");
  const nodeListEl = $("region-node-list");
  if (activeNodeBar && nodeListEl) {
    const nodeItems = Array.isArray(viewedRegObj?.nodes) ? viewedRegObj.nodes : [];

    if (!viewedRegObj) {
      activeNodeBar.hidden = true;
      activeNodeBar.classList.remove("is-browsing");
      nodeListEl.hidden = true;
      activeNodeBar.replaceChildren();
      nodeListEl.replaceChildren();
      if (toggleNodesBtn) toggleNodesBtn.hidden = true;
    } else {
      const isViewingLive = activeRegion !== "direct" && viewedRegObj.tag === resolvedTag;
      const expanded = state.nodesExpanded === null ? nodeItems.length > 1 : Boolean(state.nodesExpanded);
      if (toggleNodesBtn) {
        toggleNodesBtn.hidden = nodeItems.length === 0;
        toggleNodesBtn.textContent = expanded
          ? tr("local.nodes_hide")
          : tr("local.nodes_show", { count: nodeItems.length });
      }

      activeNodeBar.replaceChildren();
      activeNodeBar.classList.toggle("is-browsing", !isViewingLive);
      const metaRow = document.createElement("div");
      metaRow.className = "active-node-meta";

      const actionsRow = document.createElement("div");
      actionsRow.className = "active-node-actions";

      const viewedLabel = viewedRegObj.remark || viewedRegObj.tag;
      if (!isViewingLive) {
        const liveRegObj = resolvedTag && resolvedTag !== "direct"
          ? regions.find((r) => r.tag === resolvedTag) || null
          : null;
        let liveLabel = "";
        if (activeRegion === "direct") {
          liveLabel = tr("local.region_direct");
        } else if (liveRegObj) {
          const base = liveRegObj.remark || liveRegObj.tag;
          liveLabel = activeRegion === "auto" ? `${tr("local.region_auto")} → ${base}` : base;
        }
        const previewSpan = document.createElement("span");
        previewSpan.textContent = liveLabel
          ? tr("local.browsing_region_meta", { region: viewedLabel, count: nodeItems.length, live: liveLabel })
          : tr("local.browsing_region_simple", { region: viewedLabel, count: nodeItems.length });
        metaRow.appendChild(previewSpan);
        if (typeof viewedRegObj.delay_ms === "number" && viewedRegObj.delay_ms > 0) {
          const dEl = document.createElement("span");
          dEl.className = "region-delay";
          if (viewedRegObj.delay_ms < 100) dEl.classList.add("is-fast");
          else if (viewedRegObj.delay_ms < 200) dEl.classList.add("is-mid");
          else dEl.classList.add("is-slow");
          dEl.textContent = tr("local.delay_ms", { ms: Math.round(viewedRegObj.delay_ms) });
          metaRow.appendChild(dEl);
        }
      } else {
        const nodeNameText = local.active_node_name || viewedRegObj.active_node || viewedLabel;
        if (activeRegion === "auto") {
          const autoSpan = document.createElement("span");
          autoSpan.textContent = tr("local.active_node_auto_via", {
            region: viewedLabel,
            node: nodeNameText
          });
          metaRow.appendChild(autoSpan);
        } else if (!expanded) {
          const curSpan = document.createElement("span");
          curSpan.textContent = `${tr("local.active_node_label")}: ${nodeNameText}`;
          metaRow.appendChild(curSpan);
        } else {
          const exitLbl = document.createElement("span");
          exitLbl.textContent = tr("local.landing_label");
          metaRow.appendChild(exitLbl);
        }

        const proto = local.active_node_protocol || viewedRegObj.protocol || "";
        if (proto) {
          const pPill = document.createElement("span");
          pPill.className = "pill pill-xs";
          pPill.textContent = proto;
          metaRow.appendChild(pPill);
        }
        const serverDisp = local.active_node_server || (
          viewedRegObj.server
            ? (viewedRegObj.server_port ? `${viewedRegObj.server}:${viewedRegObj.server_port}` : viewedRegObj.server)
            : ""
        );
        if (serverDisp) {
          const sEl = document.createElement("span");
          sEl.className = "mono tabular";
          sEl.textContent = serverDisp;
          metaRow.appendChild(sEl);
        }
        if (typeof viewedRegObj.delay_ms === "number" && viewedRegObj.delay_ms > 0) {
          const dEl = document.createElement("span");
          dEl.className = "region-delay";
          if (viewedRegObj.delay_ms < 100) dEl.classList.add("is-fast");
          else if (viewedRegObj.delay_ms < 200) dEl.classList.add("is-mid");
          else dEl.classList.add("is-slow");
          dEl.textContent = tr("local.delay_ms", { ms: Math.round(viewedRegObj.delay_ms) });
          metaRow.appendChild(dEl);
        }
      }
      activeNodeBar.appendChild(metaRow);

      const topN = Number(viewedRegObj.top_n) || 1;
      const canUpgrade = nodeItems.length > 1 && (Number(viewedRegObj.selectable_count) || 0) <= 1 && topN <= 1;
      if (canUpgrade) {
        const poolInline = document.createElement("div");
        poolInline.className = "node-pool-inline";
        const hintSpan = document.createElement("span");
        hintSpan.textContent = tr("local.node_pool_short");
        const upBtn = document.createElement("button");
        upBtn.type = "button";
        upBtn.className = "btn btn-secondary btn-xs";
        upBtn.disabled = state.busyUpgradePool || state.busyLocal;
        upBtn.textContent = state.busyUpgradePool ? tr("local.node_pool_upgrading") : tr("local.node_pool_upgrade");
        upBtn.addEventListener("click", () => onUpgradeNodePool(viewedRegObj.tag, 5));
        poolInline.appendChild(hintSpan);
        poolInline.appendChild(upBtn);
        actionsRow.appendChild(poolInline);
      }

      if (!isViewingLive) {
        if (resolvedTag && resolvedTag !== "direct") {
          const backBtn = document.createElement("button");
          backBtn.type = "button";
          backBtn.className = "btn btn-ghost btn-xs";
          backBtn.textContent = tr("local.back_to_active");
          backBtn.addEventListener("click", () => {
            state.viewingRegion = null;
            render();
          });
          actionsRow.appendChild(backBtn);
        }
        const switchBtn = document.createElement("button");
        switchBtn.type = "button";
        switchBtn.className = "btn btn-primary btn-xs";
        switchBtn.disabled = state.busyLocal;
        switchBtn.textContent = tr("local.switch_to_region", { region: viewedLabel });
        switchBtn.addEventListener("click", () => onSwitchRegion(viewedRegObj.tag));
        actionsRow.appendChild(switchBtn);
      } else if (activeRegion === "auto" && state.viewingRegion === viewedRegObj.tag) {
        const pinBtn = document.createElement("button");
        pinBtn.type = "button";
        pinBtn.className = "btn btn-secondary btn-xs";
        pinBtn.disabled = state.busyLocal;
        pinBtn.textContent = tr("local.lock_to_region", { region: viewedLabel });
        pinBtn.addEventListener("click", () => onSwitchRegion(viewedRegObj.tag));
        actionsRow.appendChild(pinBtn);
      }

      if (actionsRow.childElementCount > 0) {
        activeNodeBar.appendChild(actionsRow);
      }
      activeNodeBar.hidden = metaRow.childElementCount === 0 && actionsRow.childElementCount === 0;

      nodeListEl.hidden = !expanded;
      nodeListEl.replaceChildren();
      if (expanded) {
        if (!nodeItems.length) {
          const empty = document.createElement("div");
          empty.className = "node-empty";
          empty.textContent = tr("local.nodes_empty");
          nodeListEl.appendChild(empty);
        } else {
          for (const n of nodeItems) {
            const row = document.createElement("button");
            row.type = "button";
            const nodeKey = `node:${viewedRegObj.tag}:${n.remark}`;
            const isActiveLiveNode = isViewingLive && Boolean(n.selected);
            const isStandbyNode = !isViewingLive && Boolean(n.selected);
            row.className = isActiveLiveNode
              ? "node-row is-active"
              : (isStandbyNode ? "node-row is-standby" : "node-row");
            if (state.pendingKeys.has(nodeKey)) row.classList.add("is-pending");
            row.setAttribute("role", "option");
            row.setAttribute("aria-selected", String(isActiveLiveNode));
            row.disabled = false;
            row.title = n.server
              ? (n.server_port ? `${n.remark} (${n.server}:${n.server_port})` : `${n.remark} (${n.server})`)
              : n.remark;

            const left = document.createElement("span");
            left.className = "node-row-left";
            const dot = document.createElement("span");
            dot.className = "node-dot";
            const nName = document.createElement("span");
            nName.className = "node-row-name";
            nName.textContent = n.remark;
            left.appendChild(dot);
            left.appendChild(nName);
            row.appendChild(left);

            const right = document.createElement("span");
            right.className = "node-row-right";
            if (n.protocol) {
              const pBadge = document.createElement("span");
              pBadge.className = "pill pill-xs";
              pBadge.textContent = n.protocol;
              right.appendChild(pBadge);
            }
            if (n.candidate_tag && viewedRegObj.selectable_count > 1) {
              const iBadge = document.createElement("span");
              iBadge.className = "pill pill-xs pill-ok-soft";
              iBadge.textContent = tr("local.node_instant");
              right.appendChild(iBadge);
            }
            if (typeof n.delay_ms === "number" && n.delay_ms > 0) {
              const d = document.createElement("span");
              d.className = "region-delay";
              if (n.delay_ms < 100) d.classList.add("is-fast");
              else if (n.delay_ms < 200) d.classList.add("is-mid");
              else d.classList.add("is-slow");
              d.textContent = tr("local.delay_ms", { ms: Math.round(n.delay_ms) });
              right.appendChild(d);
            }
            row.appendChild(right);

            row.addEventListener("click", () => {
              onSelectNode(viewedRegObj.tag, n.remark, n.candidate_tag || null);
            });
            nodeListEl.appendChild(row);
          }
        }
      }
    }
  }

  // System Proxy card
  $("sysproxy-desc").textContent = `127.0.0.1:${port}`;
  const sysBtn = $("toggle-sysproxy");
  sysBtn.setAttribute("aria-checked", String(Boolean(local.system_proxy_enabled)));
  sysBtn.classList.toggle("is-pending", state.pendingKeys.has("sysproxy"));
  sysBtn.disabled = false;

  // TUN card
  const driver = detectTunDriver();
  const tunCap = local.tun_capability || {};
  const tunCapable = Boolean(tunCap.capable);
  const helperInstalled = Boolean(tunCap.helper_installed);
  const helperOutdated = Boolean(helperInstalled && local.helper_outdated);
  const tunBadge = $("tun-badge");
  const helperPill = $("tun-helper-pill");
  const helperBtn = $("btn-helper-action");
  const tunCard = $("tun-card");
  const tunBtn = $("toggle-tun");
  const tunDescEl = $("tun-desc");
  tunCard.classList.toggle("is-disabled", !tunCapable || helperOutdated);
  if (helperOutdated) {
    tunBadge.textContent = tr("local.tun_badge_unavailable", { driver });
    tunBadge.className = "pill pill-xs pill-warn-soft";
    const hint = tr("local.helper_outdated_hint");
    tunDescEl.textContent = hint;
    tunDescEl.setAttribute("title", hint);
    tunCard.setAttribute("title", hint);
  } else if (tunCapable) {
    tunBadge.textContent = tr("local.tun_badge_capable", { driver });
    tunBadge.className = local.tun_enabled ? "pill pill-xs pill-ok-soft" : "pill pill-xs pill-accent";
    tunDescEl.textContent = tr("local.tun_desc_short");
    tunDescEl.removeAttribute("title");
    tunCard.removeAttribute("title");
  } else {
    tunBadge.textContent = tr("local.tun_badge_unavailable", { driver });
    tunBadge.className = "pill pill-xs pill-warn-soft";
    const reason = tunCap.reason || tr("local.tun_helper_hint");
    tunDescEl.textContent = reason;
    tunDescEl.setAttribute("title", reason);
    tunCard.setAttribute("title", reason);
  }
  if (helperPill) {
    if (helperOutdated) {
      helperPill.textContent = tr("local.helper_outdated");
      helperPill.className = "pill pill-xs pill-warn-soft";
    } else if (helperInstalled && tunCapable) {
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
    helperBtn.disabled = state.busyHelper;
    helperBtn.className = helperOutdated ? "btn btn-primary btn-xs" : "btn btn-ghost btn-xs";
    if (state.busyHelper) {
      if (helperOutdated) helperBtn.textContent = tr("local.helper_updating");
      else helperBtn.textContent = helperInstalled ? tr("local.helper_uninstalling") : tr("local.helper_installing");
    } else if (helperOutdated) {
      helperBtn.textContent = tr("local.helper_update");
    } else {
      helperBtn.textContent = helperInstalled ? tr("local.helper_uninstall") : tr("local.helper_install");
    }
  }
  tunBtn.setAttribute("aria-checked", String(Boolean(local.tun_enabled)));
  tunBtn.classList.toggle("is-pending", state.pendingKeys.has("tun"));
  tunBtn.disabled = (!tunCapable || helperOutdated) && !local.tun_enabled;

  // Telemetry strip
  $("metric-up").textContent = formatRate(local.up_bps);
  $("metric-down").textContent = formatRate(local.down_bps);
  $("metric-conns").textContent = String(Math.max(0, Number(local.active_conns) || 0));
  $("metric-port").textContent = String(port);

  renderLogs();
}

function classifyLogLine(line) {
  const s = String(line || "");
  if (/\b(fatal|panic|error)\b|\[error\]|level=error/i.test(s)) return "error";
  if (/\b(warn|warning)\b|\[warn\]|level=warn/i.test(s)) return "warn";
  if (/\b(debug|trace)\b|\[debug\]|level=debug/i.test(s)) return "debug";
  return "info";
}

function getFilteredLogs() {
  const levelFilter = state.logFilter || "all";
  const q = String(state.logQuery || "").trim().toLowerCase();
  return state.logs.filter((line) => {
    if (levelFilter !== "all" && classifyLogLine(line) !== levelFilter) return false;
    if (q && !String(line).toLowerCase().includes(q)) return false;
    return true;
  });
}

function renderLogs() {
  $("btn-logs-toggle").setAttribute("aria-expanded", String(state.logsOpen));
  $("logs-actions").hidden = !state.logsOpen;
  $("logs-panel").hidden = !state.logsOpen;
  const levelSelect = $("logs-level-select");
  if (levelSelect) {
    const level = String(state.data?.local?.log_level || "info").toLowerCase();
    levelSelect.value = ["warn", "info", "debug"].includes(level) ? level : "info";
  }

  document.querySelectorAll("[data-log-filter]").forEach((btn) => {
    const active = btn.getAttribute("data-log-filter") === (state.logFilter || "all");
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", String(active));
  });

  const filtered = getFilteredLogs();
  const isFiltering = (state.logFilter && state.logFilter !== "all") || String(state.logQuery || "").trim() !== "";
  $("logs-count-pill").textContent = isFiltering
    ? tr("local.logs_lines_filtered", { shown: filtered.length, total: state.logs.length })
    : tr("local.logs_lines", { count: state.logs.length });

  const output = $("logs-output");
  const empty = $("logs-empty");
  empty.hidden = filtered.length > 0;
  output.hidden = filtered.length === 0;
  empty.textContent = tr(state.logs.length === 0 ? "local.logs_empty" : "local.logs_filter_empty");
  output.replaceChildren();
  for (const line of filtered) {
    const sev = classifyLogLine(line);
    const div = document.createElement("div");
    div.className = `log-line log-line-${sev}`;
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

async function refreshState(force = false) {
  if (!force && state.inflightMutations > 0) return;
  const epoch = state.mutationEpoch;
  state.lastRefreshAt = Date.now();
  try {
    const next = await ipcCall("desktop_get_state");
    if (!next || typeof next !== "object") return;
    if (!force && (state.mutationEpoch !== epoch || state.inflightMutations > 0)) {
      return;
    }
    state.data = next;
    render();
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

function refreshStateThrottled(minGapMs = 800) {
  if (Date.now() - state.lastRefreshAt >= minGapMs && state.inflightMutations === 0) {
    refreshState();
  }
}

async function onSyncLocalSubscription() {
  if (state.busySync || state.busyLocal || !state.data?.local) return;
  state.busySync = true;
  render();
  try {
    const res = await ipcCall("local_sync_subscription");
    if (res?.view && typeof res.view === "object") {
      state.data.local = { ...state.data.local, ...res.view };
    }
    if (res?.changed) {
      showToast(tr("toast.sub_synced_changed", { count: res.regions_count || 0 }), "ok");
    } else {
      showToast(tr("toast.sub_synced_noop"), "ok");
    }
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    state.busySync = false;
    render();
  }
}

function resetSubForm() {
  state.editingSubTag = null;
  const heading = $("sub-form-heading");
  const resetBtn = $("btn-sub-form-reset");
  const nameInput = $("edit-sub-name");
  const urlInput = $("edit-sub-url");
  const regexInput = $("edit-sub-regex");
  const errEl = $("edit-sub-error");
  const submitBtn = $("btn-submit-edit-sub");
  if (heading) heading.textContent = tr("dialog.sub_form_add");
  if (resetBtn) resetBtn.hidden = true;
  if (nameInput) nameInput.value = "";
  if (urlInput) urlInput.value = "";
  if (regexInput) regexInput.value = "";
  if (errEl) errEl.hidden = true;
  if (submitBtn && !state.busySubSubmit) submitBtn.textContent = tr("dialog.sub_add_btn");
  renderSubManagerList();
}

function startEditSubItem(item) {
  if (!item) return;
  state.editingSubTag = item.tag;
  const heading = $("sub-form-heading");
  const resetBtn = $("btn-sub-form-reset");
  const nameInput = $("edit-sub-name");
  const urlInput = $("edit-sub-url");
  const regexInput = $("edit-sub-regex");
  const errEl = $("edit-sub-error");
  const submitBtn = $("btn-submit-edit-sub");
  if (heading) heading.textContent = tr("dialog.sub_form_edit", { name: item.remark || item.tag, tag: item.tag });
  if (resetBtn) resetBtn.hidden = false;
  if (nameInput) nameInput.value = item.remark || item.tag;
  if (urlInput) urlInput.value = item.sub_url || "";
  if (regexInput) regexInput.value = item.node_regex || "";
  if (errEl) errEl.hidden = true;
  if (submitBtn && !state.busySubSubmit) submitBtn.textContent = tr("dialog.sub_save_btn");
  renderSubManagerList();
  urlInput?.focus();
}

function renderSubManagerList() {
  const listEl = $("sub-manager-list");
  const emptyEl = $("sub-manager-empty");
  if (!listEl || !emptyEl) return;
  const items = Array.isArray(state.subscriptions) ? state.subscriptions : [];
  emptyEl.hidden = items.length > 0;
  listEl.hidden = items.length === 0;
  listEl.replaceChildren();
  const enabledCount = items.filter((it) => it.enabled).length;

  for (const item of items) {
    const li = document.createElement("li");
    li.className = "sub-item";
    if (!item.enabled) li.classList.add("is-disabled");
    if (state.editingSubTag === item.tag) li.classList.add("is-editing");

    const main = document.createElement("div");
    main.className = "sub-item-main";
    const head = document.createElement("div");
    head.className = "sub-item-head";
    const nameEl = document.createElement("span");
    nameEl.className = "sub-item-name";
    nameEl.textContent = item.remark || item.tag;
    const tagBadge = document.createElement("span");
    tagBadge.className = "pill pill-xs mono";
    tagBadge.textContent = item.tag;
    head.appendChild(nameEl);
    head.appendChild(tagBadge);
    if (item.node_regex) {
      const rxBadge = document.createElement("span");
      rxBadge.className = "pill pill-xs mono";
      rxBadge.textContent = item.node_regex;
      head.appendChild(rxBadge);
    }
    const urlEl = document.createElement("span");
    urlEl.className = "sub-item-url mono";
    urlEl.textContent = formatHostname(item.sub_url) || item.sub_url || "—";
    urlEl.title = item.sub_url || "";
    main.appendChild(head);
    main.appendChild(urlEl);

    const actions = document.createElement("div");
    actions.className = "sub-item-actions";

    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "switch switch-sm";
    toggle.setAttribute("role", "switch");
    toggle.setAttribute("aria-checked", String(Boolean(item.enabled)));
    toggle.setAttribute("aria-label", tr("dialog.sub_enable_aria", { name: item.remark || item.tag }));
    toggle.disabled = state.busySubSubmit || (item.enabled && enabledCount <= 1);
    const track = document.createElement("span");
    track.className = "switch-track";
    const thumb = document.createElement("span");
    thumb.className = "switch-thumb";
    track.appendChild(thumb);
    toggle.appendChild(track);
    toggle.addEventListener("click", () => onToggleSubEnabled(item));

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn btn-ghost btn-xs";
    editBtn.disabled = state.busySubSubmit;
    editBtn.textContent = tr("dialog.sub_edit_btn");
    editBtn.addEventListener("click", () => startEditSubItem(item));

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    const isConfirming = state.pendingDeleteSubTag === item.tag;
    delBtn.className = isConfirming ? "btn btn-danger btn-xs" : "btn btn-danger-ghost btn-xs";
    const otherEnabled = items.some((s) => s.tag !== item.tag && s.enabled);
    delBtn.disabled = state.busySubSubmit || items.length <= 1 || !otherEnabled;
    delBtn.textContent = isConfirming ? tr("dialog.sub_delete_confirm") : tr("dialog.sub_delete_btn");
    delBtn.addEventListener("click", () => onDeleteSubItem(item));

    actions.appendChild(toggle);
    actions.appendChild(editBtn);
    actions.appendChild(delBtn);

    li.appendChild(main);
    li.appendChild(actions);
    listEl.appendChild(li);
  }
}

async function reloadSubscriptionsList() {
  try {
    const items = await ipcCall("local_list_subscriptions");
    state.subscriptions = Array.isArray(items) ? items : [];
  } catch {
    state.subscriptions = [];
  }
  renderSubManagerList();
}

async function onToggleSubEnabled(item) {
  if (!item || state.busySubSubmit) return;
  const prev = Boolean(item.enabled);
  const next = !prev;
  item.enabled = next;
  state.busySubSubmit = true;
  renderSubManagerList();
  try {
    const updated = await ipcCall("local_save_subscription_item", {
      tag: item.tag,
      enabled: next
    });
    if (updated && typeof updated === "object" && "regions" in updated) {
      state.data.local = { ...state.data.local, ...updated };
      render();
    }
    showToast(tr(next ? "toast.sub_toggled_on" : "toast.sub_toggled_off", { name: item.remark || item.tag }), "ok");
  } catch (err) {
    item.enabled = prev;
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    state.busySubSubmit = false;
    await reloadSubscriptionsList();
  }
}

async function onDeleteSubItem(item) {
  if (!item || state.busySubSubmit) return;
  if (state.pendingDeleteSubTag !== item.tag) {
    state.pendingDeleteSubTag = item.tag;
    window.clearTimeout(state.deleteConfirmTimer);
    state.deleteConfirmTimer = window.setTimeout(() => {
      state.pendingDeleteSubTag = null;
      renderSubManagerList();
    }, 4000);
    renderSubManagerList();
    return;
  }
  window.clearTimeout(state.deleteConfirmTimer);
  state.pendingDeleteSubTag = null;
  state.busySubSubmit = true;
  renderSubManagerList();
  try {
    const updated = await ipcCall("local_delete_subscription", { tag: item.tag });
    if (updated && typeof updated === "object" && "regions" in updated) {
      state.data.local = { ...state.data.local, ...updated };
      render();
    }
    if (state.editingSubTag === item.tag) resetSubForm();
    showToast(tr("toast.sub_deleted", { name: item.remark || item.tag }), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    state.busySubSubmit = false;
    await reloadSubscriptionsList();
  }
}

async function openEditSubDialog() {
  state.pendingDeleteSubTag = null;
  window.clearTimeout(state.deleteConfirmTimer);
  resetSubForm();
  await reloadSubscriptionsList();
  const dialog = $("edit-sub-dialog");
  if (typeof dialog.showModal === "function") dialog.showModal();
  $("edit-sub-name")?.focus();
}

async function onEditSubSubmit(ev) {
  ev.preventDefault();
  if (state.busySubSubmit) return;
  const nameInput = $("edit-sub-name");
  const urlInput = $("edit-sub-url");
  const regexInput = $("edit-sub-regex");
  const errEl = $("edit-sub-error");
  const btn = $("btn-submit-edit-sub");
  const remark = nameInput.value.trim();
  const subUrl = urlInput.value.trim();
  const nodeRegex = regexInput.value.trim();
  errEl.hidden = true;
  if (!remark) {
    errEl.textContent = tr("dialog.err_sub_name_required");
    errEl.hidden = false;
    nameInput.focus();
    return;
  }
  if (!isValidHttpUrl(subUrl, false)) {
    errEl.textContent = tr("local.sub_url_invalid");
    errEl.hidden = false;
    urlInput.focus();
    return;
  }
  const editingTag = state.editingSubTag;
  state.busySubSubmit = true;
  btn.disabled = true;
  btn.textContent = tr("dialog.sub_saving");
  renderSubManagerList();
  try {
    let updated;
    if (editingTag) {
      updated = await ipcCall("local_save_subscription_item", {
        tag: editingTag,
        remark,
        subUrl,
        nodeRegex
      });
      showToast(tr("toast.sub_updated"), "ok");
    } else {
      updated = await ipcCall("local_add_subscription", {
        remark,
        subUrl,
        nodeRegex
      });
      showToast(tr("toast.sub_added", { name: remark }), "ok");
    }
    if (updated && typeof updated === "object" && "regions" in updated) {
      state.data.local = { ...state.data.local, ...updated };
      render();
    }
    resetSubForm();
    await reloadSubscriptionsList();
  } catch (err) {
    errEl.textContent = extractErrorMessage(err);
    errEl.hidden = false;
  } finally {
    state.busySubSubmit = false;
    btn.disabled = false;
    btn.textContent = state.editingSubTag ? tr("dialog.sub_save_btn") : tr("dialog.sub_add_btn");
    renderSubManagerList();
  }
}

async function onUpgradeNodePool(regionTag, topN = 5) {
  if (state.busyUpgradePool || state.busyLocal || !regionTag) return;
  state.busyUpgradePool = true;
  render();
  try {
    const updated = await ipcCall("local_upgrade_node_pool", { regionTag, topN });
    if (updated && typeof updated === "object" && "regions" in updated) {
      state.data.local = { ...state.data.local, ...updated };
    }
    showToast(tr("toast.node_pool_upgraded", { count: topN }), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    state.busyUpgradePool = false;
    render();
  }
}

async function onToggleLocalConnect() {
  if (!state.data?.local) return;
  const prevLocal = structuredClone(state.data.local);
  const targetConnected = !state.data.local.connected;
  beginOptimistic("connect");
  state.busyLocal = true;
  state.data.local.connected = targetConnected;
  state.data.local.running = targetConnected;
  state.data.local.last_error = "";
  if (!targetConnected) {
    state.data.local.up_bps = 0;
    state.data.local.down_bps = 0;
    state.data.local.active_conns = 0;
    state.data.local.system_proxy_enabled = false;
  }
  render();
  try {
    const updated = await ipcCall("local_set_connected", { connected: targetConnected });
    if (updated && typeof updated === "object" && "connected" in updated) {
      state.data.local = { ...state.data.local, ...updated };
    }
    showToast(targetConnected ? tr("toast.connected") : tr("toast.disconnected"), "ok");
  } catch (err) {
    state.data.local = prevLocal;
    state.data.local.last_error = extractErrorMessage(err);
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    endOptimistic("connect");
    state.busyLocal = false;
    render();
  }
}

async function onSwitchRoutingMode(mode) {
  if (!state.data?.local) return;
  if (state.data.local.routing_mode === mode) return;
  const prevMode = state.data.local.routing_mode;
  beginOptimistic("routing");
  state.data.local.routing_mode = mode;
  render();
  try {
    const updated = await ipcCall("local_set_routing_mode", { mode });
    if (updated && typeof updated === "object" && "routing_mode" in updated) {
      state.data.local = { ...state.data.local, ...updated };
    }
    showToast(tr("toast.routing_updated", { mode: modeLabel(mode) }), "ok");
  } catch (err) {
    state.data.local.routing_mode = prevMode;
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    endOptimistic("routing");
    render();
  }
}

async function onSwitchRegion(target) {
  if (!state.data?.local) return;
  const prevLocal = structuredClone(state.data.local);
  state.viewingRegion = null;
  beginOptimistic("region");
  state.data.local.active_region = target;
  if (target === "direct") {
    state.data.local.resolved_region = "direct";
    state.data.local.active_node_name = "";
    state.data.local.active_node_protocol = "direct";
    state.data.local.active_node_server = "";
  } else {
    const regions = Array.isArray(state.data.local.regions) ? state.data.local.regions : [];
    const resolved = target === "auto" ? (regions[0]?.tag || "") : target;
    state.data.local.resolved_region = resolved;
    const regObj = regions.find((r) => r.tag === resolved);
    if (regObj) {
      state.data.local.active_node_name = regObj.active_node || "";
      state.data.local.active_node_protocol = regObj.protocol || "";
      state.data.local.active_node_server = regObj.server
        ? (regObj.server_port ? `${regObj.server}:${regObj.server_port}` : regObj.server)
        : "";
    }
  }
  render();
  try {
    const updated = await ipcCall("local_switch_region", { target });
    if (updated && typeof updated === "object" && "active_region" in updated) {
      state.data.local = { ...state.data.local, ...updated };
    }
    const label = target === "auto"
      ? tr("local.region_auto")
      : (target === "direct" ? tr("local.region_direct") : target);
    showToast(tr("toast.region_updated", { target: label }), "ok");
  } catch (err) {
    state.data.local = prevLocal;
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    endOptimistic("region");
    render();
  }
}

async function onSelectNode(regionTag, nodeRemark, candidateTag) {
  if (!state.data?.local) return;
  const nodeKey = `node:${regionTag}:${nodeRemark}`;
  const prevLocal = structuredClone(state.data.local);
  state.viewingRegion = null;
  beginOptimistic(nodeKey);
  state.data.local.active_region = regionTag;
  state.data.local.resolved_region = regionTag;
  state.data.local.active_node_name = nodeRemark;
  const regObj = (state.data.local.regions || []).find((r) => r.tag === regionTag);
  if (regObj && Array.isArray(regObj.nodes)) {
    regObj.active_node = nodeRemark;
    for (const n of regObj.nodes) {
      n.selected = n.remark === nodeRemark;
    }
    const chosen = regObj.nodes.find((n) => n.selected);
    if (chosen) {
      state.data.local.active_node_protocol = chosen.protocol || "";
      state.data.local.active_node_server = chosen.server
        ? (chosen.server_port ? `${chosen.server}:${chosen.server_port}` : chosen.server)
        : "";
    }
  }
  render();
  try {
    const updated = await ipcCall("local_select_node", {
      regionTag,
      nodeRemark,
      candidateTag: candidateTag || null
    });
    if (updated && typeof updated === "object" && "regions" in updated) {
      state.data.local = { ...state.data.local, ...updated };
    }
    showToast(tr("toast.node_selected", { name: nodeRemark }), "ok");
  } catch (err) {
    state.data.local = prevLocal;
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    endOptimistic(nodeKey);
    render();
  }
}

async function onProbeDelays() {
  if (state.busyProbe || state.busyLocal || !state.data?.local) return;
  const viewedReg = getViewedRegion(state.data.local);
  const regionTag = viewedReg?.tag || null;
  state.busyProbe = true;
  render();
  try {
    const updated = await ipcCall("local_probe_delays", { regionTag });
    if (updated && typeof updated === "object" && "regions" in updated) {
      state.data.local = { ...state.data.local, ...updated };
    }
    showToast(tr("toast.delays_updated"), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    state.busyProbe = false;
    render();
  }
}

async function onToggleSysProxy() {
  if (!state.data?.local) return;
  const prev = Boolean(state.data.local.system_proxy_enabled);
  const next = !prev;
  beginOptimistic("sysproxy");
  state.data.local.system_proxy_enabled = next;
  render();
  try {
    const updated = await ipcCall("local_set_system_proxy", { enabled: next });
    if (updated && typeof updated === "object" && "system_proxy_enabled" in updated) {
      state.data.local = { ...state.data.local, ...updated };
    }
    showToast(next ? tr("toast.sysproxy_on") : tr("toast.sysproxy_off"), "ok");
  } catch (err) {
    state.data.local.system_proxy_enabled = prev;
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    endOptimistic("sysproxy");
    render();
  }
}

async function onToggleTun() {
  if (!state.data?.local) return;
  const prevTun = Boolean(state.data.local.tun_enabled);
  const prevSysProxy = Boolean(state.data.local.system_proxy_enabled);
  const next = !prevTun;
  beginOptimistic("tun");
  state.data.local.tun_enabled = next;
  if (next && prevSysProxy) state.data.local.system_proxy_enabled = false;
  render();
  try {
    const updated = await ipcCall("local_set_tun", { enabled: next });
    if (updated && typeof updated === "object" && "tun_enabled" in updated) {
      state.data.local = { ...state.data.local, ...updated };
    }
    if (next && prevSysProxy && !state.data.local.system_proxy_enabled) {
      showToast(tr("toast.tun_on_disabled_sysproxy"), "ok");
    } else {
      showToast(next ? tr("toast.tun_on") : tr("toast.tun_off"), "ok");
    }
  } catch (err) {
    state.data.local.tun_enabled = prevTun;
    state.data.local.system_proxy_enabled = prevSysProxy;
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    endOptimistic("tun");
    render();
  }
}

async function onHelperAction() {
  if (state.busyHelper || !state.data?.local) return;
  const installed = Boolean(state.data.local.tun_capability?.helper_installed);
  const outdated = Boolean(installed && state.data.local.helper_outdated);
  const isInstallOrUpdate = !installed || outdated;
  state.busyHelper = true;
  render();
  try {
    const cmd = isInstallOrUpdate ? "helper_install" : "helper_uninstall";
    await ipcCall(cmd);
    await refreshState(true);
    const nowInstalled = Boolean(state.data?.local?.tun_capability?.helper_installed);
    if (isInstallOrUpdate && !nowInstalled) {
      const reason = state.data?.local?.tun_capability?.reason || tr("local.tun_helper_hint");
      showToast(tr("toast.error_prefix", { msg: reason }), "danger");
    } else if (outdated) {
      showToast(tr("toast.helper_updated"), "ok");
    } else {
      showToast(installed ? tr("toast.helper_uninstalled") : tr("toast.helper_installed"), "ok");
    }
  } catch (err) {
    await refreshState(true).catch(() => {});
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
    const res = await ipcCall("local_get_logs", { lines: 500 });
    state.logs = Array.isArray(res?.lines) ? res.lines.slice(-MAX_LOG_LINES) : [];
    renderLogs();
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onChangeLogLevel(level) {
  if (!state.data?.local) return;
  const clean = ["warn", "info", "debug"].includes(String(level).toLowerCase()) ? String(level).toLowerCase() : "info";
  const prev = state.data.local.log_level || "info";
  state.data.local.log_level = clean;
  renderLogs();
  try {
    const updated = await ipcCall("local_set_log_level", { level: clean });
    if (updated && typeof updated === "object" && "log_level" in updated) {
      state.data.local = { ...state.data.local, ...updated };
    }
    showToast(
      clean === "debug"
        ? tr("toast.log_level_debug_hint")
        : tr("toast.log_level_updated", { level: clean.toUpperCase() }),
      clean === "debug" ? "warn" : "ok"
    );
  } catch (err) {
    state.data.local.log_level = prev;
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    renderLogs();
  }
}

async function onExportDiagnostics() {
  const btn = $("btn-logs-export");
  if (!btn || btn.disabled) return;
  const prevText = btn.textContent;
  btn.disabled = true;
  btn.textContent = tr("local.logs_exporting");
  try {
    if (!IS_TAURI) {
      const content = [
        "RelayBox Desktop Diagnostic Bundle (Preview)",
        `log_level: ${state.data?.local?.log_level || "info"}`,
        ...state.logs
      ].join("\n");
      const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      const filename = `relaybox-desktop-diagnostics-preview-${Date.now()}.log`;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast(tr("toast.logs_exported", { name: filename }), "ok");
      return;
    }
    const res = await ipcCall("local_export_diagnostics", { reveal: true });
    showToast(tr("toast.logs_exported", { name: res?.filename || "diagnostics.log" }), "ok");
  } catch (err) {
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  } finally {
    btn.disabled = false;
    btn.textContent = prevText || tr("local.logs_export");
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
  const autoConnBtn = $("toggle-auto-connect");
  if (autoConnBtn) {
    autoConnBtn.setAttribute("aria-checked", String(Boolean(state.autoConnect)));
  }
  const startMinBtn = $("toggle-start-minimized");
  if (startMinBtn) {
    startMinBtn.setAttribute("aria-checked", String(Boolean(state.startMinimized)));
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
  const prev = Boolean(state.autostartEnabled);
  const next = !prev;
  state.autostartEnabled = next;
  renderNativeControls();
  try {
    const actual = await ipcCall("set_autostart", { enabled: next });
    state.autostartEnabled = Boolean(actual);
    renderNativeControls();
    showToast(state.autostartEnabled ? tr("toast.autostart_on") : tr("toast.autostart_off"), "ok");
  } catch (err) {
    state.autostartEnabled = prev;
    renderNativeControls();
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onToggleAutoConnect() {
  const prev = Boolean(state.autoConnect);
  state.autoConnect = !prev;
  renderNativeControls();
  try {
    await ipcCall("save_prefs", {
      theme: state.theme,
      lang: state.lang,
      autoConnect: Boolean(state.autoConnect),
      startMinimized: Boolean(state.startMinimized)
    });
    showToast(state.autoConnect ? tr("toast.auto_connect_on") : tr("toast.auto_connect_off"), "ok");
  } catch (err) {
    state.autoConnect = prev;
    renderNativeControls();
    showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
  }
}

async function onToggleStartMinimized() {
  const prev = Boolean(state.startMinimized);
  state.startMinimized = !prev;
  renderNativeControls();
  try {
    await ipcCall("save_prefs", {
      theme: state.theme,
      lang: state.lang,
      autoConnect: Boolean(state.autoConnect),
      startMinimized: Boolean(state.startMinimized)
    });
    showToast(state.startMinimized ? tr("toast.start_minimized_on") : tr("toast.start_minimized_off"), "ok");
  } catch (err) {
    state.startMinimized = prev;
    renderNativeControls();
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
  $("toggle-auto-connect")?.addEventListener("click", onToggleAutoConnect);
  $("toggle-start-minimized")?.addEventListener("click", onToggleStartMinimized);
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

  $("btn-local-sync")?.addEventListener("click", onSyncLocalSubscription);
  $("btn-local-edit-sub")?.addEventListener("click", openEditSubDialog);
  $("btn-local-mobile-qr")?.addEventListener("click", onOpenLocalMobileQr);
  $("btn-local-console").addEventListener("click", () => onOpenConsole("local"));
  $("btn-copy-proxy-cmd")?.addEventListener("click", (ev) => {
    const port = state.data?.local?.lan_auto_port || 21810;
    copyTextWithFeedback(ev.currentTarget, buildTerminalProxyCommand(port), "toast.proxy_cmd_copied");
  });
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
  $("logs-level-select")?.addEventListener("change", (ev) => {
    onChangeLogLevel(ev.currentTarget.value);
  });
  document.querySelectorAll("[data-log-filter]").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      state.logFilter = ev.currentTarget.getAttribute("data-log-filter") || "all";
      renderLogs();
    });
  });
  $("logs-search-input")?.addEventListener("input", (ev) => {
    state.logQuery = ev.currentTarget.value || "";
    renderLogs();
  });
  $("btn-logs-export")?.addEventListener("click", onExportDiagnostics);
  $("btn-logs-copy")?.addEventListener("click", (ev) => {
    const linesToCopy = getFilteredLogs();
    if (!linesToCopy.length) {
      showToast(tr("toast.logs_empty_copy"), "warn");
      return;
    }
    copyTextWithFeedback(ev.currentTarget, linesToCopy.join("\n"), "toast.logs_copied");
  });
  $("btn-logs-refresh").addEventListener("click", onRefreshLogs);
  $("btn-logs-clear").addEventListener("click", () => {
    state.logs = [];
    renderLogs();
  });

  // Remote node actions
  $("btn-probe-delays")?.addEventListener("click", onProbeDelays);
  $("btn-nodes-toggle")?.addEventListener("click", () => {
    const viewedRegObj = getViewedRegion(state.data?.local);
    const count = Array.isArray(viewedRegObj?.nodes) ? viewedRegObj.nodes.length : 0;
    const cur = state.nodesExpanded === null ? count > 1 : Boolean(state.nodesExpanded);
    state.nodesExpanded = !cur;
    render();
  });
  $("btn-remote-refresh").addEventListener("click", onRemoteRefresh);
  $("btn-remote-sync").addEventListener("click", onRemoteSync);
  $("btn-remote-doctor").addEventListener("click", onRemoteDoctor);
  $("btn-remote-import").addEventListener("click", onRemoteImport);
  $("btn-remote-mobile-qr")?.addEventListener("click", onOpenRemoteMobileQr);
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
  $("btn-copy-spki").addEventListener("click", (ev) => {
    const spki = $("probe-spki").textContent;
    if (!spki || spki === "—") return;
    copyTextWithFeedback(ev.currentTarget, spki, "toast.copied");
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

  // Manage Subscriptions Dialog
  $("edit-sub-form")?.addEventListener("submit", onEditSubSubmit);
  $("btn-sub-form-reset")?.addEventListener("click", resetSubForm);
  $("btn-edit-sub-paste")?.addEventListener("click", async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        $("edit-sub-url").value = text.trim();
        $("edit-sub-error").hidden = true;
      }
    } catch {
      showToast(tr("toast.paste_failed"), "warn");
    }
  });
  $("btn-close-edit-sub-dialog")?.addEventListener("click", () => $("edit-sub-dialog").close());
  $("btn-cancel-edit-sub")?.addEventListener("click", () => $("edit-sub-dialog").close());

  // Mobile Sync / Pair QR Dialog
  $("btn-close-mobile-qr-dialog")?.addEventListener("click", () => $("mobile-qr-dialog").close());
  $("btn-done-mobile-qr")?.addEventListener("click", () => $("mobile-qr-dialog").close());
  $("btn-copy-mobile-qr-uri")?.addEventListener("click", (ev) => {
    const uri = $("mobile-qr-uri")?.textContent || "";
    if (!uri) return;
    copyTextWithFeedback(ev.currentTarget, uri, "toast.copied");
  });

  // Fallback light-dismiss for engines without <dialog closedby="any">
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    for (const id of ["add-node-dialog", "confirm-remove-dialog", "edit-sub-dialog", "mobile-qr-dialog"]) {
      const dialog = $(id);
      if (!dialog) continue;
      dialog.addEventListener("click", (ev) => {
        if (ev.target !== dialog) return;
        const rect = dialog.getBoundingClientRect();
        const inside = (
          rect.top <= ev.clientY &&
          ev.clientY <= rect.top + rect.height &&
          rect.left <= ev.clientX &&
          ev.clientX <= rect.left + rect.width
        );
        if (!inside) dialog.close();
      });
    }
  }
}

function encodeBase64UrlUtf8(text) {
  const bytes = new TextEncoder().encode(String(text || ""));
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}

function truncateCodePoints(raw, maxChars = 60) {
  return Array.from(String(raw || "").trim()).slice(0, maxChars).join("");
}

function showMobileQrDialog(title, description, uri) {
  const model = makeQrModel(uri);
  const container = $("mobile-qr-container");
  if (!model) {
    showToast(tr("dialog.mobile_qr_too_large"), "warn");
    const fallback = document.createElement("p");
    fallback.textContent = tr("dialog.mobile_qr_too_large");
    container.replaceChildren(fallback);
  } else {
    const svgNs = "http://www.w3.org/2000/svg";
    const svgEl = document.createElementNS(svgNs, "svg");
    svgEl.setAttribute("viewBox", `0 0 ${model.dim} ${model.dim}`);
    svgEl.setAttribute("shape-rendering", "crispEdges");
    const bgRect = document.createElementNS(svgNs, "rect");
    bgRect.setAttribute("width", String(model.dim));
    bgRect.setAttribute("height", String(model.dim));
    bgRect.setAttribute("fill", "#ffffff");
    const pathEl = document.createElementNS(svgNs, "path");
    pathEl.setAttribute("d", model.pathD);
    pathEl.setAttribute("fill", "#0f172a");
    svgEl.append(bgRect, pathEl);
    container.replaceChildren(svgEl);
  }
  $("mobile-qr-title").textContent = title;
  $("mobile-qr-desc").textContent = description;
  $("mobile-qr-uri").textContent = uri;
  $("mobile-qr-dialog").showModal();
}

async function onOpenLocalMobileQr() {
  let subs = [];
  if (IS_TAURI) {
    try {
      const res = await ipcCall("local_list_subscriptions");
      subs = Array.isArray(res) ? res : (Array.isArray(res?.items) ? res.items : []);
    } catch (err) {
      showToast(tr("toast.error_prefix", { msg: extractErrorMessage(err) }), "danger");
      return;
    }
  } else {
    subs = previewSubscriptions;
  }

  const seenUrls = new Set();
  const activeSubs = [];
  for (const s of subs) {
    if (!s || s.enabled === false || !isValidHttpUrl(s.sub_url, false)) continue;
    const url = String(s.sub_url).trim();
    if (seenUrls.has(url)) continue;
    seenUrls.add(url);
    activeSubs.push({
      url,
      name: truncateCodePoints(s.remark || s.tag || "", 60)
    });
    if (activeSubs.length >= 12) break;
  }

  if (!activeSubs.length) {
    showToast(tr("dialog.mobile_qr_empty"), "warn");
    return;
  }

  const uri = activeSubs.length === 1
    ? `relaybox://import?url=${encodeURIComponent(activeSubs[0].url)}${activeSubs[0].name ? `&name=${encodeURIComponent(activeSubs[0].name)}` : ""}`
    : `relaybox://sync?subs=${encodeBase64UrlUtf8(JSON.stringify(activeSubs))}`;

  showMobileQrDialog(
    tr("dialog.mobile_qr_title"),
    tr("dialog.mobile_qr_sync_desc", { count: activeSubs.length }),
    uri
  );
}

function onOpenRemoteMobileQr() {
  const node = getSelectedNode();
  if (!node) return;
  if (!isValidHttpUrl(node.url, true)) {
    showToast(tr("dialog.mobile_qr_https_only"), "warn");
    return;
  }
  const params = new URLSearchParams();
  params.set("url", String(node.url).trim());
  const nodeName = truncateCodePoints(node.name || "", 60);
  if (nodeName) params.set("name", nodeName);
  const spki = String(node.pinned_spki_sha256 || "").trim().toLowerCase();
  if (/^[0-9a-f]{64}$/.test(spki)) params.set("spki", spki);
  const uri = `relaybox://pair?${params.toString()}`;
  showMobileQrDialog(
    tr("dialog.mobile_qr_title"),
    tr("dialog.mobile_qr_pair_desc", { name: nodeName || formatHostname(node.url) }),
    uri
  );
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
    if (typeof prefs.auto_connect === "boolean") state.autoConnect = prefs.auto_connect;
    if (typeof prefs.start_minimized === "boolean") state.startMinimized = prefs.start_minimized;
    renderNativeControls();
  }

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) refreshStateThrottled(800);
  });
  window.addEventListener("focus", () => {
    refreshStateThrottled(800);
  });

  if (IS_TAURI && typeof tauriListen === "function") {
    try {
      await tauriListen("local-log", (event) => {
        const line = event?.payload?.line;
        if (typeof line === "string") appendLogLine(line);
      });
      await tauriListen("state-changed", (event) => {
        if (state.inflightMutations > 0) return;
        if (event?.payload && typeof event.payload === "object" && state.data) {
          state.data.local = event.payload;
          render();
        } else {
          refreshState();
        }
      });
      await tauriListen("tray-toast", (event) => {
        const msg = event?.payload?.message;
        const variant = event?.payload?.variant || "ok";
        if (typeof msg === "string" && msg) showToast(msg, variant);
      });
    } catch {
      // event listener unavailable
    }
    state.pollTimer = window.setInterval(() => {
      if (!document.hidden && state.inflightMutations === 0) {
        refreshState();
      }
    }, POLL_INTERVAL_MS);
  }
}

init();
