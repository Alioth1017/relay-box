// Shared state, DOM helpers, i18n, API client, dialogs, and auth UI primitives.

export const hooks = {
  stopLogPolling: () => {},
  stopLogSse: () => {},
  stopTlsJobPolling: () => {},
  clearTopology: () => {},
  applyLanguage: () => {},
  switchTab: () => {},
  loadStatus: () => {},
  loadTelemetry: () => {},
  loadSettings: () => {},
  loadAuthUsers: () => {},
  loadExport: () => {},
  loadTls: () => {},
  loadNotifications: () => {},
  loadLogs: () => {},
  startLogPolling: () => {},
  loadVersion: () => {},
  loadTotpStatus: () => {},
  loadBackupSyncConfig: () => {},
  loadMetricsConfig: () => {},
  loadSettingsHistory: () => {},
  loadFederation: () => {},
  renderFederationFormat: () => {},
  renderTunCapability: () => {},
  renderFederationI18n: () => {},
};

export function registerHooks(patch) {
  Object.assign(hooks, patch);
}

const ALL_PROTOCOLS = [
  "anytls",
  "vless",
  "hysteria2",
  "tuic",
  "trojan",
  "vmess",
  "shadowsocks",
];
const DEFAULT_EXCLUDE_REGEX =
  "(?i)(剩余流量|套餐到期|过期时间|官网|重置|流量重置|expire|traffic|notice)";

const VALID_TABS = new Set(["dashboard", "regions", "global", "export", "tls"]);

const state = {
  csrfToken: "",
  setupMode: false,
  passwordSource: "file",
  authMode: "local",
  ssoEnabled: false,
  ssoAvailable: false,
  ssoUser: "",
  ssoLoggedOut: false,
  passwordLoginEnabled: true,
  activeTab: "dashboard",
  settings: null,
  originalPorts: null,
  regionsDirty: false,
  globalDirty: false,
  authUsers: [],
  exportData: null,
  exportFormat: "v2rayn",
  probeResults: {},
  lastStatus: null,
  lastDoctor: null,
  lastTls: null,
  lastTelemetry: null,
  lastTelemetryRegionsJson: "",
  lastTopologySig: "",
  lastNotifications: null,
  lastFederation: null,
  loaded: {
    status: false,
    telemetry: false,
    settings: false,
    auth: false,
    export: false,
    tls: false,
    notifications: false,
    federation: false,
  },
  inflight: {},
  selectedDnsProvider: null,
  versionInfo: null,
  lastConfigJson: "",
  lastLogsEmpty: null,
  lastLogsLines: [],
  lastLogsText: "",
  logTimer: null,
  tlsJobTimer: null,
  loginLockTimer: null,
  loginLockUntil: 0,
  lastTlsJobState: "",
  qrCopyValue: "",
  themePref: (() => {
    try {
      const params = new URLSearchParams(window.location.search);
      let consumed = false;
      const qTheme = (params.get("theme") || "").trim().toLowerCase();
      if (qTheme === "auto" || qTheme === "light" || qTheme === "dark") {
        localStorage.setItem("relay-theme", qTheme);
        params.delete("theme");
        consumed = true;
      }
      const qLang = (params.get("lang") || "").trim();
      if (qLang) {
        const norm = qLang.toLowerCase().startsWith("zh") ? "zh-CN" : (qLang.toLowerCase() === "en" ? "en" : "");
        if (norm) {
          localStorage.setItem("relay-lang", norm);
          params.delete("lang");
          consumed = true;
        }
      }
      if (consumed) {
        const rest = params.toString();
        const nextUrl = window.location.pathname + (rest ? `?${rest}` : "") + window.location.hash;
        window.history.replaceState(null, "", nextUrl);
      }
      const pref = localStorage.getItem("relay-theme") || "auto";
      if (pref === "dark" || pref === "light") {
        document.documentElement.setAttribute("data-theme", pref);
      } else {
        document.documentElement.removeAttribute("data-theme");
      }
      return pref;
    } catch {
      return localStorage.getItem("relay-theme") || "auto";
    }
  })(),
  lang: window.RELAY_I18N.detectInitialLang(),
};

function escapeRegexLiteral(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function applyPasswordSourceUi() {
  const envLocked = state.passwordSource === "env";
  const isSsoSession = state.authMode === "sso";
  const isDesktopSession = state.authMode === "desktop";
  const pwDisabledBySso = isSsoSession || (state.ssoEnabled && !state.passwordLoginEnabled);
  const locked = envLocked || pwDisabledBySso || isDesktopSession;

  const envNotice = $("#pw-env-notice");
  const ssoNotice = $("#pw-sso-notice");
  let desktopNotice = $("#pw-desktop-notice");
  const fields = $("#pw-form-fields");
  const btn = $("#btn-save-pw");
  const logoutBtn = $("#btn-logout");

  if (isDesktopSession && !desktopNotice && ssoNotice?.parentNode) {
    desktopNotice = document.createElement("div");
    desktopNotice.id = "pw-desktop-notice";
    desktopNotice.className = "callout callout-info";
    desktopNotice.dataset.i18n = "desktop.pw_locked_notice";
    ssoNotice.parentNode.insertBefore(desktopNotice, ssoNotice);
  }
  if (desktopNotice) {
    desktopNotice.hidden = !isDesktopSession;
    if (isDesktopSession) desktopNotice.textContent = t("desktop.pw_locked_notice");
  }
  if (ssoNotice) ssoNotice.hidden = isDesktopSession || !pwDisabledBySso;
  if (envNotice) envNotice.hidden = isDesktopSession || !envLocked || pwDisabledBySso;
  if (fields) {
    fields.hidden = locked;
    $$("input", fields).forEach((inp) => { inp.disabled = locked; });
  }
  if (btn) {
    btn.disabled = locked;
    btn.hidden = isDesktopSession;
  }
  if (logoutBtn) logoutBtn.hidden = isDesktopSession;

  const totpSsoNotice = $("#totp-sso-notice");
  if (totpSsoNotice) totpSsoNotice.hidden = !isSsoSession;
  const totpDisableBtn = $("#btn-totp-disable");
  if (totpDisableBtn && isSsoSession && !state.passwordLoginEnabled) {
    totpDisableBtn.disabled = true;
  } else if (totpDisableBtn) {
    totpDisableBtn.disabled = false;
  }

  const sidebarSsoBadge = $("#sidebar-sso-badge");
  if (sidebarSsoBadge) {
    if (isSsoSession && state.ssoUser) {
      sidebarSsoBadge.textContent = `SSO · ${state.ssoUser}`;
      sidebarSsoBadge.title = t("sso.badge_title", { user: state.ssoUser });
      sidebarSsoBadge.hidden = false;
    } else {
      sidebarSsoBadge.hidden = true;
    }
  }

  const ssoBox = $("#login-sso-box");
  const ssoUserEl = $("#login-sso-user");
  const loginForm = $("#login-form");
  if (ssoBox) {
    ssoBox.hidden = !(state.ssoEnabled && state.ssoAvailable);
  }
  if (ssoUserEl) {
    ssoUserEl.textContent = state.ssoUser
      ? t("sso.login_identity", { user: state.ssoUser })
      : t("sso.login_identity_unknown");
  }
  if (loginForm) {
    loginForm.hidden = state.ssoEnabled && !state.passwordLoginEnabled;
  }
}

function setGlobalDirty(dirty) {
  state.globalDirty = Boolean(dirty);
  const hint = $("#global-dirty-hint");
  if (hint) hint.hidden = !state.globalDirty;
  const sticky = $("#global-sticky-bar");
  if (sticky) sticky.hidden = !state.globalDirty;
}

function readTabFromHash() {
  const raw = (location.hash || "").replace(/^#/, "").trim().toLowerCase();
  return VALID_TABS.has(raw) ? raw : null;
}

function setBtnLoading(btn, loading, busyLabel) {
  if (!btn) return;
  if (loading) {
    if (btn.dataset.origText === undefined) btn.dataset.origText = btn.textContent;
    btn.disabled = true;
    btn.classList.add("is-loading");
    if (busyLabel) btn.textContent = busyLabel;
  } else {
    btn.disabled = false;
    btn.classList.remove("is-loading");
    if (btn.dataset.origText !== undefined) {
      btn.textContent = btn.dataset.origText;
      delete btn.dataset.origText;
    }
  }
}

function setSidebarOpen(open) {
  $("#sidebar").classList.toggle("open", open);
  $("#sidebar-backdrop").hidden = !open;
}

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const t = (key, vars) => window.RELAY_I18N.t(state.lang, key, vars);

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function showToast(message, kind = "ok") {
  const root = $("#toast-root");
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = message;
  root.append(el);
  setTimeout(() => {
    el.remove();
  }, 3600);
}

async function copyText(text, label = t("copy.default_label")) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(t("copy.ok", { label }));
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.append(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
    showToast(t("copy.ok", { label }));
  }
}

function applyTheme(pref) {
  state.themePref = pref;
  localStorage.setItem("relay-theme", pref);
  const root = document.documentElement;
  if (pref === "auto") {
    root.removeAttribute("data-theme");
  } else if (pref === "dark") {
    root.setAttribute("data-theme", "dark");
  } else {
    root.setAttribute("data-theme", "light");
  }
  for (const btn of $$("[data-set-theme]")) {
    const active = btn.dataset.setTheme === pref;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  }
}

function setupDialogFallbacks() {
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    for (const dialog of $$('dialog[closedby="any"]')) {
      let pressedOutside = false;
      dialog.addEventListener("pointerdown", (e) => {
        pressedOutside = outside(e, dialog);
      });
      dialog.addEventListener("pointerup", (e) => {
        if (pressedOutside && outside(e, dialog)) dialog.close();
      });
    }
  }
}

// Accessible validation sync for :user-invalid
function setupAriaValidation() {
  const linkError = (el, shown) => {
    const errorId = el.dataset.error;
    if (!errorId) return;
    const ids = (el.getAttribute("aria-describedby") || "")
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) el.setAttribute("aria-describedby", ids.join(" "));
    else el.removeAttribute("aria-describedby");
  };
  const syncAria = (el) => {
    if (!el.matches?.("input, select, textarea")) return;
    const invalid = el.matches(":user-invalid");
    el.setAttribute("aria-invalid", invalid ? "true" : "false");
    linkError(el, invalid);
  };
  document.addEventListener("blur", (e) => syncAria(e.target), true);
  document.addEventListener("input", (e) => {
    if (e.target.hasAttribute?.("aria-invalid")) syncAria(e.target);
  });
  document.addEventListener("change", (e) => syncAria(e.target), true);
}

async function api(path, opts = {}) {
  const headers = {
    "Accept-Language": state.lang,
    ...(opts.headers || {}),
  };
  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (state.csrfToken && opts.method && opts.method !== "GET") {
    headers["X-CSRF-Token"] = state.csrfToken;
  }
  const res = await fetch(path, {
    credentials: "same-origin",
    ...opts,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }
  if (res.status === 401 && path !== "/api/login" && path !== "/api/sso/login") {
    showLogin(state.setupMode);
    throw new Error(data.error || t("err.session_expired"));
  }
  if (!res.ok) {
    const err = new Error(data.error || t("err.request_failed", { status: res.status }));
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

function formatWaitShort(seconds) {
  const total = Math.max(1, Math.ceil(Number(seconds) || 0));
  const mins = Math.floor(total / 60);
  const secs = total % 60;
  if (state.lang === "en") {
    if (mins && secs === 0) return `${mins}m`;
    if (mins) return `${mins}m ${secs}s`;
    return `${secs}s`;
  }
  if (mins && secs === 0) return `${mins} 分钟`;
  if (mins) return `${mins} 分 ${secs} 秒`;
  return `${secs} 秒`;
}

function stopLoginLockCountdown() {
  if (state.loginLockTimer) {
    clearInterval(state.loginLockTimer);
    state.loginLockTimer = null;
  }
  state.loginLockUntil = 0;
  const btn = $("#login-submit");
  if (btn) btn.disabled = false;
}

function startLoginLockCountdown(seconds) {
  stopLoginLockCountdown();
  const waitSec = Math.max(1, Math.ceil(Number(seconds) || 0));
  state.loginLockUntil = Date.now() + waitSec * 1000;
  const btn = $("#login-submit");
  const box = $("#login-api-error");
  if (btn) btn.disabled = true;
  const tick = () => {
    const remaining = Math.ceil((state.loginLockUntil - Date.now()) / 1000);
    if (remaining <= 0) {
      stopLoginLockCountdown();
      if (box) box.hidden = true;
      return;
    }
    if (box) {
      box.textContent = t("login.locked_countdown", { wait: formatWaitShort(remaining) });
      box.hidden = false;
    }
  };
  tick();
  state.loginLockTimer = setInterval(tick, 1000);
}

function showLogin(setupMode, retryAfter = 0) {
  state.setupMode = !!setupMode;
  hooks.stopLogPolling();
  hooks.stopLogSse();
  hooks.stopTlsJobPolling();
  hooks.clearTopology();
  state.lastTopologySig = "";
  state.loaded = {
    status: false,
    telemetry: false,
    settings: false,
    auth: false,
    export: false,
    tls: false,
    notifications: false,
    federation: false,
  };
  state.inflight = {};
  state.settings = null;
  state.authUsers = [];
  state.exportData = null;
  state.lastStatus = null;
  state.lastTelemetry = null;
  state.lastTelemetryRegionsJson = "";
  state.lastTls = null;
  state.lastNotifications = null;
  state.lastFederation = null;
  state.authMode = "local";
  $("#app-shell").hidden = true;
  $("#login-view").hidden = false;
  $("#login-setup-banner").hidden = !setupMode;
  applyPasswordSourceUi();
  if (Number(retryAfter) > 0) {
    startLoginLockCountdown(Number(retryAfter));
  } else {
    stopLoginLockCountdown();
    $("#login-api-error").hidden = true;
  }
  if (state.ssoEnabled && !state.passwordLoginEnabled) {
    $("#btn-sso-login")?.focus();
  } else {
    $("#login-password").focus();
  }
}

function runDeduped(key, fn) {
  if (state.inflight[key]) return state.inflight[key];
  const p = Promise.resolve()
    .then(fn)
    .finally(() => {
      if (state.inflight[key] === p) delete state.inflight[key];
    });
  state.inflight[key] = p;
  return p;
}

function confirmAction(title, message, { confirmText } = {}) {
  const dialog = $("#confirm-dialog");
  const okBtn = $("#confirm-dialog-ok");
  $("#confirm-dialog-title").textContent = title;
  $("#confirm-dialog-message").textContent = message;
  if (okBtn) okBtn.textContent = confirmText || t("confirm.ok");
  return new Promise((resolve) => {
    const onClose = () => {
      const val = dialog.returnValue;
      dialog.returnValue = "";
      dialog.removeEventListener("close", onClose);
      if (okBtn) okBtn.textContent = t("confirm.ok");
      resolve(val === "confirm");
    };
    dialog.addEventListener("close", onClose);
    dialog.showModal();
  });
}

function isPlaceholderOrLoopback(domain) {
  const val = String(domain || "").trim().toLowerCase();
  if (!val) return true;
  return (
    val === "relay.example.com" ||
    val.endsWith(".example.com") ||
    val === "example.com" ||
    val === "127.0.0.1" ||
    val === "localhost" ||
    val === "::1"
  );
}

function randomPassword(len = 20) {
  const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  return [...arr].map((n) => chars[n % chars.length]).join("");
}

function formatBytesHuman(bytes) {
  const val = Math.max(0, Number(bytes) || 0);
  if (val >= 1024 ** 3) return `${(val / 1024 ** 3).toFixed(2)} GB`;
  if (val >= 1024 ** 2) return `${(val / 1024 ** 2).toFixed(1)} MB`;
  if (val >= 1024) return `${(val / 1024).toFixed(0)} KB`;
  return `${Math.round(val)} B`;
}

function formatRate(bps) {
  return `${formatBytesHuman(bps)}/s`;
}

function openQrModal(title, uri, svgHtml) {
  state.qrCopyValue = uri;
  $("#qr-dialog-title").textContent = title;
  $("#qr-caption").textContent = uri;
  const container = $("#qr-svg-container");
  if (svgHtml) {
    const img = document.createElement("img");
    img.className = "qr-img";
    img.alt = "QR Code";
    img.decoding = "async";
    img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svgHtml)}`;
    container.replaceChildren(img);
  } else {
    container.innerHTML = `<p class="muted" style="padding:1rem;">${escapeHtml(t("export.qr_missing_segno"))}</p>`;
  }
  $("#qr-dialog").showModal();
}

export {
  ALL_PROTOCOLS,
  DEFAULT_EXCLUDE_REGEX,
  VALID_TABS,
  state,
  $,
  $$,
  t,
  escapeRegexLiteral,
  applyPasswordSourceUi,
  setGlobalDirty,
  readTabFromHash,
  setBtnLoading,
  setSidebarOpen,
  escapeHtml,
  showToast,
  copyText,
  applyTheme,
  setupDialogFallbacks,
  setupAriaValidation,
  api,
  formatWaitShort,
  stopLoginLockCountdown,
  startLoginLockCountdown,
  showLogin,
  runDeduped,
  confirmAction,
  isPlaceholderOrLoopback,
  randomPassword,
  formatBytesHuman,
  formatRate,
  openQrModal,
};
