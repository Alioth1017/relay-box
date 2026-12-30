// relay-box Web Admin ES Module entrypoint (zero-build native browser ESM).

import {
  VALID_TABS,
  $,
  $$,
  api,
  applyPasswordSourceUi,
  applyTheme,
  confirmAction,
  readTabFromHash,
  registerHooks,
  setBtnLoading,
  setSidebarOpen,
  setupAriaValidation,
  setupDialogFallbacks,
  showLogin,
  showToast,
  startLoginLockCountdown,
  stopLoginLockCountdown,
  state,
  t,
} from "./js/core.mjs";
import {
  bindDashboardEvents,
  clearTopology,
  loadDailyUsage,
  loadStatus,
  loadTelemetry,
  renderDoctorResults,
  renderStatus,
  renderTelemetry,
} from "./js/dashboard.mjs";
import { bindExportEvents, loadExport, renderCustomSubscriptions, renderExport } from "./js/export.mjs";
import {
  bindFederationEvents,
  loadFederation,
  renderFederation,
  renderFederationFormat,
  stopFederationPolling,
} from "./js/federation.mjs";
import { bindHistoryEvents, loadSettingsHistory } from "./js/history.mjs";
import {
  bindRegionsAndGlobalEvents,
  loadAuthUsers,
  loadSettings,
  renderAuthUsers,
  renderExitNodes,
  renderHy2MportHelpers,
  renderRegions,
  renderRouteRules,
  renderTunCapability,
} from "./js/regions.mjs";
import {
  bindTlsAndOpsEvents,
  loadBackupSyncConfig,
  loadLogs,
  loadMetricsConfig,
  loadNotifications,
  loadTls,
  loadTotpStatus,
  renderLogLines,
  renderNotifications,
  renderTls,
  startLogPolling,
  stopLogPolling,
  stopLogSse,
  stopTlsJobPolling,
} from "./js/tls.mjs";
import { bindVersionEvents, loadVersion, renderVersionUi } from "./js/version.mjs";

function applyLanguage(lang) {
  state.lang = lang === "en" ? "en" : "zh-CN";
  try {
    localStorage.setItem("relay-lang", state.lang);
  } catch {
    /* ignore */
  }
  document.documentElement.lang = state.lang;
  document.title = t("doc.title");

  for (const el of $$("[data-i18n]")) {
    let vars;
    if (el.dataset.i18nVars) {
      try {
        vars = JSON.parse(el.dataset.i18nVars);
      } catch {
        vars = undefined;
      }
    }
    el.textContent = t(el.dataset.i18n, vars);
  }
  for (const el of $$("[data-i18n-html]")) {
    el.innerHTML = t(el.dataset.i18nHtml);
  }
  for (const el of $$("[data-i18n-placeholder]")) {
    el.setAttribute("placeholder", t(el.dataset.i18nPlaceholder));
  }
  for (const el of $$("[data-i18n-aria-label]")) {
    el.setAttribute("aria-label", t(el.dataset.i18nAriaLabel));
  }
  for (const el of $$("[data-i18n-title]")) {
    el.setAttribute("title", t(el.dataset.i18nTitle));
  }

  for (const btn of $$("[data-set-lang]")) {
    const active = btn.dataset.setLang === state.lang;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  }

  applyTheme(state.themePref);

  if (state.lastStatus) {
    state.lastTopologySig = "";
    renderStatus(state.lastStatus);
  } else {
    renderTunCapability(null);
  }
  if (state.lastDoctor) renderDoctorResults(state.lastDoctor);
  if (state.settings) {
    renderRegions();
    renderHy2MportHelpers();
  }
  renderAuthUsers();
  applyPasswordSourceUi();
  if (state.exportData) renderExport(state.exportData);
  if (state.lastFederation) renderFederation(state.lastFederation);
  if (state.lastTls) renderTls(state.lastTls);
  if (state.lastTelemetry) renderTelemetry(state.lastTelemetry);
  if (state.lastNotifications) renderNotifications(state.lastNotifications);
  if (state.settings) {
    renderExitNodes();
    renderRouteRules();
  }
  if (state.versionInfo) renderVersionUi();
  if (state.lastLogsLines.length) {
    renderLogLines($("#log-output"), state.lastLogsLines);
  } else if (state.lastLogsEmpty === "empty") {
    $("#log-output").textContent = t("tls.logs_empty");
  } else if (state.lastLogsEmpty === "no_match") {
    $("#log-output").textContent = t("tls.logs_no_match");
  }
}

async function showApp() {
  stopLoginLockCountdown();
  $("#login-view").hidden = true;
  $("#app-shell").hidden = false;
  $("#setup-alert").hidden = !state.setupMode;
  const initialTab = state.setupMode ? "regions" : (readTabFromHash() || state.activeTab);
  switchTab(initialTab);
  if (initialTab !== "dashboard") {
    loadStatus();
  }
  loadVersion({ silent: true });
}

function switchTab(tab, { updateHash = true } = {}) {
  if (!VALID_TABS.has(tab)) tab = "dashboard";
  state.activeTab = tab;
  if (updateHash && location.hash !== `#${tab}`) {
    history.replaceState(null, "", `#${tab}`);
  }
  $$(".nav-item").forEach((btn) => btn.classList.toggle("active", btn.dataset.tab === tab));
  $$(".tab-panel").forEach((panel) => {
    const match = panel.id === `tab-${tab}`;
    panel.hidden = !match;
    panel.classList.toggle("active", match);
  });
  setSidebarOpen(false);

  if (tab === "dashboard") {
    loadStatus();
    loadTelemetry();
    loadDailyUsage();
    loadFederation({ silent: true });
  } else if (tab === "regions") {
    if (!state.loaded.settings) loadSettings();
  } else if (tab === "global") {
    if (!state.loaded.settings) loadSettings();
    if (!state.loaded.auth) loadAuthUsers();
    if (!state.loaded.notifications) loadNotifications();
  } else if (tab === "export") {
    loadExport();
    loadTelemetry();
    loadFederation({ silent: true });
  }
  if (tab !== "dashboard" && tab !== "export") {
    stopFederationPolling();
  }
  if (tab === "tls") {
    loadTls();
    loadLogs({ scrollToBottom: true });
    if ($("#log-auto")?.checked) startLogPolling();
  } else {
    stopLogPolling();
    stopLogSse();
  }
}

function bindShellEvents() {
  applyLanguage(state.lang);
  setupDialogFallbacks();
  setupAriaValidation();

  // Language segmented controls
  $$("[data-set-lang]").forEach((btn) =>
    btn.addEventListener("click", () => applyLanguage(btn.dataset.setLang))
  );

  // Theme segmented controls
  $$("[data-set-theme]").forEach((btn) =>
    btn.addEventListener("click", () => applyTheme(btn.dataset.setTheme))
  );

  // Mobile drawer + backdrop + Escape
  $("#menu-toggle").addEventListener("click", () => setSidebarOpen(true));
  $("#sidebar-close").addEventListener("click", () => setSidebarOpen(false));
  $("#sidebar-backdrop").addEventListener("click", () => setSidebarOpen(false));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && $("#sidebar").classList.contains("open")) {
      setSidebarOpen(false);
    }
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
      if (state.activeTab === "regions" && !$("#app-shell").hidden) {
        e.preventDefault();
        $("#btn-save-regions").click();
      } else if (state.activeTab === "global" && !$("#app-shell").hidden) {
        e.preventDefault();
        $("#global-form").requestSubmit();
      }
    }
  });

  // Login password show/hide
  $("#btn-login-pw-toggle").addEventListener("click", (e) => {
    const pw = $("#login-password");
    const show = pw.type === "password";
    pw.type = show ? "text" : "password";
    e.currentTarget.textContent = t(show ? "regions.hide" : "regions.show");
  });

  // Unsaved changes guard (beforeunload + tab switch)
  window.addEventListener("beforeunload", (e) => {
    if (state.regionsDirty || state.globalDirty) {
      e.preventDefault();
      e.returnValue = "";
    }
  });
  window.addEventListener("hashchange", () => {
    const h = readTabFromHash();
    if (h && h !== state.activeTab && !$("#app-shell").hidden) {
      switchTab(h, { updateHash: false });
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden || $("#app-shell").hidden) return;
    if (state.activeTab === "tls") {
      if (state.tlsJobTimer) loadTls();
      if (state.logTimer && $("#log-auto")?.checked) loadLogs();
    }
  });

  // Navigation tabs
  const requestTabSwitch = async (targetTab) => {
    if (targetTab === state.activeTab) return;
    if (state.activeTab === "regions" && state.regionsDirty) {
      const ok = await confirmAction(t("regions.unsaved_leave_title"), t("regions.unsaved_leave_body"), {
        confirmText: t("confirm.discard_leave"),
      });
      if (!ok) return;
      loadSettings().catch(() => {});
    } else if (state.activeTab === "global" && state.globalDirty) {
      const ok = await confirmAction(t("regions.unsaved_leave_title"), t("global.unsaved_leave_body"), {
        confirmText: t("confirm.discard_leave"),
      });
      if (!ok) return;
      loadSettings().catch(() => {});
    }
    switchTab(targetTab);
  };
  $$(".nav-item").forEach((btn) =>
    btn.addEventListener("click", () => requestTabSwitch(btn.dataset.tab))
  );
  $("#setup-goto-regions").addEventListener("click", () => switchTab("regions"));

  // Login form
  $("#login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pwInput = $("#login-password");
    if (!pwInput.value) {
      pwInput.focus();
      return;
    }
    $("#login-api-error").hidden = true;
    $("#login-submit").disabled = true;
    try {
      const payload = { password: pwInput.value };
      const totpInput = $("#login-totp");
      if (totpInput && !$("#login-totp-field").hidden && totpInput.value.trim()) {
        payload.totp_code = totpInput.value.trim();
      }
      const res = await api("/api/login", {
        method: "POST",
        body: payload,
      });
      if (res.totp_required) {
        $("#login-totp-field").hidden = false;
        if (totpInput) totpInput.focus();
        return;
      }
      state.csrfToken = res.csrf_token;
      state.setupMode = !!res.setup_mode;
      pwInput.value = "";
      if (totpInput) totpInput.value = "";
      $("#login-totp-field").hidden = true;
      stopLoginLockCountdown();
      await showApp();
    } catch (err) {
      const box = $("#login-api-error");
      box.textContent = err.message;
      box.hidden = false;
      const retryAfter = Number(err.data?.retry_after || 0);
      if (retryAfter > 0) {
        startLoginLockCountdown(retryAfter);
      }
    } finally {
      if (!state.loginLockTimer) {
        $("#login-submit").disabled = false;
      }
    }
  });

  // SSO Login button
  $("#btn-sso-login")?.addEventListener("click", async () => {
    const btn = $("#btn-sso-login");
    const box = $("#login-api-error");
    if (box) box.hidden = true;
    setBtnLoading(btn, true, t("btn.checking"));
    try {
      const res = await api("/api/sso/login", { method: "POST" });
      state.csrfToken = res.csrf_token || "";
      state.setupMode = !!res.setup_mode;
      state.authMode = res.auth_mode || "sso";
      state.ssoUser = res.sso_user || state.ssoUser;
      state.ssoLoggedOut = false;
      applyPasswordSourceUi();
      await showApp();
    } catch (err) {
      if (box) {
        box.textContent = err.message;
        box.hidden = false;
      }
    } finally {
      setBtnLoading(btn, false);
    }
  });

  // Logout
  $("#btn-logout").addEventListener("click", async () => {
    stopFederationPolling();
    try {
      await api("/api/logout", { method: "POST", body: {} });
    } catch {
      /* ignore */
    }
    state.csrfToken = "";
    state.authMode = "local";
    try {
      const me = await api("/api/me");
      state.setupMode = !!me.setup_mode;
      state.passwordSource = me.password_source || "file";
      state.ssoEnabled = !!me.sso_enabled;
      state.ssoAvailable = !!me.sso_available;
      state.ssoUser = me.sso_user || "";
      state.ssoLoggedOut = !!me.sso_logged_out;
      state.passwordLoginEnabled = me.password_login_enabled !== false;
      applyPasswordSourceUi();
      showLogin(state.setupMode, Number(me.retry_after || 0));
    } catch {
      showLogin(state.setupMode);
    }
  });
}

registerHooks({
  stopLogPolling,
  stopLogSse,
  stopTlsJobPolling,
  clearTopology,
  applyLanguage,
  switchTab,
  loadStatus,
  loadTelemetry,
  loadSettings,
  loadAuthUsers,
  loadExport,
  loadTls,
  loadNotifications,
  loadLogs,
  startLogPolling,
  loadVersion,
  loadTotpStatus,
  loadBackupSyncConfig,
  loadMetricsConfig,
  loadSettingsHistory,
  loadFederation,
  renderFederationFormat,
  renderFederationI18n: renderFederation,
  renderTunCapability,
  renderCustomSubscriptions,
  renderExport,
  showLogin,
});

function bindEvents() {
  bindShellEvents();
  bindDashboardEvents();
  bindRegionsAndGlobalEvents();
  bindExportEvents();
  bindFederationEvents();
  bindTlsAndOpsEvents();
  bindHistoryEvents();
  bindVersionEvents();
}

async function init() {
  state.lastLogsEmpty = "empty";
  bindEvents();
  try {
    const me = await api("/api/me");
    state.setupMode = !!me.setup_mode;
    state.passwordSource = me.password_source || "file";
    state.authMode = me.auth_mode || "local";
    state.ssoEnabled = !!me.sso_enabled;
    state.ssoAvailable = !!me.sso_available;
    state.ssoUser = me.sso_user || "";
    state.ssoLoggedOut = !!me.sso_logged_out;
    state.passwordLoginEnabled = me.password_login_enabled !== false;
    applyPasswordSourceUi();
    if (me.authenticated) {
      state.csrfToken = me.csrf_token || "";
      await showApp();
    } else {
      showLogin(me.setup_mode, Number(me.retry_after || 0));
    }
  } catch {
    showLogin(false);
  }
}

window.__relayApplyDesktopPrefs = (prefs = {}) => {
  if (!prefs || typeof prefs !== "object") return;
  const rawTheme = String(prefs.theme || "").trim().toLowerCase();
  if (rawTheme === "auto" || rawTheme === "light" || rawTheme === "dark") {
    applyTheme(rawTheme);
  }
  const rawLang = String(prefs.lang || "").trim();
  if (rawLang) {
    const norm = rawLang.toLowerCase().startsWith("zh") ? "zh-CN" : (rawLang.toLowerCase() === "en" ? "en" : "");
    if (norm && norm !== state.lang) {
      applyLanguage(norm);
    }
  }
};

init();
