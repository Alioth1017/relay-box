(() => {
  "use strict";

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
    lastNotifications: null,
    loaded: {
      status: false,
      telemetry: false,
      settings: false,
      auth: false,
      export: false,
      tls: false,
      notifications: false,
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
    themePref: localStorage.getItem("relay-theme") || "auto",
    lang: window.RELAY_I18N.detectInitialLang(),
  };

  function escapeRegexLiteral(str) {
    return String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function applyPasswordSourceUi() {
    const locked = state.passwordSource === "env";
    const notice = $("#pw-env-notice");
    const fields = $("#pw-form-fields");
    const btn = $("#btn-save-pw");
    if (notice) notice.hidden = !locked;
    if (fields) {
      fields.hidden = locked;
      $$("input", fields).forEach((inp) => { inp.disabled = locked; });
    }
    if (btn) btn.disabled = locked;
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

    if (state.lastStatus) renderStatus(state.lastStatus);
    if (state.lastDoctor) renderDoctorResults(state.lastDoctor);
    if (state.settings) renderRegions();
    renderAuthUsers();
    if (state.exportData) renderExport(state.exportData);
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
    if (res.status === 401 && path !== "/api/login") {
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
    stopLogPolling();
    stopTlsJobPolling();
    state.loaded = {
      status: false,
      telemetry: false,
      settings: false,
      auth: false,
      export: false,
      tls: false,
      notifications: false,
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
    $("#app-shell").hidden = true;
    $("#login-view").hidden = false;
    $("#login-setup-banner").hidden = !setupMode;
    if (Number(retryAfter) > 0) {
      startLoginLockCountdown(Number(retryAfter));
    } else {
      stopLoginLockCountdown();
      $("#login-api-error").hidden = true;
    }
    $("#login-password").focus();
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
    } else if (tab === "regions") {
      if (!state.loaded.settings) loadSettings();
    } else if (tab === "global") {
      if (!state.loaded.settings) loadSettings();
      if (!state.loaded.auth) loadAuthUsers();
      if (!state.loaded.notifications) loadNotifications();
    } else if (tab === "export") {
      loadExport();
    }
    if (tab === "tls") {
      loadTls();
      loadLogs({ scrollToBottom: true });
      if ($("#log-auto")?.checked) startLogPolling();
    } else {
      stopLogPolling();
    }
  }

  function confirmAction(title, message) {
    const dialog = $("#confirm-dialog");
    $("#confirm-dialog-title").textContent = title;
    $("#confirm-dialog-message").textContent = message;
    return new Promise((resolve) => {
      const onClose = () => {
        const val = dialog.returnValue;
        dialog.returnValue = "";
        dialog.removeEventListener("close", onClose);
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

  /* ================= Dashboard ================= */
  function renderStatus(data) {
    state.lastStatus = data;
    state.setupMode = !!data.setup_mode;
    $("#setup-alert").hidden = !state.setupMode;
    $("#regions-setup-host-panel").hidden = !state.setupMode;

    const pill = $("#status-pill");
    pill.classList.remove("status-idle", "status-ok", "status-warn", "status-danger");
    if (data.setup_mode) {
      pill.classList.add("status-warn");
      $("#status-pill-text").textContent = t("status.setup");
      $("#kpi-mode").textContent = t("status.setup_kpi");
    } else if (data.sing_box_pid && data.sub_server_pid) {
      pill.classList.add("status-ok");
      $("#status-pill-text").textContent = t("status.running");
      $("#kpi-mode").textContent = t("status.running");
    } else {
      pill.classList.add("status-danger");
      $("#status-pill-text").textContent = t("status.abnormal");
      $("#kpi-mode").textContent = t("status.degraded");
    }

    $("#kpi-pids").textContent = `sb:${data.sing_box_pid || "-"} / sub:${data.sub_server_pid || "-"}`;

    const openCount = (data.ports || []).filter((p) => p.open).length;
    $("#kpi-ports").textContent = `${openCount}/${(data.ports || []).length}`;
    const regionCount = data.region_count || 0;
    $("#kpi-ports-detail").textContent = regionCount === 1
      ? t("dashboard.kpi_ports_detail_one")
      : t("dashboard.kpi_ports_detail", { count: regionCount });

    if (data.cert?.installed) {
      const d = data.cert.days_left;
      const subProto = data.sub_https ? "HTTPS" : "HTTP";
      $("#kpi-cert").textContent = d !== null ? t("dashboard.kpi_cert_days", { days: d }) : t("dashboard.kpi_cert_installed");
      $("#kpi-cert-detail").textContent = `${subProto} · ${data.cert.not_after || ""}`;
    } else {
      $("#kpi-cert").textContent = "HTTP";
      $("#kpi-cert-detail").textContent = t("dashboard.kpi_cert_none");
    }

    if (data.last_sync_at) {
      const dt = new Date(data.last_sync_at);
      const locale = state.lang === "en" ? "en-US" : "zh-CN";
      $("#kpi-sync").textContent = Number.isNaN(dt.getTime())
        ? data.last_sync_at
        : dt.toLocaleTimeString(locale, { hour12: false });
      const fallback = data.cache_fallback_tags?.length
        ? t("dashboard.kpi_sync_fallback", { tags: data.cache_fallback_tags.join(",") })
        : data.last_sync_ok
          ? t("dashboard.kpi_sync_ok")
          : t("dashboard.kpi_sync_fail", { error: data.last_sync_error || "" });
      let nextSuffix = "";
      const intervalMin = Number(data.sync_interval_minutes || 0);
      if (intervalMin > 0 && !Number.isNaN(dt.getTime())) {
        const nextDt = new Date(dt.getTime() + intervalMin * 60000);
        nextSuffix = t("dashboard.kpi_sync_next", {
          time: nextDt.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit", hour12: false }),
        });
      }
      $("#kpi-sync-detail").textContent = `${fallback}${nextSuffix}`;
    } else {
      $("#kpi-sync").textContent = "--";
      $("#kpi-sync-detail").textContent = t("dashboard.kpi_sync_waiting");
    }

    // Cert expiry / failure alert banner
    const certAlert = $("#cert-expiry-alert");
    const certAlertText = $("#cert-expiry-alert-text");
    if (certAlert && certAlertText) {
      const warnKind = data.cert_warning || "";
      if (!warnKind) {
        certAlert.hidden = true;
      } else {
        certAlert.classList.remove("callout-warn", "callout-danger");
        if (warnKind === "expiring") {
          certAlert.classList.add("callout-warn");
          certAlertText.textContent = t("dashboard.cert_alert_expiring", { days: data.cert?.days_left ?? "?" });
        } else if (warnKind === "error") {
          certAlert.classList.add("callout-danger");
          certAlertText.textContent = t("dashboard.cert_alert_error");
        } else {
          certAlert.classList.add("callout-danger");
          certAlertText.textContent = t("dashboard.cert_alert_failed");
        }
        certAlert.hidden = false;
      }
    }

    // Live Relay Topology SVG
    const hub = $("#topo-hub");
    const hubState = $("#topo-hub-state");
    hub.classList.remove("is-warn", "is-danger");
    if (data.setup_mode) {
      hub.classList.add("is-warn");
      hubState.textContent = "SETUP";
    } else if (data.sing_box_pid && data.sub_server_pid) {
      hubState.textContent = "ONLINE";
    } else {
      hub.classList.add("is-danger");
      hubState.textContent = "DEGRADED";
    }
    const autoPortObj = (data.ports || []).find((p) => p.label === "in-auto");
    const pubPortObj = (data.ports || []).find((p) => p.label === "in-vless-public");
    $("#topo-lan-port").textContent = autoPortObj ? `:${autoPortObj.port}+` : ":20810+";
    $("#topo-pub-port").textContent = pubPortObj ? `:${pubPortObj.port}` : ":20820";
    $("#topo-regions").textContent = `${data.region_count || 0}`;
    $("#topo-sub-mode").textContent = data.sub_https ? "HTTPS" : "HTTP";

    // Upstreams table
    const upstreams = data.upstreams || [];
    const upstreamsCountText = state.lang === "en"
      ? `${upstreams.length} ${upstreams.length === 1 ? "region" : "regions"}`
      : t("dashboard.upstreams_count", { count: upstreams.length });
    $("#upstreams-count").textContent = upstreamsCountText;
    const tbody = $("#upstreams-tbody");
    if (!upstreams.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">${escapeHtml(t("dashboard.upstreams_empty"))}</td></tr>`;
    } else {
      tbody.innerHTML = upstreams
        .map((u) => {
          const pr = state.probeResults[u.tag];
          const selInfo = state.lastTelemetry?.regions?.[u.tag];
          let probeHtml = "";
          if (pr) {
            if (pr.ok) {
              const cls = pr.latency_ms !== null && pr.latency_ms >= 800 ? "probe-warn" : "probe-ok";
              probeHtml = `<span class="probe-badge ${cls}">${escapeHtml(pr.latency_ms)}ms${pr.egress_ip ? ` · ${escapeHtml(pr.egress_ip)}` : ""}</span>`;
            } else {
              probeHtml = `<span class="probe-badge probe-err" title="${escapeHtml(pr.error || "")}">${escapeHtml(t("dashboard.probe_fail"))}</span>`;
            }
          } else if (selInfo && selInfo.delay_ms !== null && selInfo.delay_ms !== undefined) {
            probeHtml = `<span class="probe-badge probe-ok">${escapeHtml(selInfo.delay_ms)}ms</span>`;
          }
          const switchHtml = selInfo && selInfo.selectable
            ? `<select class="input-sm mono candidate-select" data-select-group="${escapeHtml(selInfo.selector_group || u.tag)}" aria-label="${escapeHtml(u.tag)}">${(selInfo.all || []).map((c) => `<option value="${escapeHtml(c)}"${c === selInfo.now ? " selected" : ""}>${escapeHtml(c)}</option>`).join("")}</select>`
            : "";
          return `
        <tr class="clickable-row" data-goto-regions="1">
          <th class="mono cell-nowrap" data-label="${escapeHtml(t("dashboard.col_tag"))}">${escapeHtml(u.tag)}</th>
          <td data-label="${escapeHtml(t("dashboard.col_remark"))}">${escapeHtml(u.remark)}</td>
          <td class="mono cell-nowrap" data-label="${escapeHtml(t("dashboard.col_lan_port"))}">${u.lan_port ? `:${escapeHtml(u.lan_port)}` : "-"}</td>
          <td class="cell-nowrap" data-label="${escapeHtml(t("dashboard.col_proto"))}"><span class="badge">${escapeHtml(u.protocol)}</span></td>
          <td class="mono" data-label="${escapeHtml(t("dashboard.col_upstream"))}">${escapeHtml(u.server)}:${escapeHtml(u.server_port)} ${switchHtml}</td>
          <td class="cell-nowrap" data-label="${escapeHtml(t("dashboard.col_probe"))}">
            <span class="probe-cell">
              ${probeHtml}
              <button type="button" class="btn btn-ghost btn-sm" data-probe-tag="${escapeHtml(u.tag)}">${escapeHtml(t("dashboard.probe_btn"))}</button>
            </span>
          </td>
        </tr>`;
        })
        .join("");
    }

    // Ports grid
    const pg = $("#ports-grid");
    if (!(data.ports || []).length) {
      pg.innerHTML = `<span class="muted">${escapeHtml(t("dashboard.ports_empty"))}</span>`;
    } else {
      pg.innerHTML = data.ports
        .map(
          (p) => `
        <div class="port-chip">
          <div>
            <div class="mono port-chip-num">:${escapeHtml(p.port)}</div>
            <div class="muted port-chip-label">${escapeHtml(p.label)}</div>
          </div>
          <span class="badge ${p.open ? "badge-ok" : "badge-fail"}">${p.open ? "OPEN" : "DOWN"}</span>
        </div>`
        )
        .join("");
    }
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

  function renderTelemetry(data) {
    if (!data) return;
    const statusEl = $("#telemetry-status-text");
    if (statusEl) {
      statusEl.textContent = data.available
        ? `127.0.0.1:${data.clash_api_port}`
        : t("telemetry.unavailable");
    }
    $("#telemetry-up").textContent = data.available ? formatRate(data.up_bps) : "--";
    $("#telemetry-down").textContent = data.available ? formatRate(data.down_bps) : "--";
    $("#telemetry-conns").textContent = data.available ? String(data.active_conns || 0) : "--";

    const samples = Array.isArray(data.history) ? data.history : [];
    const upLine = $("#telemetry-line-up");
    const downLine = $("#telemetry-line-down");
    if (upLine && downLine) {
      if (samples.length < 2) {
        upLine.setAttribute("points", "");
        downLine.setAttribute("points", "");
      } else {
        const w = 360;
        const h = 64;
        const maxVal = Math.max(1024, ...samples.map((s) => Math.max(s.up_bps || 0, s.down_bps || 0)));
        const stepX = w / Math.max(1, samples.length - 1);
        const toPts = (key) =>
          samples
            .map((s, i) => {
              const x = (i * stepX).toFixed(1);
              const y = (h - (Math.max(0, s[key] || 0) / maxVal) * (h - 6) + 2).toFixed(1);
              return `${x},${y}`;
            })
            .join(" ");
        upLine.setAttribute("points", toPts("up_bps"));
        downLine.setAttribute("points", toPts("down_bps"));
      }
    }
    const nextRegionsJson = JSON.stringify(data.regions || {});
    if (state.lastStatus && nextRegionsJson !== state.lastTelemetryRegionsJson) {
      state.lastTelemetryRegionsJson = nextRegionsJson;
      renderStatus(state.lastStatus);
    } else {
      state.lastTelemetryRegionsJson = nextRegionsJson;
    }
    renderFailoverPanel(data.failover);
  }

  function renderFailoverPanel(failover) {
    const badge = $("#failover-status-badge");
    const listEl = $("#failover-groups-list");
    const eventsWrap = $("#failover-events-wrap");
    const eventsList = $("#failover-events-list");
    if (!badge || !listEl || !eventsWrap || !eventsList) return;
    const enabled = Boolean(failover?.enabled);
    badge.classList.remove("badge-ok", "badge-warn");
    badge.classList.add(enabled ? "badge-ok" : "badge-warn");
    badge.textContent = enabled ? t("telemetry.failover_on") : t("telemetry.failover_off");

    const foState = failover?.state || {};
    const groups = Object.values(foState.groups || {});
    if (!groups.length) {
      listEl.innerHTML = `<p class="muted" style="margin:0;">${escapeHtml(t("telemetry.failover_empty"))}</p>`;
    } else {
      listEl.innerHTML = groups
        .map((g) => {
          const fails = Number(g.consecutive_failures || 0);
          const delayText = g.last_delay_ms ? `${Number(g.last_delay_ms)}ms` : "--";
          const statusCls = fails > 0 ? "badge-warn" : "badge-ok";
          const statusText = fails > 0 ? t("telemetry.failover_fails", { count: fails }) : delayText;
          return `
            <div class="failover-group-card">
              <div class="failover-group-head">
                <strong class="mono">${escapeHtml(g.group || g.region || "--")}</strong>
                <span class="badge mono ${statusCls}">${escapeHtml(statusText)}</span>
              </div>
              <span class="muted mono">${escapeHtml(g.active_candidate || "--")}</span>
            </div>`;
        })
        .join("");
    }

    const events = Array.isArray(foState.recent_events) ? foState.recent_events : [];
    if (!events.length) {
      eventsWrap.hidden = true;
      eventsList.innerHTML = "";
    } else {
      eventsWrap.hidden = false;
      eventsList.innerHTML = events
        .slice(0, 6)
        .map(
          (ev) =>
            `<li class="mono">${escapeHtml(ev.ts || "")} · ${escapeHtml(ev.group || ev.region || "")}: ${escapeHtml(ev.from_candidate || "")} → ${escapeHtml(ev.to_candidate || "")} (${escapeHtml(String(ev.delay_ms ?? "--"))}ms)</li>`
        )
        .join("");
    }
  }

  function loadTelemetry() {
    return runDeduped("telemetry", async () => {
      try {
        const data = await api("/api/telemetry");
        state.lastTelemetry = data;
        state.loaded.telemetry = true;
        renderTelemetry(data);
      } catch {}
    });
  }

  function loadStatus() {
    return runDeduped("status", async () => {
      try {
        const data = await api("/api/status");
        state.loaded.status = true;
        renderStatus(data);
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  }

  function renderDoctorResults(data) {
    state.lastDoctor = data;
    const box = $("#doctor-results");
    box.innerHTML = data.checks
      .map((c) => {
        const cls = c.status === "ok" ? "badge-ok" : c.status === "warn" ? "badge-warn" : "badge-fail";
        return `
        <div class="doctor-item">
          <div>
            <strong>[${escapeHtml(c.step)}] ${escapeHtml(c.name)}</strong>
            <span>${escapeHtml(c.detail)}</span>
          </div>
          <span class="badge ${cls}">${escapeHtml(c.status.toUpperCase())}</span>
        </div>`;
      })
      .join("");
  }

  async function runDoctor() {
    switchTab("dashboard");
    const box = $("#doctor-results");
    const topBtn = $("#btn-doctor-now");
    const runBtn = $("#btn-run-doctor");
    setBtnLoading(topBtn, true, t("btn.checking"));
    setBtnLoading(runBtn, true, t("btn.checking"));
    box.innerHTML = `<p class="muted">${escapeHtml(t("dashboard.doctor_running"))}</p>`;
    try {
      const data = await api("/api/doctor", { method: "POST", body: {} });
      renderDoctorResults(data);
      showToast(
        data.passed ? t("dashboard.doctor_pass_toast") : t("dashboard.doctor_fail_toast"),
        data.passed ? "ok" : "error"
      );
    } catch (err) {
      box.innerHTML = `<div class="callout callout-danger">${escapeHtml(err.message)}</div>`;
      showToast(err.message, "error");
    } finally {
      setBtnLoading(topBtn, false);
      setBtnLoading(runBtn, false);
    }
  }

  /* ================= Settings & Regions ================= */
  function loadSettings() {
    return runDeduped("settings", async () => {
      try {
        const data = await api("/api/settings");
        state.settings = structuredClone(data.settings);
        state.builtinRuleSets = Array.isArray(data.builtin_rule_sets) ? data.builtin_rule_sets : [];
        state.loaded.settings = true;
        state.originalPorts = {
          public_vless_port: state.settings.public_vless_port,
          sub_port: state.settings.sub_port,
          lan_auto_port: state.settings.lan_auto_port,
        };
        state.regionsDirty = false;
        setGlobalDirty(false);
        $("#regions-sticky-bar").hidden = true;
        $("#regions-save-error").hidden = true;
        $("#global-save-error").hidden = true;
        renderRegions();
        populateGlobalForm();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  }

  function markRegionsDirty() {
    state.regionsDirty = true;
    $("#regions-sticky-bar").hidden = false;
  }

  function nextFreeLanPort() {
    const used = new Set([
      Number(state.settings?.lan_auto_port || 20810),
      Number(state.settings?.public_vless_port || 20820),
      Number(state.settings?.sub_port || 20880),
      ...(state.settings?.regions || []).map((r) => Number(r.lan_port)),
    ]);
    let candidate = Number(state.settings?.lan_auto_port || 20810) + 1;
    while (used.has(candidate) && candidate < 65535) candidate++;
    return candidate;
  }

  function renderRegions() {
    const list = $("#regions-list");
    const regions = state.settings?.regions || [];
    const openAdvanced = new Set(
      $$(".region-card", list)
        .filter((card) => card.querySelector("details.advanced-box")?.open)
        .map((card) => Number(card.dataset.idx))
    );
    if (!regions.length) {
      list.innerHTML = `<div class="panel"><p class="muted">${escapeHtml(t("regions.empty"))}</p></div>`;
      return;
    }

    list.innerHTML = regions
      .map((r, idx) => {
        const protos = Array.isArray(r.protocols) && r.protocols.length ? r.protocols : [...ALL_PROTOCOLS];
        const orderedProtos = [
          ...protos.filter((p) => ALL_PROTOCOLS.includes(p)),
          ...ALL_PROTOCOLS.filter((p) => !protos.includes(p)),
        ];
        const protoChips = orderedProtos.map((p) => {
          const activeIdx = protos.indexOf(p);
          const enabled = activeIdx !== -1;
          return `
            <span class="proto-chip">
              <label style="display:inline-flex;align-items:center;gap:0.25rem;font-weight:500;cursor:pointer;">
                <input type="checkbox" data-action="toggle-proto" data-idx="${idx}" data-proto="${p}" ${enabled ? "checked" : ""}>
                <span>${enabled ? `${activeIdx + 1}.` : ""}${p}</span>
              </label>
              ${enabled && activeIdx > 0 ? `<button type="button" data-action="move-proto" data-idx="${idx}" data-proto="${p}" data-dir="-1" title="${escapeHtml(t("regions.proto_up"))}">↑</button>` : ""}
              ${enabled && activeIdx < protos.length - 1 ? `<button type="button" data-action="move-proto" data-idx="${idx}" data-proto="${p}" data-dir="1" title="${escapeHtml(t("regions.proto_down"))}">↓</button>` : ""}
            </span>`;
        }).join("");

        const isEnabled = r.enabled !== false;
        const protosSummary = protos.slice(0, 3).join(" > ") + (protos.length > 3 ? " …" : "");
        return `
        <article class="region-card${isEnabled ? "" : " is-paused"}" data-idx="${idx}">
          <div class="region-card-head">
            <div style="display:flex;align-items:center;gap:0.5rem;flex-wrap:wrap;">
              <span class="region-card-index mono">#${idx + 1}</span>
              <strong class="region-card-title">${escapeHtml(r.remark || r.tag || t("regions.new_name"))}</strong>
              <span class="muted mono region-card-port">:${escapeHtml(r.lan_port)}</span>
              ${isEnabled ? "" : `<span class="badge badge-warn">${escapeHtml(t("regions.paused_badge"))}</span>`}
            </div>
            <div class="head-actions">
              <button type="button" class="btn btn-ghost btn-sm" data-action="toggle-enabled" data-idx="${idx}">${escapeHtml(t(isEnabled ? "regions.pause" : "regions.resume"))}</button>
              <button type="button" class="btn btn-secondary btn-sm" data-action="preview" data-idx="${idx}">${escapeHtml(t("regions.preview"))}</button>
              <button type="button" class="btn btn-danger-outline btn-sm" data-action="delete" data-idx="${idx}">${escapeHtml(t("regions.delete"))}</button>
            </div>
          </div>

          <div class="field" style="margin-bottom:0.85rem;">
            <label>${escapeHtml(t("regions.field_sub_url"))}</label>
            <div class="input-group">
              <input type="password" class="mono" data-field="sub_url" data-idx="${idx}" value="${escapeHtml(r.sub_url || "")}" placeholder="${escapeHtml(t("regions.field_sub_url_placeholder"))}">
              <button type="button" class="btn btn-ghost btn-sm" data-action="toggle-secret" data-idx="${idx}">${escapeHtml(t("regions.show"))}</button>
            </div>
          </div>

          <div class="region-card-grid">
            <div class="field">
              <label>${escapeHtml(t("regions.field_tag"))}</label>
              <input type="text" class="mono" data-field="tag" data-idx="${idx}" value="${escapeHtml(r.tag)}" placeholder="seattle">
            </div>
            <div class="field">
              <label>${escapeHtml(t("regions.field_remark"))}</label>
              <input type="text" data-field="remark" data-idx="${idx}" value="${escapeHtml(r.remark)}" placeholder="${escapeHtml(t("regions.field_remark_placeholder"))}">
            </div>
            <div class="field">
              <label>${escapeHtml(t("regions.field_lan_port"))}</label>
              <input type="number" min="1" max="65535" class="mono" data-field="lan_port" data-idx="${idx}" value="${escapeHtml(r.lan_port)}">
            </div>
          </div>

          <details class="advanced-box"${openAdvanced.has(idx) ? " open" : ""}>
            <summary>${escapeHtml(t("regions.advanced_summary", { protos: protosSummary }))}</summary>
            <div class="field" style="margin-top:0.65rem;">
              <label>${escapeHtml(t("regions.proto_priority"))}</label>
              <div class="proto-list">${protoChips}</div>
            </div>
            <div class="form-grid" style="margin-top:0.65rem;">
              <div class="field">
                <label>${escapeHtml(t("regions.field_node_regex"))}</label>
                <input type="text" class="mono" data-field="node_regex" data-idx="${idx}" value="${escapeHtml(r.node_regex || "")}" placeholder="${escapeHtml(t("regions.field_node_regex_placeholder"))}">
              </div>
              <div class="field">
                <label>${escapeHtml(t("regions.field_exclude_regex"))}</label>
                <input type="text" class="mono" data-field="exclude_regex" data-idx="${idx}" value="${escapeHtml(r.exclude_regex ?? DEFAULT_EXCLUDE_REGEX)}">
              </div>
              <div class="field">
                <label>${escapeHtml(t("regions.field_top_n"))}</label>
                <input type="number" min="1" max="5" class="mono" data-field="top_n" data-idx="${idx}" value="${escapeHtml(r.top_n ?? 1)}">
                <span class="hint">${escapeHtml(t("regions.field_top_n_hint"))}</span>
              </div>
              <div class="field">
                <label>${escapeHtml(t("regions.field_detour_exit"))}</label>
                <select data-field="detour_exit" data-idx="${idx}">
                  <option value="">${escapeHtml(t("regions.detour_none"))}</option>
                  ${(state.settings?.exit_nodes || []).map((ex) => `<option value="${escapeHtml(ex.id)}"${r.detour_exit === ex.id ? " selected" : ""}>${escapeHtml(ex.remark || ex.id)} (${escapeHtml(ex.id)})</option>`).join("")}
                </select>
              </div>
            </div>
          </details>
        </article>`;
      })
      .join("");
  }

  function populateGlobalForm() {
    const s = state.settings;
    if (!s) return;
    let domainVal = s.domain || "";
    const setupHostPanel = $("#regions-setup-host-panel");
    setupHostPanel.hidden = !state.setupMode;
    if (state.setupMode && domainVal === "relay.example.com") {
      const host = String(location.hostname || "").trim();
      domainVal = !isPlaceholderOrLoopback(host) ? host : "";
    }
    $("#g-domain").value = domainVal;
    $("#setup-domain").value = domainVal;
    $("#g-sni").value = s.sni || "";
    $("#g-vless-port").value = s.public_vless_port;
    $("#g-sub-port").value = s.sub_port;
    $("#g-auto-port").value = s.lan_auto_port;
    $("#g-auto-remark").value = s.lan_auto_remark || "";
    $("#g-acme-email").value = s.acme_email || "";
    $("#g-lan-listen").value = s.lan_listen || "0.0.0.0";
    $("#g-sync-interval").value = s.sync_interval_minutes ?? 60;
    $("#g-fetch-timeout").value = s.fetch_timeout_seconds ?? 15;
    $("#g-fetch-ua").value = s.fetch_user_agent || "v2rayN/7.0";
    $("#g-fetch-proxy").value = s.fetch_proxy || "";
    $("#g-default-sub-url").value = s.default_sub_url || "";
    $("#g-sub-rule-template").value = s.sub_rule_template === "cn_direct" ? "cn_direct" : "minimal";
    $("#g-clash-api-port").value = s.clash_api_port ?? 20891;
    $("#g-hy2-enabled").checked = Boolean(s.public_hy2_enabled);
    $("#g-hy2-port").value = s.public_hy2_port ?? 20821;
    $("#g-hy2-up").value = s.public_hy2_up_mbps ?? 100;
    $("#g-hy2-down").value = s.public_hy2_down_mbps ?? 100;
    $("#g-hy2-masquerade").value = s.public_hy2_masquerade || "";
    $("#g-ws-enabled").checked = Boolean(s.public_ws_enabled);
    $("#g-ws-mode").value = s.public_ws_mode === "reverse_proxy" ? "reverse_proxy" : "tls";
    $("#g-ws-port").value = s.public_ws_port ?? 20822;
    $("#g-ws-path").value = s.public_ws_path || "/ws";
    $("#g-ws-host").value = s.public_ws_host || "";
    $("#g-ws-public-port").value = s.public_ws_public_port ?? 443;
    const wsPubPortField = $("#g-ws-pub-port-field");
    if (wsPubPortField) wsPubPortField.hidden = $("#g-ws-mode").value !== "reverse_proxy";
    $("#g-failover-enabled").checked = Boolean(s.failover_enabled);
    $("#g-failover-interval").value = s.failover_interval_seconds ?? 60;
    $("#g-failover-threshold").value = s.failover_threshold ?? 3;
    $("#g-failover-timeout").value = s.failover_timeout_ms ?? 5000;
    $("#g-metrics-enabled").checked = Boolean(s.metrics_enabled);
    $("#g-portal-enabled").checked = Boolean(s.portal_enabled);
    $("#g-default-exclude").value = s.default_exclude_regex ?? DEFAULT_EXCLUDE_REGEX;
    renderExitNodes();
    renderRouteRules();
    renderRuleSets();
    loadTotpStatus();
    loadMetricsConfig();
    loadBackupSyncConfig();
    $("#global-port-warn").hidden = true;
  }

  function checkPortChangedWarning() {
    if (!state.originalPorts) return;
    const changed =
      Number($("#g-vless-port").value) !== Number(state.originalPorts.public_vless_port) ||
      Number($("#g-sub-port").value) !== Number(state.originalPorts.sub_port) ||
      Number($("#g-auto-port").value) !== Number(state.originalPorts.lan_auto_port);
    $("#global-port-warn").hidden = !changed;
  }

  function readGlobalIntoSettings() {
    const s = structuredClone(state.settings);
    s.domain = $("#g-domain").value.trim();
    s.sni = $("#g-sni").value.trim();
    s.public_vless_port = Number($("#g-vless-port").value);
    s.sub_port = Number($("#g-sub-port").value);
    s.lan_auto_port = Number($("#g-auto-port").value);
    s.lan_auto_remark = $("#g-auto-remark").value.trim();
    s.acme_email = $("#g-acme-email").value.trim();
    s.lan_listen = $("#g-lan-listen").value.trim() || "0.0.0.0";
    s.sync_interval_minutes = Number($("#g-sync-interval").value);
    s.fetch_timeout_seconds = Number($("#g-fetch-timeout").value);
    s.fetch_user_agent = $("#g-fetch-ua").value.trim() || "v2rayN/7.0";
    s.fetch_proxy = $("#g-fetch-proxy").value.trim();
    s.default_sub_url = $("#g-default-sub-url").value.trim();
    s.sub_rule_template = $("#g-sub-rule-template").value === "cn_direct" ? "cn_direct" : "minimal";
    s.clash_api_port = Number($("#g-clash-api-port").value);
    s.public_hy2_enabled = $("#g-hy2-enabled").checked;
    s.public_hy2_port = Number($("#g-hy2-port").value) || 20821;
    s.public_hy2_up_mbps = Number($("#g-hy2-up").value) || 100;
    s.public_hy2_down_mbps = Number($("#g-hy2-down").value) || 100;
    s.public_hy2_masquerade = $("#g-hy2-masquerade").value.trim();
    s.public_ws_enabled = $("#g-ws-enabled").checked;
    s.public_ws_mode = $("#g-ws-mode").value === "reverse_proxy" ? "reverse_proxy" : "tls";
    s.public_ws_port = Number($("#g-ws-port").value) || 20822;
    s.public_ws_path = $("#g-ws-path").value.trim() || "/ws";
    s.public_ws_host = $("#g-ws-host").value.trim();
    s.public_ws_public_port = Number($("#g-ws-public-port").value) || 443;
    s.failover_enabled = $("#g-failover-enabled").checked;
    s.failover_interval_seconds = Number($("#g-failover-interval").value) || 60;
    s.failover_threshold = Number($("#g-failover-threshold").value) || 3;
    s.failover_timeout_ms = Number($("#g-failover-timeout").value) || 5000;
    s.metrics_enabled = $("#g-metrics-enabled").checked;
    s.portal_enabled = $("#g-portal-enabled").checked;
    s.default_exclude_regex = $("#g-default-exclude").value;
    s.exit_nodes = Array.isArray(state.settings?.exit_nodes) ? state.settings.exit_nodes : [];
    s.rule_sets = Array.isArray(state.settings?.rule_sets) ? state.settings.rule_sets : [];
    s.route_rules = Array.isArray(state.settings?.route_rules) ? state.settings.route_rules : [];
    return s;
  }

  async function saveSettings(candidateSettings, errorBoxEl = $("#regions-save-error"), submitBtn = null) {
    errorBoxEl.hidden = true;
    const regionSaveBtn = $("#btn-save-regions");
    const stickySaveBtn = $("#regions-sticky-save");
    const globalSaveBtn = $("#global-form button[type='submit']");
    const globalStickySaveBtn = $("#global-sticky-save");
    const busyText = t("btn.saving");
    setBtnLoading(regionSaveBtn, true, busyText);
    setBtnLoading(stickySaveBtn, true, busyText);
    setBtnLoading(globalSaveBtn, true, busyText);
    setBtnLoading(globalStickySaveBtn, true, busyText);
    if (submitBtn && submitBtn !== regionSaveBtn && submitBtn !== stickySaveBtn && submitBtn !== globalSaveBtn && submitBtn !== globalStickySaveBtn) {
      setBtnLoading(submitBtn, true, busyText);
    }
    try {
      const res = await api("/api/settings", {
        method: "PUT",
        body: { settings: candidateSettings },
      });
      state.settings = candidateSettings;
      state.regionsDirty = false;
      setGlobalDirty(false);
      $("#regions-sticky-bar").hidden = true;
      state.originalPorts = {
        public_vless_port: candidateSettings.public_vless_port,
        sub_port: candidateSettings.sub_port,
        lan_auto_port: candidateSettings.lan_auto_port,
      };
      $("#global-port-warn").hidden = true;
      const msg = res.exited_setup_mode
        ? t("save.ok_init")
        : res.changed
          ? t("save.ok_reloaded")
          : t("save.ok_unchanged");
      showToast(msg, "ok");
      if (res.exited_setup_mode) {
        state.setupMode = false;
        setTimeout(() => {
          loadStatus();
          if (state.loaded.export) loadExport();
          if (state.loaded.tls) loadTls();
        }, 1200);
      } else {
        const refreshes = [loadStatus()];
        if (state.loaded.export) refreshes.push(loadExport());
        if (state.loaded.tls) refreshes.push(loadTls());
        await Promise.all(refreshes);
      }
      await loadSettings();
    } catch (err) {
      errorBoxEl.textContent = err.message;
      errorBoxEl.hidden = false;
      showToast(t("save.failed"), "error");
    } finally {
      setBtnLoading(regionSaveBtn, false);
      setBtnLoading(stickySaveBtn, false);
      setBtnLoading(globalSaveBtn, false);
      setBtnLoading(globalStickySaveBtn, false);
      if (submitBtn && submitBtn !== regionSaveBtn && submitBtn !== stickySaveBtn && submitBtn !== globalSaveBtn && submitBtn !== globalStickySaveBtn) {
        setBtnLoading(submitBtn, false);
      }
    }
  }

  async function previewRegion(idx) {
    const r = state.settings.regions[idx];
    const url = (r.sub_url || $("#g-default-sub-url").value || "").trim();
    const dialog = $("#preview-dialog");
    const body = $("#preview-dialog-body");
    $("#preview-dialog-title").textContent = t("preview.title", { name: r.remark || r.tag });
    body.innerHTML = `<p class="muted">${escapeHtml(t("preview.loading"))}</p>`;
    dialog.showModal();

    try {
      const data = await api("/api/subscriptions/preview", {
        method: "POST",
        body: {
          sub_url: url,
          protocols: r.protocols,
          node_regex: r.node_regex || "",
          exclude_regex: r.exclude_regex ?? DEFAULT_EXCLUDE_REGEX,
          fetch_timeout_seconds: Number($("#g-fetch-timeout").value) || 15,
          fetch_user_agent: $("#g-fetch-ua").value.trim() || "v2rayN/7.0",
          fetch_proxy: $("#g-fetch-proxy").value.trim(),
        },
      });

      const summary = `
        <div class="callout ${data.ok ? "callout-info" : "callout-danger"}">
          <div><strong>${escapeHtml(t("preview.format"))}</strong><span class="badge mono">${escapeHtml(data.format)}</span> · ${escapeHtml(t("preview.total"))} <strong>${data.total_nodes}</strong> · ${escapeHtml(t("preview.filtered"))} <strong>${data.filtered_count}</strong></div>
          ${
            data.selected_node
              ? `<div><strong>${escapeHtml(t("preview.selected"))}</strong><span class="badge badge-ok">${escapeHtml(data.selected_node.protocol)}</span> ${escapeHtml(data.selected_node.remark)} (<code class="mono">${escapeHtml(data.selected_node.server)}:${escapeHtml(data.selected_node.server_port)}</code>)</div>`
              : `<div><strong>${escapeHtml(t("preview.unmatched"))}</strong>${escapeHtml(data.selection_error)}</div>`
          }
        </div>`;

      const rows = (data.candidates || [])
        .map((c) => {
          const rowCls = c.selected ? "selected-row" : c.excluded ? "excluded-row" : "";
          const badge = c.selected
            ? `<span class="badge badge-ok">${escapeHtml(t("preview.badge_selected"))}</span>`
            : c.excluded
              ? `<span class="badge badge-warn">${escapeHtml(t("preview.badge_excluded"))}</span>`
              : c.matched
                ? `<span class="badge">${escapeHtml(t("preview.badge_candidate"))}</span>`
                : `<span class="badge">${escapeHtml(t("preview.badge_unmatched"))}</span>`;
          return `
            <tr class="${rowCls}">
              <td data-label="${escapeHtml(t("preview.col_status"))}">${badge}</td>
              <td data-label="${escapeHtml(t("preview.col_proto"))}"><span class="badge">${escapeHtml(c.protocol)}</span></td>
              <td data-label="${escapeHtml(t("preview.col_remark"))}">${escapeHtml(c.remark)}</td>
              <td class="mono" data-label="${escapeHtml(t("preview.col_addr"))}">${escapeHtml(c.server)}:${escapeHtml(c.server_port)}</td>
              <td class="preview-row-actions" data-label="${escapeHtml(t("preview.col_action"))}">
                <button type="button" class="btn btn-secondary btn-sm" data-pick-remark="${escapeHtml(c.remark)}" data-pick-idx="${idx}">${escapeHtml(t("preview.pick_btn"))}</button>
              </td>
            </tr>`;
        })
        .join("");

      body.innerHTML = `${summary}
        <div tabindex="0" role="region" aria-label="${escapeHtml(t("preview.table_aria"))}" class="table-wrapper">
          <table class="data-table">
            <thead>
              <tr><th>${escapeHtml(t("preview.col_status"))}</th><th>${escapeHtml(t("preview.col_proto"))}</th><th>${escapeHtml(t("preview.col_remark"))}</th><th>${escapeHtml(t("preview.col_addr"))}</th><th>${escapeHtml(t("preview.col_action"))}</th></tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
    } catch (err) {
      body.innerHTML = `<div class="callout callout-danger"><strong>${escapeHtml(t("preview.failed"))}</strong><span>${escapeHtml(err.message)}</span></div>`;
    }
  }

  /* ================= LAN Auth ================= */
  function loadAuthUsers() {
    return runDeduped("auth", async () => {
      try {
        const data = await api("/api/auth");
        state.authUsers = Array.isArray(data.users) ? data.users : [];
        state.loaded.auth = true;
        renderAuthUsers();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  }

  function renderAuthUsers() {
    const container = $("#auth-users-list");
    if (!state.authUsers.length) {
      container.innerHTML = `<p class="muted">${escapeHtml(t("global.auth_empty"))}</p>`;
      return;
    }
    container.innerHTML = state.authUsers
      .map(
        (u, idx) => `
      <div class="auth-row">
        <input type="text" class="mono" data-auth-field="username" data-idx="${idx}" value="${escapeHtml(u.username)}" placeholder="${escapeHtml(t("global.auth_user_placeholder"))}">
        <input type="password" class="mono" data-auth-field="password" data-idx="${idx}" value="${escapeHtml(u.password)}" placeholder="${escapeHtml(t("global.auth_pass_placeholder"))}">
        <div class="head-actions">
          <button type="button" class="btn btn-ghost btn-sm" data-auth-action="toggle" data-idx="${idx}">${escapeHtml(t("global.auth_toggle"))}</button>
          <button type="button" class="btn btn-secondary btn-sm" data-auth-action="gen" data-idx="${idx}">${escapeHtml(t("global.auth_gen"))}</button>
        </div>
        <button type="button" class="btn btn-danger-outline btn-sm" data-auth-action="del" data-idx="${idx}">${escapeHtml(t("regions.delete"))}</button>
      </div>`
      )
      .join("");
  }

  /* ================= Client Export ================= */
  function activeSubUrlAndQr(data = state.exportData) {
    if (!data) return { url: "", qr: null };
    const fmt = state.exportFormat || "v2rayn";
    const urls = data.public_sub_urls || {};
    const qrs = data.public_sub_qr_svgs || {};
    const url = urls[fmt] || data.public_sub_url || "";
    const qr = qrs[fmt] !== undefined ? qrs[fmt] : data.public_sub_qr_svg || null;
    return { url, qr };
  }

  function renderExportSubFormat() {
    $$("[data-export-format]").forEach((btn) => {
      const active = btn.dataset.exportFormat === state.exportFormat;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
    const { url } = activeSubUrlAndQr();
    $("#export-sub-url").textContent = url || "--";
    renderCustomSubscriptions();
  }

  function renderCustomSubscriptions() {
    const container = $("#custom-subs-list");
    if (!container) return;
    const fmt = state.exportFormat || "v2rayn";
    const items = (state.exportData?.subscriptions || []).filter((s) => !s.is_default);
    if (!items.length) {
      container.innerHTML = `<div class="panel custom-subs-empty"><p class="muted" style="margin:0;">${escapeHtml(t("subs.empty"))}</p></div>`;
      return;
    }
    container.innerHTML = items
      .map((sub) => {
        const url = (sub.urls || {})[fmt] || (sub.urls || {}).v2rayn || "";
        const activeSet = new Set(sub.active_regions || []);
        const tagsHtml = [
          ...(sub.include_auto ? [`<span class="badge mono">auto</span>`] : []),
          ...(sub.regions || []).map((tag) =>
            activeSet.has(tag)
              ? `<span class="badge mono">${escapeHtml(tag)}</span>`
              : `<span class="badge badge-warn mono">${escapeHtml(t("subs.badge_inactive_region", { tag }))}</span>`
          ),
        ].join("");
        const usage = sub.usage || { total_bytes: 0 };
        const usedHuman = formatBytesHuman(usage.total_bytes || 0);
        const limitGb = Number(sub.traffic_limit_gb || 0);
        const usageHtml = limitGb > 0
          ? escapeHtml(t("subs.usage_quota", { used: usedHuman, limit: limitGb }))
          : escapeHtml(t("subs.usage_label", { used: usedHuman }));
        const expHtml = sub.expires_at
          ? ` · ${escapeHtml(t("subs.expires_label", { ts: String(sub.expires_at).replace("T", " ").replace("Z", " UTC") }))}`
          : "";
        const reasonBadge = sub.disabled_reason === "expired"
          ? `<span class="badge badge-danger">${escapeHtml(t("subs.reason_expired"))}</span>`
          : sub.disabled_reason === "quota_exceeded"
            ? `<span class="badge badge-danger">${escapeHtml(t("subs.reason_quota"))}</span>`
            : "";
        return `
        <article class="custom-sub-card${sub.enabled ? "" : " is-paused"}" data-sub-id="${escapeHtml(sub.id)}">
          <header class="sub-card-head">
            <div class="sub-card-title-row">
              <strong>${escapeHtml(sub.name)}</strong>
              <span class="badge ${sub.enabled ? "badge-ok" : "badge-warn"}">${escapeHtml(t(sub.enabled ? "subs.badge_active" : "subs.badge_paused"))}</span>
              ${reasonBadge}
            </div>
            <div class="head-actions">
              <button type="button" class="btn btn-primary btn-sm" data-sub-action="copy" data-sub-id="${escapeHtml(sub.id)}">${escapeHtml(t("export.copy_link"))}</button>
              ${sub.portal_url ? `<button type="button" class="btn btn-ghost btn-sm" data-sub-action="copy-portal" data-portal-url="${escapeHtml(sub.portal_url)}">${escapeHtml(t("subs.portal_copy"))}</button>` : ""}
              <button type="button" class="btn btn-secondary btn-sm" data-sub-action="qr" data-sub-id="${escapeHtml(sub.id)}">${escapeHtml(t("export.qr"))}</button>
            </div>
          </header>
          <div class="sub-card-content">
            <div class="custom-sub-tags">${tagsHtml}</div>
            <div class="muted mono" style="font-size:var(--text-sm);">${usageHtml}${expHtml}</div>
            <div class="code-box mono sub-card-url">${escapeHtml(url)}</div>
          </div>
          <footer class="custom-sub-footer">
            <button type="button" class="btn btn-secondary btn-sm" data-sub-action="edit" data-sub-id="${escapeHtml(sub.id)}">${escapeHtml(t("subs.edit"))}</button>
            <button type="button" class="btn btn-ghost btn-sm" data-sub-action="toggle" data-sub-id="${escapeHtml(sub.id)}">${escapeHtml(t(sub.enabled ? "subs.pause" : "subs.resume"))}</button>
            <button type="button" class="btn btn-danger-outline btn-sm custom-sub-footer-danger" data-sub-action="delete" data-sub-id="${escapeHtml(sub.id)}">${escapeHtml(t("subs.delete"))}</button>
          </footer>
          <details class="danger-disclosure-inline custom-sub-rotate">
            <summary>${escapeHtml(t("subs.rotate_toggle"))}</summary>
            <div class="danger-disclosure-body">
              <div class="rotate-actions" style="margin-top:0;">
                <button type="button" class="btn btn-danger-outline btn-sm" data-sub-action="rotate-token" data-sub-id="${escapeHtml(sub.id)}">${escapeHtml(t("subs.rotate_token"))}</button>
                <button type="button" class="btn btn-danger-outline btn-sm" data-sub-action="rotate-uuids" data-sub-id="${escapeHtml(sub.id)}">${escapeHtml(t("subs.rotate_uuids"))}</button>
              </div>
            </div>
          </details>
        </article>`;
      })
      .join("");
  }

  function openSubDialog(existingSub = null) {
    const dialog = $("#sub-dialog");
    const errBox = $("#sub-form-error");
    errBox.hidden = true;
    errBox.textContent = "";
    $("#sub-edit-id").value = existingSub ? existingSub.id : "";
    $("#sub-dialog-title").textContent = t(existingSub ? "subs.dialog_edit_title" : "subs.dialog_new_title");
    $("#sub-name").value = existingSub ? existingSub.name : "";
    $("#sub-include-auto").checked = existingSub ? Boolean(existingSub.include_auto) : false;
    $("#sub-enabled").checked = existingSub ? Boolean(existingSub.enabled) : true;
    const rawExp = existingSub && existingSub.expires_at ? String(existingSub.expires_at) : "";
    $("#sub-expires-at").value = rawExp ? rawExp.slice(0, 16) : "";
    $("#sub-traffic-limit").value = existingSub ? Number(existingSub.traffic_limit_gb || 0) : 0;

    const selected = new Set(existingSub ? existingSub.regions || [] : []);
    const avail = state.exportData?.available_regions || [];
    $("#sub-regions-checklist").innerHTML = avail
      .map(
        (r) => `
      <div class="sub-check-item">
        <label>
          <input type="checkbox" value="${escapeHtml(r.tag)}" ${selected.has(r.tag) ? "checked" : ""}>
          <span>${escapeHtml(r.remark)}</span>
          <span class="badge mono">${escapeHtml(r.tag)}</span>
        </label>
        ${r.enabled ? "" : `<span class="badge badge-warn">${escapeHtml(t("subs.region_paused_hint"))}</span>`}
      </div>`
      )
      .join("");
    dialog.showModal();
  }

  function renderExport(data) {
    state.exportData = data;
    const ready = !!data.ready;
    $("#export-not-ready").hidden = ready;
    $("#export-content").hidden = !ready;
    if (!ready) return;

    renderExportSubFormat();
    const pi = data.public_info || {};
    const warnBox = $("#export-domain-warn");
    if (isPlaceholderOrLoopback(pi.domain)) {
      $("#export-domain-warn-body").textContent = t("export.domain_warn_body", {
        domain: pi.domain || "--",
      });
      warnBox.hidden = false;
    } else {
      warnBox.hidden = true;
    }
    $("#export-public-meta").innerHTML = `
      <span>${escapeHtml(t("export.meta_domain"))}: <code class="mono">${escapeHtml(pi.domain)}:${escapeHtml(pi.vless_port)}</code></span>
      <span>SNI: <code class="mono">${escapeHtml(pi.sni)}</code></span>
      <span>ShortID: <code class="mono">${escapeHtml(pi.short_id)}</code></span>
      <span>PublicKey: <code class="mono">${escapeHtml(String(pi.public_key || "").slice(0, 14))}…</code></span>
    `;

    if (!$("#export-lan-host").value) {
      $("#export-lan-host").value = location.hostname || "127.0.0.1";
    }
    renderLanExportRows();

    const shareLinks = data.share_links || [];
    const linksCount = $("#export-links-count");
    if (linksCount) linksCount.textContent = String(shareLinks.length);
    $("#export-links-list").innerHTML = shareLinks
      .map(
        (item, idx) => `
      <div class="share-link-row">
        <div class="share-link-head">
          <div>
            <strong>${escapeHtml(item.remark)}</strong>
            <span class="badge mono">${escapeHtml(item.tag)}</span>
          </div>
          <div class="head-actions">
            <button type="button" class="btn btn-secondary btn-sm" data-copy-link="${idx}">${escapeHtml(t("export.copy"))}</button>
            <button type="button" class="btn btn-primary btn-sm" data-qr-link="${idx}">${escapeHtml(t("export.qr"))}</button>
          </div>
        </div>
        <div class="share-link-uri mono" title="${escapeHtml(item.uri)}">${escapeHtml(item.uri)}</div>
      </div>`
      )
      .join("");

    $("#rotate-uuid-buttons").innerHTML = (pi.users || [])
      .map(
        (u) => `<button type="button" class="btn btn-ghost btn-sm" data-rotate-user="${escapeHtml(u)}">${escapeHtml(t("export.rotate_uuid_btn", { user: u }))}</button>`
      )
      .join("");
  }

  function loadExport() {
    return runDeduped("export", async () => {
      try {
        const data = await api("/api/export");
        state.loaded.export = true;
        renderExport(data);
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  }

  function renderLanExportRows() {
    const tbody = $("#export-lan-tbody");
    const rawHost = ($("#export-lan-host").value || location.hostname || "127.0.0.1").trim();
    const host = rawHost.includes(":") && !rawHost.startsWith("[") ? `[${rawHost}]` : rawHost;
    const list = state.exportData?.lan_proxies || [];
    tbody.innerHTML = list
      .map((p) => {
        const authPrefix = p.username ? `${encodeURIComponent(p.username)}:${encodeURIComponent(p.password)}@` : "";
        const socksUrl = `socks5h://${authPrefix}${host}:${p.port}`;
        return `
          <tr>
            <td class="lan-remark-td" data-label="${escapeHtml(t("export.col_remark"))}"><span class="lan-remark-cell"><strong>${escapeHtml(p.remark)}</strong> <span class="badge mono">${escapeHtml(p.tag)}</span></span></td>
            <td class="mono" data-label="${escapeHtml(t("export.col_port"))}">:${escapeHtml(p.port)}</td>
            <td class="mono" data-label="${escapeHtml(t("export.col_socks"))}" style="word-break:break-all;font-size:var(--text-sm)">${escapeHtml(socksUrl)}</td>
            <td data-label="${escapeHtml(t("export.col_action"))}"><button type="button" class="btn btn-secondary btn-sm" data-copy-text="${escapeHtml(socksUrl)}">${escapeHtml(t("export.copy"))}</button></td>
          </tr>`;
      })
      .join("");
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

  /* ================= TLS & Logs ================= */
  function renderTls(data) {
    state.lastTls = data;
    const cert = data.cert || {};
    const dl = $("#tls-cert-details");
    if (cert.installed) {
      const subHttpsOn = Boolean(data.sub_https_active);
      dl.innerHTML = `
        <dt>${escapeHtml(t("tls.detail_status"))}</dt><dd><span class="badge badge-ok">${escapeHtml(t("tls.detail_cert_installed"))}</span> ${cert.days_left !== null ? escapeHtml(t("tls.detail_days_left", { days: cert.days_left })) : ""}</dd>
        <dt>${escapeHtml(t("tls.detail_sub_proto"))}</dt><dd><span class="badge ${subHttpsOn ? "badge-ok" : "badge-warn"}">${subHttpsOn ? "HTTPS" : "HTTP"}</span></dd>
        <dt>Subject</dt><dd class="mono">${escapeHtml(cert.subject || "-")}</dd>
        <dt>Issuer</dt><dd class="mono">${escapeHtml(cert.issuer || "-")}</dd>
        <dt>${escapeHtml(t("tls.detail_acme_email"))}</dt><dd class="mono">${escapeHtml(data.acme_email || "-")}</dd>
        <dt>${escapeHtml(t("tls.detail_not_before"))}</dt><dd class="mono">${escapeHtml(cert.not_before || "-")}</dd>
        <dt>${escapeHtml(t("tls.detail_not_after"))}</dt><dd class="mono">${escapeHtml(cert.not_after || "-")}</dd>
        <dt>${escapeHtml(t("tls.detail_hot_reload"))}</dt><dd>${escapeHtml(t("tls.detail_hot_reload_val"))}</dd>
      `;
    } else {
      dl.innerHTML = `
        <dt>${escapeHtml(t("tls.detail_status"))}</dt><dd><span class="badge badge-warn">${escapeHtml(t("tls.detail_http_mode"))}</span> ${escapeHtml(t("tls.detail_http_none"))}</dd>
        <dt>${escapeHtml(t("tls.detail_domain"))}</dt><dd class="mono">${escapeHtml(data.domain || "-")}</dd>
        <dt>${escapeHtml(t("tls.detail_acme_email"))}</dt><dd class="mono">${escapeHtml(data.acme_email || "-")}</dd>
        <dt>${escapeHtml(t("tls.detail_note"))}</dt><dd>${escapeHtml(t("tls.detail_note_val"))}</dd>
      `;
    }

    $("#tls-issue-cmd").textContent = data.issue_command || "./scripts/docker-issue-cert.sh";
    const dnsPayload = data.dns || {};
    const providers = Array.isArray(dnsPayload.providers) ? dnsPayload.providers : [];
    const providerSelect = $("#dns-provider");
    if (providerSelect && providers.length) {
      const targetPid = state.selectedDnsProvider || dnsPayload.provider || providers[0].id;
      const isZh = state.lang === "zh-CN";
      providerSelect.innerHTML = providers
        .map((p) => {
          const name = isZh ? p.name_zh : p.name_en;
          const mark = p.configured ? " ✓" : "";
          return `<option value="${escapeHtml(p.id)}">${escapeHtml(name + mark)}</option>`;
        })
        .join("");
      providerSelect.value = providers.some((p) => p.id === targetPid) ? targetPid : providers[0].id;
      renderDnsProviderFields(dnsPayload, providerSelect.value);
    }
    const activeDnsConfigured = Boolean(dnsPayload.configured ?? data.alidns?.configured);
    const activeMeta = providers.find((p) => p.id === dnsPayload.provider);
    const activeLabel = activeMeta ? (state.lang === "zh-CN" ? activeMeta.name_zh : activeMeta.name_en) : (dnsPayload.provider || "AliDNS");
    $("#dns-status").textContent = activeDnsConfigured
      ? t("tls.dns_configured", { provider: activeLabel })
      : t("tls.dns_missing", { provider: activeLabel });

    const job = data.job || { state: "idle", logs: [] };
    const prevJobState = state.lastTlsJobState;
    state.lastTlsJobState = job.state || "idle";

    const renewDays = data.renew_before_days || 30;
    const autoBadge = $("#tls-auto-renew-badge");
    autoBadge.hidden = false;
    autoBadge.classList.remove("badge-ok", "badge-warn");
    if (data.auto_renew) {
      autoBadge.classList.add("badge-ok");
      autoBadge.textContent = t("tls.auto_renew_badge_on");
    } else {
      autoBadge.classList.add("badge-warn");
      autoBadge.textContent = t("tls.auto_renew_badge_off");
    }
    $("#tls-auto-renew").checked = Boolean(data.auto_renew);
    $("#tls-auto-renew-label").textContent = t("tls.auto_renew_label", { days: renewDays });

    if (job.state !== "running") {
      $("#tls-ca").value = data.ca === "zerossl" ? "zerossl" : "letsencrypt";
      $("#tls-wildcard").checked = Boolean(data.wildcard);
    }
    $("#tls-zerossl-hint").hidden = $("#tls-ca").value !== "zerossl";
    const emailFallbackHint = $("#tls-email-fallback-hint");
    if (data.acme_email_placeholder && data.domain_issuable && data.effective_acme_email) {
      emailFallbackHint.textContent = t("tls.email_fallback_hint", {
        email: data.acme_email || "-",
        effective: data.effective_acme_email,
      });
      emailFallbackHint.hidden = false;
    } else {
      emailFallbackHint.textContent = "";
      emailFallbackHint.hidden = true;
    }
    $("#tls-wildcard-label").textContent = data.wildcard_preview
      ? t("tls.wildcard_label_with", { pattern: data.wildcard_preview })
      : t("tls.wildcard_label");

    const prereqBox = $("#tls-issue-prereq");
    const prereqText = $("#tls-issue-prereq-text");
    const gotoGlobalBtn = $("#btn-tls-goto-global");
    let prereqMsg = "";
    let showGotoGlobal = false;
    if (!data.acme_available) {
      prereqMsg = t("tls.prereq_no_acme");
    } else if (!activeDnsConfigured) {
      prereqMsg = t("tls.dns_missing", { provider: activeLabel });
    } else if (!data.domain_issuable) {
      const reason = data.domain_issue_reason;
      showGotoGlobal = true;
      if (reason === "ip_address") prereqMsg = t("tls.prereq_domain_ip");
      else if (reason === "placeholder") prereqMsg = t("tls.prereq_domain_placeholder");
      else if (reason === "empty") prereqMsg = t("tls.prereq_domain_empty");
      else prereqMsg = t("tls.prereq_domain_invalid");
    }
    prereqBox.hidden = !prereqMsg;
    prereqText.textContent = prereqMsg;
    gotoGlobalBtn.hidden = !showGotoGlobal;

    const issueBtn = $("#btn-tls-issue");
    const isRunning = job.state === "running";
    issueBtn.disabled = Boolean(prereqMsg) || isRunning;
    issueBtn.classList.toggle("is-loading", isRunning);
    if (isRunning) {
      issueBtn.textContent = t("tls.issuing_btn");
    } else {
      issueBtn.textContent = cert.installed ? t("tls.renew_btn") : t("tls.issue_btn");
    }

    const httpsTogglesWrap = $("#tls-https-toggles-wrap");
    const subHttpsInput = $("#tls-sub-https");
    const subHttpsHint = $("#tls-sub-https-hint");
    const adminHttpsInput = $("#tls-admin-https");
    const adminHttpsHint = $("#tls-admin-https-hint");
    const certReady = Boolean(cert.installed && !cert.error);
    httpsTogglesWrap.hidden = !certReady;
    if (certReady) {
      const host = data.domain || window.location.hostname;
      const subEnabled = Boolean(data.sub_https);
      const subPort = data.sub_port || 20880;
      subHttpsInput.checked = subEnabled;
      subHttpsHint.textContent = subEnabled
        ? t("tls.sub_https_hint_on", { host, port: subPort })
        : t("tls.sub_https_hint_off", { port: subPort });

      const adminEnabled = Boolean(data.admin_https);
      const adminPort = data.admin_port || window.location.port || 20890;
      adminHttpsInput.checked = adminEnabled;
      adminHttpsHint.textContent = adminEnabled
        ? t("tls.admin_https_hint_on", { host, port: adminPort })
        : t("tls.admin_https_hint_off", { port: adminPort });
    }

    const jobBox = $("#tls-job-box");
    const jobBanner = $("#tls-job-banner");
    const jobText = $("#tls-job-status-text");
    const jobLogsDetails = $("#tls-job-logs-details");
    const jobLogsEl = $("#tls-job-logs");
    if (job.state && job.state !== "idle") {
      jobBox.hidden = false;
      jobBanner.classList.remove("callout-info", "callout-ok", "callout-danger", "callout-warn");
      const caName = job.ca === "zerossl" ? "ZeroSSL" : "Let's Encrypt";
      if (job.state === "running") {
        jobBanner.classList.add("callout-info");
        jobText.textContent = t("tls.job_running", { domain: job.domain || data.domain || "", ca: caName });
        jobLogsDetails.open = true;
      } else if (job.state === "succeeded") {
        jobBanner.classList.add("callout-ok");
        const finTime = job.finished_at
          ? (() => {
              const dt = new Date(job.finished_at);
              return Number.isNaN(dt.getTime())
                ? job.finished_at
                : dt.toLocaleTimeString(state.lang === "en" ? "en-US" : "zh-CN", { hour12: false });
            })()
          : "";
        jobText.textContent = t("tls.job_succeeded", { domain: job.domain || data.domain || "", ca: caName, time: finTime });
      } else {
        jobBanner.classList.add("callout-danger");
        jobText.textContent = t("tls.job_failed", { error: job.error || "" });
        jobLogsDetails.open = true;
      }
      const logsArr = Array.isArray(job.logs) ? job.logs : [];
      jobLogsEl.textContent = logsArr.join("\n");
      jobLogsEl.scrollTop = jobLogsEl.scrollHeight;
    } else {
      jobBox.hidden = true;
      jobLogsEl.textContent = "";
    }

    if (prevJobState === "running" && job.state === "succeeded") {
      showToast(t("tls.issue_done"), "ok");
      loadStatus();
      loadExport();
    } else if (prevJobState === "running" && job.state === "failed") {
      showToast(t("tls.issue_failed", { error: job.error || "" }), "error");
    }

    if (isRunning) {
      startTlsJobPolling();
    } else {
      stopTlsJobPolling();
    }
  }

  function startTlsJobPolling() {
    if (state.tlsJobTimer) return;
    state.tlsJobTimer = setInterval(() => {
      if (!document.hidden) loadTls();
    }, 2000);
  }

  function stopTlsJobPolling() {
    if (state.tlsJobTimer) {
      clearInterval(state.tlsJobTimer);
      state.tlsJobTimer = null;
    }
  }

  function renderDnsProviderFields(dnsPayload, providerId) {
    const providers = Array.isArray(dnsPayload?.providers) ? dnsPayload.providers : [];
    const spec = providers.find((p) => p.id === providerId) || providers[0];
    const hintEl = $("#dns-hint");
    const fieldsEl = $("#dns-fields");
    if (!spec || !fieldsEl) return;
    const isZh = state.lang === "zh-CN";
    if (hintEl) hintEl.textContent = isZh ? spec.hint_zh : spec.hint_en;
    fieldsEl.innerHTML = (spec.fields || [])
      .map((f, idx) => {
        const label = isZh ? f.label_zh : f.label_en;
        const placeholder = f.has_value
          ? t("tls.dns_current_masked", { masked: f.masked })
          : ((isZh ? f.placeholder_zh : f.placeholder_en) || t("tls.keep_existing"));
        const inputType = f.secret ? "password" : "text";
        const lastMargin = idx === spec.fields.length - 1 ? ' style="margin-bottom:0;"' : "";
        return `
          <div class="field"${lastMargin}>
            <label for="dns-f-${escapeHtml(f.env_key)}">${escapeHtml(label)}</label>
            <input id="dns-f-${escapeHtml(f.env_key)}" data-dns-env="${escapeHtml(f.env_key)}" type="${inputType}" class="mono" placeholder="${escapeHtml(placeholder)}" autocomplete="off">
          </div>`;
      })
      .join("");
  }

  function renderExitNodes() {
    const listEl = $("#exit-nodes-list");
    const countEl = $("#exit-nodes-count");
    if (!listEl) return;
    const exits = Array.isArray(state.settings?.exit_nodes) ? state.settings.exit_nodes : [];
    if (countEl) countEl.textContent = String(exits.length);
    if (!exits.length) {
      listEl.innerHTML = `<p class="muted" style="margin:0.5rem 0 0;">${escapeHtml(t("exit.empty"))}</p>`;
      return;
    }
    listEl.innerHTML = exits
      .map((ex, idx) => {
        const etype = ["socks", "http", "wireguard", "uri"].includes(ex.type) ? ex.type : "socks";
        let detailHtml = "";
        if (etype === "wireguard") {
          const localVal = Array.isArray(ex.local_address) ? ex.local_address.join(", ") : ex.local_address || "";
          const resVal = Array.isArray(ex.reserved) ? ex.reserved.join(",") : ex.reserved || "";
          detailHtml = `
          <div class="adv-extra-grid">
            <input type="text" class="input-sm mono" data-exit-field="server" data-idx="${idx}" value="${escapeHtml(ex.server || "")}" placeholder="engage.cloudflareclient.com">
            <input type="number" class="input-sm mono" min="1" max="65535" data-exit-field="server_port" data-idx="${idx}" value="${escapeHtml(ex.server_port || 2408)}">
            <input type="text" class="input-sm mono" data-exit-field="local_address" data-idx="${idx}" value="${escapeHtml(localVal)}" placeholder="${escapeHtml(t("exit.local_address"))}">
            <input type="number" class="input-sm mono" min="576" max="1500" data-exit-field="mtu" data-idx="${idx}" value="${escapeHtml(ex.mtu || 1280)}" placeholder="${escapeHtml(t("exit.mtu"))}">
            <input type="password" class="input-sm mono" data-exit-field="private_key" data-idx="${idx}" value="${escapeHtml(ex.private_key || "")}" placeholder="${escapeHtml(t("exit.private_key"))}">
            <input type="text" class="input-sm mono" data-exit-field="peer_public_key" data-idx="${idx}" value="${escapeHtml(ex.peer_public_key || "")}" placeholder="${escapeHtml(t("exit.peer_public_key"))}">
            <input type="password" class="input-sm mono" data-exit-field="pre_shared_key" data-idx="${idx}" value="${escapeHtml(ex.pre_shared_key || "")}" placeholder="${escapeHtml(t("exit.pre_shared_key"))}">
            <input type="text" class="input-sm mono" data-exit-field="reserved" data-idx="${idx}" value="${escapeHtml(resVal)}" placeholder="${escapeHtml(t("exit.reserved"))}">
          </div>`;
        } else if (etype === "uri") {
          detailHtml = `
          <div class="adv-extra-grid">
            <input type="text" class="input-sm mono" data-exit-field="uri" data-idx="${idx}" value="${escapeHtml(ex.uri || "")}" placeholder="${escapeHtml(t("exit.uri_placeholder"))}">
          </div>`;
        } else {
          detailHtml = `
          <div class="adv-extra-grid">
            <input type="text" class="input-sm mono" data-exit-field="server" data-idx="${idx}" value="${escapeHtml(ex.server || "")}" placeholder="203.0.113.10">
            <input type="number" class="input-sm mono" min="1" max="65535" data-exit-field="server_port" data-idx="${idx}" value="${escapeHtml(ex.server_port || 1080)}">
            <input type="text" class="input-sm mono" data-exit-field="username" data-idx="${idx}" value="${escapeHtml(ex.username || "")}" placeholder="user">
            <input type="password" class="input-sm mono" data-exit-field="password" data-idx="${idx}" value="${escapeHtml(ex.password || "")}" placeholder="pass">
          </div>`;
        }
        return `
      <div class="adv-item-row" data-exit-idx="${idx}">
        <div class="adv-item-grid">
          <input type="text" class="input-sm mono" data-exit-field="id" data-idx="${idx}" value="${escapeHtml(ex.id || "")}" placeholder="res-us">
          <input type="text" class="input-sm" data-exit-field="remark" data-idx="${idx}" value="${escapeHtml(ex.remark || "")}" placeholder="US Residential">
          <select class="input-sm mono" data-exit-field="type" data-idx="${idx}">
            <option value="socks"${etype === "socks" ? " selected" : ""}>socks</option>
            <option value="http"${etype === "http" ? " selected" : ""}>http</option>
            <option value="wireguard"${etype === "wireguard" ? " selected" : ""}>${escapeHtml(t("exit.type_wireguard"))}</option>
            <option value="uri"${etype === "uri" ? " selected" : ""}>${escapeHtml(t("exit.type_uri"))}</option>
          </select>
          <button type="button" class="btn btn-danger-outline btn-sm" data-remove-exit="${idx}">${escapeHtml(t("exit.remove"))}</button>
        </div>
        ${detailHtml}
      </div>`;
      })
      .join("");
  }

  function getAvailableRuleSets() {
    const builtins = Array.isArray(state.builtinRuleSets) ? state.builtinRuleSets : [];
    const custom = Array.isArray(state.settings?.rule_sets) ? state.settings.rule_sets : [];
    return [
      ...builtins.map((rs) => ({
        id: rs.id,
        label: state.lang === "en" ? rs.name_en || rs.id : rs.name_zh || rs.id,
      })),
      ...custom.filter((rs) => rs.id).map((rs) => ({
        id: rs.id,
        label: rs.name || rs.id,
      })),
    ];
  }

  function renderRuleSets() {
    const listEl = $("#rule-sets-list");
    if (!listEl) return;
    const ruleSets = Array.isArray(state.settings?.rule_sets) ? state.settings.rule_sets : [];
    const regionTags = (state.settings?.regions || []).map((r) => r.tag).filter(Boolean);
    const detours = ["auto", "direct", ...regionTags];
    if (!ruleSets.length) {
      listEl.innerHTML = `<p class="muted" style="margin:0.35rem 0 0;">${escapeHtml(t("rules.custom_rs_empty"))}</p>`;
      return;
    }
    listEl.innerHTML = ruleSets
      .map(
        (rs, idx) => `
      <div class="adv-item-row" data-rs-idx="${idx}">
        <div class="adv-extra-grid">
          <input type="text" class="input-sm mono" data-rs-field="id" data-idx="${idx}" value="${escapeHtml(rs.id || "")}" placeholder="my-rules">
          <input type="text" class="input-sm" data-rs-field="name" data-idx="${idx}" value="${escapeHtml(rs.name || "")}" placeholder="Custom List">
          <input type="text" class="input-sm mono" data-rs-field="url" data-idx="${idx}" value="${escapeHtml(rs.url || "")}" placeholder="https://example.com/list.srs">
          <select class="input-sm mono" data-rs-field="format" data-idx="${idx}">
            <option value="binary"${rs.format !== "source" ? " selected" : ""}>binary (.srs)</option>
            <option value="source"${rs.format === "source" ? " selected" : ""}>source (.json)</option>
          </select>
          <select class="input-sm mono" data-rs-field="download_detour" data-idx="${idx}">
            ${detours.map((d) => `<option value="${escapeHtml(d)}"${(rs.download_detour || "auto") === d ? " selected" : ""}>${escapeHtml(d)}</option>`).join("")}
          </select>
          <button type="button" class="btn btn-danger-outline btn-sm" data-remove-rs="${idx}">${escapeHtml(t("rules.custom_rs_remove"))}</button>
        </div>
      </div>`
      )
      .join("");
  }

  function renderRouteRules() {
    const listEl = $("#route-rules-list");
    const countEl = $("#route-rules-count");
    if (!listEl) return;
    const rules = Array.isArray(state.settings?.route_rules) ? state.settings.route_rules : [];
    const regionTags = (state.settings?.regions || []).map((r) => r.tag).filter(Boolean);
    const outbounds = ["auto", "direct", "block", ...regionTags];
    const allRuleSets = getAvailableRuleSets();
    if (countEl) countEl.textContent = String(rules.length);
    if (!rules.length) {
      listEl.innerHTML = `<p class="muted" style="margin:0.5rem 0 0;">${escapeHtml(t("rules.empty"))}</p>`;
      return;
    }
    listEl.innerHTML = rules
      .map((rule, idx) => {
        const selectedSets = new Set(Array.isArray(rule.rule_sets) ? rule.rule_sets : []);
        const rsHtml = allRuleSets.length
          ? `<div class="rs-chip-group"><span class="rs-chip-label">${escapeHtml(t("rules.rule_sets_label"))}:</span>${allRuleSets
              .map(
                (rs) =>
                  `<label class="checkbox-inline"><input type="checkbox" data-rule-rs="${escapeHtml(rs.id)}" data-idx="${idx}" ${selectedSets.has(rs.id) ? "checked" : ""}><span>${escapeHtml(rs.label)}</span></label>`
              )
              .join("")}</div>`
          : "";
        return `
      <div class="adv-item-row" data-rule-idx="${idx}">
        <div class="adv-rule-grid">
          <label class="checkbox-inline"><input type="checkbox" data-rule-field="enabled" data-idx="${idx}" ${rule.enabled !== false ? "checked" : ""}><span>${escapeHtml(t("rules.enable"))}</span></label>
          <input type="text" class="input-sm" data-rule-field="name" data-idx="${idx}" value="${escapeHtml(rule.name || "")}" placeholder="AI Services">
          <select class="input-sm mono" data-rule-field="outbound" data-idx="${idx}">
            ${outbounds.map((ob) => `<option value="${escapeHtml(ob)}"${rule.outbound === ob ? " selected" : ""}>${escapeHtml(ob === "block" ? t("rules.block_option") : ob)}</option>`).join("")}
          </select>
          <input type="text" class="input-sm mono" data-rule-field="domains" data-idx="${idx}" value="${escapeHtml((rule.domains || []).join(", "))}" placeholder="${escapeHtml(t("rules.domains_placeholder"))}">
          <button type="button" class="btn btn-danger-outline btn-sm" data-remove-rule="${idx}">${escapeHtml(t("rules.remove"))}</button>
        </div>
        ${rsHtml}
      </div>`;
      })
      .join("");
  }

  function renderNotifications(cfg) {
    if (!cfg) return;
    const badge = $("#notify-summary-badge");
    if (badge) {
      badge.classList.remove("badge-ok", "badge-warn");
      badge.classList.add(cfg.enabled ? "badge-ok" : "badge-warn");
      badge.textContent = cfg.enabled ? t("notify.badge_on") : t("notify.badge_off");
    }
    $("#notify-enabled").checked = Boolean(cfg.enabled);
    $("#notify-cooldown").value = Number(cfg.cooldown_minutes || 60);
    const privHint = $("#notify-private-hint");
    if (privHint) privHint.hidden = !cfg.allow_private_webhook;

    const ev = cfg.events || {};
    for (const k of ["sync_fallback", "sync_failed", "cert_expiring", "cert_renew_failed", "admin_lockout", "sub_governance", "node_failover", "backup_failed", "update_available"]) {
      const box = $(`#notify-ev-${k}`);
      if (box) box.checked = Boolean(ev[k]);
    }
    const ch = cfg.channels || {};
    const setMaskPlaceholder = (sel, hasVal, masked) => {
      const el = $(sel);
      if (!el) return;
      el.value = "";
      el.placeholder = hasVal ? t("tls.dns_current_masked", { masked }) : t("tls.keep_existing");
    };
    $("#notify-ch-telegram-enabled").checked = Boolean(ch.telegram?.enabled);
    setMaskPlaceholder("#notify-ch-telegram-token", ch.telegram?.has_bot_token, ch.telegram?.bot_token_masked || "");
    $("#notify-ch-telegram-chat-id").value = ch.telegram?.chat_id || "";
    $("#notify-ch-bark-enabled").checked = Boolean(ch.bark?.enabled);
    setMaskPlaceholder("#notify-ch-bark-url", ch.bark?.has_url, ch.bark?.url_masked || "");
    $("#notify-ch-feishu-enabled").checked = Boolean(ch.feishu?.enabled);
    setMaskPlaceholder("#notify-ch-feishu-url", ch.feishu?.has_webhook_url, ch.feishu?.webhook_url_masked || "");
    $("#notify-ch-wecom-enabled").checked = Boolean(ch.wecom?.enabled);
    setMaskPlaceholder("#notify-ch-wecom-url", ch.wecom?.has_webhook_url, ch.wecom?.webhook_url_masked || "");
    $("#notify-ch-dingtalk-enabled").checked = Boolean(ch.dingtalk?.enabled);
    setMaskPlaceholder("#notify-ch-dingtalk-url", ch.dingtalk?.has_webhook_url, ch.dingtalk?.webhook_url_masked || "");
    $("#notify-ch-webhook-enabled").checked = Boolean(ch.webhook?.enabled);
    setMaskPlaceholder("#notify-ch-webhook-url", ch.webhook?.has_url, ch.webhook?.url_masked || "");
    setMaskPlaceholder("#notify-ch-webhook-token", ch.webhook?.has_bearer_token, ch.webhook?.bearer_token_masked || "");
  }

  function loadNotifications() {
    return runDeduped("notifications", async () => {
      try {
        const data = await api("/api/notifications");
        state.lastNotifications = data;
        state.loaded.notifications = true;
        renderNotifications(data);
      } catch {}
    });
  }

  function loadTls() {
    return runDeduped("tls", async () => {
      try {
        const data = await api("/api/tls");
        state.loaded.tls = true;
        renderTls(data);
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  }

  const ANSI_RE = /\x1b\[[0-9;]*m/g;

  function renderLogLines(el, lines) {
    const frag = document.createDocumentFragment();
    for (const rawLine of lines) {
      const line = String(rawLine).replace(ANSI_RE, "");
      const span = document.createElement("span");
      span.className = "log-line";
      if (/\b(ERROR|FATAL|Traceback|Exception)\b/i.test(line)) {
        span.classList.add("log-err");
      } else if (/\b(WARN|Warning)\b/i.test(line)) {
        span.classList.add("log-warn");
      } else if (line.includes("[supervisor]")) {
        span.classList.add("log-tag-sup");
      } else if (line.includes("[sub_server]")) {
        span.classList.add("log-tag-sub");
      }
      span.textContent = line;
      frag.append(span);
    }
    el.replaceChildren(frag);
  }

  async function loadLogs({ scrollToBottom = false } = {}) {
    const q = encodeURIComponent($("#log-filter").value.trim());
    const tail = encodeURIComponent($("#log-tail").value || "200");
    try {
      const data = await api(`/api/logs?tail=${tail}&q=${q}`);
      const el = $("#log-output");
      const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
      const lines = (data.lines || []).map((l) => String(l).replace(ANSI_RE, ""));
      if (lines.length) {
        const nextText = lines.join("\n");
        if (nextText !== state.lastLogsText || state.lastLogsEmpty !== null) {
          state.lastLogsEmpty = null;
          state.lastLogsLines = lines;
          state.lastLogsText = nextText;
          renderLogLines(el, lines);
        }
      } else {
        if (state.lastLogsEmpty !== "no_match") {
          state.lastLogsEmpty = "no_match";
          state.lastLogsLines = [];
          state.lastLogsText = "";
          el.textContent = t("tls.logs_no_match");
        }
      }
      if (scrollToBottom || nearBottom) {
        el.scrollTop = el.scrollHeight;
      }
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function startLogPolling() {
    stopLogPolling();
    state.logTimer = setInterval(() => {
      if (!document.hidden && state.activeTab === "tls" && $("#log-auto").checked) loadLogs();
    }, 3000);
  }

  function stopLogPolling() {
    if (state.logTimer) {
      clearInterval(state.logTimer);
      state.logTimer = null;
    }
  }

  function stopLogSse() {
    if (state.logSse) {
      state.logSse.close();
      state.logSse = null;
    }
  }

  function startLogSse() {
    stopLogSse();
    if (typeof EventSource === "undefined") {
      startLogPolling();
      return;
    }
    const es = new EventSource("/api/logs/stream");
    state.logSse = es;
    es.onmessage = (ev) => {
      try {
        const obj = JSON.parse(ev.data || "{}");
        if (!obj.line) return;
        const clean = String(obj.line).replace(ANSI_RE, "");
        const filter = ($("#log-filter")?.value || "").trim().toLowerCase();
        if (filter && !clean.toLowerCase().includes(filter)) return;
        const lines = Array.isArray(state.lastLogsLines) ? state.lastLogsLines : [];
        lines.push(clean);
        const cap = Math.max(50, Number($("#log-tail")?.value || 200));
        while (lines.length > cap) lines.shift();
        state.lastLogsLines = lines;
        state.lastLogsText = lines.join("\n");
        const el = $("#log-output");
        if (el) {
          const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 64;
          renderLogLines(el, lines);
          if (nearBottom) el.scrollTop = el.scrollHeight;
        }
      } catch {}
    };
    es.onerror = () => {
      stopLogSse();
      if ($("#log-auto")?.checked) startLogPolling();
    };
  }

  async function loadDailyUsage() {
    const wrap = $("#daily-chart-wrap");
    if (!wrap) return;
    const days = Number($("#daily-days")?.value || 30);
    try {
      const data = await api(`/api/telemetry/daily?days=${days}`);
      const series = Array.isArray(data.series) ? data.series : [];
      if (!series.length) {
        wrap.innerHTML = `<p class="muted" style="margin:0;">${escapeHtml(t("daily.empty"))}</p>`;
        return;
      }
      const maxVal = Math.max(1, ...series.map((d) => (d.upload_bytes || 0) + (d.download_bytes || 0)));
      wrap.innerHTML = `<div class="daily-bars">${series
        .map((d) => {
          const total = (d.upload_bytes || 0) + (d.download_bytes || 0);
          const hPct = Math.max(3, Math.round((total / maxVal) * 100));
          return `<div class="daily-bar-col" title="${escapeHtml(`${d.day}: ${formatBytesHuman(total)}`)}"><div class="daily-bar" style="height:${hPct}%"></div></div>`;
        })
        .join("")}</div>`;
    } catch {}
  }

  async function loadActiveConnections() {
    const listEl = $("#conns-list");
    const badge = $("#conns-count-badge");
    if (!listEl) return;
    const q = encodeURIComponent(($("#conns-search")?.value || "").trim());
    try {
      const data = await api(`/api/connections?q=${q}`);
      const rows = Array.isArray(data.connections) ? data.connections : [];
      if (badge) badge.textContent = String(rows.length);
      if (!data.available || !rows.length) {
        listEl.innerHTML = `<p class="muted" style="margin:0.4rem 0 0;">${escapeHtml(t("conns.empty"))}</p>`;
        return;
      }
      listEl.innerHTML = `<table class="data-table"><thead><tr><th>Sub</th><th>Host</th><th>Proto</th><th>Traffic</th><th></th></tr></thead><tbody>${rows
        .slice(0, 50)
        .map(
          (r) =>
            `<tr><td class="mono">${escapeHtml(r.sub_id)}</td><td class="mono">${escapeHtml(`${r.host}:${r.port}`)}</td><td class="mono">${escapeHtml(r.network)}</td><td class="mono">${escapeHtml(formatBytesHuman((r.upload || 0) + (r.download || 0)))}</td><td><button type="button" class="btn btn-danger-outline btn-sm" data-close-conn="${escapeHtml(r.id)}">${escapeHtml(t("conns.close"))}</button></td></tr>`
        )
        .join("")}</tbody></table>`;
    } catch {}
  }

  async function loadAuditLog() {
    const listEl = $("#audit-list");
    if (!listEl) return;
    try {
      const data = await api("/api/audit?limit=100");
      const events = Array.isArray(data.events) ? data.events : [];
      if (!events.length) {
        listEl.innerHTML = `<p class="muted" style="margin:0;">${escapeHtml(t("audit.empty"))}</p>`;
        return;
      }
      listEl.innerHTML = events
        .map(
          (ev) =>
            `<div class="audit-row"><span class="muted mono">${escapeHtml(ev.ts)}</span><strong class="mono">${escapeHtml(ev.action)}</strong><span class="mono">${escapeHtml(ev.actor)}</span><span>${escapeHtml(ev.detail || "")}</span></div>`
        )
        .join("");
    } catch {}
  }

  async function loadTotpStatus() {
    const badge = $("#totp-badge");
    const statusText = $("#totp-status-text");
    const setupBtn = $("#btn-totp-setup");
    const disableBtn = $("#btn-totp-disable");
    if (!badge || !statusText) return;
    try {
      const st = await api("/api/2fa/status");
      badge.classList.remove("badge-ok", "badge-warn");
      if (st.enabled) {
        badge.classList.add("badge-ok");
        badge.textContent = t("totp.badge_on");
        statusText.textContent = t("totp.enabled", { count: st.recovery_codes_remaining || 0 });
        if (setupBtn) setupBtn.hidden = true;
        if (disableBtn) disableBtn.hidden = false;
      } else {
        badge.classList.add("badge-warn");
        badge.textContent = t("totp.badge_off");
        statusText.textContent = t("totp.disabled");
        if (setupBtn) setupBtn.hidden = false;
        if (disableBtn) disableBtn.hidden = true;
      }
    } catch {}
  }

  async function loadMetricsConfig() {
    const input = $("#metrics-token-input");
    if (!input) return;
    try {
      const data = await api("/api/metrics/config");
      input.value = data.token || "";
    } catch {}
  }

  function updateBsyncTargetFields(target) {
    const tVal = target || $("#bsync-target")?.value || "webdav";
    if ($("#bsync-fields-webdav")) $("#bsync-fields-webdav").hidden = tVal !== "webdav";
    if ($("#bsync-fields-s3")) $("#bsync-fields-s3").hidden = tVal !== "s3";
    if ($("#bsync-fields-telegram")) $("#bsync-fields-telegram").hidden = tVal !== "telegram";
  }

  async function loadBackupSyncConfig() {
    const badge = $("#bsync-badge");
    if (!badge) return;
    try {
      const cfg = await api("/api/backup/sync");
      badge.classList.remove("badge-ok", "badge-warn");
      badge.classList.add(cfg.enabled ? "badge-ok" : "badge-warn");
      badge.textContent = cfg.enabled ? t("notify.badge_on") : t("notify.badge_off");
      $("#bsync-enabled").checked = Boolean(cfg.enabled);
      $("#bsync-interval").value = Number(cfg.interval_hours || 24);
      $("#bsync-target").value = cfg.target || "webdav";
      updateBsyncTargetFields(cfg.target || "webdav");
      $("#bsync-wd-url").value = cfg.webdav?.url || "";
      $("#bsync-wd-user").value = cfg.webdav?.username || "";
      $("#bsync-s3-ep").value = cfg.s3?.endpoint || "";
      $("#bsync-s3-region").value = cfg.s3?.region || "us-east-1";
      $("#bsync-s3-bucket").value = cfg.s3?.bucket || "";
      $("#bsync-s3-prefix").value = cfg.s3?.prefix || "relay-box/";
      $("#bsync-tg-chat").value = cfg.telegram?.chat_id || "";
      const stEl = $("#bsync-status-text");
      if (stEl) {
        stEl.textContent = cfg.last_backup_at
          ? `${cfg.last_backup_at} (${cfg.last_backup_ok ? "OK" : cfg.last_backup_error || "ERR"})`
          : "";
      }
    } catch {}
  }

  /* ================= Event Binding ================= */
  function bindEvents() {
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
        const ok = await confirmAction(t("regions.unsaved_leave_title"), t("regions.unsaved_leave_body"));
        if (!ok) return;
      } else if (state.activeTab === "global" && state.globalDirty) {
        const ok = await confirmAction(t("regions.unsaved_leave_title"), t("global.unsaved_leave_body"));
        if (!ok) return;
      }
      switchTab(targetTab);
    };
    $$(".nav-item").forEach((btn) =>
      btn.addEventListener("click", () => requestTabSwitch(btn.dataset.tab))
    );
    $("#setup-goto-regions").addEventListener("click", () => switchTab("regions"));

    // Interactive Dashboard KPI cards & upstream rows
    $$("[data-kpi-action]").forEach((card) => {
      const run = () => {
        const act = card.dataset.kpiAction;
        if (act === "doctor") runDoctor();
        else if (act === "ports") $("#ports-grid").scrollIntoView({ behavior: "smooth", block: "center" });
        else if (act === "tls") switchTab("tls");
        else if (act === "regions") switchTab("regions");
      };
      card.addEventListener("click", run);
      card.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          run();
        }
      });
    });
    $("#btn-cert-alert-goto-tls").addEventListener("click", () => switchTab("tls"));
    $("#btn-view-config").addEventListener("click", async () => {
      const dialog = $("#config-dialog");
      const code = $("#config-preview-code");
      code.textContent = t("config.loading");
      state.lastConfigJson = "";
      dialog.showModal();
      try {
        const res = await api("/api/config/preview");
        if (!res.ready || !res.config_json) {
          code.textContent = t("config.not_ready");
        } else {
          state.lastConfigJson = res.config_json;
          code.textContent = res.config_json;
        }
      } catch (err) {
        code.textContent = err.message;
      }
    });
    $("#btn-copy-config-json").addEventListener("click", () => {
      if (state.lastConfigJson) copyText(state.lastConfigJson, t("config.copy_label"));
    });
    $("#btn-reload-core").addEventListener("click", async () => {
      const btn = $("#btn-reload-core");
      setBtnLoading(btn, true, t("dashboard.reloading"));
      try {
        await api("/api/reload", { method: "POST", body: { full: false } });
        showToast(t("dashboard.reload_ok"), "ok");
        setTimeout(() => loadStatus(), 800);
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        setBtnLoading(btn, false);
      }
    });
    const runProbe = async (tags, btn) => {
      setBtnLoading(btn, true, t("dashboard.probing"));
      try {
        const body = Array.isArray(tags) && tags.length ? { tags } : {};
        const res = await api("/api/probe", { method: "POST", body });
        const map = res.results || {};
        let okCount = 0;
        const total = Object.keys(map).length;
        for (const [tag, info] of Object.entries(map)) {
          state.probeResults[tag] = info;
          if (info.ok) okCount++;
        }
        if (state.lastStatus) renderStatus(state.lastStatus);
        showToast(t("dashboard.probe_done", { ok: okCount, total }), okCount > 0 ? "ok" : "error");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        setBtnLoading(btn, false);
      }
    };
    $("#btn-probe-all").addEventListener("click", (e) => runProbe([], e.currentTarget));
    $("#upstreams-tbody").addEventListener("click", (e) => {
      if (e.target.closest("select[data-select-group]")) {
        e.stopPropagation();
        return;
      }
      const probeBtn = e.target.closest("button[data-probe-tag]");
      if (probeBtn) {
        e.stopPropagation();
        runProbe([probeBtn.dataset.probeTag], probeBtn);
        return;
      }
      if (e.target.closest("tr[data-goto-regions]")) switchTab("regions");
    });
    $("#upstreams-tbody").addEventListener("change", async (e) => {
      const sel = e.target.closest("select[data-select-group]");
      if (!sel) return;
      const group = sel.dataset.selectGroup;
      const candidate = sel.value;
      try {
        await api("/api/proxies/select", {
          method: "PUT",
          body: { group, candidate },
        });
        showToast(t("telemetry.switch_ok", { group, candidate }), "ok");
        await loadTelemetry();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    $("#preview-dialog-body").addEventListener("click", (e) => {
      const pickBtn = e.target.closest("button[data-pick-remark]");
      if (!pickBtn) return;
      const idx = Number(pickBtn.dataset.pickIdx);
      const remark = pickBtn.dataset.pickRemark || "";
      if (Number.isNaN(idx) || !state.settings?.regions?.[idx]) return;
      state.settings.regions[idx].node_regex = `^${escapeRegexLiteral(remark)}$`;
      markRegionsDirty();
      renderRegions();
      $("#preview-dialog").close();
      showToast(t("preview.picked_toast", { name: remark }), "ok");
    });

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

    // Logout
    $("#btn-logout").addEventListener("click", async () => {
      try {
        await api("/api/logout", { method: "POST", body: {} });
      } catch {
        /* ignore */
      }
      state.csrfToken = "";
      showLogin(state.setupMode);
    });

    // Topbar actions
    $("#btn-sync-now").addEventListener("click", async () => {
      const btn = $("#btn-sync-now");
      setBtnLoading(btn, true, t("btn.syncing"));
      try {
        const res = await api("/api/sync", { method: "POST", body: {} });
        showToast(res.reloaded ? t("sync.ok_reloaded") : t("sync.ok_unchanged"), "ok");
        await loadStatus();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        setBtnLoading(btn, false);
      }
    });
    $("#btn-doctor-now").addEventListener("click", runDoctor);
    $("#btn-run-doctor").addEventListener("click", runDoctor);
    $("#btn-refresh-status").addEventListener("click", loadStatus);
    $("#btn-refresh-telemetry").addEventListener("click", loadTelemetry);
    $("#btn-failover-check").addEventListener("click", async () => {
      const btn = $("#btn-failover-check");
      btn.disabled = true;
      try {
        await api("/api/failover/check", { method: "POST", body: JSON.stringify({}) });
        await loadTelemetry();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });
    $("#g-ws-mode").addEventListener("change", () => {
      const field = $("#g-ws-pub-port-field");
      if (field) field.hidden = $("#g-ws-mode").value !== "reverse_proxy";
      setGlobalDirty(true);
    });
    $("#btn-probe-sni").addEventListener("click", async () => {
      const sni = $("#g-sni").value.trim();
      const box = $("#sni-probe-result");
      const btn = $("#btn-probe-sni");
      if (!sni || !box) return;
      btn.disabled = true;
      box.hidden = false;
      box.className = "sni-probe-result";
      box.textContent = t("global.sni_probing");
      try {
        const res = await api("/api/probe/sni", { method: "POST", body: JSON.stringify({ sni }) });
        if (res.error) {
          box.className = "sni-probe-result is-err";
          box.textContent = t("global.sni_fail", { error: res.error });
        } else if (res.ok) {
          box.className = "sni-probe-result is-ok";
          box.textContent = t("global.sni_ok", {
            host: res.host,
            ip: res.ip || "--",
            tls: res.tls_version || "--",
            alpn: res.alpn || "--",
            ms: res.latency_ms ?? "--",
          });
        } else {
          const warnLabels = (res.warnings || []).map((w) => t(`global.sni_warn_${w}`)).join(", ");
          box.className = "sni-probe-result is-warn";
          box.textContent = t("global.sni_warn", {
            host: res.host,
            ip: res.ip || "--",
            tls: res.tls_version || "--",
            alpn: res.alpn || "--",
            ms: res.latency_ms ?? "--",
            warns: warnLabels || "--",
          });
        }
      } catch (err) {
        box.className = "sni-probe-result is-err";
        box.textContent = t("global.sni_fail", { error: err.message });
      } finally {
        btn.disabled = false;
      }
    });

    // Exit nodes & smart domain routing rules
    $("#btn-add-exit-node").addEventListener("click", () => {
      if (!state.settings) return;
      if (!Array.isArray(state.settings.exit_nodes)) state.settings.exit_nodes = [];
      const n = state.settings.exit_nodes.length + 1;
      state.settings.exit_nodes.push({
        id: `exit-${n}`,
        remark: `Exit ${n}`,
        type: "socks",
        server: "",
        server_port: 1080,
        username: "",
        password: "",
        tls: false,
      });
      setGlobalDirty(true);
      renderExitNodes();
      renderRegions();
    });
    $("#exit-nodes-list").addEventListener("input", (e) => {
      const el = e.target;
      const field = el.dataset?.exitField;
      if (!field || !state.settings?.exit_nodes) return;
      const idx = Number(el.dataset.idx);
      const ex = state.settings.exit_nodes[idx];
      if (!ex) return;
      if (field === "server_port" || field === "mtu") {
        ex[field] = Number(el.value);
      } else if (field === "local_address") {
        ex[field] = el.value.split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean);
      } else if (field === "reserved") {
        ex[field] = el.value.split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean).map(Number);
      } else {
        ex[field] = el.value;
      }
      setGlobalDirty(true);
    });
    $("#exit-nodes-list").addEventListener("change", (e) => {
      const el = e.target;
      if (el.dataset?.exitField !== "type" || !state.settings?.exit_nodes) return;
      const idx = Number(el.dataset.idx);
      const ex = state.settings.exit_nodes[idx];
      if (!ex) return;
      ex.type = el.value;
      if (el.value === "wireguard" && !ex.server_port) ex.server_port = 2408;
      if (el.value === "wireguard" && !ex.mtu) ex.mtu = 1280;
      setGlobalDirty(true);
      renderExitNodes();
    });
    $("#exit-nodes-list").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-remove-exit]");
      if (!btn || !state.settings?.exit_nodes) return;
      const idx = Number(btn.dataset.removeExit);
      const removed = state.settings.exit_nodes[idx];
      state.settings.exit_nodes.splice(idx, 1);
      if (removed?.id && Array.isArray(state.settings.regions)) {
        state.settings.regions.forEach((r) => {
          if (r.detour_exit === removed.id) r.detour_exit = "";
        });
      }
      setGlobalDirty(true);
      renderExitNodes();
      renderRegions();
    });

    const addRule = (id, name, domains, outbound) => {
      if (!state.settings) return;
      if (!Array.isArray(state.settings.route_rules)) state.settings.route_rules = [];
      let rid = id;
      const used = new Set(state.settings.route_rules.map((r) => r.id));
      let n = 1;
      while (used.has(rid)) rid = `${id}-${++n}`;
      state.settings.route_rules.push({ id: rid, name, enabled: true, domains, outbound });
      setGlobalDirty(true);
      renderRouteRules();
    };
    $("#btn-add-route-rule").addEventListener("click", () => {
      const firstTag = state.settings?.regions?.[0]?.tag || "auto";
      addRule("rule", "Custom Rule", [], firstTag);
    });
    $("#btn-preset-ai").addEventListener("click", () => {
      const firstTag = state.settings?.regions?.find((r) => r.tag === "us")?.tag || state.settings?.regions?.[0]?.tag || "auto";
      addRule("ai-services", "AI Services", ["openai.com", "chatgpt.com", "anthropic.com", "claude.ai", "gemini.google.com"], firstTag);
    });
    $("#btn-preset-cn").addEventListener("click", () => {
      addRule("cn-direct", "CN Direct", ["cn", "qq.com", "baidu.com", "bilibili.com", "aliyun.com", "taobao.com", "jd.com"], "direct");
    });
    $("#route-rules-list").addEventListener("input", (e) => {
      const el = e.target;
      const field = el.dataset?.ruleField;
      if (!field || !state.settings?.route_rules) return;
      const idx = Number(el.dataset.idx);
      const rule = state.settings.route_rules[idx];
      if (!rule) return;
      if (field === "enabled") rule.enabled = el.checked;
      else if (field === "domains") rule.domains = el.value.split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean);
      else rule[field] = el.value;
      setGlobalDirty(true);
    });
    $("#btn-add-rule-set").addEventListener("click", () => {
      if (!state.settings) return;
      if (!Array.isArray(state.settings.rule_sets)) state.settings.rule_sets = [];
      let n = state.settings.rule_sets.length + 1;
      const used = new Set(state.settings.rule_sets.map((rs) => rs.id));
      while (used.has(`custom-rs-${n}`)) n += 1;
      state.settings.rule_sets.push({
        id: `custom-rs-${n}`,
        name: `Custom RS ${n}`,
        url: "",
        format: "binary",
        update_interval: "24h",
        download_detour: "auto",
      });
      setGlobalDirty(true);
      renderRuleSets();
      renderRouteRules();
    });
    $("#rule-sets-list").addEventListener("input", (e) => {
      const el = e.target;
      const field = el.dataset?.rsField;
      if (!field || !state.settings?.rule_sets) return;
      const rs = state.settings.rule_sets[Number(el.dataset.idx)];
      if (!rs) return;
      rs[field] = el.value;
      setGlobalDirty(true);
    });
    $("#rule-sets-list").addEventListener("change", (e) => {
      const el = e.target;
      const field = el.dataset?.rsField;
      if (!field || !state.settings?.rule_sets) return;
      const rs = state.settings.rule_sets[Number(el.dataset.idx)];
      if (!rs) return;
      rs[field] = el.value;
      setGlobalDirty(true);
      if (field === "id" || field === "name") renderRouteRules();
    });
    $("#rule-sets-list").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-remove-rs]");
      if (!btn || !state.settings?.rule_sets) return;
      const idx = Number(btn.dataset.removeRs);
      const removed = state.settings.rule_sets[idx];
      state.settings.rule_sets.splice(idx, 1);
      if (removed?.id && Array.isArray(state.settings.route_rules)) {
        state.settings.route_rules.forEach((r) => {
          if (Array.isArray(r.rule_sets)) {
            r.rule_sets = r.rule_sets.filter((id) => id !== removed.id);
          }
        });
      }
      setGlobalDirty(true);
      renderRuleSets();
      renderRouteRules();
    });

    $("#route-rules-list").addEventListener("change", (e) => {
      const el = e.target;
      const rsId = el.dataset?.ruleRs;
      if (rsId && state.settings?.route_rules) {
        const rule = state.settings.route_rules[Number(el.dataset.idx)];
        if (!rule) return;
        const set = new Set(Array.isArray(rule.rule_sets) ? rule.rule_sets : []);
        if (el.checked) set.add(rsId);
        else set.delete(rsId);
        rule.rule_sets = Array.from(set);
        setGlobalDirty(true);
        return;
      }
      const field = el.dataset?.ruleField;
      if (!field || !state.settings?.route_rules) return;
      const idx = Number(el.dataset.idx);
      const rule = state.settings.route_rules[idx];
      if (!rule) return;
      if (field === "enabled") rule.enabled = el.checked;
      else if (field === "outbound") rule.outbound = el.value;
      setGlobalDirty(true);
    });
    $("#route-rules-list").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-remove-rule]");
      if (!btn || !state.settings?.route_rules) return;
      state.settings.route_rules.splice(Number(btn.dataset.removeRule), 1);
      setGlobalDirty(true);
      renderRouteRules();
    });

    // Interactive topology nodes
    const topoSvg = $(".topology-svg");
    if (topoSvg) {
      topoSvg.addEventListener("click", (e) => {
        const node = e.target.closest(".topo-node-group[data-topo-tab]");
        if (node) switchTab(node.dataset.topoTab);
      });
      topoSvg.addEventListener("keydown", (e) => {
        if (e.key !== "Enter" && e.key !== " ") return;
        const node = e.target.closest(".topo-node-group[data-topo-tab]");
        if (!node) return;
        e.preventDefault();
        switchTab(node.dataset.topoTab);
      });
    }

    // Regions editing delegation
    $("#btn-add-region").addEventListener("click", () => {
      if (!state.settings) return;
      const idx = (state.settings.regions || []).length + 1;
      state.settings.regions.push({
        tag: `region${idx}`,
        enabled: true,
        remark: t("regions.default_remark", { idx }),
        lan_port: nextFreeLanPort(),
        sub_url: "",
        protocols: [...ALL_PROTOCOLS],
        node_regex: "",
        exclude_regex: DEFAULT_EXCLUDE_REGEX,
        top_n: 1,
        detour_exit: "",
      });
      markRegionsDirty();
      renderRegions();
    });

    $("#btn-save-regions").addEventListener("click", () => {
      if (!state.settings) return;
      if (state.setupMode) {
        const setupDomain = $("#setup-domain").value.trim();
        if (!setupDomain || setupDomain.toLowerCase() === "relay.example.com") {
          const errBox = $("#regions-save-error");
          errBox.textContent = t("regions.setup_host_required");
          errBox.hidden = false;
          $("#setup-domain").focus();
          return;
        }
        $("#g-domain").value = setupDomain;
      }
      const merged = readGlobalIntoSettings();
      saveSettings(merged, $("#regions-save-error"));
    });
    $("#regions-sticky-save").addEventListener("click", () => $("#btn-save-regions").click());
    $("#btn-discard-regions").addEventListener("click", () => loadSettings());

    $("#setup-domain").addEventListener("input", () => {
      $("#g-domain").value = $("#setup-domain").value;
    });
    $("#g-domain").addEventListener("input", () => {
      $("#setup-domain").value = $("#g-domain").value;
    });
    $("#export-goto-global").addEventListener("click", () => {
      switchTab("global");
      $("#g-domain").focus();
    });

    $("#regions-list").addEventListener("input", (e) => {
      const el = e.target;
      const field = el.dataset.field;
      const idx = Number(el.dataset.idx);
      if (!field || Number.isNaN(idx)) return;
      state.settings.regions[idx][field] = (field === "lan_port" || field === "top_n") ? Number(el.value) : el.value;
      if (field === "remark" || field === "tag" || field === "lan_port") {
        const card = el.closest(".region-card");
        if (card) {
          const r = state.settings.regions[idx];
          const titleEl = card.querySelector(".region-card-title");
          const portEl = card.querySelector(".region-card-port");
          if (titleEl) titleEl.textContent = r.remark || r.tag || t("regions.new_name");
          if (portEl) portEl.textContent = `:${r.lan_port || ""}`;
        }
      }
      markRegionsDirty();
    });

    $("#regions-list").addEventListener("change", (e) => {
      const el = e.target;
      if (el.dataset.action === "toggle-proto") {
        const idx = Number(el.dataset.idx);
        const proto = el.dataset.proto;
        const r = state.settings.regions[idx];
        const list = Array.isArray(r.protocols) ? [...r.protocols] : [...ALL_PROTOCOLS];
        if (el.checked) {
          if (!list.includes(proto)) list.push(proto);
        } else {
          if (list.length <= 1) {
            el.checked = true;
            showToast(t("regions.min_proto"), "error");
            return;
          }
          const pos = list.indexOf(proto);
          if (pos !== -1) list.splice(pos, 1);
        }
        r.protocols = list;
        markRegionsDirty();
        renderRegions();
      }
    });

    $("#regions-list").addEventListener("click", async (e) => {
      const btn = e.target.closest("button[data-action]");
      if (!btn) return;
      const action = btn.dataset.action;
      const idx = Number(btn.dataset.idx);

      if (action === "toggle-enabled") {
        const r = state.settings.regions[idx];
        const currentlyEnabled = r.enabled !== false;
        if (currentlyEnabled) {
          const enabledCount = state.settings.regions.filter((x) => x.enabled !== false).length;
          if (enabledCount <= 1) {
            showToast(t("regions.min_enabled"), "error");
            return;
          }
        }
        r.enabled = !currentlyEnabled;
        markRegionsDirty();
        renderRegions();
      } else if (action === "preview") {
        await previewRegion(idx);
      } else if (action === "delete") {
        if (state.settings.regions.length <= 1) {
          showToast(t("regions.min_region"), "error");
          return;
        }
        const ok = await confirmAction(
          t("regions.delete_title"),
          t("regions.delete_confirm", { name: state.settings.regions[idx].remark || state.settings.regions[idx].tag })
        );
        if (!ok) return;
        state.settings.regions.splice(idx, 1);
        markRegionsDirty();
        renderRegions();
      } else if (action === "toggle-secret") {
        const input = btn.previousElementSibling;
        if (input.type === "password") {
          input.type = "text";
          btn.textContent = t("regions.hide");
        } else {
          input.type = "password";
          btn.textContent = t("regions.show");
        }
      } else if (action === "move-proto") {
        const proto = btn.dataset.proto;
        const dir = Number(btn.dataset.dir);
        const r = state.settings.regions[idx];
        const list = [...(r.protocols || ALL_PROTOCOLS)];
        const pos = list.indexOf(proto);
        const target = pos + dir;
        if (pos === -1 || target < 0 || target >= list.length) return;
        [list[pos], list[target]] = [list[target], list[pos]];
        r.protocols = list;
        markRegionsDirty();
        renderRegions();
      }
    });

    // Global form
    $("#global-form").addEventListener("input", () => {
      setGlobalDirty(true);
    });
    ["#g-vless-port", "#g-sub-port", "#g-auto-port"].forEach((sel) =>
      $(sel).addEventListener("input", checkPortChangedWarning)
    );
    $("#global-form").addEventListener("submit", (e) => {
      e.preventDefault();
      if (!state.settings) return;
      const advDetails = $("#global-advanced-details");
      if (advDetails && advDetails.querySelector(":invalid")) {
        advDetails.open = true;
      }
      if (!e.target.checkValidity()) {
        e.target.reportValidity();
        return;
      }
      const merged = readGlobalIntoSettings();
      saveSettings(merged, $("#global-save-error"), e.submitter || null);
    });
    $("#global-sticky-save").addEventListener("click", () => {
      $("#global-form").requestSubmit();
    });
    $("#btn-discard-global").addEventListener("click", () => loadSettings());

    // Auth users
    $("#btn-add-auth-user").addEventListener("click", () => {
      const existing = new Set(state.authUsers.map((u) => String(u.username || "")));
      let n = state.authUsers.length + 1;
      while (existing.has(`user${n}`)) n += 1;
      state.authUsers.push({ username: `user${n}`, password: randomPassword(20) });
      renderAuthUsers();
    });
    $("#auth-users-list").addEventListener("input", (e) => {
      const el = e.target;
      const field = el.dataset.authField;
      const idx = Number(el.dataset.idx);
      if (!field || Number.isNaN(idx)) return;
      state.authUsers[idx][field] = el.value;
    });
    $("#auth-users-list").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-auth-action]");
      if (!btn) return;
      const idx = Number(btn.dataset.idx);
      const act = btn.dataset.authAction;
      if (act === "toggle") {
        const pwInput = $(`input[data-auth-field="password"][data-idx="${idx}"]`);
        pwInput.type = pwInput.type === "password" ? "text" : "password";
      } else if (act === "gen") {
        state.authUsers[idx].password = randomPassword(20);
        renderAuthUsers();
        const pwInput = $(`input[data-auth-field="password"][data-idx="${idx}"]`);
        if (pwInput) pwInput.type = "text";
      } else if (act === "del") {
        if (state.authUsers.length <= 1) {
          showToast(t("global.auth_min"), "error");
          return;
        }
        state.authUsers.splice(idx, 1);
        renderAuthUsers();
      }
    });
    $("#btn-save-auth").addEventListener("click", async () => {
      const btn = $("#btn-save-auth");
      setBtnLoading(btn, true, t("btn.saving"));
      try {
        const res = await api("/api/auth", {
          method: "PUT",
          body: { users: state.authUsers },
        });
        state.authUsers = res.users;
        renderAuthUsers();
        showToast(res.reloaded ? t("global.auth_saved_reload") : t("global.auth_saved"), "ok");
        await loadExport();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        setBtnLoading(btn, false);
      }
    });

    // Admin Password Change
    $("#admin-password-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const cur = $("#pw-current").value;
      const next = $("#pw-new").value;
      const confirmVal = $("#pw-confirm").value;
      if (next.length < 8 || next.length > 128) {
        showToast(t("global.pw_length"), "error");
        return;
      }
      if (next !== confirmVal) {
        showToast(t("global.pw_mismatch"), "error");
        return;
      }
      const btn = $("#btn-save-pw");
      setBtnLoading(btn, true, t("btn.saving"));
      try {
        const res = await api("/api/admin/password", {
          method: "POST",
          body: { current_password: cur, new_password: next },
        });
        if (res.csrf_token) state.csrfToken = res.csrf_token;
        $("#pw-current").value = "";
        $("#pw-new").value = "";
        $("#pw-confirm").value = "";
        showToast(t("global.pw_updated"), "ok");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        setBtnLoading(btn, false);
      }
    });

    // Backup & Restore
    $("#btn-backup-export").addEventListener("click", async () => {
      try {
        const data = await api("/api/backup");
        const blob = new Blob([JSON.stringify(data, null, 2) + "\n"], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "relay-box-backup.json";
        document.body.append(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showToast(t("global.backup_exported"), "ok");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    $("#btn-backup-import").addEventListener("click", () => {
      const input = $("#backup-file-input");
      input.value = "";
      input.click();
    });
    $("#backup-file-input").addEventListener("change", async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      let parsed;
      try {
        parsed = JSON.parse(await file.text());
      } catch {
        showToast(t("global.backup_invalid"), "error");
        return;
      }
      if (!parsed || typeof parsed !== "object" || parsed.schema_version !== 1 || !parsed.settings) {
        showToast(t("global.backup_invalid"), "error");
        return;
      }
      const ok = await confirmAction(t("global.backup_restore_title"), t("global.backup_restore_body"));
      if (!ok) return;
      const btn = $("#btn-backup-import");
      setBtnLoading(btn, true, t("btn.saving"));
      try {
        const res = await api("/api/backup/restore", { method: "POST", body: { backup: parsed } });
        showToast(t("global.backup_restored"), "ok");
        if (
          typeof res.admin_https_active === "boolean" &&
          res.admin_https_active !== (window.location.protocol === "https:")
        ) {
          stopLogPolling();
          stopTlsJobPolling();
          const targetUrl = `${res.admin_https_active ? "https:" : "http:"}//${window.location.host}${window.location.pathname}${window.location.search}${window.location.hash}`;
          setTimeout(() => {
            window.location.href = targetUrl;
          }, 350);
          return;
        }
        await Promise.all([loadSettings(), loadAuthUsers(), loadStatus(), loadExport(), loadTls()]);
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        setBtnLoading(btn, false);
      }
    });

    // Export
    $("#btn-refresh-export").addEventListener("click", loadExport);
    $("#btn-new-sub").addEventListener("click", () => openSubDialog(null));
    $("#btn-sub-cancel").addEventListener("click", () => $("#sub-dialog").close());
    $("#sub-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errBox = $("#sub-form-error");
      errBox.hidden = true;
      const editId = $("#sub-edit-id").value.trim();
      const name = $("#sub-name").value.trim();
      const includeAuto = $("#sub-include-auto").checked;
      const enabled = $("#sub-enabled").checked;
      const rawExp = $("#sub-expires-at").value.trim();
      const expiresAt = rawExp ? `${rawExp}:00Z` : "";
      const trafficLimitGb = Number($("#sub-traffic-limit").value) || 0;
      const regions = $$("#sub-regions-checklist input[type='checkbox']:checked").map((el) => el.value);
      if (!name) {
        $("#sub-name").focus();
        return;
      }
      if (!includeAuto && !regions.length) {
        errBox.textContent = t("subs.validation_empty");
        errBox.hidden = false;
        return;
      }
      const btn = $("#btn-sub-submit");
      setBtnLoading(btn, true, t("btn.saving"));
      try {
        if (editId) {
          await api(`/api/subscriptions/${encodeURIComponent(editId)}`, {
            method: "PUT",
            body: { name, include_auto: includeAuto, enabled, regions, expires_at: expiresAt, traffic_limit_gb: trafficLimitGb },
          });
          showToast(t("subs.saved_updated", { name }), "ok");
        } else {
          await api("/api/subscriptions", {
            method: "POST",
            body: { name, include_auto: includeAuto, enabled, regions, expires_at: expiresAt, traffic_limit_gb: trafficLimitGb },
          });
          showToast(t("subs.saved_created", { name }), "ok");
        }
        $("#sub-dialog").close();
        await Promise.all([loadExport(), loadStatus()]);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      } finally {
        setBtnLoading(btn, false);
      }
    });
    $("#custom-subs-list").addEventListener("click", async (e) => {
      const btn = e.target.closest("button[data-sub-action]");
      if (!btn) return;
      const act = btn.dataset.subAction;
      const subId = btn.dataset.subId;
      const sub = (state.exportData?.subscriptions || []).find((s) => s.id === subId);
      if (!sub) return;
      const fmt = state.exportFormat || "v2rayn";
      const url = (sub.urls || {})[fmt] || (sub.urls || {}).v2rayn || "";
      const qr = (sub.qr_svgs || {})[fmt] ?? (sub.qr_svgs || {}).v2rayn ?? null;

      if (act === "copy") {
        if (url) copyText(url, t("copy.sub_url"));
      } else if (act === "qr") {
        if (url) openQrModal(sub.name, url, qr);
      } else if (act === "edit") {
        openSubDialog(sub);
      } else if (act === "toggle") {
        setBtnLoading(btn, true);
        try {
          await api(`/api/subscriptions/${encodeURIComponent(subId)}`, {
            method: "PUT",
            body: { enabled: !sub.enabled },
          });
          showToast(t("subs.toggled_toast", { name: sub.name }), "ok");
          await Promise.all([loadExport(), loadStatus()]);
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          setBtnLoading(btn, false);
        }
      } else if (act === "rotate-token") {
        const ok = await confirmAction(
          t("subs.rotate_token_title"),
          t("subs.rotate_token_body", { name: sub.name })
        );
        if (!ok) return;
        try {
          await api(`/api/subscriptions/${encodeURIComponent(subId)}/rotate`, {
            method: "POST",
            body: { target: "token" },
          });
          showToast(t("subs.rotated_token_toast", { name: sub.name }), "ok");
          await loadExport();
        } catch (err) {
          showToast(err.message, "error");
        }
      } else if (act === "rotate-uuids") {
        const ok = await confirmAction(
          t("subs.rotate_uuids_title"),
          t("subs.rotate_uuids_body", { name: sub.name })
        );
        if (!ok) return;
        try {
          await api(`/api/subscriptions/${encodeURIComponent(subId)}/rotate`, {
            method: "POST",
            body: { target: "uuids" },
          });
          showToast(t("subs.rotated_uuids_toast", { name: sub.name }), "ok");
          await Promise.all([loadExport(), loadStatus()]);
        } catch (err) {
          showToast(err.message, "error");
        }
      } else if (act === "delete") {
        const ok = await confirmAction(
          t("subs.delete_title"),
          t("subs.delete_body", { name: sub.name })
        );
        if (!ok) return;
        try {
          await api(`/api/subscriptions/${encodeURIComponent(subId)}`, { method: "DELETE" });
          showToast(t("subs.deleted_toast", { name: sub.name }), "ok");
          await Promise.all([loadExport(), loadStatus()]);
        } catch (err) {
          showToast(err.message, "error");
        }
      }
    });
    $("#export-lan-host").addEventListener("input", renderLanExportRows);
    $("#export-format-tabs").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-export-format]");
      if (!btn) return;
      state.exportFormat = btn.dataset.exportFormat;
      renderExportSubFormat();
    });
    $("#btn-copy-sub-url").addEventListener("click", () => {
      const { url } = activeSubUrlAndQr();
      if (url) copyText(url, t("copy.sub_url"));
    });
    $("#btn-qr-sub-url").addEventListener("click", () => {
      const { url, qr } = activeSubUrlAndQr();
      if (url) openQrModal(t("export.qr_sub_title"), url, qr);
    });
    $("#qr-copy-btn").addEventListener("click", () => {
      if (state.qrCopyValue) copyText(state.qrCopyValue, t("copy.link"));
    });
    $("#export-lan-tbody").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-copy-text]");
      if (btn) copyText(btn.dataset.copyText, t("copy.proxy_url"));
    });
    $("#export-links-list").addEventListener("click", (e) => {
      const copyBtn = e.target.closest("button[data-copy-link]");
      if (copyBtn) {
        const item = state.exportData?.share_links?.[Number(copyBtn.dataset.copyLink)];
        if (item) copyText(item.uri, t("copy.share_link"));
        return;
      }
      const qrBtn = e.target.closest("button[data-qr-link]");
      if (qrBtn) {
        const item = state.exportData?.share_links?.[Number(qrBtn.dataset.qrLink)];
        if (item) openQrModal(item.remark, item.uri, item.qr_svg);
      }
    });

    // Rotation confirmations
    $("#tab-export").addEventListener("click", async (e) => {
      const rotBtn = e.target.closest("button[data-rotate]");
      const userBtn = e.target.closest("button[data-rotate-user]");
      if (!rotBtn && !userBtn) return;

      let payload;
      let label;
      if (rotBtn) {
        const target = rotBtn.dataset.rotate;
        payload = { target };
        label = target === "sub_token" ? t("export.rotate_label_sub_token") : t("export.rotate_label_reality");
      } else {
        const user = userBtn.dataset.rotateUser;
        payload = { target: "user_uuid", user };
        label = t("export.rotate_label_uuid", { user });
      }

      const ok = await confirmAction(
        t("export.rotate_confirm_title", { label }),
        t("export.rotate_confirm_body", { label })
      );
      if (!ok) return;
      try {
        await api("/api/public-inbound/rotate", { method: "POST", body: payload });
        showToast(t("export.rotate_done", { label }), "ok");
        setTimeout(() => {
          loadExport();
          loadStatus();
        }, 800);
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    // TLS & Logs
    $("#btn-refresh-tls").addEventListener("click", loadTls);
    $("#btn-copy-issue-cmd").addEventListener("click", () =>
      copyText($("#tls-issue-cmd").textContent, t("copy.issue_cmd"))
    );
    $("#btn-tls-goto-global").addEventListener("click", () => {
      switchTab("global");
      $("#g-domain").focus();
    });
    const saveTlsPrefs = async (payload, toastMsg) => {
      try {
        await api("/api/tls/auto-renew", { method: "PUT", body: payload });
        if (toastMsg) showToast(toastMsg, "ok");
        await loadTls();
      } catch (err) {
        showToast(err.message, "error");
        await loadTls();
      }
    };
    $("#tls-ca").addEventListener("change", () => {
      const ca = $("#tls-ca").value;
      $("#tls-zerossl-hint").hidden = ca !== "zerossl";
      saveTlsPrefs({ ca });
    });
    $("#tls-wildcard").addEventListener("change", () => {
      saveTlsPrefs({ wildcard: $("#tls-wildcard").checked });
    });
    $("#tls-auto-renew").addEventListener("change", () => {
      const enabled = $("#tls-auto-renew").checked;
      const days = state.lastTls?.renew_before_days || 30;
      saveTlsPrefs(
        { auto_renew: enabled },
        enabled ? t("tls.auto_renew_saved_on", { days }) : t("tls.auto_renew_saved_off")
      );
    });
    $("#tls-sub-https").addEventListener("change", async () => {
      const input = $("#tls-sub-https");
      const enable = input.checked;
      const host = state.lastTls?.domain || window.location.hostname;
      const port = state.lastTls?.sub_port || 20880;
      const confirmed = await confirmAction(
        enable ? t("tls.sub_https_confirm_on_title") : t("tls.sub_https_confirm_off_title"),
        enable
          ? t("tls.sub_https_confirm_on_body", { host, port })
          : t("tls.sub_https_confirm_off_body", { port })
      );
      if (!confirmed) {
        input.checked = !enable;
        return;
      }
      input.disabled = true;
      try {
        await api("/api/tls/auto-renew", {
          method: "PUT",
          body: { sub_https: enable },
        });
        showToast(enable ? t("tls.sub_https_saved_on") : t("tls.sub_https_saved_off"), "ok");
        await Promise.all([loadTls(), loadStatus(), loadExport()]);
      } catch (err) {
        input.checked = !enable;
        showToast(err.message, "error");
      } finally {
        input.disabled = false;
      }
    });
    $("#tls-admin-https").addEventListener("change", async () => {
      const input = $("#tls-admin-https");
      const enable = input.checked;
      const targetUrl = `${enable ? "https:" : "http:"}//${window.location.host}/#tls`;
      const domain = state.lastTls?.domain || window.location.hostname;
      const confirmed = await confirmAction(
        enable ? t("tls.admin_https_confirm_on_title") : t("tls.admin_https_confirm_off_title"),
        enable
          ? t("tls.admin_https_confirm_on_body", { target: targetUrl, domain })
          : t("tls.admin_https_confirm_off_body", { target: targetUrl })
      );
      if (!confirmed) {
        input.checked = !enable;
        return;
      }
      input.disabled = true;
      try {
        await api("/api/tls/auto-renew", {
          method: "PUT",
          body: { admin_https: enable },
        });
        stopLogPolling();
        stopTlsJobPolling();
        showToast(
          enable ? t("tls.admin_https_switching_on") : t("tls.admin_https_switching_off"),
          "ok"
        );
        setTimeout(() => {
          window.location.href = targetUrl;
        }, 350);
      } catch (err) {
        input.checked = !enable;
        showToast(err.message, "error");
      } finally {
        input.disabled = false;
      }
    });
    $("#btn-tls-issue").addEventListener("click", async () => {
      const ca = $("#tls-ca").value;
      const wildcard = $("#tls-wildcard").checked;
      const force = Boolean(state.lastTls?.cert?.installed);
      const btn = $("#btn-tls-issue");
      btn.disabled = true;
      try {
        await api("/api/tls/issue", {
          method: "POST",
          body: { ca, wildcard, force },
        });
        state.lastTlsJobState = "running";
        showToast(t("tls.issue_started"), "ok");
        await loadTls();
      } catch (err) {
        showToast(err.message, "error");
        await loadTls();
      }
    });
    $("#dns-provider").addEventListener("change", (e) => {
      state.selectedDnsProvider = e.target.value;
      if (state.lastTls?.dns) {
        renderDnsProviderFields(state.lastTls.dns, state.selectedDnsProvider);
      }
    });
    $("#dns-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = e.submitter || e.target.querySelector("button[type='submit']");
      const provider = $("#dns-provider").value;
      const credentials = {};
      for (const inp of $$("#dns-fields input[data-dns-env]")) {
        const val = inp.value.trim();
        if (val) credentials[inp.dataset.dnsEnv] = val;
      }
      setBtnLoading(btn, true, t("btn.saving"));
      try {
        await api("/api/tls/dns", {
          method: "PUT",
          body: { provider, credentials },
        });
        state.selectedDnsProvider = provider;
        showToast(t("tls.dns_saved"), "ok");
        await loadTls();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        setBtnLoading(btn, false);
      }
    });
    $("#notifications-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = e.submitter || $("#btn-notify-save");
      setBtnLoading(btn, true, t("btn.saving"));
      try {
        const payload = {
          enabled: $("#notify-enabled").checked,
          cooldown_minutes: Number($("#notify-cooldown").value) || 60,
          events: {
            sync_fallback: $("#notify-ev-sync_fallback").checked,
            sync_failed: $("#notify-ev-sync_failed").checked,
            cert_expiring: $("#notify-ev-cert_expiring").checked,
            cert_renew_failed: $("#notify-ev-cert_renew_failed").checked,
            admin_lockout: $("#notify-ev-admin_lockout").checked,
            sub_governance: $("#notify-ev-sub_governance").checked,
            node_failover: $("#notify-ev-node_failover").checked,
            backup_failed: $("#notify-ev-backup_failed").checked,
            update_available: $("#notify-ev-update_available").checked,
          },
          channels: {
            telegram: {
              enabled: $("#notify-ch-telegram-enabled").checked,
              bot_token: $("#notify-ch-telegram-token").value.trim(),
              chat_id: $("#notify-ch-telegram-chat-id").value.trim(),
            },
            bark: {
              enabled: $("#notify-ch-bark-enabled").checked,
              url: $("#notify-ch-bark-url").value.trim(),
            },
            feishu: {
              enabled: $("#notify-ch-feishu-enabled").checked,
              webhook_url: $("#notify-ch-feishu-url").value.trim(),
            },
            wecom: {
              enabled: $("#notify-ch-wecom-enabled").checked,
              webhook_url: $("#notify-ch-wecom-url").value.trim(),
            },
            dingtalk: {
              enabled: $("#notify-ch-dingtalk-enabled").checked,
              webhook_url: $("#notify-ch-dingtalk-url").value.trim(),
            },
            webhook: {
              enabled: $("#notify-ch-webhook-enabled").checked,
              url: $("#notify-ch-webhook-url").value.trim(),
              bearer_token: $("#notify-ch-webhook-token").value.trim(),
            },
          },
        };
        const res = await api("/api/notifications", { method: "PUT", body: payload });
        state.lastNotifications = res.notifications;
        renderNotifications(res.notifications);
        showToast(t("notify.saved"), "ok");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        setBtnLoading(btn, false);
      }
    });
    $("#btn-notify-test").addEventListener("click", async () => {
      const btn = $("#btn-notify-test");
      setBtnLoading(btn, true, t("btn.testing") || "...");
      try {
        const res = await api("/api/notifications/test", { method: "POST" });
        const entries = Object.entries(res.results || {});
        if (!entries.length) {
          showToast(res.message || t("notify.test_none"), "warn");
        } else if (res.ok) {
          showToast(t("notify.test_ok"), "ok");
        } else {
          const detail = entries
            .filter(([, v]) => !v.ok)
            .map(([k, v]) => `${k}: ${v.error || "failed"}`)
            .join("; ");
          showToast(t("notify.test_partial", { detail }), "error");
        }
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        setBtnLoading(btn, false);
      }
    });
    $("#tls-upload-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = e.submitter || e.target.querySelector("button[type='submit']");
      setBtnLoading(btn, true, t("btn.installing"));
      try {
        const res = await api("/api/tls/upload", {
          method: "PUT",
          body: {
            fullchain_pem: $("#tls-fullchain").value,
            privkey_pem: $("#tls-privkey").value,
          },
        });
        $("#tls-fullchain").value = "";
        $("#tls-privkey").value = "";
        showToast(res.message || t("tls.upload_done"), "ok");
        await Promise.all([loadTls(), loadStatus(), loadExport()]);
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        setBtnLoading(btn, false);
      }
    });

    $("#btn-copy-logs").addEventListener("click", () => {
      if (state.lastLogsText) copyText(state.lastLogsText, t("copy.logs"));
    });
    $("#btn-refresh-logs").addEventListener("click", () => loadLogs({ scrollToBottom: true }));
    $("#btn-refresh-daily")?.addEventListener("click", loadDailyUsage);
    $("#daily-days")?.addEventListener("change", loadDailyUsage);
    $("#btn-refresh-conns")?.addEventListener("click", loadActiveConnections);
    $("#conns-search")?.addEventListener("input", loadActiveConnections);
    $("#connections-disclosure")?.addEventListener("toggle", (e) => {
      if (e.target.open) loadActiveConnections();
    });
    $("#conns-list")?.addEventListener("click", async (e) => {
      const btn = e.target.closest("button[data-close-conn]");
      if (!btn) return;
      try {
        await api(`/api/connections/${encodeURIComponent(btn.dataset.closeConn)}`, { method: "DELETE" });
        await loadActiveConnections();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    $("#btn-refresh-audit")?.addEventListener("click", loadAuditLog);
    $("#audit-disclosure")?.addEventListener("toggle", (e) => {
      if (e.target.open) loadAuditLog();
    });
    $("#btn-metrics-copy")?.addEventListener("click", () => {
      const val = $("#metrics-token-input")?.value || "";
      if (val) copyText(val, "Token");
    });
    $("#btn-metrics-rotate")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/metrics/rotate", { method: "POST", body: {} });
        if ($("#metrics-token-input")) $("#metrics-token-input").value = res.token || "";
        showToast("OK", "ok");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    $("#btn-totp-setup")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/2fa/setup", { method: "POST", body: {} });
        $("#totp-secret-code").textContent = res.secret || "";
        if (res.qr_svg) {
          $("#totp-qr-img").src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(res.qr_svg);
        }
        $("#totp-setup-area").hidden = false;
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    $("#btn-totp-enable")?.addEventListener("click", async () => {
      try {
        const code = $("#totp-verify-code").value.trim();
        const res = await api("/api/2fa/enable", { method: "POST", body: { code } });
        $("#totp-setup-area").hidden = true;
        $("#totp-verify-code").value = "";
        $("#totp-recovery-codes").textContent = (res.recovery_codes || []).join("\n");
        $("#totp-recovery-box").hidden = false;
        await loadTotpStatus();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    $("#btn-totp-disable")?.addEventListener("click", async () => {
      const pw = window.prompt(t("global.pw_current") || "Current password:");
      if (!pw) return;
      try {
        await api("/api/2fa/disable", { method: "POST", body: { password: pw } });
        $("#totp-recovery-box").hidden = true;
        await loadTotpStatus();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    $("#bsync-target")?.addEventListener("change", (e) => updateBsyncTargetFields(e.target.value));
    $("#bsync-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/backup/sync", {
          method: "PUT",
          body: {
            enabled: $("#bsync-enabled").checked,
            interval_hours: Number($("#bsync-interval").value || 24),
            target: $("#bsync-target").value,
            passphrase: $("#bsync-passphrase").value,
            webdav: {
              url: $("#bsync-wd-url").value.trim(),
              username: $("#bsync-wd-user").value.trim(),
              password: $("#bsync-wd-pass").value,
            },
            s3: {
              endpoint: $("#bsync-s3-ep").value.trim(),
              region: $("#bsync-s3-region").value.trim(),
              bucket: $("#bsync-s3-bucket").value.trim(),
              prefix: $("#bsync-s3-prefix").value.trim(),
              access_key: $("#bsync-s3-ak").value.trim(),
              secret_key: $("#bsync-s3-sk").value.trim(),
            },
            telegram: {
              bot_token: $("#bsync-tg-token").value.trim(),
              chat_id: $("#bsync-tg-chat").value.trim(),
            },
          },
        });
        $("#bsync-passphrase").value = "";
        await loadBackupSyncConfig();
        showToast("OK", "ok");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    $("#btn-bsync-now")?.addEventListener("click", async () => {
      try {
        await api("/api/backup/sync/now", { method: "POST", body: {} });
        await loadBackupSyncConfig();
        showToast("OK", "ok");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    $("#log-sse")?.addEventListener("change", (e) => {
      if (e.target.checked) {
        stopLogPolling();
        startLogSse();
      } else {
        stopLogSse();
        if ($("#log-auto")?.checked) startLogPolling();
      }
    });
    document.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-sub-action='copy-portal']");
      if (btn && btn.dataset.portalUrl) copyText(btn.dataset.portalUrl, "Portal URL");
    });
    $("#log-tail").addEventListener("change", () => loadLogs({ scrollToBottom: true }));
    let logFilterTimer = null;
    $("#log-filter").addEventListener("input", () => {
      clearTimeout(logFilterTimer);
      logFilterTimer = setTimeout(() => loadLogs({ scrollToBottom: true }), 200);
    });
    $("#log-auto").addEventListener("change", () => {
      if ($("#log-auto").checked) {
        loadLogs({ scrollToBottom: true });
        startLogPolling();
      } else {
        stopLogPolling();
      }
    });

    // Version & Update Dialog
    const openVersionModal = () => {
      const dialog = $("#version-dialog");
      if (state.versionInfo) {
        renderVersionUi();
      } else {
        loadVersion({ silent: true });
      }
      if (!dialog.open) dialog.showModal();
    };
    $("#btn-version-info").addEventListener("click", openVersionModal);
    $("#version-update-badge").addEventListener("click", openVersionModal);
    $("#btn-version-recheck").addEventListener("click", async () => {
      const btn = $("#btn-version-recheck");
      setBtnLoading(btn, true, t("version.rechecking"));
      try {
        await loadVersion({ force: true, silent: false });
      } finally {
        setBtnLoading(btn, false);
      }
    });
    $("#btn-version-ignore").addEventListener("click", () => {
      const info = state.versionInfo;
      if (!info || !info.latest_version) return;
      const latest = info.latest_version;
      if (getIgnoredVersion() === latest) {
        setIgnoredVersion("");
        showToast(t("version.unignored_toast", { version: latest }), "ok");
      } else {
        setIgnoredVersion(latest);
        showToast(t("version.ignored_toast", { version: latest }), "ok");
      }
      renderVersionUi();
    });
    $("#version-upgrade-list").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-copy-cmd]");
      if (!btn) return;
      copyText(btn.dataset.copyCmd, t("version.copy_cmd"));
    });
  }

  /* ================= Version & Update ================= */
  function getIgnoredVersion() {
    try {
      return localStorage.getItem("relay-ignored-version") || "";
    } catch {
      return "";
    }
  }

  function setIgnoredVersion(version) {
    try {
      if (version) localStorage.setItem("relay-ignored-version", version);
      else localStorage.removeItem("relay-ignored-version");
    } catch {
      /* ignore storage errors */
    }
  }

  async function loadVersion({ force = false, silent = true } = {}) {
    try {
      const path = force ? "/api/version?force=1" : "/api/version";
      const data = await api(path);
      state.versionInfo = data;
      renderVersionUi();
      if (!silent) {
        if (!data.update_check_enabled) {
          showToast(t("version.recheck_ok_disabled"), "ok");
        } else if (data.error) {
          showToast(t("version.recheck_fail", { error: data.error }), "error");
        } else if (data.no_release) {
          showToast(t("version.recheck_ok_none"), "ok");
        } else if (data.has_update && data.latest_version) {
          showToast(t("version.recheck_ok_update", { latest: data.latest_version }), "ok");
        } else {
          showToast(t("version.recheck_ok_latest"), "ok");
        }
      }
      return data;
    } catch (err) {
      if (!silent) showToast(t("version.recheck_fail", { error: err.message }), "error");
      return null;
    }
  }

  const ALLOWED_RELEASE_LINK_PREFIX = "https://github.com/Alioth1017/relay-box/";

  function appendInlineMarkdown(parent, text) {
    const src = String(text || "");
    const tokenRe = /(\*\*([^*\n]+)\*\*|`([^`\n]+)`|\[([^\]\n]+)\]\(([^)\s]+)\))/g;
    let lastIndex = 0;
    let match;
    while ((match = tokenRe.exec(src)) !== null) {
      if (match.index > lastIndex) {
        parent.appendChild(document.createTextNode(src.slice(lastIndex, match.index)));
      }
      if (match[2] !== undefined) {
        const strong = document.createElement("strong");
        strong.textContent = match[2];
        parent.appendChild(strong);
      } else if (match[3] !== undefined) {
        const code = document.createElement("code");
        code.className = "rn-inline-code mono";
        code.textContent = match[3];
        parent.appendChild(code);
      } else if (match[4] !== undefined && match[5] !== undefined) {
        const href = match[5];
        if (href.startsWith(ALLOWED_RELEASE_LINK_PREFIX)) {
          const link = document.createElement("a");
          link.className = "rn-link";
          link.href = href;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.textContent = match[4];
          parent.appendChild(link);
        } else {
          parent.appendChild(document.createTextNode(match[4]));
        }
      }
      lastIndex = tokenRe.lastIndex;
    }
    if (lastIndex < src.length) {
      parent.appendChild(document.createTextNode(src.slice(lastIndex)));
    }
  }

  function renderSafeReleaseNotes(container, markdownText) {
    container.replaceChildren();
    const lines = String(markdownText || "").replace(/\r\n?/g, "\n").split("\n");
    let currentList = null;
    let inFence = false;
    let fenceLines = [];

    const flushList = () => {
      currentList = null;
    };
    const flushFence = () => {
      const pre = document.createElement("pre");
      pre.className = "rn-code mono";
      const code = document.createElement("code");
      code.textContent = fenceLines.join("\n");
      pre.appendChild(code);
      container.appendChild(pre);
      fenceLines = [];
    };

    for (const rawLine of lines) {
      if (rawLine.trimStart().startsWith("```")) {
        flushList();
        if (inFence) {
          flushFence();
          inFence = false;
        } else {
          inFence = true;
        }
        continue;
      }
      if (inFence) {
        fenceLines.push(rawLine);
        continue;
      }
      const trimmed = rawLine.trim();
      if (!trimmed) {
        flushList();
        continue;
      }
      if (/^---+$/.test(trimmed)) {
        flushList();
        const hr = document.createElement("hr");
        hr.className = "rn-hr";
        container.appendChild(hr);
        continue;
      }
      const headingMatch = /^(#{2,3})\s+(.+)$/.exec(trimmed);
      if (headingMatch) {
        flushList();
        const level = headingMatch[1].length === 2 ? "h4" : "h5";
        const heading = document.createElement(level);
        heading.className = "rn-heading";
        appendInlineMarkdown(heading, headingMatch[2].trim());
        container.appendChild(heading);
        continue;
      }
      const listMatch = /^[-*]\s+(.+)$/.exec(trimmed);
      if (listMatch) {
        if (!currentList) {
          currentList = document.createElement("ul");
          currentList.className = "rn-list";
          container.appendChild(currentList);
        }
        const li = document.createElement("li");
        appendInlineMarkdown(li, listMatch[1]);
        currentList.appendChild(li);
        continue;
      }
      flushList();
      const p = document.createElement("p");
      p.className = "rn-p";
      appendInlineMarkdown(p, trimmed);
      container.appendChild(p);
    }

    if (inFence && fenceLines.length > 0) {
      flushFence();
    }
  }

  function renderVersionUi() {
    const info = state.versionInfo;
    if (!info) return;

    const current = info.current_version || "--";
    const latest = info.latest_version || "";
    const sb = info.sing_box_version || "";
    const ignored = getIgnoredVersion();

    $("#sidebar-version-text").textContent = sb ? `${current} · sb ${sb}` : current;

    const badge = $("#version-update-badge");
    const showBadge = Boolean(info.has_update && latest && latest !== ignored);
    badge.hidden = !showBadge;
    if (showBadge) {
      badge.textContent = `${latest} ↑`;
      badge.title = t("version.badge_title", { version: latest });
    }

    const banner = $("#version-status-banner");
    const statusText = $("#version-status-text");
    banner.classList.remove("callout-info", "callout-ok", "callout-warn");
    if (!info.update_check_enabled) {
      banner.classList.add("callout-info");
      statusText.textContent = t("version.status_disabled");
    } else if (info.error) {
      banner.classList.add("callout-warn");
      statusText.textContent = t("version.status_error", { error: info.error });
    } else if (info.no_release) {
      banner.classList.add("callout-info");
      statusText.textContent = t("version.status_no_release");
    } else if (info.has_update && latest) {
      banner.classList.add("callout-info");
      statusText.textContent = t("version.status_update", { current, latest });
    } else {
      banner.classList.add("callout-ok");
      statusText.textContent = t("version.status_latest", { current });
    }

    const publishedText = info.published_at
      ? (() => {
          const dt = new Date(info.published_at);
          if (Number.isNaN(dt.getTime())) return info.published_at;
          const locale = state.lang === "en" ? "en-US" : "zh-CN";
          return dt.toLocaleDateString(locale);
        })()
      : "--";

    const modeLabel = info.deploy_mode === "docker"
      ? t("version.mode_docker")
      : t("version.mode_baremetal");

    const metaItems = [
      [t("version.label_current"), current, true],
      [t("version.label_latest"), latest || "--", true],
      [t("version.label_singbox"), sb || "--", true],
      [t("version.label_mode"), modeLabel, false],
      [t("version.label_published"), publishedText, false],
    ];
    $("#version-meta-grid").innerHTML = metaItems
      .map(
        ([label, val, mono]) => `
        <div class="version-meta-item">
          <dt>${escapeHtml(label)}</dt>
          <dd class="${mono ? "mono" : ""}">${escapeHtml(val)}</dd>
        </div>`
      )
      .join("");

    const notesWrap = $("#version-notes-wrap");
    const notesText = $("#version-notes-text");
    if (info.release_notes) {
      notesWrap.hidden = false;
      renderSafeReleaseNotes(notesText, info.release_notes);
    } else {
      notesWrap.hidden = true;
      notesText.replaceChildren();
    }

    const commands = info.deploy_mode === "docker"
      ? [
          {
            label: t("version.upgrade_docker_ghcr"),
            cmd: "docker compose -f docker-compose.ghcr.yml pull && docker compose -f docker-compose.ghcr.yml up -d",
          },
          {
            label: t("version.upgrade_docker_local"),
            cmd: "git pull && docker compose up -d --build",
          },
        ]
      : [
          {
            label: t("version.upgrade_baremetal"),
            cmd: "git pull && ./scripts/baremetal.sh install && ./scripts/baremetal.sh restart",
          },
        ];

    $("#version-upgrade-list").innerHTML = commands
      .map(
        (item) => `
        <div class="upgrade-cmd-item">
          <div class="upgrade-cmd-head">
            <span class="upgrade-cmd-label">${escapeHtml(item.label)}</span>
            <button type="button" class="btn btn-ghost btn-sm" data-copy-cmd="${escapeHtml(item.cmd)}">${escapeHtml(t("tls.copy"))}</button>
          </div>
          <code class="upgrade-cmd-code mono">${escapeHtml(item.cmd)}</code>
        </div>`
      )
      .join("");

    const ignoreBtn = $("#btn-version-ignore");
    if (info.has_update && latest) {
      ignoreBtn.hidden = false;
      ignoreBtn.textContent = ignored === latest ? t("version.unignore") : t("version.ignore");
    } else {
      ignoreBtn.hidden = true;
    }

    const link = $("#version-release-link");
    const safeUrl =
      typeof info.release_url === "string" &&
      info.release_url.startsWith("https://github.com/Alioth1017/relay-box/")
        ? info.release_url
        : "https://github.com/Alioth1017/relay-box/releases";
    link.href = safeUrl;
  }

  async function init() {
    state.lastLogsEmpty = "empty";
    bindEvents();
    try {
      const me = await api("/api/me");
      state.setupMode = !!me.setup_mode;
      state.passwordSource = me.password_source || "file";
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

  init();
})();
