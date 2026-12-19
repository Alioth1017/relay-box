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

  const state = {
    csrfToken: "",
    setupMode: false,
    activeTab: "dashboard",
    settings: null,
    originalPorts: null,
    regionsDirty: false,
    authUsers: [],
    exportData: null,
    lastStatus: null,
    lastDoctor: null,
    lastTls: null,
    lastLogsEmpty: null,
    logTimer: null,
    qrCopyValue: "",
    themePref: localStorage.getItem("relay-theme") || "auto",
    lang: window.RELAY_I18N.detectInitialLang(),
  };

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

    const switchLabel = t("lang.switch_label");
    const switchTitle = t("lang.switch_title");
    for (const btn of [$("#btn-login-lang"), $("#btn-lang-toggle")]) {
      if (btn) {
        btn.textContent = switchLabel;
        btn.setAttribute("title", switchTitle);
      }
    }

    applyTheme(state.themePref);

    if (state.lastStatus) renderStatus(state.lastStatus);
    if (state.lastDoctor) renderDoctorResults(state.lastDoctor);
    if (state.settings) renderRegions();
    renderAuthUsers();
    if (state.exportData) renderExport(state.exportData);
    if (state.lastTls) renderTls(state.lastTls);
    if (state.lastLogsEmpty === "empty") {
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
      $("#btn-theme-toggle").textContent = t("topbar.theme_auto");
    } else if (pref === "dark") {
      root.setAttribute("data-theme", "dark");
      $("#btn-theme-toggle").textContent = t("topbar.theme_dark");
    } else {
      root.setAttribute("data-theme", "light");
      $("#btn-theme-toggle").textContent = t("topbar.theme_light");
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
      throw new Error(data.error || t("err.request_failed", { status: res.status }));
    }
    return data;
  }

  function showLogin(setupMode) {
    state.setupMode = !!setupMode;
    stopLogPolling();
    $("#app-shell").hidden = true;
    $("#login-view").hidden = false;
    $("#login-setup-banner").hidden = !setupMode;
    $("#login-api-error").hidden = true;
    $("#login-password").focus();
  }

  async function showApp() {
    $("#login-view").hidden = true;
    $("#app-shell").hidden = false;
    $("#setup-alert").hidden = !state.setupMode;
    await Promise.all([loadStatus(), loadSettings(), loadAuthUsers(), loadExport(), loadTls()]);
    if (state.setupMode) {
      switchTab("regions");
    } else {
      switchTab(state.activeTab);
    }
  }

  function switchTab(tab) {
    state.activeTab = tab;
    $$(".nav-item").forEach((btn) => btn.classList.toggle("active", btn.dataset.tab === tab));
    $$(".tab-panel").forEach((panel) => {
      const match = panel.id === `tab-${tab}`;
      panel.hidden = !match;
      panel.classList.toggle("active", match);
    });
    $("#sidebar").classList.remove("open");

    if (tab === "dashboard") loadStatus();
    if (tab === "export") loadExport();
    if (tab === "tls") {
      loadTls();
      loadLogs();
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
    $("#sidebar-pids").textContent =
      `sup:${data.supervisor_pid || "-"} · sb:${data.sing_box_pid || "-"} · sub:${data.sub_server_pid || "-"}`;

    const openCount = (data.ports || []).filter((p) => p.open).length;
    $("#kpi-ports").textContent = `${openCount}/${(data.ports || []).length}`;
    $("#kpi-ports-detail").textContent = t("dashboard.kpi_ports_detail", { count: data.region_count || 0 });

    if (data.cert?.installed) {
      const d = data.cert.days_left;
      $("#kpi-cert").textContent = d !== null ? t("dashboard.kpi_cert_days", { days: d }) : t("dashboard.kpi_cert_installed");
      $("#kpi-cert-detail").textContent = `HTTPS · ${data.cert.not_after || ""}`;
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
      $("#kpi-sync-detail").textContent = fallback;
    } else {
      $("#kpi-sync").textContent = "--";
      $("#kpi-sync-detail").textContent = t("dashboard.kpi_sync_waiting");
    }

    // Upstreams table
    const upstreams = data.upstreams || [];
    $("#upstreams-count").textContent = t("dashboard.upstreams_count", { count: upstreams.length });
    const tbody = $("#upstreams-tbody");
    if (!upstreams.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">${escapeHtml(t("dashboard.upstreams_empty"))}</td></tr>`;
    } else {
      tbody.innerHTML = upstreams
        .map(
          (u) => `
        <tr>
          <th class="mono">${escapeHtml(u.tag)}</th>
          <td>${escapeHtml(u.remark)}</td>
          <td class="mono">${u.lan_port ? `:${escapeHtml(u.lan_port)}` : "-"}</td>
          <td><span class="badge">${escapeHtml(u.protocol)}</span></td>
          <td class="mono">${escapeHtml(u.server)}:${escapeHtml(u.server_port)}</td>
        </tr>`
        )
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
            <div class="mono" style="font-weight:600">:${escapeHtml(p.port)}</div>
            <div class="muted" style="font-size:0.72rem">${escapeHtml(p.label)}</div>
          </div>
          <span class="badge ${p.open ? "badge-ok" : "badge-fail"}">${p.open ? "OPEN" : "DOWN"}</span>
        </div>`
        )
        .join("");
    }
  }

  async function loadStatus() {
    try {
      const data = await api("/api/status");
      renderStatus(data);
    } catch (err) {
      showToast(err.message, "error");
    }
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
    }
  }

  /* ================= Settings & Regions ================= */
  async function loadSettings() {
    const data = await api("/api/settings");
    state.settings = structuredClone(data.settings);
    state.originalPorts = {
      public_vless_port: state.settings.public_vless_port,
      sub_port: state.settings.sub_port,
      lan_auto_port: state.settings.lan_auto_port,
    };
    state.regionsDirty = false;
    $("#regions-dirty-bar").hidden = true;
    $("#regions-save-error").hidden = true;
    $("#global-save-error").hidden = true;
    renderRegions();
    populateGlobalForm();
  }

  function markRegionsDirty() {
    state.regionsDirty = true;
    $("#regions-dirty-bar").hidden = false;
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

        return `
        <article class="region-card" data-idx="${idx}">
          <div class="region-card-head">
            <div style="display:flex;align-items:center;gap:0.5rem;">
              <span class="badge mono">#${idx + 1}</span>
              <strong>${escapeHtml(r.remark || r.tag || t("regions.new_name"))}</strong>
              <span class="muted mono">:${escapeHtml(r.lan_port)}</span>
            </div>
            <div class="head-actions">
              <button type="button" class="btn btn-secondary btn-sm" data-action="preview" data-idx="${idx}">${escapeHtml(t("regions.preview"))}</button>
              <button type="button" class="btn btn-danger-outline btn-sm" data-action="delete" data-idx="${idx}">${escapeHtml(t("regions.delete"))}</button>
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

          <div class="field" style="margin-top:0.65rem;">
            <label>${escapeHtml(t("regions.field_sub_url"))}</label>
            <div class="input-group">
              <input type="password" class="mono" data-field="sub_url" data-idx="${idx}" value="${escapeHtml(r.sub_url || "")}" placeholder="${escapeHtml(t("regions.field_sub_url_placeholder"))}">
              <button type="button" class="btn btn-ghost btn-sm" data-action="toggle-secret" data-idx="${idx}">${escapeHtml(t("regions.show"))}</button>
            </div>
          </div>

          <div class="field" style="margin-top:0.5rem;">
            <label>${escapeHtml(t("regions.proto_priority"))}</label>
            <div class="proto-list">${protoChips}</div>
          </div>

          <details class="advanced-box">
            <summary>${escapeHtml(t("regions.advanced_summary"))}</summary>
            <div class="form-grid" style="margin-top:0.65rem;">
              <div class="field">
                <label>${escapeHtml(t("regions.field_node_regex"))}</label>
                <input type="text" class="mono" data-field="node_regex" data-idx="${idx}" value="${escapeHtml(r.node_regex || "")}" placeholder="${escapeHtml(t("regions.field_node_regex_placeholder"))}">
              </div>
              <div class="field">
                <label>${escapeHtml(t("regions.field_exclude_regex"))}</label>
                <input type="text" class="mono" data-field="exclude_regex" data-idx="${idx}" value="${escapeHtml(r.exclude_regex ?? DEFAULT_EXCLUDE_REGEX)}">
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
    $("#g-sync-interval").value = s.sync_interval_minutes ?? 60;
    $("#g-fetch-timeout").value = s.fetch_timeout_seconds ?? 15;
    $("#g-fetch-ua").value = s.fetch_user_agent || "v2rayN/7.0";
    $("#g-fetch-proxy").value = s.fetch_proxy || "";
    $("#g-default-sub-url").value = s.default_sub_url || "";
    $("#g-default-exclude").value = s.default_exclude_regex ?? DEFAULT_EXCLUDE_REGEX;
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
    s.sync_interval_minutes = Number($("#g-sync-interval").value);
    s.fetch_timeout_seconds = Number($("#g-fetch-timeout").value);
    s.fetch_user_agent = $("#g-fetch-ua").value.trim() || "v2rayN/7.0";
    s.fetch_proxy = $("#g-fetch-proxy").value.trim();
    s.default_sub_url = $("#g-default-sub-url").value.trim();
    s.default_exclude_regex = $("#g-default-exclude").value;
    return s;
  }

  async function saveSettings(candidateSettings, errorBoxEl = $("#regions-save-error"), submitBtn = null) {
    errorBoxEl.hidden = true;
    const regionSaveBtn = $("#btn-save-regions");
    const globalSaveBtn = $("#global-form button[type='submit']");
    const prevRegionDisabled = regionSaveBtn.disabled;
    const prevGlobalDisabled = globalSaveBtn.disabled;
    regionSaveBtn.disabled = true;
    globalSaveBtn.disabled = true;
    if (submitBtn) submitBtn.disabled = true;
    try {
      const res = await api("/api/settings", {
        method: "PUT",
        body: { settings: candidateSettings },
      });
      state.settings = candidateSettings;
      state.regionsDirty = false;
      $("#regions-dirty-bar").hidden = true;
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
          loadExport();
        }, 1200);
      } else {
        await Promise.all([loadStatus(), loadExport()]);
      }
      await loadSettings();
    } catch (err) {
      errorBoxEl.textContent = err.message;
      errorBoxEl.hidden = false;
      showToast(t("save.failed"), "error");
    } finally {
      regionSaveBtn.disabled = prevRegionDisabled;
      globalSaveBtn.disabled = prevGlobalDisabled;
      if (submitBtn) submitBtn.disabled = false;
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
              <td>${badge}</td>
              <td><span class="badge">${escapeHtml(c.protocol)}</span></td>
              <td>${escapeHtml(c.remark)}</td>
              <td class="mono">${escapeHtml(c.server)}:${escapeHtml(c.server_port)}</td>
            </tr>`;
        })
        .join("");

      body.innerHTML = `${summary}
        <div tabindex="0" role="region" aria-label="${escapeHtml(t("preview.table_aria"))}" class="table-wrapper">
          <table class="data-table">
            <thead>
              <tr><th>${escapeHtml(t("preview.col_status"))}</th><th>${escapeHtml(t("preview.col_proto"))}</th><th>${escapeHtml(t("preview.col_remark"))}</th><th>${escapeHtml(t("preview.col_addr"))}</th></tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
    } catch (err) {
      body.innerHTML = `<div class="callout callout-danger"><strong>${escapeHtml(t("preview.failed"))}</strong><span>${escapeHtml(err.message)}</span></div>`;
    }
  }

  /* ================= LAN Auth ================= */
  async function loadAuthUsers() {
    try {
      const data = await api("/api/auth");
      state.authUsers = Array.isArray(data.users) ? data.users : [];
      renderAuthUsers();
    } catch (err) {
      showToast(err.message, "error");
    }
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
  function renderExport(data) {
    state.exportData = data;
    const ready = !!data.ready;
    $("#export-not-ready").hidden = ready;
    $("#export-content").hidden = !ready;
    if (!ready) return;

    $("#export-sub-url").textContent = data.public_sub_url || "--";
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

    $("#export-links-list").innerHTML = (data.share_links || [])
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
        <div class="share-link-uri mono">${escapeHtml(item.uri)}</div>
      </div>`
      )
      .join("");

    $("#rotate-uuid-buttons").innerHTML = (pi.users || [])
      .map(
        (u) => `<button type="button" class="btn btn-ghost btn-sm" data-rotate-user="${escapeHtml(u)}">${escapeHtml(t("export.rotate_uuid_btn", { user: u }))}</button>`
      )
      .join("");
  }

  async function loadExport() {
    try {
      const data = await api("/api/export");
      renderExport(data);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function renderLanExportRows() {
    const tbody = $("#export-lan-tbody");
    const host = ($("#export-lan-host").value || location.hostname || "127.0.0.1").trim();
    const list = state.exportData?.lan_proxies || [];
    tbody.innerHTML = list
      .map((p) => {
        const authPrefix = p.username ? `${encodeURIComponent(p.username)}:${encodeURIComponent(p.password)}@` : "";
        const socksUrl = `socks5h://${authPrefix}${host}:${p.port}`;
        return `
          <tr>
            <td><strong>${escapeHtml(p.remark)}</strong> <span class="badge mono">${escapeHtml(p.tag)}</span></td>
            <td class="mono">:${escapeHtml(p.port)}</td>
            <td class="mono" style="word-break:break-all;font-size:0.78rem">${escapeHtml(socksUrl)}</td>
            <td><button type="button" class="btn btn-secondary btn-sm" data-copy-text="${escapeHtml(socksUrl)}">${escapeHtml(t("export.copy"))}</button></td>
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
      container.innerHTML = svgHtml;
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
      dl.innerHTML = `
        <dt>${escapeHtml(t("tls.detail_status"))}</dt><dd><span class="badge badge-ok">${escapeHtml(t("tls.detail_https_on"))}</span> ${cert.days_left !== null ? escapeHtml(t("tls.detail_days_left", { days: cert.days_left })) : ""}</dd>
        <dt>Subject</dt><dd class="mono">${escapeHtml(cert.subject || "-")}</dd>
        <dt>Issuer</dt><dd class="mono">${escapeHtml(cert.issuer || "-")}</dd>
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
    const ali = data.alidns || {};
    $("#alidns-status").textContent = ali.configured
      ? t("tls.alidns_configured", { masked: ali.ali_key_masked })
      : t("tls.alidns_missing");
  }

  async function loadTls() {
    try {
      const data = await api("/api/tls");
      renderTls(data);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function loadLogs() {
    const q = encodeURIComponent($("#log-filter").value.trim());
    const tail = encodeURIComponent($("#log-tail").value || "200");
    try {
      const data = await api(`/api/logs?tail=${tail}&q=${q}`);
      const el = $("#log-output");
      if ((data.lines || []).length) {
        state.lastLogsEmpty = null;
        el.textContent = data.lines.join("\n");
      } else {
        state.lastLogsEmpty = "no_match";
        el.textContent = t("tls.logs_no_match");
      }
      el.scrollTop = el.scrollHeight;
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function startLogPolling() {
    stopLogPolling();
    state.logTimer = setInterval(() => {
      if (state.activeTab === "tls" && $("#log-auto").checked) loadLogs();
    }, 3000);
  }

  function stopLogPolling() {
    if (state.logTimer) {
      clearInterval(state.logTimer);
      state.logTimer = null;
    }
  }

  /* ================= Event Binding ================= */
  function bindEvents() {
    applyLanguage(state.lang);
    setupDialogFallbacks();
    setupAriaValidation();

    // Language switch
    const toggleLang = () => applyLanguage(state.lang === "zh-CN" ? "en" : "zh-CN");
    $("#btn-login-lang").addEventListener("click", toggleLang);
    $("#btn-lang-toggle").addEventListener("click", toggleLang);

    // Theme cycle
    $("#btn-theme-toggle").addEventListener("click", () => {
      const order = ["auto", "dark", "light"];
      const next = order[(order.indexOf(state.themePref) + 1) % order.length];
      applyTheme(next);
    });

    // Mobile drawer
    $("#menu-toggle").addEventListener("click", () => $("#sidebar").classList.add("open"));
    $("#sidebar-close").addEventListener("click", () => $("#sidebar").classList.remove("open"));

    // Navigation tabs
    $$(".nav-item").forEach((btn) =>
      btn.addEventListener("click", () => switchTab(btn.dataset.tab))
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
        const res = await api("/api/login", {
          method: "POST",
          body: { password: pwInput.value },
        });
        state.csrfToken = res.csrf_token;
        state.setupMode = !!res.setup_mode;
        pwInput.value = "";
        await showApp();
      } catch (err) {
        const box = $("#login-api-error");
        box.textContent = err.message;
        box.hidden = false;
      } finally {
        $("#login-submit").disabled = false;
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
      btn.disabled = true;
      try {
        const res = await api("/api/sync", { method: "POST", body: {} });
        showToast(res.reloaded ? t("sync.ok_reloaded") : t("sync.ok_unchanged"), "ok");
        await loadStatus();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });
    $("#btn-doctor-now").addEventListener("click", runDoctor);
    $("#btn-run-doctor").addEventListener("click", runDoctor);
    $("#btn-refresh-status").addEventListener("click", loadStatus);

    // Regions editing delegation
    $("#btn-add-region").addEventListener("click", () => {
      const idx = (state.settings.regions || []).length + 1;
      state.settings.regions.push({
        tag: `region${idx}`,
        remark: t("regions.default_remark", { idx }),
        lan_port: nextFreeLanPort(),
        sub_url: "",
        protocols: [...ALL_PROTOCOLS],
        node_regex: "",
        exclude_regex: DEFAULT_EXCLUDE_REGEX,
      });
      markRegionsDirty();
      renderRegions();
    });

    $("#btn-save-regions").addEventListener("click", () => {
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
      state.settings.regions[idx][field] = field === "lan_port" ? Number(el.value) : el.value;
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

      if (action === "preview") {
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
    ["#g-vless-port", "#g-sub-port", "#g-auto-port"].forEach((sel) =>
      $(sel).addEventListener("input", checkPortChangedWarning)
    );
    $("#global-form").addEventListener("submit", (e) => {
      e.preventDefault();
      if (!e.target.checkValidity()) {
        e.target.reportValidity();
        return;
      }
      const merged = readGlobalIntoSettings();
      saveSettings(merged, $("#global-save-error"), e.submitter || null);
    });

    // Auth users
    $("#btn-add-auth-user").addEventListener("click", () => {
      state.authUsers.push({ username: `user${state.authUsers.length + 1}`, password: randomPassword(20) });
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
      }
    });

    // Export
    $("#btn-refresh-export").addEventListener("click", loadExport);
    $("#export-lan-host").addEventListener("input", renderLanExportRows);
    $("#btn-copy-sub-url").addEventListener("click", () => {
      if (state.exportData?.public_sub_url) copyText(state.exportData.public_sub_url, t("copy.sub_url"));
    });
    $("#btn-qr-sub-url").addEventListener("click", () => {
      if (state.exportData?.public_sub_url) {
        openQrModal(t("export.qr_sub_title"), state.exportData.public_sub_url, state.exportData.public_sub_qr_svg);
      }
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
    $("#alidns-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/tls/alidns", {
          method: "PUT",
          body: {
            ali_key: $("#ali-key").value.trim(),
            ali_secret: $("#ali-secret").value.trim(),
          },
        });
        $("#ali-key").value = "";
        $("#ali-secret").value = "";
        showToast(t("tls.alidns_saved"), "ok");
        await loadTls();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    $("#tls-upload-form").addEventListener("submit", async (e) => {
      e.preventDefault();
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
      }
    });

    $("#btn-refresh-logs").addEventListener("click", loadLogs);
    $("#log-tail").addEventListener("change", loadLogs);
    let logFilterTimer = null;
    $("#log-filter").addEventListener("input", () => {
      clearTimeout(logFilterTimer);
      logFilterTimer = setTimeout(loadLogs, 200);
    });
    $("#log-auto").addEventListener("change", () => {
      if ($("#log-auto").checked) {
        loadLogs();
        startLogPolling();
      } else {
        stopLogPolling();
      }
    });
  }

  async function init() {
    state.lastLogsEmpty = "empty";
    bindEvents();
    try {
      const me = await api("/api/me");
      state.setupMode = !!me.setup_mode;
      if (me.authenticated) {
        state.csrfToken = me.csrf_token || "";
        await showApp();
      } else {
        showLogin(me.setup_mode);
      }
    } catch {
      showLogin(false);
    }
  }

  init();
})();
