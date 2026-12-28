import {
  $,
  $$,
  api,
  confirmAction,
  copyText,
  escapeHtml,
  formatBytesHuman,
  hooks,
  runDeduped,
  setBtnLoading,
  showToast,
  state,
  t,
} from "./core.mjs";
import { loadStatus } from "./dashboard.mjs";
import { loadExport } from "./export.mjs";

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
  for (const k of ["sync_fallback", "sync_failed", "cert_expiring", "cert_renew_failed", "admin_lockout", "sub_governance", "sub_ip_limit", "node_failover", "backup_failed", "update_available"]) {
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
  const tgOpsEn = $("#notify-tg-bot-ops-enabled");
  if (tgOpsEn) tgOpsEn.checked = Boolean(ch.telegram?.bot_ops_enabled);
  const tgAllowed = $("#notify-tg-allowed-chat-ids");
  if (tgAllowed) {
    tgAllowed.value = Array.isArray(ch.telegram?.allowed_chat_ids)
      ? ch.telegram.allowed_chat_ids.join(", ")
      : "";
  }
  setMaskPlaceholder(
    "#notify-tg-bot-ops-token",
    ch.telegram?.has_bot_ops_token,
    ch.telegram?.bot_ops_token_masked || ""
  );
  const tgClearOps = $("#notify-tg-clear-bot-ops-token");
  const tgOpsTok = $("#notify-tg-bot-ops-token");
  if (tgClearOps) tgClearOps.checked = false;
  if (tgOpsTok) tgOpsTok.disabled = false;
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
  const remoteSec = $("#bsync-remote-section");
  if (remoteSec) remoteSec.hidden = tVal === "telegram";
  const remoteNote = $("#bsync-remote-note");
  const remoteList = $("#bsync-remote-list");
  if (remoteNote) {
    remoteNote.hidden = true;
    remoteNote.textContent = "";
  }
  if (remoteList) {
    remoteList.hidden = true;
    remoteList.innerHTML = "";
  }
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

function bindTlsAndOpsEvents() {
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
  let pendingEncryptedBackup = null;
  let pendingRemoteFilename = null;
  let decryptVerified = false;

  const isEncryptedBackupEnvelope = (parsed) =>
    Boolean(parsed && typeof parsed === "object" && parsed.v === 1 && parsed.alg && parsed.ct);

  const handleBackupRestoreSuccess = async (res) => {
    showToast(t("global.backup_restored"), "ok");
    if (
      typeof res.admin_https_active === "boolean" &&
      res.admin_https_active !== (window.location.protocol === "https:")
    ) {
      if (state.authMode === "desktop") {
        showToast(t("tls.desktop_scheme_redirect_skipped"), "warn");
        await Promise.all([hooks.loadSettings(), hooks.loadAuthUsers(), loadStatus(), loadExport(), loadTls()]);
        return;
      }
      stopLogPolling();
      stopTlsJobPolling();
      const targetUrl = `${res.admin_https_active ? "https:" : "http:"}//${window.location.host}${window.location.pathname}${window.location.search}${window.location.hash}`;
      setTimeout(() => {
        window.location.href = targetUrl;
      }, 350);
      return;
    }
    await Promise.all([hooks.loadSettings(), hooks.loadAuthUsers(), loadStatus(), loadExport(), loadTls()]);
  };

  const resetDecryptPreview = () => {
    decryptVerified = false;
    const errBox = $("#backup-decrypt-error");
    const sumBox = $("#backup-decrypt-summary");
    const confirmBtn = $("#btn-backup-decrypt-confirm");
    if (errBox) {
      errBox.hidden = true;
      errBox.textContent = "";
    }
    if (sumBox) {
      sumBox.hidden = true;
      sumBox.innerHTML = "";
    }
    if (confirmBtn) confirmBtn.disabled = true;
  };

  const openBackupDecryptDialog = (parsed, filename, { remote = false } = {}) => {
    const dialog = $("#backup-decrypt-dialog");
    if (!dialog) {
      showToast(t("global.backup_invalid"), "error");
      return;
    }
    pendingEncryptedBackup = remote ? null : parsed;
    pendingRemoteFilename = remote ? String(filename || "").trim() : null;
    const titleEl = $("#backup-decrypt-title");
    if (titleEl) {
      titleEl.textContent = t(remote ? "backup_decrypt.remote_title" : "backup_decrypt.title");
    }
    const fileEl = $("#backup-decrypt-filename");
    const pwEl = $("#backup-decrypt-passphrase");
    if (fileEl) {
      fileEl.textContent = remote
        ? t("backup_decrypt.remote_file_label", { file: pendingRemoteFilename })
        : filename || "backup.enc.json";
    }
    if (pwEl) pwEl.value = "";
    resetDecryptPreview();
    dialog.showModal();
    pwEl?.focus();
  };

  $("#backup-decrypt-passphrase")?.addEventListener("input", resetDecryptPreview);
  $("#btn-backup-decrypt-cancel")?.addEventListener("click", () => {
    pendingEncryptedBackup = null;
    pendingRemoteFilename = null;
    $("#backup-decrypt-dialog")?.close();
  });
  $("#backup-decrypt-dialog")?.addEventListener("close", () => {
    if (!$("#backup-decrypt-dialog").open) {
      pendingEncryptedBackup = null;
      pendingRemoteFilename = null;
      const pwEl = $("#backup-decrypt-passphrase");
      if (pwEl) pwEl.value = "";
    }
  });
  $("#btn-backup-decrypt-preview")?.addEventListener("click", async (e) => {
    if (!pendingEncryptedBackup && !pendingRemoteFilename) return;
    const passphrase = $("#backup-decrypt-passphrase")?.value || "";
    const errBox = $("#backup-decrypt-error");
    const sumBox = $("#backup-decrypt-summary");
    const confirmBtn = $("#btn-backup-decrypt-confirm");
    if (!passphrase) {
      if (errBox) {
        errBox.textContent = t("backup_decrypt.passphrase_required");
        errBox.hidden = false;
      }
      $("#backup-decrypt-passphrase")?.focus();
      return;
    }
    const btn = e.currentTarget;
    setBtnLoading(btn, true, t("btn.checking"));
    if (errBox) errBox.hidden = true;
    if (sumBox) sumBox.hidden = true;
    if (confirmBtn) confirmBtn.disabled = true;
    decryptVerified = false;
    try {
      const res = pendingRemoteFilename
        ? await api("/api/backup/sync/restore", {
            method: "POST",
            body: { filename: pendingRemoteFilename, passphrase, dry_run: true },
          })
        : await api("/api/backup/restore", {
            method: "POST",
            body: { backup: pendingEncryptedBackup, passphrase, dry_run: true },
          });
      const sm = res.summary || {};
      if (sumBox) {
        sumBox.innerHTML = `
          <strong>${escapeHtml(t("backup_decrypt.summary_title"))}</strong>
          <div class="backup-decrypt-grid mono">
            <span>${escapeHtml(t("backup_decrypt.domain"))}: ${escapeHtml(sm.domain || "--")}</span>
            <span>${escapeHtml(t("backup_decrypt.regions"))}: ${escapeHtml(String(sm.region_count ?? 0))}</span>
            <span>${escapeHtml(t("backup_decrypt.custom_subs"))}: ${escapeHtml(String(sm.custom_sub_count ?? 0))}</span>
            <span>${escapeHtml(t("backup_decrypt.has_auth"))}: ${escapeHtml(sm.has_auth ? t("common.yes") : t("common.no"))}</span>
            <span>${escapeHtml(t("backup_decrypt.has_tls"))}: ${escapeHtml(sm.has_tls_prefs ? t("common.yes") : t("common.no"))}</span>
          </div>`;
        sumBox.hidden = false;
      }
      decryptVerified = true;
      if (confirmBtn) confirmBtn.disabled = false;
    } catch (err) {
      if (errBox) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      }
    } finally {
      setBtnLoading(btn, false);
    }
  });
  $("#backup-decrypt-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!pendingEncryptedBackup && !pendingRemoteFilename) return;
    const passphrase = $("#backup-decrypt-passphrase")?.value || "";
    const errBox = $("#backup-decrypt-error");
    if (!passphrase) {
      if (errBox) {
        errBox.textContent = t("backup_decrypt.passphrase_required");
        errBox.hidden = false;
      }
      return;
    }
    if (!decryptVerified) {
      $("#btn-backup-decrypt-preview")?.click();
      return;
    }
    const btn = $("#btn-backup-decrypt-confirm");
    setBtnLoading(btn, true, t("btn.saving"));
    try {
      const res = pendingRemoteFilename
        ? await api("/api/backup/sync/restore", {
            method: "POST",
            body: { filename: pendingRemoteFilename, passphrase, dry_run: false },
          })
        : await api("/api/backup/restore", {
            method: "POST",
            body: { backup: pendingEncryptedBackup, passphrase, dry_run: false },
          });
      pendingEncryptedBackup = null;
      pendingRemoteFilename = null;
      $("#backup-decrypt-dialog")?.close();
      await handleBackupRestoreSuccess(res);
    } catch (err) {
      if (errBox) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      }
    } finally {
      setBtnLoading(btn, false);
    }
  });

  $("#btn-bsync-browse")?.addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const noteEl = $("#bsync-remote-note");
    const listEl = $("#bsync-remote-list");
    if (noteEl) {
      noteEl.hidden = true;
      noteEl.textContent = "";
    }
    if (listEl) {
      listEl.hidden = true;
      listEl.innerHTML = "";
    }
    setBtnLoading(btn, true, t("btn.checking"));
    try {
      const res = await api("/api/backup/sync/remote");
      if (res.supported === false) {
        if (noteEl) {
          noteEl.textContent = t("bsync.remote_unsupported");
          noteEl.hidden = false;
        }
        return;
      }
      const items = Array.isArray(res.items) ? res.items : [];
      if (!items.length) {
        if (noteEl) {
          noteEl.textContent = t("bsync.remote_empty");
          noteEl.hidden = false;
        }
        return;
      }
      if (listEl) {
        listEl.innerHTML = items
          .map((item) => {
            const fname = String(item.filename || "");
            const sizeText = formatBytesHuman(Number(item.size_bytes || 0));
            const modText = String(item.last_modified || "--");
            return `
              <div class="bsync-remote-row">
                <div class="bsync-remote-meta">
                  <strong class="mono">${escapeHtml(fname)}</strong>
                  <span class="muted mono">${escapeHtml(sizeText)} · ${escapeHtml(modText)}</span>
                </div>
                <button type="button" class="btn btn-secondary btn-sm" data-bsync-pull="${escapeHtml(fname)}">${escapeHtml(t("bsync.pull_preview"))}</button>
              </div>`;
          })
          .join("");
        listEl.hidden = false;
      }
    } catch (err) {
      if (noteEl) {
        noteEl.textContent = err.message;
        noteEl.hidden = false;
      }
      showToast(err.message, "error");
    } finally {
      setBtnLoading(btn, false);
    }
  });
  $("#bsync-remote-list")?.addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-bsync-pull]");
    if (!btn) return;
    const filename = btn.dataset.bsyncPull;
    if (!filename) return;
    openBackupDecryptDialog(null, filename, { remote: true });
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
    if (isEncryptedBackupEnvelope(parsed)) {
      openBackupDecryptDialog(parsed, file.name);
      return;
    }
    const isPlainValid =
      parsed &&
      typeof parsed === "object" &&
      (parsed.schema_version === 1 || (parsed.schema_version === undefined && parsed.version === 1)) &&
      parsed.settings;
    if (!isPlainValid) {
      showToast(t("global.backup_invalid"), "error");
      return;
    }
    const ok = await confirmAction(t("global.backup_restore_title"), t("global.backup_restore_body"));
    if (!ok) return;
    const btn = $("#btn-backup-import");
    setBtnLoading(btn, true, t("btn.saving"));
    try {
      const res = await api("/api/backup/restore", { method: "POST", body: { backup: parsed } });
      await handleBackupRestoreSuccess(res);
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      setBtnLoading(btn, false);
    }
  });

  // TLS & Logs
  $("#btn-refresh-tls").addEventListener("click", loadTls);
  $("#btn-copy-issue-cmd").addEventListener("click", () =>
    copyText($("#tls-issue-cmd").textContent, t("copy.issue_cmd"))
  );
  $("#btn-tls-goto-global").addEventListener("click", () => {
    hooks.switchTab("global");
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
      if (state.authMode === "desktop") {
        showToast(t("tls.desktop_scheme_redirect_skipped"), "warn");
        await Promise.all([loadTls(), loadStatus()]);
        return;
      }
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
  $("#notify-tg-clear-bot-ops-token")?.addEventListener("change", (e) => {
    const tok = $("#notify-tg-bot-ops-token");
    if (!tok) return;
    const clear = Boolean(e.target.checked);
    tok.disabled = clear;
    if (clear) tok.value = "";
  });
  $("#notifications-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const rawAllowed = ($("#notify-tg-allowed-chat-ids")?.value || "")
      .split(/[\s,，]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (rawAllowed.some((id) => !/^\d{1,20}$/.test(id))) {
      showToast(t("notify.tg_allowed_ids_invalid"), "error");
      $("#notify-tg-allowed-chat-ids")?.focus();
      return;
    }
    const clearOpsToken = Boolean($("#notify-tg-clear-bot-ops-token")?.checked);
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
          sub_ip_limit: $("#notify-ev-sub_ip_limit").checked,
          node_failover: $("#notify-ev-node_failover").checked,
          backup_failed: $("#notify-ev-backup_failed").checked,
          update_available: $("#notify-ev-update_available").checked,
        },
        channels: {
          telegram: {
            enabled: $("#notify-ch-telegram-enabled").checked,
            bot_token: $("#notify-ch-telegram-token").value.trim(),
            chat_id: $("#notify-ch-telegram-chat-id").value.trim(),
            bot_ops_enabled: Boolean($("#notify-tg-bot-ops-enabled")?.checked),
            allowed_chat_ids: rawAllowed,
            bot_ops_token: clearOpsToken ? "" : ($("#notify-tg-bot-ops-token")?.value || "").trim(),
            clear_bot_ops_token: clearOpsToken,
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
}

export {
  renderTls,
  startTlsJobPolling,
  stopTlsJobPolling,
  renderDnsProviderFields,
  renderNotifications,
  loadNotifications,
  loadTls,
  renderLogLines,
  loadLogs,
  startLogPolling,
  stopLogPolling,
  stopLogSse,
  startLogSse,
  loadTotpStatus,
  loadMetricsConfig,
  updateBsyncTargetFields,
  loadBackupSyncConfig,
  bindTlsAndOpsEvents,
};
