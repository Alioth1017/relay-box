// Multi-node federation hub UI (read-only fleet panel + merged subscription management).

import {
  $,
  api,
  confirmAction,
  copyText,
  escapeHtml,
  formatRate,
  openQrModal,
  runDeduped,
  setBtnLoading,
  showToast,
  state,
  t,
} from "./core.mjs";

const ALLOWED_DEEP_LINK_PREFIXES = [
  "relaybox://",
  "clash://",
  "sing-box://",
  "shadowrocket://",
  "surge://",
  "loon://",
];

const FED_POLL_INTERVAL_MS = 1500;
const FED_POLL_MAX_ATTEMPTS = 80;
let fedPollTimer = null;
let fedPollAttempts = 0;
let fedWasSyncRunning = false;

function stopFederationPolling() {
  if (fedPollTimer) {
    clearInterval(fedPollTimer);
    fedPollTimer = null;
  }
  fedPollAttempts = 0;
}

function startFederationPolling() {
  if (fedPollTimer) return;
  fedPollAttempts = 0;
  fedPollTimer = setInterval(() => {
    if (document.hidden) return;
    if ($("#app-shell")?.hidden || (state.activeTab !== "dashboard" && state.activeTab !== "export")) {
      stopFederationPolling();
      return;
    }
    fedPollAttempts += 1;
    if (fedPollAttempts > FED_POLL_MAX_ATTEMPTS) {
      stopFederationPolling();
      showToast(t("fed.sync_timeout_toast"), "warn");
      const syncBtn = $("#btn-fed-sync");
      if (syncBtn) setBtnLoading(syncBtn, false);
      const syncingBadge = $("#fed-syncing-badge");
      if (syncingBadge) syncingBadge.hidden = true;
      return;
    }
    loadFederation({ silent: true, fromPoll: true });
  }, FED_POLL_INTERVAL_MS);
}

function updateFedSyncUi(syncRunning) {
  const syncing = Boolean(syncRunning);
  const syncBtn = $("#btn-fed-sync");
  const syncingBadge = $("#fed-syncing-badge");
  if (syncingBadge) syncingBadge.hidden = !syncing;
  if (syncBtn) {
    if (syncing) {
      setBtnLoading(syncBtn, true, t("btn.syncing"));
    } else if (syncBtn.classList.contains("is-loading")) {
      setBtnLoading(syncBtn, false);
    }
  }
}

function safeDeepLink(raw) {
  const val = String(raw || "").trim();
  if (!val) return "";
  return ALLOWED_DEEP_LINK_PREFIXES.some((prefix) => val.startsWith(prefix)) ? val : "";
}

function activeFedUrlAndQr(data = state.lastFederation) {
  if (!data) return { url: "", qr: null, deepLink: "" };
  const fmt = state.exportFormat || "v2rayn";
  const urls = data.urls || {};
  const qrs = data.qr_svgs || {};
  const deepLinks = data.deep_links || {};
  const url = urls[fmt] || urls.v2rayn || "";
  const qr = qrs[fmt] !== undefined ? qrs[fmt] : qrs.v2rayn || null;
  const deepLink = safeDeepLink(deepLinks[fmt]);
  return { url, qr, deepLink };
}

function formatShortTime(ts) {
  if (!ts) return "--";
  const dt = new Date(ts);
  if (Number.isNaN(dt.getTime())) return String(ts);
  const locale = state.lang === "en" ? "en-US" : "zh-CN";
  return dt.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

function renderFleetPanel(data = state.lastFederation) {
  const panel = $("#fleet-panel");
  const listEl = $("#fleet-grid");
  const summaryBadge = $("#fleet-summary-badge");
  const nodeBadge = $("#fleet-nodes-badge");
  if (!panel || !listEl) return;

  const peers = Array.isArray(data?.peers) ? data.peers : [];
  if (!peers.length) {
    panel.hidden = true;
    listEl.innerHTML = "";
    return;
  }
  panel.hidden = false;
  const statuses = data?.statuses || {};
  const enabledPeers = peers.filter((p) => p.enabled !== false);
  const onlineCount = enabledPeers.filter((p) => statuses[p.id]?.online).length;

  if (summaryBadge) {
    summaryBadge.classList.remove("badge-ok", "badge-warn", "badge-fail");
    if (!enabledPeers.length) {
      summaryBadge.classList.add("badge-warn");
    } else if (onlineCount === enabledPeers.length) {
      summaryBadge.classList.add("badge-ok");
    } else if (onlineCount > 0) {
      summaryBadge.classList.add("badge-warn");
    } else {
      summaryBadge.classList.add("badge-fail");
    }
    summaryBadge.textContent = t("fleet.online_ratio", {
      online: onlineCount,
      total: enabledPeers.length,
    });
  }
  if (nodeBadge) {
    nodeBadge.textContent = t("fleet.merged_nodes", {
      count: Number(data?.merged_node_count || 0),
    });
  }
  const fleetTruncBadge = $("#fleet-truncated-badge");
  if (fleetTruncBadge) {
    fleetTruncBadge.hidden = !data?.truncated;
  }

  listEl.innerHTML = peers
    .map((p) => {
      const st = statuses[p.id] || {};
      const disabled = p.enabled === false;
      const online = !disabled && Boolean(st.online);
      const badgeCls = disabled
        ? "badge-warn"
        : online
          ? "badge-ok"
          : "badge-fail";
      const badgeLabel = disabled
        ? t("fed.badge_paused")
        : online
          ? t("fleet.badge_online")
          : t("fleet.badge_offline");
      const cachedBadge = st.cached
        ? `<span class="badge badge-warn">${escapeHtml(t("fleet.badge_cached"))}</span>`
        : "";
      const degradedBadge = st.failover_degraded
        ? `<span class="badge badge-danger">${escapeHtml(t("fleet.badge_degraded"))}</span>`
        : "";
      const certText =
        st.cert_days_left !== null && st.cert_days_left !== undefined
          ? `${Number(st.cert_days_left)}d`
          : "--";
      const errHtml =
        !disabled && st.error
          ? `<div class="fleet-error mono" title="${escapeHtml(st.error)}">${escapeHtml(st.error)}</div>`
          : "";
      return `
      <article class="fleet-card${disabled ? " is-paused" : ""}">
        <div class="fleet-card-head">
          <div class="fleet-card-title">
            <span class="badge mono">${escapeHtml(p.prefix || "--")}</span>
            <strong>${escapeHtml(p.name || p.id)}</strong>
          </div>
          <div class="fleet-card-badges">
            ${cachedBadge}
            ${degradedBadge}
            <span class="badge ${badgeCls}">${escapeHtml(badgeLabel)}</span>
          </div>
        </div>
        <div class="fleet-metrics mono">
          <span>${escapeHtml(t("fleet.version"))}: ${escapeHtml(st.version || "--")}</span>
          <span>${escapeHtml(t("fleet.nodes"))}: ${escapeHtml(String(st.node_count ?? 0))}</span>
          <span>${escapeHtml(t("fleet.conns"))}: ${escapeHtml(String(st.active_conns ?? 0))}</span>
          <span>${escapeHtml(t("fleet.bw"))}: ↑${escapeHtml(formatRate(st.up_bps || 0))} / ↓${escapeHtml(formatRate(st.down_bps || 0))}</span>
          <span>${escapeHtml(t("fleet.cert"))}: ${escapeHtml(certText)}</span>
          <span>${escapeHtml(t("fleet.synced"))}: ${escapeHtml(formatShortTime(st.last_sync_at))}</span>
        </div>
        ${errHtml}
      </article>`;
    })
    .join("");
}

function renderFederationFormat(data = state.lastFederation) {
  const urlEl = $("#fed-sub-url");
  const dlBtn = $("#btn-fed-deeplink");
  const copyBtn = $("#btn-fed-copy-url");
  const qrBtn = $("#btn-fed-qr");
  if (!urlEl) return;

  const { url, deepLink } = activeFedUrlAndQr(data);
  const ready = Boolean(data?.enabled && url);
  urlEl.textContent = url || t("fed.url_unavailable");
  if (copyBtn) copyBtn.disabled = !url;
  if (qrBtn) qrBtn.disabled = !url;
  if (dlBtn) {
    if (ready && deepLink) {
      dlBtn.href = deepLink;
      dlBtn.hidden = false;
    } else {
      dlBtn.removeAttribute("href");
      dlBtn.hidden = true;
    }
  }
}

function buildPeerPayloadList(peers) {
  return (peers || []).map((p) => {
    const item = {
      id: p.id,
      name: p.name,
      prefix: p.prefix,
      enabled: p.enabled !== false,
      sub_url: p.sub_url,
      status_url: p.status_url || "",
    };
    if (p._clear_metrics_token) {
      item.clear_metrics_token = true;
    } else if (p._new_metrics_token) {
      item.metrics_token = p._new_metrics_token;
    }
    return item;
  });
}

function renderFederationPeers(data = state.lastFederation) {
  const listEl = $("#fed-peers-list");
  const countEl = $("#fed-peers-count");
  if (!listEl) return;
  const peers = Array.isArray(data?.peers) ? data.peers : [];
  const statuses = data?.statuses || {};
  if (countEl) countEl.textContent = String(peers.length);
  if (!peers.length) {
    listEl.innerHTML = `<p class="muted" style="margin:0.5rem 0 0;">${escapeHtml(t("fed.peers_empty"))}</p>`;
    return;
  }

  listEl.innerHTML = peers
    .map((p) => {
      const st = statuses[p.id] || {};
      const disabled = p.enabled === false;
      const statusBadge = disabled
        ? `<span class="badge badge-warn">${escapeHtml(t("fed.badge_paused"))}</span>`
        : st.online
          ? `<span class="badge badge-ok">${escapeHtml(t("fleet.badge_online"))}</span>`
          : st.last_sync_at
            ? `<span class="badge badge-fail">${escapeHtml(t("fleet.badge_offline"))}</span>`
            : `<span class="badge">${escapeHtml(t("fed.badge_pending"))}</span>`;
      const cachedBadge = st.cached
        ? `<span class="badge badge-warn">${escapeHtml(t("fleet.badge_cached"))}</span>`
        : "";
      const tokenBadge = p.has_metrics_token
        ? `<span class="badge mono">${escapeHtml(t("fed.token_set"))}</span>`
        : "";
      return `
      <div class="fed-peer-row${disabled ? " is-paused" : ""}" data-peer-id="${escapeHtml(p.id)}">
        <div class="fed-peer-main">
          <div class="fed-peer-title-row">
            <span class="badge mono">${escapeHtml(p.prefix || "--")}</span>
            <strong>${escapeHtml(p.name || p.id)}</strong>
            ${statusBadge}
            ${cachedBadge}
            ${tokenBadge}
            <span class="muted mono" style="font-size:var(--text-sm);">${escapeHtml(t("fleet.nodes"))}: ${escapeHtml(String(st.node_count ?? 0))}</span>
          </div>
          <div class="muted mono fed-peer-url" title="${escapeHtml(p.sub_url || "")}">${escapeHtml(p.sub_url || "--")}</div>
          ${p.status_url ? `<div class="muted mono fed-peer-url" title="${escapeHtml(p.status_url)}">status: ${escapeHtml(p.status_url)}</div>` : ""}
          ${st.error ? `<div class="fleet-error mono">${escapeHtml(st.error)}</div>` : ""}
        </div>
        <div class="fed-peer-actions">
          <button type="button" class="btn btn-secondary btn-sm" data-fed-act="test" data-peer-id="${escapeHtml(p.id)}">${escapeHtml(t("fed.peer_test"))}</button>
          <button type="button" class="btn btn-secondary btn-sm" data-fed-act="edit" data-peer-id="${escapeHtml(p.id)}">${escapeHtml(t("subs.edit"))}</button>
          <button type="button" class="btn btn-ghost btn-sm" data-fed-act="toggle" data-peer-id="${escapeHtml(p.id)}">${escapeHtml(t(disabled ? "subs.resume" : "subs.pause"))}</button>
          <button type="button" class="btn btn-danger-outline btn-sm" data-fed-act="delete" data-peer-id="${escapeHtml(p.id)}">${escapeHtml(t("subs.delete"))}</button>
        </div>
      </div>`;
    })
    .join("");
}

function renderFederation(data = state.lastFederation) {
  if (!data) return;
  const enabledEl = $("#fed-enabled");
  const mergeLocalEl = $("#fed-merge-local");
  const exposeStatusEl = $("#fed-expose-status");
  const ruleTplEl = $("#fed-rule-template");
  const pollEl = $("#fed-poll-interval");
  const badgeEl = $("#fed-status-badge");
  const nodeBadgeEl = $("#fed-node-count-badge");
  const privateHintEl = $("#fed-allow-private-hint");

  if (enabledEl) enabledEl.checked = Boolean(data.enabled);
  if (mergeLocalEl) mergeLocalEl.checked = data.merge_local !== false;
  if (exposeStatusEl) exposeStatusEl.checked = Boolean(data.expose_status);
  if (ruleTplEl) ruleTplEl.value = data.rule_template === "cn_direct" ? "cn_direct" : "minimal";
  if (pollEl) pollEl.value = Number(data.poll_interval_minutes ?? 15);
  if (privateHintEl) privateHintEl.hidden = !data.allow_private;

  if (badgeEl) {
    badgeEl.classList.remove("badge-ok", "badge-warn");
    badgeEl.classList.add(data.enabled ? "badge-ok" : "badge-warn");
    badgeEl.textContent = data.enabled ? t("notify.badge_on") : t("notify.badge_off");
  }
  if (nodeBadgeEl) {
    nodeBadgeEl.textContent = t("fleet.merged_nodes", { count: Number(data.merged_node_count || 0) });
  }
  const truncatedBadge = $("#fed-truncated-badge");
  if (truncatedBadge) {
    truncatedBadge.hidden = !data.truncated;
  }
  updateFedSyncUi(data.sync_running);

  renderFederationFormat(data);
  renderFederationPeers(data);
  renderFleetPanel(data);
}

function handleFederationSyncState(data, { fromPoll = false } = {}) {
  const isRunning = Boolean(data?.sync_running);
  if (isRunning) {
    fedWasSyncRunning = true;
    startFederationPolling();
  } else {
    stopFederationPolling();
    if (fromPoll && fedWasSyncRunning) {
      fedWasSyncRunning = false;
      const syncErr = String(data?.sync_status?.last_error || "").trim();
      if (syncErr) {
        showToast(syncErr, "error");
      } else {
        showToast(t("fed.synced_toast"), "ok");
      }
    } else {
      fedWasSyncRunning = false;
    }
  }
}

function loadFederation({ silent = false, fromPoll = false } = {}) {
  return runDeduped("federation", async () => {
    try {
      const data = await api("/api/federation");
      state.lastFederation = data;
      state.loaded.federation = true;
      renderFederation(data);
      handleFederationSyncState(data, { fromPoll });
    } catch (err) {
      if (!silent) showToast(err.message, "error");
    }
  });
}

function currentFedConfigPayload(peersOverride = null) {
  const peers = peersOverride ?? state.lastFederation?.peers ?? [];
  return {
    enabled: Boolean($("#fed-enabled")?.checked),
    merge_local: Boolean($("#fed-merge-local")?.checked),
    expose_status: Boolean($("#fed-expose-status")?.checked),
    rule_template: $("#fed-rule-template")?.value === "cn_direct" ? "cn_direct" : "minimal",
    poll_interval_minutes: Math.max(5, Math.min(1440, Number($("#fed-poll-interval")?.value || 15))),
    peers: buildPeerPayloadList(peers),
  };
}

async function saveFederationPayload(payload, triggerBtn = null) {
  if (triggerBtn) setBtnLoading(triggerBtn, true, t("btn.saving"));
  try {
    const res = await api("/api/federation", {
      method: "PUT",
      body: payload,
    });
    state.lastFederation = res;
    state.loaded.federation = true;
    renderFederation(res);
    handleFederationSyncState(res);
    showToast(t("fed.saved_toast"), "ok");
    return res;
  } catch (err) {
    showToast(err.message, "error");
    throw err;
  } finally {
    if (triggerBtn) setBtnLoading(triggerBtn, false);
  }
}

function formatPeerTestResult(res) {
  const parts = [];
  if (res.sub_ok) {
    parts.push(t("fed.test_sub_ok", { count: Number(res.sub_node_count || 0) }));
  } else {
    parts.push(t("fed.test_sub_fail", { error: res.sub_error || "error" }));
  }
  if (res.status_ok !== undefined && res.status_ok !== null) {
    if (res.status_ok) {
      parts.push(t("fed.test_status_ok", { source: res.status_source || "ok" }));
    } else if (res.status_error) {
      parts.push(t("fed.test_status_fail", { error: res.status_error }));
    }
  }
  return parts.join(" · ");
}

function openFedPeerDialog(peer = null) {
  const dialog = $("#fed-peer-dialog");
  const errBox = $("#fed-peer-error");
  const testBox = $("#fed-peer-test-result");
  if (!dialog) return;

  errBox.hidden = true;
  errBox.textContent = "";
  if (testBox) {
    testBox.hidden = true;
    testBox.textContent = "";
    testBox.className = "callout callout-info";
  }

  $("#fed-peer-id").value = peer ? peer.id || "" : "";
  $("#fed-peer-dialog-title").textContent = t(peer ? "fed.peer_dialog_edit" : "fed.peer_dialog_new");
  $("#fed-peer-name").value = peer ? peer.name || "" : "";
  $("#fed-peer-prefix").value = peer ? peer.prefix || "" : "";
  $("#fed-peer-sub-url").value = peer ? peer.sub_url || "" : "";
  $("#fed-peer-status-url").value = peer ? peer.status_url || "" : "";
  const tokenEl = $("#fed-peer-metrics-token");
  const clearWrap = $("#fed-peer-clear-token-wrap");
  const clearEl = $("#fed-peer-clear-token");
  const hasSavedToken = Boolean(peer?.has_metrics_token);
  if (clearEl) clearEl.checked = false;
  if (clearWrap) clearWrap.hidden = !hasSavedToken;
  if (tokenEl) {
    tokenEl.disabled = false;
    tokenEl.value = "";
    tokenEl.placeholder = hasSavedToken
      ? t("tls.dns_current_masked", { masked: peer.metrics_token_masked || "****" })
      : t("fed.peer_token_placeholder");
  }
  $("#fed-peer-enabled").checked = peer ? peer.enabled !== false : true;
  dialog.showModal();
}

function bindFederationEvents() {
  $("#btn-refresh-fleet")?.addEventListener("click", () => loadFederation());
  $("#btn-fed-save")?.addEventListener("click", (e) => {
    saveFederationPayload(currentFedConfigPayload(), e.currentTarget).catch(() => {});
  });
  $("#btn-fed-sync")?.addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    setBtnLoading(btn, true, t("btn.syncing"));
    try {
      const res = await api("/api/federation/sync", { method: "POST", body: {} });
      if (res && Array.isArray(res.peers)) {
        state.lastFederation = res;
        state.loaded.federation = true;
        renderFederation(res);
      }
      if (res?.sync_running) {
        fedWasSyncRunning = true;
        updateFedSyncUi(true);
        startFederationPolling();
        showToast(t("fed.sync_started_toast"), "ok");
      } else {
        stopFederationPolling();
        fedWasSyncRunning = false;
        updateFedSyncUi(false);
        showToast(t("fed.synced_toast"), "ok");
      }
    } catch (err) {
      updateFedSyncUi(false);
      showToast(err.message, "error");
    }
  });
  $("#fed-peer-clear-token")?.addEventListener("change", (e) => {
    const tokenEl = $("#fed-peer-metrics-token");
    if (!tokenEl) return;
    if (e.target.checked) {
      tokenEl.value = "";
      tokenEl.disabled = true;
    } else {
      tokenEl.disabled = false;
    }
  });
  $("#btn-fed-copy-url")?.addEventListener("click", () => {
    const { url } = activeFedUrlAndQr();
    if (url) copyText(url, t("fed.copy_label"));
  });
  $("#btn-fed-qr")?.addEventListener("click", () => {
    const { url, qr } = activeFedUrlAndQr();
    if (url) openQrModal(t("fed.qr_title"), url, qr);
  });
  $("#btn-fed-rotate-token")?.addEventListener("click", async (e) => {
    const ok = await confirmAction(t("fed.rotate_confirm_title"), t("fed.rotate_confirm_body"));
    if (!ok) return;
    const btn = e.currentTarget;
    setBtnLoading(btn, true, t("btn.saving"));
    try {
      const res = await api("/api/federation/rotate", { method: "POST", body: {} });
      if (res && Array.isArray(res.peers)) {
        state.lastFederation = res;
        renderFederation(res);
      } else {
        await loadFederation();
      }
      showToast(t("fed.rotated_toast"), "ok");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      setBtnLoading(btn, false);
    }
  });

  $("#btn-fed-add-peer")?.addEventListener("click", () => openFedPeerDialog(null));
  $("#btn-fed-peer-cancel")?.addEventListener("click", () => $("#fed-peer-dialog")?.close());

  $("#btn-fed-peer-test")?.addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const testBox = $("#fed-peer-test-result");
    const subUrl = $("#fed-peer-sub-url").value.trim();
    if (!subUrl) {
      $("#fed-peer-sub-url").focus();
      return;
    }
    const payload = {
      sub_url: subUrl,
      status_url: $("#fed-peer-status-url").value.trim(),
    };
    const peerId = $("#fed-peer-id").value.trim();
    if (peerId) payload.peer_id = peerId;
    const tok = $("#fed-peer-metrics-token").value.trim();
    if (tok) payload.metrics_token = tok;

    setBtnLoading(btn, true, t("btn.checking"));
    if (testBox) testBox.hidden = true;
    try {
      const res = await api("/api/federation/test", { method: "POST", body: payload });
      if (testBox) {
        testBox.className = `callout ${res.ok ? "callout-ok" : "callout-danger"}`;
        testBox.textContent = formatPeerTestResult(res);
        testBox.hidden = false;
      }
    } catch (err) {
      if (testBox) {
        testBox.className = "callout callout-danger";
        testBox.textContent = err.message;
        testBox.hidden = false;
      }
    } finally {
      setBtnLoading(btn, false);
    }
  });

  $("#fed-peer-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errBox = $("#fed-peer-error");
    errBox.hidden = true;
    const editId = $("#fed-peer-id").value.trim();
    const name = $("#fed-peer-name").value.trim();
    const prefix = $("#fed-peer-prefix").value.trim();
    const subUrl = $("#fed-peer-sub-url").value.trim();
    const statusUrl = $("#fed-peer-status-url").value.trim();
    const clearToken = Boolean($("#fed-peer-clear-token")?.checked);
    const metricsToken = clearToken ? "" : $("#fed-peer-metrics-token").value.trim();
    const enabled = $("#fed-peer-enabled").checked;

    if (!name || !prefix || !subUrl) {
      errBox.textContent = t("fed.peer_validation_required");
      errBox.hidden = false;
      return;
    }

    const peers = [...(state.lastFederation?.peers || [])];
    const nextEntry = {
      name,
      prefix,
      enabled,
      sub_url: subUrl,
      status_url: statusUrl,
    };
    if (clearToken) {
      nextEntry._clear_metrics_token = true;
      delete nextEntry._new_metrics_token;
    } else if (metricsToken) {
      nextEntry._new_metrics_token = metricsToken;
      delete nextEntry._clear_metrics_token;
    }

    if (editId) {
      const idx = peers.findIndex((p) => p.id === editId);
      if (idx >= 0) {
        peers[idx] = { ...peers[idx], ...nextEntry, id: editId };
      } else {
        peers.push({ ...nextEntry, id: editId });
      }
    } else {
      peers.push(nextEntry);
    }

    const btn = $("#btn-fed-peer-submit");
    try {
      await saveFederationPayload(currentFedConfigPayload(peers), btn);
      $("#fed-peer-dialog")?.close();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  });

  $("#fed-peers-list")?.addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-fed-act]");
    if (!btn) return;
    const act = btn.dataset.fedAct;
    const peerId = btn.dataset.peerId;
    const peers = [...(state.lastFederation?.peers || [])];
    const idx = peers.findIndex((p) => p.id === peerId);
    if (idx < 0) return;
    const peer = peers[idx];

    if (act === "edit") {
      openFedPeerDialog(peer);
    } else if (act === "test") {
      setBtnLoading(btn, true, t("btn.checking"));
      try {
        const res = await api("/api/federation/test", {
          method: "POST",
          body: {
            peer_id: peer.id,
            sub_url: peer.sub_url,
            status_url: peer.status_url || "",
          },
        });
        showToast(formatPeerTestResult(res), res.ok ? "ok" : "error");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        setBtnLoading(btn, false);
      }
    } else if (act === "toggle") {
      peers[idx] = { ...peer, enabled: peer.enabled === false };
      saveFederationPayload(currentFedConfigPayload(peers), btn).catch(() => {});
    } else if (act === "delete") {
      const ok = await confirmAction(
        t("fed.peer_delete_title"),
        t("fed.peer_delete_body", { name: peer.name || peer.id })
      );
      if (!ok) return;
      peers.splice(idx, 1);
      saveFederationPayload(currentFedConfigPayload(peers), btn).catch(() => {});
    }
  });
}

export {
  activeFedUrlAndQr,
  renderFleetPanel,
  renderFederationFormat,
  renderFederationPeers,
  renderFederation,
  loadFederation,
  startFederationPolling,
  stopFederationPolling,
  bindFederationEvents,
};
