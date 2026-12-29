import {
  $,
  $$,
  api,
  confirmAction,
  copyText,
  escapeHtml,
  formatBytesHuman,
  hooks,
  isPlaceholderOrLoopback,
  openQrModal,
  runDeduped,
  setBtnLoading,
  showToast,
  state,
  t,
} from "./core.mjs";
import { loadStatus } from "./dashboard.mjs";

const ALLOWED_DEEP_LINK_PREFIXES = [
  "relaybox://",
  "clash://",
  "sing-box://",
  "shadowrocket://",
  "surge://",
  "loon://",
];

function safeDeepLink(raw) {
  const val = String(raw || "").trim();
  if (!val) return "";
  return ALLOWED_DEEP_LINK_PREFIXES.some((prefix) => val.startsWith(prefix)) ? val : "";
}

function activeSubUrlAndQr(data = state.exportData) {
  if (!data) return { url: "", qr: null, deepLink: "" };
  const fmt = state.exportFormat || "v2rayn";
  const urls = data.public_sub_urls || {};
  const qrs = data.public_sub_qr_svgs || {};
  const defaultSub = (data.subscriptions || []).find((s) => s.is_default);
  const deepLinks = (defaultSub && defaultSub.deep_links) || {};
  const url = urls[fmt] || data.public_sub_url || "";
  const qr = qrs[fmt] !== undefined ? qrs[fmt] : data.public_sub_qr_svg || null;
  const deepLink = safeDeepLink(deepLinks[fmt]);
  return { url, qr, deepLink };
}

function renderExportSubFormat() {
  $$("[data-export-format]").forEach((btn) => {
    const active = btn.dataset.exportFormat === state.exportFormat;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  });
  const { url, deepLink } = activeSubUrlAndQr();
  $("#export-sub-url").textContent = url || "--";
  const dlBtn = $("#btn-deeplink-sub-url");
  if (dlBtn) {
    if (deepLink) {
      dlBtn.href = deepLink;
      dlBtn.hidden = false;
    } else {
      dlBtn.removeAttribute("href");
      dlBtn.hidden = true;
    }
  }
  renderCustomSubscriptions();
  hooks.renderFederationFormat?.();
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
      const deepLink = safeDeepLink((sub.deep_links || {})[fmt]);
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
      const inactiveRules = Array.isArray(sub.inactive_route_rule_ids)
        ? sub.inactive_route_rule_ids.filter(Boolean).map((id) => String(id))
        : [];
      const inactiveRulesBadge = inactiveRules.length
        ? `<span class="badge badge-warn mono" title="${escapeHtml(t("subs.inactive_rules_title", { ids: inactiveRules.join(", ") }))}">${escapeHtml(t("subs.inactive_rules_badge", { ids: inactiveRules.join(", ") }))}</span>`
        : "";
      const ipInfo = state.lastTelemetry?.sub_online_ips?.[sub.id];
      const onlineCount = Number(ipInfo?.online_ip_count || 0);
      const maxIps = Number(sub.max_online_ips || ipInfo?.max_online_ips || 0);
      const ipList = Array.isArray(ipInfo?.online_ips) ? ipInfo.online_ips : [];
      const ipExceeded = maxIps > 0 && onlineCount > maxIps;
      const ipBadge = onlineCount > 0 || maxIps > 0
        ? `<span class="badge mono ${ipExceeded ? "badge-danger" : ""}" title="${escapeHtml(ipList.join(", ") || t("subs.online_ips_none"))}">${escapeHtml(maxIps > 0 ? t("subs.online_ips_limit", { count: onlineCount, limit: maxIps }) : t("subs.online_ips_count", { count: onlineCount }))}</span>`
        : "";
      return `
      <article class="custom-sub-card${sub.enabled ? "" : " is-paused"}" data-sub-id="${escapeHtml(sub.id)}">
        <header class="sub-card-head">
          <div class="sub-card-title-row">
            <strong>${escapeHtml(sub.name)}</strong>
            <span class="badge ${sub.enabled ? "badge-ok" : "badge-warn"}">${escapeHtml(t(sub.enabled ? "subs.badge_active" : "subs.badge_paused"))}</span>
            ${reasonBadge}
            ${inactiveRulesBadge}
            ${ipBadge}
          </div>
          <div class="head-actions">
            <button type="button" class="btn btn-primary btn-sm" data-sub-action="copy" data-sub-id="${escapeHtml(sub.id)}">${escapeHtml(t("export.copy_link"))}</button>
            ${deepLink ? `<a class="btn btn-ghost btn-sm" href="${escapeHtml(deepLink)}">${escapeHtml(t("export.quick_import"))}</a>` : ""}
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

function syncSubRouteRulesUi() {
  const mode = $("#sub-route-mode")?.value || "inherit";
  const includeAuto = Boolean($("#sub-include-auto")?.checked);
  const wrap = $("#sub-route-rules-wrap");
  const hint = $("#sub-route-auto-hint");
  if (wrap) wrap.hidden = mode !== "custom";
  if (hint) hint.hidden = mode !== "custom" || includeAuto;
  $$("#sub-route-rules-checklist .sub-check-item").forEach((row) => {
    const isBlock = row.dataset.outbound === "block";
    const disabledByAuto = !includeAuto && !isBlock && row.dataset.missing !== "true";
    row.classList.toggle("is-disabled", disabledByAuto);
    const cb = row.querySelector("input[type='checkbox']");
    if (cb) cb.disabled = disabledByAuto;
  });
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
  $("#sub-max-online-ips").value = existingSub ? Number(existingSub.max_online_ips || 0) : 0;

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

  const rawRuleIds = existingSub ? existingSub.route_rule_ids : null;
  let routeMode = "inherit";
  const selectedRules = new Set();
  if (Array.isArray(rawRuleIds)) {
    if (rawRuleIds.length === 0) {
      routeMode = "none";
    } else {
      routeMode = "custom";
      rawRuleIds.forEach((id) => selectedRules.add(String(id)));
    }
  }
  const routeModeSel = $("#sub-route-mode");
  if (routeModeSel) routeModeSel.value = routeMode;
  const rulesChecklist = $("#sub-route-rules-checklist");
  if (rulesChecklist) {
    const availRules = Array.isArray(state.exportData?.available_route_rules)
      ? state.exportData.available_route_rules
      : [];
    const knownRuleIds = new Set(availRules.map((r) => String(r.id)));
    const rowsHtml = availRules.map((rule) => {
      const rid = String(rule.id || "");
      const ob = String(rule.outbound || "");
      const isEnabled = rule.enabled !== false;
      const checked = selectedRules.has(rid) ? "checked" : "";
      return `
    <div class="sub-check-item" data-outbound="${escapeHtml(ob)}">
      <label>
        <input type="checkbox" value="${escapeHtml(rid)}" ${checked}>
        <span>${escapeHtml(rule.name || rid)}</span>
        <span class="badge mono">${escapeHtml(ob || "--")}</span>
      </label>
      ${isEnabled ? "" : `<span class="badge badge-warn">${escapeHtml(t("subs.rule_disabled_hint"))}</span>`}
    </div>`;
    });
    for (const staleId of selectedRules) {
      if (!knownRuleIds.has(staleId)) {
        rowsHtml.push(`
    <div class="sub-check-item" data-outbound="" data-missing="true">
      <label>
        <input type="checkbox" value="${escapeHtml(staleId)}" checked>
        <span class="mono">${escapeHtml(staleId)}</span>
      </label>
      <span class="badge badge-warn">${escapeHtml(t("subs.rule_missing_hint"))}</span>
    </div>`);
      }
    }
    rulesChecklist.innerHTML = rowsHtml.length
      ? rowsHtml.join("")
      : `<p class="muted" style="margin:0;font-size:var(--text-sm);">${escapeHtml(t("subs.route_rules_empty"))}</p>`;
  }
  syncSubRouteRulesUi();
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
  const hy2MportEnabled = pi.hy2_mport_enabled !== undefined
    ? Boolean(pi.hy2_mport_enabled)
    : Boolean(state.settings?.public_hy2_mport_enabled);
  const hy2MportStart = pi.hy2_mport_start ?? state.settings?.public_hy2_mport_start;
  const hy2MportEnd = pi.hy2_mport_end ?? state.settings?.public_hy2_mport_end;
  const hy2HopSuffix = hy2MportEnabled && hy2MportStart && hy2MportEnd
    ? ` (hop ${escapeHtml(hy2MportStart)}-${escapeHtml(hy2MportEnd)})`
    : "";
  const extraPorts = [
    pi.hy2_enabled ? `<span>Hy2: <code class="mono">:${escapeHtml(pi.hy2_port)}/udp${hy2HopSuffix}</code></span>` : "",
    pi.ws_enabled ? `<span>WS: <code class="mono">:${escapeHtml(pi.ws_mode === "reverse_proxy" ? pi.ws_public_port : pi.ws_port)}/tcp</code></span>` : "",
    pi.anytls_enabled ? `<span>AnyTLS: <code class="mono">:${escapeHtml(pi.anytls_port)}/tcp</code></span>` : "",
    pi.tuic_enabled ? `<span>TUIC v5: <code class="mono">:${escapeHtml(pi.tuic_port)}/udp</code></span>` : "",
  ].join("");
  $("#export-public-meta").innerHTML = `
    <span>${escapeHtml(t("export.meta_domain"))}: <code class="mono">${escapeHtml(pi.domain)}:${escapeHtml(pi.vless_port)}</code></span>
    <span>SNI: <code class="mono">${escapeHtml(pi.sni)}</code></span>
    <span>ShortID: <code class="mono">${escapeHtml(pi.short_id)}</code></span>
    <span>PublicKey: <code class="mono">${escapeHtml(String(pi.public_key || "").slice(0, 14))}…</code></span>
    ${extraPorts}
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

function bindExportEvents() {
  // Export
  $("#btn-refresh-export").addEventListener("click", loadExport);
  $("#btn-new-sub").addEventListener("click", () => openSubDialog(null));
  $("#btn-sub-cancel").addEventListener("click", () => $("#sub-dialog").close());
  $("#sub-route-mode")?.addEventListener("change", syncSubRouteRulesUi);
  $("#sub-include-auto")?.addEventListener("change", syncSubRouteRulesUi);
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
    const maxOnlineIps = Math.max(0, Math.min(100, Math.trunc(Number($("#sub-max-online-ips").value) || 0)));
    const regions = $$("#sub-regions-checklist input[type='checkbox']:checked").map((el) => el.value);
    const routeMode = $("#sub-route-mode")?.value || "inherit";
    const routeRuleIds = routeMode === "inherit"
      ? null
      : routeMode === "none"
        ? []
        : $$("#sub-route-rules-checklist input[type='checkbox']:checked").map((el) => el.value);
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
      const payload = {
        name,
        include_auto: includeAuto,
        enabled,
        regions,
        route_rule_ids: routeRuleIds,
        expires_at: expiresAt,
        traffic_limit_gb: trafficLimitGb,
        max_online_ips: maxOnlineIps,
      };
      if (editId) {
        await api(`/api/subscriptions/${encodeURIComponent(editId)}`, {
          method: "PUT",
          body: payload,
        });
        showToast(t("subs.saved_updated", { name }), "ok");
      } else {
        await api("/api/subscriptions", {
          method: "POST",
          body: payload,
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
    } else if (act === "copy-portal") {
      const portalUrl = btn.dataset.portalUrl || sub.portal_url || "";
      if (portalUrl) copyText(portalUrl, "Portal URL");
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
}

export {
  activeSubUrlAndQr,
  renderExportSubFormat,
  renderCustomSubscriptions,
  openSubDialog,
  renderExport,
  loadExport,
  renderLanExportRows,
  bindExportEvents,
};
