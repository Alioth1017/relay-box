import {
  ALL_PROTOCOLS,
  DEFAULT_EXCLUDE_REGEX,
  $,
  $$,
  api,
  confirmAction,
  copyText,
  escapeHtml,
  escapeRegexLiteral,
  hooks,
  isPlaceholderOrLoopback,
  randomPassword,
  runDeduped,
  setBtnLoading,
  setGlobalDirty,
  showToast,
  state,
  t,
} from "./core.mjs";
import { loadStatus } from "./dashboard.mjs";
import { MAX_WG_CONF_BYTES, MAX_WG_CONF_LINES, parseWireGuardConf } from "./wg_import.mjs";

const MAX_SUB_CUSTOM_RULES = 100;
const HY2_FW_IFACE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$/;
const SUB_RULE_TYPE_MAP = new Map([
  ["domain", "domain"],
  ["domain-suffix", "domain_suffix"],
  ["domain_suffix", "domain_suffix"],
  ["domain-keyword", "domain_keyword"],
  ["domain_keyword", "domain_keyword"],
  ["ip-cidr", "ip_cidr"],
  ["ip_cidr", "ip_cidr"],
]);
const SUB_RULE_TYPE_DISPLAY = {
  domain: "DOMAIN",
  domain_suffix: "DOMAIN-SUFFIX",
  domain_keyword: "DOMAIN-KEYWORD",
  ip_cidr: "IP-CIDR",
};
const SUB_RULE_POLICY_MAP = new Map([
  ["proxy", "proxy"],
  ["relay", "proxy"],
  ["direct", "direct"],
  ["reject", "reject"],
]);
const SUB_RULE_DOMAIN_RE = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const SUB_RULE_KEYWORD_RE = /^[A-Za-z0-9._-]{1,128}$/;

function isValidIpv4Host(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return false;
  for (let i = 1; i <= 4; i++) {
    if (m[i].length > 1 && m[i].startsWith("0")) return false;
    const n = Number(m[i]);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function isValidIpv6Host(ip) {
  if (!ip || !ip.includes(":") || !/^[0-9a-fA-F:.]+$/.test(ip)) return false;
  const halves = ip.split("::");
  if (halves.length > 2) return false;
  const countGroups = (seg) => {
    if (!seg) return { count: 0, ok: true };
    const parts = seg.split(":");
    let count = 0;
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (!p) return { count: 0, ok: false };
      if (p.includes(".")) {
        if (i !== parts.length - 1 || !isValidIpv4Host(p)) return { count: 0, ok: false };
        count += 2;
      } else if (/^[0-9a-fA-F]{1,4}$/.test(p)) {
        count += 1;
      } else {
        return { count: 0, ok: false };
      }
    }
    return { count, ok: true };
  };
  if (halves.length === 1) {
    const r = countGroups(ip);
    return r.ok && r.count === 8;
  }
  const l = countGroups(halves[0]);
  const r = countGroups(halves[1]);
  return l.ok && r.ok && l.count + r.count < 8;
}

function isValidNonZeroCidr(raw) {
  const slashIdx = raw.indexOf("/");
  let ip = raw;
  let pfxStr = "";
  if (slashIdx >= 0) {
    if (raw.indexOf("/", slashIdx + 1) >= 0) return false;
    ip = raw.slice(0, slashIdx);
    pfxStr = raw.slice(slashIdx + 1);
    if (!/^\d+$/.test(pfxStr)) return false;
  }
  if (isValidIpv4Host(ip)) {
    if (!pfxStr) return true;
    const pfx = Number(pfxStr);
    return pfx > 0 && pfx <= 32;
  }
  if (isValidIpv6Host(ip)) {
    if (!pfxStr) return true;
    const pfx = Number(pfxStr);
    return pfx > 0 && pfx <= 128;
  }
  return false;
}

function formatSubCustomRules(rules) {
  if (!Array.isArray(rules) || !rules.length) return "";
  return rules
    .map((r) => {
      const typeKey = SUB_RULE_TYPE_DISPLAY[String(r?.type || "").toLowerCase()] || String(r?.type || "").toUpperCase();
      const val = String(r?.value || "").trim();
      const pol = String(r?.policy || "proxy").toUpperCase();
      return `${typeKey},${val},${pol}`;
    })
    .join("\n");
}

function parseSubCustomRules(rawText) {
  const text = String(rawText || "");
  const lines = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  const rules = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const lineNo = i + 1;
    const parts = trimmed.split(",").map((p) => p.trim());
    if (parts.length !== 3) {
      return {
        rules: null,
        error: t("global.sub_custom_rules_err_line", {
          line: lineNo,
          reason: t("global.sub_custom_rules_reason_cols"),
        }),
      };
    }
    const rtype = SUB_RULE_TYPE_MAP.get(parts[0].toLowerCase());
    if (!rtype) {
      return {
        rules: null,
        error: t("global.sub_custom_rules_err_line", {
          line: lineNo,
          reason: t("global.sub_custom_rules_reason_type"),
        }),
      };
    }
    const rval = parts[1];
    const rpolicy = SUB_RULE_POLICY_MAP.get(parts[2].toLowerCase());
    if (!rpolicy) {
      return {
        rules: null,
        error: t("global.sub_custom_rules_err_line", {
          line: lineNo,
          reason: t("global.sub_custom_rules_reason_policy"),
        }),
      };
    }
    if (!rval || /\s/.test(rval) || /[\u0000-\u001f\u007f\u0085\u2028\u2029[\]=;]/.test(rval)) {
      return {
        rules: null,
        error: t("global.sub_custom_rules_err_line", {
          line: lineNo,
          reason: t("global.sub_custom_rules_reason_value"),
        }),
      };
    }
    if (rtype === "domain" || rtype === "domain_suffix") {
      if (isValidIpv4Host(rval) || isValidIpv6Host(rval) || !SUB_RULE_DOMAIN_RE.test(rval)) {
        return {
          rules: null,
          error: t("global.sub_custom_rules_err_line", {
            line: lineNo,
            reason: t("global.sub_custom_rules_reason_value"),
          }),
        };
      }
    } else if (rtype === "domain_keyword") {
      if (!SUB_RULE_KEYWORD_RE.test(rval)) {
        return {
          rules: null,
          error: t("global.sub_custom_rules_err_line", {
            line: lineNo,
            reason: t("global.sub_custom_rules_reason_value"),
          }),
        };
      }
    } else if (rtype === "ip_cidr") {
      if (!isValidNonZeroCidr(rval)) {
        return {
          rules: null,
          error: t("global.sub_custom_rules_err_line", {
            line: lineNo,
            reason: t("global.sub_custom_rules_reason_cidr"),
          }),
        };
      }
    }
    rules.push({ type: rtype, value: rval, policy: rpolicy });
    if (rules.length > MAX_SUB_CUSTOM_RULES) {
      return {
        rules: null,
        error: t("global.sub_custom_rules_err_max", { max: MAX_SUB_CUSTOM_RULES, count: rules.length }),
      };
    }
  }
  return { rules, error: "" };
}

function renderHy2MportHelpers() {
  const start = Math.trunc(Number($("#g-hy2-mport-start")?.value || 20000));
  const end = Math.trunc(Number($("#g-hy2-mport-end")?.value || 30000));
  const hy2Port = Math.trunc(Number($("#g-hy2-port")?.value || 20821));
  const enabled = Boolean($("#g-hy2-mport-enabled")?.checked);

  // Non-blocking overlap warning for WireGuard (51820) and Tailscale (41641)
  const warnWrap = $("#hy2-mport-overlap-wrap");
  const warnEl = $("#hy2-mport-overlap-warn");
  if (warnWrap && warnEl) {
    const overlaps = [];
    if (enabled && Number.isFinite(start) && Number.isFinite(end) && start < end) {
      if (start <= 51820 && 51820 <= end) overlaps.push("51820 (WireGuard)");
      if (start <= 41641 && 41641 <= end) overlaps.push("41641 (Tailscale)");
    }
    if (overlaps.length) {
      warnEl.textContent = t("global.hy2_mport_overlap_warn", { ports: overlaps.join(", ") });
      warnWrap.hidden = false;
    } else {
      warnEl.textContent = "";
      warnWrap.hidden = true;
    }
  }

  // Client-side read-only firewall templates (strict NIC validation)
  const ifaceInput = $("#hy2-fw-iface");
  const ifaceErr = $("#hy2-fw-iface-error");
  const iptPre = $("#hy2-fw-iptables");
  const nftPre = $("#hy2-fw-nftables");
  if (!ifaceInput || !iptPre || !nftPre) return;

  const iface = ifaceInput.value.trim();
  const validRange = Number.isInteger(start) && Number.isInteger(end) && start >= 1024 && end <= 65535 && start < end;
  const validPort = Number.isInteger(hy2Port) && hy2Port >= 1 && hy2Port <= 65535;
  if (!HY2_FW_IFACE_RE.test(iface)) {
    if (ifaceErr) {
      ifaceErr.textContent = t("global.hy2_fw_iface_err");
      ifaceErr.hidden = false;
    }
    iptPre.textContent = "";
    nftPre.textContent = "";
    return;
  }
  if (ifaceErr) {
    ifaceErr.textContent = "";
    ifaceErr.hidden = true;
  }
  if (!validRange || !validPort) {
    iptPre.textContent = t("global.hy2_mport_range_err");
    nftPre.textContent = t("global.hy2_mport_range_err");
    return;
  }

  iptPre.textContent = [
    "# Apply (IPv4 + IPv6)",
    `iptables -t nat -I PREROUTING 1 -i ${iface} -p udp --dport ${start}:${end} -j REDIRECT --to-ports ${hy2Port}`,
    `ip6tables -t nat -I PREROUTING 1 -i ${iface} -p udp --dport ${start}:${end} -j REDIRECT --to-ports ${hy2Port}`,
    "",
    "# Rollback (IPv4 + IPv6)",
    `iptables -t nat -D PREROUTING -i ${iface} -p udp --dport ${start}:${end} -j REDIRECT --to-ports ${hy2Port}`,
    `ip6tables -t nat -D PREROUTING -i ${iface} -p udp --dport ${start}:${end} -j REDIRECT --to-ports ${hy2Port}`,
  ].join("\n");

  nftPre.textContent = [
    "# Apply (nftables inet · IPv4 + IPv6)",
    "nft add table inet relay_box_hy2",
    "nft 'add chain inet relay_box_hy2 prerouting { type nat hook prerouting priority dstnat - 1; policy accept; }'",
    `nft 'add rule inet relay_box_hy2 prerouting iifname "${iface}" udp dport ${start}-${end} counter redirect to :${hy2Port}'`,
    "",
    "# Rollback",
    "nft delete table inet relay_box_hy2",
  ].join("\n");
}

function loadSettings() {
  return runDeduped("settings", async () => {
    try {
      const data = await api("/api/settings");
      state.settings = structuredClone(data.settings);
      state.builtinRuleSets = Array.isArray(data.builtin_rule_sets) ? data.builtin_rule_sets : [];
      state.geoStatus = data.geo_status || null;
      state.loaded.settings = true;
      state.originalPorts = {
        public_vless_port: state.settings.public_vless_port,
        sub_port: state.settings.sub_port,
        lan_auto_port: state.settings.lan_auto_port,
        public_hy2_port: state.settings.public_hy2_port,
        public_ws_port: state.settings.public_ws_port,
        public_anytls_port: state.settings.public_anytls_port,
        public_tuic_port: state.settings.public_tuic_port,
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
    Number(state.settings?.public_hy2_port || 20821),
    Number(state.settings?.public_ws_port || 20822),
    Number(state.settings?.public_anytls_port || 20823),
    Number(state.settings?.public_tuic_port || 20824),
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
    populateTunOutboundOptions($("#g-tun-outbound")?.value || state.settings?.tun_outbound || "auto");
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
      const pinnedCount = Array.isArray(r.pinned_nodes) ? r.pinned_nodes.length : 0;
      const blockedCount = Array.isArray(r.blocked_nodes) ? r.blocked_nodes.length : 0;
      const overrideBadge = pinnedCount + blockedCount > 0
        ? `<span class="badge mono">${escapeHtml(t("regions.nodes_override_badge", { pinned: pinnedCount, blocked: blockedCount }))}</span>`
        : "";
      return `
      <article class="region-card${isEnabled ? "" : " is-paused"}" data-idx="${idx}">
        <div class="region-card-head">
          <div style="display:flex;align-items:center;gap:0.5rem;flex-wrap:wrap;">
            <span class="region-card-index mono">#${idx + 1}</span>
            <strong class="region-card-title">${escapeHtml(r.remark || r.tag || t("regions.new_name"))}</strong>
            <span class="muted mono region-card-port">:${escapeHtml(r.lan_port)}</span>
            ${overrideBadge}
            ${isEnabled ? "" : `<span class="badge badge-warn">${escapeHtml(t("regions.paused_badge"))}</span>`}
          </div>
          <div class="head-actions">
            <button type="button" class="btn btn-ghost btn-sm" data-action="toggle-enabled" data-idx="${idx}">${escapeHtml(t(isEnabled ? "regions.pause" : "regions.resume"))}</button>
            <button type="button" class="btn btn-secondary btn-sm" data-action="inspect-nodes" data-idx="${idx}">${escapeHtml(t("regions.nodes_btn"))}</button>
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
  populateTunOutboundOptions($("#g-tun-outbound")?.value || state.settings?.tun_outbound || "auto");
}

function isLoopbackDomain(domain) {
  const val = String(domain || "").trim().toLowerCase();
  return val === "127.0.0.1" || val === "localhost";
}

function allowsLoopbackDomain(settings = state.settings) {
  if (!settings) return false;
  if (settings.desktop_client_mode === true) return true;
  return !(
    settings.public_vless_enabled !== false ||
    Boolean(settings.public_hy2_enabled) ||
    Boolean(settings.public_ws_enabled) ||
    Boolean(settings.public_anytls_enabled) ||
    Boolean(settings.public_tuic_enabled)
  );
}

function populateGlobalForm() {
  const s = state.settings;
  if (!s) return;
  let domainVal = s.domain || "";
  const setupHostPanel = $("#regions-setup-host-panel");
  setupHostPanel.hidden = !state.setupMode;
  if (state.setupMode && domainVal === "relay.example.com") {
    const host = String(location.hostname || "").trim();
    if (allowsLoopbackDomain(s)) {
      domainVal = isLoopbackDomain(host) || !isPlaceholderOrLoopback(host) ? host : "127.0.0.1";
    } else {
      domainVal = !isPlaceholderOrLoopback(host) ? host : "";
    }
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
  const customRulesEl = $("#g-sub-custom-rules");
  if (customRulesEl) customRulesEl.value = formatSubCustomRules(s.sub_custom_rules);
  const customRulesErr = $("#sub-custom-rules-error");
  if (customRulesErr) {
    customRulesErr.hidden = true;
    customRulesErr.textContent = "";
  }
  $("#g-clash-api-port").value = s.clash_api_port ?? 20891;
  $("#g-hy2-enabled").checked = Boolean(s.public_hy2_enabled);
  $("#g-hy2-port").value = s.public_hy2_port ?? 20821;
  $("#g-hy2-up").value = s.public_hy2_up_mbps ?? 100;
  $("#g-hy2-down").value = s.public_hy2_down_mbps ?? 100;
  $("#g-hy2-masquerade").value = s.public_hy2_masquerade || "";
  if ($("#g-hy2-mport-enabled")) $("#g-hy2-mport-enabled").checked = Boolean(s.public_hy2_mport_enabled);
  if ($("#g-hy2-mport-start")) $("#g-hy2-mport-start").value = s.public_hy2_mport_start ?? 20000;
  if ($("#g-hy2-mport-end")) $("#g-hy2-mport-end").value = s.public_hy2_mport_end ?? 30000;
  if ($("#g-hy2-hop-interval")) $("#g-hy2-hop-interval").value = s.public_hy2_hop_interval ?? 30;
  renderHy2MportHelpers();
  $("#g-ws-enabled").checked = Boolean(s.public_ws_enabled);
  $("#g-ws-mode").value = s.public_ws_mode === "reverse_proxy" ? "reverse_proxy" : "tls";
  $("#g-ws-port").value = s.public_ws_port ?? 20822;
  $("#g-ws-path").value = s.public_ws_path || "/ws";
  $("#g-ws-host").value = s.public_ws_host || "";
  $("#g-ws-public-port").value = s.public_ws_public_port ?? 443;
  const wsPubPortField = $("#g-ws-pub-port-field");
  if (wsPubPortField) wsPubPortField.hidden = $("#g-ws-mode").value !== "reverse_proxy";
  $("#g-anytls-enabled").checked = Boolean(s.public_anytls_enabled);
  $("#g-anytls-port").value = s.public_anytls_port ?? 20823;
  $("#g-tuic-enabled").checked = Boolean(s.public_tuic_enabled);
  $("#g-tuic-port").value = s.public_tuic_port ?? 20824;
  $("#g-tuic-congestion").value = ["bbr", "cubic", "new_reno"].includes(s.public_tuic_congestion)
    ? s.public_tuic_congestion
    : "bbr";
  $("#g-dns-mode").value = s.dns_mode === "custom" ? "custom" : "local";
  $("#g-dns-strategy").value = ["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"].includes(s.dns_strategy)
    ? s.dns_strategy
    : "prefer_ipv4";
  $("#g-dns-remote").value = s.dns_remote || "";
  $("#g-dns-direct").value = s.dns_direct || "";
  syncDnsFieldsVisibility();
  $("#g-failover-enabled").checked = Boolean(s.failover_enabled);
  $("#g-failover-interval").value = s.failover_interval_seconds ?? 60;
  $("#g-failover-threshold").value = s.failover_threshold ?? 3;
  $("#g-failover-timeout").value = s.failover_timeout_ms ?? 5000;
  $("#g-metrics-enabled").checked = Boolean(s.metrics_enabled);
  $("#g-portal-enabled").checked = Boolean(s.portal_enabled);
  const pubResolveEl = $("#g-public-resolve-private-block");
  if (pubResolveEl) pubResolveEl.checked = Boolean(s.public_resolve_private_block);
  $("#g-default-exclude").value = s.default_exclude_regex ?? DEFAULT_EXCLUDE_REGEX;
  if ($("#g-rule-set-source")) {
    $("#g-rule-set-source").value = s.rule_set_source === "metacubex" ? "metacubex" : "sagernet";
  }
  renderGeoAssetsStatus();
  renderExitNodes();
  renderRouteRules();
  renderRuleSets();
  populateTunFields(s);
  renderTunCapability(state.lastStatus);
  hooks.loadTotpStatus();
  hooks.loadMetricsConfig();
  hooks.loadBackupSyncConfig();
  $("#global-port-warn").hidden = true;
}

const DEFAULT_TUN_EXCLUDE = [
  "127.0.0.0/8",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "169.254.0.0/16",
  "100.64.0.0/10",
];

function populateTunOutboundOptions(selectedVal = "auto") {
  const sel = $("#g-tun-outbound");
  if (!sel) return;
  const enabledTags = (state.settings?.regions || [])
    .filter((r) => r.enabled !== false && r.tag)
    .map((r) => String(r.tag).trim());
  const options = ["auto", ...new Set(enabledTags)];
  const target = selectedVal && options.includes(selectedVal) ? selectedVal : "auto";
  sel.innerHTML = options
    .map((tag) => `<option value="${escapeHtml(tag)}"${tag === target ? " selected" : ""}>${escapeHtml(tag === "auto" ? t("tun.outbound_auto") : tag)}</option>`)
    .join("");
  sel.value = target;
}

function populateTunFields(s) {
  if (!s || !$("#g-tun-enabled")) return;
  $("#g-tun-enabled").checked = Boolean(s.tun_enabled);
  $("#g-tun-interface").value = s.tun_interface_name || "rb-tun0";
  $("#g-tun-address").value = s.tun_address || "198.18.0.1/30";
  $("#g-tun-mtu").value = s.tun_mtu ?? 1500;
  $("#g-tun-stack").value = ["mixed", "system", "gvisor"].includes(s.tun_stack) ? s.tun_stack : "mixed";
  $("#g-tun-auto-route").checked = Boolean(s.tun_auto_route);
  $("#g-tun-strict-route").checked = Boolean(s.tun_strict_route);
  const excludes = Array.isArray(s.tun_route_exclude_address)
    ? s.tun_route_exclude_address
    : DEFAULT_TUN_EXCLUDE;
  $("#g-tun-exclude").value = excludes.join("\n");
  populateTunOutboundOptions(s.tun_outbound || "auto");
  const enBadge = $("#tun-enabled-badge");
  if (enBadge) enBadge.hidden = !s.tun_enabled;
}

function renderTunCapability(status = state.lastStatus) {
  const badge = $("#tun-cap-badge");
  const reasonEl = $("#tun-cap-reason");
  const toggleEl = $("#g-tun-enabled");
  const enBadge = $("#tun-enabled-badge");
  if (!badge && !toggleEl) return;

  const capable = Boolean(status?.tun_capable);
  const hasStatus = Boolean(status && typeof status.tun_capable === "boolean");
  const currentlyEnabled = Boolean(toggleEl?.checked || state.settings?.tun_enabled || status?.tun_enabled);

  if (badge) {
    badge.classList.remove("badge-ok", "badge-warn", "badge-fail");
    if (!hasStatus) {
      badge.classList.add("badge-warn");
      badge.textContent = t("tun.cap_checking");
    } else if (capable) {
      badge.classList.add("badge-ok");
      badge.textContent = t("tun.cap_supported");
    } else {
      badge.classList.add("badge-fail");
      badge.textContent = t("tun.cap_unavailable");
    }
  }
  if (reasonEl) {
    if (!hasStatus) {
      reasonEl.textContent = "";
    } else if (capable) {
      reasonEl.textContent = status.tun_reason || t("tun.cap_supported_hint");
    } else {
      reasonEl.textContent = status.tun_reason || t("tun.cap_unavailable_hint");
    }
  }
  if (toggleEl) {
    toggleEl.disabled = hasStatus && !capable && !currentlyEnabled;
  }
  if (enBadge) {
    enBadge.hidden = !currentlyEnabled;
  }
}

function checkPortChangedWarning() {
  if (!state.originalPorts) return;
  const changed =
    Number($("#g-vless-port").value) !== Number(state.originalPorts.public_vless_port) ||
    Number($("#g-sub-port").value) !== Number(state.originalPorts.sub_port) ||
    Number($("#g-auto-port").value) !== Number(state.originalPorts.lan_auto_port) ||
    Number($("#g-hy2-port").value) !== Number(state.originalPorts.public_hy2_port) ||
    Number($("#g-ws-port").value) !== Number(state.originalPorts.public_ws_port) ||
    Number($("#g-anytls-port").value) !== Number(state.originalPorts.public_anytls_port) ||
    Number($("#g-tuic-port").value) !== Number(state.originalPorts.public_tuic_port);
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
  if ($("#g-sub-custom-rules")) {
    const parsedRules = parseSubCustomRules($("#g-sub-custom-rules").value);
    if (parsedRules.error) {
      throw new Error(parsedRules.error);
    }
    s.sub_custom_rules = parsedRules.rules;
  }
  s.clash_api_port = Number($("#g-clash-api-port").value);
  s.public_hy2_enabled = $("#g-hy2-enabled").checked;
  s.public_hy2_port = Number($("#g-hy2-port").value) || 20821;
  s.public_hy2_up_mbps = Number($("#g-hy2-up").value) || 100;
  s.public_hy2_down_mbps = Number($("#g-hy2-down").value) || 100;
  s.public_hy2_masquerade = $("#g-hy2-masquerade").value.trim();
  if ($("#g-hy2-mport-enabled")) {
    s.public_hy2_mport_enabled = Boolean($("#g-hy2-mport-enabled").checked);
    s.public_hy2_mport_start = Math.trunc(Number($("#g-hy2-mport-start")?.value || 20000));
    s.public_hy2_mport_end = Math.trunc(Number($("#g-hy2-mport-end")?.value || 30000));
    s.public_hy2_hop_interval = Math.trunc(Number($("#g-hy2-hop-interval")?.value || 30));
  }
  s.public_ws_enabled = $("#g-ws-enabled").checked;
  s.public_ws_mode = $("#g-ws-mode").value === "reverse_proxy" ? "reverse_proxy" : "tls";
  s.public_ws_port = Number($("#g-ws-port").value) || 20822;
  s.public_ws_path = $("#g-ws-path").value.trim() || "/ws";
  s.public_ws_host = $("#g-ws-host").value.trim();
  s.public_ws_public_port = Number($("#g-ws-public-port").value) || 443;
  s.public_anytls_enabled = $("#g-anytls-enabled").checked;
  s.public_anytls_port = Number($("#g-anytls-port").value) || 20823;
  s.public_tuic_enabled = $("#g-tuic-enabled").checked;
  s.public_tuic_port = Number($("#g-tuic-port").value) || 20824;
  s.public_tuic_congestion = ["bbr", "cubic", "new_reno"].includes($("#g-tuic-congestion").value)
    ? $("#g-tuic-congestion").value
    : "bbr";
  s.dns_mode = $("#g-dns-mode").value === "custom" ? "custom" : "local";
  s.dns_strategy = ["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"].includes($("#g-dns-strategy").value)
    ? $("#g-dns-strategy").value
    : "prefer_ipv4";
  s.dns_remote = $("#g-dns-remote").value.trim();
  s.dns_direct = $("#g-dns-direct").value.trim();
  s.failover_enabled = $("#g-failover-enabled").checked;
  s.failover_interval_seconds = Number($("#g-failover-interval").value) || 60;
  s.failover_threshold = Number($("#g-failover-threshold").value) || 3;
  s.failover_timeout_ms = Number($("#g-failover-timeout").value) || 5000;
  s.metrics_enabled = $("#g-metrics-enabled").checked;
  s.portal_enabled = $("#g-portal-enabled").checked;
  const pubResolveEl = $("#g-public-resolve-private-block");
  if (pubResolveEl) s.public_resolve_private_block = Boolean(pubResolveEl.checked);
  s.default_exclude_regex = $("#g-default-exclude").value;
  s.rule_set_source = $("#g-rule-set-source")?.value === "metacubex"
    ? "metacubex"
    : (state.settings?.rule_set_source || "sagernet");
  s.exit_nodes = Array.isArray(state.settings?.exit_nodes) ? state.settings.exit_nodes : [];
  s.rule_sets = Array.isArray(state.settings?.rule_sets) ? state.settings.rule_sets : [];
  s.route_rules = Array.isArray(state.settings?.route_rules) ? state.settings.route_rules : [];
  if ($("#g-tun-enabled")) {
    s.tun_enabled = $("#g-tun-enabled").checked;
    s.tun_interface_name = $("#g-tun-interface").value.trim() || "rb-tun0";
    s.tun_address = $("#g-tun-address").value.trim() || "198.18.0.1/30";
    s.tun_mtu = Number($("#g-tun-mtu").value) || 1500;
    s.tun_stack = ["mixed", "system", "gvisor"].includes($("#g-tun-stack").value)
      ? $("#g-tun-stack").value
      : "mixed";
    s.tun_auto_route = $("#g-tun-auto-route").checked;
    s.tun_strict_route = $("#g-tun-strict-route").checked;
    const rawEx = $("#g-tun-exclude").value || "";
    s.tun_route_exclude_address = rawEx
      .split(/[\n,，\s]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    s.tun_outbound = $("#g-tun-outbound").value || "auto";
  }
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
      public_hy2_port: candidateSettings.public_hy2_port,
      public_ws_port: candidateSettings.public_ws_port,
      public_anytls_port: candidateSettings.public_anytls_port,
      public_tuic_port: candidateSettings.public_tuic_port,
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
        if (state.loaded.export) hooks.loadExport();
        if (state.loaded.tls) hooks.loadTls();
      }, 1200);
    } else {
      const refreshes = [loadStatus()];
      if (state.loaded.export) refreshes.push(hooks.loadExport());
      if (state.loaded.tls) refreshes.push(hooks.loadTls());
      if ($("#settings-history-disclosure")?.open) refreshes.push(hooks.loadSettingsHistory());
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

function renderGeoAssetsStatus() {
  const el = $("#geo-assets-status");
  if (!el) return;
  const status = state.geoStatus;
  if (status?.last_updated_at) {
    const parsed = new Date(status.last_updated_at);
    const formatted = Number.isNaN(parsed.getTime()) ? status.last_updated_at : parsed.toLocaleString();
    el.textContent = t("rules.geo_status_updated", { time: formatted });
  } else {
    el.textContent = t("rules.geo_status_builtin", {
      ready: status?.ready_count ?? 0,
      total: status?.total_count ?? 4,
    });
  }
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

const nodeInspector = {
  idx: -1,
  tag: "",
  remark: "",
  group: "",
  fromCache: false,
  nodes: [],
  pinned: [],
  blocked: [],
  failoverEvents: [],
  probeErrors: {},
};

function renderNodeInspectorFailover() {
  const banner = $("#region-nodes-failover");
  const countEl = $("#region-nodes-failover-count");
  const listEl = $("#region-nodes-failover-list");
  if (!banner || !listEl) return;
  const events = Array.isArray(nodeInspector.failoverEvents) ? nodeInspector.failoverEvents : [];
  if (!events.length) {
    banner.hidden = true;
    listEl.innerHTML = "";
    return;
  }
  banner.hidden = false;
  if (countEl) countEl.textContent = String(events.length);
  listEl.innerHTML = events
    .slice(0, 8)
    .map((ev) => {
      const fromLabel = ev.from_remark || ev.from_candidate || ev.from || "--";
      const toLabel = ev.to_remark || ev.to_candidate || ev.to || "--";
      const ts = ev.ts || ev.timestamp || "";
      const delayPart = ev.delay_ms !== null && ev.delay_ms !== undefined ? ` (${Number(ev.delay_ms)}ms)` : "";
      return `<li class="mono">${escapeHtml(ts)} · ${escapeHtml(fromLabel)} → ${escapeHtml(toLabel)}${escapeHtml(delayPart)}</li>`;
    })
    .join("");
}

function syncDnsFieldsVisibility() {
  const isCustom = $("#g-dns-mode")?.value === "custom";
  for (const sel of ["#g-dns-strategy-field", "#g-dns-remote-field", "#g-dns-direct-field"]) {
    const el = $(sel);
    if (el) el.hidden = !isCustom;
  }
}

function renderNodeInspectorList() {
  const metaEl = $("#region-nodes-meta");
  const listEl = $("#region-nodes-list");
  if (!metaEl || !listEl) return;
  const query = ($("#region-nodes-filter")?.value || "").trim().toLowerCase();
  const pinnedSet = new Set(nodeInspector.pinned);
  const blockedSet = new Set(nodeInspector.blocked);
  const srcLabel = nodeInspector.fromCache ? t("nodes.src_cache") : t("nodes.src_live");
  metaEl.textContent = t("nodes.meta_summary", {
    total: nodeInspector.nodes.length,
    source: srcLabel,
    pinned: nodeInspector.pinned.length,
    blocked: nodeInspector.blocked.length,
  });

  const rows = [];
  nodeInspector.nodes.forEach((n, idx) => {
    const remark = String(n.remark || "");
    const proto = String(n.protocol || "");
    const server = String(n.server || "");
    if (
      query
      && !remark.toLowerCase().includes(query)
      && !proto.toLowerCase().includes(query)
      && !server.toLowerCase().includes(query)
    ) {
      return;
    }
    const cleanRemark = remark.trim();
    const isPinned = pinnedSet.has(cleanRemark);
    const isBlocked = blockedSet.has(cleanRemark);
    const isSelected = Boolean(n.selected);
    const rowCls = isPinned ? " is-pinned" : isBlocked ? " is-blocked" : "";
    let statusBadge = "";
    if (isPinned) {
      statusBadge = `<span class="badge badge-ok">${escapeHtml(t("nodes.status_pinned"))}</span>`;
    } else if (isBlocked) {
      statusBadge = `<span class="badge badge-danger">${escapeHtml(t("nodes.status_blocked"))}</span>`;
    } else if (isSelected) {
      statusBadge = `<span class="badge badge-ok">${escapeHtml(t("nodes.status_selected"))}</span>`;
    } else if (n.status === "excluded_regex") {
      statusBadge = `<span class="badge badge-warn">${escapeHtml(t("nodes.status_excluded_regex"))}</span>`;
    } else if (n.status === "excluded_protocol") {
      statusBadge = `<span class="badge badge-warn">${escapeHtml(t("nodes.status_excluded_proto"))}</span>`;
    } else {
      statusBadge = `<span class="badge">${escapeHtml(t("nodes.status_eligible"))}</span>`;
    }
    const probeErr = nodeInspector.probeErrors[idx];
    let delayBadge = "";
    if (isSelected) {
      if (probeErr) {
        delayBadge = `<span class="probe-badge probe-err" title="${escapeHtml(probeErr)}">${escapeHtml(t("dashboard.probe_fail"))}</span>`;
      } else if (n.delay_ms !== null && n.delay_ms !== undefined) {
        const ms = Number(n.delay_ms);
        const cls = ms >= 800 ? "probe-warn" : "probe-ok";
        delayBadge = `<span class="probe-badge ${cls}">${escapeHtml(ms)}ms</span>`;
      }
    }
    const probeBtn = isSelected
      ? `<button type="button" class="btn btn-secondary btn-sm" data-node-act="probe" data-node-idx="${idx}">${escapeHtml(t("dashboard.probe_btn"))}</button>`
      : "";
    rows.push(`
      <div class="node-inspector-row${rowCls}">
        <div class="node-inspector-main">
          <div class="node-inspector-title">
            ${statusBadge}
            <span class="badge mono">${escapeHtml(proto)}</span>
            ${delayBadge}
            <strong>${escapeHtml(remark)}</strong>
          </div>
          <div class="muted mono" style="font-size:var(--text-sm);">${escapeHtml(server)}:${escapeHtml(n.server_port || 0)}</div>
        </div>
        <div class="node-inspector-actions">
          ${probeBtn}
          <button type="button" class="btn ${isPinned ? "btn-primary" : "btn-secondary"} btn-sm" data-node-act="pin" data-node-idx="${idx}">${escapeHtml(t(isPinned ? "nodes.unpin_btn" : "nodes.pin_btn"))}</button>
          <button type="button" class="btn ${isBlocked ? "btn-danger" : "btn-danger-outline"} btn-sm" data-node-act="block" data-node-idx="${idx}">${escapeHtml(t(isBlocked ? "nodes.unblock_btn" : "nodes.block_btn"))}</button>
        </div>
      </div>`);
  });

  listEl.innerHTML = rows.length
    ? rows.join("")
    : `<p class="muted" style="margin:0.5rem 0;">${escapeHtml(t("nodes.empty"))}</p>`;
}

async function openRegionNodesDialog(idx, { refresh = false } = {}) {
  const r = state.settings?.regions?.[idx];
  const tag = String(r?.tag || "").trim();
  if (state.setupMode || !tag) {
    showToast(t("nodes.unsaved_setup"), "warn");
    return;
  }
  const dialog = $("#region-nodes-dialog");
  const errBox = $("#region-nodes-error");
  const listEl = $("#region-nodes-list");
  const metaEl = $("#region-nodes-meta");
  const refreshBtn = $("#btn-region-nodes-refresh");
  if (!dialog || !listEl || !metaEl) return;

  nodeInspector.idx = idx;
  nodeInspector.tag = tag;
  nodeInspector.remark = String(r.remark || tag);
  nodeInspector.group = "";
  nodeInspector.failoverEvents = [];
  nodeInspector.probeErrors = {};
  $("#region-nodes-title").textContent = t("nodes.dialog_title_region", { name: nodeInspector.remark });
  errBox.hidden = true;
  errBox.textContent = "";
  const foBanner = $("#region-nodes-failover");
  if (foBanner) foBanner.hidden = true;
  metaEl.textContent = t("nodes.loading");
  listEl.innerHTML = `<p class="muted" style="margin:0.5rem 0;">${escapeHtml(t("nodes.loading"))}</p>`;
  if (!refresh && $("#region-nodes-filter")) $("#region-nodes-filter").value = "";
  if (!dialog.open) dialog.showModal();
  if (refreshBtn) setBtnLoading(refreshBtn, true, t("nodes.refreshing"));
  try {
    const data = await api(`/api/regions/${encodeURIComponent(tag)}/nodes${refresh ? "?refresh=1" : ""}`);
    nodeInspector.fromCache = Boolean(data.from_cache);
    nodeInspector.nodes = Array.isArray(data.nodes) ? data.nodes : [];
    nodeInspector.pinned = Array.isArray(data.pinned_nodes) ? [...data.pinned_nodes] : [];
    nodeInspector.blocked = Array.isArray(data.blocked_nodes) ? [...data.blocked_nodes] : [];
    nodeInspector.group = String(
      data.failover?.group || data.selector_group || state.lastTelemetry?.regions?.[tag]?.selector_group || tag
    );
    if (Array.isArray(data.failover?.recent_events)) {
      nodeInspector.failoverEvents = data.failover.recent_events;
    } else if (Array.isArray(data.failover_events)) {
      nodeInspector.failoverEvents = data.failover_events;
    } else {
      const allEvents = state.lastTelemetry?.failover?.state?.recent_events;
      nodeInspector.failoverEvents = Array.isArray(allEvents)
        ? allEvents.filter((ev) => {
            const g = String(ev.group || "").toLowerCase();
            const reg = String(ev.region || "").toLowerCase();
            return reg === tag || g === tag || g === `${tag}-hop`;
          })
        : [];
    }
    renderNodeInspectorFailover();
    renderNodeInspectorList();
  } catch (err) {
    errBox.textContent = err.message;
    errBox.hidden = false;
    metaEl.textContent = "";
    listEl.innerHTML = "";
  } finally {
    if (refreshBtn) setBtnLoading(refreshBtn, false);
  }
}

function bindRegionsAndGlobalEvents() {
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

  $("#g-ws-mode").addEventListener("change", () => {
    const field = $("#g-ws-pub-port-field");
    if (field) field.hidden = $("#g-ws-mode").value !== "reverse_proxy";
    setGlobalDirty(true);
  });
  $("#g-dns-mode").addEventListener("change", () => {
    syncDnsFieldsVisibility();
    setGlobalDirty(true);
  });
  $("#g-tun-enabled")?.addEventListener("change", () => {
    const enBadge = $("#tun-enabled-badge");
    if (enBadge) enBadge.hidden = !$("#g-tun-enabled").checked;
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
      const res = await api("/api/probe/sni", { method: "POST", body: { sni } });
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

  // Structured sub_custom_rules inline validation
  $("#g-sub-custom-rules")?.addEventListener("input", () => {
    const errBox = $("#sub-custom-rules-error");
    if (!errBox) return;
    const { error } = parseSubCustomRules($("#g-sub-custom-rules").value);
    if (error) {
      errBox.textContent = error;
      errBox.hidden = false;
    } else {
      errBox.textContent = "";
      errBox.hidden = true;
    }
  });

  // Hysteria2 port hopping helpers & firewall template copy
  for (const sel of ["#g-hy2-mport-enabled", "#g-hy2-mport-start", "#g-hy2-mport-end", "#g-hy2-port", "#hy2-fw-iface"]) {
    $(sel)?.addEventListener("input", renderHy2MportHelpers);
    $(sel)?.addEventListener("change", renderHy2MportHelpers);
  }
  $("#btn-copy-hy2-iptables")?.addEventListener("click", () => {
    const text = $("#hy2-fw-iptables")?.textContent || "";
    if (text && !$("#hy2-fw-iface-error")?.textContent) copyText(text, t("global.hy2_fw_copy_ipt"));
  });
  $("#btn-copy-hy2-nftables")?.addEventListener("click", () => {
    const text = $("#hy2-fw-nftables")?.textContent || "";
    if (text && !$("#hy2-fw-iface-error")?.textContent) copyText(text, t("global.hy2_fw_copy_nft"));
  });

  // WireGuard .conf paste import dialog (client-side only)
  const wgDialog = $("#wg-import-dialog");
  const wgText = $("#wg-import-text");
  const wgFile = $("#wg-import-file");
  const wgWarn = $("#wg-import-warnings");
  const wgErr = $("#wg-import-error");
  const clearWgImportDialog = () => {
    if (wgText) wgText.value = "";
    if (wgFile) wgFile.value = "";
    if (wgWarn) {
      wgWarn.textContent = "";
      wgWarn.hidden = true;
    }
    if (wgErr) {
      wgErr.textContent = "";
      wgErr.hidden = true;
    }
  };
  const updateWgWarnings = (parsed) => {
    if (!wgWarn) return;
    const parts = [];
    if (parsed.dangerousDirectives?.length) {
      parts.push(t("wg_import.warn_dangerous", { items: parsed.dangerousDirectives.join(", ") }));
    }
    const nonDangerous = (parsed.ignoredDirectives || []).filter(
      (d) => !(parsed.dangerousDirectives || []).includes(d)
    );
    if (nonDangerous.length) {
      parts.push(t("wg_import.warn_ignored", { items: nonDangerous.join(", ") }));
    }
    if (parts.length) {
      wgWarn.textContent = parts.join(" · ");
      wgWarn.hidden = false;
    } else {
      wgWarn.textContent = "";
      wgWarn.hidden = true;
    }
  };
  $("#btn-import-wg")?.addEventListener("click", () => {
    clearWgImportDialog();
    wgDialog?.showModal();
    wgText?.focus();
  });
  $("#btn-wg-import-cancel")?.addEventListener("click", () => {
    clearWgImportDialog();
    wgDialog?.close();
  });
  wgDialog?.addEventListener("close", clearWgImportDialog);
  wgFile?.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file || !wgText) return;
    if (file.size > MAX_WG_CONF_BYTES) {
      if (wgErr) {
        wgErr.textContent = t("wg_import.file_too_large", { max: MAX_WG_CONF_BYTES });
        wgErr.hidden = false;
      }
      e.target.value = "";
      return;
    }
    const content = await file.text();
    const linesCount = content.split(/\r\n|\r|\n/).length;
    if (linesCount > MAX_WG_CONF_LINES) {
      if (wgErr) {
        wgErr.textContent = `WireGuard config exceeds ${MAX_WG_CONF_LINES} lines limit (got ${linesCount})`;
        wgErr.hidden = false;
      }
      e.target.value = "";
      return;
    }
    wgText.value = content;
    if (wgErr) wgErr.hidden = true;
    try {
      updateWgWarnings(parseWireGuardConf(content));
    } catch {
      if (wgWarn) wgWarn.hidden = true;
    }
  });
  wgText?.addEventListener("input", () => {
    if (wgErr) wgErr.hidden = true;
    const raw = wgText.value;
    if (!raw.trim()) {
      if (wgWarn) wgWarn.hidden = true;
      return;
    }
    try {
      updateWgWarnings(parseWireGuardConf(raw));
    } catch {
      if (wgWarn) wgWarn.hidden = true;
    }
  });
  $("#wg-import-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!state.settings || !wgText) return;
    const raw = wgText.value;
    if (!raw.trim()) {
      if (wgErr) {
        wgErr.textContent = t("wg_import.empty_err");
        wgErr.hidden = false;
      }
      return;
    }
    let parsed;
    try {
      parsed = parseWireGuardConf(raw);
    } catch (err) {
      if (wgErr) {
        wgErr.textContent = err.message;
        wgErr.hidden = false;
      }
      return;
    }
    if (!Array.isArray(state.settings.exit_nodes)) state.settings.exit_nodes = [];
    const usedIds = new Set(state.settings.exit_nodes.map((x) => String(x.id || "").toLowerCase()));
    let n = 1;
    while (usedIds.has(`wg-${n}`)) n += 1;
    const id = `wg-${n}`;
    state.settings.exit_nodes.push({
      id,
      remark: `WireGuard ${n}`,
      type: "wireguard",
      server: parsed.server,
      server_port: parsed.server_port,
      local_address: [...parsed.local_address],
      mtu: parsed.mtu,
      private_key: parsed.private_key,
      peer_public_key: parsed.public_key,
      pre_shared_key: parsed.pre_shared_key,
      reserved: [...parsed.reserved],
    });
    const warnedItems = [...(parsed.ignoredDirectives || [])];
    clearWgImportDialog();
    wgDialog?.close();
    const exitDetails = $("#exit-nodes-disclosure");
    if (exitDetails) exitDetails.open = true;
    setGlobalDirty(true);
    renderExitNodes();
    renderRegions();
    if (warnedItems.length) {
      showToast(t("wg_import.imported_warn_toast", { id, items: warnedItems.join(", ") }), "warn");
    } else {
      showToast(t("wg_import.imported_toast", { id }), "ok");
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

  const addRule = (id, name, domains, outbound, ruleSets = []) => {
    if (!state.settings) return;
    if (!Array.isArray(state.settings.route_rules)) state.settings.route_rules = [];
    let rid = id;
    const used = new Set(state.settings.route_rules.map((r) => r.id));
    let n = 1;
    while (used.has(rid)) rid = `${id}-${++n}`;
    state.settings.route_rules.push({ id: rid, name, enabled: true, domains, rule_sets: ruleSets, outbound });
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
    addRule("non-cn-proxy", "Non-CN Proxy (!CN)", [], "auto", ["geosite-geolocation-not-cn"]);
    addRule("cn-direct", "CN Direct", [], "direct", ["geosite-cn", "geoip-cn"]);
  });
  const geoSourceEl = $("#g-rule-set-source");
  if (geoSourceEl) {
    geoSourceEl.addEventListener("change", () => {
      if (!state.settings) return;
      state.settings.rule_set_source = geoSourceEl.value === "metacubex" ? "metacubex" : "sagernet";
      setGlobalDirty(true);
    });
  }
  const geoRefreshBtn = $("#btn-refresh-geo");
  if (geoRefreshBtn) {
    geoRefreshBtn.addEventListener("click", async () => {
      const source = $("#g-rule-set-source")?.value || state.settings?.rule_set_source || "sagernet";
      setBtnLoading(geoRefreshBtn, true, t("rules.geo_refreshing"));
      try {
        const res = await api("/api/geo/refresh", {
          method: "POST",
          body: { source },
        });
        state.geoStatus = res.geo_status || state.geoStatus;
        renderGeoAssetsStatus();
        if (Number(res.updated_count || 0) > 0) {
          showToast(t("rules.geo_refresh_ok", { updated: res.updated_count, total: res.total_count }), "ok");
        } else {
          showToast(t("rules.geo_refresh_fail"), "error");
        }
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        setBtnLoading(geoRefreshBtn, false);
      }
    });
  }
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
      pinned_nodes: [],
      blocked_nodes: [],
    });
    markRegionsDirty();
    renderRegions();
  });

  $("#btn-save-regions").addEventListener("click", () => {
    if (!state.settings) return;
    if (state.setupMode) {
      const setupDomain = $("#setup-domain").value.trim();
      const allowLoopback = allowsLoopbackDomain(state.settings);
      const isAllowedLoopback = allowLoopback && isLoopbackDomain(setupDomain);
      if (!isAllowedLoopback && (!setupDomain || setupDomain.toLowerCase() === "relay.example.com")) {
        const errBox = $("#regions-save-error");
        errBox.textContent = t("regions.setup_host_required");
        errBox.hidden = false;
        $("#setup-domain").focus();
        return;
      }
      $("#g-domain").value = setupDomain;
    }
    const merged = (() => {
      try {
        return readGlobalIntoSettings();
      } catch (err) {
        const errBox = $("#regions-save-error");
        errBox.textContent = err.message;
        errBox.hidden = false;
        showToast(err.message, "error");
        return null;
      }
    })();
    if (!merged) return;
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
    hooks.switchTab("global");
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
    } else if (action === "inspect-nodes") {
      await openRegionNodesDialog(idx);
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

  // Upstream Node Inspector events
  $("#region-nodes-filter")?.addEventListener("input", renderNodeInspectorList);
  $("#region-nodes-list")?.addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-node-act]");
    if (!btn) return;
    const nIdx = Number(btn.dataset.nodeIdx);
    const node = nodeInspector.nodes[nIdx];
    if (!node) return;
    const act = btn.dataset.nodeAct;
    if (act === "probe") {
      const group = String(node.group || nodeInspector.group || nodeInspector.tag || "").trim();
      const candidate = String(node.candidate_tag || "").trim();
      const payload = candidate ? { tag: nodeInspector.tag, group, candidate } : { tag: nodeInspector.tag };
      setBtnLoading(btn, true, t("dashboard.probing"));
      try {
        const res = await api("/api/proxies/delay", {
          method: "POST",
          body: payload,
        });
        let ms = null;
        if (res.delay_ms !== undefined) {
          ms = res.delay_ms;
        } else if (res.delays && typeof res.delays === "object") {
          ms = candidate && candidate in res.delays
            ? res.delays[candidate]
            : group in res.delays
              ? res.delays[group]
              : res.delays[nodeInspector.tag];
        }
        if (ms !== null && ms !== undefined) {
          node.delay_ms = Number(ms);
          delete nodeInspector.probeErrors[nIdx];
          showToast(t("nodes.probe_ok", { ms: Number(ms) }), "ok");
        } else {
          node.delay_ms = null;
          nodeInspector.probeErrors[nIdx] = t("nodes.probe_timeout");
          showToast(t("nodes.probe_timeout"), "error");
        }
      } catch (err) {
        nodeInspector.probeErrors[nIdx] = err.message || t("dashboard.probe_fail");
        showToast(err.message, "error");
      } finally {
        setBtnLoading(btn, false);
        renderNodeInspectorList();
      }
      return;
    }
    const remark = String(node.remark || "").trim();
    if (!remark) return;
    if (act === "pin") {
      if (nodeInspector.pinned.includes(remark)) {
        nodeInspector.pinned = nodeInspector.pinned.filter((x) => x !== remark);
      } else {
        nodeInspector.pinned = [...nodeInspector.pinned, remark];
        nodeInspector.blocked = nodeInspector.blocked.filter((x) => x !== remark);
      }
    } else if (act === "block") {
      if (nodeInspector.blocked.includes(remark)) {
        nodeInspector.blocked = nodeInspector.blocked.filter((x) => x !== remark);
      } else {
        nodeInspector.blocked = [...nodeInspector.blocked, remark];
        nodeInspector.pinned = nodeInspector.pinned.filter((x) => x !== remark);
      }
    }
    renderNodeInspectorList();
  });
  $("#btn-region-nodes-refresh")?.addEventListener("click", () => {
    if (nodeInspector.idx >= 0) openRegionNodesDialog(nodeInspector.idx, { refresh: true });
  });
  $("#btn-region-nodes-clear")?.addEventListener("click", () => {
    nodeInspector.pinned = [];
    nodeInspector.blocked = [];
    renderNodeInspectorList();
  });
  $("#btn-region-nodes-cancel")?.addEventListener("click", () => {
    $("#region-nodes-dialog")?.close();
  });
  $("#btn-region-nodes-save")?.addEventListener("click", async () => {
    if (!nodeInspector.tag) return;
    const btn = $("#btn-region-nodes-save");
    const errBox = $("#region-nodes-error");
    errBox.hidden = true;
    setBtnLoading(btn, true, t("btn.saving"));
    try {
      const res = await api(`/api/regions/${encodeURIComponent(nodeInspector.tag)}/nodes`, {
        method: "PUT",
        body: {
          pinned_nodes: nodeInspector.pinned,
          blocked_nodes: nodeInspector.blocked,
        },
      });
      const target = state.settings?.regions?.[nodeInspector.idx];
      if (target && String(target.tag || "").toLowerCase() === nodeInspector.tag) {
        target.pinned_nodes = Array.isArray(res.pinned_nodes) ? [...res.pinned_nodes] : [...nodeInspector.pinned];
        target.blocked_nodes = Array.isArray(res.blocked_nodes) ? [...res.blocked_nodes] : [...nodeInspector.blocked];
      }
      renderRegions();
      $("#region-nodes-dialog")?.close();
      showToast(t("nodes.saved_toast", { name: nodeInspector.remark || nodeInspector.tag }), "ok");
      const refreshes = [loadStatus()];
      if ($("#settings-history-disclosure")?.open) refreshes.push(hooks.loadSettingsHistory());
      await Promise.all(refreshes);
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    } finally {
      setBtnLoading(btn, false);
    }
  });

  // Global form
  $("#global-form").addEventListener("input", () => {
    setGlobalDirty(true);
  });
  ["#g-vless-port", "#g-sub-port", "#g-auto-port", "#g-hy2-port", "#g-ws-port", "#g-anytls-port", "#g-tuic-port"].forEach((sel) =>
    $(sel).addEventListener("input", checkPortChangedWarning)
  );
  $("#global-form").addEventListener("submit", (e) => {
    e.preventDefault();
    if (!state.settings) return;
    const advDetails = $("#global-advanced-details");
    const customRulesEl = $("#g-sub-custom-rules");
    const customRulesErr = $("#sub-custom-rules-error");
    if (customRulesEl) {
      const parsedRules = parseSubCustomRules(customRulesEl.value);
      if (parsedRules.error) {
        if (advDetails) advDetails.open = true;
        if (customRulesErr) {
          customRulesErr.textContent = parsedRules.error;
          customRulesErr.hidden = false;
        }
        customRulesEl.focus();
        return;
      }
    }
    if ($("#g-hy2-mport-enabled")?.checked) {
      const sPort = Number($("#g-hy2-mport-start")?.value);
      const ePort = Number($("#g-hy2-mport-end")?.value);
      const hopInt = Number($("#g-hy2-hop-interval")?.value);
      const span = ePort - sPort + 1;
      if (
        !Number.isInteger(sPort) ||
        !Number.isInteger(ePort) ||
        !(sPort >= 1024 && sPort < ePort && ePort <= 65535 && span >= 10 && span <= 20000) ||
        !Number.isInteger(hopInt) ||
        hopInt < 10 ||
        hopInt > 3600
      ) {
        if (advDetails) advDetails.open = true;
        const errBox = $("#global-save-error");
        errBox.textContent = t("global.hy2_mport_range_err");
        errBox.hidden = false;
        $("#g-hy2-mport-start")?.focus();
        return;
      }
    }
    if (advDetails && advDetails.querySelector(":invalid")) {
      advDetails.open = true;
    }
    const tunDetails = $("#tun-disclosure");
    if (tunDetails && tunDetails.querySelector(":invalid")) {
      tunDetails.open = true;
    }
    if (!e.target.checkValidity()) {
      e.target.reportValidity();
      return;
    }
    let merged;
    try {
      merged = readGlobalIntoSettings();
    } catch (err) {
      const errBox = $("#global-save-error");
      errBox.textContent = err.message;
      errBox.hidden = false;
      return;
    }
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
      await hooks.loadExport();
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
}

export {
  loadSettings,
  markRegionsDirty,
  nextFreeLanPort,
  renderRegions,
  populateGlobalForm,
  checkPortChangedWarning,
  readGlobalIntoSettings,
  saveSettings,
  previewRegion,
  loadAuthUsers,
  renderAuthUsers,
  renderExitNodes,
  getAvailableRuleSets,
  renderRuleSets,
  renderRouteRules,
  renderTunCapability,
  renderHy2MportHelpers,
  parseSubCustomRules,
  formatSubCustomRules,
  bindRegionsAndGlobalEvents,
};
