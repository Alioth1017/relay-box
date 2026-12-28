import {
  $,
  $$,
  api,
  copyText,
  escapeHtml,
  formatBytesHuman,
  formatRate,
  hooks,
  runDeduped,
  setBtnLoading,
  showToast,
  state,
  t,
} from "./core.mjs";

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = {}, text = undefined) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== undefined && v !== null) el.setAttribute(k, String(v));
  }
  if (text !== undefined) el.textContent = String(text);
  return el;
}

function truncateTopoLabel(str, max = 24) {
  const s = String(str ?? "");
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

function clearTopology() {
  state.lastTopologySig = "";
  const svg = $("#topology-svg") || $(".topology-svg");
  if (svg) svg.replaceChildren();
}

function collectTopologyInbounds(data) {
  const ports = Array.isArray(data?.ports) ? data.ports : [];
  const autoPortObj = ports.find((p) => p.label === "in-auto");
  const pubPortObj = ports.find((p) => p.label === "in-vless-public");
  const pills = [
    {
      label: `LAN :${autoPortObj ? autoPortObj.port : 20810}+`,
      full: `LAN mixed :${autoPortObj ? autoPortObj.port : 20810}+`,
      open: autoPortObj ? Boolean(autoPortObj.open) : false,
    },
    {
      label: `Reality :${pubPortObj ? pubPortObj.port : 20820}`,
      full: `Public Reality :${pubPortObj ? pubPortObj.port : 20820}`,
      open: pubPortObj ? Boolean(pubPortObj.open) : false,
    },
  ];
  for (const p of ports) {
    const lbl = String(p.label || "");
    if (lbl.startsWith("in-hy2-public")) {
      pills.push({ label: `Hy2 :${p.port}`, full: `${lbl} :${p.port}`, open: Boolean(p.open) });
    } else if (lbl.startsWith("in-vless-ws")) {
      pills.push({ label: `WS :${p.port}`, full: `${lbl} :${p.port}`, open: Boolean(p.open) });
    } else if (lbl.startsWith("in-anytls-public")) {
      pills.push({ label: `AnyTLS :${p.port}`, full: `${lbl} :${p.port}`, open: Boolean(p.open) });
    } else if (lbl.startsWith("in-tuic-public")) {
      pills.push({ label: `TUIC :${p.port}`, full: `${lbl} :${p.port}`, open: Boolean(p.open) });
    }
  }
  if (data?.tun_enabled) {
    const iface = String(data.tun_interface_name || "rb-tun0");
    pills.push({ label: truncateTopoLabel(`TUN ${iface}`, 18), full: `TUN ${iface}`, open: Boolean(data.sing_box_pid) });
  }
  return pills.slice(0, 7);
}

function renderTopology(data = state.lastStatus, telemetry = state.lastTelemetry, federation = state.lastFederation) {
  const svg = $("#topology-svg") || $(".topology-svg");
  if (!svg || !data) return;

  const inbounds = collectTopologyInbounds(data);
  const subDisabled = data.sub_server_enabled === false;
  const subOk = subDisabled || Boolean(data.sub_server_pid);
  const mode = data.setup_mode
    ? "SETUP"
    : data.sing_box_pid && subOk
      ? "ONLINE"
      : "DEGRADED";

  const upText = telemetry?.available ? formatRate(telemetry.up_bps) : "--";
  const downText = telemetry?.available ? formatRate(telemetry.down_bps) : "--";
  const connText = telemetry?.available ? t("topology.conns_short", { count: Number(telemetry.active_conns || 0) }) : "--";

  const upstreams = Array.isArray(data.upstreams) ? data.upstreams : [];
  const regionMap = telemetry?.regions || {};
  const foGroups = telemetry?.failover?.state?.groups || {};
  const maxRegionPills = upstreams.length > 8 ? 7 : 8;
  const shownRegions = upstreams.slice(0, maxRegionPills).map((u) => {
    const tag = String(u.tag || "");
    const sel = regionMap[tag];
    const fo = foGroups[tag] || foGroups[`${tag}-hop`];
    const fails = Number(fo?.consecutive_failures || 0);
    const delayMs = sel?.delay_ms ?? fo?.last_delay_ms ?? null;
    const pr = state.probeResults[tag];
    let tone = "neutral";
    let delayPart = "";
    if (fails > 0 || (pr && !pr.ok)) {
      tone = "fail";
      delayPart = fails > 0 ? `!${fails}` : "ERR";
    } else if (pr?.ok && pr.latency_ms !== null && pr.latency_ms !== undefined) {
      tone = pr.latency_ms >= 800 ? "warn" : "ok";
      delayPart = `${pr.latency_ms}ms`;
    } else if (delayMs !== null && delayMs !== undefined) {
      tone = Number(delayMs) >= 800 ? "warn" : "ok";
      delayPart = `${delayMs}ms`;
    }
    const detour = u.detour_exit ? ` → ${u.detour_exit}` : "";
    const protoShort = String(u.protocol || "").replace(/\s*\(.*\)$/, "");
    return {
      tag,
      label: truncateTopoLabel(u.remark || tag, 20),
      sub: truncateTopoLabel([protoShort, delayPart].filter(Boolean).join(" · ") + detour, 24),
      full: `${u.remark || tag} (${u.protocol || ""}${delayPart ? `, ${delayPart}` : ""}${u.detour_exit ? `, detour → ${u.detour_exit}` : ""})`,
      tone,
    };
  });
  const extraRegions = Math.max(0, upstreams.length - maxRegionPills);

  const subProto = data.sub_https ? "HTTPS" : "HTTP";
  const subPortObj = (data.ports || []).find((p) => p.label === "sub_server" || p.kind === "sub");
  const subPill = subDisabled
    ? {
        label: t("topology.sub_svc_disabled"),
        sub: t("topology.sub_svc_desktop"),
        full: t("topology.sub_svc_disabled_full"),
        disabled: true,
        open: false,
      }
    : {
        label: t("topology.sub_svc", { proto: subProto }),
        sub: subPortObj ? `:${subPortObj.port}` : subProto,
        full: `Subscription Service (${subProto}${subPortObj ? ` :${subPortObj.port}` : ""})`,
        disabled: false,
        open: subPortObj ? Boolean(subPortObj.open) : Boolean(data.sub_server_pid),
      };

  const peers = Array.isArray(federation?.peers) ? federation.peers : [];
  const fedStatuses = federation?.statuses || {};
  const maxPeers = 6;
  const shownPeers = peers.slice(0, maxPeers).map((p) => {
    const st = fedStatuses[p.id];
    const tone = p.enabled === false ? "neutral" : st?.online ? "ok" : st ? "fail" : "warn";
    const text = truncateTopoLabel(p.prefix || p.name || p.id || "peer", 10);
    return {
      label: text,
      full: `${p.name || p.id} (${p.enabled === false ? "paused" : st?.online ? "online" : "offline"})`,
      tone,
    };
  });
  const extraPeers = Math.max(0, peers.length - maxPeers);

  const sig = JSON.stringify({
    lang: state.lang,
    mode,
    upText,
    downText,
    connText,
    inbounds,
    shownRegions,
    extraRegions,
    subPill,
    shownPeers,
    extraPeers,
  });
  if (sig === state.lastTopologySig) return;
  state.lastTopologySig = sig;

  // Deterministic layered layout
  const W = 460;
  const leftX = 10;
  const leftW = 120;
  const hubX = 166;
  const hubW = 124;
  const hubH = 92;
  const rightX = 322;
  const rightW = 128;
  const topPad = 14;
  const rowGap = 6;
  const leftH = 26;
  const rightH = 30;
  const extraRow = extraRegions > 0 ? 1 : 0;
  const rightCount = shownRegions.length + extraRow + 1; // +1 for Sub Service
  const leftTotalH = inbounds.length * leftH + Math.max(0, inbounds.length - 1) * rowGap;
  const rightTotalH = rightCount * rightH + Math.max(0, rightCount - 1) * rowGap;
  const mainH = Math.max(170, leftTotalH, rightTotalH);
  const fedStripH = shownPeers.length ? 42 : 0;
  const H = topPad + mainH + fedStripH + 14;
  const hubY = Math.round(topPad + (mainH - hubH) / 2);
  const hubMidY = hubY + hubH / 2;

  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);

  const frag = document.createDocumentFragment();
  const defs = svgEl("defs");
  const grad = svgEl("linearGradient", { id: "topo-hub-grad", x1: "0", y1: "0", x2: "1", y2: "1" });
  grad.append(
    svgEl("stop", { offset: "0%", class: "topo-stop-a" }),
    svgEl("stop", { offset: "52%", class: "topo-stop-b" }),
    svgEl("stop", { offset: "100%", class: "topo-stop-c" })
  );
  defs.append(grad);
  frag.append(defs);

  const edgesLayer = svgEl("g", { class: "topo-edges-layer" });
  const nodesLayer = svgEl("g", { class: "topo-nodes-layer" });
  frag.append(edgesLayer, nodesLayer);

  // Left: Inbounds
  const leftStartY = Math.round(topPad + (mainH - leftTotalH) / 2);
  inbounds.forEach((pill, i) => {
    const y = leftStartY + i * (leftH + rowGap);
    const midY = y + leftH / 2;
    const pathD = `M ${leftX + leftW} ${midY} C ${leftX + leftW + 18} ${midY}, ${hubX - 18} ${hubMidY}, ${hubX} ${hubMidY}`;
    edgesLayer.append(svgEl("path", { class: pill.open ? "topo-edge-accent" : "topo-edge", d: pathD }));

    const g = svgEl("g", {
      class: "topo-node-group",
      "data-topo-tab": "export",
      role: "button",
      tabindex: "0",
      "aria-label": pill.full,
    });
    g.append(
      svgEl("title", {}, pill.full),
      svgEl("rect", { class: "topo-node", x: leftX, y, width: leftW, height: leftH, rx: 6 }),
      svgEl("circle", {
        class: `topo-dot ${pill.open ? "is-ok" : "is-fail"}`,
        cx: leftX + 10,
        cy: midY,
        r: 3,
      }),
      svgEl("text", { class: "topo-pill-text", x: leftX + 18, y: midY + 3.5 }, truncateTopoLabel(pill.label, 18))
    );
    nodesLayer.append(g);
  });

  // Right: Regions + optional "+N more" + Sub Service
  const rightStartY = Math.round(topPad + (mainH - rightTotalH) / 2);
  let rIdx = 0;
  shownRegions.forEach((reg) => {
    const y = rightStartY + rIdx * (rightH + rowGap);
    rIdx += 1;
    const midY = y + rightH / 2;
    const pathD = `M ${hubX + hubW} ${hubMidY} C ${hubX + hubW + 18} ${hubMidY}, ${rightX - 18} ${midY}, ${rightX} ${midY}`;
    edgesLayer.append(svgEl("path", {
      class: reg.tone === "fail" ? "topo-edge topo-edge-danger" : "topo-edge-accent",
      d: pathD,
    }));

    const g = svgEl("g", {
      class: "topo-node-group",
      "data-topo-tab": "regions",
      role: "button",
      tabindex: "0",
      "aria-label": reg.full,
    });
    g.append(
      svgEl("title", {}, reg.full),
      svgEl("rect", { class: `topo-node topo-tone-${reg.tone}`, x: rightX, y, width: rightW, height: rightH, rx: 6 }),
      svgEl("circle", { class: `topo-dot is-${reg.tone}`, cx: rightX + 9, cy: y + 11, r: 2.8 }),
      svgEl("text", { class: "topo-pill-title", x: rightX + 16, y: y + 13.5 }, reg.label),
      svgEl("text", { class: "topo-pill-sub", x: rightX + 16, y: y + 24.5 }, reg.sub)
    );
    nodesLayer.append(g);
  });

  if (extraRegions > 0) {
    const y = rightStartY + rIdx * (rightH + rowGap);
    rIdx += 1;
    const midY = y + rightH / 2;
    const extraText = t("topology.more_regions", { count: extraRegions });
    const pathD = `M ${hubX + hubW} ${hubMidY} C ${hubX + hubW + 18} ${hubMidY}, ${rightX - 18} ${midY}, ${rightX} ${midY}`;
    edgesLayer.append(svgEl("path", { class: "topo-edge", d: pathD }));
    const g = svgEl("g", {
      class: "topo-node-group",
      "data-topo-tab": "regions",
      role: "button",
      tabindex: "0",
      "aria-label": extraText,
    });
    g.append(
      svgEl("title", {}, extraText),
      svgEl("rect", { class: "topo-node topo-node-muted", x: rightX, y, width: rightW, height: rightH, rx: 6 }),
      svgEl("text", { class: "topo-pill-title", x: rightX + rightW / 2, y: midY + 3.5, "text-anchor": "middle" }, extraText)
    );
    nodesLayer.append(g);
  }

  // Sub Service pill
  {
    const y = rightStartY + rIdx * (rightH + rowGap);
    const midY = y + rightH / 2;
    const pathD = `M ${hubX + hubW} ${hubMidY} C ${hubX + hubW + 18} ${hubMidY}, ${rightX - 18} ${midY}, ${rightX} ${midY}`;
    edgesLayer.append(svgEl("path", { class: "topo-edge", d: pathD }));
    const g = svgEl("g", {
      class: "topo-node-group",
      "data-topo-tab": "tls",
      role: "button",
      tabindex: "0",
      "aria-label": subPill.full,
    });
    g.append(
      svgEl("title", {}, subPill.full),
      svgEl("rect", { class: subPill.disabled ? "topo-node topo-node-muted" : "topo-node", x: rightX, y, width: rightW, height: rightH, rx: 6 }),
      svgEl("circle", {
        class: subPill.disabled ? "topo-dot is-neutral" : `topo-dot ${subPill.open ? "is-ok" : "is-fail"}`,
        cx: rightX + 9,
        cy: midY,
        r: 2.8,
      }),
      svgEl("text", { class: "topo-pill-title", x: rightX + 16, y: y + 13.5 }, subPill.label),
      svgEl("text", { class: "topo-pill-sub", x: rightX + 16, y: y + 24.5 }, subPill.sub)
    );
    nodesLayer.append(g);
  }

  // Center: Hub (clickable -> #config-dialog)
  const hubCls = mode === "SETUP" ? "topo-hub is-warn" : mode === "DEGRADED" ? "topo-hub is-danger" : "topo-hub";
  const hubTitle = t("topology.hub_title");
  const hubGroup = svgEl("g", {
    class: "topo-node-group",
    "data-topo-action": "config",
    role: "button",
    tabindex: "0",
    "aria-label": hubTitle,
  });
  hubGroup.append(
    svgEl("title", {}, hubTitle),
    svgEl("rect", { id: "topo-hub", class: hubCls, x: hubX, y: hubY, width: hubW, height: hubH, rx: 10 }),
    svgEl("text", { class: "topo-hub-text", x: hubX + hubW / 2, y: hubY + 21, "text-anchor": "middle" }, "relay-box"),
    svgEl("text", { id: "topo-hub-state", class: "topo-hub-badge", x: hubX + hubW / 2, y: hubY + 37, "text-anchor": "middle" }, mode),
    svgEl("text", { class: "topo-hub-metric", x: hubX + hubW / 2, y: hubY + 56, "text-anchor": "middle" }, truncateTopoLabel(`↑${upText} ↓${downText}`, 22)),
    svgEl("text", { class: "topo-hub-metric", x: hubX + hubW / 2, y: hubY + 72, "text-anchor": "middle" }, connText)
  );
  nodesLayer.append(hubGroup);

  // Bottom strip: Federation peer chips (max 6 + "+N peers")
  if (shownPeers.length) {
    const stripY = topPad + mainH + 14;
    edgesLayer.append(svgEl("path", {
      class: "topo-edge",
      d: `M ${hubX + hubW / 2} ${hubY + hubH} L ${hubX + hubW / 2} ${stripY}`,
    }));
    const fedGroup = svgEl("g", {
      class: "topo-node-group",
      "data-topo-tab": "export",
      role: "button",
      tabindex: "0",
      "aria-label": t("topology.fed_label"),
    });
    const chips = [...shownPeers];
    if (extraPeers > 0) {
      chips.push({ label: t("topology.more_peers", { count: extraPeers }), full: `${extraPeers} more peers`, tone: "neutral" });
    }
    const chipW = 54;
    const chipGap = 5;
    const totalChipW = chips.length * chipW + Math.max(0, chips.length - 1) * chipGap;
    let cx = Math.max(10, Math.round((W - totalChipW) / 2));
    chips.forEach((chip) => {
      fedGroup.append(
        svgEl("rect", { class: `topo-node topo-tone-${chip.tone}`, x: cx, y: stripY, width: chipW, height: 22, rx: 5 }),
        svgEl("text", { class: "topo-peer-text", x: cx + chipW / 2, y: stripY + 14.5, "text-anchor": "middle" }, chip.label)
      );
      cx += chipW + chipGap;
    });
    fedGroup.append(svgEl("title", {}, `${t("topology.fed_label")}: ${peers.length}`));
    nodesLayer.append(fedGroup);
  }

  svg.replaceChildren(frag);
}

function renderStatus(data) {
  state.lastStatus = data;
  state.setupMode = !!data.setup_mode;
  $("#setup-alert").hidden = !state.setupMode;
  $("#regions-setup-host-panel").hidden = !state.setupMode;

  const subDisabled = data.sub_server_enabled === false;
  const subOk = subDisabled || Boolean(data.sub_server_pid);
  const pill = $("#status-pill");
  pill.classList.remove("status-idle", "status-ok", "status-warn", "status-danger");
  if (data.setup_mode) {
    pill.classList.add("status-warn");
    $("#status-pill-text").textContent = t("status.setup");
    $("#kpi-mode").textContent = t("status.setup_kpi");
  } else if (data.sing_box_pid && subOk) {
    pill.classList.add("status-ok");
    $("#status-pill-text").textContent = t("status.running");
    $("#kpi-mode").textContent = t("status.running");
  } else {
    pill.classList.add("status-danger");
    $("#status-pill-text").textContent = t("status.abnormal");
    $("#kpi-mode").textContent = t("status.degraded");
  }

  const subPidLabel = subDisabled ? t("status.sub_disabled") : (data.sub_server_pid || "-");
  $("#kpi-pids").textContent = `sb:${data.sing_box_pid || "-"} / sub:${subPidLabel}`;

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

  // Live Relay Topology SVG (strictly createElementNS + textContent)
  const tunBadge = $("#topo-tun-badge");
  if (tunBadge) {
    if (data.tun_enabled) {
      const iface = data.tun_interface_name || "rb-tun0";
      tunBadge.textContent = `TUN · ${iface}`;
      tunBadge.hidden = false;
    } else {
      tunBadge.hidden = true;
    }
  }
  renderTopology(data, state.lastTelemetry, state.lastFederation);
  hooks.renderTunCapability?.(data);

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
  if (state.lastStatus) {
    if (nextRegionsJson !== state.lastTelemetryRegionsJson) {
      state.lastTelemetryRegionsJson = nextRegionsJson;
      renderStatus(state.lastStatus);
    } else {
      renderTopology(state.lastStatus, data, state.lastFederation);
    }
  } else {
    state.lastTelemetryRegionsJson = nextRegionsJson;
  }
  renderFailoverPanel(data.failover);
  if (state.exportData) hooks.renderCustomSubscriptions?.();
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
  hooks.switchTab("dashboard");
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

async function loadDailyUsage() {
  const wrap = $("#daily-chart-wrap");
  if (!wrap) return;
  const days = Number($("#daily-days")?.value || 30);
  const subSel = $("#daily-sub-filter");
  const subId = (subSel?.value || "").trim();
  const params = new URLSearchParams({ days: String(days) });
  if (subId) params.set("sub_id", subId);
  try {
    const data = await api(`/api/telemetry/daily?${params.toString()}`);
    if (subSel && Array.isArray(data.subscriptions)) {
      const prev = subSel.value || "";
      const optionsHtml = [
        `<option value="">${escapeHtml(t("daily.all_subs"))}</option>`,
        ...data.subscriptions.map((sub) => {
          const id = String(sub.id || "");
          const label = String(sub.name || id);
          return `<option value="${escapeHtml(id)}">${escapeHtml(label)}</option>`;
        }),
      ].join("");
      subSel.innerHTML = optionsHtml;
      subSel.value = data.subscriptions.some((s) => String(s.id || "") === prev) ? prev : "";
    }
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
    listEl.innerHTML = `<table class="data-table"><thead><tr><th>Sub</th><th>${escapeHtml(t("conns.col_src_ip"))}</th><th>Host</th><th>Proto</th><th>Traffic</th><th></th></tr></thead><tbody>${rows
      .slice(0, 50)
      .map(
        (r) =>
          `<tr><td class="mono">${escapeHtml(r.sub_id)}</td><td class="mono">${escapeHtml(r.source_ip || "--")}</td><td class="mono">${escapeHtml(`${r.host}:${r.port}`)}</td><td class="mono">${escapeHtml(r.network)}</td><td class="mono">${escapeHtml(formatBytesHuman((r.upload || 0) + (r.download || 0)))}</td><td><button type="button" class="btn btn-danger-outline btn-sm" data-close-conn="${escapeHtml(r.id)}">${escapeHtml(t("conns.close"))}</button></td></tr>`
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

function bindDashboardEvents() {
  // Interactive Dashboard KPI cards & upstream rows
  $$("[data-kpi-action]").forEach((card) => {
    const run = () => {
      const act = card.dataset.kpiAction;
      if (act === "doctor") runDoctor();
      else if (act === "ports") $("#ports-grid").scrollIntoView({ behavior: "smooth", block: "center" });
      else if (act === "tls") hooks.switchTab("tls");
      else if (act === "regions") hooks.switchTab("regions");
    };
    card.addEventListener("click", run);
    card.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        run();
      }
    });
  });
  $("#btn-cert-alert-goto-tls").addEventListener("click", () => hooks.switchTab("tls"));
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
    if (e.target.closest("tr[data-goto-regions]")) hooks.switchTab("regions");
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
      await api("/api/failover/check", { method: "POST", body: {} });
      await loadTelemetry();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  // Interactive topology nodes (single delegated listener)
  const topoSvg = $(".topology-svg");
  if (topoSvg) {
    const activateTopoNode = (target) => {
      const hubNode = target.closest(".topo-node-group[data-topo-action='config']");
      if (hubNode) {
        $("#btn-view-config")?.click();
        return true;
      }
      const tabNode = target.closest(".topo-node-group[data-topo-tab]");
      if (tabNode) {
        hooks.switchTab(tabNode.dataset.topoTab);
        return true;
      }
      return false;
    };
    topoSvg.addEventListener("click", (e) => {
      activateTopoNode(e.target);
    });
    topoSvg.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      if (activateTopoNode(e.target)) e.preventDefault();
    });
  }

  $("#btn-refresh-daily")?.addEventListener("click", loadDailyUsage);
  $("#daily-days")?.addEventListener("change", loadDailyUsage);
  $("#daily-sub-filter")?.addEventListener("change", loadDailyUsage);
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
}

export {
  clearTopology,
  renderTopology,
  renderStatus,
  renderTelemetry,
  renderFailoverPanel,
  loadTelemetry,
  loadStatus,
  renderDoctorResults,
  runDoctor,
  loadDailyUsage,
  loadActiveConnections,
  loadAuditLog,
  bindDashboardEvents,
};
