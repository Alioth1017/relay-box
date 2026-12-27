// Configuration history snapshots, redacted unified diff viewer, and rollback controls.

import {
  $,
  api,
  confirmAction,
  escapeHtml,
  hooks,
  runDeduped,
  setBtnLoading,
  showToast,
  t,
} from "./core.mjs";

let activeDiffRevId = "";

function formatHistorySource(source) {
  const map = {
    put_settings: "history.src_put_settings",
    pre_change: "history.src_pre_change",
    rollback: "history.src_rollback",
    pre_rollback: "history.src_pre_rollback",
    backup_restore: "history.src_backup_restore",
    pre_restore: "history.src_pre_restore",
    node_pins: "history.src_node_pins",
  };
  return map[source] ? t(map[source]) : String(source || "update");
}

function renderDiffLines(container, lines) {
  if (!lines.length) {
    container.innerHTML = `<div class="muted">${escapeHtml(t("history.no_changes"))}</div>`;
    return;
  }
  const frag = document.createDocumentFragment();
  for (const line of lines) {
    const span = document.createElement("span");
    let cls = "diff-line";
    if (line.startsWith("+++") || line.startsWith("---")) {
      cls += " diff-meta";
    } else if (line.startsWith("@@")) {
      cls += " diff-hunk";
    } else if (line.startsWith("+")) {
      cls += " diff-add";
    } else if (line.startsWith("-")) {
      cls += " diff-del";
    }
    span.className = cls;
    span.textContent = line;
    frag.appendChild(span);
  }
  container.textContent = "";
  container.appendChild(frag);
}

function loadSettingsHistory() {
  return runDeduped("settings-history", async () => {
    const listEl = $("#settings-history-list");
    const countEl = $("#settings-history-count");
    if (!listEl) return;
    try {
      const data = await api("/api/settings/history");
      const items = Array.isArray(data.items) ? data.items : [];
      if (countEl) countEl.textContent = String(items.length);
      if (!items.length) {
        listEl.innerHTML = `<p class="muted" style="margin:0;">${escapeHtml(t("history.empty"))}</p>`;
        return;
      }
      listEl.innerHTML = items
        .map(
          (item) => `
          <div class="history-row">
            <div class="history-meta">
              <div class="history-title-row">
                <code class="mono">${escapeHtml(item.id)}</code>
                <span class="badge">${escapeHtml(formatHistorySource(item.source))}</span>
                <span class="muted mono" style="font-size:var(--text-xs);">${escapeHtml(String(item.created_at || "").replace("T", " ").replace("Z", " UTC"))}</span>
              </div>
              <div class="muted" style="font-size:var(--text-sm);">${escapeHtml(item.summary || "")}</div>
            </div>
            <div class="head-actions">
              <button type="button" class="btn btn-secondary btn-sm" data-history-action="diff" data-rev-id="${escapeHtml(item.id)}">${escapeHtml(t("history.view_diff"))}</button>
              <button type="button" class="btn btn-danger-outline btn-sm" data-history-action="rollback" data-rev-id="${escapeHtml(item.id)}">${escapeHtml(t("history.rollback_btn"))}</button>
            </div>
          </div>`
        )
        .join("");
    } catch (err) {
      listEl.innerHTML = `<p class="muted" style="margin:0;">${escapeHtml(err.message)}</p>`;
    }
  });
}

async function openHistoryDiff(revId) {
  const dialog = $("#history-diff-dialog");
  const metaEl = $("#history-diff-meta");
  const preEl = $("#history-diff-pre");
  const rbBtn = $("#btn-history-rollback-confirm");
  if (!dialog || !preEl) return;
  activeDiffRevId = revId;
  $("#history-diff-title").textContent = t("history.diff_title", { id: revId });
  metaEl.textContent = t("history.loading");
  preEl.textContent = "";
  if (rbBtn) rbBtn.disabled = true;
  if (!dialog.open) dialog.showModal();
  try {
    const res = await api(`/api/settings/history/${encodeURIComponent(revId)}/diff`);
    metaEl.textContent = t("history.diff_meta", {
      source: formatHistorySource(res.source),
      added: Number(res.added_lines || 0),
      removed: Number(res.removed_lines || 0),
    });
    renderDiffLines(preEl, Array.isArray(res.diff_lines) ? res.diff_lines : []);
    if (rbBtn) rbBtn.disabled = !res.has_changes;
  } catch (err) {
    metaEl.textContent = err.message;
  }
}

async function rollbackToSnapshot(revId, btn = null) {
  const ok = await confirmAction(
    t("history.rollback_confirm_title"),
    t("history.rollback_confirm_body", { id: revId })
  );
  if (!ok) return;
  if (btn) setBtnLoading(btn, true, t("btn.saving"));
  try {
    await api(`/api/settings/history/${encodeURIComponent(revId)}/rollback`, {
      method: "POST",
      body: {},
    });
    showToast(t("history.rollback_ok", { id: revId }), "ok");
    const dialog = $("#history-diff-dialog");
    if (dialog?.open) dialog.close();
    await Promise.all([
      hooks.loadSettings(),
      hooks.loadStatus(),
      hooks.loadExport(),
      loadSettingsHistory(),
    ]);
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    if (btn) setBtnLoading(btn, false);
  }
}

function bindHistoryEvents() {
  $("#settings-history-disclosure")?.addEventListener("toggle", (e) => {
    if (e.target.open) loadSettingsHistory();
  });
  $("#btn-refresh-history")?.addEventListener("click", loadSettingsHistory);
  $("#settings-history-list")?.addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-history-action]");
    if (!btn) return;
    const revId = btn.dataset.revId;
    if (!revId) return;
    if (btn.dataset.historyAction === "diff") {
      openHistoryDiff(revId);
    } else if (btn.dataset.historyAction === "rollback") {
      rollbackToSnapshot(revId, btn);
    }
  });
  $("#btn-history-rollback-confirm")?.addEventListener("click", (e) => {
    if (activeDiffRevId) rollbackToSnapshot(activeDiffRevId, e.currentTarget);
  });
}

export {
  loadSettingsHistory,
  openHistoryDiff,
  rollbackToSnapshot,
  bindHistoryEvents,
};
