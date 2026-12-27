import {
  $,
  api,
  copyText,
  escapeHtml,
  runDeduped,
  setBtnLoading,
  showToast,
  state,
  t,
} from "./core.mjs";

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

function bindVersionEvents() {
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

export {
  getIgnoredVersion,
  setIgnoredVersion,
  loadVersion,
  appendInlineMarkdown,
  renderSafeReleaseNotes,
  renderVersionUi,
  bindVersionEvents,
};
