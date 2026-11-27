const badgeEl = document.getElementById("badge");
const versionEl = document.getElementById("version");
const bannerEl = document.getElementById("banner");
const primaryBtn = document.getElementById("primaryAction");
const detachAllBtn = document.getElementById("detachAll");
const refreshIconBtn = document.getElementById("refreshIcon");
const activeTitleEl = document.getElementById("activeTitle");
const activeOriginEl = document.getElementById("activeOrigin");
const activeTierEl = document.getElementById("activeTier");
const lockActiveBtn = document.getElementById("lockActive");
const tabListEl = document.getElementById("tabList");
const tabsHeadingEl = document.getElementById("tabsHeading");
const activityListEl = document.getElementById("activityList");
const clearActivityBtn = document.getElementById("clearActivity");
const endpointLineEl = document.getElementById("endpointLine");

let currentState = null;

function formatTime(iso) {
  if (!iso) return "";
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return "";
  }
}

function makePill(text, cls) {
  const span = document.createElement("span");
  span.className = `pill ${cls}`;
  span.textContent = text;
  return span;
}

function renderTierBadge(tier, locked) {
  activeTierEl.textContent = "";
  if (locked) {
    activeTierEl.appendChild(makePill("Locked", "locked"));
  } else if (tier === "blocked") {
    activeTierEl.appendChild(makePill("Blocked", "blocked"));
  } else if (tier === "read-only") {
    activeTierEl.appendChild(makePill("Read-Only", "ro"));
  }
}

function render(state) {
  currentState = state;
  if (!state) return;

  if (versionEl && state.extensionVersion) {
    versionEl.textContent = `v${state.extensionVersion}`;
  }

  // Status badge & primary CTA hierarchy
  if (state.paused) {
    badgeEl.textContent = "Paused";
    badgeEl.className = "badge paused";
    primaryBtn.textContent = "Resume Agent";
    primaryBtn.className = "btn btn-resume";
    primaryBtn.disabled = false;
  } else if (state.connected) {
    badgeEl.textContent = "Connected";
    badgeEl.className = "badge ok";
    primaryBtn.textContent = "Pause Agent";
    primaryBtn.className = "btn btn-pause";
    primaryBtn.disabled = false;
  } else {
    badgeEl.textContent = "Disconnected";
    badgeEl.className = "badge down";
    primaryBtn.textContent = "Reconnect";
    primaryBtn.className = "btn btn-primary";
    primaryBtn.disabled = false;
  }

  // Banner
  bannerEl.className = "banner";
  bannerEl.textContent = "";
  if (state.paused) {
    bannerEl.className = "banner visible warn";
    bannerEl.textContent = state.pauseReason
      ? `Paused: ${state.pauseReason}`
      : "Agent automation is paused. Incoming actions are rejected until resumed.";
  } else if (!state.connected && state.lastError) {
    bannerEl.className = "banner visible err";
    bannerEl.textContent = `Bridge offline: ${state.lastError}`;
  }

  // Detach All button
  const attachedCount = Array.isArray(state.attachedTabIds) ? state.attachedTabIds.length : 0;
  detachAllBtn.disabled = attachedCount === 0;
  detachAllBtn.textContent = attachedCount > 0 ? `Detach (${attachedCount})` : "Detach All";

  // Active tab lock control (always available, even when no debugger is attached)
  const activeTab = state.activeTab;
  if (activeTab && typeof activeTab.tabId === "number") {
    activeTitleEl.textContent = activeTab.title || `Tab #${activeTab.tabId}`;
    activeOriginEl.textContent = activeTab.origin || "(restricted)";
    renderTierBadge(activeTab.policyTier, activeTab.locked);
    lockActiveBtn.disabled = false;
    lockActiveBtn.textContent = activeTab.locked ? "Unlock" : "Lock";
    lockActiveBtn.className = activeTab.locked ? "mini-btn lock-active" : "mini-btn";
  } else {
    activeTitleEl.textContent = "No active tab detected";
    activeOriginEl.textContent = "";
    activeTierEl.textContent = "";
    lockActiveBtn.disabled = true;
  }

  // Controlled / attached / locked tabs list
  const rows = Array.isArray(state.managedTabs) ? state.managedTabs : [];
  tabsHeadingEl.textContent = `Controlled & Locked Tabs (${rows.length})`;
  tabListEl.textContent = "";
  if (rows.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No attached, agent-opened, or locked tabs";
    tabListEl.appendChild(empty);
  } else {
    for (const tab of rows) {
      const row = document.createElement("div");
      row.className = "tab-row";

      const info = document.createElement("div");
      info.className = "tab-info";

      const title = document.createElement("div");
      title.className = "tab-title";
      title.textContent = tab.title || `Tab #${tab.tabId}`;
      if (tab.debuggerAttached) title.appendChild(makePill("CDP", "dbg"));
      if (tab.ownedByBridge) title.appendChild(makePill("Agent", "agent"));
      if (tab.locked) title.appendChild(makePill("Locked", "locked"));

      const sub = document.createElement("div");
      sub.className = "tab-sub";
      sub.textContent = tab.lastAction
        ? `${tab.origin || "tab"} · ${tab.lastAction}`
        : tab.origin || `Tab #${tab.tabId}`;

      info.appendChild(title);
      info.appendChild(sub);

      const actions = document.createElement("div");
      actions.className = "row-actions";

      const showBtn = document.createElement("button");
      showBtn.className = "mini-btn";
      showBtn.type = "button";
      showBtn.textContent = "Show";
      showBtn.addEventListener("click", async () => {
        await sendMsg({ type: "focusTab", tabId: tab.tabId });
      });
      actions.appendChild(showBtn);

      if (tab.debuggerAttached) {
        const detachBtn = document.createElement("button");
        detachBtn.className = "mini-btn";
        detachBtn.type = "button";
        detachBtn.textContent = "Detach";
        detachBtn.addEventListener("click", async () => {
          await sendMsg({ type: "detachTab", tabId: tab.tabId });
          await refresh();
        });
        actions.appendChild(detachBtn);
      }

      const lockBtn = document.createElement("button");
      lockBtn.className = tab.locked ? "mini-btn lock-active" : "mini-btn";
      lockBtn.type = "button";
      lockBtn.textContent = tab.locked ? "Unlock" : "Lock";
      lockBtn.addEventListener("click", async () => {
        await sendMsg({ type: "toggleLockTab", tabId: tab.tabId });
        await refresh();
      });
      actions.appendChild(lockBtn);

      row.appendChild(info);
      row.appendChild(actions);
      tabListEl.appendChild(row);
    }
  }

  // Activity feed (last 12 in UI from ring buffer of 40)
  const activity = Array.isArray(state.activity) ? state.activity : [];
  activityListEl.textContent = "";
  if (activity.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No recent actions";
    activityListEl.appendChild(empty);
  } else {
    for (const entry of activity.slice(0, 12)) {
      const item = document.createElement("div");
      item.className = "activity-item";

      const left = document.createElement("div");
      left.className = "activity-left";
      const m = document.createElement("span");
      m.className = entry.ok ? "act-method" : "act-method act-err";
      m.textContent = entry.method;
      const o = document.createElement("span");
      o.className = "act-origin";
      o.textContent = entry.origin ? ` · ${entry.origin}` : "";
      left.appendChild(m);
      left.appendChild(o);

      const meta = document.createElement("div");
      meta.className = entry.ok ? "act-meta" : "act-meta act-err";
      const timeStr = formatTime(entry.ts);
      const dur = typeof entry.durationMs === "number" ? `${entry.durationMs}ms` : "";
      meta.textContent = entry.ok
        ? `${dur} ${timeStr}`.trim()
        : `${entry.code || "ERR"} ${timeStr}`.trim();

      item.appendChild(left);
      item.appendChild(meta);
      activityListEl.appendChild(item);
    }
  }

  // Footer diagnostics
  const ep = (state.endpoint || "ws://127.0.0.1:43117/extension").replace(/^ws:\/\//, "");
  const since = state.connected && state.connectedAt ? ` · since ${formatTime(state.connectedAt)}` : "";
  endpointLineEl.textContent = `${ep}${since}`;
}

async function sendMsg(payload) {
  try {
    return await chrome.runtime.sendMessage(payload);
  } catch (err) {
    return {
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

async function refresh() {
  const res = await sendMsg({ type: "getStatus" });
  if (res && !res.error) {
    render(res);
  } else {
    badgeEl.textContent = "Unavailable";
    badgeEl.className = "badge down";
    bannerEl.className = "banner visible err";
    bannerEl.textContent = res?.error || "Extension worker did not respond";
    primaryBtn.textContent = "Reconnect";
    primaryBtn.className = "btn btn-primary";
    primaryBtn.disabled = false;
  }
}

primaryBtn?.addEventListener("click", async () => {
  if (!currentState || (!currentState.connected && !currentState.paused)) {
    primaryBtn.disabled = true;
    await sendMsg({ type: "reconnect" });
    setTimeout(() => void refresh(), 350);
    return;
  }
  await sendMsg({ type: "togglePause" });
  await refresh();
});

refreshIconBtn?.addEventListener("click", async () => {
  refreshIconBtn.disabled = true;
  await sendMsg({ type: "reconnect" });
  setTimeout(() => {
    refreshIconBtn.disabled = false;
    void refresh();
  }, 350);
});

detachAllBtn?.addEventListener("click", async () => {
  await sendMsg({ type: "detachAll" });
  await refresh();
});

lockActiveBtn?.addEventListener("click", async () => {
  const tabId = currentState?.activeTab?.tabId;
  if (typeof tabId !== "number") return;
  await sendMsg({ type: "toggleLockTab", tabId });
  await refresh();
});

clearActivityBtn?.addEventListener("click", async () => {
  await sendMsg({ type: "clearActivity" });
  await refresh();
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === "session" || areaName === "local") {
    void refresh();
  }
});

void refresh();
