const EXTENSION_VERSION = chrome.runtime.getManifest().version;
const KEEPALIVE_ALARM = "agy-brave-bg-keepalive";
const IDLE_SWEEP_ALARM = "agy-brave-bg-idle-sweep";
const WS_PROTOCOL_VERSION = "brave-bg-v1";
const WS_AUTH_PROTOCOL_PREFIX = "brave-bg-auth.";
const PING_INTERVAL_MS = 20_000;
const RECONNECT_MIN_MS = 1_500;
const RECONNECT_MAX_MS = 15_000;
const IDLE_DETACH_MS = 90_000;
const MAX_WS_SCREENSHOT_BASE64_CHARS = 10 * 1024 * 1024;
const MAX_ACTIVITY_ENTRIES = 40;
const MAX_CONSOLE_ENTRIES = 100;
const MAX_NETWORK_ENTRIES = 100;

const STORAGE_KEYS = {
  PAUSED: "agy_paused",
  PAUSE_REASON: "agy_pause_reason",
  LOCKED_TABS: "agy_locked_tabs",
  OWNED_TABS: "agy_owned_tabs",
  POLICY_OVERRIDES: "agy_origin_overrides",
  UI_STATE: "agy_ui_state",
};

const BLOCKED_HOST_PATTERNS = [
  /(^|\.)1password\.com$/i,
  /(^|\.)bitwarden\.com$/i,
  /(^|\.)lastpass\.com$/i,
  /(^|\.)keepersecurity\.com$/i,
  /(^|\.)dashlane\.com$/i,
  /^accounts\.google\.com$/i,
  /^login\.microsoftonline\.com$/i,
  /^appleid\.apple\.com$/i,
  /^id\.apple\.com$/i,
  /(^|\.)chase\.com$/i,
  /(^|\.)bankofamerica\.com$/i,
  /(^|\.)wellsfargo\.com$/i,
  /(^|\.)citi\.com$/i,
  /(^|\.)capitalone\.com$/i,
  /(^|\.)mercury\.com$/i,
  /(^|\.)brex\.com$/i,
  /(^|\.)schwab\.com$/i,
  /(^|\.)fidelity\.com$/i,
  /(^|\.)vanguard\.com$/i,
  /(^|\.)wise\.com$/i,
  /(^|\.)paypal\.com$/i,
];

const READ_ONLY_PATTERNS = [
  { host: /^dash\.cloudflare\.com$/i },
  { host: /^supabase\.com$/i, pathPrefix: "/dashboard" },
  { host: /^checkout\.stripe\.com$/i },
  { host: /^billing\.stripe\.com$/i },
];

const MUTATING_METHODS = new Set(["click", "fill", "press_key", "evaluate", "screenshot"]);

const SECRET_PATTERNS = [
  { name: "stripe", regex: /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b/g },
  { name: "webhook", regex: /\bwhsec_[A-Za-z0-9_-]{12,}\b/g },
  { name: "github", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { name: "github_pat", regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { name: "slack", regex: /\bxox[bpas]-[A-Za-z0-9-]{16,}\b/g },
  { name: "aws", regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "supabase", regex: /\b(?:sbp|sb_secret)_[A-Za-z0-9_-]{16,}\b/g },
  { name: "jwt", regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { name: "bearer", regex: /\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*/gi },
  { name: "pem", regex: /-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----/g },
];

let ws = null;
let connectInFlight = null;
let pingTimer = null;
let reconnectTimer = null;
let pulseTimer = null;
let reconnectDelayMs = RECONNECT_MIN_MS;
let pulseActive = false;

let lastStatus = {
  connected: false,
  endpoint: null,
  lastError: null,
  connectedAt: null,
};

// Persisted in chrome.storage.local so pause & locks survive SW sleep, updates, and restarts.
let paused = false;
let pauseReason = null;
const lockedTabs = new Set();
const ownedTabs = new Set();
let originOverrides = {}; // origin -> "open" | "read-only" | "blocked"

// Per-tab CDP & operational state
const attachedTabs = new Map(); // tabId -> { generation, attachedAt, lastCdpAt, activeOps, lastAction }
let attachGenCounter = 0;
const tabQueues = new Map(); // tabId -> Promise chain
const inFlightControllers = new Map(); // requestId -> AbortController
const consoleBuffers = new Map(); // tabId -> Array<entry>
const networkBuffers = new Map(); // tabId -> Array<entry>
const networkInFlight = new Map(); // tabId -> Map<cdpRequestId, number>
const activityLog = []; // newest first

// ============================================================================
// Redaction & Origin Policy
// ============================================================================

function redactSecrets(text) {
  if (typeof text !== "string" || text.length === 0) return text;
  let out = text;
  for (const { name, regex } of SECRET_PATTERNS) {
    out = out.replace(regex, `[REDACTED:${name}]`);
  }
  return out;
}

function sanitizeUrl(rawUrl, stripQueryStrings = true) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) return "";
  try {
    const parsed = new URL(rawUrl);
    if (stripQueryStrings) {
      if (parsed.search) {
        const redactedParams = [];
        for (const key of parsed.searchParams.keys()) {
          redactedParams.push(`${encodeURIComponent(key)}=[REDACTED]`);
        }
        parsed.search = redactedParams.length ? `?${redactedParams.join("&")}` : "";
      }
      parsed.hash = "";
    }
    return redactSecrets(parsed.toString());
  } catch {
    return redactSecrets(rawUrl);
  }
}

function extractOrigin(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl) return "";
  try {
    const u = new URL(rawUrl);
    if (u.protocol === "http:" || u.protocol === "https:") return u.origin;
    return `${u.protocol}//${u.hostname || ""}`;
  } catch {
    return "";
  }
}

function classifyUrlPolicy(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl) {
    return { tier: "blocked", reason: "Empty or restricted browser URL" };
  }
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return { tier: "blocked", reason: "Unparseable URL" };
  }

  if (u.protocol !== "http:" && u.protocol !== "https:") {
    return { tier: "blocked", reason: `Protected browser scheme (${u.protocol})` };
  }

  const override = originOverrides[u.origin];
  if (override === "blocked" || override === "read-only" || override === "open") {
    return { tier: override, reason: `User override (${override})` };
  }

  for (const pat of BLOCKED_HOST_PATTERNS) {
    if (pat.test(u.hostname)) {
      return { tier: "blocked", reason: `Protected sensitive domain (${u.hostname})` };
    }
  }

  // Stripe Live Mode is read-only; Stripe Test/Sandbox Mode is open
  if (/^dashboard\.stripe\.com$/i.test(u.hostname)) {
    const isTest = /(^|\/)(test|sandbox)(\/|$)/i.test(u.pathname);
    if (!isTest) {
      return {
        tier: "read-only",
        reason: "Stripe Live Mode is read-only by default (Test/Sandbox Mode is open)",
      };
    }
  }

  for (const rule of READ_ONLY_PATTERNS) {
    if (rule.host.test(u.hostname)) {
      if (!rule.pathPrefix || u.pathname.startsWith(rule.pathPrefix)) {
        return {
          tier: "read-only",
          reason: `Protected admin/billing surface (${u.hostname}) is read-only by default`,
        };
      }
    }
  }

  return { tier: "open", reason: "Allowed" };
}

function makeErr(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function assertNotAborted(signal) {
  if (paused) {
    throw makeErr("AGENT_PAUSED", pauseReason || "Automation is paused by the user");
  }
  if (signal && signal.aborted) {
    throw makeErr("REQUEST_CANCELED", "Request was canceled before completion");
  }
}

async function authorizeTabAction(tabId, method, signal) {
  assertNotAborted(signal);
  if (lockedTabs.has(tabId)) {
    throw makeErr("TAB_LOCKED", `Tab ${tabId} is locked by the user in AGY Brave BG`);
  }
  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    throw makeErr("TAB_NOT_FOUND", `Tab ${tabId} no longer exists`);
  }
  const policy = classifyUrlPolicy(tab.url || "");
  if (policy.tier === "blocked") {
    throw makeErr("ORIGIN_BLOCKED", `Blocked on this origin: ${policy.reason}`);
  }
  if (policy.tier === "read-only" && MUTATING_METHODS.has(method)) {
    throw makeErr(
      "ORIGIN_READ_ONLY",
      `Action '${method}' denied on read-only origin: ${policy.reason}`,
    );
  }
  return { tab, policy };
}

// ============================================================================
// Persistence, Badge, Activity Feed
// ============================================================================

async function hydratePersistentState() {
  try {
    const local = await chrome.storage.local.get([
      STORAGE_KEYS.PAUSED,
      STORAGE_KEYS.PAUSE_REASON,
      STORAGE_KEYS.LOCKED_TABS,
      STORAGE_KEYS.OWNED_TABS,
      STORAGE_KEYS.POLICY_OVERRIDES,
    ]);
    paused = local[STORAGE_KEYS.PAUSED] === true;
    pauseReason = typeof local[STORAGE_KEYS.PAUSE_REASON] === "string"
      ? local[STORAGE_KEYS.PAUSE_REASON]
      : null;
    lockedTabs.clear();
    for (const id of Array.isArray(local[STORAGE_KEYS.LOCKED_TABS]) ? local[STORAGE_KEYS.LOCKED_TABS] : []) {
      if (Number.isInteger(id)) lockedTabs.add(id);
    }
    ownedTabs.clear();
    for (const id of Array.isArray(local[STORAGE_KEYS.OWNED_TABS]) ? local[STORAGE_KEYS.OWNED_TABS] : []) {
      if (Number.isInteger(id)) ownedTabs.add(id);
    }
    if (local[STORAGE_KEYS.POLICY_OVERRIDES] && typeof local[STORAGE_KEYS.POLICY_OVERRIDES] === "object") {
      originOverrides = local[STORAGE_KEYS.POLICY_OVERRIDES];
    }
  } catch {
    // ignore storage bootstrap errors
  }
  await reconcileDebuggerTargets();
  await updateBadgeAndBroadcast();
}

async function persistControlState() {
  try {
    await chrome.storage.local.set({
      [STORAGE_KEYS.PAUSED]: paused,
      [STORAGE_KEYS.PAUSE_REASON]: pauseReason,
      [STORAGE_KEYS.LOCKED_TABS]: Array.from(lockedTabs),
      [STORAGE_KEYS.OWNED_TABS]: Array.from(ownedTabs),
      [STORAGE_KEYS.POLICY_OVERRIDES]: originOverrides,
    });
  } catch {
    // ignore
  }
}

async function buildAttachedTabSummaries() {
  const summaries = [];
  for (const [tabId, meta] of attachedTabs.entries()) {
    try {
      const tab = await chrome.tabs.get(tabId);
      summaries.push({
        tabId,
        title: (tab.title || "").slice(0, 80),
        origin: extractOrigin(tab.url || ""),
        ownedByBridge: ownedTabs.has(tabId),
        locked: lockedTabs.has(tabId),
        ...(meta.lastAction ? { lastAction: meta.lastAction } : {}),
      });
    } catch {
      attachedTabs.delete(tabId);
    }
  }
  return summaries;
}

async function updateBadgeAndBroadcast() {
  const attachedCount = attachedTabs.size;
  try {
    if (paused) {
      await chrome.action.setBadgeText({ text: "II" });
      await chrome.action.setBadgeBackgroundColor({ color: "#d97706" });
      await chrome.action.setTitle({ title: "AGY Brave BG — Paused (Alt+Shift+P to resume)" });
    } else if (!lastStatus.connected) {
      await chrome.action.setBadgeText({ text: "off" });
      await chrome.action.setBadgeBackgroundColor({ color: "#64748b" });
      await chrome.action.setTitle({
        title: `AGY Brave BG — Disconnected${lastStatus.lastError ? `: ${lastStatus.lastError}` : ""}`,
      });
    } else if (pulseActive) {
      await chrome.action.setBadgeText({ text: attachedCount > 0 ? String(attachedCount) : "•" });
      await chrome.action.setBadgeBackgroundColor({ color: "#f97316" });
      await chrome.action.setTitle({ title: "AGY Brave BG — Agent active" });
    } else if (attachedCount > 0) {
      await chrome.action.setBadgeText({ text: String(attachedCount) });
      await chrome.action.setBadgeBackgroundColor({ color: "#2563eb" });
      await chrome.action.setTitle({
        title: `AGY Brave BG — Connected (${attachedCount} attached tab${attachedCount === 1 ? "" : "s"})`,
      });
    } else {
      await chrome.action.setBadgeText({ text: "" });
      await chrome.action.setTitle({ title: "AGY Brave BG — Connected (idle)" });
    }
  } catch {
    // action badge APIs may fail briefly during shutdown
  }

  try {
    await chrome.storage.session.set({
      [STORAGE_KEYS.UI_STATE]: {
        updatedAt: Date.now(),
        connected: lastStatus.connected,
        paused,
        attachedCount,
      },
    });
  } catch {
    // ignore
  }
}

function triggerActivityPulse() {
  pulseActive = true;
  if (pulseTimer !== null) clearTimeout(pulseTimer);
  pulseTimer = setTimeout(() => {
    pulseTimer = null;
    pulseActive = false;
    void updateBadgeAndBroadcast();
  }, 3_000);
  void updateBadgeAndBroadcast();
}

function recordActivity(entry) {
  activityLog.unshift({
    ts: new Date().toISOString(),
    ...entry,
  });
  if (activityLog.length > MAX_ACTIVITY_ENTRIES) {
    activityLog.length = MAX_ACTIVITY_ENTRIES;
  }
  void updateBadgeAndBroadcast();
}

async function setPaused(nextPaused, reason = null) {
  paused = Boolean(nextPaused);
  pauseReason = paused ? reason || "Paused by user" : null;
  await persistControlState();

  if (paused) {
    // Immediately abort every in-flight & queued RPC (bypasses FIFO!)
    for (const [reqId, controller] of inFlightControllers.entries()) {
      try {
        controller.abort();
      } catch {
        // ignore
      }
      inFlightControllers.delete(reqId);
    }
    const ids = Array.from(attachedTabs.keys());
    for (const id of ids) {
      await detachTab(id).catch(() => {});
    }
  }

  sendFrame(ws, {
    type: "ping",
    ts: Date.now(),
    paused,
    attachedTabIds: Array.from(attachedTabs.keys()),
    attachedTabs: await buildAttachedTabSummaries(),
  });
  await updateBadgeAndBroadcast();
}

// ============================================================================
// WebSocket Bridge Connection (Serialized + Socket-Bound Replies)
// ============================================================================

async function loadConfig() {
  let fileCfg = null;
  try {
    const res = await fetch(chrome.runtime.getURL("local-config.json"), {
      cache: "no-store",
    });
    if (res.ok) {
      fileCfg = await res.json();
    }
  } catch {
    // fall through
  }

  const stored = await chrome.storage.local.get(["host", "port", "token"]);
  const rawHost = String(stored.host || fileCfg?.host || "127.0.0.1").trim().toLowerCase();
  const host =
    rawHost === "127.0.0.1" || rawHost === "localhost" || rawHost === "::1"
      ? rawHost
      : "127.0.0.1";
  const port = Number(stored.port || fileCfg?.port || 43117);
  const token = String(stored.token || fileCfg?.token || "");
  return { host, port, token };
}

function sendFrame(targetSocket, frame) {
  if (
    targetSocket &&
    targetSocket === ws &&
    targetSocket.readyState === WebSocket.OPEN
  ) {
    targetSocket.send(JSON.stringify(frame));
  }
}

function clearTimers() {
  if (pingTimer !== null) {
    clearInterval(pingTimer);
    pingTimer = null;
  }
  if (reconnectTimer !== null) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
}

function scheduleReconnect() {
  if (reconnectTimer !== null) return;
  const delay = reconnectDelayMs;
  reconnectDelayMs = Math.min(reconnectDelayMs * 1.6, RECONNECT_MAX_MS);
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    void connect(false);
  }, delay);
}

async function connect(force = false) {
  if (connectInFlight && !force) {
    return connectInFlight;
  }

  const run = (async () => {
    if (
      !force &&
      ws &&
      (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)
    ) {
      return;
    }
    if (ws) {
      const old = ws;
      ws = null;
      try {
        old.close(1000, "Reconnecting");
      } catch {
        // ignore
      }
    }
    clearTimers();

    const cfg = await loadConfig();
    const endpoint = `ws://${cfg.host}:${cfg.port}/extension`;
    lastStatus.endpoint = endpoint;
    if (!cfg.token) {
      lastStatus.connected = false;
      lastStatus.lastError = "Missing local-config.json auth token";
      await updateBadgeAndBroadcast();
      scheduleReconnect();
      return;
    }

    try {
      // Pass token via Sec-WebSocket-Protocol (keeps token out of URL query strings)
      const socket = new WebSocket(endpoint, [
        WS_PROTOCOL_VERSION,
        `${WS_AUTH_PROTOCOL_PREFIX}${cfg.token}`,
      ]);
      ws = socket;

      socket.addEventListener("open", async () => {
        if (ws !== socket) return;
        reconnectDelayMs = RECONNECT_MIN_MS;
        lastStatus = {
          connected: true,
          endpoint,
          lastError: null,
          connectedAt: new Date().toISOString(),
        };
        const summaries = await buildAttachedTabSummaries();
        sendFrame(socket, {
          type: "hello",
          extensionVersion: EXTENSION_VERSION,
          extensionId: chrome.runtime.id,
          browser: "brave",
          paused,
          attachedTabIds: Array.from(attachedTabs.keys()),
          attachedTabs: summaries,
        });
        pingTimer = setInterval(async () => {
          if (ws !== socket) return;
          sendFrame(socket, {
            type: "ping",
            ts: Date.now(),
            paused,
            attachedTabIds: Array.from(attachedTabs.keys()),
            attachedTabs: await buildAttachedTabSummaries(),
          });
        }, PING_INTERVAL_MS);
        await updateBadgeAndBroadcast();
      });

      socket.addEventListener("message", (event) => {
        if (ws !== socket) return;
        void handleIncoming(socket, String(event.data));
      });

      socket.addEventListener("close", (event) => {
        if (ws !== socket) return;
        ws = null;
        clearTimers();
        lastStatus.connected = false;
        lastStatus.lastError = event.reason || `Closed (${event.code})`;
        // Abort all in-flight operations tied to this socket
        for (const [reqId, controller] of inFlightControllers.entries()) {
          controller.abort();
          inFlightControllers.delete(reqId);
        }
        void updateBadgeAndBroadcast();
        scheduleReconnect();
      });

      socket.addEventListener("error", () => {
        if (ws !== socket) return;
        lastStatus.connected = false;
        lastStatus.lastError = "Bridge daemon unreachable on localhost";
        void updateBadgeAndBroadcast();
      });
    } catch (err) {
      lastStatus.connected = false;
      lastStatus.lastError = err instanceof Error ? err.message : String(err);
      await updateBadgeAndBroadcast();
      scheduleReconnect();
    }
  })();

  connectInFlight = run;
  try {
    await run;
  } finally {
    if (connectInFlight === run) {
      connectInFlight = null;
    }
  }
}

// ============================================================================
// Incoming RPC Dispatch (Session-Bound + Per-Tab FIFO + Cancellation)
// ============================================================================

function enqueueForTab(tabId, fn) {
  const prev = tabQueues.get(tabId) || Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  const tracked = next.finally(() => {
    if (tabQueues.get(tabId) === tracked) {
      tabQueues.delete(tabId);
    }
  });
  tabQueues.set(tabId, tracked);
  return next;
}

async function handleIncoming(originSocket, raw) {
  let msg;
  try {
    msg = JSON.parse(raw);
  } catch {
    return;
  }
  if (!msg || typeof msg.type !== "string") return;

  if (msg.type === "pong") {
    return;
  }

  if (msg.type === "cancel" && typeof msg.id === "string") {
    const ctrl = inFlightControllers.get(msg.id);
    if (ctrl) {
      ctrl.abort();
      inFlightControllers.delete(msg.id);
    }
    return;
  }

  if (msg.type !== "request" || typeof msg.id !== "string") {
    return;
  }

  const reqId = msg.id;
  const method = msg.method;
  const params = msg.params || {};
  const controller = new AbortController();
  inFlightControllers.set(reqId, controller);
  const startedAt = Date.now();
  let tabOrigin = "";

  // Enforce deadline if supplied
  let deadlineTimer = null;
  if (typeof msg.deadlineMs === "number") {
    const remain = Math.max(100, msg.deadlineMs - Date.now());
    deadlineTimer = setTimeout(() => controller.abort(), remain);
  }

  const runRpc = async () => {
    if (ws !== originSocket || originSocket.readyState !== WebSocket.OPEN) {
      throw makeErr("SESSION_REPLACED", "Originating bridge socket closed before execution");
    }
    if (paused && method !== "detach_debugger") {
      throw makeErr("AGENT_PAUSED", pauseReason || "Automation is paused by the user");
    }
    triggerActivityPulse();
    const res = await dispatchRpc(method, params, controller.signal, (origin) => {
      tabOrigin = origin;
    });
    return res;
  };

  try {
    // Serialize per-tab operations EXCEPT wait_for (which must not deadlock concurrent clicks)
    const tabId = Number(params.tabId);
    const shouldSerialize =
      Number.isInteger(tabId) &&
      tabId > 0 &&
      method !== "wait_for" &&
      method !== "detach_debugger" &&
      method !== "console" &&
      method !== "network";

    const result = shouldSerialize
      ? await enqueueForTab(tabId, runRpc)
      : await runRpc();

    // Never leak reply onto a replacement WebSocket connection!
    if (ws !== originSocket || originSocket.readyState !== WebSocket.OPEN) {
      return;
    }

    const durationMs = Date.now() - startedAt;
    recordActivity({
      method,
      origin: tabOrigin,
      ok: true,
      durationMs,
      ...(method === "fill" ? { valueLen: String(params.value || "").length } : {}),
    });

    sendFrame(originSocket, {
      type: "response",
      id: reqId,
      ok: true,
      result,
    });
  } catch (err) {
    const code = (err && typeof err.code === "string" && err.code) || "EXTENSION_ERROR";
    const message = err instanceof Error ? err.message : String(err);
    const durationMs = Date.now() - startedAt;
    recordActivity({
      method,
      origin: tabOrigin,
      ok: false,
      code,
      durationMs,
    });
    if (ws !== originSocket || originSocket.readyState !== WebSocket.OPEN) {
      return;
    }
    sendFrame(originSocket, {
      type: "response",
      id: reqId,
      ok: false,
      error: { code, message },
    });
  } finally {
    if (deadlineTimer !== null) clearTimeout(deadlineTimer);
    inFlightControllers.delete(reqId);
  }
}

// ============================================================================
// Debugger Lifecycle (Strict Ownership + Idle TTL + Telemetry Buffers)
// ============================================================================

async function reconcileDebuggerTargets() {
  try {
    const targets = await chrome.debugger.getTargets();
    const attachedIds = new Set();
    for (const t of targets) {
      if (t.attached && t.type === "page" && typeof t.tabId === "number") {
        attachedIds.add(t.tabId);
      }
    }
    for (const tabId of Array.from(attachedTabs.keys())) {
      if (!attachedIds.has(tabId)) {
        attachedTabs.delete(tabId);
      }
    }
  } catch {
    // ignore
  }
}

async function cdp(tabId, method, commandParams = {}) {
  const meta = attachedTabs.get(tabId);
  if (meta) {
    meta.lastCdpAt = Date.now();
  }
  return await chrome.debugger.sendCommand({ tabId }, method, commandParams);
}

async function withDebugger(tabId, actionName, fn) {
  const meta = await ensureDebugger(tabId, actionName);
  meta.activeOps += 1;
  meta.lastCdpAt = Date.now();
  if (actionName) meta.lastAction = actionName;
  try {
    return await fn(meta);
  } finally {
    meta.activeOps = Math.max(0, meta.activeOps - 1);
    meta.lastCdpAt = Date.now();
  }
}

async function ensureDebugger(tabId, actionName = null) {
  const existing = attachedTabs.get(tabId);
  if (existing) {
    try {
      await cdp(tabId, "Emulation.setFocusEmulationEnabled", { enabled: true });
      existing.lastCdpAt = Date.now();
      if (actionName) existing.lastAction = actionName;
      return existing;
    } catch {
      attachedTabs.delete(tabId);
    }
  }

  // Wake discarded tabs before attaching
  try {
    const tab = await chrome.tabs.get(tabId);
    if (tab.discarded) {
      await chrome.tabs.reload(tabId);
      await waitForTabLoad(tabId, 8_000, null);
    }
  } catch {
    // ignore
  }

  try {
    await chrome.debugger.attach({ tabId }, "1.3");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes("Another debugger is already attached")) {
      throw makeErr(
        "DEBUGGER_BUSY",
        `Another debugger (such as Brave DevTools) is already attached to tab ${tabId}. Close DevTools on that tab or use DOM mode.`,
      );
    }
    throw makeErr("DEBUGGER_ATTACH_FAILED", msg);
  }

  attachGenCounter += 1;
  const meta = {
    generation: attachGenCounter,
    attachedAt: Date.now(),
    lastCdpAt: Date.now(),
    activeOps: 0,
    lastAction: actionName,
  };
  attachedTabs.set(tabId, meta);

  // Enable core CDP domains; surface fatal failures by cleaning up ownership
  try {
    await cdp(tabId, "DOM.enable");
    await cdp(tabId, "Runtime.enable");
    await cdp(tabId, "Page.enable");
    await cdp(tabId, "Network.enable", { maxResourceBufferSize: 0, maxTotalBufferSize: 0 }).catch(
      () => {},
    );
    await cdp(tabId, "Emulation.setFocusEmulationEnabled", { enabled: true });
    await cdp(tabId, "Page.setWebLifecycleState", { state: "active" }).catch(() => {});
  } catch (err) {
    attachedTabs.delete(tabId);
    await chrome.debugger.detach({ tabId }).catch(() => {});
    throw makeErr(
      "DEBUGGER_INIT_FAILED",
      err instanceof Error ? err.message : String(err),
    );
  }

  await updateBadgeAndBroadcast();
  return meta;
}

async function detachTab(tabId, expectedGeneration = null) {
  const meta = attachedTabs.get(tabId);
  if (!meta) return false;
  if (expectedGeneration !== null && meta.generation !== expectedGeneration) {
    return false;
  }
  if (expectedGeneration !== null && meta.activeOps > 0) {
    return false;
  }
  try {
    await chrome.debugger.detach({ tabId });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    // Ignore only when already detached / tab closed
    if (!msg.includes("not attached") && !msg.includes("No target") && !msg.includes("Cannot access")) {
      throw makeErr("DEBUGGER_DETACH_FAILED", msg);
    }
  } finally {
    attachedTabs.delete(tabId);
    networkInFlight.delete(tabId);
    await updateBadgeAndBroadcast();
  }
  return true;
}

async function sweepIdleDebuggers() {
  const now = Date.now();
  for (const [tabId, meta] of Array.from(attachedTabs.entries())) {
    if (meta.activeOps === 0 && now - meta.lastCdpAt >= IDLE_DETACH_MS) {
      await detachTab(tabId, meta.generation).catch(() => {});
    }
  }
}

// Capture console & network events from attached tabs, sanitizing BEFORE buffering!
chrome.debugger.onEvent.addListener((source, method, params) => {
  const tabId = source.tabId;
  if (typeof tabId !== "number" || !attachedTabs.has(tabId)) return;

  if (method === "Network.requestWillBeSent" && params && typeof params.requestId === "string") {
    let inflight = networkInFlight.get(tabId);
    if (!inflight) {
      inflight = new Map();
      networkInFlight.set(tabId, inflight);
    }
    inflight.set(params.requestId, Date.now());
    return;
  }

  if (
    (method === "Network.loadingFinished" || method === "Network.loadingFailed") &&
    params &&
    typeof params.requestId === "string"
  ) {
    networkInFlight.get(tabId)?.delete(params.requestId);
    return;
  }

  if (method === "Network.responseReceived" && params && params.response) {
    const rawUrl = String(params.response.url || "");
    const origin = extractOrigin(rawUrl);
    if (classifyUrlPolicy(rawUrl).tier === "blocked" || lockedTabs.has(tabId)) return;

    let buf = networkBuffers.get(tabId);
    if (!buf) {
      buf = [];
      networkBuffers.set(tabId, buf);
    }
    buf.push({
      ts: new Date().toISOString(),
      origin,
      type: String(params.type || "Other"),
      url: sanitizeUrl(rawUrl, true),
      status: Number(params.response.status || 0),
      statusText: String(params.response.statusText || ""),
      mimeType: String(params.response.mimeType || ""),
    });
    if (buf.length > MAX_NETWORK_ENTRIES) buf.shift();
    return;
  }

  if (method === "Runtime.consoleAPICalled" && params) {
    void chrome.tabs.get(tabId).then((tab) => {
      const url = tab.url || "";
      if (classifyUrlPolicy(url).tier === "blocked" || lockedTabs.has(tabId)) return;
      const args = Array.isArray(params.args)
        ? params.args
            .map((a) => {
              if (typeof a.value === "string") return a.value;
              if (a.value !== undefined) return JSON.stringify(a.value);
              return a.description || a.type || "";
            })
            .join(" ")
        : "";
      let buf = consoleBuffers.get(tabId);
      if (!buf) {
        buf = [];
        consoleBuffers.set(tabId, buf);
      }
      buf.push({
        ts: new Date().toISOString(),
        origin: extractOrigin(url),
        level: String(params.type || "log"),
        text: redactSecrets(args).slice(0, 1_000),
      });
      if (buf.length > MAX_CONSOLE_ENTRIES) buf.shift();
    }).catch(() => {});
    return;
  }

  if (method === "Runtime.exceptionThrown" && params && params.exceptionDetails) {
    void chrome.tabs.get(tabId).then((tab) => {
      const url = tab.url || "";
      if (classifyUrlPolicy(url).tier === "blocked" || lockedTabs.has(tabId)) return;
      const d = params.exceptionDetails;
      const text = d.exception?.description || d.text || "Uncaught exception";
      let buf = consoleBuffers.get(tabId);
      if (!buf) {
        buf = [];
        consoleBuffers.set(tabId, buf);
      }
      buf.push({
        ts: new Date().toISOString(),
        origin: extractOrigin(url),
        level: "error",
        text: redactSecrets(String(text)).slice(0, 1_000),
      });
      if (buf.length > MAX_CONSOLE_ENTRIES) buf.shift();
    }).catch(() => {});
  }
});

// ============================================================================
// Navigation, Scripting, Keyboard Helpers
// ============================================================================

function requireTabId(params) {
  const tabId = Number(params.tabId);
  if (!Number.isInteger(tabId) || tabId <= 0) {
    throw makeErr("INVALID_TAB_ID", "tabId must be a positive integer");
  }
  return tabId;
}

function waitForTabLoad(tabId, timeoutMs, signal, requireTransition = false, prevUrl = null) {
  if (!timeoutMs || timeoutMs <= 0) return Promise.resolve({ timedOut: false });
  return new Promise((resolve, reject) => {
    let done = false;
    let sawLoading = !requireTransition;

    const cleanup = () => {
      chrome.tabs.onUpdated.removeListener(onUpdated);
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
    };

    const finish = (timedOut) => {
      if (done) return;
      done = true;
      cleanup();
      resolve({ timedOut });
    };

    const onAbort = () => {
      if (done) return;
      done = true;
      cleanup();
      reject(makeErr("REQUEST_CANCELED", "Navigation wait canceled"));
    };

    const onUpdated = (updatedId, changeInfo, tab) => {
      if (updatedId !== tabId) return;
      if (changeInfo.status === "loading" || (prevUrl && changeInfo.url && changeInfo.url !== prevUrl)) {
        sawLoading = true;
      }
      if (changeInfo.status === "complete" && sawLoading) {
        finish(false);
      } else if (changeInfo.status === "complete" && prevUrl && tab.url && tab.url !== prevUrl) {
        finish(false);
      }
    };

    if (signal) {
      if (signal.aborted) {
        reject(makeErr("REQUEST_CANCELED", "Navigation wait canceled"));
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });
    }

    const timer = setTimeout(() => finish(true), timeoutMs);
    chrome.tabs.onUpdated.addListener(onUpdated);

    if (!requireTransition) {
      chrome.tabs.get(tabId).then(
        (tab) => {
          if (tab.status === "complete") finish(false);
        },
        () => finish(true),
      );
    }
  });
}

async function runInTab(tabId, func, args = [], targetOverrides = {}, world = "ISOLATED") {
  const results = await chrome.scripting.executeScript({
    target: { tabId, ...targetOverrides },
    world,
    func,
    args,
  });
  if (!results || results.length === 0) {
    throw makeErr("SCRIPT_NO_RESULT", "executeScript returned no result");
  }
  return results[0];
}

const KEY_DEFINITIONS = {
  Enter: { key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" },
  Tab: { key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 },
  Escape: { key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 },
  Backspace: { key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 },
  Delete: { key: "Delete", code: "Delete", windowsVirtualKeyCode: 46 },
  Space: { key: " ", code: "Space", windowsVirtualKeyCode: 32, text: " " },
  " ": { key: " ", code: "Space", windowsVirtualKeyCode: 32, text: " " },
  ArrowUp: { key: "ArrowUp", code: "ArrowUp", windowsVirtualKeyCode: 38 },
  ArrowDown: { key: "ArrowDown", code: "ArrowDown", windowsVirtualKeyCode: 40 },
  ArrowLeft: { key: "ArrowLeft", code: "ArrowLeft", windowsVirtualKeyCode: 37 },
  ArrowRight: { key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 },
  Home: { key: "Home", code: "Home", windowsVirtualKeyCode: 36 },
  End: { key: "End", code: "End", windowsVirtualKeyCode: 35 },
  PageUp: { key: "PageUp", code: "PageUp", windowsVirtualKeyCode: 33 },
  PageDown: { key: "PageDown", code: "PageDown", windowsVirtualKeyCode: 34 },
};

const MODIFIER_KEYS = {
  alt: { bit: 1, key: "Alt", code: "AltLeft", vk: 18 },
  ctrl: { bit: 2, key: "Control", code: "ControlLeft", vk: 17 },
  meta: { bit: 4, key: "Meta", code: "MetaLeft", vk: 91 },
  shift: { bit: 8, key: "Shift", code: "ShiftLeft", vk: 16 },
};

const MAC_EDIT_COMMANDS = {
  a: "selectAll",
  c: "copy",
  v: "paste",
  x: "cut",
  z: "undo",
};

function resolveKeySpec(keyName, modifiers = []) {
  const hasShift = modifiers.includes("shift");
  const hasMetaOrCtrl = modifiers.includes("meta") || modifiers.includes("ctrl");
  const hasAlt = modifiers.includes("alt");

  if (KEY_DEFINITIONS[keyName]) {
    return KEY_DEFINITIONS[keyName];
  }
  if (keyName.length === 1) {
    if (keyName >= "0" && keyName <= "9") {
      return {
        key: keyName,
        code: `Digit${keyName}`,
        windowsVirtualKeyCode: keyName.charCodeAt(0),
        text: !hasMetaOrCtrl && !hasAlt ? keyName : undefined,
      };
    }
    if (/^[a-zA-Z]$/.test(keyName)) {
      const upper = keyName.toUpperCase();
      const effective = hasShift ? upper : keyName;
      const cmd =
        modifiers.includes("meta") && !hasAlt
          ? hasShift && keyName.toLowerCase() === "z"
            ? "redo"
            : MAC_EDIT_COMMANDS[keyName.toLowerCase()]
          : undefined;
      return {
        key: effective,
        code: `Key${upper}`,
        windowsVirtualKeyCode: upper.charCodeAt(0),
        text: !hasMetaOrCtrl && !hasAlt ? effective : undefined,
        ...(cmd ? { commands: [cmd] } : {}),
      };
    }
    return {
      key: keyName,
      code: keyName,
      windowsVirtualKeyCode: keyName.toUpperCase().charCodeAt(0),
      text: !hasMetaOrCtrl && !hasAlt ? keyName : undefined,
    };
  }
  return { key: keyName, code: keyName, windowsVirtualKeyCode: 0 };
}

async function dispatchCdpKey(tabId, keyName, modifiers = []) {
  const uniqueMods = Array.from(new Set(Array.isArray(modifiers) ? modifiers : [])).filter(
    (m) => Boolean(MODIFIER_KEYS[m]),
  );
  let modsMask = 0;
  for (const m of uniqueMods) {
    const def = MODIFIER_KEYS[m];
    modsMask |= def.bit;
    await cdp(tabId, "Input.dispatchKeyEvent", {
      type: "rawKeyDown",
      key: def.key,
      code: def.code,
      windowsVirtualKeyCode: def.vk,
      nativeVirtualKeyCode: def.vk,
      modifiers: modsMask,
    });
  }

  const spec = resolveKeySpec(keyName, uniqueMods);
  await cdp(tabId, "Input.dispatchKeyEvent", {
    type: spec.text ? "keyDown" : "rawKeyDown",
    key: spec.key,
    code: spec.code,
    windowsVirtualKeyCode: spec.windowsVirtualKeyCode,
    nativeVirtualKeyCode: spec.windowsVirtualKeyCode,
    modifiers: modsMask,
    ...(spec.text ? { text: spec.text, unmodifiedText: spec.text } : {}),
    ...(spec.commands ? { commands: spec.commands } : {}),
  });
  await cdp(tabId, "Input.dispatchKeyEvent", {
    type: "keyUp",
    key: spec.key,
    code: spec.code,
    windowsVirtualKeyCode: spec.windowsVirtualKeyCode,
    nativeVirtualKeyCode: spec.windowsVirtualKeyCode,
    modifiers: modsMask,
  });

  for (const m of uniqueMods.slice().reverse()) {
    const def = MODIFIER_KEYS[m];
    modsMask &= ~def.bit;
    await cdp(tabId, "Input.dispatchKeyEvent", {
      type: "keyUp",
      key: def.key,
      code: def.code,
      windowsVirtualKeyCode: def.vk,
      nativeVirtualKeyCode: def.vk,
      modifiers: modsMask,
    });
  }
}

function parseRefString(ref) {
  if (typeof ref !== "string") return null;
  const trimmed = ref.trim();
  const m = /^s(\d+):(?:f(\d+):)?e(\d+)$/.exec(trimmed);
  if (!m) return null;
  return {
    raw: trimmed,
    epoch: Number(m[1]),
    frameIdx: m[2] ? Number(m[2]) : 0,
    elementIdx: Number(m[3]),
  };
}

// ============================================================================
// RPC Handlers
// ============================================================================

async function dispatchRpc(method, params, signal, setOrigin) {
  switch (method) {
    case "list_tabs": {
      assertNotAborted(signal);
      const tabs = await chrome.tabs.query({});
      const stripQs = params.stripQueryStrings !== false;
      const urlFilter =
        typeof params.urlContains === "string" ? params.urlContains.toLowerCase() : null;
      const titleFilter =
        typeof params.titleContains === "string" ? params.titleContains.toLowerCase() : null;

      // Project & redact FIRST before applying filters so hidden query tokens/blocked tabs cannot be oracle-probed!
      const projected = tabs
        .map((t) => {
          const rawUrl = t.url || "";
          const policy = classifyUrlPolicy(rawUrl);
          const locked = lockedTabs.has(t.id);
          const safeUrl =
            policy.tier === "blocked" || locked
              ? extractOrigin(rawUrl) || "(protected)"
              : sanitizeUrl(rawUrl, stripQs);
          const safeTitle =
            policy.tier === "blocked" || locked
              ? "(protected tab)"
              : redactSecrets(t.title || "");
          return {
            tabId: t.id,
            windowId: t.windowId,
            index: t.index,
            title: safeTitle,
            url: safeUrl,
            active: Boolean(t.active),
            audible: Boolean(t.audible),
            pinned: Boolean(t.pinned),
            discarded: Boolean(t.discarded),
            status: t.status || "unknown",
            debuggerAttached: attachedTabs.has(t.id),
            ownedByBridge: ownedTabs.has(t.id),
            locked,
            policyTier: locked ? "locked" : policy.tier,
          };
        })
        .filter((t) => {
          if (urlFilter && !t.url.toLowerCase().includes(urlFilter)) return false;
          if (titleFilter && !t.title.toLowerCase().includes(titleFilter)) return false;
          return true;
        });

      return { count: projected.length, tabs: projected };
    }

    case "open_tab": {
      assertNotAborted(signal);
      const url = typeof params.url === "string" ? params.url.trim() : "";
      const policy = classifyUrlPolicy(url);
      if (policy.tier === "blocked") {
        throw makeErr("ORIGIN_BLOCKED", `Refusing to open blocked origin: ${policy.reason}`);
      }
      setOrigin(extractOrigin(url));
      const waitMs = typeof params.waitForLoadMs === "number" ? params.waitForLoadMs : 8_000;
      const tab = await chrome.tabs.create({ url, active: false });
      if (tab.id) {
        ownedTabs.add(tab.id);
        await persistControlState();
      }
      let timedOut = false;
      if (tab.id && waitMs > 0) {
        const res = await waitForTabLoad(tab.id, waitMs, signal, false);
        timedOut = res.timedOut;
      }
      const updated = tab.id ? await chrome.tabs.get(tab.id) : tab;
      return {
        tabId: updated.id,
        windowId: updated.windowId,
        title: redactSecrets(updated.title || ""),
        url: sanitizeUrl(updated.url || url, true),
        active: Boolean(updated.active),
        ownedByBridge: true,
        status: updated.status || "unknown",
        timedOut,
      };
    }

    case "navigate": {
      const tabId = requireTabId(params);
      const url = typeof params.url === "string" ? params.url.trim() : "";
      const destPolicy = classifyUrlPolicy(url);
      if (destPolicy.tier === "blocked") {
        throw makeErr("ORIGIN_BLOCKED", `Refusing to navigate to blocked origin: ${destPolicy.reason}`);
      }
      const { tab } = await authorizeTabAction(tabId, "navigate", signal);
      if (tab.active && params.allowActiveTab !== true) {
        throw makeErr(
          "ACTIVE_TAB_PROTECTED",
          `Refusing to navigate the user's currently active tab (${tabId}). Open a background tab or pass allowActiveTab: true.`,
        );
      }
      setOrigin(extractOrigin(url));
      const prevUrl = tab.url || "";
      const waitMs = typeof params.waitForLoadMs === "number" ? params.waitForLoadMs : 8_000;
      // Start listening BEFORE calling tabs.update so we never miss loading transition or return old complete page
      const waitPromise =
        waitMs > 0
          ? waitForTabLoad(tabId, waitMs, signal, true, prevUrl)
          : Promise.resolve({ timedOut: false });
      await chrome.tabs.update(tabId, { url });
      const { timedOut } = await waitPromise;
      const updated = await chrome.tabs.get(tabId);
      return {
        tabId: updated.id,
        title: redactSecrets(updated.title || ""),
        url: sanitizeUrl(updated.url || url, true),
        active: Boolean(updated.active),
        status: updated.status || "unknown",
        timedOut,
      };
    }

    case "close_tab": {
      const tabId = requireTabId(params);
      assertNotAborted(signal);
      if (lockedTabs.has(tabId)) {
        throw makeErr("TAB_LOCKED", `Refusing to close locked tab ${tabId}`);
      }
      let tab;
      try {
        tab = await chrome.tabs.get(tabId);
      } catch {
        throw makeErr("TAB_NOT_FOUND", `Tab ${tabId} no longer exists`);
      }
      setOrigin(extractOrigin(tab.url || ""));
      if ((!ownedTabs.has(tabId) || tab.active) && params.force !== true) {
        throw makeErr(
          "TAB_NOT_OWNED",
          `Refusing to close user/active tab ${tabId}. Only bridge-opened tabs close by default (pass force: true to override).`,
        );
      }
      await detachTab(tabId).catch(() => {});
      await chrome.tabs.remove(tabId);
      ownedTabs.delete(tabId);
      lockedTabs.delete(tabId);
      await persistControlState();
      return { closed: true, tabId };
    }

    case "dom_snapshot": {
      const tabId = requireTabId(params);
      const { tab, policy } = await authorizeTabAction(tabId, "dom_snapshot", signal);
      setOrigin(extractOrigin(tab.url || ""));
      const maxElements =
        typeof params.maxElements === "number" ? Math.min(Math.max(params.maxElements, 10), 500) : 200;
      const maxTextChars =
        typeof params.maxTextChars === "number"
          ? Math.min(Math.max(params.maxTextChars, 200), 20_000)
          : 4_000;
      const rootSelector = typeof params.selector === "string" ? params.selector : null;
      const includeShadowDom = params.includeShadowDom !== false;
      const includeIframes = params.includeIframes !== false;
      const doRedact = params.redactSecrets !== false;
      const stripQs = params.stripQueryStrings !== false;

      const inj = await runInTab(
        tabId,
        (limit, textLimit, rootSel, walkShadow, walkIframes) => {
          const root = rootSel ? document.querySelector(rootSel) : document.body;
          if (!root) {
            return { notFound: true, selector: rootSel };
          }

          // ISOLATED-world WeakRef ref store (invisible to page JS — zero DOM mutation / spoofing!)
          const store =
            window.__agyBgRefStore && typeof window.__agyBgRefStore === "object"
              ? window.__agyBgRefStore
              : { epoch: 0, map: new Map() };
          store.epoch += 1;
          store.map = new Map();
          window.__agyBgRefStore = store;
          const epoch = store.epoch;

          const interactiveTags = new Set(["a", "button", "input", "textarea", "select", "summary"]);
          const interactiveRoles = new Set([
            "button",
            "link",
            "tab",
            "menuitem",
            "checkbox",
            "radio",
            "switch",
            "combobox",
            "textbox",
            "option",
          ]);

          const isInteractive = (el) => {
            if (!el || el.nodeType !== 1) return false;
            const tag = el.tagName.toLowerCase();
            if (tag === "a") return el.hasAttribute("href");
            if (interactiveTags.has(tag)) return true;
            const role = (el.getAttribute("role") || "").toLowerCase();
            if (interactiveRoles.has(role)) return true;
            if (el.getAttribute("contenteditable") === "true") return true;
            return false;
          };

          const isVisible = (el) => {
            const win = el.ownerDocument?.defaultView || window;
            const style = win.getComputedStyle(el);
            if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
              return false;
            }
            const rect = el.getBoundingClientRect();
            return rect.width > 0 && rect.height > 0;
          };

          const isSensitiveInput = (el) => {
            const tag = el.tagName.toLowerCase();
            if (tag !== "input" && tag !== "textarea") return false;
            const inputType = (el.getAttribute("type") || "").toLowerCase();
            if (inputType === "password") return true;
            const auto = (el.getAttribute("autocomplete") || "").toLowerCase();
            if (
              auto.includes("password") ||
              auto.includes("one-time-code") ||
              auto.includes("cc-number") ||
              auto.includes("cc-csc")
            ) {
              return true;
            }
            const meta = (
              (el.getAttribute("name") || "") +
              " " +
              (el.getAttribute("id") || "") +
              " " +
              (el.getAttribute("aria-label") || "") +
              " " +
              (el.getAttribute("placeholder") || "")
            ).toLowerCase();
            return /\b(password|passwd|secret|token|apikey|api_key|api-key|pin|ssn|cvv|cvc|otp)\b/.test(
              meta,
            );
          };

          const labelFor = (el) => {
            const doc = el.ownerDocument || document;
            const aria = el.getAttribute("aria-label") || el.getAttribute("title");
            if (aria && aria.trim()) return aria.trim().slice(0, 140);
            const labelledBy = el.getAttribute("aria-labelledby");
            if (labelledBy) {
              const rootNode = el.getRootNode();
              const parts = labelledBy
                .split(/\s+/)
                .map((id) => {
                  const found =
                    (rootNode && typeof rootNode.getElementById === "function"
                      ? rootNode.getElementById(id)
                      : null) || doc.getElementById(id);
                  return found?.textContent?.trim() || "";
                })
                .filter(Boolean);
              if (parts.length) return parts.join(" ").slice(0, 140);
            }
            if (el.id) {
              const rootNode = el.getRootNode();
              const lbl =
                (rootNode && typeof rootNode.querySelector === "function"
                  ? rootNode.querySelector(`label[for="${CSS.escape(el.id)}"]`)
                  : null) || doc.querySelector(`label[for="${CSS.escape(el.id)}"]`);
              if (lbl && lbl.textContent && lbl.textContent.trim()) {
                return lbl.textContent.trim().slice(0, 140);
              }
            }
            const placeholder = el.getAttribute("placeholder");
            if (placeholder && placeholder.trim()) return placeholder.trim().slice(0, 140);
            const txt = (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim();
            return txt.slice(0, 140);
          };

          const elements = [];
          let refCounter = 0;
          let frameCounter = 0;
          let shadowRootsVisited = 0;
          let iframesVisited = 0;

          const walk = (container, frameIdx, offsetX, offsetY, depth) => {
            if (depth > 25 || elements.length >= limit) return;
            const children = container.children || [];
            for (const el of children) {
              if (elements.length >= limit) break;
              const tag = el.tagName.toLowerCase();

              if (isInteractive(el) && isVisible(el)) {
                refCounter += 1;
                const ref = frameIdx > 0 ? `s${epoch}:f${frameIdx}:e${refCounter}` : `s${epoch}:e${refCounter}`;
                const rect = el.getBoundingClientRect();
                const name = labelFor(el);
                store.map.set(ref, {
                  weakRef: new WeakRef(el),
                  epoch,
                  frameIdx,
                  tag,
                  expectedName: name,
                });

                const entry = {
                  ref,
                  tag,
                  ...(frameIdx > 0 ? { frameIdx } : {}),
                  ...(el.getAttribute("role") ? { role: el.getAttribute("role") } : {}),
                  ...(el.getAttribute("type") ? { type: el.getAttribute("type") } : {}),
                  name,
                  rect: {
                    x: Math.round(rect.left + offsetX),
                    y: Math.round(rect.top + offsetY),
                    w: Math.round(rect.width),
                    h: Math.round(rect.height),
                  },
                };
                if (el.hasAttribute("disabled") || el.getAttribute("aria-disabled") === "true") {
                  entry.disabled = true;
                }
                if (tag === "a" && el.href) {
                  entry.href = el.href.slice(0, 260);
                }
                if (tag === "input" || tag === "textarea" || tag === "select") {
                  const inputType = (el.getAttribute("type") || "").toLowerCase();
                  if (inputType === "checkbox" || inputType === "radio") {
                    entry.checked = Boolean(el.checked);
                  } else if (isSensitiveInput(el)) {
                    entry.value = el.value ? "***MASKED***" : "";
                    entry.masked = true;
                  } else if (typeof el.value === "string" && el.value.length > 0) {
                    entry.value = el.value.slice(0, 120);
                  }
                }
                elements.push(entry);
              }

              if (walkShadow && el.shadowRoot) {
                shadowRootsVisited += 1;
                walk(el.shadowRoot, frameIdx, offsetX, offsetY, depth + 1);
              }

              if (walkIframes && tag === "iframe") {
                try {
                  const doc = el.contentDocument;
                  if (doc && doc.body) {
                    frameCounter += 1;
                    iframesVisited += 1;
                    const ir = el.getBoundingClientRect();
                    walk(doc.body, frameCounter, offsetX + ir.left, offsetY + ir.top, depth + 1);
                  }
                } catch {
                  // cross-origin iframe cannot be accessed directly from main frame
                }
              }

              walk(el, frameIdx, offsetX, offsetY, depth + 1);
            }
          };

          walk(root, 0, 0, 0, 0);

          const rawText = (root.innerText || "").replace(/\n{3,}/g, "\n\n").trim();
          return {
            notFound: false,
            snapshotEpoch: epoch,
            title: document.title,
            url: location.href,
            viewport: {
              width: window.innerWidth,
              height: window.innerHeight,
              scrollX: Math.round(window.scrollX),
              scrollY: Math.round(window.scrollY),
            },
            shadowRootsVisited,
            iframesVisited,
            elementCount: elements.length,
            elements,
            textExcerpt: rawText.slice(0, textLimit),
          };
        },
        [maxElements, maxTextChars, rootSelector, includeShadowDom, includeIframes],
      );

      const res = inj.result;
      if (res.notFound) {
        throw makeErr("ELEMENT_NOT_FOUND", `Snapshot root selector not found: ${res.selector}`);
      }

      // Apply redaction & URL sanitization in service worker before returning
      const cleanElements = res.elements.map((el) => ({
        ...el,
        name: doRedact ? redactSecrets(el.name) : el.name,
        ...(el.value && !el.masked ? { value: doRedact ? redactSecrets(el.value) : el.value } : {}),
        ...(el.href ? { href: sanitizeUrl(el.href, stripQs) } : {}),
      }));

      return {
        untrusted: true,
        policyTier: policy.tier,
        origin: extractOrigin(res.url),
        documentId: inj.documentId || null,
        snapshotEpoch: res.snapshotEpoch,
        title: doRedact ? redactSecrets(res.title) : res.title,
        url: sanitizeUrl(res.url, stripQs),
        viewport: res.viewport,
        shadowRootsVisited: res.shadowRootsVisited,
        iframesVisited: res.iframesVisited,
        elementCount: cleanElements.length,
        elements: cleanElements,
        textExcerpt: doRedact ? redactSecrets(res.textExcerpt) : res.textExcerpt,
      };
    }

    case "wait_for": {
      const tabId = requireTabId(params);
      const { tab } = await authorizeTabAction(tabId, "wait_for", signal);
      setOrigin(extractOrigin(tab.url || ""));
      const timeoutMs = typeof params.timeoutMs === "number" ? params.timeoutMs : 10_000;
      const selector = typeof params.selector === "string" ? params.selector : null;
      const text = typeof params.text === "string" ? params.text.toLowerCase() : null;
      const urlContains =
        typeof params.urlContains === "string" ? params.urlContains.toLowerCase() : null;
      const networkIdleMs =
        typeof params.networkIdleMs === "number" ? params.networkIdleMs : null;

      if (networkIdleMs !== null) {
        await ensureDebugger(tabId, "wait_for");
      }

      const start = Date.now();
      let idleSince = null;

      while (Date.now() - start < timeoutMs) {
        assertNotAborted(signal);
        const curTab = await chrome.tabs.get(tabId);
        const curUrl = sanitizeUrl(curTab.url || "", true);
        let matched = true;

        if (urlContains && !curUrl.toLowerCase().includes(urlContains)) {
          matched = false;
        }

        if (matched && (selector || text)) {
          const check = await runInTab(
            tabId,
            (sel, txt) => {
              const queryDeep = (root, css) => {
                const direct = root.querySelector(css);
                if (direct) return direct;
                const all = root.querySelectorAll("*");
                for (const el of all) {
                  if (el.shadowRoot) {
                    const hit = queryDeep(el.shadowRoot, css);
                    if (hit) return hit;
                  }
                }
                return null;
              };
              let selOk = true;
              if (sel) {
                const el = queryDeep(document, sel);
                if (!el) selOk = false;
                else {
                  const r = el.getBoundingClientRect();
                  selOk = r.width > 0 && r.height > 0;
                }
              }
              let txtOk = true;
              if (txt) {
                txtOk = (document.body?.innerText || "").toLowerCase().includes(txt);
              }
              return { selOk, txtOk };
            },
            [selector, text],
          ).catch(() => ({ result: { selOk: false, txtOk: false } }));

          if (!check.result?.selOk || !check.result?.txtOk) {
            matched = false;
          }
        }

        if (matched && networkIdleMs !== null) {
          const inflightCount = networkInFlight.get(tabId)?.size || 0;
          if (inflightCount === 0) {
            if (idleSince === null) idleSince = Date.now();
            if (Date.now() - idleSince < networkIdleMs) {
              matched = false;
            }
          } else {
            idleSince = null;
            matched = false;
          }
        }

        if (matched) {
          return {
            matched: true,
            timedOut: false,
            elapsedMs: Date.now() - start,
            url: curUrl,
            title: redactSecrets(curTab.title || ""),
          };
        }

        await new Promise((r) => setTimeout(r, 150));
      }

      const finalTab = await chrome.tabs.get(tabId).catch(() => tab);
      return {
        matched: false,
        timedOut: true,
        elapsedMs: Date.now() - start,
        url: sanitizeUrl(finalTab.url || "", true),
        title: redactSecrets(finalTab.title || ""),
      };
    }

    case "click": {
      const tabId = requireTabId(params);
      const { tab } = await authorizeTabAction(tabId, "click", signal);
      setOrigin(extractOrigin(tab.url || ""));
      const useCdp = params.cdp !== false;
      const allowObscured = params.allowObscured === true;
      const button =
        params.button === "right" || params.button === "middle" ? params.button : "left";
      const clickCount =
        typeof params.clickCount === "number"
          ? Math.min(Math.max(Math.floor(params.clickCount), 1), 3)
          : 1;

      const parsedRef = typeof params.ref === "string" ? parseRefString(params.ref) : null;
      if (typeof params.ref === "string" && !parsedRef) {
        throw makeErr("INVALID_REF", `Malformed ref '${params.ref}' (expected s<epoch>:e<n>)`);
      }

      // DOM-only click path (no debugger banner!)
      if (!useCdp && (parsedRef || typeof params.selector === "string")) {
        const inj = await runInTab(
          tabId,
          (refInfo, selectorStr, skipObscured) => {
            const resolveTarget = () => {
              if (refInfo) {
                const store = window.__agyBgRefStore;
                if (!store || store.epoch !== refInfo.epoch) {
                  return { errCode: "STALE_REF", errMsg: `Ref ${refInfo.raw} is from an older snapshot` };
                }
                const entry = store.map.get(refInfo.raw);
                const el = entry?.weakRef?.deref();
                if (!el || !el.isConnected) {
                  return { errCode: "STALE_REF", errMsg: `Ref ${refInfo.raw} is detached from DOM` };
                }
                const curName = (el.getAttribute("aria-label") || el.getAttribute("title") || el.innerText || el.textContent || "")
                  .replace(/\s+/g, " ")
                  .trim()
                  .slice(0, 140);
                if (entry.expectedName && curName && entry.expectedName !== curName) {
                  return {
                    errCode: "STALE_REF",
                    errMsg: `Ref ${refInfo.raw} changed identity ('${entry.expectedName.slice(0, 40)}' -> '${curName.slice(0, 40)}')`,
                  };
                }
                return { el };
              }
              const el = document.querySelector(selectorStr);
              if (!el) return { errCode: "ELEMENT_NOT_FOUND", errMsg: `Element not found: ${selectorStr}` };
              return { el };
            };

            const resolved = resolveTarget();
            if (resolved.errCode) return resolved;
            const el = resolved.el;
            el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
            const r = el.getBoundingClientRect();
            const cx = r.left + r.width / 2;
            const cy = r.top + r.height / 2;
            if (!skipObscured && el.ownerDocument === document) {
              const hit = document.elementFromPoint(cx, cy);
              if (hit && hit !== el && !el.contains(hit) && !hit.contains(el)) {
                return {
                  errCode: "OBSCURED",
                  errMsg: `Target is covered at (${Math.round(cx)},${Math.round(cy)}) by <${hit.tagName.toLowerCase()}> '${(hit.getAttribute("aria-label") || hit.textContent || "").trim().slice(0, 60)}'`,
                };
              }
            }
            el.click();
            return {
              ok: true,
              tag: el.tagName.toLowerCase(),
              label: (el.getAttribute("aria-label") || el.textContent || "").trim().slice(0, 80),
            };
          },
          [parsedRef, typeof params.selector === "string" ? params.selector : null, allowObscured],
        );
        if (inj.result.errCode) {
          throw makeErr(inj.result.errCode, inj.result.errMsg);
        }
        return {
          clicked: true,
          mode: "dom",
          tabId,
          tag: inj.result.tag,
          label: redactSecrets(inj.result.label),
        };
      }

      // Trusted CDP click: attach debugger BEFORE measuring coordinates so infobar layout shift cannot cause misses!
      return await withDebugger(tabId, "click", async () => {
        assertNotAborted(signal);
        let targetX = typeof params.x === "number" ? params.x : null;
        let targetY = typeof params.y === "number" ? params.y : null;
        let matchedSummary = null;

        const measureAndVerify = async (checkHit) => {
          const inj = await runInTab(
            tabId,
            (refInfo, selectorStr, shouldHitTest, skipObscured) => {
              let el = null;
              if (refInfo) {
                const store = window.__agyBgRefStore;
                if (!store || store.epoch !== refInfo.epoch) {
                  return { errCode: "STALE_REF", errMsg: `Ref ${refInfo.raw} is from an older snapshot` };
                }
                const entry = store.map.get(refInfo.raw);
                el = entry?.weakRef?.deref() || null;
                if (!el || !el.isConnected) {
                  return { errCode: "STALE_REF", errMsg: `Ref ${refInfo.raw} is detached from DOM` };
                }
                const curName = (el.getAttribute("aria-label") || el.getAttribute("title") || el.innerText || el.textContent || "")
                  .replace(/\s+/g, " ")
                  .trim()
                  .slice(0, 140);
                if (entry.expectedName && curName && entry.expectedName !== curName) {
                  return {
                    errCode: "STALE_REF",
                    errMsg: `Ref ${refInfo.raw} changed identity ('${entry.expectedName.slice(0, 40)}' -> '${curName.slice(0, 40)}')`,
                  };
                }
              } else {
                el = document.querySelector(selectorStr);
                if (!el) return { errCode: "ELEMENT_NOT_FOUND", errMsg: `Element not found: ${selectorStr}` };
              }

              el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
              const r = el.getBoundingClientRect();
              let ox = 0;
              let oy = 0;
              if (el.ownerDocument !== document) {
                const frames = document.querySelectorAll("iframe");
                for (const fr of frames) {
                  try {
                    if (fr.contentDocument === el.ownerDocument) {
                      const frRect = fr.getBoundingClientRect();
                      ox = frRect.left;
                      oy = frRect.top;
                      break;
                    }
                  } catch {
                    // ignore
                  }
                }
              }
              const cx = r.left + r.width / 2 + ox;
              const cy = r.top + r.height / 2 + oy;

              if (shouldHitTest && !skipObscured) {
                const doc = el.ownerDocument || document;
                const localX = r.left + r.width / 2;
                const localY = r.top + r.height / 2;
                let hit = doc.elementFromPoint(localX, localY);
                while (hit && hit.shadowRoot) {
                  const inner = hit.shadowRoot.elementFromPoint(localX, localY);
                  if (!inner || inner === hit) break;
                  hit = inner;
                }
                if (hit && hit !== el && !el.contains(hit) && !hit.contains(el)) {
                  return {
                    errCode: "OBSCURED",
                    errMsg: `Target obscured at (${Math.round(cx)},${Math.round(cy)}) by <${hit.tagName.toLowerCase()}> '${(hit.getAttribute("aria-label") || hit.textContent || "").trim().slice(0, 60)}'`,
                  };
                }
              }

              return {
                ok: true,
                x: cx,
                y: cy,
                tag: el.tagName.toLowerCase(),
                label: (el.getAttribute("aria-label") || el.textContent || "").trim().slice(0, 80),
              };
            },
            [parsedRef, typeof params.selector === "string" ? params.selector : null, checkHit, allowObscured],
          );
          if (inj.result.errCode) {
            throw makeErr(inj.result.errCode, inj.result.errMsg);
          }
          return inj.result;
        };

        if (parsedRef || typeof params.selector === "string") {
          const loc = await measureAndVerify(true);
          targetX = loc.x;
          targetY = loc.y;
          matchedSummary = { tag: loc.tag, label: redactSecrets(loc.label) };
        }

        if (targetX === null || targetY === null) {
          throw makeErr("INVALID_TARGET", "Provide ref, selector, or numeric x and y");
        }

        assertNotAborted(signal);
        await cdp(tabId, "Input.dispatchMouseEvent", {
          type: "mouseMoved",
          x: targetX,
          y: targetY,
          button: "none",
        });

        // Post-mouseMoved re-verification: catches hover menus covering the target before pressing!
        if (parsedRef || typeof params.selector === "string") {
          await new Promise((r) => setTimeout(r, 30));
          const loc2 = await measureAndVerify(true);
          targetX = loc2.x;
          targetY = loc2.y;
        }

        assertNotAborted(signal);
        for (let i = 1; i <= clickCount; i += 1) {
          await cdp(tabId, "Input.dispatchMouseEvent", {
            type: "mousePressed",
            x: targetX,
            y: targetY,
            button,
            clickCount: i,
          });
          await cdp(tabId, "Input.dispatchMouseEvent", {
            type: "mouseReleased",
            x: targetX,
            y: targetY,
            button,
            clickCount: i,
          });
        }

        return {
          clicked: true,
          mode: "cdp",
          tabId,
          x: Math.round(targetX),
          y: Math.round(targetY),
          button,
          clickCount,
          ...(matchedSummary || {}),
        };
      });
    }

    case "fill": {
      const tabId = requireTabId(params);
      const { tab } = await authorizeTabAction(tabId, "fill", signal);
      setOrigin(extractOrigin(tab.url || ""));
      const value = typeof params.value === "string" ? params.value : "";
      const clear = params.clear !== false;
      const submit = params.submit === true;
      const mode = typeof params.mode === "string" ? params.mode : "auto";
      const verify = params.verify !== false;

      const parsedRef = typeof params.ref === "string" ? parseRefString(params.ref) : null;
      if (typeof params.ref === "string" && !parsedRef) {
        throw makeErr("INVALID_REF", `Malformed ref '${params.ref}'`);
      }

      // Step 1: Run script fill (NO debugger attached yet for normal inputs -> zero yellow banner!)
      const prepInj = await runInTab(
        tabId,
        (refInfo, selectorStr, val, shouldClear, fillMode) => {
          let el = null;
          if (refInfo) {
            const store = window.__agyBgRefStore;
            if (!store || store.epoch !== refInfo.epoch) {
              return { errCode: "STALE_REF", errMsg: `Ref ${refInfo.raw} is from an older snapshot` };
            }
            el = store.map.get(refInfo.raw)?.weakRef?.deref() || null;
            if (!el || !el.isConnected) {
              return { errCode: "STALE_REF", errMsg: `Ref ${refInfo.raw} is detached from DOM` };
            }
          } else {
            el = document.querySelector(selectorStr);
            if (!el) return { errCode: "ELEMENT_NOT_FOUND", errMsg: `Element not found: ${selectorStr}` };
          }

          el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
          el.focus();
          const tag = el.tagName.toLowerCase();
          const inputType = (el.getAttribute("type") || "").toLowerCase();

          if (tag === "input" && (inputType === "checkbox" || inputType === "radio")) {
            const wantChecked = val.toLowerCase() === "true" || val === "1" || val.toLowerCase() === "on";
            if (Boolean(el.checked) !== wantChecked) {
              el.click();
            }
            return {
              ok: true,
              needsCdpInsert: false,
              mode: inputType,
              checked: Boolean(el.checked),
              verified: Boolean(el.checked) === wantChecked,
            };
          }

          if (tag === "select") {
            const options = Array.from(el.options || []);
            const match =
              options.find((o) => o.value === val) ||
              options.find((o) => (o.textContent || "").trim().toLowerCase() === val.trim().toLowerCase());
            if (!match) {
              return {
                errCode: "OPTION_NOT_FOUND",
                errMsg: `No <option> matching value or label '${val}'`,
              };
            }
            el.value = match.value;
            el.dispatchEvent(new Event("input", { bubbles: true }));
            el.dispatchEvent(new Event("change", { bubbles: true }));
            return {
              ok: true,
              needsCdpInsert: false,
              mode: "select",
              length: match.value.length,
              verified: el.value === match.value,
            };
          }

          if (el.isContentEditable) {
            if (shouldClear) {
              const doc = el.ownerDocument || document;
              const range = doc.createRange();
              range.selectNodeContents(el);
              const sel = doc.getSelection();
              if (sel) {
                sel.removeAllRanges();
                sel.addRange(range);
              }
            }
            return { ok: true, needsCdpInsert: true, mode: "contenteditable", selectedAll: shouldClear };
          }

          if (tag === "input" || tag === "textarea") {
            if (fillMode === "type") {
              if (shouldClear && typeof el.select === "function") {
                el.select();
              }
              return { ok: true, needsCdpInsert: true, mode: "type", selectedAll: shouldClear };
            }
            const proto =
              tag === "textarea"
                ? window.HTMLTextAreaElement.prototype
                : window.HTMLInputElement.prototype;
            const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
            const nextVal = shouldClear ? val : `${el.value || ""}${val}`;
            if (setter) setter.call(el, nextVal);
            else el.value = nextVal;
            el.dispatchEvent(new Event("input", { bubbles: true }));
            el.dispatchEvent(new Event("change", { bubbles: true }));
            return {
              ok: true,
              needsCdpInsert: false,
              mode: "value-setter",
              expectedLen: nextVal.length,
            };
          }

          return { errCode: "UNSUPPORTED_ELEMENT", errMsg: `Unsupported element tag: ${tag}` };
        },
        [parsedRef, typeof params.selector === "string" ? params.selector : null, value, clear, mode],
      );

      if (prepInj.result.errCode) {
        throw makeErr(prepInj.result.errCode, prepInj.result.errMsg);
      }

      // Lazy debugger attach ONLY if typing, contenteditable, or submit=true!
      if (prepInj.result.needsCdpInsert || submit) {
        await withDebugger(tabId, "fill", async () => {
          assertNotAborted(signal);
          if (prepInj.result.needsCdpInsert) {
            if (prepInj.result.selectedAll) {
              await dispatchCdpKey(tabId, "Backspace");
            }
            if (value.length > 0) {
              assertNotAborted(signal);
              await cdp(tabId, "Input.insertText", { text: value });
            }
          }
          if (submit) {
            // Re-check Pause/Cancel RIGHT before submitting!
            assertNotAborted(signal);
            await dispatchCdpKey(tabId, "Enter");
          }
        });
      }

      let verified = prepInj.result.verified ?? true;
      if (verify && !submit && (prepInj.result.mode === "value-setter" || prepInj.result.mode === "type")) {
        await new Promise((r) => setTimeout(r, 40));
        const checkInj = await runInTab(
          tabId,
          (refInfo, selectorStr, expectedLen) => {
            const el = refInfo
              ? window.__agyBgRefStore?.map?.get(refInfo.raw)?.weakRef?.deref()
              : document.querySelector(selectorStr);
            if (!el || typeof el.value !== "string") return { ok: false, actualLen: -1 };
            return { ok: el.value.length === expectedLen, actualLen: el.value.length };
          },
          [
            parsedRef,
            typeof params.selector === "string" ? params.selector : null,
            prepInj.result.expectedLen ?? value.length,
          ],
        ).catch(() => ({ result: { ok: true } }));
        verified = Boolean(checkInj.result?.ok);
      }

      return {
        filled: true,
        tabId,
        mode: prepInj.result.mode,
        submitted: submit,
        verified,
      };
    }

    case "press_key": {
      const tabId = requireTabId(params);
      const { tab } = await authorizeTabAction(tabId, "press_key", signal);
      setOrigin(extractOrigin(tab.url || ""));
      const key = typeof params.key === "string" ? params.key : "";
      const modifiers = Array.isArray(params.modifiers) ? params.modifiers : [];
      return await withDebugger(tabId, "press_key", async () => {
        assertNotAborted(signal);
        await dispatchCdpKey(tabId, key, modifiers);
        return { pressed: true, tabId, key, modifiers };
      });
    }

    case "scroll": {
      const tabId = requireTabId(params);
      const { tab } = await authorizeTabAction(tabId, "scroll", signal);
      setOrigin(extractOrigin(tab.url || ""));
      const deltaX = typeof params.deltaX === "number" ? params.deltaX : 0;
      const deltaY = typeof params.deltaY === "number" ? params.deltaY : 400;
      const parsedRef = typeof params.ref === "string" ? parseRefString(params.ref) : null;
      if (typeof params.ref === "string" && !parsedRef) {
        throw makeErr("INVALID_REF", `Malformed ref '${params.ref}'`);
      }

      const inj = await runInTab(
        tabId,
        (refInfo, selectorStr, dx, dy) => {
          if (refInfo || selectorStr) {
            let el = null;
            if (refInfo) {
              const store = window.__agyBgRefStore;
              if (!store || store.epoch !== refInfo.epoch) {
                return { errCode: "STALE_REF", errMsg: `Ref ${refInfo.raw} is from an older snapshot` };
              }
              el = store.map.get(refInfo.raw)?.weakRef?.deref() || null;
              if (!el || !el.isConnected) {
                return { errCode: "STALE_REF", errMsg: `Ref ${refInfo.raw} is detached` };
              }
            } else {
              el = document.querySelector(selectorStr);
              if (!el) return { errCode: "ELEMENT_NOT_FOUND", errMsg: `Element not found: ${selectorStr}` };
            }
            el.scrollBy({ left: dx, top: dy, behavior: "instant" });
            return {
              scrolled: true,
              scrollLeft: Math.round(el.scrollLeft),
              scrollTop: Math.round(el.scrollTop),
            };
          }
          window.scrollBy({ left: dx, top: dy, behavior: "instant" });
          return {
            scrolled: true,
            scrollX: Math.round(window.scrollX),
            scrollY: Math.round(window.scrollY),
          };
        },
        [parsedRef, typeof params.selector === "string" ? params.selector : null, deltaX, deltaY],
      );
      if (inj.result.errCode) {
        throw makeErr(inj.result.errCode, inj.result.errMsg);
      }
      return inj.result;
    }

    case "screenshot": {
      const tabId = requireTabId(params);
      const { tab } = await authorizeTabAction(tabId, "screenshot", signal);
      setOrigin(extractOrigin(tab.url || ""));
      const fullPage = params.fullPage === true;
      const format = params.format === "jpeg" ? "jpeg" : "png";
      const quality = typeof params.quality === "number" ? params.quality : 80;

      return await withDebugger(tabId, "screenshot", async () => {
        assertNotAborted(signal);
        const shot = await cdp(tabId, "Page.captureScreenshot", {
          format,
          ...(format === "jpeg" ? { quality } : {}),
          captureBeyondViewport: fullPage,
          fromSurface: true,
        });
        const data = typeof shot.data === "string" ? shot.data : "";
        // Guard against crashing the 16 MiB WebSocket frame limit on huge full-page PNGs!
        if (data.length > MAX_WS_SCREENSHOT_BASE64_CHARS) {
          throw makeErr(
            "SCREENSHOT_TOO_LARGE",
            `Captured screenshot (${Math.round((data.length * 3) / 4 / 1024)} KB) exceeds safe bridge frame limit. Retry with format: "jpeg" or fullPage: false.`,
          );
        }
        return {
          tabId,
          format,
          url: sanitizeUrl(tab.url || "", true),
          data,
        };
      });
    }

    case "console": {
      const tabId = requireTabId(params);
      const { tab } = await authorizeTabAction(tabId, "console", signal);
      setOrigin(extractOrigin(tab.url || ""));
      const limit = typeof params.limit === "number" ? params.limit : 50;
      const level = typeof params.level === "string" ? params.level : "all";
      const clear = params.clear === true;
      const entries = (consoleBuffers.get(tabId) || []).filter(
        (e) => level === "all" || e.level === level,
      );
      const sliced = entries.slice(-limit);
      if (clear) consoleBuffers.set(tabId, []);
      return {
        tabId,
        attached: attachedTabs.has(tabId),
        count: sliced.length,
        entries: sliced,
      };
    }

    case "network": {
      const tabId = requireTabId(params);
      const { tab } = await authorizeTabAction(tabId, "network", signal);
      setOrigin(extractOrigin(tab.url || ""));
      const limit = typeof params.limit === "number" ? params.limit : 50;
      const statusMin = typeof params.statusMin === "number" ? params.statusMin : null;
      const urlFilter =
        typeof params.urlContains === "string" ? params.urlContains.toLowerCase() : null;
      const clear = params.clear === true;

      const entries = (networkBuffers.get(tabId) || []).filter((e) => {
        if (statusMin !== null && e.status < statusMin) return false;
        if (urlFilter && !e.url.toLowerCase().includes(urlFilter)) return false;
        return true;
      });
      const sliced = entries.slice(-limit);
      if (clear) networkBuffers.set(tabId, []);
      return {
        tabId,
        attached: attachedTabs.has(tabId),
        count: sliced.length,
        entries: sliced,
      };
    }

    case "evaluate": {
      const tabId = requireTabId(params);
      const { tab } = await authorizeTabAction(tabId, "evaluate", signal);
      setOrigin(extractOrigin(tab.url || ""));
      const expression = typeof params.expression === "string" ? params.expression : "";
      const userGesture = params.userGesture === true; // default FALSE
      const timeoutMs = typeof params.timeoutMs === "number" ? params.timeoutMs : 10_000;
      const doRedact = params.redactSecrets !== false;

      return await withDebugger(tabId, "evaluate", async () => {
        assertNotAborted(signal);
        const evalRes = await cdp(tabId, "Runtime.evaluate", {
          expression,
          awaitPromise: true,
          returnByValue: true,
          replMode: true,
          userGesture,
          timeout: timeoutMs,
        });
        if (evalRes.exceptionDetails) {
          throw makeErr(
            "EVALUATE_EXCEPTION",
            redactSecrets(
              evalRes.exceptionDetails.exception?.description ||
                evalRes.exceptionDetails.text ||
                "JavaScript evaluation threw an exception",
            ),
          );
        }
        let val = evalRes.result ? evalRes.result.value : undefined;
        if (doRedact) {
          if (typeof val === "string") {
            val = redactSecrets(val);
          } else if (val !== null && typeof val === "object") {
            try {
              const serialized = JSON.stringify(val);
              if (serialized.length > 512_000) {
                throw makeErr("EVALUATE_RESULT_TOO_LARGE", "evaluate return value exceeds 512KB limit");
              }
              val = JSON.parse(redactSecrets(serialized));
            } catch (err) {
              if (err && err.code === "EVALUATE_RESULT_TOO_LARGE") throw err;
            }
          }
        }
        return {
          tabId,
          value: val,
          type: evalRes.result ? evalRes.result.type : "undefined",
        };
      });
    }

    case "detach_debugger": {
      if (typeof params.tabId === "number") {
        const tabId = requireTabId(params);
        const detached = await detachTab(tabId);
        return { detached: detached ? [tabId] : [], remaining: Array.from(attachedTabs.keys()) };
      }
      const ids = Array.from(attachedTabs.keys());
      for (const id of ids) {
        await detachTab(id);
      }
      return { detached: ids, remaining: [] };
    }

    default:
      throw makeErr("UNKNOWN_METHOD", `Unsupported RPC method: ${method}`);
  }
}

// ============================================================================
// Extension Lifecycle, Hotkey & Popup Messaging
// ============================================================================

chrome.debugger.onDetach.addListener((source, reason) => {
  if (source.tabId !== undefined) {
    attachedTabs.delete(source.tabId);
    networkInFlight.delete(source.tabId);
  }
  if (reason === "canceled_by_user") {
    void setPaused(true, "Debugger canceled by user in Brave infobar");
  } else {
    void updateBadgeAndBroadcast();
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  attachedTabs.delete(tabId);
  ownedTabs.delete(tabId);
  lockedTabs.delete(tabId);
  consoleBuffers.delete(tabId);
  networkBuffers.delete(tabId);
  networkInFlight.delete(tabId);
  void persistControlState();
  void updateBadgeAndBroadcast();
});

chrome.commands.onCommand.addListener((command) => {
  if (command === "toggle-pause") {
    void setPaused(!paused, paused ? null : "Paused via Alt+Shift+P");
  }
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === KEEPALIVE_ALARM) {
    void connect(false);
  } else if (alarm.name === IDLE_SWEEP_ALARM) {
    void sweepIdleDebuggers();
  }
});

async function buildPopupStatus() {
  const allTabs = await chrome.tabs.query({}).catch(() => []);
  const active = allTabs.find((t) => t.active) || null;
  const activeTab = active
    ? {
        tabId: active.id,
        title: active.title || "",
        origin: extractOrigin(active.url || ""),
        locked: lockedTabs.has(active.id),
        policyTier: classifyUrlPolicy(active.url || "").tier,
      }
    : null;

  const interestingIds = new Set([
    ...attachedTabs.keys(),
    ...ownedTabs.values(),
    ...lockedTabs.values(),
  ]);
  const managedTabs = [];
  for (const t of allTabs) {
    if (!interestingIds.has(t.id)) continue;
    const dbgMeta = attachedTabs.get(t.id);
    managedTabs.push({
      tabId: t.id,
      title: t.title || "",
      origin: extractOrigin(t.url || ""),
      debuggerAttached: Boolean(dbgMeta),
      ownedByBridge: ownedTabs.has(t.id),
      locked: lockedTabs.has(t.id),
      lastAction: dbgMeta?.lastAction || null,
    });
  }

  return {
    ...lastStatus,
    extensionVersion: EXTENSION_VERSION,
    paused,
    pauseReason,
    attachedTabIds: Array.from(attachedTabs.keys()),
    activeTab,
    managedTabs,
    activity: activityLog.slice(0, 20),
  };
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message.type !== "string") return false;

  if (message.type === "getStatus") {
    void buildPopupStatus().then(sendResponse);
    return true;
  }
  if (message.type === "reconnect") {
    void connect(true).then(() => sendResponse({ ok: true }));
    return true;
  }
  if (message.type === "togglePause") {
    void setPaused(!paused, paused ? null : "Paused from popup").then(() =>
      sendResponse({ ok: true, paused }),
    );
    return true;
  }
  if (message.type === "detachAll") {
    void dispatchRpc("detach_debugger", {}, null, () => {}).then((res) =>
      sendResponse({ ok: true, ...res }),
    );
    return true;
  }
  if (message.type === "detachTab" && typeof message.tabId === "number") {
    void detachTab(message.tabId)
      .then((ok) => sendResponse({ ok }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (message.type === "focusTab" && typeof message.tabId === "number") {
    void chrome.tabs
      .update(message.tabId, { active: true })
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }
  if (message.type === "toggleLockTab" && typeof message.tabId === "number") {
    const id = message.tabId;
    if (lockedTabs.has(id)) {
      lockedTabs.delete(id);
    } else {
      lockedTabs.add(id);
      void detachTab(id).catch(() => {});
    }
    void persistControlState()
      .then(() => updateBadgeAndBroadcast())
      .then(() => sendResponse({ ok: true, locked: lockedTabs.has(id) }));
    return true;
  }
  if (message.type === "clearActivity") {
    activityLog.length = 0;
    void updateBadgeAndBroadcast().then(() => sendResponse({ ok: true }));
    return true;
  }
  return false;
});

function setupAlarms() {
  chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
  chrome.alarms.create(IDLE_SWEEP_ALARM, { periodInMinutes: 0.5 });
}

chrome.runtime.onInstalled.addListener(() => {
  setupAlarms();
  void hydratePersistentState().then(() => connect(true));
});

chrome.runtime.onStartup.addListener(() => {
  setupAlarms();
  void hydratePersistentState().then(() => connect(true));
});

// Boot immediately when service worker loads
setupAlarms();
void hydratePersistentState().then(() => connect(false));
