import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Effect, Schema } from "effect";
import { ValidationError } from "./errors.js";

export const BRIDGE_VERSION = "0.3.0";
export const DEFAULT_HOST = "127.0.0.1";
export const DEFAULT_PORT = 43117;
export const DEFAULT_TIMEOUT_MS = 20_000;
export const DEFAULT_WAIT_FOR_EXTENSION_MS = 4_000;
export const DEFAULT_INLINE_SCREENSHOT_MAX_BYTES = 4 * 1024 * 1024;
export const WS_PROTOCOL_VERSION = "brave-bg-v1";
export const WS_AUTH_PROTOCOL_PREFIX = "brave-bg-auth.";

export const resolvePluginRoot = (): string => {
  const fromEnv = process.env["BRAVE_BG_PLUGIN_ROOT"]?.trim();
  if (fromEnv) return path.resolve(fromEnv);
  try {
    // server/dist/protocol.js or server/src/protocol.ts -> plugin root is ../../
    const currentFile = fileURLToPath(import.meta.url);
    return path.resolve(path.dirname(currentFile), "..", "..");
  } catch {
    return path.join(os.homedir(), ".gemini", "config", "plugins", "brave-bg-browser");
  }
};

export const PLUGIN_ROOT = resolvePluginRoot();

export const EXTENSION_METHODS = [
  "list_tabs",
  "open_tab",
  "navigate",
  "close_tab",
  "dom_snapshot",
  "wait_for",
  "click",
  "fill",
  "press_key",
  "scroll",
  "screenshot",
  "console",
  "network",
  "evaluate",
  "detach_debugger",
] as const;

export type ExtensionMethod = (typeof EXTENSION_METHODS)[number];
export type RpcMethod = ExtensionMethod | "status";

export interface AttachedTabSummary {
  readonly tabId: number;
  readonly title: string;
  readonly origin: string;
  readonly ownedByBridge: boolean;
  readonly locked: boolean;
  readonly lastAction?: string;
}

export interface DaemonRequestFrame {
  readonly type: "request";
  readonly id: string;
  readonly method: ExtensionMethod;
  readonly params: Record<string, unknown>;
  readonly deadlineMs?: number;
}

export interface DaemonCancelFrame {
  readonly type: "cancel";
  readonly id: string;
}

export interface DaemonPongFrame {
  readonly type: "pong";
  readonly ts: number;
}

export type DaemonToExtensionFrame =
  | DaemonRequestFrame
  | DaemonCancelFrame
  | DaemonPongFrame;

export interface ExtensionHelloFrame {
  readonly type: "hello";
  readonly extensionVersion: string;
  readonly extensionId?: string;
  readonly browser?: string;
  readonly paused?: boolean;
  readonly attachedTabIds?: ReadonlyArray<number>;
  readonly attachedTabs?: ReadonlyArray<AttachedTabSummary>;
}

export interface ExtensionPingFrame {
  readonly type: "ping";
  readonly ts: number;
  readonly paused?: boolean;
  readonly attachedTabIds?: ReadonlyArray<number>;
  readonly attachedTabs?: ReadonlyArray<AttachedTabSummary>;
}

export interface ExtensionResponseFrame {
  readonly type: "response";
  readonly id: string;
  readonly ok: boolean;
  readonly result?: unknown;
  readonly error?: {
    readonly code: string;
    readonly message: string;
  };
}

export type ExtensionToDaemonFrame =
  | ExtensionHelloFrame
  | ExtensionPingFrame
  | ExtensionResponseFrame;

export interface DaemonStatus {
  readonly ok: true;
  readonly version: string;
  readonly host: string;
  readonly port: number;
  readonly pid: number;
  readonly uptimeMs: number;
  readonly extensionConnected: boolean;
  readonly extensionVersion: string | null;
  readonly extensionId: string | null;
  readonly extensionConnectedAt: string | null;
  readonly lastHeartbeatAt: string | null;
  readonly paused: boolean;
  readonly attachedTabIds: ReadonlyArray<number>;
  readonly attachedTabs: ReadonlyArray<AttachedTabSummary>;
}

export interface PublicHealthStatus {
  readonly ok: true;
  readonly version: string;
  readonly extensionConnected: boolean;
  readonly paused: boolean;
}

// ============================================================================
// Runtime Effect Schema validators per RPC method
// ============================================================================

const PositiveTabId = Schema.Int;
const ModifierSchema = Schema.Literals(["alt", "ctrl", "meta", "shift"]);
const MouseButtonSchema = Schema.Literals(["left", "right", "middle"]);
const FillModeSchema = Schema.Literals(["auto", "setter", "type"]);
const ScreenshotFormatSchema = Schema.Literals(["png", "jpeg"]);
const ConsoleLevelSchema = Schema.Literals(["all", "error", "warn", "log", "info"]);

const makeDecoder = <A>(schema: Schema.Decoder<A, never>) => {
  const decode = Schema.decodeUnknownSync(schema);
  return (input: unknown): Record<string, unknown> => decode(input) as Record<string, unknown>;
};

const ARG_DECODERS: Record<RpcMethod, (input: unknown) => Record<string, unknown>> = {
  status: makeDecoder(Schema.Struct({})),
  list_tabs: makeDecoder(Schema.Struct({
    urlContains: Schema.optional(Schema.String),
    titleContains: Schema.optional(Schema.String),
    stripQueryStrings: Schema.optional(Schema.Boolean),
  })),
  open_tab: makeDecoder(Schema.Struct({
    url: Schema.String,
    waitForLoadMs: Schema.optional(Schema.Int),
  })),
  navigate: makeDecoder(Schema.Struct({
    tabId: PositiveTabId,
    url: Schema.String,
    waitForLoadMs: Schema.optional(Schema.Int),
    allowActiveTab: Schema.optional(Schema.Boolean),
  })),
  close_tab: makeDecoder(Schema.Struct({
    tabId: PositiveTabId,
    force: Schema.optional(Schema.Boolean),
  })),
  dom_snapshot: makeDecoder(Schema.Struct({
    tabId: PositiveTabId,
    maxElements: Schema.optional(Schema.Int),
    maxTextChars: Schema.optional(Schema.Int),
    selector: Schema.optional(Schema.String),
    includeShadowDom: Schema.optional(Schema.Boolean),
    includeIframes: Schema.optional(Schema.Boolean),
    redactSecrets: Schema.optional(Schema.Boolean),
    stripQueryStrings: Schema.optional(Schema.Boolean),
  })),
  wait_for: makeDecoder(Schema.Struct({
    tabId: PositiveTabId,
    selector: Schema.optional(Schema.String),
    text: Schema.optional(Schema.String),
    urlContains: Schema.optional(Schema.String),
    networkIdleMs: Schema.optional(Schema.Int),
    timeoutMs: Schema.optional(Schema.Int),
  })),
  click: makeDecoder(Schema.Struct({
    tabId: PositiveTabId,
    ref: Schema.optional(Schema.String),
    selector: Schema.optional(Schema.String),
    x: Schema.optional(Schema.Finite),
    y: Schema.optional(Schema.Finite),
    button: Schema.optional(MouseButtonSchema),
    clickCount: Schema.optional(Schema.Int),
    cdp: Schema.optional(Schema.Boolean),
    allowObscured: Schema.optional(Schema.Boolean),
  })),
  fill: makeDecoder(Schema.Struct({
    tabId: PositiveTabId,
    ref: Schema.optional(Schema.String),
    selector: Schema.optional(Schema.String),
    value: Schema.String,
    clear: Schema.optional(Schema.Boolean),
    submit: Schema.optional(Schema.Boolean),
    mode: Schema.optional(FillModeSchema),
    verify: Schema.optional(Schema.Boolean),
  })),
  press_key: makeDecoder(Schema.Struct({
    tabId: PositiveTabId,
    key: Schema.String,
    modifiers: Schema.optional(Schema.Array(ModifierSchema)),
  })),
  scroll: makeDecoder(Schema.Struct({
    tabId: PositiveTabId,
    deltaY: Schema.optional(Schema.Finite),
    deltaX: Schema.optional(Schema.Finite),
    ref: Schema.optional(Schema.String),
    selector: Schema.optional(Schema.String),
  })),
  screenshot: makeDecoder(Schema.Struct({
    tabId: PositiveTabId,
    filePath: Schema.optional(Schema.String),
    fullPage: Schema.optional(Schema.Boolean),
    format: Schema.optional(ScreenshotFormatSchema),
    quality: Schema.optional(Schema.Int),
    overwrite: Schema.optional(Schema.Boolean),
    maxBytes: Schema.optional(Schema.Int),
  })),
  console: makeDecoder(Schema.Struct({
    tabId: PositiveTabId,
    limit: Schema.optional(Schema.Int),
    level: Schema.optional(ConsoleLevelSchema),
    clear: Schema.optional(Schema.Boolean),
  })),
  network: makeDecoder(Schema.Struct({
    tabId: PositiveTabId,
    limit: Schema.optional(Schema.Int),
    statusMin: Schema.optional(Schema.Int),
    urlContains: Schema.optional(Schema.String),
    clear: Schema.optional(Schema.Boolean),
  })),
  evaluate: makeDecoder(Schema.Struct({
    tabId: PositiveTabId,
    expression: Schema.String,
    useCdp: Schema.optional(Schema.Boolean),
    userGesture: Schema.optional(Schema.Boolean),
    timeoutMs: Schema.optional(Schema.Int),
    redactSecrets: Schema.optional(Schema.Boolean),
  })),
  detach_debugger: makeDecoder(Schema.Struct({
    tabId: Schema.optional(PositiveTabId),
  })),
};

const assertRange = (
  method: RpcMethod,
  field: string,
  val: unknown,
  min: number,
  max: number,
): void => {
  if (val === undefined) return;
  if (typeof val !== "number" || !Number.isFinite(val) || val < min || val > max) {
    throw new Error(`${method}: '${field}' must be between ${min} and ${max}`);
  }
};

export const validateRpcArgs = (
  method: RpcMethod,
  raw: unknown,
): Effect.Effect<Record<string, unknown>, ValidationError> =>
  Effect.try({
    try: () => {
      if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
        throw new Error("Arguments must be a JSON object");
      }
      const decoded = ARG_DECODERS[method](raw);

      // Reject unknown keys to keep MCP schemas authoritative
      const allowedKeys = new Set(Object.keys(
        (MCP_TOOLS.find((t) => t.rpcMethod === method)?.inputSchema["properties"] as Record<string, unknown> | undefined) ?? {},
      ));
      for (const key of Object.keys(raw as Record<string, unknown>)) {
        if (!allowedKeys.has(key)) {
          throw new Error(`Unknown argument '${key}' for ${method}`);
        }
      }

      if (decoded["tabId"] !== undefined) {
        assertRange(method, "tabId", decoded["tabId"], 1, 2_147_483_647);
      }

      if (method === "open_tab" || method === "navigate") {
        const url = String(decoded["url"] ?? "").trim();
        if (!/^https?:\/\//i.test(url)) {
          throw new Error("url must start with http:// or https://");
        }
        assertRange(method, "waitForLoadMs", decoded["waitForLoadMs"], 0, 30_000);
      }

      if (method === "dom_snapshot") {
        assertRange(method, "maxElements", decoded["maxElements"], 10, 500);
        assertRange(method, "maxTextChars", decoded["maxTextChars"], 200, 20_000);
      }

      if (method === "wait_for") {
        assertRange(method, "timeoutMs", decoded["timeoutMs"], 200, 30_000);
        assertRange(method, "networkIdleMs", decoded["networkIdleMs"], 100, 15_000);
        if (
          !decoded["selector"] &&
          !decoded["text"] &&
          !decoded["urlContains"] &&
          decoded["networkIdleMs"] === undefined
        ) {
          throw new Error("wait_for requires at least one of selector, text, urlContains, or networkIdleMs");
        }
      }

      if (method === "click") {
        assertRange(method, "clickCount", decoded["clickCount"], 1, 3);
        const hasCoords = decoded["x"] !== undefined && decoded["y"] !== undefined;
        if (!decoded["ref"] && !decoded["selector"] && !hasCoords) {
          throw new Error("click requires ref, selector, or both numeric x and y");
        }
      }

      if (method === "fill") {
        if (!decoded["ref"] && !decoded["selector"]) {
          throw new Error("fill requires ref or selector");
        }
      }

      if (method === "press_key") {
        if (String(decoded["key"] ?? "").trim().length === 0) {
          throw new Error("key must be a non-empty string");
        }
      }

      if (method === "screenshot") {
        assertRange(method, "quality", decoded["quality"], 1, 100);
        assertRange(method, "maxBytes", decoded["maxBytes"], 16_384, 10 * 1024 * 1024);
      }

      if (method === "console" || method === "network") {
        assertRange(method, "limit", decoded["limit"], 1, 200);
        if (method === "network") {
          assertRange(method, "statusMin", decoded["statusMin"], 100, 599);
        }
      }

      if (method === "evaluate") {
        if (String(decoded["expression"] ?? "").trim().length === 0) {
          throw new Error("expression must be non-empty");
        }
        assertRange(method, "timeoutMs", decoded["timeoutMs"], 200, 30_000);
      }

      return decoded;
    },
    catch: (err) =>
      new ValidationError({
        method,
        reason: err instanceof Error ? err.message : String(err),
      }),
  });

export const resolveRpcTimeoutMs = (
  method: RpcMethod,
  params: Record<string, unknown>,
): number => {
  if (method === "open_tab" || method === "navigate") {
    const waitMs = typeof params["waitForLoadMs"] === "number" ? params["waitForLoadMs"] : 8_000;
    return Math.min(Math.max(waitMs + 6_000, DEFAULT_TIMEOUT_MS), 45_000);
  }
  if (method === "wait_for") {
    const waitMs = typeof params["timeoutMs"] === "number" ? params["timeoutMs"] : 10_000;
    return Math.min(Math.max(waitMs + 4_000, 5_000), 45_000);
  }
  if (method === "evaluate") {
    const evalMs = typeof params["timeoutMs"] === "number" ? params["timeoutMs"] : 10_000;
    return Math.min(Math.max(evalMs + 4_000, 5_000), 45_000);
  }
  return DEFAULT_TIMEOUT_MS;
};

export interface McpToolDefinition {
  readonly name: string;
  readonly rpcMethod: RpcMethod;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
}

export const MCP_TOOLS: ReadonlyArray<McpToolDefinition> = [
  {
    name: "brave_bg_status",
    rpcMethod: "status",
    description:
      "Check whether the Brave Background Browser bridge daemon and Manifest V3 extension are connected, paused state, heartbeat health, and attached tabs.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_list_tabs",
    rpcMethod: "list_tabs",
    description:
      "List open Brave Browser tabs (tabId, windowId, title, url, active, audible, pinned, discarded, debuggerAttached, ownedByBridge, locked, policyTier) without changing focus or active tab.",
    inputSchema: {
      type: "object",
      properties: {
        urlContains: {
          type: "string",
          description: "Optional case-insensitive substring filter on tab URL.",
        },
        titleContains: {
          type: "string",
          description: "Optional case-insensitive substring filter on tab title.",
        },
        stripQueryStrings: {
          type: "boolean",
          description: "Redact query parameter values and fragments in returned URLs (default true).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_open_tab",
    rpcMethod: "open_tab",
    description:
      "Open a new bridge-owned background tab in Brave Browser (always active: false so the user's current tab and window focus are untouched).",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          description: "Target http(s) URL to open in the background.",
        },
        waitForLoadMs: {
          type: "integer",
          minimum: 0,
          maximum: 30000,
          description: "Optional max milliseconds to wait for tab load completion (default 8000).",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_navigate",
    rpcMethod: "navigate",
    description:
      "Navigate a background Brave tab to a new URL without activating it or stealing window focus. Refuses hijacking the user's active tab unless allowActiveTab is true.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Brave tab ID from brave_bg_list_tabs." },
        url: { type: "string", description: "Destination URL." },
        waitForLoadMs: {
          type: "integer",
          minimum: 0,
          maximum: 30000,
          description: "Optional max milliseconds to wait for navigation completion (default 8000).",
        },
        allowActiveTab: {
          type: "boolean",
          description: "Explicitly allow navigating the user's currently active tab (default false).",
        },
      },
      required: ["tabId", "url"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_close_tab",
    rpcMethod: "close_tab",
    description:
      "Close a bridge-owned Brave tab by tabId, detaching any active debugger cleanly. Refuses closing user-opened or active tabs unless force is true.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Brave tab ID to close." },
        force: {
          type: "boolean",
          description: "Allow closing a tab not created by this bridge (default false).",
        },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_dom_snapshot",
    rpcMethod: "dom_snapshot",
    description:
      "Capture a compact semantic DOM snapshot of a background Brave tab with epoch-scoped ISOLATED-world WeakRef handles (e.g. s1:e4, s1:f2:e3), traversing open Shadow DOM and same-origin iframes. Automatically masks sensitive inputs and redacts secret token patterns and URL query values.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Brave tab ID." },
        maxElements: {
          type: "integer",
          minimum: 10,
          maximum: 500,
          description: "Maximum interactive elements to index (default 200).",
        },
        maxTextChars: {
          type: "integer",
          minimum: 200,
          maximum: 20000,
          description: "Maximum page text excerpt length (default 4000).",
        },
        selector: {
          type: "string",
          description: "Optional root CSS selector to scope the snapshot.",
        },
        includeShadowDom: {
          type: "boolean",
          description: "Traverse open Shadow DOM roots (default true).",
        },
        includeIframes: {
          type: "boolean",
          description: "Traverse same-origin iframes (default true).",
        },
        redactSecrets: {
          type: "boolean",
          description: "Redact known secret token patterns from textExcerpt and labels (default true).",
        },
        stripQueryStrings: {
          type: "boolean",
          description: "Redact query parameter values in hrefs and page URL (default true).",
        },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_wait_for",
    rpcMethod: "wait_for",
    description:
      "Wait inside a background Brave tab for a CSS selector (including open Shadow DOM), visible text substring, URL substring, or network idle without polling snapshots.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Brave tab ID." },
        selector: { type: "string", description: "CSS selector to wait for." },
        text: { type: "string", description: "Case-insensitive text substring to wait for." },
        urlContains: { type: "string", description: "Case-insensitive URL substring to wait for." },
        networkIdleMs: {
          type: "integer",
          minimum: 100,
          maximum: 15000,
          description: "Wait until zero in-flight network requests for this many milliseconds (requires CDP).",
        },
        timeoutMs: {
          type: "integer",
          minimum: 200,
          maximum: 30000,
          description: "Maximum wait time in milliseconds (default 10000).",
        },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_click",
    rpcMethod: "click",
    description:
      "Click an element ref (from brave_bg_dom_snapshot), CSS selector, or coordinates inside a background Brave tab without switching tabs or stealing OS focus. Checks elementFromPoint occlusion before clicking.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Brave tab ID." },
        ref: {
          type: "string",
          description: "Epoch-scoped ref from brave_bg_dom_snapshot (e.g. 's1:e12' or 's1:f2:e3').",
        },
        selector: {
          type: "string",
          description: "CSS selector alternative to ref.",
        },
        x: { type: "number", description: "Viewport X coordinate (use with y)." },
        y: { type: "number", description: "Viewport Y coordinate (use with x)." },
        button: {
          type: "string",
          enum: ["left", "right", "middle"],
          description: "Mouse button (default 'left').",
        },
        clickCount: {
          type: "integer",
          minimum: 1,
          maximum: 3,
          description: "1 for single click, 2 for double click (default 1).",
        },
        cdp: {
          type: "boolean",
          description:
            "Use trusted per-tab CDP mouse events with virtual focus emulation (default true). Set false for lightweight DOM click without attaching debugger.",
        },
        allowObscured: {
          type: "boolean",
          description: "Allow clicking even if elementFromPoint reports an overlapping element (default false).",
        },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_fill",
    rpcMethod: "fill",
    description:
      "Fill or type into an input, textarea, select, checkbox/radio, or rich contenteditable inside a background Brave tab. Attaches debugger lazily only when typing, contenteditable, or submit=true.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Brave tab ID." },
        ref: { type: "string", description: "Element ref from brave_bg_dom_snapshot." },
        selector: { type: "string", description: "CSS selector alternative to ref." },
        value: { type: "string", description: "Text value (or 'true'/'false' for checkboxes, option value or label for select)." },
        clear: {
          type: "boolean",
          description: "Clear existing text before filling (default true).",
        },
        submit: {
          type: "boolean",
          description: "Press Enter after filling (default false).",
        },
        mode: {
          type: "string",
          enum: ["auto", "setter", "type"],
          description: "'auto' uses React value-setter for standard inputs and CDP insertText for contenteditable; 'type' forces CDP Input.insertText (good for comboboxes/masked inputs).",
        },
        verify: {
          type: "boolean",
          description: "Read back the field value length after filling to detect SPA rerender resets (default true).",
        },
      },
      required: ["tabId", "value"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_press_key",
    rpcMethod: "press_key",
    description:
      "Send a trusted CDP keyboard event (with proper Digit/Key codes, modifier transitions, and macOS editing commands) to a background Brave tab without changing focus.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Brave tab ID." },
        key: {
          type: "string",
          description: "DOM key name (e.g. 'Enter', 'Escape', 'Tab', 'ArrowDown', 'a', '1').",
        },
        modifiers: {
          type: "array",
          items: { type: "string", enum: ["alt", "ctrl", "meta", "shift"] },
          description: "Optional modifier keys.",
        },
      },
      required: ["tabId", "key"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_scroll",
    rpcMethod: "scroll",
    description:
      "Scroll a background Brave tab or a specific scrollable container inside it without changing active tab or window focus.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Brave tab ID." },
        deltaY: { type: "number", description: "Vertical scroll pixels (positive = down)." },
        deltaX: { type: "number", description: "Horizontal scroll pixels (default 0)." },
        ref: { type: "string", description: "Optional element ref to scroll." },
        selector: { type: "string", description: "Optional CSS selector to scroll." },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_screenshot",
    rpcMethod: "screenshot",
    description:
      "Capture a PNG or JPEG screenshot of a background Brave tab via CDP Page.captureScreenshot without activating the tab. File writes are confined to allowed screenshot directories.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Brave tab ID." },
        filePath: {
          type: "string",
          description:
            "Optional absolute file path inside allowed screenshot directories (.png, .jpg, .jpeg) to save instead of returning inline base64.",
        },
        fullPage: {
          type: "boolean",
          description: "Capture beyond the viewport (default false).",
        },
        format: {
          type: "string",
          enum: ["png", "jpeg"],
          description: "Image format (default 'png').",
        },
        quality: {
          type: "integer",
          minimum: 1,
          maximum: 100,
          description: "JPEG quality 1-100 (used when format='jpeg', default 80).",
        },
        overwrite: {
          type: "boolean",
          description: "Allow overwriting an existing file at filePath (default false).",
        },
        maxBytes: {
          type: "integer",
          minimum: 16384,
          maximum: 10485760,
          description: "Max byte size for inline base64 screenshots (default 4194304).",
        },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_console",
    rpcMethod: "console",
    description:
      "Read recent console messages and uncaught exceptions captured from a background Brave tab's CDP session (secret patterns redacted).",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Brave tab ID." },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 200,
          description: "Max entries to return (default 50).",
        },
        level: {
          type: "string",
          enum: ["all", "error", "warn", "log", "info"],
          description: "Filter by console level (default 'all').",
        },
        clear: {
          type: "boolean",
          description: "Clear the tab's console buffer after reading (default false).",
        },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_network",
    rpcMethod: "network",
    description:
      "Read recent HTTP response metadata (method, redacted URL, status, MIME type) captured from a background Brave tab's CDP session. Never captures headers or response bodies.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Brave tab ID." },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 200,
          description: "Max entries to return (default 50).",
        },
        statusMin: {
          type: "integer",
          minimum: 100,
          maximum: 599,
          description: "Optional minimum HTTP status code filter (e.g. 400 for errors only).",
        },
        urlContains: {
          type: "string",
          description: "Optional case-insensitive URL substring filter.",
        },
        clear: {
          type: "boolean",
          description: "Clear the tab's network buffer after reading (default false).",
        },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_evaluate",
    rpcMethod: "evaluate",
    description:
      "Evaluate a JavaScript expression inside a background Brave tab via CDP Runtime.evaluate (supports top-level await via replMode, bounded timeout, userGesture=false by default, secret redaction on string output). Blocked on restricted/read-only origins.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Brave tab ID." },
        expression: {
          type: "string",
          description: "JavaScript expression or async snippet to evaluate in the page context.",
        },
        useCdp: {
          type: "boolean",
          description: "Use CDP Runtime.evaluate (default true; recommended for CSP compatibility).",
        },
        userGesture: {
          type: "boolean",
          description: "Grant transient user activation during evaluation (default false).",
        },
        timeoutMs: {
          type: "integer",
          minimum: 200,
          maximum: 30000,
          description: "Execution timeout in milliseconds (default 10000).",
        },
        redactSecrets: {
          type: "boolean",
          description: "Redact known secret patterns from returned strings (default true).",
        },
      },
      required: ["tabId", "expression"],
      additionalProperties: false,
    },
  },
  {
    name: "brave_bg_detach_debugger",
    rpcMethod: "detach_debugger",
    description:
      "Detach chrome.debugger from one tabId or from all currently attached Brave tabs so the browser debugging banner clears.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: {
          type: "integer",
          description: "Optional tabId to detach. Omit to detach all attached tabs.",
        },
      },
      additionalProperties: false,
    },
  },
];

export const TOOL_BY_NAME: ReadonlyMap<string, McpToolDefinition> = new Map(
  MCP_TOOLS.map((tool) => [tool.name, tool]),
);

export const isExtensionMethod = (value: string): value is ExtensionMethod =>
  (EXTENSION_METHODS as ReadonlyArray<string>).includes(value);
