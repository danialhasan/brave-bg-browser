# Brave Background Browser (`brave-bg-browser`)

True **zero-focus-steal** background-tab automation for your live signed-in **Brave Browser** (and any Chromium browser), built with a Manifest V3 extension and an **EffectTS** localhost WebSocket bridge + MCP stdio server.

Let AI coding agents (Antigravity, Claude Code, Codex, Cursor, or any MCP client) inspect, navigate, click, fill, wait, debug console/network logs, and screenshot background tabs in your real signed-in browser **without ever switching your active tab or bringing the browser window to the foreground**.

## Architecture

```mermaid
flowchart LR
  Agent[MCP Client / AI Agent] -->|JSON-RPC stdio| MCP[EffectTS MCP Server]
  MCP -->|HTTP /rpc + Bearer + Effect Schema| Daemon[Shared Localhost Daemon<br/>127.0.0.1:43117]
  Daemon <-->|Sec-WebSocket-Protocol + Extension ID Pin| Ext[Brave MV3 Extension]
  Ext -->|ISOLATED-world WeakRef Scripting| DOM[Background Tab DOM / Shadow DOM / Iframes]
  Ext -->|Per-tab CDP 1.3 + Focus Emulation| CDP[Background Tab CDP Input & Telemetry]
```

Multiple concurrent AI conversations share a single localhost daemon (`127.0.0.1:43117`), so agents never collide on ports and can operate safely alongside your active tab.

## Highlights (`v0.3.0`)

### Zero-Focus-Steal + Human Control
- **Never activates tabs or raises Brave:** Every `open_tab` uses `active: false`; `navigate` never passes `active: true` and protects your currently active tab by default (`ACTIVE_TAB_PROTECTED`); `close_tab` only closes bridge-opened tabs unless `force: true` (`TAB_NOT_OWNED`).
- **Live toolbar badge & popup control center:** Ambient icon badge shows attached tab count, 3-second activity pulse, `II` when paused, and `off` when disconnected.
- **Instant Pause kill-switch (`Alt+Shift+P`):** Persists across extension reloads and browser restarts (`chrome.storage.local`), immediately aborts queued/in-flight actions, detaches all debuggers, and rejects incoming RPCs with `AGENT_PAUSED`.
- **Brave debugging infobar hygiene:** Clicking **Cancel** on Brave's yellow debugging bar automatically pauses the agent instead of letting it re-attach; idle tabs auto-detach after 90 seconds; standard `fill` calls skip attaching the debugger altogether unless typing, `contenteditable`, or `submit: true`.
- **1-click Active Tab Lock + live activity feed:** Lock any tab directly from the popup and inspect the last 40 RPCs (method, origin, duration, status; never stores typed values or code).

### Security & Trust Boundaries
- **3-tier live-URL origin policy (enforced in the extension before every action):**
  - **Blocked:** password-manager vaults, banking domains, `accounts.google.com` / identity providers, `brave://`, `chrome://`.
  - **Read-only by default:** Stripe Live Mode (Test/Sandbox Mode stays open), Cloudflare Dashboard, Supabase Dashboard, Stripe Checkout/Billing. Allows snapshots and inspection; denies mutating actions and `evaluate`.
  - **Open:** everything else.
- **Defense-in-depth secret & URL redaction:** Masks sensitive inputs (`password`, `cc-number`, `cc-csc`, `apikey`, `token`, `otp`), strips query parameter values (`?code=[REDACTED]`) before filtering `list_tabs`, and redacts known token formats (`sk_live_`, `sk_test_`, `whsec_`, `ghp_`, `xoxb-`, `AKIA`, JWTs, `Bearer`, PEM keys) in `textExcerpt`, labels, console logs, and `evaluate` output.
- **Unforgeable ISOLATED-world `WeakRef` refs:** Element handles (`s1:e4`, `s1:f2:e3`) live in an ISOLATED-world `Map<string, WeakRef<Element>>` (never written into page-visible DOM attributes), bound to snapshot epoch and accessible name to catch stale refs and virtualized-list node reuse (`STALE_REF`).
- **Hardened localhost transport:** Mode `0600` 32-byte bearer token with atomic exclusive cold-start initialization, `Host` header validation against DNS rebinding, `Sec-WebSocket-Protocol` authentication (token kept out of URLs), exact 32-character `chrome-extension://<id>` origin pinning, Effect `Schema` runtime validation on every RPC, and confined exclusive screenshot file writes.

### Agent DX & Reliability
- **16 MCP tools:** `brave_bg_status`, `brave_bg_list_tabs`, `brave_bg_open_tab`, `brave_bg_navigate`, `brave_bg_close_tab`, `brave_bg_dom_snapshot`, `brave_bg_wait_for`, `brave_bg_click`, `brave_bg_fill`, `brave_bg_press_key`, `brave_bg_scroll`, `brave_bg_screenshot`, `brave_bg_console`, `brave_bg_network`, `brave_bg_evaluate`, `brave_bg_detach_debugger`.
- **Modern SPA support:** Traverses open Shadow DOM and same-origin iframes; `Page.setWebLifecycleState({ state: "active" })` unthrottles background tabs; `click` attaches the debugger before measuring coordinates and verifies `elementFromPoint` before and after `mouseMoved` (`OBSCURED`); `fill` handles React setters, `<select>` by value or label, checkboxes/radios, rich `contenteditable` editors, and post-fill readback verification.
- **Real `wait_for` + `console` + `network`:** Wait for selectors (including Shadow DOM), text, URLs, or network idle without polling loops; read sanitized console errors and HTTP response metadata (zero headers or response bodies).
- **Session isolation & cancellation:** Per-tab FIFO serialization (released during `wait_for`), timeout-propagated `cancel` frames, HTTP disconnect cancellation, cold-start `waitForExtensionMs` grace window, and socket-bound responses so reconnects never leak stale payloads.

## Quickstart

### 1. Build the EffectTS server

```bash
cd server
pnpm install --frozen-lockfile
pnpm build
```

### 2. Load the extension in Brave (15 seconds)

1. Open `brave://extensions` in Brave Browser.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select this repository's `extension/` directory.

On first MCP tool call (or by running `pnpm --dir server daemon`), the daemon creates a `0600` `.auth-token` and writes `extension/local-config.json` automatically. Click the **AGY Brave BG** toolbar icon to confirm **Connected**.

### 3. Connect your MCP client

#### Antigravity plugin (one command)
```bash
./scripts/install-antigravity.sh
```

#### Claude Code / Codex / generic MCP client
Point your MCP server configuration at `server/dist/mcp-cli.js` (see `mcp_config.example.json`):

```json
{
  "mcpServers": {
    "brave-bg-browser": {
      "command": "node",
      "args": ["/ABSOLUTE/PATH/TO/brave-bg-browser/server/dist/mcp-cli.js"]
    }
  }
}
```

## Development & Tests

```bash
cd server
pnpm typecheck
pnpm build
pnpm test
```

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `BRAVE_BG_PORT` | `43117` | Loopback port for the shared WebSocket/HTTP daemon |
| `BRAVE_BG_DATA_DIR` | plugin root | Directory for `.auth-token`, `.extension-id`, `.daemon.pid`, and `screenshots/` |
| `BRAVE_BG_EXTENSION_ID` | auto-pinned | Optional explicit 32-char extension ID to pin |
| `BRAVE_BG_SCREENSHOT_DIR` | `$BRAVE_BG_DATA_DIR/screenshots` | Default confined directory for `brave_bg_screenshot` `filePath` writes |

## License

MIT — see [LICENSE](LICENSE).
