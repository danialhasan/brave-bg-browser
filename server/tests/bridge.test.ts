import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { Effect } from "effect";
import { afterEach, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { startBridgeDaemon, type RunningDaemon } from "../src/daemon.js";
import { handleMcpMessage, runMcpStdioServer } from "../src/mcp.js";
import {
  BRIDGE_VERSION,
  WS_AUTH_PROTOCOL_PREFIX,
  WS_PROTOCOL_VERSION,
} from "../src/protocol.js";
import {
  ensureBridgeConfig,
  resolveConfinedScreenshotPath,
  verifyBearerToken,
  type BridgeConfig,
} from "../src/token.js";

const VALID_EXT_ID_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const VALID_EXT_ID_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    if (fn) await fn();
  }
});

const makeTempDir = (): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "brave-bg-test-"));
  cleanups.push(async () => {
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return dir;
};

const connectMockExtension = (
  port: number,
  token: string,
  handler: (
    method: string,
    params: Record<string, unknown>,
    ctx: { id: string; ws: WebSocket },
  ) => unknown | Promise<unknown>,
  opts?: {
    origin?: string;
    onCancel?: (id: string) => void;
    useSubprotocolAuth?: boolean;
  },
): Promise<WebSocket> =>
  new Promise((resolve, reject) => {
    const origin = opts?.origin ?? `chrome-extension://${VALID_EXT_ID_A}`;
    const useSub = opts?.useSubprotocolAuth !== false;
    const wsUrl = useSub
      ? `ws://127.0.0.1:${port}/extension`
      : `ws://127.0.0.1:${port}/extension?token=${token}`;
    const protocols = useSub
      ? [WS_PROTOCOL_VERSION, `${WS_AUTH_PROTOCOL_PREFIX}${token}`]
      : undefined;

    const ws = protocols
      ? new WebSocket(wsUrl, protocols, { headers: origin ? { Origin: origin } : {} })
      : new WebSocket(wsUrl, { headers: origin ? { Origin: origin } : {} });

    ws.once("error", reject);
    ws.once("open", () => {
      ws.send(
        JSON.stringify({
          type: "hello",
          extensionVersion: `${BRIDGE_VERSION}-test`,
          extensionId: VALID_EXT_ID_A,
          paused: false,
          attachedTabIds: [42],
          attachedTabs: [
            {
              tabId: 42,
              title: "Stripe Test",
              origin: "https://dashboard.stripe.com",
              ownedByBridge: true,
              locked: false,
            },
          ],
        }),
      );
      ws.on("message", (raw) => {
        const msg = JSON.parse(raw.toString("utf8")) as {
          type: string;
          id?: string;
          method?: string;
          params?: Record<string, unknown>;
        };
        if (msg.type === "cancel" && msg.id) {
          opts?.onCancel?.(msg.id);
          return;
        }
        if (msg.type === "request" && msg.id && msg.method) {
          const reqId = msg.id;
          const reqMethod = msg.method;
          void Promise.resolve()
            .then(() => handler(reqMethod, msg.params ?? {}, { id: reqId, ws }))
            .then(
              (result) => {
                if (ws.readyState === WebSocket.OPEN) {
                  ws.send(JSON.stringify({ type: "response", id: reqId, ok: true, result }));
                }
              },
              (err) => {
                if (ws.readyState === WebSocket.OPEN) {
                  ws.send(
                    JSON.stringify({
                      type: "response",
                      id: reqId,
                      ok: false,
                      error: {
                        code: "MOCK_ERROR",
                        message: err instanceof Error ? err.message : String(err),
                      },
                    }),
                  );
                }
              },
            );
        }
      });
      resolve(ws);
    });
  });

const startTestDaemon = async (): Promise<{
  daemon: RunningDaemon;
  config: BridgeConfig;
  dir: string;
}> => {
  const dir = makeTempDir();
  const tokenPath = path.join(dir, ".auth-token");
  const extCfgPath = path.join(dir, "local-config.json");
  const extIdPath = path.join(dir, ".extension-id");
  const pidPath = path.join(dir, ".daemon.pid");
  const shotDir = path.join(dir, "screenshots");

  const initial = await Effect.runPromise(
    ensureBridgeConfig({
      host: "127.0.0.1",
      port: 0,
      tokenPath,
      extensionConfigPath: extCfgPath,
      extensionIdPath: extIdPath,
      pidPath,
      screenshotDir: shotDir,
      allowedScreenshotRoots: [shotDir],
    }),
  );
  const daemon = await Effect.runPromise(
    startBridgeDaemon({
      host: initial.host,
      port: 0,
      token: initial.token,
      extensionIdPath: extIdPath,
    }),
  );
  cleanups.push(() => Effect.runPromise(daemon.close));
  const config: BridgeConfig = { ...initial, port: daemon.port };
  return { daemon, config, dir };
};

describe("brave-bg-browser v0.3 EffectTS bridge + MCP server", () => {
  it("initializes mode 0600 bearer token safely across concurrent cold starts", async () => {
    const dir = makeTempDir();
    const tokenPath = path.join(dir, ".auth-token");
    const extCfgPath = path.join(dir, "local-config.json");
    const extIdPath = path.join(dir, ".extension-id");

    const results = await Promise.all(
      Array.from({ length: 6 }, () =>
        Effect.runPromise(
          ensureBridgeConfig({
            port: 43199,
            tokenPath,
            extensionConfigPath: extCfgPath,
            extensionIdPath: extIdPath,
            pidPath: path.join(dir, ".pid"),
          }),
        ),
      ),
    );

    const uniqueTokens = new Set(results.map((r) => r.token));
    expect(uniqueTokens.size).toBe(1);
    const token = results[0]!.token;
    expect(token.length).toBe(64);
    expect(fs.statSync(tokenPath).mode & 0o777).toBe(0o600);
    expect(fs.statSync(extCfgPath).mode & 0o777).toBe(0o600);
    expect(verifyBearerToken(token, token)).toBe(true);
    expect(verifyBearerToken(token, "0".repeat(64))).toBe(false);
    expect(verifyBearerToken(token, token.slice(0, 10))).toBe(false);
    expect(verifyBearerToken(token, null)).toBe(false);
  });

  it("enforces Host header validation, minimal public /health, subprotocol auth, and extension-ID pinning", async () => {
    const { config } = await startTestDaemon();

    // Unauthenticated /health hides pid and attachedTabIds
    const pubHealth = await fetch(`http://127.0.0.1:${config.port}/health`);
    expect(pubHealth.status).toBe(200);
    const pubJson = (await pubHealth.json()) as Record<string, unknown>;
    expect(pubJson).toEqual({
      ok: true,
      version: BRIDGE_VERSION,
      extensionConnected: false,
      paused: false,
    });
    expect(pubJson["pid"]).toBeUndefined();
    expect(pubJson["attachedTabIds"]).toBeUndefined();

    // Authenticated /health returns full DaemonStatus
    const authHealth = await fetch(`http://127.0.0.1:${config.port}/health`, {
      headers: { Authorization: `Bearer ${config.token}` },
    });
    expect(authHealth.status).toBe(200);
    const authJson = (await authHealth.json()) as Record<string, unknown>;
    expect(typeof authJson["pid"]).toBe("number");
    expect(Array.isArray(authJson["attachedTabIds"])).toBe(true);

    // DNS rebinding Host header rejected with 403
    const rebindStatus = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: config.port,
          path: "/health",
          method: "GET",
          headers: { Host: "evil.attacker.example" },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on("error", reject);
      req.end();
    });
    expect(rebindStatus).toBe(403);

    // Unauthenticated /rpc rejected
    const unauthRes = await fetch(`http://127.0.0.1:${config.port}/rpc`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ method: "status" }),
    });
    expect(unauthRes.status).toBe(401);

    // Non-extension WebSocket origin rejected
    await expect(
      new Promise<void>((resolve, reject) => {
        const ws = new WebSocket(
          `ws://127.0.0.1:${config.port}/extension`,
          [WS_PROTOCOL_VERSION, `${WS_AUTH_PROTOCOL_PREFIX}${config.token}`],
          { headers: { Origin: "https://evil.example" } },
        );
        ws.once("open", () => {
          ws.close();
          resolve();
        });
        ws.once("error", reject);
      }),
    ).rejects.toThrow();

    // First valid extension pins its 32-char extension ID
    const wsA = await connectMockExtension(config.port, config.token, () => ({ ok: true }), {
      origin: `chrome-extension://${VALID_EXT_ID_A}`,
    });
    cleanups.push(async () => wsA.close());

    // A second different chrome-extension://<other-id> is rejected even with token!
    await expect(
      new Promise<void>((resolve, reject) => {
        const wsB = new WebSocket(
          `ws://127.0.0.1:${config.port}/extension`,
          [WS_PROTOCOL_VERSION, `${WS_AUTH_PROTOCOL_PREFIX}${config.token}`],
          { headers: { Origin: `chrome-extension://${VALID_EXT_ID_B}` } },
        );
        wsB.once("open", () => {
          wsB.close();
          resolve();
        });
        wsB.once("error", reject);
      }),
    ).rejects.toThrow();
  });

  it("validates tool args with Effect Schema and confines screenshot filePath writes", async () => {
    const { config, dir } = await startTestDaemon();
    const ws = await connectMockExtension(config.port, config.token, (method, params) => {
      if (method === "screenshot") {
        const tinyPng = Buffer.from(
          "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
          "base64",
        );
        return {
          tabId: params["tabId"],
          format: "png",
          url: "https://example.com",
          data: tinyPng.toString("base64"),
        };
      }
      return { ok: true };
    });
    cleanups.push(async () => ws.close());
    await new Promise((r) => setTimeout(r, 30));

    // Malformed fill.value (number instead of string) is rejected by Effect Schema
    const badFill = await Effect.runPromise(
      handleMcpMessage(
        {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "brave_bg_fill", arguments: { tabId: 3, ref: "s1:e1", value: 12345 } },
        },
        { config, autoStartDaemon: false, daemonEntryPath: "" },
      ),
    );
    const badFillRes = badFill?.result as { isError?: boolean; content: Array<{ text: string }> };
    expect(badFillRes.isError).toBe(true);
    expect(JSON.parse(badFillRes.content[0]!.text).code).toBe("VALIDATION_ERROR");

    // wait_for with no predicates rejected
    const badWait = await Effect.runPromise(
      handleMcpMessage(
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "brave_bg_wait_for", arguments: { tabId: 3 } },
        },
        { config, autoStartDaemon: false, daemonEntryPath: "" },
      ),
    );
    expect((badWait?.result as { isError?: boolean }).isError).toBe(true);

    // Screenshot path outside allowed roots (e.g. ~/.zshrc or /tmp/escape.png) rejected
    const escapeShot = await Effect.runPromise(
      handleMcpMessage(
        {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "brave_bg_screenshot",
            arguments: { tabId: 3, filePath: path.join(os.homedir(), "escape.png") },
          },
        },
        { config, autoStartDaemon: false, daemonEntryPath: "" },
      ),
    );
    expect((escapeShot?.result as { isError?: boolean }).isError).toBe(true);

    // Screenshot inside allowed dir succeeds once, then refuses overwrite unless overwrite: true
    const allowedPath = path.join(dir, "screenshots", "capture.png");
    const okShot = await Effect.runPromise(
      handleMcpMessage(
        {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "brave_bg_screenshot",
            arguments: { tabId: 3, filePath: allowedPath },
          },
        },
        { config, autoStartDaemon: false, daemonEntryPath: "" },
      ),
    );
    expect((okShot?.result as { isError?: boolean }).isError).toBeUndefined();
    expect(fs.existsSync(allowedPath)).toBe(true);

    const dupShot = await Effect.runPromise(
      handleMcpMessage(
        {
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: {
            name: "brave_bg_screenshot",
            arguments: { tabId: 3, filePath: allowedPath },
          },
        },
        { config, autoStartDaemon: false, daemonEntryPath: "" },
      ),
    );
    expect((dupShot?.result as { isError?: boolean }).isError).toBe(true);

    // Direct helper check on relative path
    expect(resolveConfinedScreenshotPath("relative.png", [dir]).ok).toBe(false);
  });

  it("supports cold-start waitForExtensionMs, cancel frames on timeout, and isolates session replies on reconnect (Astra P0)", async () => {
    const { config } = await startTestDaemon();

    // 1. Cold-start grace window: invoke starts BEFORE extension connects
    const delayedRpc = fetch(`http://127.0.0.1:${config.port}/rpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${config.token}`,
      },
      body: JSON.stringify({
        method: "list_tabs",
        params: {},
        timeoutMs: 3_000,
        waitForExtensionMs: 2_000,
      }),
    });

    await new Promise((r) => setTimeout(r, 120));
    const canceledIds: Array<string> = [];
    let releaseSlow!: () => void;
    const slowGate = new Promise<void>((resolve) => {
      releaseSlow = resolve;
    });

    const ws1 = await connectMockExtension(
      config.port,
      config.token,
      async (method, params) => {
        if (method === "wait_for") {
          await slowGate;
          return { matched: true, timedOut: false };
        }
        return { count: 1, tabs: [{ tabId: 7, title: "OK", url: "https://example.com" }], params };
      },
      { onCancel: (id) => canceledIds.push(id) },
    );
    cleanups.push(async () => ws1.close());

    const graceRes = await delayedRpc;
    expect(graceRes.status).toBe(200);
    const graceJson = (await graceRes.json()) as { ok: boolean; result: { count: number } };
    expect(graceJson.ok).toBe(true);
    expect(graceJson.result.count).toBe(1);

    // 2. Timeout sends explicit cancel frame to extension
    const timeoutRes = await fetch(`http://127.0.0.1:${config.port}/rpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${config.token}`,
      },
      body: JSON.stringify({
        method: "wait_for",
        params: { tabId: 7, text: "never" },
        timeoutMs: 500,
      }),
    });
    expect(timeoutRes.status).toBe(504);
    await new Promise((r) => setTimeout(r, 40));
    expect(canceledIds.length).toBeGreaterThanOrEqual(1);

    // 3. Astra P0 check: reconnect during in-flight reads never leaks old responses to replacement socket
    const inflightOld = Array.from({ length: 8 }, () =>
      fetch(`http://127.0.0.1:${config.port}/rpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${config.token}`,
        },
        body: JSON.stringify({
          method: "wait_for",
          params: { tabId: 7, text: "slow" },
          timeoutMs: 5_000,
        }),
      }),
    );

    await new Promise((r) => setTimeout(r, 40));
    const ws2 = await connectMockExtension(config.port, config.token, () => ({
      matched: true,
      session: "ws2",
    }));
    cleanups.push(async () => ws2.close());

    releaseSlow();
    const oldResponses = await Promise.all(inflightOld);
    for (const r of oldResponses) {
      expect(r.status).toBe(503);
    }

    // New call on ws2 succeeds cleanly with ws2 payload only
    const freshRes = await fetch(`http://127.0.0.1:${config.port}/rpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${config.token}`,
      },
      body: JSON.stringify({ method: "list_tabs", params: {}, timeoutMs: 2_000 }),
    });
    expect(freshRes.status).toBe(200);
    const freshJson = (await freshRes.json()) as { result: { session: string } };
    expect(freshJson.result.session).toBe("ws2");
  });

  it("handles MCP stdio tools/list (all 16 tools) and rejects legacy unversioned daemon", async () => {
    const { config } = await startTestDaemon();
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: Array<string> = [];
    output.on("data", (c: Buffer) => chunks.push(c.toString("utf8")));

    const p = Effect.runPromise(
      runMcpStdioServer({ config, autoStartDaemon: false, input, output }),
    );
    input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })}\n`);
    input.end();
    await p;

    const resp = JSON.parse(chunks.join("").trim()) as {
      result: { tools: Array<{ name: string }> };
    };
    const names = resp.result.tools.map((t) => t.name);
    expect(names).toHaveLength(16);
    expect(names).toContain("brave_bg_wait_for");
    expect(names).toContain("brave_bg_console");
    expect(names).toContain("brave_bg_network");

    // Verify incompatible legacy daemon version check fails cleanly
    const legacyServer = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true })); // no version field like v0.1.0
    });
    await new Promise<void>((resolve) => legacyServer.listen(0, "127.0.0.1", resolve));
    cleanups.push(() => new Promise((resolve) => legacyServer.close(() => resolve())));
    const legacyPort = (legacyServer.address() as { port: number }).port;

    const legacyResp = await Effect.runPromise(
      handleMcpMessage(
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "brave_bg_status", arguments: {} },
        },
        {
          config: { ...config, port: legacyPort },
          autoStartDaemon: false,
          daemonEntryPath: "",
        },
      ),
    );
    const legacyResult = legacyResp?.result as { isError?: boolean; content: Array<{ text: string }> };
    expect(legacyResult.isError).toBe(true);
    expect(legacyResult.content[0]!.text).toContain("Legacy unversioned bridge daemon");
  });
});
