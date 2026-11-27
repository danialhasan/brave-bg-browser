import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { Duration, Effect } from "effect";
import { DaemonTransportError, ExtensionRpcError, ValidationError } from "./errors.js";
import {
  BRIDGE_VERSION,
  DEFAULT_INLINE_SCREENSHOT_MAX_BYTES,
  DEFAULT_WAIT_FOR_EXTENSION_MS,
  MCP_TOOLS,
  TOOL_BY_NAME,
  resolveRpcTimeoutMs,
  validateRpcArgs,
  type RpcMethod,
} from "./protocol.js";
import { resolveConfinedScreenshotPath, type BridgeConfig } from "./token.js";

const PROTOCOL_VERSION = "2024-11-05";
const SERVER_INFO = {
  name: "brave-bg-browser",
  version: BRIDGE_VERSION,
};

interface JsonRpcRequest {
  readonly jsonrpc?: string;
  readonly id?: string | number | null;
  readonly method?: string;
  readonly params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly result?: unknown;
  readonly error?: {
    readonly code: number;
    readonly message: string;
  };
}

export interface McpRuntimeOptions {
  readonly config: BridgeConfig;
  readonly autoStartDaemon?: boolean;
  readonly daemonEntryPath?: string;
  readonly waitForExtensionMs?: number;
  readonly input?: NodeJS.ReadableStream;
  readonly output?: NodeJS.WritableStream;
}

const checkDaemonHealth = (
  host: string,
  port: number,
): Effect.Effect<{ readonly running: boolean; readonly version: string | null }> =>
  Effect.promise(async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 500);
    try {
      const res = await fetch(`http://${host}:${port}/health`, {
        signal: controller.signal,
      });
      if (!res.ok) return { running: false, version: null };
      const body = (await res.json()) as { ok?: boolean; version?: string };
      return {
        running: body.ok === true,
        version: typeof body.version === "string" ? body.version : null,
      };
    } catch {
      return { running: false, version: null };
    } finally {
      clearTimeout(timer);
    }
  });

const ensureDaemonRunning = (
  config: BridgeConfig,
  autoStart: boolean,
  daemonEntryPath: string,
): Effect.Effect<void, DaemonTransportError> =>
  Effect.gen(function* () {
    const health = yield* checkDaemonHealth(config.host, config.port);
    if (health.running) {
      if (health.version !== null && health.version !== BRIDGE_VERSION) {
        return yield* Effect.fail(
          new DaemonTransportError({
            stage: "versionCheck",
            reason: `Incompatible bridge daemon v${health.version} running on http://${config.host}:${config.port} (client requires v${BRIDGE_VERSION}). Restart the daemon.`,
          }),
        );
      }
      if (health.version === null) {
        return yield* Effect.fail(
          new DaemonTransportError({
            stage: "versionCheck",
            reason: `Legacy unversioned bridge daemon is running on http://${config.host}:${config.port} (client requires v${BRIDGE_VERSION}). Stop the old daemon process and retry.`,
          }),
        );
      }
      return;
    }

    if (!autoStart) {
      return yield* Effect.fail(
        new DaemonTransportError({
          stage: "healthCheck",
          reason: `Bridge daemon is not running on http://${config.host}:${config.port}`,
        }),
      );
    }

    yield* Effect.try({
      try: () => {
        const child = spawn(process.execPath, [daemonEntryPath], {
          detached: true,
          stdio: "ignore",
          env: {
            ...process.env,
            BRAVE_BG_PORT: String(config.port),
            BRAVE_BG_TOKEN_PATH: config.tokenPath,
            BRAVE_BG_EXTENSION_ID_PATH: config.extensionIdPath,
            BRAVE_BG_PID_PATH: config.pidPath,
          },
        });
        child.unref();
      },
      catch: (err) =>
        new DaemonTransportError({
          stage: "spawnDaemon",
          reason: err instanceof Error ? err.message : String(err),
        }),
    });

    for (let attempt = 0; attempt < 20; attempt += 1) {
      yield* Effect.sleep(Duration.millis(150));
      const ready = yield* checkDaemonHealth(config.host, config.port);
      if (ready.running && ready.version === BRIDGE_VERSION) return;
    }

    return yield* Effect.fail(
      new DaemonTransportError({
        stage: "waitDaemonReady",
        reason: `Bridge daemon v${BRIDGE_VERSION} failed to become healthy on http://${config.host}:${config.port} within 3s`,
      }),
    );
  });

const callDaemonRpc = (
  config: BridgeConfig,
  method: RpcMethod,
  params: Record<string, unknown>,
  timeoutMs: number,
  waitForExtensionMs: number,
  externalSignal?: AbortSignal,
): Effect.Effect<unknown, DaemonTransportError | ExtensionRpcError> =>
  Effect.tryPromise({
    try: async () => {
      const controller = new AbortController();
      const onExternalAbort = () => controller.abort();
      if (externalSignal) {
        if (externalSignal.aborted) controller.abort();
        else externalSignal.addEventListener("abort", onExternalAbort, { once: true });
      }
      const timer = setTimeout(
        () => controller.abort(),
        timeoutMs + waitForExtensionMs + 3_000,
      );
      try {
        const res = await fetch(`http://${config.host}:${config.port}/rpc`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${config.token}`,
          },
          body: JSON.stringify({ method, params, timeoutMs, waitForExtensionMs }),
          signal: controller.signal,
        });
        const body = (await res.json()) as {
          ok?: boolean;
          result?: unknown;
          error?: { code?: string; message?: string };
        };
        return { status: res.status, body };
      } finally {
        clearTimeout(timer);
        if (externalSignal) {
          externalSignal.removeEventListener("abort", onExternalAbort);
        }
      }
    },
    catch: (err) =>
      new DaemonTransportError({
        stage: "rpcFetch",
        reason: err instanceof Error ? err.message : String(err),
      }),
  }).pipe(
    Effect.flatMap(({ status, body }) => {
      if (status >= 200 && status < 300 && body.ok === true) {
        return Effect.succeed(body.result);
      }
      return Effect.fail(
        new ExtensionRpcError({
          method,
          code: body.error?.code ?? `HTTP_${status}`,
          message: body.error?.message ?? `Daemon returned HTTP ${status}`,
        }),
      );
    }),
  );

const formatToolResult = (
  config: BridgeConfig,
  toolName: string,
  args: Record<string, unknown>,
  result: unknown,
): { readonly content: ReadonlyArray<Record<string, unknown>>; readonly isError?: boolean } => {
  if (
    toolName === "brave_bg_screenshot" &&
    typeof result === "object" &&
    result !== null &&
    !Array.isArray(result)
  ) {
    const rec = result as Record<string, unknown>;
    const base64 = typeof rec["data"] === "string" ? rec["data"] : null;
    const format = rec["format"] === "jpeg" ? "jpeg" : "png";
    const mimeType = format === "jpeg" ? "image/jpeg" : "image/png";
    const filePath = typeof args["filePath"] === "string" ? args["filePath"] : null;
    const overwrite = args["overwrite"] === true;
    const maxBytes =
      typeof args["maxBytes"] === "number"
        ? args["maxBytes"]
        : DEFAULT_INLINE_SCREENSHOT_MAX_BYTES;

    if (base64 !== null && filePath !== null) {
      const check = resolveConfinedScreenshotPath(
        filePath,
        config.allowedScreenshotRoots,
        overwrite,
      );
      if (!check.ok) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  error: "ValidationError",
                  code: "INVALID_FILE_PATH",
                  message: check.reason,
                },
                null,
                2,
              ),
            },
          ],
        };
      }
      fs.mkdirSync(path.dirname(check.resolvedPath), { recursive: true, mode: 0o700 });
      const buf = Buffer.from(base64, "base64");
      try {
        fs.writeFileSync(check.resolvedPath, buf, {
          mode: 0o600,
          flag: overwrite ? "w" : "wx",
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  error: "FileWriteError",
                  code: "FILE_WRITE_FAILED",
                  message: msg,
                },
                null,
                2,
              ),
            },
          ],
        };
      }
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                savedPath: check.resolvedPath,
                bytes: buf.length,
                format,
                tabId: rec["tabId"],
                url: rec["url"],
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    if (base64 !== null) {
      const byteLength = Buffer.byteLength(base64, "base64");
      if (byteLength > maxBytes) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  error: "ScreenshotTooLarge",
                  code: "SCREENSHOT_TOO_LARGE",
                  message: `Inline screenshot (${byteLength} bytes) exceeds maxBytes (${maxBytes}). Pass filePath inside ${config.screenshotDir} or use format: "jpeg".`,
                },
                null,
                2,
              ),
            },
          ],
        };
      }
      return {
        content: [
          {
            type: "image",
            data: base64,
            mimeType,
          },
          {
            type: "text",
            text: JSON.stringify(
              {
                tabId: rec["tabId"],
                url: rec["url"],
                format,
                bytes: byteLength,
              },
              null,
              2,
            ),
          },
        ],
      };
    }
  }

  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(result, null, 2),
      },
    ],
  };
};

export const handleMcpMessage = (
  message: JsonRpcRequest,
  options: {
    readonly config: BridgeConfig;
    readonly autoStartDaemon: boolean;
    readonly daemonEntryPath: string;
    readonly waitForExtensionMs?: number;
    readonly signal?: AbortSignal;
  },
): Effect.Effect<JsonRpcResponse | null> =>
  Effect.gen(function* () {
    const id = message.id ?? null;
    const method = message.method;

    // Notifications (no id) require no response.
    if (message.id === undefined && typeof method === "string") {
      return null;
    }

    if (method === "initialize") {
      return {
        jsonrpc: "2.0" as const,
        id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: {
            tools: {},
          },
          serverInfo: SERVER_INFO,
        },
      };
    }

    if (method === "ping") {
      return { jsonrpc: "2.0" as const, id, result: {} };
    }

    if (method === "tools/list") {
      return {
        jsonrpc: "2.0" as const,
        id,
        result: {
          tools: MCP_TOOLS.map((t) => ({
            name: t.name,
            description: t.description,
            inputSchema: t.inputSchema,
          })),
        },
      };
    }

    if (method === "tools/call") {
      const params = message.params ?? {};
      const toolName = typeof params["name"] === "string" ? params["name"] : "";
      const tool = TOOL_BY_NAME.get(toolName);
      if (!tool) {
        return {
          jsonrpc: "2.0" as const,
          id,
          error: { code: -32602, message: `Unknown tool: ${toolName}` },
        };
      }

      const rawArgs = params["arguments"] ?? {};
      const waitForExtensionMs =
        options.waitForExtensionMs ??
        (options.autoStartDaemon ? DEFAULT_WAIT_FOR_EXTENSION_MS : 0);

      // Pre-validate screenshot filePath BEFORE invoking CDP screenshot
      const preValidateScreenshot = (
        validated: Record<string, unknown>,
      ): Effect.Effect<Record<string, unknown>, ValidationError> => {
        if (tool.name !== "brave_bg_screenshot" || typeof validated["filePath"] !== "string") {
          return Effect.succeed(validated);
        }
        const check = resolveConfinedScreenshotPath(
          validated["filePath"],
          options.config.allowedScreenshotRoots,
          validated["overwrite"] === true,
        );
        if (!check.ok) {
          return Effect.fail(new ValidationError({ method: tool.rpcMethod, reason: check.reason }));
        }
        return Effect.succeed(validated);
      };

      const rpcEffect = validateRpcArgs(tool.rpcMethod, rawArgs).pipe(
        Effect.flatMap(preValidateScreenshot),
        Effect.flatMap((validatedArgs) =>
          ensureDaemonRunning(
            options.config,
            options.autoStartDaemon,
            options.daemonEntryPath,
          ).pipe(
            Effect.andThen(
              callDaemonRpc(
                options.config,
                tool.rpcMethod,
                validatedArgs,
                resolveRpcTimeoutMs(tool.rpcMethod, validatedArgs),
                tool.rpcMethod === "status" ? 0 : waitForExtensionMs,
                options.signal,
              ),
            ),
            Effect.map((result) => formatToolResult(options.config, tool.name, validatedArgs, result)),
          ),
        ),
        Effect.match({
          onSuccess: (formatted) => formatted,
          onFailure: (err) => ({
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    error: err._tag,
                    code:
                      err._tag === "ExtensionRpcError"
                        ? err.code
                        : err._tag === "ValidationError"
                          ? "VALIDATION_ERROR"
                          : err._tag,
                    message: err._tag === "ExtensionRpcError" ? err.message : err.reason,
                  },
                  null,
                  2,
                ),
              },
            ],
          }),
        }),
      );

      const toolResult = yield* rpcEffect;
      return {
        jsonrpc: "2.0" as const,
        id,
        result: toolResult,
      };
    }

    return {
      jsonrpc: "2.0" as const,
      id,
      error: { code: -32601, message: `Method not found: ${String(method)}` },
    };
  });

export const runMcpStdioServer = (options: McpRuntimeOptions): Effect.Effect<void> =>
  Effect.callback<void>((resume) => {
    const input = options.input ?? process.stdin;
    const output = options.output ?? process.stdout;
    const currentDir = path.dirname(fileURLToPath(import.meta.url));
    const daemonEntryPath =
      options.daemonEntryPath ?? path.join(currentDir, "daemon-cli.js");
    const autoStartDaemon = options.autoStartDaemon ?? true;

    const rl = readline.createInterface({
      input,
      crlfDelay: Infinity,
    });

    const inFlight = new Set<Promise<void>>();
    const controllers = new Map<string, AbortController>();
    let closed = false;

    const maybeFinish = () => {
      if (closed && inFlight.size === 0) {
        resume(Effect.void);
      }
    };

    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (trimmed.length === 0) return;
      let parsed: JsonRpcRequest;
      try {
        parsed = JSON.parse(trimmed) as JsonRpcRequest;
      } catch {
        output.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          })}\n`,
        );
        return;
      }

      // Handle MCP cancellation notification
      if (parsed.method === "notifications/cancelled" && parsed.id === undefined) {
        const reqId = parsed.params?.["requestId"];
        if (reqId !== undefined && reqId !== null) {
          controllers.get(String(reqId))?.abort();
        }
        return;
      }

      const idKey = parsed.id !== undefined && parsed.id !== null ? String(parsed.id) : null;
      const controller = new AbortController();
      if (idKey !== null) {
        controllers.set(idKey, controller);
      }

      const task = Effect.runPromise(
        handleMcpMessage(parsed, {
          config: options.config,
          autoStartDaemon,
          daemonEntryPath,
          ...(options.waitForExtensionMs !== undefined
            ? { waitForExtensionMs: options.waitForExtensionMs }
            : {}),
          signal: controller.signal,
        }),
      )
        .then((response) => {
          if (response !== null && !controller.signal.aborted) {
            output.write(`${JSON.stringify(response)}\n`);
          }
        })
        .catch((err) => {
          if (parsed.id !== undefined && !controller.signal.aborted) {
            output.write(
              `${JSON.stringify({
                jsonrpc: "2.0",
                id: parsed.id ?? null,
                error: {
                  code: -32603,
                  message: err instanceof Error ? err.message : String(err),
                },
              })}\n`,
            );
          }
        })
        .finally(() => {
          if (idKey !== null) {
            controllers.delete(idKey);
          }
          inFlight.delete(task);
          maybeFinish();
        });

      inFlight.add(task);
    });

    rl.on("close", () => {
      closed = true;
      maybeFinish();
    });
  });
