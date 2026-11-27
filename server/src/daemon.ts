import http from "node:http";
import { Effect } from "effect";
import { WebSocketServer, type WebSocket } from "ws";
import { makeExtensionBroker, type ExtensionBroker } from "./broker.js";
import { DaemonTransportError } from "./errors.js";
import {
  BRIDGE_VERSION,
  DEFAULT_TIMEOUT_MS,
  WS_AUTH_PROTOCOL_PREFIX,
  WS_PROTOCOL_VERSION,
  isExtensionMethod,
  validateRpcArgs,
  type DaemonStatus,
  type DaemonToExtensionFrame,
  type PublicHealthStatus,
} from "./protocol.js";
import {
  isLoopbackHost,
  readPinnedExtensionId,
  verifyBearerToken,
  writePinnedExtensionId,
} from "./token.js";

export interface DaemonOptions {
  readonly host: string;
  readonly port: number;
  readonly token: string;
  readonly extensionIdPath?: string;
  readonly allowedExtensionId?: string | null;
  readonly allowedOrigins?: ReadonlyArray<string>;
  readonly allowMissingOrigin?: boolean;
}

export interface RunningDaemon {
  readonly host: string;
  readonly port: number;
  readonly broker: ExtensionBroker;
  readonly close: Effect.Effect<void>;
}

const MAX_BODY_BYTES = 8 * 1024 * 1024;

const readJsonBody = (req: http.IncomingMessage): Promise<unknown> =>
  new Promise((resolve, reject) => {
    const chunks: Array<Buffer> = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error("Request body too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw.length === 0 ? {} : JSON.parse(raw));
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });

const sendJson = (res: http.ServerResponse, statusCode: number, body: unknown): void => {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    "Cache-Control": "no-store",
  });
  res.end(payload);
};

const extractBearer = (req: http.IncomingMessage): string | null => {
  const header = req.headers.authorization;
  if (typeof header === "string" && header.startsWith("Bearer ")) {
    return header.slice("Bearer ".length).trim();
  }
  return null;
};

const parseSubprotocols = (req: http.IncomingMessage): ReadonlyArray<string> => {
  const raw = req.headers["sec-websocket-protocol"];
  if (typeof raw !== "string") return [];
  return raw
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
};

const extractSubprotocolToken = (protocols: ReadonlyArray<string>): string | null => {
  for (const proto of protocols) {
    if (proto.startsWith(WS_AUTH_PROTOCOL_PREFIX)) {
      return proto.slice(WS_AUTH_PROTOCOL_PREFIX.length);
    }
  }
  return null;
};

export const isAllowedHostHeader = (hostHeader: string | undefined, port: number): boolean => {
  if (!hostHeader) return false;
  const normalized = hostHeader.trim().toLowerCase();
  return (
    normalized === `127.0.0.1:${port}` ||
    normalized === `localhost:${port}` ||
    normalized === `[::1]:${port}` ||
    normalized === "127.0.0.1" ||
    normalized === "localhost" ||
    normalized === "[::1]"
  );
};

const parseExtensionOriginId = (origin: string | undefined): string | null => {
  if (!origin) return null;
  const match = /^chrome-extension:\/\/([a-p]{32})$/.exec(origin.trim());
  return match ? match[1]! : null;
};

const isAllowedExtensionOrigin = (
  origin: string | undefined,
  pinnedExtensionId: string | null,
  allowedOrigins?: ReadonlyArray<string>,
  allowMissingOrigin = false,
): { readonly ok: boolean; readonly extensionId: string | null } => {
  if (!origin) {
    return { ok: allowMissingOrigin, extensionId: null };
  }
  if (allowedOrigins && allowedOrigins.includes(origin)) {
    return { ok: true, extensionId: parseExtensionOriginId(origin) };
  }
  if (origin.startsWith("chrome-extension://")) {
    const extId = parseExtensionOriginId(origin);
    if (pinnedExtensionId !== null) {
      return { ok: extId === pinnedExtensionId, extensionId: extId };
    }
    return { ok: true, extensionId: extId };
  }
  return { ok: false, extensionId: null };
};

export const startBridgeDaemon = (
  options: DaemonOptions,
): Effect.Effect<RunningDaemon, DaemonTransportError> =>
  Effect.gen(function* () {
    if (!isLoopbackHost(options.host)) {
      return yield* Effect.fail(
        new DaemonTransportError({
          stage: "validateHost",
          reason: `Refusing to bind non-loopback host: ${options.host}`,
        }),
      );
    }

    const broker = yield* makeExtensionBroker;
    const startedAt = Date.now();
    let pinnedExtensionId: string | null =
      options.allowedExtensionId !== undefined
        ? options.allowedExtensionId
        : options.extensionIdPath
          ? readPinnedExtensionId(options.extensionIdPath)
          : null;

    let actualPort = options.port;

    const makeStatus = (): Effect.Effect<DaemonStatus> =>
      broker.snapshot.pipe(
        Effect.map((snap) => ({
          ok: true as const,
          version: BRIDGE_VERSION,
          host: options.host,
          port: actualPort,
          pid: process.pid,
          uptimeMs: Date.now() - startedAt,
          extensionConnected: snap.extensionConnected,
          extensionVersion: snap.extensionVersion,
          extensionId: snap.extensionId ?? pinnedExtensionId,
          extensionConnectedAt: snap.extensionConnectedAt,
          lastHeartbeatAt: snap.lastHeartbeatAt,
          paused: snap.paused,
          attachedTabIds: snap.attachedTabIds,
          attachedTabs: snap.attachedTabs,
        })),
      );

    const makePublicHealth = (): Effect.Effect<PublicHealthStatus> =>
      broker.snapshot.pipe(
        Effect.map((snap) => ({
          ok: true as const,
          version: BRIDGE_VERSION,
          extensionConnected: snap.extensionConnected,
          paused: snap.paused,
        })),
      );

    const server = http.createServer((req, res) => {
      if (!isAllowedHostHeader(req.headers.host, actualPort)) {
        sendJson(res, 403, {
          ok: false,
          error: { code: "INVALID_HOST", message: "Refusing non-loopback Host header" },
        });
        return;
      }

      const url = new URL(req.url ?? "/", `http://${options.host}:${actualPort}`);

      if (req.method === "GET" && url.pathname === "/health") {
        const bearer = extractBearer(req);
        const authed = verifyBearerToken(options.token, bearer);
        const eff = authed ? makeStatus() : makePublicHealth();
        void Effect.runPromise(eff).then(
          (status) => sendJson(res, 200, status),
          (err) =>
            sendJson(res, 500, {
              ok: false,
              error: { code: "HEALTH_ERROR", message: String(err) },
            }),
        );
        return;
      }

      if (req.method === "POST" && url.pathname === "/rpc") {
        const bearer = extractBearer(req);
        if (!verifyBearerToken(options.token, bearer)) {
          sendJson(res, 401, {
            ok: false,
            error: { code: "UNAUTHORIZED", message: "Invalid or missing bearer token" },
          });
          return;
        }

        void readJsonBody(req).then(
          (body) => {
            if (typeof body !== "object" || body === null || Array.isArray(body)) {
              sendJson(res, 400, {
                ok: false,
                error: { code: "INVALID_REQUEST", message: "JSON body must be an object" },
              });
              return;
            }
            const record = body as Record<string, unknown>;
            const method = record["method"];
            const rawParams = record["params"] ?? {};
            const rawTimeout = record["timeoutMs"];
            const rawWaitExt = record["waitForExtensionMs"];

            if (typeof method !== "string") {
              sendJson(res, 400, {
                ok: false,
                error: { code: "INVALID_REQUEST", message: "Missing string 'method'" },
              });
              return;
            }

            if (method === "status") {
              void Effect.runPromise(makeStatus()).then(
                (status) => sendJson(res, 200, { ok: true, result: status }),
                (err) =>
                  sendJson(res, 500, {
                    ok: false,
                    error: { code: "INTERNAL_ERROR", message: String(err) },
                  }),
              );
              return;
            }

            if (!isExtensionMethod(method)) {
              sendJson(res, 400, {
                ok: false,
                error: { code: "UNKNOWN_METHOD", message: `Unknown RPC method: ${method}` },
              });
              return;
            }

            const timeoutMs =
              typeof rawTimeout === "number" &&
              Number.isFinite(rawTimeout) &&
              rawTimeout >= 500 &&
              rawTimeout <= 60_000
                ? Math.floor(rawTimeout)
                : DEFAULT_TIMEOUT_MS;

            const waitForExtensionMs =
              typeof rawWaitExt === "number" &&
              Number.isFinite(rawWaitExt) &&
              rawWaitExt >= 0 &&
              rawWaitExt <= 35_000
                ? Math.floor(rawWaitExt)
                : 0;

            const program = validateRpcArgs(method, rawParams).pipe(
              Effect.flatMap((validatedParams) =>
                broker.invoke(method, validatedParams, { timeoutMs, waitForExtensionMs }),
              ),
              Effect.match({
                onSuccess: (result) => ({ status: 200, payload: { ok: true, result } }),
                onFailure: (err) => {
                  switch (err._tag) {
                    case "ValidationError":
                      return {
                        status: 400,
                        payload: {
                          ok: false,
                          error: { code: "VALIDATION_ERROR", message: err.reason },
                        },
                      };
                    case "ExtensionDisconnectedError":
                      return {
                        status: 503,
                        payload: {
                          ok: false,
                          error: { code: "EXTENSION_DISCONNECTED", message: err.reason },
                        },
                      };
                    case "BridgeTimeoutError":
                      return {
                        status: 504,
                        payload: {
                          ok: false,
                          error: {
                            code: "BRIDGE_TIMEOUT",
                            message: `Timed out after ${err.timeoutMs}ms waiting for Brave extension (${err.method})`,
                          },
                        },
                      };
                    case "ExtensionRpcError":
                      return {
                        status: 422,
                        payload: {
                          ok: false,
                          error: { code: err.code, message: err.message },
                        },
                      };
                  }
                },
              }),
            );

            const abortController = new AbortController();
            const onResClose = () => {
              if (!res.writableEnded) {
                abortController.abort();
              }
            };
            res.once("close", onResClose);

            void Effect.runPromise(program, { signal: abortController.signal })
              .then(
                ({ status, payload }) => {
                  if (!res.writableEnded) {
                    sendJson(res, status, payload);
                  }
                },
                (err) => {
                  if (!res.writableEnded) {
                    sendJson(res, 500, {
                      ok: false,
                      error: { code: "INTERNAL_ERROR", message: String(err) },
                    });
                  }
                },
              )
              .finally(() => {
                res.off("close", onResClose);
              });
          },
          (err) => {
            sendJson(res, 400, {
              ok: false,
              error: {
                code: "INVALID_JSON",
                message: err instanceof Error ? err.message : String(err),
              },
            });
          },
        );
        return;
      }

      sendJson(res, 404, {
        ok: false,
        error: { code: "NOT_FOUND", message: "Unknown endpoint" },
      });
    });

    const wss = new WebSocketServer({
      noServer: true,
      maxPayload: 16 * 1024 * 1024,
      handleProtocols: (protocols) => {
        if (protocols.has(WS_PROTOCOL_VERSION)) {
          return WS_PROTOCOL_VERSION;
        }
        return false;
      },
    });

    server.on("upgrade", (req, socket, head) => {
      if (!isAllowedHostHeader(req.headers.host, actualPort)) {
        socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        socket.destroy();
        return;
      }

      const url = new URL(req.url ?? "/", `http://${options.host}:${actualPort}`);
      if (url.pathname !== "/extension") {
        socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
        socket.destroy();
        return;
      }

      const originCheck = isAllowedExtensionOrigin(
        req.headers.origin,
        pinnedExtensionId,
        options.allowedOrigins,
        options.allowMissingOrigin ?? false,
      );
      if (!originCheck.ok) {
        socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        socket.destroy();
        return;
      }

      const protocols = parseSubprotocols(req);
      const tokenSubprotocol = extractSubprotocolToken(protocols);
      const tokenHeader = extractBearer(req);
      const tokenParam = url.searchParams.get("token");
      if (
        !verifyBearerToken(options.token, tokenSubprotocol) &&
        !verifyBearerToken(options.token, tokenHeader) &&
        !verifyBearerToken(options.token, tokenParam)
      ) {
        socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
        socket.destroy();
        return;
      }

      // Pin extension ID on first authenticated chrome-extension://<32-char-id> connection
      if (pinnedExtensionId === null && originCheck.extensionId !== null) {
        pinnedExtensionId = originCheck.extensionId;
        if (options.extensionIdPath) {
          writePinnedExtensionId(options.extensionIdPath, originCheck.extensionId);
        }
      }

      wss.handleUpgrade(req, socket, head, (ws: WebSocket) => {
        void Effect.runPromise(
          broker.registerConnection({
            extensionId: originCheck.extensionId,
            send: (frame: DaemonToExtensionFrame) => {
              if (ws.readyState === ws.OPEN) {
                ws.send(JSON.stringify(frame));
              }
            },
            close: (code, reason) => {
              ws.close(code, reason);
            },
          }),
        ).then((connectionId) => {
          ws.on("message", (data) => {
            const raw = typeof data === "string" ? data : data.toString("utf8");
            void Effect.runPromise(
              broker.handleMessage(connectionId, raw).pipe(Effect.ignore),
            );
          });
          ws.on("close", () => {
            void Effect.runPromise(broker.unregisterConnection(connectionId));
          });
          ws.on("error", () => {
            void Effect.runPromise(broker.unregisterConnection(connectionId));
          });
        });
      });
    });

    actualPort = yield* Effect.callback<number, DaemonTransportError>((resume) => {
      const onError = (err: Error) => {
        server.off("listening", onListening);
        resume(
          Effect.fail(
            new DaemonTransportError({
              stage: "listen",
              reason: err.message,
            }),
          ),
        );
      };
      const onListening = () => {
        server.off("error", onError);
        const addr = server.address();
        const boundPort = typeof addr === "object" && addr !== null ? addr.port : options.port;
        resume(Effect.succeed(boundPort));
      };
      server.once("error", onError);
      server.once("listening", onListening);
      server.listen(options.port, options.host);
    });

    const close: Effect.Effect<void> = Effect.gen(function* () {
      yield* broker.shutdown;
      yield* Effect.callback<void>((resume) => {
        wss.close(() => {
          server.close(() => resume(Effect.void));
        });
      });
    });

    return {
      host: options.host,
      port: actualPort,
      broker,
      close,
    };
  });
