import crypto from "node:crypto";
import { Deferred, Duration, Effect, Ref } from "effect";
import {
  BridgeTimeoutError,
  ExtensionDisconnectedError,
  ExtensionRpcError,
  ProtocolDecodeError,
} from "./errors.js";
import {
  DEFAULT_TIMEOUT_MS,
  type AttachedTabSummary,
  type DaemonToExtensionFrame,
  type ExtensionMethod,
  type ExtensionToDaemonFrame,
} from "./protocol.js";

export interface ExtensionConnection {
  readonly id: string;
  readonly connectedAt: string;
  readonly lastHeartbeatAt: string;
  readonly extensionVersion: string | null;
  readonly extensionId: string | null;
  readonly paused: boolean;
  readonly attachedTabIds: ReadonlyArray<number>;
  readonly attachedTabs: ReadonlyArray<AttachedTabSummary>;
  readonly send: (frame: DaemonToExtensionFrame) => void;
  readonly close: (code?: number, reason?: string) => void;
}

interface PendingEntry {
  readonly connectionId: string;
  readonly method: ExtensionMethod;
  readonly deferred: Deferred.Deferred<unknown, ExtensionRpcError | ExtensionDisconnectedError>;
}

interface BrokerState {
  readonly connection: ExtensionConnection | null;
  readonly pending: ReadonlyMap<string, PendingEntry>;
  readonly connectWaiters: ReadonlyArray<Deferred.Deferred<ExtensionConnection>>;
}

export interface BrokerSnapshot {
  readonly extensionConnected: boolean;
  readonly extensionVersion: string | null;
  readonly extensionId: string | null;
  readonly extensionConnectedAt: string | null;
  readonly lastHeartbeatAt: string | null;
  readonly paused: boolean;
  readonly attachedTabIds: ReadonlyArray<number>;
  readonly attachedTabs: ReadonlyArray<AttachedTabSummary>;
}

export interface InvokeOptions {
  readonly timeoutMs?: number;
  readonly waitForExtensionMs?: number;
}

export interface ExtensionBroker {
  readonly registerConnection: (
    conn: Pick<ExtensionConnection, "send" | "close"> & { readonly extensionId?: string | null },
  ) => Effect.Effect<string>;
  readonly unregisterConnection: (connectionId: string) => Effect.Effect<void>;
  readonly handleMessage: (
    connectionId: string,
    raw: string,
  ) => Effect.Effect<void, ProtocolDecodeError>;
  readonly invoke: (
    method: ExtensionMethod,
    params: Record<string, unknown>,
    options?: number | InvokeOptions,
  ) => Effect.Effect<
    unknown,
    ExtensionDisconnectedError | ExtensionRpcError | BridgeTimeoutError
  >;
  readonly cancelRequest: (requestId: string) => Effect.Effect<void>;
  readonly snapshot: Effect.Effect<BrokerSnapshot>;
  readonly shutdown: Effect.Effect<void>;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const parseNumberArray = (v: unknown): ReadonlyArray<number> => {
  if (!Array.isArray(v)) return [];
  return v.filter((item): item is number => typeof item === "number" && Number.isInteger(item));
};

const parseAttachedTabs = (v: unknown): ReadonlyArray<AttachedTabSummary> => {
  if (!Array.isArray(v)) return [];
  const out: Array<AttachedTabSummary> = [];
  for (const item of v) {
    if (!isRecord(item)) continue;
    const tabId = item["tabId"];
    if (typeof tabId !== "number" || !Number.isInteger(tabId)) continue;
    out.push({
      tabId,
      title: typeof item["title"] === "string" ? item["title"] : "",
      origin: typeof item["origin"] === "string" ? item["origin"] : "",
      ownedByBridge: item["ownedByBridge"] === true,
      locked: item["locked"] === true,
      ...(typeof item["lastAction"] === "string" ? { lastAction: item["lastAction"] } : {}),
    });
  }
  return out;
};

const parseExtensionFrame = (
  raw: string,
): Effect.Effect<ExtensionToDaemonFrame, ProtocolDecodeError> =>
  Effect.try({
    try: () => {
      const parsed: unknown = JSON.parse(raw);
      if (!isRecord(parsed) || typeof parsed["type"] !== "string") {
        throw new Error("Missing string 'type' field");
      }
      if (parsed["type"] === "hello") {
        return {
          type: "hello" as const,
          extensionVersion:
            typeof parsed["extensionVersion"] === "string"
              ? parsed["extensionVersion"]
              : "unknown",
          ...(typeof parsed["extensionId"] === "string"
            ? { extensionId: parsed["extensionId"] }
            : {}),
          ...(typeof parsed["browser"] === "string" ? { browser: parsed["browser"] } : {}),
          ...(typeof parsed["paused"] === "boolean" ? { paused: parsed["paused"] } : {}),
          attachedTabIds: parseNumberArray(parsed["attachedTabIds"]),
          attachedTabs: parseAttachedTabs(parsed["attachedTabs"]),
        };
      }
      if (parsed["type"] === "ping") {
        return {
          type: "ping" as const,
          ts: typeof parsed["ts"] === "number" ? parsed["ts"] : Date.now(),
          ...(typeof parsed["paused"] === "boolean" ? { paused: parsed["paused"] } : {}),
          attachedTabIds: parseNumberArray(parsed["attachedTabIds"]),
          attachedTabs: parseAttachedTabs(parsed["attachedTabs"]),
        };
      }
      if (parsed["type"] === "response" && typeof parsed["id"] === "string") {
        const rawErr = parsed["error"];
        const errorObj =
          isRecord(rawErr) &&
          typeof rawErr["code"] === "string" &&
          typeof rawErr["message"] === "string"
            ? { code: rawErr["code"], message: rawErr["message"] }
            : undefined;
        return {
          type: "response" as const,
          id: parsed["id"],
          ok: parsed["ok"] === true,
          ...(parsed["result"] !== undefined ? { result: parsed["result"] } : {}),
          ...(errorObj !== undefined ? { error: errorObj } : {}),
        };
      }
      throw new Error(`Unsupported frame type: ${parsed["type"]}`);
    },
    catch: (error) =>
      new ProtocolDecodeError({
        stage: "parseExtensionFrame",
        reason: error instanceof Error ? error.message : String(error),
      }),
  });

const failAllPending = (
  pending: ReadonlyMap<string, PendingEntry>,
  reason: string,
): Effect.Effect<void> =>
  Effect.forEach(
    Array.from(pending.values()),
    (entry) =>
      Deferred.fail(
        entry.deferred,
        new ExtensionDisconnectedError({ method: entry.method, reason }),
      ).pipe(Effect.ignore),
    { discard: true },
  );

export const makeExtensionBroker: Effect.Effect<ExtensionBroker> = Effect.gen(function* () {
  const stateRef = yield* Ref.make<BrokerState>({
    connection: null,
    pending: new Map(),
    connectWaiters: [],
  });

  const registerConnection: ExtensionBroker["registerConnection"] = (conn) =>
    Effect.gen(function* () {
      const id = crypto.randomUUID();
      const now = new Date().toISOString();
      const nextConn: ExtensionConnection = {
        id,
        connectedAt: now,
        lastHeartbeatAt: now,
        extensionVersion: null,
        extensionId: conn.extensionId ?? null,
        paused: false,
        attachedTabIds: [],
        attachedTabs: [],
        send: conn.send,
        close: conn.close,
      };
      const replaced = yield* Ref.modify(stateRef, (state) => {
        const prev = state.connection;
        const stalePending = state.pending;
        const waiters = state.connectWaiters;
        return [
          { prev, stalePending, waiters },
          { connection: nextConn, pending: new Map(), connectWaiters: [] },
        ] as const;
      });
      if (replaced.prev !== null) {
        yield* Effect.sync(() => {
          try {
            replaced.prev?.close(1000, "Superseded by newer extension connection");
          } catch {
            // ignore close errors on stale sockets
          }
        });
      }
      if (replaced.stalePending.size > 0) {
        yield* failAllPending(
          replaced.stalePending,
          "Brave extension reconnected while request was in flight",
        );
      }
      if (replaced.waiters.length > 0) {
        yield* Effect.forEach(
          replaced.waiters,
          (waiter) => Deferred.succeed(waiter, nextConn).pipe(Effect.ignore),
          { discard: true },
        );
      }
      return id;
    });

  const unregisterConnection: ExtensionBroker["unregisterConnection"] = (connectionId) =>
    Effect.gen(function* () {
      const orphaned = yield* Ref.modify(stateRef, (state) => {
        if (state.connection === null || state.connection.id !== connectionId) {
          return [null, state] as const;
        }
        return [
          state.pending,
          { connection: null, pending: new Map(), connectWaiters: state.connectWaiters },
        ] as const;
      });
      if (orphaned !== null && orphaned.size > 0) {
        yield* failAllPending(orphaned, "Brave extension disconnected");
      }
    });

  const handleMessage: ExtensionBroker["handleMessage"] = (connectionId, raw) =>
    Effect.gen(function* () {
      const frame = yield* parseExtensionFrame(raw);
      const now = new Date().toISOString();

      if (frame.type === "hello") {
        yield* Ref.update(stateRef, (state) => {
          if (state.connection === null || state.connection.id !== connectionId) {
            return state;
          }
          return {
            ...state,
            connection: {
              ...state.connection,
              lastHeartbeatAt: now,
              extensionVersion: frame.extensionVersion,
              extensionId: frame.extensionId ?? state.connection.extensionId,
              paused: frame.paused ?? state.connection.paused,
              attachedTabIds: frame.attachedTabIds ?? [],
              attachedTabs: frame.attachedTabs ?? [],
            },
          };
        });
        return;
      }

      if (frame.type === "ping") {
        const conn = yield* Ref.modify(stateRef, (state) => {
          if (state.connection === null || state.connection.id !== connectionId) {
            return [null, state] as const;
          }
          const updated: ExtensionConnection = {
            ...state.connection,
            lastHeartbeatAt: now,
            paused: frame.paused ?? state.connection.paused,
            attachedTabIds: frame.attachedTabIds ?? state.connection.attachedTabIds,
            attachedTabs: frame.attachedTabs ?? state.connection.attachedTabs,
          };
          return [updated, { ...state, connection: updated }] as const;
        });
        if (conn !== null) {
          yield* Effect.sync(() => {
            try {
              conn.send({ type: "pong", ts: frame.ts });
            } catch {
              // socket close handler will clean up
            }
          });
        }
        return;
      }

      // frame.type === "response" — strictly verify originating connectionId so stale sockets cannot complete new-session entries
      const entry = yield* Ref.modify(stateRef, (state) => {
        if (state.connection === null || state.connection.id !== connectionId) {
          return [null, state] as const;
        }
        const found = state.pending.get(frame.id);
        if (!found || found.connectionId !== connectionId) return [null, state] as const;
        const nextPending = new Map(state.pending);
        nextPending.delete(frame.id);
        const nextConn = { ...state.connection, lastHeartbeatAt: now };
        return [found, { ...state, connection: nextConn, pending: nextPending }] as const;
      });
      if (entry === null) return;

      if (frame.ok) {
        yield* Deferred.succeed(entry.deferred, frame.result).pipe(Effect.ignore);
      } else {
        yield* Deferred.fail(
          entry.deferred,
          new ExtensionRpcError({
            method: entry.method,
            code: frame.error?.code ?? "EXTENSION_ERROR",
            message: frame.error?.message ?? "Unknown extension error",
          }),
        ).pipe(Effect.ignore);
      }
    });

  const cancelRequest: ExtensionBroker["cancelRequest"] = (requestId) =>
    Effect.gen(function* () {
      const state = yield* Ref.get(stateRef);
      if (state.connection !== null) {
        yield* Effect.sync(() => {
          try {
            state.connection?.send({ type: "cancel", id: requestId });
          } catch {
            // ignore
          }
        });
      }
    });

  const awaitConnection = (
    method: ExtensionMethod,
    waitForExtensionMs: number,
  ): Effect.Effect<ExtensionConnection, ExtensionDisconnectedError> =>
    Effect.gen(function* () {
      const existing = (yield* Ref.get(stateRef)).connection;
      if (existing !== null) return existing;

      if (waitForExtensionMs <= 0) {
        return yield* Effect.fail(
          new ExtensionDisconnectedError({
            method,
            reason:
              "Brave Background Browser extension is not connected. Open brave://extensions, enable Developer mode, and Load unpacked ~/.gemini/config/plugins/brave-bg-browser/extension.",
          }),
        );
      }

      const waiter = yield* Deferred.make<ExtensionConnection>();
      const immediate = yield* Ref.modify(stateRef, (state) => {
        if (state.connection !== null) {
          return [state.connection, state] as const;
        }
        return [
          null,
          { ...state, connectWaiters: [...state.connectWaiters, waiter] },
        ] as const;
      });
      if (immediate !== null) return immediate;

      const removeWaiter = Ref.update(stateRef, (state) => ({
        ...state,
        connectWaiters: state.connectWaiters.filter((w) => w !== waiter),
      }));

      return yield* Deferred.await(waiter).pipe(
        Effect.timeoutOrElse({
          duration: Duration.millis(waitForExtensionMs),
          orElse: () =>
            Effect.fail(
              new ExtensionDisconnectedError({
                method,
                reason: `Brave Background Browser extension did not connect within ${waitForExtensionMs}ms. Open brave://extensions and ensure AGY Brave BG is enabled.`,
              }),
            ),
        }),
        Effect.ensuring(removeWaiter),
      );
    });

  const invoke: ExtensionBroker["invoke"] = (method, params, options) =>
    Effect.gen(function* () {
      const timeoutMs =
        typeof options === "number" ? options : (options?.timeoutMs ?? DEFAULT_TIMEOUT_MS);
      const waitForExtensionMs =
        typeof options === "number" ? 0 : (options?.waitForExtensionMs ?? 0);

      yield* awaitConnection(method, waitForExtensionMs);

      const requestId = crypto.randomUUID();
      const deferred = yield* Deferred.make<
        unknown,
        ExtensionRpcError | ExtensionDisconnectedError
      >();

      const conn = yield* Ref.modify(stateRef, (state) => {
        if (state.connection === null) {
          return [null, state] as const;
        }
        const nextPending = new Map(state.pending);
        nextPending.set(requestId, { connectionId: state.connection.id, method, deferred });
        return [state.connection, { ...state, pending: nextPending }] as const;
      });

      if (conn === null) {
        return yield* Effect.fail(
          new ExtensionDisconnectedError({
            method,
            reason: "Brave Background Browser extension disconnected before dispatch.",
          }),
        );
      }

      const cleanup = Ref.update(stateRef, (state) => {
        if (!state.pending.has(requestId)) return state;
        const nextPending = new Map(state.pending);
        nextPending.delete(requestId);
        return { ...state, pending: nextPending };
      });

      return yield* Effect.try({
        try: () => {
          conn.send({
            type: "request",
            id: requestId,
            method,
            params,
            deadlineMs: Date.now() + timeoutMs,
          });
        },
        catch: (error) =>
          new ExtensionDisconnectedError({
            method,
            reason: error instanceof Error ? error.message : String(error),
          }),
      }).pipe(
        Effect.andThen(
          Deferred.await(deferred).pipe(
            Effect.onInterrupt(() => cancelRequest(requestId)),
            Effect.timeoutOrElse({
              duration: Duration.millis(timeoutMs),
              orElse: () =>
                cancelRequest(requestId).pipe(
                  Effect.andThen(
                    Effect.fail(
                      new BridgeTimeoutError({
                        requestId,
                        method,
                        timeoutMs,
                      }),
                    ),
                  ),
                ),
            }),
          ),
        ),
        Effect.ensuring(cleanup),
      );
    });

  const snapshot: Effect.Effect<BrokerSnapshot> = Ref.get(stateRef).pipe(
    Effect.map((state) => ({
      extensionConnected: state.connection !== null,
      extensionVersion: state.connection?.extensionVersion ?? null,
      extensionId: state.connection?.extensionId ?? null,
      extensionConnectedAt: state.connection?.connectedAt ?? null,
      lastHeartbeatAt: state.connection?.lastHeartbeatAt ?? null,
      paused: state.connection?.paused ?? false,
      attachedTabIds: state.connection?.attachedTabIds ?? [],
      attachedTabs: state.connection?.attachedTabs ?? [],
    })),
  );

  const shutdown: Effect.Effect<void> = Effect.gen(function* () {
    const prev = yield* Ref.modify(stateRef, (state) => [
      state,
      { connection: null, pending: new Map(), connectWaiters: [] },
    ] as const);
    if (prev.pending.size > 0) {
      yield* failAllPending(prev.pending, "Bridge daemon shutting down");
    }
    if (prev.connection !== null) {
      yield* Effect.sync(() => {
        try {
          prev.connection?.close(1001, "Bridge daemon shutting down");
        } catch {
          // ignore
        }
      });
    }
  });

  return {
    registerConnection,
    unregisterConnection,
    handleMessage,
    invoke,
    cancelRequest,
    snapshot,
    shutdown,
  };
});
