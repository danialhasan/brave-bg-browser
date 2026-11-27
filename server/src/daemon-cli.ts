import fs from "node:fs";
import { Effect } from "effect";
import { startBridgeDaemon } from "./daemon.js";
import { ensureBridgeConfig } from "./token.js";

const checkAlreadyRunning = async (host: string, port: number): Promise<boolean> => {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 600);
    try {
      const res = await fetch(`http://${host}:${port}/health`, {
        signal: controller.signal,
      });
      if (!res.ok) return false;
      const data = (await res.json()) as { ok?: boolean };
      return data.ok === true;
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return false;
  }
};

const program = Effect.gen(function* () {
  const config = yield* ensureBridgeConfig();
  const alreadyUp = yield* Effect.promise(() =>
    checkAlreadyRunning(config.host, config.port),
  );
  if (alreadyUp) {
    process.stderr.write(
      `[brave-bg-daemon] already listening on http://${config.host}:${config.port}\n`,
    );
    return;
  }

  const daemon = yield* startBridgeDaemon({
    host: config.host,
    port: config.port,
    token: config.token,
    extensionIdPath: config.extensionIdPath,
  });

  yield* Effect.sync(() => {
    try {
      fs.writeFileSync(config.pidPath, `${process.pid}\n`, { mode: 0o600 });
    } catch {
      // non-fatal
    }
    process.stderr.write(
      `[brave-bg-daemon] listening on http://${daemon.host}:${daemon.port} (pid=${process.pid})\n`,
    );
  });

  yield* Effect.callback<void>((resume) => {
    let shuttingDown = false;
    const handleSignal = () => {
      if (shuttingDown) return;
      shuttingDown = true;
      void Effect.runPromise(daemon.close).finally(() => {
        try {
          fs.unlinkSync(config.pidPath);
        } catch {
          // ignore
        }
        resume(Effect.void);
      });
    };
    process.once("SIGINT", handleSignal);
    process.once("SIGTERM", handleSignal);
  });
});

void Effect.runPromise(program).catch((err) => {
  process.stderr.write(
    `[brave-bg-daemon] fatal: ${err instanceof Error ? err.message : String(err)}\n`,
  );
  process.exit(1);
});
