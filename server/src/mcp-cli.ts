import { Effect } from "effect";
import { runMcpStdioServer } from "./mcp.js";
import { ensureBridgeConfig } from "./token.js";

const program = Effect.gen(function* () {
  const config = yield* ensureBridgeConfig();
  yield* runMcpStdioServer({ config, autoStartDaemon: true });
});

void Effect.runPromise(program).catch((err) => {
  process.stderr.write(
    `[brave-bg-mcp] fatal: ${err instanceof Error ? err.message : String(err)}\n`,
  );
  process.exit(1);
});
