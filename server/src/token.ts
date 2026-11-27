import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Effect } from "effect";
import { ConfigError } from "./errors.js";
import { DEFAULT_HOST, DEFAULT_PORT, resolvePluginRoot } from "./protocol.js";

export interface BridgeConfig {
  readonly host: string;
  readonly port: number;
  readonly token: string;
  readonly tokenPath: string;
  readonly extensionConfigPath: string | null;
  readonly extensionIdPath: string;
  readonly pidPath: string;
  readonly screenshotDir: string;
  readonly allowedScreenshotRoots: ReadonlyArray<string>;
}

export interface ResolveBridgeConfigOptions {
  readonly host?: string;
  readonly port?: number;
  readonly tokenPath?: string;
  readonly extensionConfigPath?: string | null;
  readonly extensionIdPath?: string;
  readonly pidPath?: string;
  readonly screenshotDir?: string;
  readonly allowedScreenshotRoots?: ReadonlyArray<string>;
}

const readEnvPort = (): number => {
  const raw = process.env["BRAVE_BG_PORT"];
  if (!raw) return DEFAULT_PORT;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isInteger(parsed) || parsed < 1024 || parsed > 65535) {
    return DEFAULT_PORT;
  }
  return parsed;
};

export const writeMode600Atomic = (filePath: string, content: string): void => {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmpPath, content, { mode: 0o600, encoding: "utf8" });
  fs.chmodSync(tmpPath, 0o600);
  fs.renameSync(tmpPath, filePath);
};

export const isLoopbackHost = (host: string): boolean => {
  const normalized = host.trim().toLowerCase();
  return normalized === "127.0.0.1" || normalized === "localhost" || normalized === "::1";
};

export const readPinnedExtensionId = (extensionIdPath: string): string | null => {
  const envId = process.env["BRAVE_BG_EXTENSION_ID"]?.trim();
  if (envId && /^[a-p]{32}$/.test(envId)) {
    return envId;
  }
  try {
    if (!fs.existsSync(extensionIdPath)) return null;
    const raw = fs.readFileSync(extensionIdPath, "utf8").trim();
    return /^[a-p]{32}$/.test(raw) ? raw : null;
  } catch {
    return null;
  }
};

export const writePinnedExtensionId = (extensionIdPath: string, extensionId: string): void => {
  if (!/^[a-p]{32}$/.test(extensionId)) return;
  try {
    writeMode600Atomic(extensionIdPath, `${extensionId}\n`);
  } catch {
    // non-fatal
  }
};

export const ensureBridgeConfig = (
  options: ResolveBridgeConfigOptions = {},
): Effect.Effect<BridgeConfig, ConfigError> =>
  Effect.try({
    try: () => {
      const pluginRoot = resolvePluginRoot();
      const dataDir = process.env["BRAVE_BG_DATA_DIR"]?.trim() || pluginRoot;
      const host = options.host ?? DEFAULT_HOST;
      if (!isLoopbackHost(host)) {
        throw new Error(`Refusing non-loopback host: ${host}`);
      }
      const port = options.port ?? readEnvPort();
      const tokenPath =
        options.tokenPath ??
        process.env["BRAVE_BG_TOKEN_PATH"] ??
        path.join(dataDir, ".auth-token");
      const extensionConfigPath =
        options.extensionConfigPath === undefined
          ? path.join(pluginRoot, "extension", "local-config.json")
          : options.extensionConfigPath;
      const extensionIdPath =
        options.extensionIdPath ??
        process.env["BRAVE_BG_EXTENSION_ID_PATH"] ??
        path.join(dataDir, ".extension-id");
      const pidPath =
        options.pidPath ??
        process.env["BRAVE_BG_PID_PATH"] ??
        path.join(dataDir, ".daemon.pid");
      const screenshotDir =
        options.screenshotDir ??
        process.env["BRAVE_BG_SCREENSHOT_DIR"]?.trim() ??
        path.join(dataDir, "screenshots");

      const defaultAllowedRoots = [
        screenshotDir,
        os.tmpdir(),
        path.join(os.homedir(), ".gemini", "antigravity", "brain"),
      ];
      const allowedScreenshotRoots = Array.from(
        new Set(
          (options.allowedScreenshotRoots ?? defaultAllowedRoots).map((root) =>
            path.resolve(root),
          ),
        ),
      );

      let token = "";
      const tryReadValidToken = (): string => {
        if (!fs.existsSync(tokenPath)) return "";
        const existing = fs.readFileSync(tokenPath, "utf8").trim();
        return /^[a-f0-9]{48,128}$/.test(existing) ? existing : "";
      };

      token = tryReadValidToken();
      if (!token) {
        fs.mkdirSync(path.dirname(tokenPath), { recursive: true, mode: 0o700 });
        const candidate = crypto.randomBytes(32).toString("hex");
        try {
          // Exclusive create elects one cold-start initializer safely across concurrent processes.
          const fd = fs.openSync(tokenPath, "wx", 0o600);
          try {
            fs.writeFileSync(fd, `${candidate}\n`, { encoding: "utf8" });
            fs.fchmodSync(fd, 0o600);
          } finally {
            fs.closeSync(fd);
          }
          token = candidate;
        } catch (err) {
          const code = (err as NodeJS.ErrnoException).code;
          if (code === "EEXIST") {
            token = tryReadValidToken();
            if (!token) {
              writeMode600Atomic(tokenPath, `${candidate}\n`);
              token = candidate;
            }
          } else {
            throw err;
          }
        }
      } else {
        fs.chmodSync(tokenPath, 0o600);
      }

      if (extensionConfigPath !== null) {
        const expected = `${JSON.stringify({ host, port, token }, null, 2)}\n`;
        const current = fs.existsSync(extensionConfigPath)
          ? fs.readFileSync(extensionConfigPath, "utf8")
          : null;
        if (current !== expected) {
          writeMode600Atomic(extensionConfigPath, expected);
        } else {
          fs.chmodSync(extensionConfigPath, 0o600);
        }
      }

      return {
        host,
        port,
        token,
        tokenPath,
        extensionConfigPath,
        extensionIdPath,
        pidPath,
        screenshotDir: path.resolve(screenshotDir),
        allowedScreenshotRoots,
      };
    },
    catch: (error) =>
      new ConfigError({
        stage: "ensureBridgeConfig",
        reason: error instanceof Error ? error.message : String(error),
      }),
  });

export const verifyBearerToken = (
  expected: string,
  candidate: string | null | undefined,
): boolean => {
  if (!candidate || candidate.length === 0) return false;
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(candidate, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
};

const isWithinRoot = (candidate: string, root: string): boolean => {
  const rel = path.relative(root, candidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
};

const resolveThroughRealAncestor = (targetPath: string): string => {
  const abs = path.resolve(targetPath);
  const tail: Array<string> = [];
  let current = abs;
  while (!fs.existsSync(current)) {
    const parent = path.dirname(current);
    if (parent === current) break;
    tail.unshift(path.basename(current));
    current = parent;
  }
  const realBase = fs.existsSync(current) ? fs.realpathSync(current) : current;
  return tail.length > 0 ? path.join(realBase, ...tail) : realBase;
};

export const resolveConfinedScreenshotPath = (
  rawFilePath: string,
  allowedRoots: ReadonlyArray<string>,
  overwrite = false,
): { readonly ok: true; readonly resolvedPath: string } | { readonly ok: false; readonly reason: string } => {
  if (!path.isAbsolute(rawFilePath)) {
    return { ok: false, reason: "filePath must be an absolute path" };
  }
  const normalized = path.resolve(rawFilePath);
  const ext = path.extname(normalized).toLowerCase();
  if (ext !== ".png" && ext !== ".jpg" && ext !== ".jpeg") {
    return { ok: false, reason: "filePath must end with .png, .jpg, or .jpeg" };
  }

  const realRoots = allowedRoots.map((r) => resolveThroughRealAncestor(r));
  const effectivePath = resolveThroughRealAncestor(normalized);

  const allowed = realRoots.some((root) => isWithinRoot(effectivePath, root));
  if (!allowed) {
    return {
      ok: false,
      reason: `filePath is outside allowed screenshot directories (${realRoots.join(", ")})`,
    };
  }

  if (fs.existsSync(effectivePath)) {
    const stat = fs.lstatSync(effectivePath);
    if (stat.isSymbolicLink() || stat.isDirectory()) {
      return { ok: false, reason: "Refusing to write to a symlink or directory" };
    }
    if (!overwrite) {
      return {
        ok: false,
        reason: `File already exists at ${effectivePath} (pass overwrite: true to replace)`,
      };
    }
  }

  return { ok: true, resolvedPath: effectivePath };
};
