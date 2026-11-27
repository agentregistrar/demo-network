/**
 * Node 22 local-development entrypoint for `provider-authmd`.
 *
 * Opens `SQLITE_PATH` (default `./data/provider-authmd.sqlite`), applies
 * migrations, creates a local ES256 signing key when `AUTHMD_PRIVATE_JWK` is
 * unset, runs an hourly TTL prune, and serves the same Hono app as the Worker.
 * This is the only module in `provider-authmd` allowed to import `node:*`.
 */
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { createRequire, registerHooks } from "node:module";
import { dirname, join, resolve } from "node:path";

import { serve } from "@hono/node-server";

import { generateEs256KeyPair } from "@demo-network/shared-protocol";
import {
  applyMigrations,
  createNodeSqliteAdapter,
} from "@demo-network/sqlite/node";

import {
  DEFAULT_PORT,
  loadAuthMdProviderConfig,
  nowEpochSeconds,
  type ProviderAuthMdConfig,
} from "./config.ts";
import { providerAuthMdMigrations } from "./migrations.ts";
import { pruneExpiredData } from "./store.ts";

const HOUR_MS = 60 * 60 * 1_000;
const LOCAL_KEY_FILE = "provider-authmd-es256-key.json";

interface TypeScriptApi {
  JsxEmit: { ReactJSX: number };
  ModuleKind: { ESNext: number };
  ScriptTarget: { ES2022: number };
  transpileModule(
    source: string,
    options: Record<string, unknown>,
  ): { outputText: string };
}

function registerTsxSupport(): void {
  const require = createRequire(import.meta.url);
  let typescript: TypeScriptApi;
  try {
    typescript = require("typescript") as TypeScriptApi;
  } catch {
    throw new Error(
      "Local TypeScript is required to render shared .tsx UI in Node; install workspace dev dependencies.",
    );
  }

  registerHooks({
    load(url, context, nextLoad) {
      if (!url.endsWith(".tsx")) return nextLoad(url, context);
      const file = new URL(url);
      const source = readFileSync(file, "utf8");
      const compiled = typescript.transpileModule(source, {
        compilerOptions: {
          jsx: typescript.JsxEmit.ReactJSX,
          jsxImportSource: "hono/jsx",
          module: typescript.ModuleKind.ESNext,
          target: typescript.ScriptTarget.ES2022,
        },
        fileName: file.pathname,
      });
      return { format: "module", source: compiled.outputText, shortCircuit: true };
    },
  });
}

function loadOptionalDotEnv(): void {
  try {
    process.loadEnvFile(resolve(process.cwd(), ".env"));
  } catch {
    // No .env file: use the process environment as-is.
  }
}

function localKeyPath(dataDir: string): string {
  return join(dataDir, LOCAL_KEY_FILE);
}

/**
 * Returns the configured private ES256 JWK as JSON, or a locally generated
 * key persisted with mode 0600 next to the SQLite database. Never logs the key.
 */
async function resolveLocalPrivateJwk(
  config: ProviderAuthMdConfig,
  dataDir: string,
): Promise<string> {
  if (config.privateJwkRaw !== undefined) return config.privateJwkRaw;

  const keyPath = localKeyPath(dataDir);
  if (existsSync(keyPath)) {
    const raw = readFileSync(keyPath, "utf8");
    try {
      JSON.parse(raw);
    } catch {
      throw new Error(`Local signing key at ${keyPath} is not valid JSON.`);
    }
    chmodSync(keyPath, 0o600);
    return raw;
  }

  const pair = await generateEs256KeyPair(config.keyId);
  const serialized = JSON.stringify(pair.privateJwk, null, 2);
  writeFileSync(keyPath, `${serialized}\n`, { mode: 0o600 });
  chmodSync(keyPath, 0o600);
  console.log(`[provider-authmd] generated a local ES256 signing key at ${keyPath}`);
  return serialized;
}

function readPort(fallback: number): number {
  const raw = process.env.PORT?.trim() ?? "";
  const parsed = Number.parseInt(raw, 10);
  return Number.isInteger(parsed) && parsed > 0 && parsed < 65_536
    ? parsed
    : fallback || DEFAULT_PORT;
}

async function main(): Promise<void> {
  loadOptionalDotEnv();
  registerTsxSupport();

  const { createAuthMdProviderApp } = await import("./app.ts");

  const config = loadAuthMdProviderConfig(process.env);
  const sqlitePath = resolve(
    process.cwd(),
    process.env.SQLITE_PATH?.trim() || "./data/provider-authmd.sqlite",
  );
  const dataDir = dirname(sqlitePath);
  mkdirSync(dataDir, { recursive: true });

  const db = createNodeSqliteAdapter(sqlitePath);
  await applyMigrations(db, providerAuthMdMigrations);

  const privateJwkRaw = await resolveLocalPrivateJwk(config, dataDir);
  const app = createAuthMdProviderApp({
    ...config,
    db,
    privateJwkRaw,
  });

  const runPrune = async (): Promise<void> => {
    try {
      const counts = await pruneExpiredData(db, nowEpochSeconds());
      console.log(JSON.stringify({ event: "provider_authmd.prune", ...counts }));
    } catch (error) {
      console.error(
        "[provider-authmd] prune_failed",
        error instanceof Error ? error.message : String(error),
      );
    }
  };

  const pruneTimer = setInterval(() => {
    void runPrune();
  }, HOUR_MS);
  void runPrune();

  const server = serve(
    {
      fetch: app.fetch,
      port: readPort(config.port),
    },
    (info) => {
      console.log(
        `[provider-authmd] ${config.providerName} listening on http://127.0.0.1:${info.port}`,
      );
      console.log(`[provider-authmd] origin ${config.origin}`);
      console.log(
        `[provider-authmd] trusted_issuers ${config.trustedIssuers.join(", ")}`,
      );
      console.log(`[provider-authmd] sqlite ${sqlitePath}`);
    },
  );

  let shuttingDown = false;
  const shutdown = (signal: NodeJS.Signals): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(pruneTimer);
    console.log(`[provider-authmd] ${signal} received; shutting down`);
    server.close((error) => {
      if (error !== undefined) {
        console.error("[provider-authmd] shutdown_failed", error.message);
        process.exit(1);
      }
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 5_000).unref();
  };

  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

await main();
