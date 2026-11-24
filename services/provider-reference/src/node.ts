/**
 * Node 22 local-development entrypoint.
 *
 * Opens `SQLITE_PATH` (default `./data/provider-reference.sqlite`), applies
 * migrations, creates a local Ed25519 signing key when `RP_PRIVATE_JWK` is
 * unset, runs the five-minute outbox sweep and hourly TTL prune, and serves the
 * same Hono app as the Worker. This is the only provider module allowed to
 * import Node built-ins.
 *
 * Node 22 strips TypeScript types but cannot evaluate the shared `demo-ui`
 * `.tsx` layout. Local development therefore registers a synchronous ESM hook
 * that transpiles `.tsx` with the repository's existing TypeScript dev
 * dependency. Workers never execute this file.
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

import {
  applyMigrations,
  createNodeSqliteAdapter,
} from "@demo-network/sqlite/node";
import { generateEd25519KeyPair } from "@demo-network/shared-protocol";

import {
  loadProviderConfig,
  nowEpochSeconds,
  type ProviderConfig,
} from "./config.ts";
import { providerMigrations } from "./migrations.ts";
import { sweepOutbox } from "./receipt-outbox.ts";
import { pruneExpiredData } from "./store.ts";

const FIVE_MINUTES_MS = 5 * 60 * 1_000;
const HOUR_MS = 60 * 60 * 1_000;
const LOCAL_KEY_FILE = "provider-signing-key.json";
const DEFAULT_PORT = 4111;

interface TypeScriptApi {
  JsxEmit: { ReactJSX: number };
  ModuleKind: { ESNext: number };
  ScriptTarget: { ES2022: number };
  transpileModule(
    source: string,
    options: Record<string, unknown>,
  ): { outputText: string };
}

/**
 * Teaches local Node how to load the `.tsx` files shared by `DemoLayout`.
 * Node's built-in type stripping intentionally does not transform JSX.
 */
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
    // Node 22 built-in .env loader; existing environment variables win.
    process.loadEnvFile(resolve(process.cwd(), ".env"));
  } catch {
    // No .env file: use the process environment as-is.
  }
}

function localKeyPath(dataDir: string): string {
  return join(dataDir, LOCAL_KEY_FILE);
}

/**
 * Returns the configured private JWK as JSON, or a locally generated key that
 * is persisted with mode 0600 next to the SQLite database. Never logs the key.
 */
async function resolveLocalPrivateJwk(
  config: ProviderConfig,
  dataDir: string,
): Promise<string> {
  if (config.privateJwkRaw !== undefined) return config.privateJwkRaw;

  const keyPath = localKeyPath(dataDir);
  if (existsSync(keyPath)) {
    const raw = readFileSync(keyPath, "utf8");
    try {
      JSON.parse(raw);
    } catch {
      // Do not include the file contents in the error: it holds a private key.
      throw new Error(`Local signing key at ${keyPath} is not valid JSON.`);
    }
    chmodSync(keyPath, 0o600);
    return raw;
  }

  const pair = await generateEd25519KeyPair(config.keyId);
  const serialized = JSON.stringify(pair.privateJwk, null, 2);
  writeFileSync(keyPath, `${serialized}\n`, { mode: 0o600 });
  chmodSync(keyPath, 0o600);
  console.log(`[provider] generated a local Ed25519 signing key at ${keyPath}`);
  return serialized;
}

function readPort(): number {
  const raw = process.env.PORT?.trim() ?? "";
  const parsed = Number.parseInt(raw, 10);
  return Number.isInteger(parsed) && parsed > 0 && parsed < 65_536
    ? parsed
    : DEFAULT_PORT;
}

async function main(): Promise<void> {
  loadOptionalDotEnv();
  registerTsxSupport();

  // Imported after the .tsx hook is installed; the Worker bundler resolves the
  // same module statically.
  const { createProviderApp } = await import("./app.ts");

  const config = loadProviderConfig(process.env);
  const sqlitePath = resolve(
    process.cwd(),
    process.env.SQLITE_PATH?.trim() || "./data/provider-reference.sqlite",
  );
  const dataDir = dirname(sqlitePath);
  mkdirSync(dataDir, { recursive: true });

  const db = createNodeSqliteAdapter(sqlitePath);
  await applyMigrations(db, providerMigrations);

  const privateJwkRaw = await resolveLocalPrivateJwk(config, dataDir);
  const app = createProviderApp({
    ...config,
    db,
    privateJwkRaw,
    background: (promise) => {
      void promise;
    },
  });

  const runSweep = async (): Promise<void> => {
    try {
      const result = await sweepOutbox(db, { ...config, privateJwkRaw }, nowEpochSeconds());
      if (result.attempted > 0) {
        console.log(JSON.stringify({ event: "provider.outbox.sweep", ...result }));
      }
    } catch (error) {
      console.error(
        "[provider] outbox_sweep_failed",
        error instanceof Error ? error.message : String(error),
      );
    }
  };

  const runPrune = async (): Promise<void> => {
    try {
      const counts = await pruneExpiredData(db, nowEpochSeconds());
      console.log(JSON.stringify({ event: "provider.prune", ...counts }));
    } catch (error) {
      console.error(
        "[provider] prune_failed",
        error instanceof Error ? error.message : String(error),
      );
    }
  };

  const sweepTimer = setInterval(() => {
    void runSweep();
  }, FIVE_MINUTES_MS);
  const pruneTimer = setInterval(() => {
    void runPrune();
  }, HOUR_MS);
  void runPrune();

  const server = serve(
    {
      fetch: app.fetch,
      port: readPort(),
    },
    (info) => {
      console.log(
        `[provider] ${config.providerName} (${config.variant}) listening on http://127.0.0.1:${info.port}`,
      );
      console.log(`[provider] origin ${config.origin}`);
      console.log(`[provider] broker ${config.brokerIssuer}`);
      console.log(`[provider] sqlite ${sqlitePath}`);
    },
  );

  let shuttingDown = false;
  const shutdown = (signal: NodeJS.Signals): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(sweepTimer);
    clearInterval(pruneTimer);
    console.log(`[provider] ${signal} received; shutting down`);
    server.close((error) => {
      if (error !== undefined) {
        console.error("[provider] shutdown_failed", error.message);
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
