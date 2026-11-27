/**
 * Node 22 local-development entrypoint.
 *
 * Opens `SQLITE_PATH` (default `./data/broker.sqlite`), applies migrations,
 * creates a local Ed25519 signing key when `BROKER_PRIVATE_JWK` is unset, and
 * runs an hourly TTL prune. This is the only broker module allowed to import
 * Node built-ins.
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
import {
  generateEd25519KeyPair,
  generateEs256KeyPair,
} from "@demo-network/shared-protocol";

import { loadBrokerConfig, nowEpochSeconds, type BrokerConfig } from "./config.ts";
import { ensureBrokerEs256KeyRow, ensureBrokerKeyRow } from "./keys.ts";
import { brokerMigrations } from "./migrations.ts";
import { pruneExpiredSandboxData } from "./store.ts";

const HOUR_MS = 60 * 60 * 1_000;
const LOCAL_KEY_FILE = "broker-signing-key.json";
const LOCAL_ES256_KEY_FILE = "broker-es256-signing-key.json";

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
  config: BrokerConfig,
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
  console.log(`[broker] generated a local Ed25519 signing key at ${keyPath}`);
  return serialized;
}

/**
 * Returns the configured ES256 private JWK as JSON, or a locally generated
 * P-256 key persisted with mode 0600 next to the SQLite database. Never logs
 * the key.
 */
async function resolveLocalEs256PrivateJwk(
  config: BrokerConfig,
  dataDir: string,
): Promise<string> {
  if (config.es256PrivateJwkRaw !== undefined) return config.es256PrivateJwkRaw;

  const keyPath = join(dataDir, LOCAL_ES256_KEY_FILE);
  if (existsSync(keyPath)) {
    const raw = readFileSync(keyPath, "utf8");
    try {
      JSON.parse(raw);
    } catch {
      throw new Error(`Local ES256 signing key at ${keyPath} is not valid JSON.`);
    }
    chmodSync(keyPath, 0o600);
    return raw;
  }

  const pair = await generateEs256KeyPair(config.es256KeyId);
  const serialized = JSON.stringify(pair.privateJwk, null, 2);
  writeFileSync(keyPath, `${serialized}\n`, { mode: 0o600 });
  chmodSync(keyPath, 0o600);
  console.log(`[broker] generated a local ES256 signing key at ${keyPath}`);
  return serialized;
}

function readPort(): number {
  const raw = process.env.PORT?.trim() ?? "";
  const parsed = Number.parseInt(raw, 10);
  return Number.isInteger(parsed) && parsed > 0 && parsed < 65_536 ? parsed : 4101;
}

async function main(): Promise<void> {
  loadOptionalDotEnv();
  registerTsxSupport();

  // Imported after the .tsx hook is installed; the Worker bundler resolves the
  // same module statically.
  const { createBrokerApp } = await import("./app.ts");

  const config = loadBrokerConfig(process.env);
  const sqlitePath = resolve(
    process.cwd(),
    process.env.SQLITE_PATH?.trim() || "./data/broker.sqlite",
  );
  const dataDir = dirname(sqlitePath);
  mkdirSync(dataDir, { recursive: true });

  const db = createNodeSqliteAdapter(sqlitePath);
  await applyMigrations(db, brokerMigrations);

  const privateJwkRaw = await resolveLocalPrivateJwk(config, dataDir);
  const es256PrivateJwkRaw = await resolveLocalEs256PrivateJwk(config, dataDir);
  const appConfig = { ...config, privateJwkRaw, es256PrivateJwkRaw, db };
  await ensureBrokerKeyRow(db, appConfig);
  await ensureBrokerEs256KeyRow(db, appConfig);
  const app = createBrokerApp(appConfig);

  const runPrune = async (): Promise<void> => {
    try {
      const counts = await pruneExpiredSandboxData(db, nowEpochSeconds());
      console.log(JSON.stringify({ event: "broker.prune", ...counts }));
    } catch (error) {
      console.error(
        "[broker] prune_failed",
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
      port: readPort(),
    },
    (info) => {
      console.log(
        `[broker] ${config.label} listening on http://127.0.0.1:${info.port}`,
      );
      console.log(`[broker] issuer ${config.issuer}`);
      console.log(`[broker] sqlite ${sqlitePath}`);
    },
  );

  let shuttingDown = false;
  const shutdown = (signal: NodeJS.Signals): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(pruneTimer);
    console.log(`[broker] ${signal} received; shutting down`);
    server.close((error) => {
      if (error !== undefined) {
        console.error("[broker] shutdown_failed", error.message);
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
