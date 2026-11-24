/**
 * Node 22 local-development entrypoint.
 *
 * Opens `SQLITE_PATH` (default `./data/provider-unverified.sqlite`), applies
 * migrations, prunes 24-hour demo data hourly, and serves the same Hono app as
 * the Worker. There is no signing key and no broker account.
 *
 * Node 22 strips TypeScript types but cannot evaluate the shared `demo-ui`
 * `.tsx` layout. Local development therefore registers a synchronous ESM hook
 * that transpiles `.tsx` with the repository's existing TypeScript dev
 * dependency. Workers never execute this file.
 */
import { mkdirSync, readFileSync } from "node:fs";
import { createRequire, registerHooks } from "node:module";
import { dirname, resolve } from "node:path";

import { serve } from "@hono/node-server";

import {
  applyMigrations,
  createNodeSqliteAdapter,
} from "@demo-network/sqlite/node";

import { loadUnverifiedConfig, nowEpochSeconds } from "./config.ts";
import { unverifiedProviderMigrations } from "./migrations.ts";

const HOUR_MS = 60 * 60 * 1_000;
const DEFAULT_PORT = 4113;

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
    // Node 22 built-in .env loader; existing environment variables win.
    process.loadEnvFile(resolve(process.cwd(), ".env"));
  } catch {
    // No .env file: use the process environment as-is.
  }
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
  const { createUnverifiedProviderApp } = await import("./app.ts");

  const config = loadUnverifiedConfig(process.env);
  const sqlitePath = resolve(
    process.cwd(),
    process.env.SQLITE_PATH?.trim() || "./data/provider-unverified.sqlite",
  );
  mkdirSync(dirname(sqlitePath), { recursive: true });

  const db = createNodeSqliteAdapter(sqlitePath);
  await applyMigrations(db, unverifiedProviderMigrations);

  const app = createUnverifiedProviderApp({ ...config, db });

  const runPrune = async (): Promise<void> => {
    const now = nowEpochSeconds();
    const cutoff = now - 86_400;
    try {
      const jti = await db.execute(
        "DELETE FROM jti_replays WHERE created_at <= ?",
        [cutoff],
      );
      const accounts = await db.execute(
        "DELETE FROM accounts WHERE created_at <= ?",
        [cutoff],
      );
      console.log(
        JSON.stringify({
          event: "provider-unverified.prune",
          accounts: accounts.changes,
          jti_replays: jti.changes,
        }),
      );
    } catch (error) {
      console.error(
        "[provider-unverified] prune_failed",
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
        `[provider-unverified] ${config.providerName} listening on http://127.0.0.1:${info.port}`,
      );
      console.log(`[provider-unverified] origin ${config.origin}`);
      console.log(`[provider-unverified] broker ${config.brokerIssuer}`);
      console.log(`[provider-unverified] sqlite ${sqlitePath}`);
    },
  );

  let shuttingDown = false;
  const shutdown = (signal: NodeJS.Signals): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(pruneTimer);
    console.log(`[provider-unverified] ${signal} received; shutting down`);
    server.close((error) => {
      if (error !== undefined) {
        console.error("[provider-unverified] shutdown_failed", error.message);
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
