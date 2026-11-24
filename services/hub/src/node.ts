/**
 * Node 22 local-development entrypoint for the Demo Hub.
 *
 * Node can strip TypeScript types but cannot evaluate the shared `demo-ui`
 * `.tsx` layout, so this entrypoint registers a synchronous ESM hook that
 * transpiles `.tsx` with the repository's TypeScript dev dependency before the
 * Hono app is imported. This is the only Hub module allowed to import Node
 * built-ins. The Hub is stateless, so there is no database or background timer.
 */
import { readFileSync } from "node:fs";
import { createRequire, registerHooks } from "node:module";
import { resolve } from "node:path";

import { serve } from "@hono/node-server";

import { loadHubConfig } from "./config.ts";

const DEFAULT_PORT = 4100;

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
  const { createHubApp } = await import("./app.ts");

  const config = loadHubConfig(process.env);
  const app = createHubApp(config);

  const server = serve(
    {
      fetch: app.fetch,
      port: readPort(),
    },
    (info) => {
      console.log(`[hub] listening on http://127.0.0.1:${info.port}`);
      console.log(`[hub] origin ${config.origin}`);
      console.log(`[hub] alpha ${config.alpha}`);
      console.log(`[hub] beta ${config.beta}`);
      console.log(`[hub] directory ${config.rpDirectory}`);
      console.log(`[hub] reference ${config.reference}`);
      console.log(`[hub] federated ${config.federated}`);
      console.log(`[hub] unverified ${config.unverified}`);
      console.log(
        `[hub] admin token ${config.adminToken === null ? "not configured" : "configured"}`,
      );
    },
  );

  let shuttingDown = false;
  const shutdown = (signal: NodeJS.Signals): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[hub] ${signal} received; shutting down`);
    server.close((error) => {
      if (error !== undefined) {
        console.error("[hub] shutdown_failed", error.message);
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
