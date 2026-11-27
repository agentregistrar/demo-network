/**
 * Cloudflare Workers entrypoint for `provider-authmd`.
 *
 * This module and everything it imports must stay free of `node:*` imports.
 */
import {
  applyMigrations,
  createD1Adapter,
  type D1Database,
  type SqliteDb,
} from "@demo-network/sqlite";

import { createAuthMdProviderApp } from "./app.ts";
import {
  loadAuthMdProviderConfig,
  nowEpochSeconds,
  type ProviderAuthMdConfig,
  type ProviderAuthMdEnv,
} from "./config.ts";
import { providerAuthMdMigrations } from "./migrations.ts";
import { pruneExpiredData } from "./store.ts";

export interface Env extends ProviderAuthMdEnv {
  DB: D1Database;
}

interface WorkerContext {
  waitUntil(promise: Promise<unknown>): void;
}

interface WorkerState {
  db: SqliteDb;
  config: ProviderAuthMdConfig;
}

const stateCache = new WeakMap<object, Promise<WorkerState>>();

function getState(env: Env): Promise<WorkerState> {
  const binding = env.DB;
  const cached = stateCache.get(binding);
  if (cached !== undefined) return cached;

  const pending = (async (): Promise<WorkerState> => {
    const db = createD1Adapter(binding);
    await applyMigrations(db, providerAuthMdMigrations);
    return { db, config: loadAuthMdProviderConfig(env) };
  })().catch((error: unknown) => {
    stateCache.delete(binding);
    throw error;
  });

  stateCache.set(binding, pending);
  return pending;
}

async function runScheduled(env: Env): Promise<void> {
  const { db } = await getState(env);
  try {
    const counts = await pruneExpiredData(db, nowEpochSeconds());
    console.log(JSON.stringify({ event: "provider_authmd.prune", ...counts }));
  } catch (error) {
    console.error(
      "[provider-authmd] prune_failed",
      error instanceof Error ? error.message : String(error),
    );
  }
}

export default {
  async fetch(
    request: Request,
    env: Env,
    _ctx: WorkerContext,
  ): Promise<Response> {
    const { db, config } = await getState(env);
    const app = createAuthMdProviderApp({
      ...config,
      db,
    });
    return app.fetch(request);
  },

  async scheduled(
    _event: unknown,
    env: Env,
    ctx: WorkerContext,
  ): Promise<void> {
    ctx.waitUntil(runScheduled(env));
  },
};
