/**
 * Cloudflare Workers entrypoint.
 *
 * This module and everything it imports must stay free of Node built-ins so the
 * same provider app also deploys to D1. Node filesystem and SQLite access is
 * reachable only from `node.ts`.
 */
import {
  applyMigrations,
  createD1Adapter,
  type D1Database,
  type SqliteDb,
} from "@demo-network/sqlite";

import { createProviderApp } from "./app.ts";
import {
  loadProviderConfig,
  nowEpochSeconds,
  type ProviderConfig,
  type ProviderEnv,
} from "./config.ts";
import { providerMigrations } from "./migrations.ts";
import { sweepOutbox } from "./receipt-outbox.ts";
import { pruneExpiredData } from "./store.ts";

export interface Env extends ProviderEnv {
  DB: D1Database;
}

interface WorkerContext {
  waitUntil(promise: Promise<unknown>): void;
}

interface WorkerState {
  db: SqliteDb;
  config: ProviderConfig;
}

/**
 * One adapter, migration pass, and config per D1 binding in this isolate. The
 * D1 binding object is stable across requests; the adapter is not.
 */
const stateCache = new WeakMap<object, Promise<WorkerState>>();

function getState(env: Env): Promise<WorkerState> {
  const binding = env.DB;
  const cached = stateCache.get(binding);
  if (cached !== undefined) return cached;

  const pending = (async (): Promise<WorkerState> => {
    const db = createD1Adapter(binding);
    await applyMigrations(db, providerMigrations);
    return { db, config: loadProviderConfig(env) };
  })().catch((error: unknown) => {
    // Allow a later request to retry after a transient D1 or config failure.
    stateCache.delete(binding);
    throw error;
  });

  stateCache.set(binding, pending);
  return pending;
}

async function runScheduled(env: Env): Promise<void> {
  const { db, config } = await getState(env);
  const now = nowEpochSeconds();

  try {
    const result = await sweepOutbox(db, config, now);
    if (result.attempted > 0) {
      console.log(JSON.stringify({ event: "provider.outbox.sweep", ...result }));
    }
  } catch (error) {
    console.error(
      "[provider] outbox_sweep_failed",
      error instanceof Error ? error.message : String(error),
    );
  }

  // The cron runs every five minutes; prune once per hour at the top of the hour.
  if (new Date().getUTCMinutes() < 5) {
    try {
      const counts = await pruneExpiredData(db, now);
      console.log(JSON.stringify({ event: "provider.prune", ...counts }));
    } catch (error) {
      console.error(
        "[provider] prune_failed",
        error instanceof Error ? error.message : String(error),
      );
    }
  }
}

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: WorkerContext,
  ): Promise<Response> {
    const { db, config } = await getState(env);
    const app = createProviderApp({
      ...config,
      db,
      background: (promise) => ctx.waitUntil(promise),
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
