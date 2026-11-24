/**
 * Cloudflare Workers entrypoint.
 *
 * This module and everything it imports stay free of Node built-ins so the
 * same app deploys to D1. Node filesystem and SQLite access is reachable only
 * from `node.ts`.
 *
 * The hourly cron prunes accounts and assertion replays older than 24 hours.
 */
import {
  applyMigrations,
  createD1Adapter,
  type D1Database,
  type SqliteDb,
} from "@demo-network/sqlite";

import { createUnverifiedProviderApp } from "./app.ts";
import {
  loadUnverifiedConfig,
  nowEpochSeconds,
  type UnverifiedConfig,
  type UnverifiedEnv,
} from "./config.ts";
import { unverifiedProviderMigrations } from "./migrations.ts";

export interface Env extends UnverifiedEnv {
  DB: D1Database;
}

interface WorkerContext {
  waitUntil(promise: Promise<unknown>): void;
}

interface WorkerState {
  db: SqliteDb;
  config: UnverifiedConfig;
}

const stateCache = new WeakMap<object, Promise<WorkerState>>();

function getState(env: Env): Promise<WorkerState> {
  const binding = env.DB;
  const cached = stateCache.get(binding);
  if (cached !== undefined) return cached;

  const pending = (async (): Promise<WorkerState> => {
    const db = createD1Adapter(binding);
    await applyMigrations(db, unverifiedProviderMigrations);
    return { db, config: loadUnverifiedConfig(env) };
  })().catch((error: unknown) => {
    stateCache.delete(binding);
    throw error;
  });

  stateCache.set(binding, pending);
  return pending;
}

async function prune(db: SqliteDb, now: number): Promise<Record<string, number>> {
  const cutoff = now - 86_400;
  const jti = await db.execute(
    "DELETE FROM jti_replays WHERE created_at <= ?",
    [cutoff],
  );
  const accounts = await db.execute(
    "DELETE FROM accounts WHERE created_at <= ?",
    [cutoff],
  );
  return { accounts: accounts.changes, jti_replays: jti.changes };
}

async function runScheduled(env: Env): Promise<void> {
  const { db } = await getState(env);
  try {
    const counts = await prune(db, nowEpochSeconds());
    console.log(
      JSON.stringify({ event: "provider-unverified.prune", ...counts }),
    );
  } catch (error) {
    console.error(
      "[provider-unverified] prune_failed",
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
    return createUnverifiedProviderApp({ ...config, db }).fetch(request);
  },

  async scheduled(
    _event: unknown,
    env: Env,
    ctx: WorkerContext,
  ): Promise<void> {
    ctx.waitUntil(runScheduled(env));
  },
};
