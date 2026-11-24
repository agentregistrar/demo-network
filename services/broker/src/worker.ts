/**
 * Cloudflare Workers entrypoint.
 *
 * This module and everything it imports must stay free of Node built-ins so the
 * same broker app also deploys to D1. Node filesystem and SQLite access is
 * reachable only from `node.ts`.
 */
import {
  applyMigrations,
  createD1Adapter,
  type D1Database,
  type SqliteDb,
} from "@demo-network/sqlite";

import { createBrokerApp } from "./app.ts";
import { loadBrokerConfig, type BrokerEnv } from "./config.ts";
import { brokerMigrations } from "./migrations.ts";
import { pruneExpiredSandboxData } from "./store.ts";

export interface Env extends BrokerEnv {
  DB: D1Database;
}

interface WorkerContext {
  waitUntil(promise: Promise<unknown>): void;
}

interface WorkerState {
  db: SqliteDb;
  app: ReturnType<typeof createBrokerApp>;
}

/**
 * One adapter, migration pass, and Hono app per D1 binding in this isolate.
 * The D1 binding object is stable across requests; the adapter is not.
 */
const stateCache = new WeakMap<object, Promise<WorkerState>>();

function getState(env: Env): Promise<WorkerState> {
  const binding = env.DB;
  const cached = stateCache.get(binding);
  if (cached !== undefined) return cached;

  const pending = (async (): Promise<WorkerState> => {
    const db = createD1Adapter(binding);
    await applyMigrations(db, brokerMigrations);
    const config = loadBrokerConfig(env);
    return { db, app: createBrokerApp({ ...config, db }) };
  })().catch((error: unknown) => {
    // Allow a later request to retry after a transient D1 or config failure.
    stateCache.delete(binding);
    throw error;
  });

  stateCache.set(binding, pending);
  return pending;
}

async function prune(env: Env): Promise<void> {
  const { db } = await getState(env);
  const counts = await pruneExpiredSandboxData(db, Math.floor(Date.now() / 1_000));
  console.log(JSON.stringify({ event: "broker.prune", ...counts }));
}

export default {
  async fetch(
    request: Request,
    env: Env,
    _ctx: WorkerContext,
  ): Promise<Response> {
    const { app } = await getState(env);
    return app.fetch(request);
  },

  async scheduled(
    _event: unknown,
    env: Env,
    ctx: WorkerContext,
  ): Promise<void> {
    ctx.waitUntil(prune(env));
  },
};
