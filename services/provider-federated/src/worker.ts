/**
 * Cloudflare Workers entrypoint.
 *
 * This module and everything it imports must stay free of Node built-ins so the
 * same provider app also deploys to D1. Node filesystem and SQLite access is
 * reachable only from `node.ts`.
 *
 * The scheduled handler runs every six hours (see `wrangler.example.jsonc`):
 * it force-renews the Broker Beta attestation, retries pending signup receipts,
 * and prunes 24-hour demo data.
 */
import {
  applyMigrations,
  createD1Adapter,
  type D1Database,
  type SqliteDb,
} from "@demo-network/sqlite";

import { createFederatedProviderApp } from "./app.ts";
import { ensureAttestation, sweepSignupReceipts } from "./attestation.ts";
import {
  loadFederatedConfig,
  nowEpochSeconds,
  type FederatedConfig,
  type FederatedEnv,
} from "./config.ts";
import { federatedProviderMigrations } from "./migrations.ts";
import { pruneExpiredData } from "./store.ts";

export interface Env extends FederatedEnv {
  DB: D1Database;
}

interface WorkerContext {
  waitUntil(promise: Promise<unknown>): void;
}

interface WorkerState {
  db: SqliteDb;
  config: FederatedConfig;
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
    await applyMigrations(db, federatedProviderMigrations);
    return { db, config: loadFederatedConfig(env) };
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
    const attested = await ensureAttestation(db, config, {
      force: true,
      throwOnFailure: true,
    });
    console.log(
      JSON.stringify({
        event: "provider-federated.attestation.refresh",
        jti: attested.claims.jti,
        expires_at: attested.claims.exp,
      }),
    );
  } catch (error) {
    console.error(
      "[provider-federated] attestation_refresh_failed",
      error instanceof Error ? error.message : String(error),
    );
  }

  try {
    const result = await sweepSignupReceipts(db, config, now);
    if (result.attempted > 0) {
      console.log(
        JSON.stringify({ event: "provider-federated.receipt.sweep", ...result }),
      );
    }
  } catch (error) {
    console.error(
      "[provider-federated] receipt_sweep_failed",
      error instanceof Error ? error.message : String(error),
    );
  }

  try {
    const counts = await pruneExpiredData(db, now);
    console.log(
      JSON.stringify({ event: "provider-federated.prune", ...counts }),
    );
  } catch (error) {
    console.error(
      "[provider-federated] prune_failed",
      error instanceof Error ? error.message : String(error),
    );
  }
}

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: WorkerContext,
  ): Promise<Response> {
    const { db, config } = await getState(env);
    const app = createFederatedProviderApp({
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
