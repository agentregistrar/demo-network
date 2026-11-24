/**
 * Minimal unverified provider schema migrations.
 *
 * `0001_init` is embedded verbatim so the same migration runs on Cloudflare D1
 * and Node 22 built-in SQLite. `migrations/0001_init.sql` is the
 * human-readable copy; keep the two byte-equivalent in content.
 */
import type { Migration } from "@demo-network/sqlite";

const INIT_0001_SQL = `-- Minimal unverified provider schema (Task 06). Timestamps are UTC epoch
-- seconds; the hourly prune removes rows older than 24 hours.

CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  broker_issuer TEXT NOT NULL,
  audience TEXT NOT NULL,
  agent_name TEXT NOT NULL,
  human_email TEXT NOT NULL,
  accepted_tos_version TEXT NOT NULL,
  accepted_tos_sha256 TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(broker_issuer, agent_id, audience)
);

CREATE TABLE IF NOT EXISTS jti_replays (
  jti TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  purpose TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_accounts_created_at ON accounts(created_at);
CREATE INDEX IF NOT EXISTS idx_jti_replays_created_at ON jti_replays(created_at);
`;

/** Ordered provider migrations applied by `applyMigrations`. */
export const unverifiedProviderMigrations: Migration[] = [
  { name: "0001_init", sql: INIT_0001_SQL },
];

/** Alias for callers that prefer the generic name. */
export { unverifiedProviderMigrations as migrations };
