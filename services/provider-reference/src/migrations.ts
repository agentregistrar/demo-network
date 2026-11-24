/**
 * Reference Provider schema migrations.
 *
 * `0001_init` is embedded verbatim so the same migration runs on Cloudflare D1
 * and Node 22 built-in SQLite. `migrations/0001_init.sql` is the
 * human-readable copy; keep the two byte-equivalent in content.
 */
import type { Migration } from "@demo-network/sqlite";

const INIT_0001_SQL = `-- Reference Provider schema (Task 05). Timestamps are UTC epoch seconds; all
-- TTL columns are safe to compare with unixepoch() / Date.now() / 1000.

CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  broker_issuer TEXT NOT NULL,
  audience TEXT NOT NULL,
  agent_name TEXT NOT NULL,
  human_id TEXT NOT NULL,
  human_email TEXT NOT NULL,
  accepted_tos_version TEXT NOT NULL,
  accepted_tos_sha256 TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(broker_issuer, agent_id, audience)
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  token_prefix TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS jti_replays (
  jti TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  purpose TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS widgets (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  name TEXT NOT NULL,
  spec TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS receipt_outbox (
  id TEXT PRIMARY KEY,
  signup_token_jti TEXT NOT NULL UNIQUE,
  assertion_jti TEXT NOT NULL,
  account_id TEXT NOT NULL,
  broker_issuer TEXT NOT NULL,
  receipt_endpoint TEXT NOT NULL,
  signup_token TEXT NOT NULL,
  rp_attestation TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','in_flight','delivered','failed_terminal')),
  attempt_count INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  last_http_status INTEGER,
  last_error_code TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_approvals (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','denied')),
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS runtime_config (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  window_start INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_account_id ON sessions(account_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_jti_replays_created_at ON jti_replays(created_at);
CREATE INDEX IF NOT EXISTS idx_widgets_account_id ON widgets(account_id);
CREATE INDEX IF NOT EXISTS idx_receipt_outbox_due ON receipt_outbox(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_receipt_outbox_assertion ON receipt_outbox(assertion_jti);
CREATE INDEX IF NOT EXISTS idx_pending_approvals_lookup ON pending_approvals(account_id, agent_id, status);
CREATE INDEX IF NOT EXISTS idx_pending_approvals_expires_at ON pending_approvals(expires_at);
CREATE INDEX IF NOT EXISTS idx_rate_limits_window_start ON rate_limits(window_start);
`;

/** Ordered provider migrations applied by `applyMigrations`. */
export const providerMigrations: Migration[] = [
  { name: "0001_init", sql: INIT_0001_SQL },
];

/** Alias for callers that prefer the generic name. */
export { providerMigrations as migrations };
