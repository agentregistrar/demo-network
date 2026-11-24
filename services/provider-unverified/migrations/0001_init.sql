-- Minimal unverified provider schema (Task 06). Timestamps are UTC epoch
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
