/**
 * Auth.md Provider schema migrations.
 *
 * `0001_init` is embedded verbatim so the same migration runs on Cloudflare D1
 * and Node 22 built-in SQLite. `migrations/0001_init.sql` is the
 * human-readable copy; keep the two byte-equivalent in content.
 */
import type { Migration } from "@demo-network/sqlite";

const INIT_0001_SQL = `-- Auth.md v0.6.0 provider schema. Timestamps are UTC epoch seconds; all TTL
-- columns are safe to compare with unixepoch() / Date.now() / 1000.

CREATE TABLE IF NOT EXISTS runtime_config (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  email_verified INTEGER NOT NULL DEFAULT 1,
  name TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS delegations (
  iss TEXT NOT NULL,
  sub TEXT NOT NULL,
  user_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (iss, sub)
);

CREATE TABLE IF NOT EXISTS registrations (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('id_jag','service_auth','anonymous')),
  status TEXT NOT NULL CHECK(status IN ('ready','pending_claim','claimed','revoked','expired')),
  user_id TEXT,
  iss TEXT,
  sub TEXT,
  aud TEXT,
  login_hint TEXT,
  claim_token_hash TEXT UNIQUE,
  claim_view_token_hash TEXT UNIQUE,
  user_code TEXT,
  claim_expires_at INTEGER,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS access_tokens (
  token_hash TEXT PRIMARY KEY,
  registration_id TEXT NOT NULL,
  user_id TEXT,
  scopes_json TEXT NOT NULL,
  source TEXT NOT NULL,
  iss TEXT,
  sub TEXT,
  aud TEXT,
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS used_jtis (
  jti TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_delegations_user_id ON delegations(user_id);
CREATE INDEX IF NOT EXISTS idx_registrations_user_id ON registrations(user_id);
CREATE INDEX IF NOT EXISTS idx_registrations_iss_sub ON registrations(iss, sub);
CREATE INDEX IF NOT EXISTS idx_registrations_expires_at ON registrations(expires_at);
CREATE INDEX IF NOT EXISTS idx_access_tokens_registration_id ON access_tokens(registration_id);
CREATE INDEX IF NOT EXISTS idx_access_tokens_iss_sub ON access_tokens(iss, sub);
CREATE INDEX IF NOT EXISTS idx_access_tokens_expires_at ON access_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_used_jtis_expires_at ON used_jtis(expires_at);
`;

/** Ordered provider migrations applied by `applyMigrations`. */
export const providerAuthMdMigrations: Migration[] = [
  { name: "0001_init", sql: INIT_0001_SQL },
];

/** Alias for callers that prefer the generic name. */
export { providerAuthMdMigrations as migrations };
