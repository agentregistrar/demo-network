/**
 * Broker schema migrations.
 *
 * The `0001_init` SQL is embedded verbatim so the same migration runs on
 * Cloudflare D1 and Node 22 built-in SQLite. `migrations/0001_init.sql` is the
 * human-readable copy; keep the two byte-equivalent in content.
 */
import type { Migration } from "@demo-network/sqlite";

const INIT_0001_SQL = `-- Broker core schema (Task 03). Timestamps are UTC epoch seconds; all TTL
-- columns are safe to compare with unixepoch() / Date.now() / 1000.

CREATE TABLE IF NOT EXISTS broker_keys (
  kid TEXT PRIMARY KEY,
  public_jwk TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('active','retired')),
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sandbox_sessions (
  id TEXT PRIMARY KEY,
  human_id TEXT NOT NULL,
  human_name TEXT NOT NULL,
  human_email TEXT NOT NULL,
  default_rp_policy TEXT NOT NULL DEFAULT 'verify',
  trusted_brokers_json TEXT NOT NULL DEFAULT '[]',
  provider_policies_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sandbox_agents (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  harness TEXT NOT NULL DEFAULT 'sandbox-runner',
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tos_acceptances (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  provider_origin TEXT NOT NULL,
  audience TEXT NOT NULL,
  terms_url TEXT NOT NULL,
  terms_version TEXT NOT NULL,
  terms_sha256 TEXT NOT NULL,
  accepted_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  origin TEXT NOT NULL UNIQUE,
  audience TEXT NOT NULL UNIQUE,
  assurance_level TEXT NOT NULL DEFAULT 'domain',
  attestation_mode TEXT NOT NULL DEFAULT 'broker' CHECK(attestation_mode IN ('broker','provider')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked')),
  origin_verify_token TEXT,
  origin_verified_at INTEGER,
  api_key_hash TEXT,
  is_ephemeral INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER
);

CREATE TABLE IF NOT EXISTS provider_keys (
  id TEXT PRIMARY KEY,
  provider_id TEXT NOT NULL,
  kid TEXT NOT NULL,
  public_key_x TEXT NOT NULL,
  purposes_json TEXT NOT NULL DEFAULT '["receipt","abuse"]',
  status TEXT NOT NULL DEFAULT 'active',
  created_at INTEGER NOT NULL,
  UNIQUE(provider_id, kid)
);

CREATE TABLE IF NOT EXISTS attestations (
  jti TEXT PRIMARY KEY,
  provider_id TEXT NOT NULL,
  origin TEXT NOT NULL,
  audience TEXT NOT NULL,
  jws TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked')),
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS signup_receipts (
  receipt_jti TEXT PRIMARY KEY,
  assertion_jti TEXT NOT NULL,
  session_id TEXT,
  agent_id TEXT NOT NULL,
  provider_origin TEXT NOT NULL,
  audience TEXT NOT NULL,
  account_id TEXT NOT NULL,
  source TEXT NOT NULL CHECK(source IN ('rp_callback','rp_signed')),
  attestation_jti TEXT,
  attestation_issuer TEXT,
  receipt_jws TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS abuse_reports (
  jti TEXT PRIMARY KEY,
  provider_origin TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  summary TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS virtual_inbox (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  recipient TEXT NOT NULL,
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_tokens (
  token_hash TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  window_start INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_broker_keys_status ON broker_keys(status);
CREATE INDEX IF NOT EXISTS idx_sandbox_sessions_expires_at ON sandbox_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_sandbox_agents_session_id ON sandbox_agents(session_id);
CREATE INDEX IF NOT EXISTS idx_sandbox_agents_expires_at ON sandbox_agents(expires_at);
CREATE INDEX IF NOT EXISTS idx_tos_acceptances_session_id ON tos_acceptances(session_id);
CREATE INDEX IF NOT EXISTS idx_tos_acceptances_agent_id ON tos_acceptances(agent_id);
CREATE INDEX IF NOT EXISTS idx_providers_origin ON providers(origin);
CREATE INDEX IF NOT EXISTS idx_providers_expires_at ON providers(is_ephemeral, expires_at);
CREATE INDEX IF NOT EXISTS idx_provider_keys_provider_id ON provider_keys(provider_id);
CREATE INDEX IF NOT EXISTS idx_attestations_provider_id ON attestations(provider_id);
CREATE INDEX IF NOT EXISTS idx_attestations_expires_at ON attestations(expires_at);
CREATE INDEX IF NOT EXISTS idx_signup_receipts_assertion_jti ON signup_receipts(assertion_jti);
CREATE INDEX IF NOT EXISTS idx_signup_receipts_provider_origin ON signup_receipts(provider_origin);
CREATE INDEX IF NOT EXISTS idx_abuse_reports_provider_origin ON abuse_reports(provider_origin);
CREATE INDEX IF NOT EXISTS idx_virtual_inbox_session_id ON virtual_inbox(session_id);
CREATE INDEX IF NOT EXISTS idx_mcp_tokens_session_id ON mcp_tokens(session_id);
CREATE INDEX IF NOT EXISTS idx_mcp_tokens_expires_at ON mcp_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_rate_limits_window_start ON rate_limits(window_start);
`;

const AUTH_MD_0002_SQL = `ALTER TABLE sandbox_sessions ADD COLUMN last_authenticated_at INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS auth_md_approvals (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  origin TEXT NOT NULL,
  resource TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','approved','denied')),
  created_at INTEGER NOT NULL,
  approved_at INTEGER,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_md_assertions (
  jti TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  origin TEXT NOT NULL,
  resource TEXT NOT NULL,
  as_issuer TEXT NOT NULL,
  events_endpoint TEXT,
  tos_url TEXT,
  tos_sha256 TEXT,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_md_prospect_signals (
  id TEXT PRIMARY KEY,
  origin TEXT NOT NULL,
  resource TEXT,
  as_issuer TEXT,
  identity_types_json TEXT NOT NULL,
  supports_id_jag INTEGER NOT NULL DEFAULT 0,
  events_supported_json TEXT NOT NULL DEFAULT '[]',
  detected_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_md_approvals_session_origin ON auth_md_approvals(session_id, origin);
CREATE INDEX IF NOT EXISTS idx_auth_md_assertions_agent_id ON auth_md_assertions(agent_id);
CREATE INDEX IF NOT EXISTS idx_auth_md_assertions_session_issuer ON auth_md_assertions(session_id, as_issuer);
`;

/** Ordered broker migrations applied by `applyMigrations`. */
export const brokerMigrations: Migration[] = [
  { name: "0001_init", sql: INIT_0001_SQL },
  { name: "0002_auth_md_interop", sql: AUTH_MD_0002_SQL },
];

/** Alias for callers that prefer the generic name. */
export { brokerMigrations as migrations };
