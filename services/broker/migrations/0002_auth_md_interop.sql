ALTER TABLE sandbox_sessions ADD COLUMN last_authenticated_at INTEGER NOT NULL DEFAULT 0;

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
