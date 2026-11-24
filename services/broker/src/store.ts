/**
 * Typed SQLite row helpers. Every statement is parameterized; there is no ORM
 * and no transaction abstraction beyond `SqliteDb.batch`.
 */
import type { SqliteDb } from "@demo-network/sqlite";

export type ProviderStatus = "active" | "suspended" | "revoked";
export type AttestationMode = "broker" | "provider";

export interface BrokerKeyRow {
  kid: string;
  public_jwk: string;
  status: "active" | "retired";
  created_at: number;
}

export interface SandboxSessionRow {
  id: string;
  human_id: string;
  human_name: string;
  human_email: string;
  default_rp_policy: string;
  trusted_brokers_json: string;
  provider_policies_json: string;
  created_at: number;
  expires_at: number;
}

export interface SandboxAgentRow {
  id: string;
  session_id: string;
  name: string;
  email: string;
  harness: string;
  status: ProviderStatus;
  created_at: number;
  expires_at: number;
}

export interface TosAcceptanceRow {
  id: string;
  session_id: string;
  agent_id: string;
  provider_origin: string;
  audience: string;
  terms_url: string;
  terms_version: string;
  terms_sha256: string;
  accepted_at: number;
}

export interface ProviderRow {
  id: string;
  name: string;
  origin: string;
  audience: string;
  assurance_level: "domain" | "entity";
  attestation_mode: AttestationMode;
  status: ProviderStatus;
  origin_verify_token: string | null;
  origin_verified_at: number | null;
  api_key_hash: string | null;
  is_ephemeral: number;
  created_at: number;
  expires_at: number | null;
}

export interface ProviderKeyRow {
  id: string;
  provider_id: string;
  kid: string;
  public_key_x: string;
  purposes_json: string;
  status: string;
  created_at: number;
}

export interface AttestationRow {
  jti: string;
  provider_id: string;
  origin: string;
  audience: string;
  jws: string;
  status: ProviderStatus;
  issued_at: number;
  expires_at: number;
}

export interface AttestationWithProviderRow extends AttestationRow {
  provider_status: ProviderStatus;
}

export interface SignupReceiptRow {
  receipt_jti: string;
  assertion_jti: string;
  session_id: string | null;
  agent_id: string;
  provider_origin: string;
  audience: string;
  account_id: string;
  source: "rp_callback" | "rp_signed";
  attestation_jti: string | null;
  attestation_issuer: string | null;
  receipt_jws: string;
  created_at: number;
}

export interface AbuseReportRow {
  jti: string;
  provider_origin: string;
  agent_id: string;
  reason: string;
  summary: string | null;
  created_at: number;
}

export interface VirtualInboxRow {
  id: string;
  session_id: string;
  recipient: string;
  kind: string;
  subject: string;
  body: string;
  created_at: number;
}

export interface McpTokenRow {
  token_hash: string;
  session_id: string;
  agent_id: string;
  created_at: number;
  expires_at: number;
}

export interface RateLimitRow {
  bucket: string;
  count: number;
  window_start: number;
}

export interface PruneCounts {
  sandbox_sessions: number;
  sandbox_agents: number;
  mcp_tokens: number;
  virtual_inbox: number;
  ephemeral_providers: number;
  rate_limits: number;
}

export async function first<T>(
  db: SqliteDb,
  sql: string,
  params: unknown[] = [],
): Promise<T | null> {
  return db.queryOne<T>(sql, params);
}

export async function all<T>(
  db: SqliteDb,
  sql: string,
  params: unknown[] = [],
): Promise<T[]> {
  return db.query<T>(sql, params);
}

export async function run(
  db: SqliteDb,
  sql: string,
  params: unknown[] = [],
): Promise<number> {
  const result = await db.execute(sql, params);
  return result.changes;
}

/** True when the driver rejected a write for a UNIQUE constraint. */
export function isUniqueViolation(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /unique constraint failed/i.test(message);
}

// ---------------------------------------------------------------------------
// Broker signing keys
// ---------------------------------------------------------------------------

export async function listBrokerKeys(db: SqliteDb): Promise<BrokerKeyRow[]> {
  return all<BrokerKeyRow>(
    db,
    `SELECT * FROM broker_keys
      ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, created_at ASC`,
  );
}

export async function activeBrokerKeys(db: SqliteDb): Promise<BrokerKeyRow[]> {
  return all<BrokerKeyRow>(
    db,
    `SELECT * FROM broker_keys WHERE status = 'active'
      ORDER BY created_at DESC, kid ASC`,
  );
}

export async function brokerKeyByKid(
  db: SqliteDb,
  kid: string,
): Promise<BrokerKeyRow | null> {
  return first<BrokerKeyRow>(db, `SELECT * FROM broker_keys WHERE kid = ?`, [kid]);
}

export async function upsertBrokerKey(
  db: SqliteDb,
  row: BrokerKeyRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO broker_keys (kid, public_jwk, status, created_at)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(kid) DO UPDATE SET
       public_jwk = excluded.public_jwk,
       status = excluded.status`,
    [row.kid, row.public_jwk, row.status, row.created_at],
  );
}

export async function retireActiveBrokerKeysExcept(
  db: SqliteDb,
  kid: string,
): Promise<void> {
  await run(
    db,
    `UPDATE broker_keys SET status = 'retired'
      WHERE status = 'active' AND kid <> ?`,
    [kid],
  );
}

// ---------------------------------------------------------------------------
// Providers and provider keys
// ---------------------------------------------------------------------------

export async function providerByOrigin(
  db: SqliteDb,
  origin: string,
): Promise<ProviderRow | null> {
  return first<ProviderRow>(db, `SELECT * FROM providers WHERE origin = ?`, [
    origin,
  ]);
}

export async function providerByOriginAudience(
  db: SqliteDb,
  origin: string,
  audience: string,
): Promise<ProviderRow | null> {
  return first<ProviderRow>(
    db,
    `SELECT * FROM providers WHERE origin = ? AND audience = ?`,
    [origin, audience],
  );
}

export async function providerById(
  db: SqliteDb,
  id: string,
): Promise<ProviderRow | null> {
  return first<ProviderRow>(db, `SELECT * FROM providers WHERE id = ?`, [id]);
}

export async function providerByApiKeyHash(
  db: SqliteDb,
  apiKeyHash: string,
): Promise<ProviderRow | null> {
  return first<ProviderRow>(
    db,
    `SELECT * FROM providers WHERE api_key_hash = ?`,
    [apiKeyHash],
  );
}

export async function insertProvider(
  db: SqliteDb,
  provider: ProviderRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO providers
       (id, name, origin, audience, assurance_level, attestation_mode, status,
        origin_verify_token, origin_verified_at, api_key_hash, is_ephemeral,
        created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      provider.id,
      provider.name,
      provider.origin,
      provider.audience,
      provider.assurance_level,
      provider.attestation_mode,
      provider.status,
      provider.origin_verify_token,
      provider.origin_verified_at,
      provider.api_key_hash,
      provider.is_ephemeral,
      provider.created_at,
      provider.expires_at,
    ],
  );
}

export async function updateProviderBootstrap(
  db: SqliteDb,
  provider: ProviderRow,
): Promise<void> {
  await run(
    db,
    `UPDATE providers SET
       name = ?,
       audience = ?,
       assurance_level = ?,
       attestation_mode = ?,
       status = 'active',
       origin_verified_at = ?,
       api_key_hash = ?,
       is_ephemeral = 0,
       expires_at = NULL
     WHERE id = ?`,
    [
      provider.name,
      provider.audience,
      provider.assurance_level,
      provider.attestation_mode,
      provider.origin_verified_at,
      provider.api_key_hash,
      provider.id,
    ],
  );
}

export async function upsertProviderKey(
  db: SqliteDb,
  key: ProviderKeyRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO provider_keys
       (id, provider_id, kid, public_key_x, purposes_json, status, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(provider_id, kid) DO UPDATE SET
       public_key_x = excluded.public_key_x,
       purposes_json = excluded.purposes_json,
       status = excluded.status`,
    [
      key.id,
      key.provider_id,
      key.kid,
      key.public_key_x,
      key.purposes_json,
      key.status,
      key.created_at,
    ],
  );
}

export async function providerKeys(
  db: SqliteDb,
  providerId: string,
): Promise<ProviderKeyRow[]> {
  return all<ProviderKeyRow>(
    db,
    `SELECT * FROM provider_keys
      WHERE provider_id = ? AND status = 'active'
      ORDER BY created_at ASC, kid ASC`,
    [providerId],
  );
}

// ---------------------------------------------------------------------------
// Attestations
// ---------------------------------------------------------------------------

export async function insertAttestation(
  db: SqliteDb,
  attestation: AttestationRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO attestations
       (jti, provider_id, origin, audience, jws, status, issued_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      attestation.jti,
      attestation.provider_id,
      attestation.origin,
      attestation.audience,
      attestation.jws,
      attestation.status,
      attestation.issued_at,
      attestation.expires_at,
    ],
  );
}

export async function latestAttestation(
  db: SqliteDb,
  providerId: string,
): Promise<AttestationRow | null> {
  return first<AttestationRow>(
    db,
    `SELECT * FROM attestations
      WHERE provider_id = ?
      ORDER BY issued_at DESC, jti DESC LIMIT 1`,
    [providerId],
  );
}

export async function attestationByJti(
  db: SqliteDb,
  jti: string,
): Promise<AttestationRow | null> {
  return first<AttestationRow>(db, `SELECT * FROM attestations WHERE jti = ?`, [
    jti,
  ]);
}

export async function attestationWithProviderStatus(
  db: SqliteDb,
  jti: string,
): Promise<AttestationWithProviderRow | null> {
  return first<AttestationWithProviderRow>(
    db,
    `SELECT a.*, COALESCE(p.status, 'active') AS provider_status
       FROM attestations a
       LEFT JOIN providers p ON p.id = a.provider_id
      WHERE a.jti = ?`,
    [jti],
  );
}

// ---------------------------------------------------------------------------
// Receipts, abuse, inbox
// ---------------------------------------------------------------------------

export async function insertSignupReceipt(
  db: SqliteDb,
  receipt: SignupReceiptRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO signup_receipts
       (receipt_jti, assertion_jti, session_id, agent_id, provider_origin,
        audience, account_id, source, attestation_jti, attestation_issuer,
        receipt_jws, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      receipt.receipt_jti,
      receipt.assertion_jti,
      receipt.session_id,
      receipt.agent_id,
      receipt.provider_origin,
      receipt.audience,
      receipt.account_id,
      receipt.source,
      receipt.attestation_jti,
      receipt.attestation_issuer,
      receipt.receipt_jws,
      receipt.created_at,
    ],
  );
}

export async function signupReceiptByJti(
  db: SqliteDb,
  receiptJti: string,
): Promise<SignupReceiptRow | null> {
  return first<SignupReceiptRow>(
    db,
    `SELECT * FROM signup_receipts WHERE receipt_jti = ?`,
    [receiptJti],
  );
}

export async function insertAbuseReport(
  db: SqliteDb,
  report: AbuseReportRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO abuse_reports (jti, provider_origin, agent_id, reason, summary, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [
      report.jti,
      report.provider_origin,
      report.agent_id,
      report.reason,
      report.summary,
      report.created_at,
    ],
  );
}

export async function abuseReportByJti(
  db: SqliteDb,
  jti: string,
): Promise<AbuseReportRow | null> {
  return first<AbuseReportRow>(db, `SELECT * FROM abuse_reports WHERE jti = ?`, [
    jti,
  ]);
}

export async function sandboxAgentById(
  db: SqliteDb,
  agentId: string,
): Promise<SandboxAgentRow | null> {
  return first<SandboxAgentRow>(
    db,
    `SELECT * FROM sandbox_agents WHERE id = ?`,
    [agentId],
  );
}

export async function suspendSandboxAgent(
  db: SqliteDb,
  agentId: string,
): Promise<number> {
  return run(
    db,
    `UPDATE sandbox_agents SET status = 'suspended'
      WHERE id = ? AND status = 'active'`,
    [agentId],
  );
}

export async function insertVirtualInbox(
  db: SqliteDb,
  row: VirtualInboxRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO virtual_inbox
       (id, session_id, recipient, kind, subject, body, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [
      row.id,
      row.session_id,
      row.recipient,
      row.kind,
      row.subject,
      row.body,
      row.created_at,
    ],
  );
}

// ---------------------------------------------------------------------------
// TTL cleanup
// ---------------------------------------------------------------------------

/**
 * Removes disposable sandbox data whose TTL has elapsed and rate-limit windows
 * older than one hour. Orphaned agents, tokens, and inbox rows are removed when
 * their session no longer exists. Returns per-table deletion counts.
 */
export async function pruneExpiredSandboxData(
  db: SqliteDb,
  nowEpochSeconds: number,
): Promise<PruneCounts> {
  const sandboxSessions = await run(
    db,
    `DELETE FROM sandbox_sessions WHERE expires_at <= ?`,
    [nowEpochSeconds],
  );
  const sandboxAgents = await run(
    db,
    `DELETE FROM sandbox_agents
      WHERE expires_at <= ?
         OR session_id NOT IN (SELECT id FROM sandbox_sessions)`,
    [nowEpochSeconds],
  );
  const mcpTokens = await run(
    db,
    `DELETE FROM mcp_tokens
      WHERE expires_at <= ?
         OR session_id NOT IN (SELECT id FROM sandbox_sessions)`,
    [nowEpochSeconds],
  );
  const virtualInbox = await run(
    db,
    `DELETE FROM virtual_inbox
      WHERE session_id NOT IN (SELECT id FROM sandbox_sessions)`,
  );
  const ephemeralProviders = await run(
    db,
    `DELETE FROM providers
      WHERE is_ephemeral = 1
        AND expires_at IS NOT NULL
        AND expires_at <= ?`,
    [nowEpochSeconds],
  );
  const rateLimits = await run(
    db,
    `DELETE FROM rate_limits WHERE window_start < ?`,
    [nowEpochSeconds - 3_600],
  );

  return {
    sandbox_sessions: sandboxSessions,
    sandbox_agents: sandboxAgents,
    mcp_tokens: mcpTokens,
    virtual_inbox: virtualInbox,
    ephemeral_providers: ephemeralProviders,
    rate_limits: rateLimits,
  };
}
