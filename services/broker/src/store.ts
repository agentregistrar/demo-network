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
  last_authenticated_at: number;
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

export type AuthMdApprovalStatus = "pending" | "approved" | "denied";

export interface AuthMdApprovalRow {
  id: string;
  session_id: string;
  origin: string;
  resource: string;
  status: AuthMdApprovalStatus;
  created_at: number;
  approved_at: number | null;
  expires_at: number;
}

export interface AuthMdAssertionRow {
  jti: string;
  session_id: string;
  agent_id: string;
  origin: string;
  resource: string;
  as_issuer: string;
  events_endpoint: string | null;
  tos_url: string | null;
  tos_sha256: string | null;
  revoked_at: number | null;
  created_at: number;
}

export interface AuthMdProspectSignalRow {
  id: string;
  origin: string;
  resource: string | null;
  as_issuer: string | null;
  identity_types_json: string;
  supports_id_jag: number;
  events_supported_json: string;
  detected_at: number;
}

export interface PruneCounts {
  sandbox_sessions: number;
  sandbox_agents: number;
  mcp_tokens: number;
  virtual_inbox: number;
  tos_acceptances: number;
  auth_md_approvals: number;
  auth_md_assertions: number;
  ephemeral_providers: number;
  provider_keys: number;
  attestations: number;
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

export async function retireBrokerKey(
  db: SqliteDb,
  kid: string,
): Promise<void> {
  await run(
    db,
    `UPDATE broker_keys SET status = 'retired'
      WHERE kid = ? AND status = 'active'`,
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

export async function providerByAudience(
  db: SqliteDb,
  audience: string,
): Promise<ProviderRow | null> {
  return first<ProviderRow>(db, `SELECT * FROM providers WHERE audience = ?`, [
    audience,
  ]);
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

/** Marks an ephemeral provider's origin as verified. */
export async function updateProviderOriginVerified(
  db: SqliteDb,
  providerId: string,
  verifiedAt: number,
): Promise<void> {
  await run(
    db,
    `UPDATE providers SET origin_verified_at = ? WHERE id = ?`,
    [verifiedAt, providerId],
  );
}

/** Stores the SHA-256 hash of a provider-managed API key. */
export async function updateProviderApiKeyHash(
  db: SqliteDb,
  providerId: string,
  apiKeyHash: string,
): Promise<void> {
  await run(
    db,
    `UPDATE providers SET api_key_hash = ? WHERE id = ?`,
    [apiKeyHash, providerId],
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

export async function sandboxSessionById(
  db: SqliteDb,
  sessionId: string,
): Promise<SandboxSessionRow | null> {
  return first<SandboxSessionRow>(
    db,
    `SELECT * FROM sandbox_sessions WHERE id = ?`,
    [sessionId],
  );
}

export async function insertSandboxSession(
  db: SqliteDb,
  session: SandboxSessionRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO sandbox_sessions
       (id, human_id, human_name, human_email, default_rp_policy,
        trusted_brokers_json, provider_policies_json, created_at, expires_at,
        last_authenticated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      session.id,
      session.human_id,
      session.human_name,
      session.human_email,
      session.default_rp_policy,
      session.trusted_brokers_json,
      session.provider_policies_json,
      session.created_at,
      session.expires_at,
      session.last_authenticated_at,
    ],
  );
}

export async function updateSandboxSessionAuthTime(
  db: SqliteDb,
  sessionId: string,
  authTime: number,
): Promise<void> {
  await run(
    db,
    `UPDATE sandbox_sessions SET last_authenticated_at = ? WHERE id = ?`,
    [authTime, sessionId],
  );
}

export async function updateSandboxSessionPolicy(
  db: SqliteDb,
  sessionId: string,
  policy: Pick<
    SandboxSessionRow,
    "default_rp_policy" | "trusted_brokers_json" | "provider_policies_json"
  >,
): Promise<void> {
  await run(
    db,
    `UPDATE sandbox_sessions SET
       default_rp_policy = ?,
       trusted_brokers_json = ?,
       provider_policies_json = ?
     WHERE id = ?`,
    [
      policy.default_rp_policy,
      policy.trusted_brokers_json,
      policy.provider_policies_json,
      sessionId,
    ],
  );
}

export async function sandboxAgentsBySession(
  db: SqliteDb,
  sessionId: string,
): Promise<SandboxAgentRow[]> {
  return all<SandboxAgentRow>(
    db,
    `SELECT * FROM sandbox_agents WHERE session_id = ?
      ORDER BY created_at ASC, id ASC`,
    [sessionId],
  );
}

export async function firstSandboxAgentBySession(
  db: SqliteDb,
  sessionId: string,
): Promise<SandboxAgentRow | null> {
  return first<SandboxAgentRow>(
    db,
    `SELECT * FROM sandbox_agents WHERE session_id = ?
      ORDER BY created_at ASC, id ASC LIMIT 1`,
    [sessionId],
  );
}

export async function insertSandboxAgent(
  db: SqliteDb,
  agent: SandboxAgentRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO sandbox_agents
       (id, session_id, name, email, harness, status, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      agent.id,
      agent.session_id,
      agent.name,
      agent.email,
      agent.harness,
      agent.status,
      agent.created_at,
      agent.expires_at,
    ],
  );
}

export async function updateSandboxAgentStatus(
  db: SqliteDb,
  agentId: string,
  status: ProviderStatus,
): Promise<number> {
  return run(db, `UPDATE sandbox_agents SET status = ? WHERE id = ?`, [
    status,
    agentId,
  ]);
}

export async function insertTosAcceptance(
  db: SqliteDb,
  acceptance: TosAcceptanceRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO tos_acceptances
       (id, session_id, agent_id, provider_origin, audience, terms_url,
        terms_version, terms_sha256, accepted_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      acceptance.id,
      acceptance.session_id,
      acceptance.agent_id,
      acceptance.provider_origin,
      acceptance.audience,
      acceptance.terms_url,
      acceptance.terms_version,
      acceptance.terms_sha256,
      acceptance.accepted_at,
    ],
  );
}

export async function tosAcceptancesBySession(
  db: SqliteDb,
  sessionId: string,
): Promise<TosAcceptanceRow[]> {
  return all<TosAcceptanceRow>(
    db,
    `SELECT * FROM tos_acceptances WHERE session_id = ?
      ORDER BY accepted_at DESC, id DESC`,
    [sessionId],
  );
}

export async function signupReceiptsBySession(
  db: SqliteDb,
  sessionId: string,
): Promise<SignupReceiptRow[]> {
  return all<SignupReceiptRow>(
    db,
    `SELECT * FROM signup_receipts WHERE session_id = ?
      ORDER BY created_at DESC, receipt_jti DESC`,
    [sessionId],
  );
}

export async function signupReceiptsByProviderOrigin(
  db: SqliteDb,
  providerOrigin: string,
): Promise<SignupReceiptRow[]> {
  return all<SignupReceiptRow>(
    db,
    `SELECT * FROM signup_receipts WHERE provider_origin = ?
      ORDER BY created_at DESC, receipt_jti DESC`,
    [providerOrigin],
  );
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

export async function virtualInboxBySession(
  db: SqliteDb,
  sessionId: string,
  limit: number,
): Promise<VirtualInboxRow[]> {
  return all<VirtualInboxRow>(
    db,
    `SELECT * FROM virtual_inbox WHERE session_id = ?
      ORDER BY created_at DESC, id DESC LIMIT ?`,
    [sessionId, limit],
  );
}

export async function countVirtualInboxBySession(
  db: SqliteDb,
  sessionId: string,
): Promise<number> {
  const row = await first<{ count: number }>(
    db,
    `SELECT COUNT(*) AS count FROM virtual_inbox WHERE session_id = ?`,
    [sessionId],
  );
  return row?.count ?? 0;
}

// ---------------------------------------------------------------------------
// Auth.md approvals, assertions, and prospect signals
// ---------------------------------------------------------------------------

export async function insertAuthMdApproval(
  db: SqliteDb,
  row: AuthMdApprovalRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO auth_md_approvals
       (id, session_id, origin, resource, status, created_at, approved_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      row.id,
      row.session_id,
      row.origin,
      row.resource,
      row.status,
      row.created_at,
      row.approved_at,
      row.expires_at,
    ],
  );
}

export async function authMdApprovalById(
  db: SqliteDb,
  id: string,
): Promise<AuthMdApprovalRow | null> {
  return first<AuthMdApprovalRow>(
    db,
    `SELECT * FROM auth_md_approvals WHERE id = ?`,
    [id],
  );
}

export async function latestApprovedAuthMdOrigin(
  db: SqliteDb,
  sessionId: string,
  origin: string,
  nowEpoch: number,
): Promise<AuthMdApprovalRow | null> {
  return first<AuthMdApprovalRow>(
    db,
    `SELECT * FROM auth_md_approvals
      WHERE session_id = ?
        AND origin = ?
        AND status = 'approved'
        AND expires_at > ?
      ORDER BY approved_at DESC, created_at DESC, id DESC LIMIT 1`,
    [sessionId, origin, nowEpoch],
  );
}

export async function updateAuthMdApprovalStatus(
  db: SqliteDb,
  id: string,
  status: AuthMdApprovalStatus,
  approvedAt: number | null,
): Promise<number> {
  return run(
    db,
    `UPDATE auth_md_approvals SET status = ?, approved_at = ? WHERE id = ?`,
    [status, approvedAt, id],
  );
}

export async function insertAuthMdAssertion(
  db: SqliteDb,
  row: AuthMdAssertionRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO auth_md_assertions
       (jti, session_id, agent_id, origin, resource, as_issuer, events_endpoint,
        tos_url, tos_sha256, revoked_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      row.jti,
      row.session_id,
      row.agent_id,
      row.origin,
      row.resource,
      row.as_issuer,
      row.events_endpoint,
      row.tos_url,
      row.tos_sha256,
      row.revoked_at,
      row.created_at,
    ],
  );
}

export async function activeAuthMdAssertionsByAgent(
  db: SqliteDb,
  agentId: string,
): Promise<AuthMdAssertionRow[]> {
  return all<AuthMdAssertionRow>(
    db,
    `SELECT * FROM auth_md_assertions
      WHERE agent_id = ? AND revoked_at IS NULL
      ORDER BY created_at DESC, jti DESC`,
    [agentId],
  );
}

export async function countOtherActiveAgentsForAuthMdService(
  db: SqliteDb,
  sessionId: string,
  excludeAgentId: string,
  asIssuer: string,
  eventsEndpoint: string | null,
): Promise<number> {
  const sql =
    eventsEndpoint === null
      ? `SELECT COUNT(DISTINCT a.agent_id) AS count
           FROM auth_md_assertions a
           JOIN sandbox_agents sa ON sa.id = a.agent_id
          WHERE a.session_id = ?
            AND a.agent_id <> ?
            AND a.as_issuer = ?
            AND a.events_endpoint IS NULL
            AND a.revoked_at IS NULL
            AND sa.status = 'active'`
      : `SELECT COUNT(DISTINCT a.agent_id) AS count
           FROM auth_md_assertions a
           JOIN sandbox_agents sa ON sa.id = a.agent_id
          WHERE a.session_id = ?
            AND a.agent_id <> ?
            AND a.as_issuer = ?
            AND a.events_endpoint = ?
            AND a.revoked_at IS NULL
            AND sa.status = 'active'`;
  const params =
    eventsEndpoint === null
      ? [sessionId, excludeAgentId, asIssuer]
      : [sessionId, excludeAgentId, asIssuer, eventsEndpoint];
  const row = await first<{ count: number }>(db, sql, params);
  return row?.count ?? 0;
}

export async function markAuthMdAssertionsRevoked(
  db: SqliteDb,
  agentId: string,
  asIssuer: string,
  revokedAt: number,
): Promise<number> {
  return run(
    db,
    `UPDATE auth_md_assertions SET revoked_at = ?
      WHERE agent_id = ? AND as_issuer = ? AND revoked_at IS NULL`,
    [revokedAt, agentId, asIssuer],
  );
}

export async function insertAuthMdProspectSignal(
  db: SqliteDb,
  row: AuthMdProspectSignalRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO auth_md_prospect_signals
       (id, origin, resource, as_issuer, identity_types_json, supports_id_jag,
        events_supported_json, detected_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      row.id,
      row.origin,
      row.resource,
      row.as_issuer,
      row.identity_types_json,
      row.supports_id_jag,
      row.events_supported_json,
      row.detected_at,
    ],
  );
}

export async function listAuthMdProspectSignals(
  db: SqliteDb,
  limit: number,
): Promise<AuthMdProspectSignalRow[]> {
  return all<AuthMdProspectSignalRow>(
    db,
    `SELECT * FROM auth_md_prospect_signals
      ORDER BY detected_at DESC, id DESC LIMIT ?`,
    [limit],
  );
}

// ---------------------------------------------------------------------------
// MCP tokens and rate limits
// ---------------------------------------------------------------------------

export async function insertMcpToken(
  db: SqliteDb,
  token: McpTokenRow,
): Promise<void> {
  await run(
    db,
    `INSERT INTO mcp_tokens (token_hash, session_id, agent_id, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?)`,
    [token.token_hash, token.session_id, token.agent_id, token.created_at, token.expires_at],
  );
}

export async function mcpTokenByHash(
  db: SqliteDb,
  tokenHash: string,
): Promise<McpTokenRow | null> {
  return first<McpTokenRow>(
    db,
    `SELECT * FROM mcp_tokens WHERE token_hash = ?`,
    [tokenHash],
  );
}

export interface RateLimitOutcome {
  allowed: boolean;
  count: number;
  remaining: number;
  reset_at: number;
}

/**
 * Counts one request in a fixed-window bucket, resetting the window when it has
 * elapsed. The upsert and read are two statements so the same code works on
 * Cloudflare D1 and Node SQLite.
 */
export async function consumeRateLimit(
  db: SqliteDb,
  bucket: string,
  now: number,
  windowSeconds: number,
  limit: number,
): Promise<RateLimitOutcome> {
  const windowStart = Math.floor(now / windowSeconds) * windowSeconds;
  await run(
    db,
    `INSERT INTO rate_limits (bucket, count, window_start)
     VALUES (?, 1, ?)
     ON CONFLICT(bucket) DO UPDATE SET
       count = CASE
         WHEN rate_limits.window_start < ? THEN 1
         WHEN rate_limits.count <= ? THEN rate_limits.count + 1
         ELSE rate_limits.count
       END,
       window_start = CASE
         WHEN rate_limits.window_start < ? THEN excluded.window_start
         ELSE rate_limits.window_start
       END`,
    [bucket, windowStart, windowStart, limit, windowStart],
  );
  const row = await first<RateLimitRow>(
    db,
    `SELECT * FROM rate_limits WHERE bucket = ?`,
    [bucket],
  );
  const count = row?.count ?? 1;
  const start = row?.window_start ?? windowStart;
  return {
    allowed: count <= limit,
    count,
    remaining: Math.max(0, limit - count),
    reset_at: start + windowSeconds,
  };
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
  const tosAcceptances = await run(
    db,
    `DELETE FROM tos_acceptances
      WHERE session_id NOT IN (SELECT id FROM sandbox_sessions)`,
  );
  const authMdApprovals = await run(
    db,
    `DELETE FROM auth_md_approvals
      WHERE expires_at <= ?
         OR session_id NOT IN (SELECT id FROM sandbox_sessions)`,
    [nowEpochSeconds],
  );
  const authMdAssertions = await run(
    db,
    `DELETE FROM auth_md_assertions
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
  const providerKeysDeleted = await run(
    db,
    `DELETE FROM provider_keys
      WHERE provider_id NOT IN (SELECT id FROM providers)`,
  );
  const attestationsDeleted = await run(
    db,
    `DELETE FROM attestations
      WHERE expires_at <= ?
        AND provider_id NOT IN (SELECT id FROM providers)`,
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
    tos_acceptances: tosAcceptances,
    auth_md_approvals: authMdApprovals,
    auth_md_assertions: authMdAssertions,
    ephemeral_providers: ephemeralProviders,
    provider_keys: providerKeysDeleted,
    attestations: attestationsDeleted,
    rate_limits: rateLimits,
  };
}
