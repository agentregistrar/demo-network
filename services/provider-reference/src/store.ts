/**
 * Typed SQLite row helpers for the Reference Provider. Every statement is
 * parameterized; there is no ORM beyond `SqliteDb.batch`.
 */
import type { SqliteDb } from "@demo-network/sqlite";

export interface AccountRow {
  id: string;
  agent_id: string;
  broker_issuer: string;
  audience: string;
  agent_name: string;
  human_id: string;
  human_email: string;
  accepted_tos_version: string;
  accepted_tos_sha256: string;
  created_at: number;
}

export interface SessionRow {
  id: string;
  account_id: string;
  agent_id: string;
  token_hash: string;
  token_prefix: string;
  expires_at: number;
  revoked_at: number | null;
  created_at: number;
}

export interface JtiReplayRow {
  jti: string;
  agent_id: string;
  purpose: string;
  created_at: number;
}

export interface WidgetRow {
  id: string;
  account_id: string;
  name: string;
  spec: string;
  created_at: number;
}

export type OutboxStatus = "pending" | "in_flight" | "delivered" | "failed_terminal";

export interface ReceiptOutboxRow {
  id: string;
  signup_token_jti: string;
  assertion_jti: string;
  account_id: string;
  broker_issuer: string;
  receipt_endpoint: string;
  signup_token: string;
  rp_attestation: string;
  status: OutboxStatus;
  attempt_count: number;
  next_attempt_at: number;
  last_http_status: number | null;
  last_error_code: string | null;
  created_at: number;
  updated_at: number;
}

export type ApprovalStatus = "pending" | "approved" | "denied";

export interface PendingApprovalRow {
  id: string;
  account_id: string;
  agent_id: string;
  status: ApprovalStatus;
  expires_at: number;
  created_at: number;
}

export interface RuntimeConfigRow {
  key: string;
  value: string;
  updated_at: number;
}

export interface OutboxCounts {
  pending: number;
  in_flight: number;
  delivered: number;
  failed_terminal: number;
}

export interface PruneCounts {
  sessions: number;
  pending_approvals: number;
  jti_replays: number;
  receipt_outbox: number;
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
// Accounts
// ---------------------------------------------------------------------------

export async function accountById(
  db: SqliteDb,
  id: string,
): Promise<AccountRow | null> {
  return first<AccountRow>(db, "SELECT * FROM accounts WHERE id = ?", [id]);
}

export async function accountForAgent(
  db: SqliteDb,
  brokerIssuer: string,
  agentId: string,
  audience: string,
): Promise<AccountRow | null> {
  return first<AccountRow>(
    db,
    `SELECT * FROM accounts
      WHERE broker_issuer = ? AND agent_id = ? AND audience = ?`,
    [brokerIssuer, agentId, audience],
  );
}

export async function insertAccount(
  db: SqliteDb,
  account: AccountRow,
): Promise<void> {
  await db.execute(
    `INSERT INTO accounts (
      id, agent_id, broker_issuer, audience, agent_name, human_id, human_email,
      accepted_tos_version, accepted_tos_sha256, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      account.id,
      account.agent_id,
      account.broker_issuer,
      account.audience,
      account.agent_name,
      account.human_id,
      account.human_email,
      account.accepted_tos_version,
      account.accepted_tos_sha256,
      account.created_at,
    ],
  );
}

export async function updateAccountAcceptance(
  db: SqliteDb,
  accountId: string,
  termsVersion: string,
  termsSha256: string,
): Promise<void> {
  await db.execute(
    `UPDATE accounts
        SET accepted_tos_version = ?, accepted_tos_sha256 = ?
      WHERE id = ?`,
    [termsVersion, termsSha256, accountId],
  );
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

export async function insertSession(
  db: SqliteDb,
  session: SessionRow,
): Promise<void> {
  await db.execute(
    `INSERT INTO sessions (
      id, account_id, agent_id, token_hash, token_prefix, expires_at,
      revoked_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      session.id,
      session.account_id,
      session.agent_id,
      session.token_hash,
      session.token_prefix,
      session.expires_at,
      session.revoked_at,
      session.created_at,
    ],
  );
}

export async function sessionByTokenHash(
  db: SqliteDb,
  tokenHash: string,
): Promise<SessionRow | null> {
  return first<SessionRow>(db, "SELECT * FROM sessions WHERE token_hash = ?", [
    tokenHash,
  ]);
}

// ---------------------------------------------------------------------------
// Assertion replay ledger
// ---------------------------------------------------------------------------

export async function jtiReplay(
  db: SqliteDb,
  jti: string,
): Promise<JtiReplayRow | null> {
  return first<JtiReplayRow>(db, "SELECT * FROM jti_replays WHERE jti = ?", [jti]);
}

/**
 * Reserves a jti exactly once. Returns `false` when another request already
 * reserved it. Callers release the reservation with {@link releaseJti} if the
 * request fails before producing a durable result.
 */
export async function reserveJti(
  db: SqliteDb,
  row: JtiReplayRow,
): Promise<boolean> {
  try {
    await db.execute(
      "INSERT INTO jti_replays (jti, agent_id, purpose, created_at) VALUES (?, ?, ?, ?)",
      [row.jti, row.agent_id, row.purpose, row.created_at],
    );
    return true;
  } catch (error) {
    if (isUniqueViolation(error)) return false;
    throw error;
  }
}

export async function releaseJti(db: SqliteDb, jti: string): Promise<void> {
  await db.execute("DELETE FROM jti_replays WHERE jti = ?", [jti]);
}

// ---------------------------------------------------------------------------
// Widgets
// ---------------------------------------------------------------------------

export async function widgetsByAccount(
  db: SqliteDb,
  accountId: string,
): Promise<WidgetRow[]> {
  return all<WidgetRow>(
    db,
    "SELECT * FROM widgets WHERE account_id = ? ORDER BY created_at ASC, id ASC",
    [accountId],
  );
}

export async function insertWidget(
  db: SqliteDb,
  widget: WidgetRow,
): Promise<void> {
  await db.execute(
    `INSERT INTO widgets (id, account_id, name, spec, created_at)
     VALUES (?, ?, ?, ?, ?)`,
    [widget.id, widget.account_id, widget.name, widget.spec, widget.created_at],
  );
}

export async function deleteWidget(
  db: SqliteDb,
  accountId: string,
  widgetId: string,
): Promise<number> {
  return run(db, "DELETE FROM widgets WHERE id = ? AND account_id = ?", [
    widgetId,
    accountId,
  ]);
}

// ---------------------------------------------------------------------------
// Receipt outbox
// ---------------------------------------------------------------------------

export async function insertOutboxRow(
  db: SqliteDb,
  row: ReceiptOutboxRow,
): Promise<void> {
  await db.execute(
    `INSERT INTO receipt_outbox (
      id, signup_token_jti, assertion_jti, account_id, broker_issuer,
      receipt_endpoint, signup_token, rp_attestation, status, attempt_count,
      next_attempt_at, last_http_status, last_error_code, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      row.id,
      row.signup_token_jti,
      row.assertion_jti,
      row.account_id,
      row.broker_issuer,
      row.receipt_endpoint,
      row.signup_token,
      row.rp_attestation,
      row.status,
      row.attempt_count,
      row.next_attempt_at,
      row.last_http_status,
      row.last_error_code,
      row.created_at,
      row.updated_at,
    ],
  );
}

export async function outboxById(
  db: SqliteDb,
  id: string,
): Promise<ReceiptOutboxRow | null> {
  return first<ReceiptOutboxRow>(
    db,
    "SELECT * FROM receipt_outbox WHERE id = ?",
    [id],
  );
}

export async function outboxByAssertion(
  db: SqliteDb,
  accountId: string,
  assertionJti: string,
): Promise<ReceiptOutboxRow | null> {
  return first<ReceiptOutboxRow>(
    db,
    `SELECT * FROM receipt_outbox
      WHERE account_id = ? AND assertion_jti = ?
      ORDER BY created_at DESC LIMIT 1`,
    [accountId, assertionJti],
  );
}

export async function dueOutbox(
  db: SqliteDb,
  now: number,
  limit: number,
  staleBefore: number = now - 300,
): Promise<ReceiptOutboxRow[]> {
  return all<ReceiptOutboxRow>(
    db,
    `SELECT * FROM receipt_outbox
      WHERE (status = 'pending' AND next_attempt_at <= ?)
         OR (status = 'in_flight' AND updated_at < ?)
      ORDER BY next_attempt_at ASC, created_at ASC
      LIMIT ?`,
    [now, staleBefore, limit],
  );
}

/**
 * Marks a due row in flight and increments its attempt counter. A stale
 * `in_flight` row (for example after an isolate restart) may be reclaimed.
 */
export async function claimOutbox(
  db: SqliteDb,
  id: string,
  now: number,
  staleBefore: number,
): Promise<number> {
  return run(
    db,
    `UPDATE receipt_outbox
        SET status = 'in_flight', attempt_count = attempt_count + 1, updated_at = ?
      WHERE id = ?
        AND (status = 'pending' OR (status = 'in_flight' AND updated_at < ?))`,
    [now, id, staleBefore],
  );
}

export async function finishOutbox(
  db: SqliteDb,
  id: string,
  update: {
    status: OutboxStatus;
    nextAttemptAt: number;
    lastHttpStatus: number | null;
    lastErrorCode: string | null;
    now: number;
  },
): Promise<void> {
  await db.execute(
    `UPDATE receipt_outbox
        SET status = ?, next_attempt_at = ?, last_http_status = ?,
            last_error_code = ?, updated_at = ?
      WHERE id = ?`,
    [
      update.status,
      update.nextAttemptAt,
      update.lastHttpStatus,
      update.lastErrorCode,
      update.now,
      id,
    ],
  );
}

export async function outboxCounts(db: SqliteDb): Promise<OutboxCounts> {
  const rows = await all<{ status: OutboxStatus; count: number }>(
    db,
    "SELECT status, COUNT(*) AS count FROM receipt_outbox GROUP BY status",
  );
  const counts: OutboxCounts = {
    pending: 0,
    in_flight: 0,
    delivered: 0,
    failed_terminal: 0,
  };
  for (const row of rows) {
    counts[row.status] = Number(row.count);
  }
  return counts;
}

export async function recentOutbox(
  db: SqliteDb,
  limit: number,
): Promise<ReceiptOutboxRow[]> {
  return all<ReceiptOutboxRow>(
    db,
    `SELECT * FROM receipt_outbox
      ORDER BY created_at DESC, id DESC LIMIT ?`,
    [limit],
  );
}

// ---------------------------------------------------------------------------
// Pending approvals
// ---------------------------------------------------------------------------

export async function approvalById(
  db: SqliteDb,
  id: string,
): Promise<PendingApprovalRow | null> {
  return first<PendingApprovalRow>(
    db,
    "SELECT * FROM pending_approvals WHERE id = ?",
    [id],
  );
}

export async function openApproval(
  db: SqliteDb,
  accountId: string,
  agentId: string,
  now: number,
): Promise<PendingApprovalRow | null> {
  return first<PendingApprovalRow>(
    db,
    `SELECT * FROM pending_approvals
      WHERE account_id = ? AND agent_id = ? AND status = 'pending'
        AND expires_at > ?
      ORDER BY created_at DESC LIMIT 1`,
    [accountId, agentId, now],
  );
}

export async function approvedApproval(
  db: SqliteDb,
  accountId: string,
  agentId: string,
  now: number,
): Promise<PendingApprovalRow | null> {
  return first<PendingApprovalRow>(
    db,
    `SELECT * FROM pending_approvals
      WHERE account_id = ? AND agent_id = ? AND status = 'approved'
        AND expires_at > ?
      ORDER BY created_at DESC LIMIT 1`,
    [accountId, agentId, now],
  );
}

export async function insertApproval(
  db: SqliteDb,
  row: PendingApprovalRow,
): Promise<void> {
  await db.execute(
    `INSERT INTO pending_approvals (id, account_id, agent_id, status, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [row.id, row.account_id, row.agent_id, row.status, row.expires_at, row.created_at],
  );
}

export async function setApprovalStatus(
  db: SqliteDb,
  id: string,
  status: ApprovalStatus,
  expiresAt: number,
): Promise<number> {
  return run(
    db,
    "UPDATE pending_approvals SET status = ?, expires_at = ? WHERE id = ?",
    [status, expiresAt, id],
  );
}

// ---------------------------------------------------------------------------
// Runtime configuration
// ---------------------------------------------------------------------------

export async function configValue(
  db: SqliteDb,
  key: string,
): Promise<string | null> {
  const row = await first<RuntimeConfigRow>(
    db,
    "SELECT * FROM runtime_config WHERE key = ?",
    [key],
  );
  return row?.value ?? null;
}

export async function configValues(
  db: SqliteDb,
): Promise<RuntimeConfigRow[]> {
  return all<RuntimeConfigRow>(
    db,
    "SELECT * FROM runtime_config ORDER BY key ASC",
  );
}

export async function setConfigValue(
  db: SqliteDb,
  key: string,
  value: string,
  now: number,
): Promise<void> {
  await db.execute(
    `INSERT INTO runtime_config (key, value, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
    [key, value, now],
  );
}

export async function deleteConfigValue(
  db: SqliteDb,
  key: string,
): Promise<number> {
  return run(db, "DELETE FROM runtime_config WHERE key = ?", [key]);
}

export async function deleteConfigLike(
  db: SqliteDb,
  prefix: string,
): Promise<number> {
  return run(db, "DELETE FROM runtime_config WHERE key LIKE ?", [`${prefix}%`]);
}

// ---------------------------------------------------------------------------
// TTL cleanup
// ---------------------------------------------------------------------------

/** Deletes expired 24-hour demo data and terminal outbox rows older than a day. */
export async function pruneExpiredData(
  db: SqliteDb,
  now: number,
): Promise<PruneCounts> {
  const sessions = await run(db, "DELETE FROM sessions WHERE expires_at <= ?", [now]);
  const pendingApprovals = await run(
    db,
    "DELETE FROM pending_approvals WHERE expires_at <= ?",
    [now],
  );
  const jtiReplays = await run(
    db,
    "DELETE FROM jti_replays WHERE created_at <= ?",
    [now - 86_400],
  );
  const receiptOutbox = await run(
    db,
    `DELETE FROM receipt_outbox
      WHERE status IN ('delivered','failed_terminal') AND updated_at <= ?`,
    [now - 86_400],
  );
  const rateLimits = await run(
    db,
    "DELETE FROM rate_limits WHERE window_start <= ?",
    [now - 3_600],
  );

  return {
    sessions,
    pending_approvals: pendingApprovals,
    jti_replays: jtiReplays,
    receipt_outbox: receiptOutbox,
    rate_limits: rateLimits,
  };
}
