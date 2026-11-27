/**
 * Typed parameterized SQLite helpers for `provider-authmd`.
 *
 * This module contains zero `node:*` imports so it works identically on
 * Cloudflare D1 and Node 22 SQLite.
 */
import type { SqliteDb } from "@demo-network/sqlite";

import { resolveOrigin, type ProviderAuthMdConfig } from "./config.ts";

export interface RuntimeConfigRow {
  key: string;
  value: string;
  updated_at: number;
}

export interface UserRow {
  id: string;
  email: string;
  email_verified: number;
  name: string | null;
  created_at: number;
}

export interface DelegationRow {
  iss: string;
  sub: string;
  user_id: string;
  created_at: number;
  updated_at: number;
}

export type RegistrationKind = "id_jag" | "service_auth" | "anonymous";
export type RegistrationStatus =
  | "ready"
  | "pending_claim"
  | "claimed"
  | "revoked"
  | "expired";

export interface RegistrationRow {
  id: string;
  kind: RegistrationKind;
  status: RegistrationStatus;
  user_id: string | null;
  iss: string | null;
  sub: string | null;
  aud: string | null;
  login_hint: string | null;
  claim_token_hash: string | null;
  claim_view_token_hash: string | null;
  user_code: string | null;
  claim_expires_at: number | null;
  created_at: number;
  expires_at: number;
}

export interface AccessTokenRow {
  token_hash: string;
  registration_id: string;
  user_id: string | null;
  scopes_json: string;
  source: string;
  iss: string | null;
  sub: string | null;
  aud: string | null;
  revoked: number;
  created_at: number;
  expires_at: number;
}

export interface PruneCounts {
  registrations: number;
  access_tokens: number;
  used_jtis: number;
}

export const CONFIG_KEY_TRUSTED_ISSUERS = "trusted_issuers";
export const CONFIG_KEY_MAX_AUTH_AGE = "id_jag_max_auth_age_seconds";
export const CONFIG_KEY_ADVERTISE_OP_TOS_URI = "advertise_op_tos_uri";

export function isUniqueViolation(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /unique constraint failed/i.test(message);
}

// ---------------------------------------------------------------------------
// runtime_config
// ---------------------------------------------------------------------------

export async function configValue(
  db: SqliteDb,
  key: string,
): Promise<string | null> {
  const row = await db.queryOne<RuntimeConfigRow>(
    "SELECT * FROM runtime_config WHERE key = ?",
    [key],
  );
  return row?.value ?? null;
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
  const result = await db.execute("DELETE FROM runtime_config WHERE key = ?", [
    key,
  ]);
  return result.changes;
}

export async function activeTrustedIssuers(
  db: SqliteDb,
  config: ProviderAuthMdConfig,
): Promise<string[]> {
  const raw = await configValue(db, CONFIG_KEY_TRUSTED_ISSUERS);
  if (raw === null) return [...config.trustedIssuers];

  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [...config.trustedIssuers];
    const resolved: string[] = [];
    for (const item of parsed) {
      if (typeof item !== "string") continue;
      try {
        const { origin } = resolveOrigin(
          item.trim(),
          "trusted_issuers",
          config.allowLoopback,
        );
        if (!resolved.includes(origin)) resolved.push(origin);
      } catch {
        // Ignore invalid stored entries rather than crashing discovery.
      }
    }
    return resolved;
  } catch {
    return [...config.trustedIssuers];
  }
}

export async function activeMaxAuthAgeSeconds(
  db: SqliteDb,
  config: ProviderAuthMdConfig,
): Promise<number> {
  const raw = await configValue(db, CONFIG_KEY_MAX_AUTH_AGE);
  if (raw === null) return config.idJagMaxAuthAgeSeconds;
  if (!/^\d+$/.test(raw.trim())) return config.idJagMaxAuthAgeSeconds;
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isSafeInteger(parsed) && parsed >= 0
    ? parsed
    : config.idJagMaxAuthAgeSeconds;
}

export async function activeAdvertiseOpTosUri(db: SqliteDb): Promise<boolean> {
  const raw = await configValue(db, CONFIG_KEY_ADVERTISE_OP_TOS_URI);
  if (raw === null) return true;
  const normalized = raw.trim().toLowerCase();
  if (normalized === "false" || normalized === "0") return false;
  if (normalized === "true" || normalized === "1") return true;
  return true;
}

// ---------------------------------------------------------------------------
// users
// ---------------------------------------------------------------------------

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export async function userById(
  db: SqliteDb,
  id: string,
): Promise<UserRow | null> {
  return db.queryOne<UserRow>("SELECT * FROM users WHERE id = ?", [id]);
}

export async function userByEmail(
  db: SqliteDb,
  email: string,
): Promise<UserRow | null> {
  return db.queryOne<UserRow>("SELECT * FROM users WHERE email = ?", [
    normalizeEmail(email),
  ]);
}

export async function insertUser(db: SqliteDb, row: UserRow): Promise<void> {
  await db.execute(
    `INSERT INTO users (id, email, email_verified, name, created_at)
     VALUES (?, ?, ?, ?, ?)`,
    [
      row.id,
      normalizeEmail(row.email),
      row.email_verified,
      row.name,
      row.created_at,
    ],
  );
}

export async function upsertUserByEmail(
  db: SqliteDb,
  candidate: UserRow,
): Promise<UserRow> {
  const normalized = normalizeEmail(candidate.email);
  const existing = await userByEmail(db, normalized);
  if (existing !== null) {
    const nextName =
      candidate.name !== undefined ? candidate.name : existing.name;
    await db.execute(
      "UPDATE users SET email_verified = ?, name = ? WHERE id = ?",
      [candidate.email_verified, nextName, existing.id],
    );
    return {
      ...existing,
      email_verified: candidate.email_verified,
      name: nextName,
    };
  }

  const row: UserRow = { ...candidate, email: normalized };
  try {
    await insertUser(db, row);
    return row;
  } catch (error) {
    if (isUniqueViolation(error)) {
      const raced = await userByEmail(db, normalized);
      if (raced !== null) return raced;
    }
    throw error;
  }
}

// ---------------------------------------------------------------------------
// delegations
// ---------------------------------------------------------------------------

export async function delegationByIssSub(
  db: SqliteDb,
  iss: string,
  sub: string,
): Promise<DelegationRow | null> {
  return db.queryOne<DelegationRow>(
    "SELECT * FROM delegations WHERE iss = ? AND sub = ?",
    [iss, sub],
  );
}

export async function upsertDelegation(
  db: SqliteDb,
  iss: string,
  sub: string,
  userId: string,
  now: number,
): Promise<void> {
  await db.execute(
    `INSERT INTO delegations (iss, sub, user_id, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(iss, sub) DO UPDATE SET user_id = excluded.user_id, updated_at = excluded.updated_at`,
    [iss, sub, userId, now, now],
  );
}

export async function deleteDelegationsByUserId(
  db: SqliteDb,
  userId: string,
): Promise<number> {
  const result = await db.execute(
    "DELETE FROM delegations WHERE user_id = ?",
    [userId],
  );
  return result.changes;
}

// ---------------------------------------------------------------------------
// registrations
// ---------------------------------------------------------------------------

export async function registrationById(
  db: SqliteDb,
  id: string,
): Promise<RegistrationRow | null> {
  return db.queryOne<RegistrationRow>(
    "SELECT * FROM registrations WHERE id = ?",
    [id],
  );
}

export async function registrationByClaimTokenHash(
  db: SqliteDb,
  claimTokenHash: string,
): Promise<RegistrationRow | null> {
  return db.queryOne<RegistrationRow>(
    "SELECT * FROM registrations WHERE claim_token_hash = ?",
    [claimTokenHash],
  );
}

export async function registrationByClaimViewTokenHash(
  db: SqliteDb,
  claimViewTokenHash: string,
): Promise<RegistrationRow | null> {
  return db.queryOne<RegistrationRow>(
    "SELECT * FROM registrations WHERE claim_view_token_hash = ?",
    [claimViewTokenHash],
  );
}

export async function activeReadyRegistrationForDelegation(
  db: SqliteDb,
  iss: string,
  sub: string,
  aud: string,
  now: number,
): Promise<RegistrationRow | null> {
  return db.queryOne<RegistrationRow>(
    `SELECT * FROM registrations
      WHERE kind = 'id_jag'
        AND iss = ? AND sub = ? AND aud = ?
        AND status IN ('ready', 'claimed')
        AND expires_at > ?
      ORDER BY created_at DESC LIMIT 1`,
    [iss, sub, aud, now],
  );
}

export async function insertRegistration(
  db: SqliteDb,
  row: RegistrationRow,
): Promise<void> {
  await db.execute(
    `INSERT INTO registrations (
      id, kind, status, user_id, iss, sub, aud, login_hint,
      claim_token_hash, claim_view_token_hash, user_code, claim_expires_at,
      created_at, expires_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      row.id,
      row.kind,
      row.status,
      row.user_id,
      row.iss,
      row.sub,
      row.aud,
      row.login_hint,
      row.claim_token_hash,
      row.claim_view_token_hash,
      row.user_code,
      row.claim_expires_at,
      row.created_at,
      row.expires_at,
    ],
  );
}

export async function refreshRegistrationClaim(
  db: SqliteDb,
  id: string,
  update: {
    login_hint: string | null;
    claim_view_token_hash: string;
    user_code: string;
    claim_expires_at: number;
  },
): Promise<number> {
  const result = await db.execute(
    `UPDATE registrations
        SET login_hint = ?, claim_view_token_hash = ?, user_code = ?, claim_expires_at = ?
      WHERE id = ? AND status = 'pending_claim'`,
    [
      update.login_hint,
      update.claim_view_token_hash,
      update.user_code,
      update.claim_expires_at,
      id,
    ],
  );
  return result.changes;
}

export async function markRegistrationClaimed(
  db: SqliteDb,
  id: string,
  userId: string,
): Promise<number> {
  const result = await db.execute(
    `UPDATE registrations
        SET status = 'claimed', user_id = ?
      WHERE id = ? AND status = 'pending_claim'`,
    [userId, id],
  );
  return result.changes;
}

// ---------------------------------------------------------------------------
// access_tokens
// ---------------------------------------------------------------------------

export async function insertAccessToken(
  db: SqliteDb,
  row: AccessTokenRow,
): Promise<void> {
  await db.execute(
    `INSERT INTO access_tokens (
      token_hash, registration_id, user_id, scopes_json, source,
      iss, sub, aud, revoked, created_at, expires_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      row.token_hash,
      row.registration_id,
      row.user_id,
      row.scopes_json,
      row.source,
      row.iss,
      row.sub,
      row.aud,
      row.revoked,
      row.created_at,
      row.expires_at,
    ],
  );
}

export async function accessTokenByHash(
  db: SqliteDb,
  tokenHash: string,
): Promise<AccessTokenRow | null> {
  return db.queryOne<AccessTokenRow>(
    "SELECT * FROM access_tokens WHERE token_hash = ?",
    [tokenHash],
  );
}

export async function revokeAccessTokenByHash(
  db: SqliteDb,
  tokenHash: string,
): Promise<number> {
  const result = await db.execute(
    "UPDATE access_tokens SET revoked = 1 WHERE token_hash = ? AND revoked = 0",
    [tokenHash],
  );
  return result.changes;
}

// ---------------------------------------------------------------------------
// used_jtis
// ---------------------------------------------------------------------------

/**
 * Reserves a `jti` once. Returns `false` if the `jti` was already recorded.
 */
export async function reserveUsedJti(
  db: SqliteDb,
  jti: string,
  expiresAt: number,
): Promise<boolean> {
  try {
    await db.execute(
      "INSERT INTO used_jtis (jti, expires_at) VALUES (?, ?)",
      [jti, expiresAt],
    );
    return true;
  } catch (error) {
    if (isUniqueViolation(error)) return false;
    throw error;
  }
}

// ---------------------------------------------------------------------------
// Revocation & TTL cleanup
// ---------------------------------------------------------------------------

/**
 * Revokes all registrations and access tokens bound to `(iss, sub, aud)`.
 */
export async function revokeForDelegation(
  db: SqliteDb,
  iss: string,
  sub: string,
  aud: string,
): Promise<{ registrations: number; credentials: number }> {
  const matchingRegs = await db.query<{ id: string }>(
    `SELECT id FROM registrations
      WHERE iss = ? AND sub = ? AND (aud = ? OR aud IS NULL)`,
    [iss, sub, aud],
  );

  const regUpdate = await db.execute(
    `UPDATE registrations
        SET status = 'revoked'
      WHERE iss = ? AND sub = ? AND (aud = ? OR aud IS NULL) AND status != 'revoked'`,
    [iss, sub, aud],
  );

  let credentials = 0;
  if (matchingRegs.length > 0) {
    const placeholders = matchingRegs.map(() => "?").join(", ");
    const regIds = matchingRegs.map((row) => row.id);
    const tokUpdate = await db.execute(
      `UPDATE access_tokens
          SET revoked = 1
        WHERE revoked = 0
          AND (registration_id IN (${placeholders})
               OR (iss = ? AND sub = ? AND (aud = ? OR aud IS NULL)))`,
      [...regIds, iss, sub, aud],
    );
    credentials = tokUpdate.changes;
  } else {
    const tokUpdate = await db.execute(
      `UPDATE access_tokens
          SET revoked = 1
        WHERE revoked = 0 AND iss = ? AND sub = ? AND (aud = ? OR aud IS NULL)`,
      [iss, sub, aud],
    );
    credentials = tokUpdate.changes;
  }

  return {
    registrations: regUpdate.changes,
    credentials,
  };
}

/** Deletes expired registrations, access tokens, and used JTIs. */
export async function pruneExpiredData(
  db: SqliteDb,
  now: number,
): Promise<PruneCounts> {
  const registrations = (
    await db.execute("DELETE FROM registrations WHERE expires_at <= ?", [now])
  ).changes;
  const accessTokens = (
    await db.execute("DELETE FROM access_tokens WHERE expires_at <= ?", [now])
  ).changes;
  const usedJtis = (
    await db.execute("DELETE FROM used_jtis WHERE expires_at <= ?", [now])
  ).changes;

  return {
    registrations,
    access_tokens: accessTokens,
    used_jtis: usedJtis,
  };
}
