/**
 * Broker signing-key lifecycle.
 *
 * The private key never lives in SQLite: it comes from `BROKER_PRIVATE_JWK`
 * (Workers secret) or, in Node local development, a generated `0600` file next
 * to the SQLite database. `broker_keys` holds only public JWKs, and the active
 * row is upserted lazily so JWKS requests and signing always agree.
 */
import {
  ED25519_PUBLIC_KEY_PATTERN,
  KEY_ID_PATTERN,
} from "@agentregistrar/discovery";
import { exportJWK, importJWK, type JWK } from "jose";

import type { SqliteDb } from "@demo-network/sqlite";
import {
  exportPublicJwk,
  signCompactJws,
  type Ed25519PrivateJwk,
  type Ed25519PublicJwk,
} from "@demo-network/shared-protocol";

import {
  BrokerApiError,
  isRecord,
  nowEpochSeconds,
  type BrokerConfig,
} from "./config.ts";
import {
  activeBrokerKeys,
  brokerKeyByKid,
  listBrokerKeys,
  retireActiveBrokerKeysExcept,
  upsertBrokerKey,
  type BrokerKeyRow,
} from "./store.ts";

/** Canonical public JWK published in `/.well-known/jwks.json`. */
export function publicJwkFromX(kid: string, x: string): Ed25519PublicJwk {
  if (!KEY_ID_PATTERN.test(kid)) {
    throw new BrokerApiError(500, "invalid_signing_key", "The broker kid is invalid.");
  }
  if (!ED25519_PUBLIC_KEY_PATTERN.test(x)) {
    throw new BrokerApiError(
      500,
      "invalid_signing_key",
      "The broker public key is not a 32-byte Ed25519 key.",
    );
  }
  return { kty: "OKP", crv: "Ed25519", x, alg: "EdDSA", use: "sig", kid };
}

function signingKeyUnavailable(message: string): never {
  throw new BrokerApiError(500, "signing_key_unavailable", message);
}

/**
 * Parses a private Ed25519 JWK, verifies that its public half matches `x`, and
 * returns the canonical JWK. Never log the value passed to this function.
 */
export async function parsePrivateJwk(
  raw: string,
  kid: string,
): Promise<Ed25519PrivateJwk> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    signingKeyUnavailable("BROKER_PRIVATE_JWK is not valid JSON.");
  }
  if (!isRecord(parsed)) {
    signingKeyUnavailable("BROKER_PRIVATE_JWK must be a JWK object.");
  }

  if (
    parsed.kty !== "OKP" ||
    parsed.crv !== "Ed25519" ||
    typeof parsed.x !== "string" ||
    !ED25519_PUBLIC_KEY_PATTERN.test(parsed.x) ||
    typeof parsed.d !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/.test(parsed.d)
  ) {
    signingKeyUnavailable("BROKER_PRIVATE_JWK must be an Ed25519 private OKP JWK.");
  }
  if (!KEY_ID_PATTERN.test(kid)) {
    signingKeyUnavailable("The broker signing key id is invalid.");
  }

  try {
    const imported = await importJWK(
      {
        kty: "OKP",
        crv: "Ed25519",
        x: parsed.x,
        d: parsed.d,
        alg: "EdDSA",
        ext: true,
      } as JWK,
      "EdDSA",
    );
    const exported = await exportJWK(imported);
    if (exported.kty !== "OKP" || exported.crv !== "Ed25519" || typeof exported.x !== "string") {
      signingKeyUnavailable("BROKER_PRIVATE_JWK could not be imported.");
    }
    if (exported.x !== parsed.x) {
      signingKeyUnavailable("BROKER_PRIVATE_JWK public and private halves do not match.");
    }
  } catch (error) {
    if (error instanceof BrokerApiError) throw error;
    signingKeyUnavailable("BROKER_PRIVATE_JWK could not be imported.");
  }

  return {
    kty: "OKP",
    crv: "Ed25519",
    x: parsed.x,
    d: parsed.d,
    alg: "EdDSA",
    use: "sig",
    kid,
  };
}

function publicJwkString(privateJwkRaw: string, kid: string): Promise<string> {
  return parsePrivateJwk(privateJwkRaw, kid).then((privateJwk) =>
    JSON.stringify(exportPublicJwk(privateJwk)),
  );
}

/**
 * Ensures the configured signing key has an active row and retires any key from
 * a previous configuration. Returns the active row.
 */
export async function ensureBrokerKeyRow(
  db: SqliteDb,
  config: BrokerConfig,
): Promise<BrokerKeyRow> {
  const active = await activeBrokerKeys(db);

  if (config.privateJwkRaw !== undefined) {
    const publicJwk = await publicJwkString(config.privateJwkRaw, config.keyId);
    const existing = active.find((row) => row.kid === config.keyId);
    if (existing !== undefined && existing.public_jwk === publicJwk) {
      return existing;
    }

    await retireActiveBrokerKeysExcept(db, config.keyId);
    const row: BrokerKeyRow = {
      kid: config.keyId,
      public_jwk: publicJwk,
      status: "active",
      created_at: nowEpochSeconds(),
    };
    await upsertBrokerKey(db, row);
    return row;
  }

  const current = active[0];
  if (current === undefined) {
    signingKeyUnavailable(
      "No broker signing key is configured; set BROKER_PRIVATE_JWK.",
    );
  }
  return current;
}

/** Active broker key id, used by `/health` and the metadata landing page. */
export async function activeBrokerKid(
  db: SqliteDb,
  config: BrokerConfig,
): Promise<string> {
  return (await ensureBrokerKeyRow(db, config)).kid;
}

function projectPublicRow(row: BrokerKeyRow): Ed25519PublicJwk {
  let parsed: unknown;
  try {
    parsed = JSON.parse(row.public_jwk) as unknown;
  } catch {
    signingKeyUnavailable("A stored broker public key is not valid JSON.");
  }
  if (!isRecord(parsed)) {
    signingKeyUnavailable("A stored broker public key is malformed.");
  }
  if (
    parsed.kty !== "OKP" ||
    parsed.crv !== "Ed25519" ||
    typeof parsed.x !== "string" ||
    !ED25519_PUBLIC_KEY_PATTERN.test(parsed.x)
  ) {
    signingKeyUnavailable("A stored broker public key is malformed.");
  }
  return publicJwkFromX(row.kid, parsed.x);
}

/** Active + retired public JWKs, active first. */
export async function listBrokerPublicJwks(
  db: SqliteDb,
  config: BrokerConfig,
): Promise<Ed25519PublicJwk[]> {
  await ensureBrokerKeyRow(db, config);
  const rows = await listBrokerKeys(db);
  return rows.map(projectPublicRow);
}

/** Looks up a public broker key by `kid` (active or retired). */
export async function brokerPublicJwkByKid(
  db: SqliteDb,
  kid: string,
): Promise<Ed25519PublicJwk | null> {
  const row = await brokerKeyByKid(db, kid);
  return row === null ? null : projectPublicRow(row);
}

/** Signs a compact JWS with the active broker key. */
export async function signBrokerJwt(
  db: SqliteDb,
  config: BrokerConfig,
  payload: Record<string, unknown>,
  typ: string,
): Promise<string> {
  if (config.privateJwkRaw === undefined) {
    signingKeyUnavailable(
      "No broker signing key is configured; set BROKER_PRIVATE_JWK.",
    );
  }
  const row = await ensureBrokerKeyRow(db, config);
  const privateJwk = await parsePrivateJwk(config.privateJwkRaw, row.kid);
  try {
    return await signCompactJws(payload, privateJwk, { typ, kid: row.kid });
  } catch {
    throw new BrokerApiError(
      500,
      "signing_failed",
      "The document could not be signed.",
    );
  }
}
