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
  exportPublicEs256Jwk,
  exportPublicJwk,
  signCompactJws,
  type Ed25519PrivateJwk,
  type Ed25519PublicJwk,
  type Es256PrivateJwk,
  type Es256PublicJwk,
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
  retireBrokerKey,
  upsertBrokerKey,
  type BrokerKeyRow,
} from "./store.ts";

const P256_COORDINATE_PATTERN = /^[A-Za-z0-9_-]{43}$/;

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
 * Parses a private ES256 (P-256) JWK, verifies that its public half matches
 * `(x, y)`, and returns the canonical JWK. Never log the value passed to this
 * function.
 */
export async function parsePrivateEs256Jwk(
  raw: string,
  kid: string,
): Promise<Es256PrivateJwk> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    signingKeyUnavailable("BROKER_ES256_PRIVATE_JWK is not valid JSON.");
  }
  if (!isRecord(parsed)) {
    signingKeyUnavailable("BROKER_ES256_PRIVATE_JWK must be a JWK object.");
  }

  if (
    parsed.kty !== "EC" ||
    parsed.crv !== "P-256" ||
    typeof parsed.x !== "string" ||
    !P256_COORDINATE_PATTERN.test(parsed.x) ||
    typeof parsed.y !== "string" ||
    !P256_COORDINATE_PATTERN.test(parsed.y) ||
    typeof parsed.d !== "string" ||
    !P256_COORDINATE_PATTERN.test(parsed.d)
  ) {
    signingKeyUnavailable("BROKER_ES256_PRIVATE_JWK must be a P-256 private EC JWK.");
  }
  if (!KEY_ID_PATTERN.test(kid)) {
    signingKeyUnavailable("The broker ES256 signing key id is invalid.");
  }

  try {
    const imported = await importJWK(
      {
        kty: "EC",
        crv: "P-256",
        x: parsed.x,
        y: parsed.y,
        d: parsed.d,
        alg: "ES256",
        ext: true,
      } as JWK,
      "ES256",
    );
    const exported = await exportJWK(imported);
    if (
      exported.kty !== "EC" ||
      exported.crv !== "P-256" ||
      typeof exported.x !== "string" ||
      typeof exported.y !== "string"
    ) {
      signingKeyUnavailable("BROKER_ES256_PRIVATE_JWK could not be imported.");
    }
    if (exported.x !== parsed.x || exported.y !== parsed.y) {
      signingKeyUnavailable(
        "BROKER_ES256_PRIVATE_JWK public and private halves do not match.",
      );
    }
  } catch (error) {
    if (error instanceof BrokerApiError) throw error;
    signingKeyUnavailable("BROKER_ES256_PRIVATE_JWK could not be imported.");
  }

  return {
    kty: "EC",
    crv: "P-256",
    x: parsed.x,
    y: parsed.y,
    d: parsed.d,
    alg: "ES256",
    use: "sig",
    kid,
  };
}

function parseRowKeyType(row: BrokerKeyRow): "OKP" | "EC" | null {
  try {
    const parsed = JSON.parse(row.public_jwk) as unknown;
    if (!isRecord(parsed)) return null;
    if (parsed.kty === "OKP" && parsed.crv === "Ed25519") return "OKP";
    if (parsed.kty === "EC" && parsed.crv === "P-256") return "EC";
    return null;
  } catch {
    return null;
  }
}

/**
 * Ensures the configured Ed25519 signing key has an active row and retires any
 * other active Ed25519 key from a previous configuration (leaving ES256 keys
 * intact). Returns the active row.
 */
export async function ensureBrokerKeyRow(
  db: SqliteDb,
  config: BrokerConfig,
): Promise<BrokerKeyRow> {
  const activeOkp = (await activeBrokerKeys(db)).filter(
    (row) => parseRowKeyType(row) === "OKP",
  );

  if (config.privateJwkRaw !== undefined) {
    const publicJwk = await publicJwkString(config.privateJwkRaw, config.keyId);
    const existing = activeOkp.find((row) => row.kid === config.keyId);
    if (existing !== undefined && existing.public_jwk === publicJwk) {
      return existing;
    }

    for (const row of activeOkp) {
      if (row.kid !== config.keyId) {
        await retireBrokerKey(db, row.kid);
      }
    }
    const row: BrokerKeyRow = {
      kid: config.keyId,
      public_jwk: publicJwk,
      status: "active",
      created_at: nowEpochSeconds(),
    };
    await upsertBrokerKey(db, row);
    return row;
  }

  const current = activeOkp[0];
  if (current === undefined) {
    signingKeyUnavailable(
      "No broker signing key is configured; set BROKER_PRIVATE_JWK.",
    );
  }
  return current;
}

/**
 * Ensures the configured ES256 (P-256) signing key has an active row and
 * retires only other active `EC`/`P-256` keys. Returns `null` when no ES256 key
 * is configured or stored.
 */
export async function ensureBrokerEs256KeyRow(
  db: SqliteDb,
  config: BrokerConfig,
): Promise<BrokerKeyRow | null> {
  const activeEc = (await activeBrokerKeys(db)).filter(
    (row) => parseRowKeyType(row) === "EC",
  );

  if (config.es256PrivateJwkRaw !== undefined) {
    const privateJwk = await parsePrivateEs256Jwk(
      config.es256PrivateJwkRaw,
      config.es256KeyId,
    );
    const publicJwk = JSON.stringify(exportPublicEs256Jwk(privateJwk));
    const existing = activeEc.find((row) => row.kid === config.es256KeyId);
    if (existing !== undefined && existing.public_jwk === publicJwk) {
      return existing;
    }

    for (const row of activeEc) {
      if (row.kid !== config.es256KeyId) {
        await retireBrokerKey(db, row.kid);
      }
    }
    const row: BrokerKeyRow = {
      kid: config.es256KeyId,
      public_jwk: publicJwk,
      status: "active",
      created_at: nowEpochSeconds(),
    };
    await upsertBrokerKey(db, row);
    return row;
  }

  return activeEc[0] ?? null;
}

/** Active broker key id, used by `/health` and the metadata landing page. */
export async function activeBrokerKid(
  db: SqliteDb,
  config: BrokerConfig,
): Promise<string> {
  return (await ensureBrokerKeyRow(db, config)).kid;
}

function projectPublicRow(row: BrokerKeyRow): Ed25519PublicJwk | Es256PublicJwk {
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
    parsed.kty === "OKP" &&
    parsed.crv === "Ed25519" &&
    typeof parsed.x === "string" &&
    ED25519_PUBLIC_KEY_PATTERN.test(parsed.x)
  ) {
    return publicJwkFromX(row.kid, parsed.x);
  }
  if (
    parsed.kty === "EC" &&
    parsed.crv === "P-256" &&
    typeof parsed.x === "string" &&
    P256_COORDINATE_PATTERN.test(parsed.x) &&
    typeof parsed.y === "string" &&
    P256_COORDINATE_PATTERN.test(parsed.y)
  ) {
    if (!KEY_ID_PATTERN.test(row.kid)) {
      throw new BrokerApiError(500, "invalid_signing_key", "The broker kid is invalid.");
    }
    return {
      kty: "EC",
      crv: "P-256",
      x: parsed.x,
      y: parsed.y,
      alg: "ES256",
      use: "sig",
      kid: row.kid,
    };
  }
  signingKeyUnavailable("A stored broker public key is malformed.");
}

/** Active + retired public JWKs (EdDSA + ES256), active first. */
export async function listBrokerPublicJwks(
  db: SqliteDb,
  config: BrokerConfig,
): Promise<Array<Ed25519PublicJwk | Es256PublicJwk>> {
  await ensureBrokerKeyRow(db, config);
  await ensureBrokerEs256KeyRow(db, config);
  const rows = await listBrokerKeys(db);
  return rows.map(projectPublicRow);
}

/** Looks up an Ed25519 public broker key by `kid` (active or retired). */
export async function brokerPublicJwkByKid(
  db: SqliteDb,
  kid: string,
): Promise<Ed25519PublicJwk | null> {
  const row = await brokerKeyByKid(db, kid);
  if (row === null) return null;
  const projected = projectPublicRow(row);
  return projected.kty === "OKP" ? projected : null;
}

/** Signs a compact JWS with the active Ed25519 broker key. */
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

/** Signs a compact JWS with the active ES256 broker key. */
export async function signBrokerEs256Jwt(
  db: SqliteDb,
  config: BrokerConfig,
  payload: Record<string, unknown>,
  typ: string,
): Promise<string> {
  if (config.es256PrivateJwkRaw === undefined) {
    signingKeyUnavailable(
      "No broker ES256 signing key is configured; set BROKER_ES256_PRIVATE_JWK.",
    );
  }
  const row = await ensureBrokerEs256KeyRow(db, config);
  if (row === null) {
    signingKeyUnavailable(
      "No broker ES256 signing key is configured; set BROKER_ES256_PRIVATE_JWK.",
    );
  }
  const privateJwk = await parsePrivateEs256Jwk(config.es256PrivateJwkRaw, row.kid);
  try {
    return await signCompactJws(payload, privateJwk, {
      alg: "ES256",
      typ,
      kid: row.kid,
    });
  } catch {
    throw new BrokerApiError(
      500,
      "signing_failed",
      "The document could not be signed.",
    );
  }
}
