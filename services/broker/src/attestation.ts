/**
 * Contract G attestations and Contract I signed status documents.
 *
 * Claims are built from a closed literal, validated with the public producer
 * schemas, and only then signed. Local-development HTTP origins are validated
 * through a projected copy (`https://broker.invalid`) while the signed document
 * keeps the configured origin unchanged.
 */
import {
  ATTESTATION_FIELD_MAX_LENGTH,
  ATTESTATION_JTI_PATTERN,
  ATTESTATION_LIFETIME_SECONDS,
  ATTESTATION_STATUS_LIFETIME_SECONDS,
  ATTESTATION_STATUS_TYP,
  ATTESTATION_TYP,
  AttestationStatusClaimsSchema,
  AttestationStatusResponseSchema,
  BrokerMetadataSchema,
  COMPACT_JWS_PATTERN,
  MAX_ATTESTATION_KEYS,
  PROTOCOL_AUDIENCE,
  RpAttestationClaimsSchema,
  type AttestationStatusClaims,
  type RpAttestationClaims,
} from "@agentregistrar/discovery";
import { compactVerify, decodeJwt, decodeProtectedHeader, importJWK, type JWK } from "jose";

import type { SqliteDb } from "@demo-network/sqlite";
import { fetchJwks, safeFetch } from "@demo-network/shared-protocol";

import {
  BrokerApiError,
  isLoopbackHttpOrigin,
  isRecord,
  newUlid,
  nowEpochSeconds,
  projectAttestationClaims,
  projectAttestationStatusClaims,
  projectMetadataDocument,
  type BrokerConfig,
} from "./config.ts";
import {
  brokerPublicJwkByKid,
  ensureBrokerKeyRow,
  signBrokerJwt,
} from "./keys.ts";
import {
  attestationWithProviderStatus,
  insertAttestation,
  latestAttestation,
  providerKeys,
  type AttestationRow,
  type AttestationWithProviderRow,
  type ProviderKeyRow,
  type ProviderRow,
} from "./store.ts";

/** Renew a broker-managed attestation when this close to expiry. */
export const ATTESTATION_RENEWAL_WINDOW_SECONDS = 6 * 60 * 60;

export interface VerifiedAttestation {
  claims: RpAttestationClaims;
  source: "local" | "remote";
}

function newAttestationJti(): string {
  return `rpa_${newUlid()}`;
}

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function invalidAttestation(message = "The attestation is invalid."): never {
  throw new BrokerApiError(401, "invalid_attestation", message);
}

function claimsValidationError(): never {
  throw new BrokerApiError(
    500,
    "attestation_claims_invalid",
    "The attestation claims are not Contract G conformant; nothing was signed.",
  );
}

/**
 * Validates producer claims, retrying once against the local-development
 * projection. Returns the real claims (never the projected copy).
 */
export function validateRpAttestationClaims(
  config: BrokerConfig,
  raw: Record<string, unknown>,
): RpAttestationClaims {
  const parsed = RpAttestationClaimsSchema.safeParse(raw);
  if (parsed.success) return parsed.data;

  if (config.allowLoopback) {
    const projected = RpAttestationClaimsSchema.safeParse(
      projectAttestationClaims(raw),
    );
    if (projected.success) return raw as unknown as RpAttestationClaims;
  }
  return claimsValidationError();
}

function parseStatusClaims(
  config: BrokerConfig,
  raw: Record<string, unknown>,
): AttestationStatusClaims {
  const parsed = AttestationStatusClaimsSchema.safeParse(raw);
  if (parsed.success) return parsed.data;

  if (config.allowLoopback) {
    const projected = AttestationStatusClaimsSchema.safeParse(
      projectAttestationStatusClaims(raw),
    );
    if (projected.success) return raw as unknown as AttestationStatusClaims;
  }
  throw new BrokerApiError(
    500,
    "status_claims_invalid",
    "The attestation status claims are not Contract I conformant; nothing was signed.",
  );
}

function attestationKeySnapshot(
  rows: ProviderKeyRow[],
): RpAttestationClaims["keys"] {
  if (rows.length > MAX_ATTESTATION_KEYS) {
    throw new BrokerApiError(
      409,
      "key_limit_exceeded",
      `At most ${MAX_ATTESTATION_KEYS} active provider keys may be carried in one attestation.`,
    );
  }
  return rows.map((row) => {
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(row.kid)) {
      throw new BrokerApiError(500, "provider_key_invalid", "A provider key id is malformed.");
    }
    if (!/^[A-Za-z0-9_-]{43}$/.test(row.public_key_x)) {
      throw new BrokerApiError(
        500,
        "provider_key_invalid",
        "A provider public key is malformed.",
      );
    }
    return {
      kid: row.kid,
      kty: "OKP" as const,
      crv: "Ed25519" as const,
      x: row.public_key_x,
      alg: "EdDSA" as const,
      purposes: ["receipt", "abuse"] as ["receipt", "abuse"],
    };
  });
}

function buildAttestationClaims(
  config: BrokerConfig,
  provider: ProviderRow,
  keys: RpAttestationClaims["keys"],
  now: Date,
): RpAttestationClaims {
  const iat = nowEpochSeconds(now);
  const verifiedAt = provider.origin_verified_at ?? iat;
  const verifiedAtIso = new Date(verifiedAt * 1_000).toISOString();
  const level = provider.assurance_level === "entity" ? "entity" : "domain";

  const raw: Record<string, unknown> = {
    iss: config.issuer,
    sub: provider.id,
    aud: PROTOCOL_AUDIENCE,
    jti: newAttestationJti(),
    iat,
    exp: iat + ATTESTATION_LIFETIME_SECONDS,
    rp: {
      id: provider.id,
      origin: provider.origin,
      audience: provider.audience,
      name: provider.name,
      ...(level === "entity" ? { legal_name: provider.name } : {}),
      contact: { email: config.providerContactEmail },
      verification: {
        level,
        method: "https",
        origin_verified_at: verifiedAtIso,
        entity_reviewed_at: level === "entity" ? verifiedAtIso : null,
      },
    },
    keys,
  };
  return validateRpAttestationClaims(config, raw);
}

/**
 * Issues and stores a fresh 24-hour attestation for an active, verified
 * provider. The provider must already exist in this broker's database.
 */
export async function issueAttestation(
  db: SqliteDb,
  config: BrokerConfig,
  provider: ProviderRow,
  now: Date = new Date(),
): Promise<AttestationRow> {
  if (provider.status !== "active") {
    throw new BrokerApiError(
      403,
      "provider_not_active",
      `Provider is ${provider.status}; attestations can only be issued for an active provider.`,
    );
  }
  if (provider.origin_verified_at === null) {
    throw new BrokerApiError(
      403,
      "provider_not_verified",
      "The provider origin must be verified before an attestation can be issued.",
    );
  }

  const keyRows = await providerKeys(db, provider.id);
  const snapshot = attestationKeySnapshot(keyRows);
  const claims = buildAttestationClaims(config, provider, snapshot, now);
  const jws = await signBrokerJwt(
    db,
    config,
    claims as unknown as Record<string, unknown>,
    ATTESTATION_TYP,
  );

  const row: AttestationRow = {
    jti: claims.jti,
    provider_id: provider.id,
    origin: provider.origin,
    audience: provider.audience,
    jws,
    status: "active",
    issued_at: claims.iat,
    expires_at: claims.exp,
  };

  try {
    await insertAttestation(db, row);
  } catch {
    throw new BrokerApiError(
      500,
      "attestation_store_failed",
      "The attestation could not be stored.",
    );
  }
  return row;
}

/**
 * Returns the latest active attestation when it has more than six hours left,
 * otherwise mints a replacement.
 */
export async function ensureProviderAttestation(
  db: SqliteDb,
  config: BrokerConfig,
  provider: ProviderRow,
  now: Date = new Date(),
): Promise<AttestationRow> {
  const nowSeconds = nowEpochSeconds(now);
  const latest = await latestAttestation(db, provider.id);
  if (
    latest !== null &&
    latest.status === "active" &&
    latest.expires_at - nowSeconds > ATTESTATION_RENEWAL_WINDOW_SECONDS
  ) {
    return latest;
  }
  return issueAttestation(db, config, provider, now);
}

// ---------------------------------------------------------------------------
// Contract I attestation status
// ---------------------------------------------------------------------------

function effectiveStatus(row: AttestationWithProviderRow): {
  status: "active" | "suspended" | "revoked";
} {
  if (row.status === "revoked" || row.provider_status === "revoked") {
    return { status: "revoked" };
  }
  if (row.status === "suspended" || row.provider_status === "suspended") {
    return { status: "suspended" };
  }
  return { status: "active" };
}

/** Builds the signed five-minute status response for one attestation jti. */
export async function createAttestationStatusResponse(
  db: SqliteDb,
  config: BrokerConfig,
  jti: string,
  now: Date = new Date(),
): Promise<{ attestation_jti: string; status_jwt: string }> {
  if (!ATTESTATION_JTI_PATTERN.test(jti)) {
    throw new BrokerApiError(404, "attestation_not_found", "Attestation not found.");
  }

  const row = await attestationWithProviderStatus(db, jti);
  if (row === null) {
    throw new BrokerApiError(404, "attestation_not_found", "Attestation not found.");
  }

  const iat = nowEpochSeconds(now);
  const effective = effectiveStatus(row);
  const changedAt =
    effective.status === "active" ? Math.min(row.issued_at, iat) : iat;

  const raw: Record<string, unknown> = {
    iss: config.issuer,
    aud: PROTOCOL_AUDIENCE,
    jti: crypto.randomUUID(),
    sub: jti,
    iat,
    exp: iat + ATTESTATION_STATUS_LIFETIME_SECONDS,
    status: effective.status,
    status_changed_at: new Date(changedAt * 1_000).toISOString(),
  };
  const claims = parseStatusClaims(config, raw);
  const statusJwt = await signBrokerJwt(
    db,
    config,
    claims as unknown as Record<string, unknown>,
    ATTESTATION_STATUS_TYP,
  );

  const response = AttestationStatusResponseSchema.safeParse({
    attestation_jti: jti,
    status_jwt: statusJwt,
  });
  if (!response.success) {
    throw new BrokerApiError(
      500,
      "status_invalid",
      "The status response could not be produced.",
    );
  }
  return response.data;
}

// ---------------------------------------------------------------------------
// Contract G verification (self-issued and cross-broker)
// ---------------------------------------------------------------------------

async function verifyJwsWithJwk(
  token: string,
  jwk: { x: string },
): Promise<Record<string, unknown>> {
  if (!/^[A-Za-z0-9_-]{43}$/.test(jwk.x)) {
    return invalidAttestation("The attestation key is malformed.");
  }
  try {
    const key = await importJWK(
      { kty: "OKP", crv: "Ed25519", x: jwk.x } as JWK,
      "EdDSA",
    );
    const verified = await compactVerify(token, key, {
      algorithms: ["EdDSA"],
    });
    const parsed = JSON.parse(new TextDecoder().decode(verified.payload)) as unknown;
    if (!isRecord(parsed)) return invalidAttestation();
    return parsed;
  } catch (error) {
    if (error instanceof BrokerApiError) throw error;
    return invalidAttestation("The attestation signature is invalid.");
  }
}

interface RemoteBrokerKeys {
  jwksUri: string;
}

async function discoverRemoteBroker(
  config: BrokerConfig,
  issuer: string,
): Promise<RemoteBrokerKeys> {
  let issuerUrl: URL;
  try {
    issuerUrl = new URL(issuer);
  } catch {
    return invalidAttestation("The attestation issuer is not a valid origin.");
  }
  if (
    issuerUrl.protocol !== "https:" &&
    !(config.allowLoopback && isLoopbackHttpOrigin(issuer))
  ) {
    return invalidAttestation("The attestation issuer is not an allowed origin.");
  }

  const metadataUrl = `${issuer}/.well-known/agent-broker.json`;
  let response;
  try {
    response = await safeFetch(metadataUrl, {
      headers: { accept: "application/json" },
      allowLoopback: config.allowLoopback,
    });
  } catch {
    return invalidAttestation("The attestation issuer metadata is unreachable.");
  }
  if (!response.ok) {
    return invalidAttestation("The attestation issuer metadata is unavailable.");
  }

  let raw: unknown;
  try {
    raw = JSON.parse(response.bodyText) as unknown;
  } catch {
    return invalidAttestation("The attestation issuer metadata is malformed.");
  }
  if (!isRecord(raw) || raw.issuer !== issuer) {
    return invalidAttestation("The attestation issuer metadata is invalid.");
  }
  if (typeof raw.jwks_uri !== "string") {
    return invalidAttestation("The attestation issuer metadata has no JWKS URI.");
  }
  try {
    if (new URL(raw.jwks_uri).origin !== issuerUrl.origin) {
      return invalidAttestation("The attestation issuer JWKS is not same-origin.");
    }
  } catch {
    return invalidAttestation("The attestation issuer JWKS URI is invalid.");
  }

  if (!isContractIMetadata(config, raw)) {
    return invalidAttestation(
      "The attestation issuer metadata is not Contract I conformant.",
    );
  }
  return { jwksUri: raw.jwks_uri };
}

function isContractIMetadata(
  config: BrokerConfig,
  raw: Record<string, unknown>,
): boolean {
  const parsed = BrokerMetadataSchema.safeParse(raw);
  if (parsed.success) return true;
  if (!config.allowLoopback) return false;
  return BrokerMetadataSchema.safeParse(projectMetadataDocument(raw)).success;
}

async function remoteAttestationKey(
  config: BrokerConfig,
  issuer: string,
  kid: string,
): Promise<{ x: string }> {
  const broker = await discoverRemoteBroker(config, issuer);
  let keys;
  try {
    keys = await fetchJwks(broker.jwksUri, {
      allowLoopback: config.allowLoopback,
    });
  } catch {
    return invalidAttestation("The attestation issuer keys are unavailable.");
  }
  const key = keys.find(
    (candidate) =>
      candidate.kid === kid &&
      candidate.kty === "OKP" &&
      candidate.crv === "Ed25519" &&
      typeof candidate.x === "string",
  );
  if (key === undefined || typeof key.x !== "string") {
    return invalidAttestation("The attestation signing key is unknown.");
  }
  return { x: key.x };
}

/**
 * Verifies a compact Contract G attestation. Self-issued tokens use the local
 * `broker_keys` JWKS; foreign tokens are resolved from the issuer's Contract I
 * metadata and JWKS through the SSRF-safe fetcher.
 */
export async function verifyRpAttestation(
  db: SqliteDb,
  config: BrokerConfig,
  token: string,
): Promise<VerifiedAttestation> {
  if (
    typeof token !== "string" ||
    token.length === 0 ||
    token.length > ATTESTATION_FIELD_MAX_LENGTH ||
    !COMPACT_JWS_PATTERN.test(token)
  ) {
    return invalidAttestation("The attestation is not a compact JWS.");
  }

  let kid: string;
  try {
    const header = decodeProtectedHeader(token);
    if (header.alg !== "EdDSA" || header.typ !== ATTESTATION_TYP) {
      return invalidAttestation("The attestation header is invalid.");
    }
    if (typeof header.kid !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(header.kid)) {
      return invalidAttestation("The attestation header has no usable kid.");
    }
    kid = header.kid;
  } catch {
    return invalidAttestation("The attestation header is malformed.");
  }

  let unverified: Record<string, unknown>;
  try {
    const decoded = decodeJwt(token);
    if (!isRecord(decoded)) return invalidAttestation();
    unverified = decoded;
  } catch {
    return invalidAttestation("The attestation payload is malformed.");
  }

  const issuer = asString(unverified.iss);
  if (issuer === "") {
    return invalidAttestation("The attestation has no issuer.");
  }

  let jwk: { x: string } | null;
  let source: "local" | "remote";
  if (issuer === config.issuer) {
    source = "local";
    let publicJwk = await brokerPublicJwkByKid(db, kid);
    if (publicJwk === null && config.privateJwkRaw !== undefined && kid === config.keyId) {
      await ensureBrokerKeyRow(db, config);
      publicJwk = await brokerPublicJwkByKid(db, kid);
    }
    if (publicJwk === null) {
      return invalidAttestation("The attestation signing key is unknown.");
    }
    jwk = { x: publicJwk.x };
  } else {
    source = "remote";
    jwk = await remoteAttestationKey(config, issuer, kid);
  }

  const payload = await verifyJwsWithJwk(token, jwk);
  const claims = validateRpAttestationClaims(config, payload);
  if (claims.iss !== issuer) {
    return invalidAttestation("The attestation issuer changed during verification.");
  }
  return { claims, source };
}
