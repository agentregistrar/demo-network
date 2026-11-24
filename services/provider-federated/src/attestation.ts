/**
 * Cross-broker plumbing for the Federated Provider.
 *
 * `ensureAttestation` obtains the provider-managed Contract G attestation from
 * Broker Beta, verifies it against Beta's JWKS, caches the compact JWS in
 * `runtime_config`, and renews inside the 12-hour window. An expired token is
 * never served: callers either receive a verified fresh token or an
 * `attestation_unavailable` error.
 *
 * The module also owns Contract F delivery: it resolves Broker Alpha's
 * `signup_receipt_endpoint` from Contract I metadata (15-minute cache with the
 * documented fallback) and posts `{ signup_token, rp_attestation }` through the
 * SSRF-safe fetcher.
 */
import {
  ATTESTATION_TYP,
  AttestationSourceDocumentSchema,
  BrokerMetadataSchema,
  PROTOCOL_AUDIENCE,
  RpAttestationClaimsSchema,
  type RpAttestationClaims,
} from "@agentregistrar/discovery";
import { decodeJwt } from "jose";

import {
  SafeHttpError,
  safeFetch,
  safePost,
  verifyCompactJwsWithJwks,
} from "@demo-network/shared-protocol";
import type { SqliteDb } from "@demo-network/sqlite";

import {
  ATTESTATION_RENEWAL_WINDOW_SECONDS,
  ProviderApiError,
  isRecord,
  nowEpochSeconds,
  projectAttestationClaims,
  projectBrokerMetadataDocument,
  type FederatedConfig,
} from "./config.ts";
import {
  claimReceipt,
  configValue,
  dueReceipts,
  finishReceipt,
  receiptById,
  setConfigValue,
  type SignupReceiptRow,
} from "./store.ts";

/** `runtime_config` key holding the cached compact attestation JWS. */
export const ATTESTATION_CONFIG_KEY = "rp_attestation";

export const RECEIPT_ENDPOINT_CACHE_TTL_SECONDS = 15 * 60;
export const RECEIPT_RETRY_BASE_SECONDS = 30;
export const RECEIPT_RETRY_MAX_ATTEMPTS = 8;
export const RECEIPT_RETRY_MAX_DELAY_SECONDS = 60 * 60;
export const RECEIPT_STALE_IN_FLIGHT_SECONDS = 5 * 60;
export const RECEIPT_SWEEP_LIMIT = 20;

export interface VerifiedAttestation {
  token: string;
  claims: RpAttestationClaims;
}

export interface EnsuredAttestation extends VerifiedAttestation {
  source: "cache" | "fresh";
}

function attestationUnavailable(message: string): never {
  throw new ProviderApiError(503, "attestation_unavailable", message);
}

function attestationInvalid(message: string): never {
  throw new ProviderApiError(502, "attestation_invalid", message);
}

/** Validates Contract G claims through the documented localhost projection. */
export function validateAttestationClaims(
  config: FederatedConfig,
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
  return attestationInvalid(
    "The Broker Beta attestation claims are not Contract G conformant.",
  );
}

/** Enforces that the attestation names this provider and its receipt key. */
export function requireAttestationForConfig(
  config: FederatedConfig,
  claims: RpAttestationClaims,
): void {
  if (claims.rp.origin !== config.origin) {
    attestationInvalid(
      "The Broker Beta attestation is for a different provider origin.",
    );
  }
  if (claims.rp.audience !== config.audience) {
    attestationInvalid(
      "The Broker Beta attestation is for a different provider audience.",
    );
  }
  const key = claims.keys.find(
    (candidate) =>
      candidate.kid === config.keyId && candidate.purposes.includes("receipt"),
  );
  if (key === undefined) {
    throw new ProviderApiError(
      502,
      "attestation_key_missing",
      "The Broker Beta attestation does not include the configured receipt key.",
    );
  }
}

/**
 * Reads the cached attestation without any network access. The signature was
 * verified before the token was cached; this only re-validates shape, binding,
 * and expiry so an operator origin change cannot serve a stale binding.
 */
export async function readCachedAttestation(
  db: SqliteDb,
  config: FederatedConfig,
  now: number = nowEpochSeconds(),
): Promise<VerifiedAttestation | null> {
  const token = await configValue(db, ATTESTATION_CONFIG_KEY);
  if (token === null || token.trim() === "") return null;

  let payload: Record<string, unknown>;
  try {
    const decoded = decodeJwt(token);
    if (!isRecord(decoded)) return null;
    payload = decoded;
  } catch {
    return null;
  }

  let claims: RpAttestationClaims;
  try {
    claims = validateAttestationClaims(config, payload);
    requireAttestationForConfig(config, claims);
  } catch {
    return null;
  }
  if (claims.exp <= now) return null;
  return { token, claims };
}

/** True when a non-expired, correctly bound attestation is cached. */
export async function hasCachedAttestation(
  db: SqliteDb,
  config: FederatedConfig,
  now: number = nowEpochSeconds(),
): Promise<boolean> {
  return (await readCachedAttestation(db, config, now)) !== null;
}

/** Fetches and verifies a fresh attestation from Broker Beta. */
async function fetchAttestation(
  config: FederatedConfig,
): Promise<VerifiedAttestation> {
  if (config.betaApiKey === null) {
    attestationUnavailable(
      "BETA_PROVIDER_API_KEY is not configured; Broker Beta cannot issue an attestation.",
    );
  }

  let response;
  try {
    response = await safeFetch(config.attestationEndpoint, {
      headers: {
        accept: "application/json",
        authorization: `Bearer ${config.betaApiKey}`,
      },
      allowLoopback: config.allowLoopback,
    });
  } catch {
    attestationUnavailable(
      "The Broker Beta attestation endpoint is unreachable.",
    );
  }
  if (!response.ok) {
    attestationUnavailable(
      `The Broker Beta attestation endpoint returned HTTP ${response.status}.`,
    );
  }

  let raw: unknown;
  try {
    raw = JSON.parse(response.bodyText);
  } catch {
    attestationInvalid("The Broker Beta attestation response is not valid JSON.");
  }
  const document = AttestationSourceDocumentSchema.safeParse(raw);
  if (!document.success) {
    attestationInvalid(
      "The Broker Beta attestation response is not Contract G conformant.",
    );
  }

  let payload: Record<string, unknown>;
  try {
    const verified = await verifyCompactJwsWithJwks(
      document.data.attestation,
      config.attestationJwksUri,
      {
        typ: ATTESTATION_TYP,
        issuer: config.attestationIssuer,
        audience: PROTOCOL_AUDIENCE,
        allowLoopback: config.allowLoopback,
      },
    );
    payload = verified.payload as Record<string, unknown>;
  } catch {
    attestationInvalid("The Broker Beta attestation signature is invalid.");
  }

  const claims = validateAttestationClaims(config, payload);
  requireAttestationForConfig(config, claims);
  return { token: document.data.attestation, claims };
}

let renewalInFlight: Promise<VerifiedAttestation> | null = null;

async function refreshAttestation(
  db: SqliteDb,
  config: FederatedConfig,
): Promise<VerifiedAttestation> {
  const fresh = await fetchAttestation(config);
  await setConfigValue(
    db,
    ATTESTATION_CONFIG_KEY,
    fresh.token,
    nowEpochSeconds(),
  );
  return fresh;
}

/**
 * Returns a valid attestation, renewing from Broker Beta when the cached token
 * is missing, mis-bound, expired, or within the 12-hour renewal window.
 *
 * When renewal fails but a still-valid cached token exists, the cached token is
 * returned unless `throwOnFailure` is set (used by the admin refresh route).
 */
export async function ensureAttestation(
  db: SqliteDb,
  config: FederatedConfig,
  options: { force?: boolean; throwOnFailure?: boolean } = {},
): Promise<EnsuredAttestation> {
  const now = nowEpochSeconds();
  const cached = await readCachedAttestation(db, config, now);
  if (
    options.force !== true &&
    cached !== null &&
    cached.claims.exp - now > ATTESTATION_RENEWAL_WINDOW_SECONDS
  ) {
    return { ...cached, source: "cache" };
  }

  let pending: Promise<VerifiedAttestation>;
  if (renewalInFlight !== null) {
    pending = renewalInFlight;
  } else {
    pending = refreshAttestation(db, config);
    renewalInFlight = pending;
  }

  try {
    const fresh = await pending;
    return { ...fresh, source: "fresh" };
  } catch (error) {
    if (cached !== null && cached.claims.exp > now && options.throwOnFailure !== true) {
      console.error(
        "[provider-federated] attestation renewal failed; serving the still-valid cache",
        error instanceof Error ? error.message : String(error),
      );
      return { ...cached, source: "cache" };
    }
    throw error;
  } finally {
    if (renewalInFlight === pending) renewalInFlight = null;
  }
}

// ---------------------------------------------------------------------------
// Contract F receipt delivery
// ---------------------------------------------------------------------------

interface CachedReceiptEndpoint {
  endpoint: string;
  fetchedAt: number;
}

const receiptEndpointCache = new Map<string, CachedReceiptEndpoint>();

/** Clears the process-local Contract I metadata cache. */
export function clearReceiptEndpointCache(): void {
  receiptEndpointCache.clear();
}

function fallbackReceiptEndpoint(config: FederatedConfig): string {
  return config.signupReceiptFallbackUri;
}

/**
 * Resolves Broker Alpha's signup receipt endpoint. Discovery failures never
 * block a demo signup: the documented fallback path is used instead.
 */
export async function resolveSignupReceiptEndpoint(
  config: FederatedConfig,
  options: { forceRefresh?: boolean } = {},
): Promise<string> {
  const now = nowEpochSeconds();
  const cached = receiptEndpointCache.get(config.assertionIssuer);
  if (
    options.forceRefresh !== true &&
    cached !== undefined &&
    now - cached.fetchedAt < RECEIPT_ENDPOINT_CACHE_TTL_SECONDS
  ) {
    return cached.endpoint;
  }

  try {
    const response = await safeFetch(config.alphaMetadataUri, {
      headers: { accept: "application/json" },
      allowLoopback: config.allowLoopback,
    });
    if (!response.ok) return fallbackReceiptEndpoint(config);

    const raw: unknown = JSON.parse(response.bodyText);
    if (!isRecord(raw)) return fallbackReceiptEndpoint(config);
    if (typeof raw.issuer !== "string") return fallbackReceiptEndpoint(config);
    try {
      if (new URL(raw.issuer).origin !== config.assertionIssuer) {
        return fallbackReceiptEndpoint(config);
      }
    } catch {
      return fallbackReceiptEndpoint(config);
    }

    const conformant =
      BrokerMetadataSchema.safeParse(raw).success ||
      (config.allowLoopback &&
        BrokerMetadataSchema.safeParse(projectBrokerMetadataDocument(raw))
          .success);
    if (!conformant) return fallbackReceiptEndpoint(config);

    const endpoint = raw.signup_receipt_endpoint;
    if (typeof endpoint !== "string" || endpoint.trim() === "") {
      return fallbackReceiptEndpoint(config);
    }

    receiptEndpointCache.set(config.assertionIssuer, {
      endpoint,
      fetchedAt: now,
    });
    return endpoint;
  } catch {
    return fallbackReceiptEndpoint(config);
  }
}

function errorCodeFromBody(bodyText: string, fallback: string): string {
  try {
    const parsed: unknown = JSON.parse(bodyText);
    if (isRecord(parsed)) {
      const error = parsed.error;
      if (isRecord(error) && typeof error.code === "string" && error.code !== "") {
        return error.code.slice(0, 100);
      }
      if (typeof error === "string" && error !== "") {
        return error.slice(0, 100);
      }
    }
  } catch {
    // Fall through to the HTTP-derived code.
  }
  return fallback;
}

function isRetryableStatus(status: number): boolean {
  return status === 408 || status === 429 || (status >= 500 && status <= 599);
}

function retryDelaySeconds(attempt: number): number {
  const exponent = Math.max(0, attempt - 1);
  return Math.min(
    RECEIPT_RETRY_MAX_DELAY_SECONDS,
    RECEIPT_RETRY_BASE_SECONDS * 2 ** exponent,
  );
}

export type ReceiptDeliveryOutcome =
  | "delivered"
  | "retry"
  | "failed_terminal"
  | "skipped";

/**
 * Attempts one Contract F delivery. The caller must have claimed the row (or
 * invoke this through {@link deliverSignupReceipt}), so concurrent sweepers
 * cannot double-post.
 */
export async function deliverReceiptRow(
  db: SqliteDb,
  config: FederatedConfig,
  row: SignupReceiptRow,
  now: number = nowEpochSeconds(),
): Promise<ReceiptDeliveryOutcome> {
  if (row.status === "delivered" || row.status === "failed_terminal") {
    return "skipped";
  }

  const claimed = await claimReceipt(
    db,
    row.id,
    now,
    now - RECEIPT_STALE_IN_FLIGHT_SECONDS,
  );
  if (claimed === 0) return "skipped";

  const attempt = row.attempt_count + 1;

  const retry = async (
    lastHttpStatus: number | null,
    errorCode: string,
  ): Promise<ReceiptDeliveryOutcome> => {
    if (attempt >= RECEIPT_RETRY_MAX_ATTEMPTS) {
      await finishReceipt(db, row.id, {
        status: "failed_terminal",
        nextAttemptAt: now,
        lastHttpStatus,
        lastErrorCode: errorCode,
        now,
      });
      return "failed_terminal";
    }
    await finishReceipt(db, row.id, {
      status: "pending",
      nextAttemptAt: now + retryDelaySeconds(attempt),
      lastHttpStatus,
      lastErrorCode: errorCode,
      now,
    });
    return "retry";
  };

  const terminal = async (
    lastHttpStatus: number | null,
    errorCode: string,
  ): Promise<ReceiptDeliveryOutcome> => {
    await finishReceipt(db, row.id, {
      status: "failed_terminal",
      nextAttemptAt: now,
      lastHttpStatus,
      lastErrorCode: errorCode,
      now,
    });
    return "failed_terminal";
  };

  try {
    const response = await safePost(
      row.receipt_endpoint,
      {
        signup_token: row.signup_token,
        rp_attestation: row.rp_attestation,
      },
      { allowLoopback: config.allowLoopback },
    );

    if (response.ok) {
      await finishReceipt(db, row.id, {
        status: "delivered",
        nextAttemptAt: now,
        lastHttpStatus: response.status,
        lastErrorCode: null,
        now,
      });
      return "delivered";
    }

    const errorCode = errorCodeFromBody(
      response.bodyText,
      `http_${response.status}`,
    );
    if (isRetryableStatus(response.status)) {
      return retry(response.status, errorCode);
    }
    return terminal(response.status, errorCode);
  } catch (error) {
    if (error instanceof SafeHttpError) {
      if (error.code === "timeout" || error.code === "network_error") {
        return retry(null, error.code);
      }
      return terminal(error.status ?? null, error.code);
    }
    return terminal(null, "network_error");
  }
}

/** Loads and delivers one receipt; used for best-effort immediate delivery. */
export async function deliverSignupReceipt(
  db: SqliteDb,
  config: FederatedConfig,
  id: string,
  now: number = nowEpochSeconds(),
): Promise<ReceiptDeliveryOutcome> {
  const row = await receiptById(db, id);
  if (row === null) return "skipped";
  return deliverReceiptRow(db, config, row, now);
}

export interface ReceiptSweepResult {
  attempted: number;
  delivered: number;
  retry: number;
  failed_terminal: number;
  skipped: number;
}

/** Sweeps due pending receipts; called by the scheduled cron and Node timer. */
export async function sweepSignupReceipts(
  db: SqliteDb,
  config: FederatedConfig,
  now: number = nowEpochSeconds(),
  limit: number = RECEIPT_SWEEP_LIMIT,
): Promise<ReceiptSweepResult> {
  const rows = await dueReceipts(
    db,
    now,
    limit,
    now - RECEIPT_STALE_IN_FLIGHT_SECONDS,
  );
  const result: ReceiptSweepResult = {
    attempted: rows.length,
    delivered: 0,
    retry: 0,
    failed_terminal: 0,
    skipped: 0,
  };

  for (const row of rows) {
    try {
      const outcome = await deliverReceiptRow(db, config, row, now);
      result[outcome] += 1;
    } catch (error) {
      result.retry += 1;
      console.error(
        "[provider-federated] receipt_delivery_failed",
        error instanceof Error ? error.message : String(error),
      );
    }
  }
  return result;
}
