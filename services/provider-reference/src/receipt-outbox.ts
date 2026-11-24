/**
 * Contract F receipt outbox.
 *
 * The provider discovers the broker's `signup_receipt_endpoint` from Contract I
 * metadata (15-minute cache, fallback `/api/broker/signup-receipt`), posts
 * `{ signup_token, rp_attestation }` through the SSRF-safe fetcher, and applies
 * the v2.3.0 retry matrix:
 *
 * - `200` / `201` -> `delivered`
 * - `400` / `401` / `409` -> `failed_terminal`
 * - `429` / `408` / `5xx` / network -> exponential backoff, at most 8 attempts
 */
import { BrokerMetadataSchema } from "@agentregistrar/discovery";

import {
  SafeHttpError,
  safeFetch,
  safePost,
} from "@demo-network/shared-protocol";
import type { SqliteDb } from "@demo-network/sqlite";

import {
  ProviderApiError,
  isRecord,
  nowEpochSeconds,
  projectBrokerMetadataDocument,
  type ProviderConfig,
} from "./config.ts";
import {
  claimOutbox,
  dueOutbox,
  finishOutbox,
  insertOutboxRow,
  outboxById,
  type ReceiptOutboxRow,
} from "./store.ts";

export const RECEIPT_ENDPOINT_CACHE_TTL_SECONDS = 15 * 60;
export const RETRY_BASE_SECONDS = 30;
export const RETRY_MAX_ATTEMPTS = 8;
export const RETRY_MAX_DELAY_SECONDS = 60 * 60;
export const STALE_IN_FLIGHT_SECONDS = 5 * 60;
export const OUTBOX_SWEEP_LIMIT = 20;

interface CachedReceiptEndpoint {
  endpoint: string;
  fetchedAt: number;
}

const receiptEndpointCache = new Map<string, CachedReceiptEndpoint>();

/** Clears the process-local Contract I metadata cache. */
export function clearReceiptEndpointCache(): void {
  receiptEndpointCache.clear();
}

function fallbackReceiptEndpoint(config: ProviderConfig): string {
  return `${config.brokerIssuer}/api/broker/signup-receipt`;
}

/**
 * Resolves the broker receipt endpoint. Discovery failures never block a demo
 * signup: the documented fallback path is used instead.
 */
export async function resolveSignupReceiptEndpoint(
  config: ProviderConfig,
  options: { forceRefresh?: boolean } = {},
): Promise<string> {
  const now = Math.floor(Date.now() / 1_000);
  const cached = receiptEndpointCache.get(config.brokerIssuer);
  if (
    options.forceRefresh !== true &&
    cached !== undefined &&
    now - cached.fetchedAt < RECEIPT_ENDPOINT_CACHE_TTL_SECONDS
  ) {
    return cached.endpoint;
  }

  try {
    const response = await safeFetch(config.brokerMetadataUri, {
      headers: { accept: "application/json" },
      allowLoopback: config.allowLoopback,
    });
    if (!response.ok) return fallbackReceiptEndpoint(config);

    const raw: unknown = JSON.parse(response.bodyText) as unknown;
    if (!isRecord(raw)) return fallbackReceiptEndpoint(config);
    if (typeof raw.issuer !== "string") return fallbackReceiptEndpoint(config);
    try {
      if (new URL(raw.issuer).origin !== config.brokerIssuer) {
        return fallbackReceiptEndpoint(config);
      }
    } catch {
      return fallbackReceiptEndpoint(config);
    }

    const parsed = BrokerMetadataSchema.safeParse(raw);
    const conformant =
      parsed.success ||
      (config.allowLoopback &&
        BrokerMetadataSchema.safeParse(projectBrokerMetadataDocument(raw)).success);
    if (!conformant) return fallbackReceiptEndpoint(config);

    const endpoint = raw.signup_receipt_endpoint;
    if (typeof endpoint !== "string" || endpoint.trim() === "") {
      return fallbackReceiptEndpoint(config);
    }

    receiptEndpointCache.set(config.brokerIssuer, {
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
    const parsed: unknown = JSON.parse(bodyText) as unknown;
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

function isTerminalStatus(status: number): boolean {
  return status >= 400 && status <= 499 && !isRetryableStatus(status);
}

function retryDelaySeconds(attempt: number): number {
  const exponent = Math.max(0, attempt - 1);
  return Math.min(RETRY_MAX_DELAY_SECONDS, RETRY_BASE_SECONDS * 2 ** exponent);
}

function isRetryableTransportError(error: SafeHttpError): boolean {
  return error.code === "timeout" || error.code === "network_error";
}

export type DeliveryOutcome =
  | "delivered"
  | "retry"
  | "failed_terminal"
  | "skipped";

/**
 * Attempts one delivery. The caller must have claimed the row (or call this via
 * {@link deliverOutboxById}), so concurrent sweepers cannot double-post.
 */
export async function deliverOutboxRow(
  db: SqliteDb,
  config: ProviderConfig,
  row: ReceiptOutboxRow,
  now: number = nowEpochSeconds(),
): Promise<DeliveryOutcome> {
  if (row.status === "delivered" || row.status === "failed_terminal") {
    return "skipped";
  }

  const claimed = await claimOutbox(
    db,
    row.id,
    now,
    now - STALE_IN_FLIGHT_SECONDS,
  );
  if (claimed === 0) return "skipped";

  const attempt = row.attempt_count + 1;

  const retry = async (
    lastHttpStatus: number | null,
    errorCode: string,
  ): Promise<DeliveryOutcome> => {
    if (attempt >= RETRY_MAX_ATTEMPTS) {
      await finishOutbox(db, row.id, {
        status: "failed_terminal",
        nextAttemptAt: now,
        lastHttpStatus,
        lastErrorCode: errorCode,
        now,
      });
      return "failed_terminal";
    }
    await finishOutbox(db, row.id, {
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
  ): Promise<DeliveryOutcome> => {
    await finishOutbox(db, row.id, {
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
      await finishOutbox(db, row.id, {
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
    if (isTerminalStatus(response.status)) {
      return terminal(response.status, errorCode);
    }
    return terminal(response.status, errorCode);
  } catch (error) {
    if (error instanceof SafeHttpError) {
      if (isRetryableTransportError(error)) {
        return retry(null, error.code);
      }
      return terminal(error.status ?? null, error.code);
    }
    return terminal(null, "network_error");
  }
}

/** Loads and delivers one outbox row, used for best-effort immediate delivery. */
export async function deliverOutboxById(
  db: SqliteDb,
  config: ProviderConfig,
  id: string,
  now: number = nowEpochSeconds(),
): Promise<DeliveryOutcome> {
  const row = await outboxById(db, id);
  if (row === null) return "skipped";
  return deliverOutboxRow(db, config, row, now);
}

export interface SweepResult {
  attempted: number;
  delivered: number;
  retry: number;
  failed_terminal: number;
  skipped: number;
}

/** Sweeps due pending rows; called by the five-minute scheduled cron. */
export async function sweepOutbox(
  db: SqliteDb,
  config: ProviderConfig,
  now: number = nowEpochSeconds(),
  limit: number = OUTBOX_SWEEP_LIMIT,
): Promise<SweepResult> {
  const rows = await dueOutbox(db, now, limit, now - STALE_IN_FLIGHT_SECONDS);
  const result: SweepResult = {
    attempted: rows.length,
    delivered: 0,
    retry: 0,
    failed_terminal: 0,
    skipped: 0,
  };

  for (const row of rows) {
    try {
      const outcome = await deliverOutboxRow(db, config, row, now);
      result[outcome] += 1;
    } catch (error) {
      result.retry += 1;
      console.error(
        "[provider] outbox_delivery_failed",
        error instanceof Error ? error.message : String(error),
      );
    }
  }
  return result;
}

/** Enqueues one receipt; the unique receipt jti makes this idempotent. */
export async function enqueueReceipt(
  db: SqliteDb,
  row: ReceiptOutboxRow,
): Promise<void> {
  try {
    await insertOutboxRow(db, row);
  } catch (error) {
    const existing = await outboxById(db, row.id);
    if (existing !== null) return;
    throw new ProviderApiError(
      500,
      "outbox_store_failed",
      "The signup receipt could not be queued.",
      { extra: { cause: error instanceof Error ? error.name : "unknown" } },
    );
  }
}

/** Public outbox view with no raw tokens or attestations. */
export function outboxPublicView(row: ReceiptOutboxRow): Record<string, unknown> {
  return {
    id: row.id,
    signup_token_jti: row.signup_token_jti,
    assertion_jti: row.assertion_jti,
    account_id: row.account_id,
    receipt_endpoint: row.receipt_endpoint,
    status: row.status,
    attempt_count: row.attempt_count,
    next_attempt_at: row.next_attempt_at,
    last_http_status: row.last_http_status,
    last_error_code: row.last_error_code,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}
