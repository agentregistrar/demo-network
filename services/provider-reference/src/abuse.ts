/**
 * Contract D.2 authenticated abuse reporting.
 *
 * The provider signs an `agent-rp-abuse+jwt` with its attested RP key and posts
 * `{ report, rp_attestation }` to the broker. The report is a current event:
 * `exp - iat` is exactly 300 seconds. Claims are validated against the local
 * Contract D.2 schema through the localhost projection, then signed unchanged.
 */
import {
  ABUSE_JTI_PATTERN,
  ABUSE_REPORT_LIFETIME_SECONDS,
  ABUSE_TYP,
} from "@agentregistrar/discovery";
import { z } from "zod";

import { safePost } from "@demo-network/shared-protocol";

import {
  ProviderApiError,
  newUlid,
  nowEpochSeconds,
  projectAbuseClaims,
  type ProviderConfig,
} from "./config.ts";
import { fetchProviderAttestation, signRpJwt } from "./signup.ts";

const AGENT_ID_PATTERN = /^agt_[A-Za-z0-9_-]{1,64}$/;
const ASSERTION_JTI_PATTERN = /^jti_[A-Za-z0-9_-]{1,64}$/;
const ORIGIN_PATTERN = /^https:\/\/[a-z0-9][a-z0-9.-]*(?::[0-9]+)?$/;

const EvidenceSchema = z
  .object({
    assertion_jti: z.string().regex(ASSERTION_JTI_PATTERN).optional(),
    signup_token_jti: z.string().regex(/^srp_[0-9a-hjkmnp-tv-z]{26}$/).optional(),
  })
  .strict();

export const AbuseReportInputSchema = z
  .object({
    agent_id: z.string().regex(AGENT_ID_PATTERN),
    reason: z.string().trim().min(1).max(500),
    evidence: EvidenceSchema.optional(),
  })
  .strict();

export type AbuseReportInput = z.infer<typeof AbuseReportInputSchema>;

/** Local strict Contract D.2 claims schema (no producer schema is published). */
export const AbuseReportClaimsSchema = z
  .object({
    iss: z.string().regex(ORIGIN_PATTERN),
    aud: z.string().regex(ORIGIN_PATTERN),
    jti: z.string().regex(ABUSE_JTI_PATTERN),
    iat: z.number().int(),
    exp: z.number().int(),
    agent_id: z.string().regex(AGENT_ID_PATTERN),
    reason: z.string().min(1).max(500),
    evidence: EvidenceSchema.optional(),
  })
  .strict()
  .refine(
    (claims) => claims.exp - claims.iat === ABUSE_REPORT_LIFETIME_SECONDS,
    { message: `exp - iat must equal ${ABUSE_REPORT_LIFETIME_SECONDS}` },
  );

export type AbuseReportClaims = z.infer<typeof AbuseReportClaimsSchema>;

export interface AbuseReportResult {
  status: number;
  body: Record<string, unknown>;
}

function validateClaims(
  config: ProviderConfig,
  raw: Record<string, unknown>,
): AbuseReportClaims {
  const parsed = AbuseReportClaimsSchema.safeParse(raw);
  if (parsed.success) return parsed.data;
  if (config.allowLoopback) {
    const projected = AbuseReportClaimsSchema.safeParse(
      projectAbuseClaims(raw),
    );
    if (projected.success) return raw as unknown as AbuseReportClaims;
  }
  throw new ProviderApiError(
    500,
    "abuse_claims_invalid",
    "The abuse report claims are not Contract D.2 conformant; nothing was sent.",
  );
}

/** Signs one Contract D.2 report with the configured RP key. */
export async function signAbuseReport(
  config: ProviderConfig,
  input: AbuseReportInput,
  now: number,
): Promise<{ token: string; claims: AbuseReportClaims }> {
  const raw: Record<string, unknown> = {
    iss: config.origin,
    aud: config.brokerIssuer,
    jti: `abr_${newUlid()}`,
    iat: now,
    exp: now + ABUSE_REPORT_LIFETIME_SECONDS,
    agent_id: input.agent_id,
    reason: input.reason,
    ...(input.evidence === undefined ? {} : { evidence: input.evidence }),
  };
  const claims = validateClaims(config, raw);
  const token = await signRpJwt(
    config,
    claims as unknown as Record<string, unknown>,
    ABUSE_TYP,
  );
  return { token, claims };
}

function parseBrokerBody(bodyText: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(bodyText) as unknown;
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Fall through to the bounded text form.
  }
  return {
    ok: false,
    broker_body_text: bodyText.slice(0, 2_000),
  };
}

/**
 * Signs and posts one abuse report to the broker, returning the broker status
 * and parsed body unchanged.
 */
export async function handleAbuseReport(
  config: ProviderConfig,
  body: Record<string, unknown>,
  now: Date = new Date(),
): Promise<AbuseReportResult> {
  const parsed = AbuseReportInputSchema.safeParse(body);
  if (!parsed.success) {
    throw new ProviderApiError(
      400,
      "invalid_request",
      "`agent_id`, `reason` (1-500 characters), and optional `evidence` are required.",
    );
  }

  const attested = await fetchProviderAttestation(config);
  const report = await signAbuseReport(
    config,
    parsed.data,
    nowEpochSeconds(now),
  );

  let response;
  try {
    response = await safePost(
      config.abuseUri,
      {
        report: report.token,
        rp_attestation: attested.token,
      },
      { allowLoopback: config.allowLoopback },
    );
  } catch {
    throw new ProviderApiError(
      502,
      "broker_unreachable",
      "The broker abuse endpoint is unreachable.",
    );
  }

  return {
    status: response.status,
    body: parseBrokerBody(response.bodyText),
  };
}
