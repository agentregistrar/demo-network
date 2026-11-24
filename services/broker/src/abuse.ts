/**
 * Contract D.2 authenticated abuse reports.
 *
 * A report is a five-minute `agent-rp-abuse+jwt` signed by an RP key with the
 * `abuse` purpose in the accompanying attestation. Accepted reports suspend the
 * target sandbox agent and land in its virtual inbox. Duplicate `jti` values are
 * acknowledged without repeating side effects.
 */
import {
  ABUSE_JTI_PATTERN,
  ABUSE_REPORT_LIFETIME_SECONDS,
  ABUSE_TYP,
  CLOCK_SKEW_SECONDS,
  COMPACT_JWS_PATTERN,
  KEY_ID_PATTERN,
  type RpAttestationClaims,
} from "@agentregistrar/discovery";
import { compactVerify, decodeProtectedHeader, importJWK, type JWK } from "jose";

import type { SqliteDb } from "@demo-network/sqlite";

import { verifyRpAttestation } from "./attestation.ts";
import {
  BrokerApiError,
  isRecord,
  nowEpochSeconds,
  type BrokerConfig,
} from "./config.ts";
import {
  abuseReportByJti,
  insertAbuseReport,
  insertVirtualInbox,
  isUniqueViolation,
  sandboxAgentById,
  suspendSandboxAgent,
} from "./store.ts";

const AGENT_ID_PATTERN = /^agt_[A-Za-z0-9_-]{1,64}$/;

export interface AbuseReportResult {
  status: 200 | 201;
  body: Record<string, unknown>;
}

function badRequest(message: string): never {
  throw new BrokerApiError(400, "invalid_request", message);
}

function invalidReport(message: string): never {
  throw new BrokerApiError(401, "invalid_abuse_report", message);
}

function readBearer(header: string | undefined): string | null {
  if (header === undefined) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  const token = match?.[1]?.trim();
  return token === undefined || token === "" ? null : token;
}

function requireString(value: unknown, field: string, maxLength: number): string {
  if (typeof value !== "string" || value.trim() === "" || value.length > maxLength) {
    invalidReport(`The abuse report field \`${field}\` is missing or invalid.`);
  }
  return value;
}

function requireInteger(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    invalidReport(`The abuse report field \`${field}\` is missing or invalid.`);
  }
  return value;
}

async function verifyReportSignature(
  token: string,
  key: RpAttestationClaims["keys"][number],
): Promise<Record<string, unknown>> {
  try {
    const jwk = await importJWK(
      { kty: "OKP", crv: "Ed25519", x: key.x } as JWK,
      "EdDSA",
    );
    const verified = await compactVerify(token, jwk, { algorithms: ["EdDSA"] });
    const payload = JSON.parse(new TextDecoder().decode(verified.payload)) as unknown;
    if (!isRecord(payload)) return invalidReport("The abuse report payload is malformed.");
    return payload;
  } catch (error) {
    if (error instanceof BrokerApiError) throw error;
    return invalidReport("The abuse report signature is invalid.");
  }
}

/**
 * Verifies and applies one Contract D.2 abuse report.
 */
export async function handleAbuseReport(
  db: SqliteDb,
  config: BrokerConfig,
  body: Record<string, unknown>,
  authorization: string | undefined,
  now: Date = new Date(),
): Promise<AbuseReportResult> {
  const rpAttestation = body.rp_attestation;
  if (
    typeof rpAttestation !== "string" ||
    rpAttestation.length === 0 ||
    !COMPACT_JWS_PATTERN.test(rpAttestation)
  ) {
    badRequest("`rp_attestation` must be a compact Contract G JWS.");
  }

  let reportToken = body.report;
  if (typeof reportToken !== "string" || reportToken.length === 0) {
    const bearer = readBearer(authorization);
    if (bearer !== null) reportToken = bearer;
  }
  if (
    typeof reportToken !== "string" ||
    reportToken.length === 0 ||
    !COMPACT_JWS_PATTERN.test(reportToken)
  ) {
    badRequest(
      "`report` must be a compact Contract D.2 JWS (or send it as a bearer token).",
    );
  }

  const { claims: attestation } = await verifyRpAttestation(
    db,
    config,
    rpAttestation,
  );

  let headerKid: string;
  try {
    const header = decodeProtectedHeader(reportToken);
    if (header.alg !== "EdDSA" || header.typ !== ABUSE_TYP) {
      return invalidReport("The abuse report header is not an abuse report JWT.");
    }
    if (typeof header.kid !== "string" || !KEY_ID_PATTERN.test(header.kid)) {
      return invalidReport("The abuse report header has no usable kid.");
    }
    headerKid = header.kid;
  } catch {
    return invalidReport("The abuse report header is malformed.");
  }

  const attestedKey = attestation.keys.find((key) => key.kid === headerKid);
  if (attestedKey === undefined || !attestedKey.purposes.includes("abuse")) {
    return invalidReport(
      "The abuse report key is not attested for the abuse purpose.",
    );
  }

  const claims = await verifyReportSignature(reportToken, attestedKey);
  const report = claims;

  const issuer = requireString(report.iss, "iss", 2_048);
  if (issuer !== attestation.rp.origin) {
    return invalidReport(
      "The abuse report issuer does not match the attested RP origin.",
    );
  }
  const audience = requireString(report.aud, "aud", 2_048);
  if (audience !== config.issuer) {
    return invalidReport("The abuse report audience is not this broker.");
  }

  const jti = requireString(report.jti, "jti", 64);
  if (!ABUSE_JTI_PATTERN.test(jti)) {
    return invalidReport(
      "The abuse report jti is not an abuse report id (`abr_` + 26).",
    );
  }

  const iat = requireInteger(report.iat, "iat");
  const exp = requireInteger(report.exp, "exp");
  if (exp - iat !== ABUSE_REPORT_LIFETIME_SECONDS) {
    return invalidReport(
      `The abuse report lifetime must be exactly ${ABUSE_REPORT_LIFETIME_SECONDS} seconds.`,
    );
  }
  const nowSeconds = nowEpochSeconds(now);
  if (nowSeconds < iat - CLOCK_SKEW_SECONDS || nowSeconds > exp) {
    return invalidReport("The abuse report is expired or not yet valid.");
  }
  if (
    attestation.exp <= nowSeconds ||
    attestation.iat > nowSeconds + CLOCK_SKEW_SECONDS ||
    iat < attestation.iat - CLOCK_SKEW_SECONDS ||
    iat > attestation.exp
  ) {
    return invalidReport(
      "The provider attestation is expired or not valid for this report.",
    );
  }

  const agentId = requireString(report.agent_id, "agent_id", 128);
  if (!AGENT_ID_PATTERN.test(agentId)) {
    return invalidReport("The abuse report target is not an agent id.");
  }
  const reason = requireString(report.reason, "reason", 500);

  const existing = await abuseReportByJti(db, jti);
  if (existing !== null) {
    return {
      status: 200,
      body: {
        ok: true,
        jti,
        duplicate: true,
        agent_id: existing.agent_id,
        suspended: false,
      },
    };
  }

  const evidence = isRecord(report.evidence) ? report.evidence : null;
  try {
    await insertAbuseReport(db, {
      jti,
      provider_origin: issuer,
      agent_id: agentId,
      reason,
      summary: evidence === null ? null : JSON.stringify(evidence),
      created_at: nowSeconds,
    });
  } catch (error) {
    if (isUniqueViolation(error)) {
      return {
        status: 200,
        body: { ok: true, jti, duplicate: true, agent_id: agentId, suspended: false },
      };
    }
    throw new BrokerApiError(
      500,
      "abuse_store_failed",
      "The abuse report could not be stored.",
    );
  }

  const agent = await sandboxAgentById(db, agentId);
  let suspended = false;
  if (agent !== null) {
    const changes = await suspendSandboxAgent(db, agentId);
    suspended = agent.status !== "suspended" || changes > 0;
    await insertVirtualInbox(db, {
      id: crypto.randomUUID(),
      session_id: agent.session_id,
      recipient: agent.email,
      kind: "abuse_suspension",
      subject: `Abuse report ${jti}: agent suspended`,
      body: `Provider ${issuer} reported agent ${agentId}. Reason: ${reason}`,
      created_at: nowSeconds,
    });
  }

  return {
    status: 201,
    body: {
      ok: true,
      jti,
      duplicate: false,
      agent_id: agentId,
      suspended,
    },
  };
}
