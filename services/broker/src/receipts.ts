/**
 * Contract F signup receipts.
 *
 * The provider signs the receipt with an RP key that MUST be present in the
 * accompanying Contract G attestation with the `receipt` purpose. Receipts are
 * historical facts: `iat` and `signed_up_at` must fall inside the attestation
 * window even when the receipt is ingested later. Storage is idempotent on the
 * receipt `jti`.
 */
import {
  COMPACT_JWS_PATTERN,
  KEY_ID_PATTERN,
  RECEIPT_JTI_PATTERN,
  RECEIPT_TYP,
  type RpAttestationClaims,
} from "@agentregistrar/discovery";
import { compactVerify, decodeJwt, decodeProtectedHeader, importJWK, type JWK } from "jose";

import type { SqliteDb } from "@demo-network/sqlite";
import {
  BrokerApiError,
  isRecord,
  nowEpochSeconds,
  type BrokerConfig,
} from "./config.ts";
import { verifyRpAttestation } from "./attestation.ts";
import {
  insertSignupReceipt,
  isUniqueViolation,
  sandboxAgentById,
  signupReceiptByJti,
  type SignupReceiptRow,
} from "./store.ts";

const AGENT_ID_PATTERN = /^agt_[A-Za-z0-9_-]{1,64}$/;

export interface SignupReceiptResult {
  status: 200 | 201;
  body: Record<string, unknown>;
}

function badRequest(message: string): never {
  throw new BrokerApiError(400, "invalid_request", message);
}

function invalidReceipt(message: string): never {
  throw new BrokerApiError(401, "invalid_signup_token", message);
}

function requireString(
  value: unknown,
  field: string,
  maxLength = 1_024,
): string {
  if (typeof value !== "string" || value.trim() === "" || value.length > maxLength) {
    invalidReceipt(`The signup token field \`${field}\` is missing or invalid.`);
  }
  return value;
}

function requireInteger(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    invalidReceipt(`The signup token field \`${field}\` is missing or invalid.`);
  }
  return value;
}

function requireRecord(
  value: unknown,
  field: string,
): Record<string, unknown> {
  if (!isRecord(value)) {
    invalidReceipt(`The signup token field \`${field}\` is missing or invalid.`);
  }
  return value;
}

async function verifyReceiptSignature(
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
    if (!isRecord(payload)) return invalidReceipt("The signup token payload is malformed.");
    return payload;
  } catch (error) {
    if (error instanceof BrokerApiError) throw error;
    return invalidReceipt("The signup token signature is invalid.");
  }
}

/**
 * Verifies `{ signup_token, rp_attestation }` and stores the receipt once.
 * Returns 201 for a new receipt and 200 for an idempotent replay.
 */
export async function acceptSignupReceipt(
  db: SqliteDb,
  config: BrokerConfig,
  body: Record<string, unknown>,
): Promise<SignupReceiptResult> {
  const rpAttestation = body.rp_attestation;
  if (
    typeof rpAttestation !== "string" ||
    rpAttestation.length === 0 ||
    !COMPACT_JWS_PATTERN.test(rpAttestation)
  ) {
    badRequest("`rp_attestation` must be a compact Contract G JWS.");
  }

  const signupToken = body.signup_token ?? body.receipt;
  if (
    typeof signupToken !== "string" ||
    signupToken.length === 0 ||
    !COMPACT_JWS_PATTERN.test(signupToken)
  ) {
    badRequest("`signup_token` must be a compact Contract E JWS.");
  }

  const { claims: attestation } = await verifyRpAttestation(
    db,
    config,
    rpAttestation,
  );

  let headerKid: string;
  try {
    const header = decodeProtectedHeader(signupToken);
    if (header.alg !== "EdDSA" || header.typ !== RECEIPT_TYP) {
      return invalidReceipt("The signup token header is not a signup receipt.");
    }
    if (typeof header.kid !== "string" || !KEY_ID_PATTERN.test(header.kid)) {
      return invalidReceipt("The signup token header has no usable kid.");
    }
    headerKid = header.kid;
  } catch {
    return invalidReceipt("The signup token header is malformed.");
  }

  const attestedKey = attestation.keys.find((key) => key.kid === headerKid);
  if (attestedKey === undefined || !attestedKey.purposes.includes("receipt")) {
    return invalidReceipt(
      "The signup token key is not attested for the receipt purpose.",
    );
  }

  const claims = await verifyReceiptSignature(signupToken, attestedKey);

  const issuer = requireString(claims.iss, "iss", 2_048);
  if (issuer !== attestation.rp.origin) {
    return invalidReceipt(
      "The signup token issuer does not match the attested RP origin.",
    );
  }

  const audience = requireString(claims.aud, "aud", 2_048);
  if (audience !== config.issuer) {
    return invalidReceipt("The signup token audience is not this broker.");
  }

  const receiptJti = requireString(claims.jti, "jti", 64);
  if (!RECEIPT_JTI_PATTERN.test(receiptJti)) {
    return invalidReceipt(
      "The signup token jti is not a signup receipt id (`srp_` + 26).",
    );
  }

  const agentId = requireString(claims.sub, "sub", 128);
  if (!AGENT_ID_PATTERN.test(agentId)) {
    return invalidReceipt("The signup token subject is not an agent id.");
  }

  const assertionJti = requireString(claims.assertion_jti, "assertion_jti", 128);
  const iat = requireInteger(claims.iat, "iat");
  const signedUpAt = requireInteger(claims.signed_up_at, "signed_up_at");
  if (iat < attestation.iat || iat > attestation.exp) {
    return invalidReceipt("The signup token was not signed inside the attestation window.");
  }
  if (signedUpAt < attestation.iat || signedUpAt > attestation.exp) {
    return invalidReceipt("The signup time is outside the attestation window.");
  }

  const service = requireRecord(claims.service, "service");
  if (requireString(service.origin, "service.origin", 2_048) !== issuer) {
    return invalidReceipt("The signup token service origin does not match `iss`.");
  }
  if (
    requireString(service.audience, "service.audience", 256) !==
    attestation.rp.audience
  ) {
    return invalidReceipt("The signup token audience does not match the attestation.");
  }
  if (requireString(service.attestation_jti, "service.attestation_jti", 64) !== attestation.jti) {
    return invalidReceipt("The signup token names a different attestation.");
  }
  if (requireString(service.key_id, "service.key_id", 64) !== headerKid) {
    return invalidReceipt("The signup token service key does not match its header kid.");
  }
  const accountId = requireString(service.account_id, "service.account_id", 256);

  const agent = requireRecord(claims.agent, "agent");
  if (requireString(agent.id, "agent.id", 128) !== agentId) {
    return invalidReceipt("The signup token agent id does not match its subject.");
  }
  requireRecord(claims.human, "human");

  const existing = await signupReceiptByJti(db, receiptJti);
  if (existing !== null) {
    if (existing.assertion_jti !== assertionJti || existing.agent_id !== agentId) {
      throw new BrokerApiError(
        409,
        "receipt_conflict",
        "A different signup receipt already uses this jti.",
      );
    }
    return {
      status: 200,
      body: {
        receipt_jti: receiptJti,
        duplicate: true,
        attestation_jti: existing.attestation_jti,
      },
    };
  }

  const sandboxAgent = await sandboxAgentById(db, agentId);
  const receipt: SignupReceiptRow = {
    receipt_jti: receiptJti,
    assertion_jti: assertionJti,
    session_id: sandboxAgent?.session_id ?? null,
    agent_id: agentId,
    provider_origin: issuer,
    audience: attestation.rp.audience,
    account_id: accountId,
    source: "rp_signed",
    attestation_jti: attestation.jti,
    attestation_issuer: attestation.iss,
    receipt_jws: signupToken,
    created_at: nowEpochSeconds(),
  };

  try {
    await insertSignupReceipt(db, receipt);
  } catch (error) {
    if (isUniqueViolation(error)) {
      const raced = await signupReceiptByJti(db, receiptJti);
      if (raced !== null) {
        return {
          status: 200,
          body: {
            receipt_jti: receiptJti,
            duplicate: true,
            attestation_jti: raced.attestation_jti,
          },
        };
      }
    }
    throw new BrokerApiError(
      500,
      "receipt_store_failed",
      "The signup receipt could not be stored.",
    );
  }

  return {
    status: 201,
    body: {
      receipt_jti: receiptJti,
      duplicate: false,
      attestation_jti: attestation.jti,
    },
  };
}
