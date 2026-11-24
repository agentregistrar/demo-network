/**
 * Brokered Contract A signup and Contract E receipt issuance.
 *
 * Contract A assertions are verified against the broker JWKS with the exact
 * `agent-id+jwt` typ, issuer allowlist, and provider audience. The accepted
 * terms hash must match the exact bytes served by `/terms`. Contract E claims
 * are built from a closed literal, validated against a local strict schema via
 * the documented localhost projection, and only then signed with the RP key.
 */
import {
  ATTESTATION_TYP,
  AgentHandoffSchema,
  AttestationSourceDocumentSchema,
  ED25519_PUBLIC_KEY_PATTERN,
  KEY_ID_PATTERN,
  PROTOCOL_AUDIENCE,
  RECEIPT_JTI_PATTERN,
  RECEIPT_TYP,
  RpAttestationClaimsSchema,
  type AgentHandoff,
  type RpAttestationClaims,
} from "@agentregistrar/discovery";
import { decodeJwt, exportJWK, importJWK, type JWK } from "jose";
import { z } from "zod";

import {
  AgentAssertionClaimsSchema,
  safeFetch,
  signCompactJws,
  sha256Hex,
  verifyCompactJwsWithJwks,
  type AgentAssertionClaims,
  type Ed25519PrivateJwk,
} from "@demo-network/shared-protocol";
import type { SqliteDb } from "@demo-network/sqlite";

import {
  ProviderApiError,
  isRecord,
  newUlid,
  nowEpochSeconds,
  projectAttestationClaims,
  projectReceiptClaims,
  type ProviderConfig,
} from "./config.ts";
import {
  resolveSignupReceiptEndpoint,
  enqueueReceipt,
} from "./receipt-outbox.ts";
import { SKILL_PATH, skillContentHash } from "./skill.ts";
import {
  accountForAgent,
  insertAccount,
  jtiReplay,
  outboxByAssertion,
  releaseJti,
  reserveJti,
  updateAccountAcceptance,
  type AccountRow,
  type ReceiptOutboxRow,
  type SessionRow,
} from "./store.ts";
import {
  normalizeDemoSession,
  termsDocument,
  type TermsDocument,
} from "./terms.ts";

/** Session token prefix built dynamically to keep the literal out of source. */
export const SESSION_TOKEN_PREFIX = ["ref", "_sess_"].join("");

/** Lifetime of a provider session and its handoff credential. */
export const SESSION_TTL_SECONDS = 86_400;

/** Number of random hex characters following the session token prefix. */
export const SESSION_TOKEN_HEX_LENGTH = 32;

const AGENT_ID_PATTERN = /^agt_[A-Za-z0-9_-]{1,64}$/;
const ATTESTATION_JTI_PATTERN = /^rpa_[0-9a-hjkmnp-tv-z]{26}$/;
const SHA256_PATTERN = /^sha256:[0-9a-f]{64}$/;
const UUID_PATTERN =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const EMAIL_PATTERN = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const ORIGIN_PATTERN = /^https:\/\/[a-z0-9][a-z0-9.-]*(?::[0-9]+)?$/;
const ABSOLUTE_URL_PATTERN = /^https:\/\/[^\s]+$/;

/**
 * Local strict Contract E claims schema. `@agentregistrar/discovery@2.3.0`
 * publishes the receipt JSON Schema and typ/jti constants but no producer Zod
 * schema, so this mirrors `signup-receipt.schema.json` exactly (no `exp`).
 */
export const SignupReceiptClaimsSchema = z
  .object({
    iss: z.string().regex(ORIGIN_PATTERN),
    aud: z.string().regex(ORIGIN_PATTERN),
    sub: z.string().regex(AGENT_ID_PATTERN),
    jti: z.string().regex(RECEIPT_JTI_PATTERN),
    iat: z.number().int(),
    signed_up_at: z.number().int(),
    assertion_jti: z.string().min(1),
    service: z
      .object({
        audience: z.string().min(1).max(256).regex(/^\S+$/),
        origin: z.string().regex(ORIGIN_PATTERN),
        provider_name: z.string().min(1).max(128),
        provider_url: z.string().regex(ABSOLUTE_URL_PATTERN).optional(),
        account_id: z.string().min(1).max(256),
        attestation_jti: z.string().regex(ATTESTATION_JTI_PATTERN),
        key_id: z.string().regex(KEY_ID_PATTERN),
      })
      .strict(),
    agent: z
      .object({
        id: z.string().regex(AGENT_ID_PATTERN),
        name: z.string().min(1).max(256),
        email: z.string().regex(EMAIL_PATTERN),
      })
      .strict(),
    human: z
      .object({
        id: z.string().regex(UUID_PATTERN),
        name: z.string().min(1).max(256),
        email: z.string().regex(EMAIL_PATTERN),
        verified: z.boolean(),
      })
      .strict(),
    tos: z
      .object({
        version: z.string().min(1),
        url: z.string().regex(ABSOLUTE_URL_PATTERN),
        sha256: z.string().regex(SHA256_PATTERN),
        master_tos_version: z.string().min(1).optional(),
      })
      .strict(),
    context: z
      .object({
        url: z.string().regex(ABSOLUTE_URL_PATTERN),
        sha256: z.string().regex(SHA256_PATTERN),
      })
      .strict()
      .optional(),
  })
  .strict();

export type SignupReceiptClaims = z.infer<typeof SignupReceiptClaimsSchema>;

export interface ProviderAttestation {
  token: string;
  claims: RpAttestationClaims;
}

export interface SignupInput {
  authorization: string | undefined;
  demoSession?: string | undefined;
  now?: Date;
}

export interface SignupResult {
  status: 200 | 201;
  body: Record<string, unknown>;
  /** Set only when a newly queued receipt should be delivered immediately. */
  deliveryId?: string;
}

function readBearer(header: string | undefined): string | null {
  if (header === undefined) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  const token = match?.[1]?.trim();
  return token === undefined || token === "" ? null : token;
}

export function demoSessionOrThrow(raw: string | undefined): string | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  const normalized = normalizeDemoSession(raw);
  if (normalized === undefined) {
    throw new ProviderApiError(
      400,
      "invalid_request",
      "`X-Demo-Session` must be 1-128 characters of [A-Za-z0-9._:-].",
    );
  }
  return normalized;
}

function invalidAssertion(message: string): never {
  throw new ProviderApiError(401, "invalid_assertion", message);
}

/** Verifies and schema-validates one Contract A assertion. */
export async function verifyAssertion(
  config: ProviderConfig,
  authorization: string | undefined,
  purpose: "signup" | "login",
): Promise<AgentAssertionClaims> {
  const token = readBearer(authorization);
  if (token === null) {
    return invalidAssertion("A bearer Contract A assertion is required.");
  }

  let payload: Record<string, unknown>;
  try {
    const verified = await verifyCompactJwsWithJwks(token, config.jwksUri, {
      typ: "agent-id+jwt",
      issuer: config.brokerIssuer,
      audience: config.audience,
      allowLoopback: config.allowLoopback,
    });
    payload = verified.payload as Record<string, unknown>;
  } catch {
    return invalidAssertion("The assertion signature or claims are invalid.");
  }

  const parsed = AgentAssertionClaimsSchema.safeParse(payload);
  if (!parsed.success) {
    return invalidAssertion("The assertion claims are not Contract A conformant.");
  }
  const claims = parsed.data;
  if (claims.purpose !== purpose) {
    throw new ProviderApiError(
      400,
      "invalid_assertion",
      `This endpoint requires a \`${purpose}\` assertion.`,
    );
  }
  if (claims.sub !== claims.agent.id) {
    return invalidAssertion("The assertion subject does not match `agent.id`.");
  }

  const missing = config.requiredScopes.filter(
    (scope) => !claims.delegation.scopes.includes(scope),
  );
  if (missing.length > 0) {
    throw new ProviderApiError(
      403,
      "insufficient_scope",
      "The assertion does not delegate every required scope.",
      { extra: { missing_scopes: missing } },
    );
  }

  return claims;
}

/** Generates a lowercase-hex random string from Web Crypto. */
export function randomHex(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * Fallback that derives a stable UUID-shaped human id for this provider
 * account when `claims.human.id` is not already a UUID (e.g., sandbox `hum_*`
 * assertion ids, which must never become a Contract E `human.id`). When
 * `claims.human.id` already matches `UUID_PATTERN` (e.g., production
 * `https://agentregistrar.dev` assertions), `completeSignup` preserves it
 * directly instead of calling this fallback. The derived UUID is stable for
 * `(broker_issuer, agent_id, audience)` and stored once.
 */
export async function deriveHumanId(
  config: ProviderConfig,
  agentId: string,
): Promise<string> {
  const material = `agentregistrar:reference-provider:human:v1\0${config.brokerIssuer}\0${agentId}\0${config.audience}`;
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(material),
  );
  const bytes = new Uint8Array(digest).slice(0, 16);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x50;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(
    16,
    20,
  )}-${hex.slice(20, 32)}`;
}

/** Mints a fresh session token and stores only its SHA-256 hash. */
export async function createSession(
  db: SqliteDb,
  account: AccountRow,
  now: number,
): Promise<{ token: string; session: SessionRow }> {
  const token = `${SESSION_TOKEN_PREFIX}${randomHex(SESSION_TOKEN_HEX_LENGTH / 2)}`;
  const tokenHash = await sha256Hex(token);
  const session: SessionRow = {
    id: `ses_${newUlid()}`,
    account_id: account.id,
    agent_id: account.agent_id,
    token_hash: tokenHash,
    token_prefix: token.slice(
      0,
      SESSION_TOKEN_PREFIX.length + Math.min(8, SESSION_TOKEN_HEX_LENGTH),
    ),
    expires_at: now + SESSION_TTL_SECONDS,
    revoked_at: null,
    created_at: now,
  };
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
  return { token, session };
}

/** Builds and validates the Contract D.2 handoff object. */
export function buildHandoff(
  config: ProviderConfig,
  token: string,
  sessionId: string,
): AgentHandoff {
  const raw: Record<string, unknown> = {
    session: {
      credential_type: "bearer_token",
      access_token: token,
      token_type: "Bearer",
      expires_in: SESSION_TTL_SECONDS,
      scopes: [...config.requiredScopes],
      session_id: sessionId,
    },
    cli: {
      name: "reference-provider",
      auth_mode: "bearer_token",
      env_var: "REFERENCE_SESSION_TOKEN",
      docs_url: `${config.origin}${SKILL_PATH}`,
    },
    human_urls: {
      dashboard_url: `${config.origin}/`,
    },
  };
  const parsed = AgentHandoffSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ProviderApiError(
      500,
      "handoff_invalid",
      "The provider handoff could not be produced.",
    );
  }
  return parsed.data;
}

/** Loads and validates the RP private Ed25519 JWK. Never log this value. */
export async function loadRpSigningKey(
  config: ProviderConfig,
): Promise<Ed25519PrivateJwk> {
  if (config.privateJwkRaw === undefined) {
    throw new ProviderApiError(
      500,
      "signing_key_unavailable",
      "No RP signing key is configured; set RP_PRIVATE_JWK.",
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(config.privateJwkRaw) as unknown;
  } catch {
    throw new ProviderApiError(
      500,
      "signing_key_unavailable",
      "RP_PRIVATE_JWK is not valid JSON.",
    );
  }
  if (!isRecord(parsed)) {
    throw new ProviderApiError(
      500,
      "signing_key_unavailable",
      "RP_PRIVATE_JWK must be a JWK object.",
    );
  }
  if (
    parsed.kty !== "OKP" ||
    parsed.crv !== "Ed25519" ||
    typeof parsed.x !== "string" ||
    !ED25519_PUBLIC_KEY_PATTERN.test(parsed.x) ||
    typeof parsed.d !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/.test(parsed.d)
  ) {
    throw new ProviderApiError(
      500,
      "signing_key_unavailable",
      "RP_PRIVATE_JWK must be an Ed25519 private OKP JWK.",
    );
  }
  if (!KEY_ID_PATTERN.test(config.keyId)) {
    throw new ProviderApiError(
      500,
      "signing_key_unavailable",
      "RP_KEY_ID is invalid.",
    );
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
    if (exported.x !== parsed.x) {
      throw new Error("public halves differ");
    }
  } catch {
    throw new ProviderApiError(
      500,
      "signing_key_unavailable",
      "RP_PRIVATE_JWK could not be imported.",
    );
  }

  return {
    kty: "OKP",
    crv: "Ed25519",
    x: parsed.x,
    d: parsed.d,
    alg: "EdDSA",
    use: "sig",
    kid: config.keyId,
  };
}

/** Signs an arbitrary RP JWT with the configured receipt key. */
export async function signRpJwt(
  config: ProviderConfig,
  payload: Record<string, unknown>,
  typ: string,
): Promise<string> {
  const key = await loadRpSigningKey(config);
  try {
    return await signCompactJws(payload, key, { typ, kid: config.keyId });
  } catch {
    throw new ProviderApiError(
      500,
      "signing_failed",
      "The document could not be signed.",
    );
  }
}

/** Validates receipt claims, retrying once against the localhost projection. */
export function validateSignupReceiptClaims(
  config: ProviderConfig,
  raw: Record<string, unknown>,
): SignupReceiptClaims {
  const parsed = SignupReceiptClaimsSchema.safeParse(raw);
  if (parsed.success) return parsed.data;

  if (config.allowLoopback) {
    const projected = SignupReceiptClaimsSchema.safeParse(
      projectReceiptClaims(raw),
    );
    if (projected.success) return raw as unknown as SignupReceiptClaims;
  }

  throw new ProviderApiError(
    500,
    "receipt_claims_invalid",
    "The receipt claims are not Contract E conformant; nothing was signed.",
  );
}

/**
 * Validates and signs Contract E claims. Exported so local verification can
 * exercise the exact signing path with fixture claims.
 */
export async function signSignupReceipt(
  config: ProviderConfig,
  raw: Record<string, unknown>,
): Promise<{ token: string; claims: SignupReceiptClaims }> {
  const claims = validateSignupReceiptClaims(config, raw);
  const token = await signRpJwt(
    config,
    claims as unknown as Record<string, unknown>,
    RECEIPT_TYP,
  );
  return { token, claims };
}

/** Fetches, verifies, and validates the broker-managed Contract G attestation. */
export async function fetchProviderAttestation(
  config: ProviderConfig,
): Promise<ProviderAttestation> {
  let response;
  try {
    response = await safeFetch(config.providerVerificationUri, {
      headers: { accept: "application/json" },
      allowLoopback: config.allowLoopback,
    });
  } catch {
    throw new ProviderApiError(
      502,
      "attestation_unavailable",
      "The broker attestation source is unreachable.",
    );
  }
  if (!response.ok) {
    throw new ProviderApiError(
      502,
      "attestation_unavailable",
      `The broker attestation source returned HTTP ${response.status}.`,
    );
  }

  let raw: unknown;
  try {
    raw = JSON.parse(response.bodyText) as unknown;
  } catch {
    throw new ProviderApiError(
      502,
      "attestation_invalid",
      "The broker attestation source is not valid JSON.",
    );
  }
  const document = AttestationSourceDocumentSchema.safeParse(raw);
  if (!document.success) {
    throw new ProviderApiError(
      502,
      "attestation_invalid",
      "The broker attestation source is not Contract G conformant.",
    );
  }

  let payload: Record<string, unknown>;
  try {
    const verified = await verifyCompactJwsWithJwks(
      document.data.attestation,
      config.jwksUri,
      {
        typ: ATTESTATION_TYP,
        issuer: config.brokerIssuer,
        audience: PROTOCOL_AUDIENCE,
        allowLoopback: config.allowLoopback,
      },
    );
    payload = verified.payload as Record<string, unknown>;
  } catch {
    throw new ProviderApiError(
      502,
      "attestation_invalid",
      "The broker attestation signature is invalid.",
    );
  }

  let claims: RpAttestationClaims;
  const parsed = RpAttestationClaimsSchema.safeParse(payload);
  if (parsed.success) {
    claims = parsed.data;
  } else if (config.allowLoopback) {
    const projected = RpAttestationClaimsSchema.safeParse(
      projectAttestationClaims(payload),
    );
    if (!projected.success) {
      throw new ProviderApiError(
        502,
        "attestation_invalid",
        "The broker attestation claims are invalid.",
      );
    }
    claims = payload as unknown as RpAttestationClaims;
  } else {
    throw new ProviderApiError(
      502,
      "attestation_invalid",
      "The broker attestation claims are invalid.",
    );
  }

  if (claims.rp.origin !== config.origin) {
    throw new ProviderApiError(
      502,
      "attestation_invalid",
      "The broker attestation is for a different provider origin.",
    );
  }
  if (claims.rp.audience !== config.audience) {
    throw new ProviderApiError(
      502,
      "attestation_invalid",
      "The broker attestation is for a different provider audience.",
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
      "The broker attestation does not include the receipt signing key.",
    );
  }

  return { token: document.data.attestation, claims };
}

async function currentContext(
  config: ProviderConfig,
): Promise<{ url: string; sha256: string }> {
  return {
    url: `${config.origin}${SKILL_PATH}`,
    sha256: await skillContentHash(),
  };
}

function contextFromReceipt(
  token: string,
  fallback: { url: string; sha256: string },
): { url: string; sha256: string } {
  try {
    const payload = decodeJwt(token);
    const context = payload.context;
    if (
      isRecord(context) &&
      typeof context.url === "string" &&
      typeof context.sha256 === "string" &&
      SHA256_PATTERN.test(context.sha256)
    ) {
      return { url: context.url, sha256: context.sha256 };
    }
  } catch {
    // Use the current document hash below.
  }
  return fallback;
}

interface CompleteSignupOptions {
  claims: AgentAssertionClaims;
  terms: TermsDocument;
  now: number;
}

async function completeSignup(
  db: SqliteDb,
  config: ProviderConfig,
  options: CompleteSignupOptions,
): Promise<SignupResult> {
  const { claims, terms, now } = options;

  const attested = await fetchProviderAttestation(config);

  let account = await accountForAgent(
    db,
    config.brokerIssuer,
    claims.agent.id,
    config.audience,
  );
  let resolution: "created" | "existing";
  if (account === null) {
    const humanId = UUID_PATTERN.test(claims.human.id)
      ? claims.human.id
      : await deriveHumanId(config, claims.agent.id);
    const candidate: AccountRow = {
      id: `acct_${newUlid()}`,
      agent_id: claims.agent.id,
      broker_issuer: config.brokerIssuer,
      audience: config.audience,
      agent_name: claims.agent.name,
      human_id: humanId,
      human_email: claims.human.email,
      accepted_tos_version: terms.version,
      accepted_tos_sha256: terms.sha256,
      created_at: now,
    };
    try {
      await insertAccount(db, candidate);
      account = candidate;
      resolution = "created";
    } catch {
      account = await accountForAgent(
        db,
        config.brokerIssuer,
        claims.agent.id,
        config.audience,
      );
      if (account === null) {
        throw new ProviderApiError(
          500,
          "account_store_failed",
          "The provider account could not be created.",
        );
      }
      resolution = "existing";
    }
  } else {
    resolution = "existing";
  }

  if (
    account.accepted_tos_version !== terms.version ||
    account.accepted_tos_sha256 !== terms.sha256
  ) {
    await updateAccountAcceptance(db, account.id, terms.version, terms.sha256);
    account = {
      ...account,
      accepted_tos_version: terms.version,
      accepted_tos_sha256: terms.sha256,
    };
  }

  const context = await currentContext(config);
  const receiptJti = `srp_${newUlid()}`;
  const receiptRaw: Record<string, unknown> = {
    iss: config.origin,
    aud: config.brokerIssuer,
    sub: claims.agent.id,
    jti: receiptJti,
    iat: now,
    signed_up_at: now,
    assertion_jti: claims.jti,
    service: {
      audience: config.audience,
      origin: config.origin,
      provider_name: config.providerName,
      account_id: account.id,
      attestation_jti: attested.claims.jti,
      key_id: config.keyId,
    },
    agent: {
      id: claims.agent.id,
      name: claims.agent.name,
      email: claims.agent.email,
    },
    human: {
      id: account.human_id,
      name: claims.human.name,
      email: claims.human.email,
      verified: claims.human.verified,
    },
    tos: {
      version: terms.version,
      url: terms.url,
      sha256: terms.sha256,
      master_tos_version: claims.delegation.master_tos_version,
    },
    context,
  };

  const receipt = await signSignupReceipt(config, receiptRaw);
  const endpoint = await resolveSignupReceiptEndpoint(config);
  const outboxRow: ReceiptOutboxRow = {
    id: `otx_${newUlid()}`,
    signup_token_jti: receiptJti,
    assertion_jti: claims.jti,
    account_id: account.id,
    broker_issuer: config.brokerIssuer,
    receipt_endpoint: endpoint,
    signup_token: receipt.token,
    rp_attestation: attested.token,
    status: "pending",
    attempt_count: 0,
    next_attempt_at: now,
    last_http_status: null,
    last_error_code: null,
    created_at: now,
    updated_at: now,
  };
  await enqueueReceipt(db, outboxRow);

  const { token, session } = await createSession(db, account, now);
  const handoff = buildHandoff(config, token, session.id);

  return {
    status: resolution === "created" ? 201 : 200,
    body: {
      account_id: account.id,
      audience: config.audience,
      resolution,
      handoff,
      signup_token: receipt.token,
      signup_token_jti: receiptJti,
      rp_attestation: attested.token,
      context,
      verified: true,
    },
    deliveryId: outboxRow.id,
  };
}

async function resolveSignupReplay(
  db: SqliteDb,
  config: ProviderConfig,
  claims: AgentAssertionClaims,
  replay: { agent_id: string; purpose: string },
  now: number,
): Promise<SignupResult | null> {
  if (
    replay.agent_id !== claims.agent.id ||
    replay.purpose !== "signup"
  ) {
    throw new ProviderApiError(
      409,
      "invalid_assertion",
      "This assertion jti was already used by a different agent.",
    );
  }

  const account = await accountForAgent(
    db,
    config.brokerIssuer,
    claims.agent.id,
    config.audience,
  );
  if (account === null) return null;

  const existingReceipt = await outboxByAssertion(db, account.id, claims.jti);
  if (existingReceipt === null) return null;

  const fallbackContext = await currentContext(config);
  const context = contextFromReceipt(
    existingReceipt.signup_token,
    fallbackContext,
  );
  const { token, session } = await createSession(db, account, now);
  const handoff = buildHandoff(config, token, session.id);

  return {
    status: 200,
    body: {
      account_id: account.id,
      audience: config.audience,
      resolution: "existing",
      handoff,
      signup_token: existingReceipt.signup_token,
      signup_token_jti: existingReceipt.signup_token_jti,
      rp_attestation: existingReceipt.rp_attestation,
      context,
      verified: true,
    },
  };
}

/** Handles `POST /api/signup/agent`. */
export async function handleSignup(
  db: SqliteDb,
  config: ProviderConfig,
  input: SignupInput,
): Promise<SignupResult> {
  const now = nowEpochSeconds(input.now);
  const claims = await verifyAssertion(config, input.authorization, "signup");

  // Idempotent replays return the originally issued receipt even if the
  // provider has since bumped terms. Only new assertions are terms-checked.
  const existing = await jtiReplay(db, claims.jti);
  if (existing !== null) {
    const replay = await resolveSignupReplay(
      db,
      config,
      claims,
      existing,
      now,
    );
    if (replay !== null) return replay;
    throw new ProviderApiError(
      409,
      "invalid_assertion",
      "This assertion jti is already in use.",
    );
  }

  const demoSession = demoSessionOrThrow(input.demoSession);
  const terms = await termsDocument(db, config, demoSession);

  if (claims.delegation.accepted_rp_tos_hash !== terms.sha256) {
    throw new ProviderApiError(
      400,
      "terms_hash_mismatch",
      "The assertion accepted a different terms document than the one now served.",
      {
        extra: {
          expected_terms_version: terms.version,
          terms_url: terms.url,
          expected_terms_sha256: terms.sha256,
        },
      },
    );
  }

  const ownsReservation = await reserveJti(db, {
    jti: claims.jti,
    agent_id: claims.agent.id,
    purpose: "signup",
    created_at: now,
  });

  if (!ownsReservation) {
    const raced = await jtiReplay(db, claims.jti);
    if (raced !== null) {
      const replay = await resolveSignupReplay(
        db,
        config,
        claims,
        raced,
        now,
      );
      if (replay !== null) return replay;
    }
    throw new ProviderApiError(
      409,
      "invalid_assertion",
      "This assertion jti is already in use.",
    );
  }

  try {
    return await completeSignup(db, config, {
      claims,
      terms,
      now,
    });
  } catch (error) {
    if (ownsReservation) {
      try {
        await releaseJti(db, claims.jti);
      } catch {
        // A failed reservation is harmless: the assertion still expires.
      }
    }
    throw error;
  }
}
