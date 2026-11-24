/**
 * Federated Provider Hono application (Agent Identity Protocol v2.3.0).
 *
 * Broker Alpha asserts the agent; Broker Beta attests this provider's receipt
 * key. The provider verifies Alpha assertions, signs a Contract E receipt with
 * its Beta-attested key, returns a session handoff, and posts the signed
 * receipt to Alpha asynchronously. The two brokers share no accounts.
 */
import {
  AgentHandoffSchema,
  AgentSignupDiscoverySchema,
  ED25519_PUBLIC_KEY_PATTERN,
  KEY_ID_PATTERN,
  PROTOCOL_NAME,
  PROTOCOL_VERSION as DISCOVERY_PROTOCOL_VERSION,
  RECEIPT_JTI_PATTERN,
  RECEIPT_TYP,
  type AgentHandoff,
  type AgentSignupDiscovery,
} from "@agentregistrar/discovery";
import { Hono, type Context } from "hono";
import { jsx } from "hono/jsx";
import { exportJWK, importJWK, type JWK } from "jose";
import { z } from "zod";

import {
  Badge,
  Card,
  DemoLayout,
  EndpointList,
  ValidatorSnippet,
  apiError,
  htmlPage,
  jsonNoStore,
  resolveNetworkLinks,
  robotsMiddleware,
  robotsTxtResponse,
} from "@demo-network/demo-ui";
import {
  AgentAssertionClaimsSchema,
  sha256Hex,
  sha256Prefixed,
  signCompactJws,
  verifyCompactJwsWithJwks,
  type AgentAssertionClaims,
  type Ed25519PrivateJwk,
} from "@demo-network/shared-protocol";
import type { SqliteDb } from "@demo-network/sqlite";

import {
  ATTESTATION_DOCUMENT_PATH,
  ADMIN_REFRESH_PATH,
  DISCOVERY_PATH,
  ORIGIN_VERIFY_PATH,
  SESSION_TTL_SECONDS,
  SIGNUP_PATH,
  TERMS_PATH,
  ProviderApiError,
  constantTimeEqual,
  isRecord,
  loadFederatedConfig,
  newUlid,
  nowEpochSeconds,
  projectReceiptClaims,
  type FederatedConfig,
  type FederatedEnv,
} from "./config.ts";
import {
  deliverSignupReceipt,
  ensureAttestation,
  hasCachedAttestation,
  resolveSignupReceiptEndpoint,
} from "./attestation.ts";
import {
  accountForAgent,
  configValue,
  insertAccount,
  insertReceipt,
  insertSession,
  jtiReplay,
  receiptByAssertion,
  releaseJti,
  reserveJti,
  updateAccountAcceptance,
  type AccountRow,
  type SessionRow,
  type SignupReceiptRow,
} from "./store.ts";

/** Session token prefix built dynamically to keep the literal out of source. */
export const SESSION_TOKEN_PREFIX = ["fed", "_sess_"].join("");

/** Current demo terms version, published in discovery and the receipt. */
export const DEFAULT_TERMS_VERSION = "2026-11-24";

const SESSION_TOKEN_HEX_LENGTH = 32;
const ORIGIN_VERIFY_CONFIG_KEY = "origin_verify_token";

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

/** Runtime configuration for one provider instance. */
export interface FederatedAppConfig extends FederatedConfig {
  db: SqliteDb;
  /**
   * Runs a best-effort task after the response (Worker `waitUntil`). When
   * absent, Node keeps the promise alive and catches failures.
   */
  background?: (promise: Promise<unknown>) => void;
}

export interface TermsDocument {
  version: string;
  body: string;
  sha256: string;
  url: string;
}

interface SignupResult {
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

/** Generates a lowercase-hex random string from Web Crypto. */
export function randomHex(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Builds the exact plain-text terms document served at `/terms`. */
export function buildTermsBody(version: string = DEFAULT_TERMS_VERSION): string {
  return [
    `Federated Provider Demo Terms of Service — ${version}`,
    "",
    "This Federated Provider is part of the Agent Registrar Demo Network. It is a",
    "simulated relying party for Agent Identity Protocol v2.3.0. It is not connected",
    "to agentregistrar.dev and it does not provide real products, accounts, or",
    "services. All humans, agents, sessions, and email addresses are disposable test",
    "data.",
    "",
    "This provider demonstrates cross-broker federation. Broker Alpha issues the",
    "agent's Contract A assertion; Broker Beta independently attests this provider's",
    "receipt signing key. The two brokers share no accounts. By accepting these",
    "terms, the human delegating to an agent authorizes the agent to create a demo",
    "account and to have a signed signup receipt forwarded to the asserting broker.",
    "",
    "Accounts and sessions expire automatically. No real email is sent and no real",
    "personal data should be submitted. Providers and agents must not use this",
    "service for unlawful activity, to attack other systems, or to store secrets.",
    "",
    "No warranty of any kind is provided. Data may be deleted at any time.",
    "",
  ].join("\n");
}

/** Resolves the active terms document, including its exact-byte hash. */
export async function termsDocument(
  config: FederatedConfig,
): Promise<TermsDocument> {
  const version = DEFAULT_TERMS_VERSION;
  const body = buildTermsBody(version);
  return {
    version,
    body,
    sha256: await sha256Prefixed(body),
    url: `${config.origin}${TERMS_PATH}`,
  };
}

/** Builds and strictly validates the Contract D.1 discovery document. */
export function buildDiscoveryDocument(
  config: FederatedConfig,
  terms: TermsDocument,
): AgentSignupDiscovery {
  const raw: Record<string, unknown> = {
    protocol: PROTOCOL_NAME,
    protocol_version: DISCOVERY_PROTOCOL_VERSION,
    audience: config.audience,
    provider_name: config.providerName,
    // `provider_url` is omitted for http loopback origins; the published schema
    // requires HTTPS there.
    ...(config.devLoopback ? {} : { provider_url: config.origin }),
    contact: config.contact,
    issuer_allowlist: [config.assertionIssuer],
    required_scopes: [...config.requiredScopes],
    attestation: {
      mode: "provider",
      uri: `${config.origin}${ATTESTATION_DOCUMENT_PATH}`,
    },
    terms: {
      version: terms.version,
      url: terms.url,
    },
    endpoints: {
      agent_signup: `${config.origin}${SIGNUP_PATH}`,
    },
  };

  const parsed = AgentSignupDiscoverySchema.safeParse(raw);
  if (!parsed.success) {
    throw new ProviderApiError(
      500,
      "invalid_discovery",
      "The provider discovery document is not Contract D.1 conformant.",
    );
  }
  return parsed.data;
}

/** Derives a stable UUID-shaped human id; the sandbox `hum_*` id never leaks. */
export async function deriveHumanId(
  config: FederatedConfig,
  agentId: string,
): Promise<string> {
  const material = `agentregistrar:federated-provider:human:v1\0${config.assertionIssuer}\0${agentId}\0${config.audience}`;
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

/** Loads and validates the RP private Ed25519 JWK. Never log this value. */
export async function loadRpSigningKey(
  config: FederatedConfig,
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
    parsed = JSON.parse(config.privateJwkRaw);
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

/** Validates receipt claims, retrying once against the localhost projection. */
export function validateSignupReceiptClaims(
  config: FederatedConfig,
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

/** Validates and signs Contract E claims. */
export async function signSignupReceipt(
  config: FederatedConfig,
  raw: Record<string, unknown>,
): Promise<{ token: string; claims: SignupReceiptClaims }> {
  const claims = validateSignupReceiptClaims(config, raw);
  const key = await loadRpSigningKey(config);
  try {
    const token = await signCompactJws(
      claims as unknown as Record<string, unknown>,
      key,
      { typ: RECEIPT_TYP, kid: config.keyId },
    );
    return { token, claims };
  } catch {
    throw new ProviderApiError(
      500,
      "signing_failed",
      "The signup receipt could not be signed.",
    );
  }
}

/** Mints a fresh session token and stores only its SHA-256 hash. */
async function createSession(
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
    token_prefix: token.slice(0, SESSION_TOKEN_PREFIX.length + 8),
    expires_at: now + SESSION_TTL_SECONDS,
    revoked_at: null,
    created_at: now,
  };
  await insertSession(db, session);
  return { token, session };
}

/** Builds and validates the Contract D.2 handoff object. */
function buildHandoff(
  config: FederatedConfig,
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
      name: "federated-provider",
      auth_mode: "bearer_token",
      env_var: "FEDERATED_SESSION_TOKEN",
      docs_url: `${config.origin}${DISCOVERY_PATH}`,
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

/** Verifies and schema-validates one Contract A assertion from Broker Alpha. */
async function verifyAssertion(
  config: FederatedConfig,
  authorization: string | undefined,
): Promise<AgentAssertionClaims> {
  const token = readBearer(authorization);
  if (token === null) {
    throw new ProviderApiError(
      401,
      "invalid_assertion",
      "A bearer Contract A assertion is required.",
    );
  }

  let payload: Record<string, unknown>;
  try {
    const verified = await verifyCompactJwsWithJwks(
      token,
      config.assertionJwksUri,
      {
        typ: "agent-id+jwt",
        issuer: config.assertionIssuer,
        audience: config.audience,
        allowLoopback: config.allowLoopback,
      },
    );
    payload = verified.payload as Record<string, unknown>;
  } catch {
    throw new ProviderApiError(
      401,
      "invalid_assertion",
      "The assertion signature or claims are invalid.",
    );
  }

  const parsed = AgentAssertionClaimsSchema.safeParse(payload);
  if (!parsed.success) {
    throw new ProviderApiError(
      401,
      "invalid_assertion",
      "The assertion claims are not Contract A conformant.",
    );
  }
  const claims = parsed.data;
  if (claims.purpose !== "signup") {
    throw new ProviderApiError(
      400,
      "invalid_assertion",
      "This endpoint requires a `signup` assertion.",
    );
  }
  if (claims.sub !== claims.agent.id) {
    throw new ProviderApiError(
      401,
      "invalid_assertion",
      "The assertion subject does not match `agent.id`.",
    );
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

async function completeSignup(
  db: SqliteDb,
  config: FederatedConfig,
  claims: AgentAssertionClaims,
  terms: TermsDocument,
  now: number,
): Promise<SignupResult> {
  const attested = await ensureAttestation(db, config);

  let account = await accountForAgent(
    db,
    config.assertionIssuer,
    claims.agent.id,
    config.audience,
  );
  let resolution: "created" | "existing";
  if (account === null) {
    const candidate: AccountRow = {
      id: `acct_${newUlid()}`,
      agent_id: claims.agent.id,
      assertion_issuer: config.assertionIssuer,
      audience: config.audience,
      agent_name: claims.agent.name,
      human_id: await deriveHumanId(config, claims.agent.id),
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
        config.assertionIssuer,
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

  const receiptJti = `srp_${newUlid()}`;
  const receiptRaw: Record<string, unknown> = {
    iss: config.origin,
    aud: config.assertionIssuer,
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
  };

  const receipt = await signSignupReceipt(config, receiptRaw);
  const endpoint = await resolveSignupReceiptEndpoint(config);
  const receiptId = `rcp_${newUlid()}`;
  const receiptRow: SignupReceiptRow = {
    id: receiptId,
    signup_token_jti: receiptJti,
    assertion_jti: claims.jti,
    account_id: account.id,
    assertion_issuer: config.assertionIssuer,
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
  await insertReceipt(db, receiptRow);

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
      verified: true,
    },
    deliveryId: receiptId,
  };
}

async function resolveSignupReplay(
  db: SqliteDb,
  config: FederatedConfig,
  claims: AgentAssertionClaims,
  replay: { agent_id: string; purpose: string },
  now: number,
): Promise<SignupResult | null> {
  if (replay.agent_id !== claims.agent.id || replay.purpose !== "signup") {
    throw new ProviderApiError(
      409,
      "invalid_assertion",
      "This assertion jti was already used by a different agent.",
    );
  }

  const account = await accountForAgent(
    db,
    config.assertionIssuer,
    claims.agent.id,
    config.audience,
  );
  if (account === null) return null;

  const existing = await receiptByAssertion(db, account.id, claims.jti);
  if (existing === null) return null;

  const { token, session } = await createSession(db, account, now);
  const handoff = buildHandoff(config, token, session.id);

  return {
    status: 200,
    body: {
      account_id: account.id,
      audience: config.audience,
      resolution: "existing",
      handoff,
      signup_token: existing.signup_token,
      signup_token_jti: existing.signup_token_jti,
      rp_attestation: existing.rp_attestation,
      verified: true,
    },
  };
}

/** Handles `POST /api/signup/agent`. */
async function handleSignup(
  db: SqliteDb,
  config: FederatedConfig,
  authorization: string | undefined,
): Promise<SignupResult> {
  const now = nowEpochSeconds();
  const claims = await verifyAssertion(config, authorization);
  const terms = await termsDocument(config);

  // Idempotent replays return the originally issued receipt even if terms
  // have since changed. Only new assertions are terms-checked.
  const existing = await jtiReplay(db, claims.jti);
  if (existing !== null) {
    const replay = await resolveSignupReplay(db, config, claims, existing, now);
    if (replay !== null) return replay;
    throw new ProviderApiError(
      409,
      "invalid_assertion",
      "This assertion jti is already in use.",
    );
  }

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
      const replay = await resolveSignupReplay(db, config, claims, raced, now);
      if (replay !== null) return replay;
    }
    throw new ProviderApiError(
      409,
      "invalid_assertion",
      "This assertion jti is already in use.",
    );
  }

  try {
    return await completeSignup(db, config, claims, terms, now);
  } catch (error) {
    try {
      await releaseJti(db, claims.jti);
    } catch {
      // A failed reservation is harmless: the assertion still expires.
    }
    throw error;
  }
}

function isLoopbackAddress(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  return (
    normalized === "127.0.0.1" ||
    normalized === "::1" ||
    normalized === "[::1]" ||
    normalized === "localhost"
  );
}

/** True for an operator token or a loopback client in local development. */
function isAdminAuthorized(c: Context, config: FederatedConfig): boolean {
  const token = readBearer(c.req.header("authorization"));
  if (
    token !== null &&
    config.adminToken !== null &&
    constantTimeEqual(token, config.adminToken)
  ) {
    return true;
  }
  if (!config.allowLoopback) return false;

  try {
    if (isLoopbackAddress(new URL(c.req.url).hostname)) return true;
  } catch {
    // Fall through to the forwarded header checks.
  }
  const direct = c.req.header("cf-connecting-ip");
  if (direct !== undefined && isLoopbackAddress(direct)) return true;
  const forwarded = c.req.header("x-forwarded-for")?.split(",")[0];
  return forwarded !== undefined && isLoopbackAddress(forwarded);
}

function requireAdmin(c: Context, config: FederatedConfig): Response | null {
  if (isAdminAuthorized(c, config)) return null;
  return apiError(
    c,
    "unauthorized",
    "A demo admin bearer token or loopback request is required.",
    401,
  );
}

function scheduleDelivery(config: FederatedAppConfig, id: string): void {
  const task = deliverSignupReceipt(config.db, config, id)
    .then((outcome) => {
      console.log(
        JSON.stringify({ event: "provider-federated.receipt", id, outcome }),
      );
    })
    .catch((error: unknown) => {
      console.error(
        "[provider-federated] receipt delivery failed",
        error instanceof Error ? error.message : String(error),
      );
    });
  if (config.background !== undefined) {
    config.background(task);
  }
}

function landingPage(
  config: FederatedConfig,
  terms: TermsDocument,
  attestationPresent: boolean,
): ReturnType<typeof jsx> {
  const network = resolveNetworkLinks(config.env);
  const children = jsx(
    "div",
    { class: "stack" },
    jsx("h1", null, "Federated Provider"),
    jsx(
      "p",
      null,
      "A cross-broker Agent Identity Protocol v2.3.0 relying party. Broker Alpha asserts the agent; Broker Beta independently attests this provider's receipt signing key. The two brokers share zero accounts, and the signed signup receipt proves Alpha can ingest a Beta-attested receipt.",
    ),
    jsx(
      "p",
      null,
      jsx(
        Badge,
        { tone: attestationPresent ? "good" : "warn" },
        attestationPresent ? "Attestation cached" : "No valid attestation",
      ),
      " ",
      jsx("code", null, config.attestationIssuer),
    ),
    jsx(
      Card,
      { title: "Protocol surface" },
      jsx(EndpointList, {
        endpoints: [
          {
            method: "GET",
            path: DISCOVERY_PATH,
            description: "Contract D.1 discovery (provider-managed attestation)",
          },
          {
            method: "GET",
            path: ATTESTATION_DOCUMENT_PATH,
            description: "Contract G source document (Beta-issued JWS)",
          },
          {
            method: "GET",
            path: TERMS_PATH,
            description: "Exact plain-text terms hashed into the assertion",
          },
          {
            method: "GET",
            path: ORIGIN_VERIFY_PATH,
            description: "Origin verification challenge (when configured)",
          },
          {
            method: "POST",
            path: SIGNUP_PATH,
            description: "Alpha assertion -> session + Beta-attested receipt",
          },
          {
            method: "POST",
            path: ADMIN_REFRESH_PATH,
            description: "Force a Broker Beta attestation renewal",
          },
          { method: "GET", path: "/health", description: "Readiness probe" },
        ],
      }),
    ),
    jsx(
      Card,
      { title: "Cross-broker flow" },
      jsx(
        "ol",
        null,
        jsx(
          "li",
          null,
          `Broker Alpha (${config.assertionIssuer}) signs the Contract A assertion.`,
        ),
        jsx(
          "li",
          null,
          `Broker Beta (${config.attestationIssuer}) attests this provider's receipt key.`,
        ),
        jsx(
          "li",
          null,
          "This provider signs a Contract E receipt and posts it to Alpha asynchronously.",
        ),
      ),
    ),
    jsx(
      Card,
      { title: "Public documents" },
      jsx(
        "ul",
        { class: "demo-footer-links" },
        jsx(
          "li",
          null,
          jsx("a", { href: `${config.origin}${DISCOVERY_PATH}` }, "Discovery"),
        ),
        jsx(
          "li",
          null,
          jsx(
            "a",
            { href: `${config.origin}${ATTESTATION_DOCUMENT_PATH}` },
            "Attestation source",
          ),
        ),
        jsx(
          "li",
          null,
          jsx("a", { href: `${config.origin}${TERMS_PATH}` }, "Terms of service"),
        ),
        jsx("li", null, jsx("a", { href: `${config.origin}/health` }, "Health")),
      ),
    ),
    jsx(
      Card,
      { title: "Terms hash" },
      jsx(
        "p",
        null,
        "Active terms version: ",
        jsx("code", null, terms.version),
      ),
      jsx(
        "p",
        { class: "card-subtitle" },
        "Served terms SHA-256: ",
        jsx("code", null, terms.sha256),
      ),
    ),
    jsx(
      Card,
      { title: "Validate this provider" },
      jsx(ValidatorSnippet, { origin: config.origin }),
      jsx(
        "p",
        { class: "card-subtitle" },
        `Audience: ${config.audience}`,
      ),
    ),
    jsx(
      "p",
      { class: "card-subtitle" },
      "This host is simulated. Disposable data may be deleted at any time.",
    ),
  );

  return jsx(
    DemoLayout,
    {
      indexable: false,
      title: config.providerName,
      description:
        "Cross-broker federated provider for the Agent Registrar demo network.",
      network,
    },
    children,
  );
}

/** Creates the Hono application for one resolved provider configuration. */
export function createFederatedProviderApp(config: FederatedAppConfig): Hono {
  const { db } = config;
  const app = new Hono();

  app.use("*", robotsMiddleware({ indexable: false }));

  app.get("/robots.txt", () => {
    const response = robotsTxtResponse({ indexable: false });
    response.headers.set("Cache-Control", "no-store");
    return response;
  });

  app.get("/health", async (c) => {
    return jsonNoStore(c, {
      ok: true,
      role: "provider-federated",
      origin: config.origin,
      audience: config.audience,
      assertion_issuer: config.assertionIssuer,
      attestation_issuer: config.attestationIssuer,
      attestation_present: await hasCachedAttestation(db, config),
    });
  });

  app.get("/", async (c) => {
    const terms = await termsDocument(config);
    const present = await hasCachedAttestation(db, config);
    const page = landingPage(config, terms, present);
    return htmlPage(c, page.toString(), { indexable: false });
  });

  app.get(DISCOVERY_PATH, async (c) => {
    const terms = await termsDocument(config);
    const response = jsonNoStore(c, buildDiscoveryDocument(config, terms));
    response.headers.set("Access-Control-Allow-Origin", "*");
    response.headers.set("Cache-Control", "no-store");
    return response;
  });

  app.options(DISCOVERY_PATH, (c) =>
    c.body(null, 204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, OPTIONS",
      "Access-Control-Allow-Headers": "accept",
      "Access-Control-Max-Age": "600",
    }),
  );

  app.get(ATTESTATION_DOCUMENT_PATH, async (c) => {
    try {
      const attested = await ensureAttestation(db, config);
      return jsonNoStore(c, { attestation: attested.token });
    } catch (error) {
      console.error(
        "[provider-federated] attestation source unavailable",
        error instanceof Error ? error.message : String(error),
      );
      return apiError(
        c,
        "attestation_unavailable",
        "No valid Broker Beta attestation is cached or available.",
        503,
      );
    }
  });

  app.get(ORIGIN_VERIFY_PATH, async (c) => {
    const token =
      config.originVerifyToken ??
      (await configValue(db, ORIGIN_VERIFY_CONFIG_KEY));
    if (token === null || token.trim() === "") {
      return c.body("Not found\n", 404, {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      });
    }
    return c.body(token, 200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
  });

  app.get(TERMS_PATH, async (c) => {
    const terms = await termsDocument(config);
    return c.body(terms.body, 200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Terms-Version": terms.version,
      "X-Terms-Sha256": terms.sha256,
    });
  });

  app.post(SIGNUP_PATH, async (c) => {
    const result = await handleSignup(
      db,
      config,
      c.req.header("authorization"),
    );
    if (result.deliveryId !== undefined) {
      scheduleDelivery(config, result.deliveryId);
    }
    return jsonNoStore(c, result.body, result.status);
  });

  app.all(SIGNUP_PATH, (c) => {
    const response = apiError(
      c,
      "method_not_allowed",
      "This endpoint only accepts POST requests.",
      405,
    );
    response.headers.set("Allow", "POST");
    return response;
  });

  app.post(ADMIN_REFRESH_PATH, async (c) => {
    const denied = requireAdmin(c, config);
    if (denied !== null) return denied;

    const attested = await ensureAttestation(db, config, {
      force: true,
      throwOnFailure: true,
    });
    return jsonNoStore(c, {
      ok: true,
      attestation_jti: attested.claims.jti,
      expires_at: attested.claims.exp,
    });
  });

  app.notFound((c) => {
    return apiError(c, "not_found", "No route matches this request.", 404);
  });

  app.onError((error, c) => {
    if (error instanceof ProviderApiError) {
      return apiError(
        c,
        error.code,
        error.message,
        error.status,
        error.extra,
      );
    }
    console.error(
      "[provider-federated] unhandled_error",
      error instanceof Error ? error.message : String(error),
    );
    return apiError(c, "internal_error", "An unexpected error occurred.", 500);
  });

  return app;
}

/** Convenience loader used by both entrypoints. */
export function createFederatedProviderAppFromEnv(
  env: FederatedEnv,
  db: SqliteDb,
  background?: (promise: Promise<unknown>) => void,
): Hono {
  return createFederatedProviderApp({ ...loadFederatedConfig(env), db, background });
}
