/**
 * Disposable sandbox sessions, trust policy, and Contract A assertion minting.
 *
 * Every session is a 24-hour, no-real-email sandbox: one human and one agent,
 * an RP trust policy, a ToS ledger, and a virtual inbox. Minting fetches the
 * provider discovery document and terms through the SSRF-safe fetcher,
 * evaluates the stored policy, verifies any Contract G attestation, and only
 * then signs a Contract A JWT.
 */
import {
  AgentAssertionClaimsSchema,
  AgentSignupDiscoverySchema,
  ASSERTION_JWT_TYP,
  ATTESTATION_STATUS_TYP,
  AttestationSourceDocumentSchema,
  PROTOCOL_AUDIENCE,
  assertSafeUrl,
  canonicalOrigin,
  safeFetch,
  sha256Prefixed,
  verifyCompactJwsWithJwks,
  type AgentSignupDiscovery,
  type AttestationStatusClaims,
  type RpAttestationClaims,
} from "@demo-network/shared-protocol";
import { Hono, type Context } from "hono";
import { createMiddleware } from "hono/factory";
import { decodeJwt, decodeProtectedHeader } from "jose";
import { z } from "zod";

import { apiError, jsonNoStore } from "@demo-network/demo-ui";
import type { SqliteDb } from "@demo-network/sqlite";

import {
  ensureProviderAttestation,
  verifyRpAttestation,
  type VerifiedAttestation,
} from "./attestation.ts";
import {
  negotiateAuthMdSignup,
  pushAuthMdSetRevocations,
  type AuthMdNegotiationResult,
} from "./auth-md.ts";
import {
  BrokerApiError,
  PROVIDER_VERIFICATION_PATH,
  isRecord,
  newUlid,
  nowEpochSeconds,
  type BrokerConfig,
} from "./config.ts";
import { signBrokerJwt } from "./keys.ts";
import {
  attestationWithProviderStatus,
  consumeRateLimit,
  countVirtualInboxBySession,
  insertSandboxAgent,
  insertSandboxSession,
  insertTosAcceptance,
  insertVirtualInbox,
  providerByOriginAudience,
  sandboxAgentById,
  sandboxAgentsBySession,
  sandboxSessionById,
  signupReceiptsBySession,
  tosAcceptancesBySession,
  updateSandboxAgentStatus,
  updateSandboxSessionAuthTime,
  updateSandboxSessionPolicy,
  type AttestationWithProviderRow,
  type SandboxAgentRow,
  type SandboxSessionRow,
} from "./store.ts";

/** Lifetime of a disposable sandbox session and its agent. */
export const SANDBOX_SESSION_TTL_SECONDS = 86_400;
/** Fixed-window budget for `/api/sandbox/*` per client IP. */
export const SANDBOX_RATE_LIMIT_MAX = 60;
export const SANDBOX_RATE_LIMIT_WINDOW_SECONDS = 60;
/** The master sandbox terms every demo agent accepts once. */
export const MASTER_TERMS_VERSION = "2026-11-24";
export const MASTER_SANDBOX_TERMS = `Agent Registrar Sandbox Master Terms — ${MASTER_TERMS_VERSION}

This disposable sandbox is operated for demonstration and interoperability
testing only. It is not the production Agent Registrar service and has no
connection to agentregistrar.dev. All humans, agents, providers, terms, and
emails created here are simulated, expire within 24 hours, and must not be used
for real accounts or personal data.

By delegating to an agent in this sandbox, the simulated human authorizes that
agent to accept provider terms, sign up for demo accounts, and authenticate on
their behalf for as long as this session exists. The human remains accountable
for the agent's actions. Providers may report abuse, which suspends the agent
and appears in the virtual inbox.

No warranty is provided. Data may be deleted at any time.`;

const AUDIENCE_MAX_LENGTH = 256;

export const SandboxPolicySchema = z.enum([
  "no_verify",
  "verify",
  "strict",
  "blocked",
]);
export type SandboxPolicy = z.infer<typeof SandboxPolicySchema>;

export const NegativeVectorSchema = z.enum([
  "none",
  "expired",
  "wrong_aud",
  "wrong_tos_hash",
  "stale_tos_version",
  "wrong_purpose",
]);
export type NegativeVector = z.infer<typeof NegativeVectorSchema>;

export const MintAssertionInputSchema = z
  .object({
    session_id: z.string().min(1).max(128),
    agent_id: z.string().min(1).max(128),
    service_url: z.string().min(1).max(2_048),
    purpose: z.enum(["signup", "login"]).optional(),
    require_fresh_auth: z.boolean().optional(),
    negative_vector: NegativeVectorSchema.optional(),
    override_audience: z.string().min(1).max(AUDIENCE_MAX_LENGTH).optional(),
    override_terms_url: z.string().min(1).max(2_048).optional(),
    override_terms_hash: z
      .string()
      .regex(/^sha256:[0-9a-f]{64}$/, "must be sha256:<64 lowercase hex>")
      .optional(),
  })
  .strict();
export type MintAssertionInput = z.infer<typeof MintAssertionInputSchema>;

export interface TraceStep {
  step: string;
  ok: boolean;
  detail: string;
}

export interface AttestationSummary {
  required: boolean;
  present: boolean;
  verified: boolean;
  mode: string | null;
  issuer: string | null;
  jti: string | null;
  source: string | null;
  status: string;
}

export interface MintAssertionResult {
  assertion: string;
  decoded_header: Record<string, unknown>;
  decoded_claims: Record<string, unknown>;
  discovery: AgentSignupDiscovery;
  target_endpoint: string;
  terms_sha256: string;
  attestation_summary: AttestationSummary;
  trace: TraceStep[];
}

interface SandboxSessionJson {
  [key: string]: unknown;
  session_id: string;
  trusted_brokers: string[];
  provider_policies: Record<string, SandboxPolicy>;
}

function parseStringArray(raw: string): string[] {
  try {
    const value = JSON.parse(raw) as unknown;
    if (!Array.isArray(value)) return [];
    return value.filter((entry): entry is string => typeof entry === "string");
  } catch {
    return [];
  }
}

function parseProviderPolicies(
  raw: string,
): Record<string, SandboxPolicy> {
  let value: unknown;
  try {
    value = JSON.parse(raw) as unknown;
  } catch {
    return {};
  }
  if (!isRecord(value)) return {};
  const policies: Record<string, SandboxPolicy> = {};
  for (const [origin, policy] of Object.entries(value)) {
    const parsed = SandboxPolicySchema.safeParse(policy);
    if (parsed.success) policies[origin] = parsed.data;
  }
  return policies;
}

function sessionJson(row: SandboxSessionRow): SandboxSessionJson {
  const {
    trusted_brokers_json: trustedRaw,
    provider_policies_json: policiesRaw,
    ...rest
  } = row;
  return {
    ...rest,
    session_id: row.id,
    trusted_brokers: parseStringArray(trustedRaw),
    provider_policies: parseProviderPolicies(policiesRaw),
  };
}

function agentJson(row: SandboxAgentRow): Record<string, unknown> {
  return { ...row, agent_id: row.id };
}

function newAgentRow(
  session: SandboxSessionRow,
  nowEpoch: number,
): SandboxAgentRow {
  const ulid = newUlid();
  return {
    id: `agt_${ulid}`,
    session_id: session.id,
    name: `Sandbox Agent ${ulid.slice(-6).toUpperCase()}`,
    email: `agent-${ulid.slice(0, 10)}@agents.sandbox.local`,
    harness: "sandbox-mcp",
    status: "active",
    created_at: nowEpoch,
    expires_at: session.expires_at,
  };
}

/** Creates a disposable 24-hour session with one active agent. */
export async function createSandboxSession(
  db: SqliteDb,
  now: Date = new Date(),
): Promise<{ session: SandboxSessionRow; agent: SandboxAgentRow }> {
  const nowEpoch = nowEpochSeconds(now);
  const humanUlid = newUlid();
  const session: SandboxSessionRow = {
    id: `ses_${newUlid()}`,
    human_id: `hum_${humanUlid}`,
    human_name: `Sandbox Human ${humanUlid.slice(-6).toUpperCase()}`,
    human_email: `human-${humanUlid.slice(0, 10)}@agents.sandbox.local`,
    default_rp_policy: "verify",
    trusted_brokers_json: "[]",
    provider_policies_json: "{}",
    created_at: nowEpoch,
    expires_at: nowEpoch + SANDBOX_SESSION_TTL_SECONDS,
    last_authenticated_at: nowEpoch,
  };
  const agent = newAgentRow(session, nowEpoch);

  await insertSandboxSession(db, session);
  await insertSandboxAgent(db, agent);
  return { session, agent };
}

/** Adds one active agent to an existing sandbox session. */
export async function createSandboxAgentForSession(
  db: SqliteDb,
  session: SandboxSessionRow,
  now: Date = new Date(),
): Promise<SandboxAgentRow> {
  const agent = newAgentRow(session, nowEpochSeconds(now));
  await insertSandboxAgent(db, agent);
  return agent;
}

/** Extracts the client IP used for the sandbox rate-limit bucket. */
export function sandboxClientIp(c: Context): string {
  const cf = c.req.header("cf-connecting-ip")?.trim();
  if (cf !== undefined && cf !== "") return cf;
  const forwarded = c.req.header("x-forwarded-for");
  if (forwarded !== undefined) {
    const first = forwarded.split(",")[0]?.trim();
    if (first !== undefined && first !== "") return first;
  }
  return "local";
}

/**
 * Enforces the per-IP sandbox budget. Returns a `429` response when the caller
 * is over budget, otherwise `null`.
 */
export async function enforceSandboxRateLimit(
  c: Context,
  db: SqliteDb,
): Promise<Response | null> {
  const now = nowEpochSeconds();
  const outcome = await consumeRateLimit(
    db,
    `sandbox:${sandboxClientIp(c)}`,
    now,
    SANDBOX_RATE_LIMIT_WINDOW_SECONDS,
    SANDBOX_RATE_LIMIT_MAX,
  );
  if (outcome.allowed) return null;

  const response = apiError(
    c,
    "rate_limited",
    "Too many sandbox requests from this IP; try again shortly.",
    429,
    {
      retry_after_seconds: Math.max(1, outcome.reset_at - now),
      limit: SANDBOX_RATE_LIMIT_MAX,
      window_seconds: SANDBOX_RATE_LIMIT_WINDOW_SECONDS,
    },
  );
  response.headers.set("Access-Control-Allow-Origin", "*");
  response.headers.set(
    "Retry-After",
    String(Math.max(1, outcome.reset_at - now)),
  );
  return response;
}

/** CORS + preflight middleware for every `/api/sandbox/*` JSON route. */
export const sandboxCors = createMiddleware(async (c, next) => {
  if (c.req.method === "OPTIONS") {
    return c.body(null, 204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
      "Access-Control-Allow-Headers": "authorization, content-type",
      "Access-Control-Max-Age": "600",
    });
  }
  await next();
  c.header("Access-Control-Allow-Origin", "*");
});

/** Canonical origin validator shared by sandbox sessions and providers. */
export function canonicalSandboxOrigin(
  raw: string,
  allowLoopback: boolean,
): string {
  const trimmed = raw.trim();
  if (trimmed === "" || trimmed.length > 2_048) {
    throw new BrokerApiError(400, "invalid_origin", "`origin` must be an absolute URL.");
  }

  let url: URL;
  try {
    url = assertSafeUrl(trimmed, { allowLoopback });
  } catch {
    throw new BrokerApiError(
      400,
      "invalid_origin",
      "`origin` must be an HTTPS origin; HTTP is allowed only for loopback development targets.",
    );
  }
  if (trimmed.replace(/\/+$/, "") !== url.origin) {
    throw new BrokerApiError(
      400,
      "invalid_origin",
      "`origin` must be canonical (lowercase, no path, query, fragment, or userinfo).",
    );
  }
  return url.origin;
}

function canonicalBrokerList(
  values: string[],
  allowLoopback: boolean,
): string[] {
  if (values.length > 50) {
    throw new BrokerApiError(
      400,
      "invalid_request",
      "`trusted_brokers` may contain at most 50 origins.",
    );
  }
  const origins: string[] = [];
  for (const value of values) {
    const origin = canonicalSandboxOrigin(value, allowLoopback);
    if (!origins.includes(origin)) origins.push(origin);
  }
  return origins;
}

function canonicalProviderPolicies(
  value: Record<string, SandboxPolicy>,
  allowLoopback: boolean,
): Record<string, SandboxPolicy> {
  const entries = Object.entries(value);
  if (entries.length > 50) {
    throw new BrokerApiError(
      400,
      "invalid_request",
      "`provider_policies` may contain at most 50 origins.",
    );
  }
  const policies: Record<string, SandboxPolicy> = {};
  for (const [rawOrigin, policy] of entries) {
    policies[canonicalSandboxOrigin(rawOrigin, allowLoopback)] = policy;
  }
  return policies;
}

async function readJsonObject(c: Context): Promise<Record<string, unknown>> {
  let value: unknown;
  try {
    value = await c.req.json();
  } catch {
    throw new BrokerApiError(400, "invalid_request", "The request body must be JSON.");
  }
  if (!isRecord(value)) {
    throw new BrokerApiError(400, "invalid_request", "The request body must be a JSON object.");
  }
  return value;
}

function schemaIssues(error: z.ZodError): Array<{ path: string; message: string }> {
  return error.issues.slice(0, 12).map((issue) => ({
    path: issue.path.join("."),
    message: issue.message,
  }));
}

async function requireLiveSession(
  db: SqliteDb,
  sessionId: string,
  nowEpoch: number,
): Promise<SandboxSessionRow> {
  const session = await sandboxSessionById(db, sessionId);
  if (session === null || session.expires_at <= nowEpoch) {
    throw new BrokerApiError(404, "session_not_found", "Sandbox session not found.");
  }
  return session;
}

/** Loads a non-expired sandbox session, or throws `session_not_found`. */
export async function loadLiveSandboxSession(
  db: SqliteDb,
  sessionId: string,
  now: Date = new Date(),
): Promise<SandboxSessionRow> {
  return requireLiveSession(db, sessionId, nowEpochSeconds(now));
}

async function requireLiveAgent(
  db: SqliteDb,
  session: SandboxSessionRow,
  agentId: string,
  nowEpoch: number,
): Promise<SandboxAgentRow> {
  const agent = await sandboxAgentById(db, agentId);
  if (agent === null || agent.session_id !== session.id || agent.expires_at <= nowEpoch) {
    throw new BrokerApiError(404, "agent_not_found", "Sandbox agent not found.");
  }
  return agent;
}

// ---------------------------------------------------------------------------
// Discovery, attestation, and minting
// ---------------------------------------------------------------------------

interface LoadedDiscovery {
  discovery: AgentSignupDiscovery;
  origin: string;
  discoveryUrl: string;
}

async function loadDiscovery(
  config: BrokerConfig,
  serviceUrl: string,
): Promise<LoadedDiscovery> {
  let parsedUrl: URL;
  try {
    parsedUrl = assertSafeUrl(serviceUrl.trim(), {
      allowLoopback: config.allowLoopback,
    });
  } catch {
    throw new BrokerApiError(
      400,
      "invalid_service_url",
      "`service_url` must be an SSRF-safe absolute HTTPS URL (loopback HTTP is allowed only in local development).",
    );
  }

  const origin = parsedUrl.origin;
  const discoveryUrl = `${origin}/.well-known/agent-signup.json`;

  let response;
  try {
    response = await safeFetch(discoveryUrl, {
      headers: { accept: "application/json" },
      allowLoopback: config.allowLoopback,
    });
  } catch {
    throw new BrokerApiError(
      400,
      "invalid_discovery",
      "The provider discovery document is unreachable.",
    );
  }
  if (!response.ok) {
    throw new BrokerApiError(
      400,
      "invalid_discovery",
      `The provider discovery document returned HTTP ${response.status}.`,
      { extra: { discovery_status: response.status } },
    );
  }

  let raw: unknown;
  try {
    raw = JSON.parse(response.bodyText) as unknown;
  } catch {
    throw new BrokerApiError(
      400,
      "invalid_discovery",
      "The provider discovery document is not valid JSON.",
    );
  }

  const parsed = AgentSignupDiscoverySchema.safeParse(raw);
  if (!parsed.success) {
    throw new BrokerApiError(
      400,
      "invalid_discovery",
      "The provider discovery document is not Contract D.1 conformant.",
      { extra: { issues: schemaIssues(parsed.error) } },
    );
  }

  return { discovery: parsed.data, origin, discoveryUrl };
}

function remoteOriginAllowed(config: BrokerConfig, issuer: string): boolean {
  try {
    const url = new URL(issuer);
    return url.protocol === "https:" || (config.allowLoopback && url.protocol === "http:");
  } catch {
    return false;
  }
}

interface RemoteBrokerMetadata {
  jwksUri: string;
  attestationStatusUri: string;
}

async function fetchRemoteBrokerMetadata(
  config: BrokerConfig,
  issuer: string,
): Promise<RemoteBrokerMetadata> {
  if (!remoteOriginAllowed(config, issuer)) {
    throw new BrokerApiError(
      503,
      "rp_attestation_unavailable",
      "The attestation issuer is not an allowed origin.",
    );
  }

  let response;
  try {
    response = await safeFetch(`${issuer}/.well-known/agent-broker.json`, {
      headers: { accept: "application/json" },
      allowLoopback: config.allowLoopback,
    });
  } catch {
    throw new BrokerApiError(
      503,
      "rp_attestation_unavailable",
      "The attestation issuer metadata is unreachable.",
    );
  }
  if (!response.ok) {
    throw new BrokerApiError(
      503,
      "rp_attestation_unavailable",
      "The attestation issuer metadata is unavailable.",
    );
  }

  let raw: unknown;
  try {
    raw = JSON.parse(response.bodyText) as unknown;
  } catch {
    throw new BrokerApiError(
      503,
      "rp_attestation_unavailable",
      "The attestation issuer metadata is malformed.",
    );
  }
  if (!isRecord(raw) || raw.issuer !== issuer || typeof raw.jwks_uri !== "string") {
    throw new BrokerApiError(
      503,
      "rp_attestation_unavailable",
      "The attestation issuer metadata is invalid.",
    );
  }

  const issuerOrigin = new URL(issuer).origin;
  let jwksUrl: URL;
  try {
    jwksUrl = new URL(raw.jwks_uri);
  } catch {
    throw new BrokerApiError(
      503,
      "rp_attestation_unavailable",
      "The attestation issuer JWKS URI is invalid.",
    );
  }
  if (jwksUrl.origin !== issuerOrigin) {
    throw new BrokerApiError(
      503,
      "rp_attestation_unavailable",
      "The attestation issuer JWKS URI is not same-origin.",
    );
  }

  let attestationStatusUri = `${issuer}/api/broker/attestation-status`;
  if (raw.attestation_status_uri !== undefined) {
    if (typeof raw.attestation_status_uri !== "string") {
      throw new BrokerApiError(
        503,
        "rp_attestation_unavailable",
        "The attestation issuer status URI is invalid.",
      );
    }
    let statusUrl: URL;
    try {
      statusUrl = new URL(raw.attestation_status_uri);
    } catch {
      throw new BrokerApiError(
        503,
        "rp_attestation_unavailable",
        "The attestation issuer status URI is invalid.",
      );
    }
    if (statusUrl.origin !== issuerOrigin) {
      throw new BrokerApiError(
        503,
        "rp_attestation_unavailable",
        "The attestation issuer status URI is not same-origin.",
      );
    }
    attestationStatusUri = raw.attestation_status_uri;
  }

  return {
    jwksUri: raw.jwks_uri,
    attestationStatusUri,
  };
}

async function remoteAttestationStatus(
  config: BrokerConfig,
  claims: RpAttestationClaims,
): Promise<AttestationStatusClaims["status"]> {
  const metadata = await fetchRemoteBrokerMetadata(config, claims.iss);
  const statusUrl = new URL(metadata.attestationStatusUri);
  statusUrl.searchParams.set("jti", claims.jti);
  let response;
  try {
    response = await safeFetch(statusUrl.toString(), {
      headers: { accept: "application/json" },
      allowLoopback: config.allowLoopback,
    });
  } catch {
    throw new BrokerApiError(
      503,
      "rp_attestation_unavailable",
      "The attestation status endpoint is unreachable.",
    );
  }
  if (!response.ok) {
    throw new BrokerApiError(
      503,
      "rp_attestation_unavailable",
      "The attestation status endpoint is unavailable.",
    );
  }

  let raw: unknown;
  try {
    raw = JSON.parse(response.bodyText) as unknown;
  } catch {
    throw new BrokerApiError(
      503,
      "rp_attestation_unavailable",
      "The attestation status response is malformed.",
    );
  }
  if (
    !isRecord(raw) ||
    raw.attestation_jti !== claims.jti ||
    typeof raw.status_jwt !== "string"
  ) {
    throw new BrokerApiError(
      503,
      "rp_attestation_unavailable",
      "The attestation status response is incomplete.",
    );
  }

  let verified;
  try {
    verified = await verifyCompactJwsWithJwks(raw.status_jwt, metadata.jwksUri, {
      typ: ATTESTATION_STATUS_TYP,
      issuer: claims.iss,
      audience: PROTOCOL_AUDIENCE,
      allowLoopback: config.allowLoopback,
    });
  } catch {
    throw new BrokerApiError(
      403,
      "rp_attestation_inactive",
      "The attestation status document could not be verified; failing closed.",
    );
  }

  const payload = verified.payload;
  if (payload.sub !== claims.jti || payload.status !== "active") {
    throw new BrokerApiError(
      403,
      "rp_attestation_inactive",
      "The attestation is not active.",
    );
  }
  return "active";
}

function assertLocalAttestationActive(
  row: AttestationWithProviderRow | null,
  nowEpoch: number,
): void {
  if (
    row === null ||
    row.status !== "active" ||
    row.provider_status !== "active" ||
    row.expires_at <= nowEpoch
  ) {
    throw new BrokerApiError(
      403,
      "rp_attestation_inactive",
      "The attestation is not active.",
    );
  }
}

async function verifyAttestationForPolicy(
  db: SqliteDb,
  config: BrokerConfig,
  discovery: AgentSignupDiscovery,
  providerOrigin: string,
  policy: SandboxPolicy,
  trustedBrokers: string[],
  nowEpoch: number,
): Promise<{ summary: AttestationSummary; verified: VerifiedAttestation | null }> {
  const required = policy === "verify" || policy === "strict";
  const source = discovery.attestation;
  const summary: AttestationSummary = {
    required,
    present: source !== undefined,
    verified: false,
    mode: source?.mode ?? null,
    issuer: null,
    jti: null,
    source: null,
    status: "not_checked",
  };

  if (!required) return { summary, verified: null };
  if (source === undefined) {
    throw new BrokerApiError(
      403,
      "rp_unverified",
      "This provider publishes no attestation and the session policy requires one.",
    );
  }

  let sourceUrl: URL;
  try {
    sourceUrl = new URL(source.uri);
  } catch {
    throw new BrokerApiError(
      401,
      "rp_attestation_invalid",
      "The attestation source URI is invalid.",
    );
  }

  let raw: unknown;
  if (source.mode === "broker" && sourceUrl.origin === config.issuer) {
    if (sourceUrl.pathname !== PROVIDER_VERIFICATION_PATH) {
      throw new BrokerApiError(
        401,
        "rp_attestation_invalid",
        "The local broker attestation source path is invalid.",
      );
    }
    const rawOrigin = sourceUrl.searchParams.get("origin");
    const rawAudience = sourceUrl.searchParams.get("audience");
    if (
      rawOrigin === null ||
      rawOrigin.trim() === "" ||
      rawAudience === null ||
      rawAudience.trim() === ""
    ) {
      throw new BrokerApiError(
        401,
        "rp_attestation_invalid",
        "The local broker attestation source is missing origin or audience.",
      );
    }
    let origin: string;
    try {
      origin = canonicalOrigin(rawOrigin);
    } catch {
      throw new BrokerApiError(
        401,
        "rp_attestation_invalid",
        "The local broker attestation source origin is invalid.",
      );
    }

    const provider = await providerByOriginAudience(
      db,
      origin,
      rawAudience.trim(),
    );
    if (
      provider === null ||
      provider.attestation_mode !== "broker" ||
      provider.origin_verified_at === null
    ) {
      throw new BrokerApiError(
        503,
        "rp_attestation_unavailable",
        "The local broker attestation source is unavailable for this provider.",
      );
    }
    if (provider.status !== "active") {
      throw new BrokerApiError(
        403,
        "rp_attestation_inactive",
        "The attestation is not active.",
      );
    }

    const row = await ensureProviderAttestation(db, config, provider);
    raw = { attestation: row.jws };
  } else {
    let response;
    try {
      response = await safeFetch(source.uri, {
        headers: { accept: "application/json" },
        allowLoopback: config.allowLoopback,
      });
    } catch {
      throw new BrokerApiError(
        503,
        "rp_attestation_unavailable",
        "The provider attestation source is unreachable.",
      );
    }
    if (!response.ok) {
      throw new BrokerApiError(
        503,
        "rp_attestation_unavailable",
        `The provider attestation source returned HTTP ${response.status}.`,
      );
    }

    try {
      raw = JSON.parse(response.bodyText) as unknown;
    } catch {
      throw new BrokerApiError(
        401,
        "rp_attestation_invalid",
        "The provider attestation source is not valid JSON.",
      );
    }
  }
  const parsed = AttestationSourceDocumentSchema.safeParse(raw);
  if (!parsed.success) {
    throw new BrokerApiError(
      401,
      "rp_attestation_invalid",
      "The provider attestation source is not Contract G conformant.",
    );
  }

  let verified: VerifiedAttestation;
  try {
    verified = await verifyRpAttestation(db, config, parsed.data.attestation);
  } catch (error) {
    if (error instanceof BrokerApiError) {
      throw new BrokerApiError(
        401,
        "rp_attestation_invalid",
        "The provider attestation could not be verified.",
      );
    }
    throw new BrokerApiError(
      401,
      "rp_attestation_invalid",
      "The provider attestation could not be verified.",
    );
  }

  const claims = verified.claims;
  summary.issuer = claims.iss;
  summary.jti = claims.jti;
  summary.source = verified.source;
  summary.verified = true;

  if (claims.exp <= nowEpoch || claims.iat > nowEpoch + 60) {
    throw new BrokerApiError(
      403,
      "rp_attestation_inactive",
      "The attestation is expired or not yet valid.",
    );
  }

  if (claims.rp.origin !== providerOrigin) {
    throw new BrokerApiError(
      401,
      "rp_attestation_invalid",
      "The attestation is for a different provider origin.",
    );
  }
  if (claims.rp.audience !== discovery.audience) {
    throw new BrokerApiError(
      401,
      "rp_attestation_invalid",
      "The attestation is for a different provider audience.",
    );
  }

  if (source.mode === "broker") {
    if (sourceUrl.origin !== claims.iss) {
      throw new BrokerApiError(
        401,
        "rp_attestation_invalid",
        "A broker-mode attestation must be served by the attesting broker.",
      );
    }
  } else {
    const providerUrl = new URL(providerOrigin);
    const sameOrigin = sourceUrl.origin === providerUrl.origin;
    const sameSchemePortSubdomain =
      sourceUrl.protocol === providerUrl.protocol &&
      sourceUrl.port === providerUrl.port &&
      sourceUrl.hostname.endsWith(`.${providerUrl.hostname}`);
    if (!sameOrigin && !sameSchemePortSubdomain) {
      throw new BrokerApiError(
        401,
        "rp_attestation_invalid",
        "A provider-mode attestation must be served from the provider origin.",
      );
    }
  }

  if (
    verified.source === "remote" &&
    !trustedBrokers.includes(claims.iss)
  ) {
    throw new BrokerApiError(
      403,
      "rp_broker_untrusted",
      "The attesting broker is not in this session's trusted brokers list.",
    );
  }
  if (policy === "strict" && source.mode !== "broker") {
    throw new BrokerApiError(
      403,
      "rp_attestation_mode_not_allowed",
      "The `strict` policy accepts only broker-mode attestations.",
    );
  }

  if (verified.source === "local") {
    const row = await attestationWithProviderStatus(db, claims.jti);
    assertLocalAttestationActive(row, nowEpoch);
  } else {
    await remoteAttestationStatus(config, claims);
  }
  summary.status = "active";
  return { summary, verified };
}

function assertAgentActive(agent: SandboxAgentRow): void {
  if (agent.status === "suspended") {
    throw new BrokerApiError(403, "agent_suspended", "This sandbox agent is suspended.");
  }
  if (agent.status === "revoked") {
    throw new BrokerApiError(403, "agent_revoked", "This sandbox agent is revoked.");
  }
}

function buildTosAcceptanceEmail(
  session: SandboxSessionRow,
  agent: SandboxAgentRow,
  discovery: AgentSignupDiscovery,
  providerOrigin: string,
  termsUrl: string,
  termsHash: string,
): { subject: string; body: string } {
  const subject = `Terms accepted: ${discovery.provider_name}`;
  const body = [
    `Hi ${agent.name},`,
    "",
    `${agent.name} (${agent.id}) accepted the Terms of Service for ${discovery.provider_name} (${providerOrigin}) on behalf of ${session.human_name} (${session.human_email}).`,
    "",
    `Terms version: ${discovery.terms.version}`,
    `Terms URL: ${termsUrl}`,
    `Content hash: ${termsHash}`,
    `Scopes: ${discovery.required_scopes.join(", ")}`,
    "",
    "This receipt is a copy for the simulated human. No real email was sent,",
    "and this sandbox session expires within 24 hours.",
  ].join("\n");
  return { subject, body };
}

function resolveSessionProviderPolicy(
  session: SandboxSessionRow,
  origin: string,
): SandboxPolicy {
  const overrides = parseProviderPolicies(session.provider_policies_json);
  const override = overrides[origin];
  if (override !== undefined) return override;
  const stored = SandboxPolicySchema.safeParse(session.default_rp_policy);
  return stored.success ? stored.data : "verify";
}

/**
 * Mints one Contract A assertion for a sandbox agent. Shared by
 * `POST /api/sandbox/mint-assertion` and the `identity_signup` /
 * `identity_login` MCP tools.
 */
export async function mintSandboxAssertion(
  db: SqliteDb,
  config: BrokerConfig,
  input: MintAssertionInput,
  now: Date = new Date(),
): Promise<MintAssertionResult> {
  const nowEpoch = nowEpochSeconds(now);
  const negative: NegativeVector = input.negative_vector ?? "none";
  const normalFlow = negative === "none";
  const trace: TraceStep[] = [];
  const step = (name: string, ok: boolean, detail: string): void => {
    trace.push({ step: name, ok, detail });
  };

  const session = await requireLiveSession(db, input.session_id, nowEpoch);
  const agent = await requireLiveAgent(db, session, input.agent_id, nowEpoch);
  assertAgentActive(agent);
  step(
    "session",
    true,
    `Loaded session ${session.id} with ${agent.status} agent ${agent.id}.`,
  );

  const { discovery, origin, discoveryUrl } = await loadDiscovery(
    config,
    input.service_url,
  );
  step("discovery", true, `Validated discovery at ${discoveryUrl}.`);
  step(
    "ssrf",
    true,
    `Outbound requests use safeFetch with allow_loopback=${config.allowLoopback}.`,
  );

  const policy = resolveSessionProviderPolicy(session, origin);

  if (normalFlow && policy === "blocked") {
    throw new BrokerApiError(
      403,
      "rp_blocked",
      "This provider is blocked by the sandbox session policy.",
    );
  }
  step(
    "policy",
    true,
    normalFlow
      ? `Provider policy is ${policy}.`
      : `Policy checks skipped for negative vector ${negative}.`,
  );

  let attestationSummary: AttestationSummary;
  if (normalFlow) {
    const checked = await verifyAttestationForPolicy(
      db,
      config,
      discovery,
      origin,
      policy,
      parseStringArray(session.trusted_brokers_json),
      nowEpoch,
    );
    attestationSummary = checked.summary;
    step(
      "attestation",
      true,
      checked.summary.required
        ? `Verified ${checked.summary.mode}-mode attestation ${checked.summary.jti ?? "unknown"} from ${checked.summary.issuer ?? "unknown"}.`
        : "Attestation not required by this policy.",
    );
    if (checked.summary.required) {
      step(
        "attestation_status",
        true,
        `Attestation status is ${checked.summary.status} (checked via ${checked.summary.source ?? "local"}).`,
      );
    }
  } else {
    attestationSummary = {
      required: policy === "verify" || policy === "strict",
      present: discovery.attestation !== undefined,
      verified: false,
      mode: discovery.attestation?.mode ?? null,
      issuer: null,
      jti: null,
      source: null,
      status: "skipped_negative_vector",
    };
    step("attestation", true, `Skipped attestation policy for ${negative}.`);
  }

  const termsUrl = input.override_terms_url?.trim() ?? discovery.terms.url;
  let termsResponse;
  try {
    termsResponse = await safeFetch(termsUrl, {
      headers: { accept: "text/plain, text/html;q=0.9, */*;q=0.8" },
      allowLoopback: config.allowLoopback,
    });
  } catch {
    throw new BrokerApiError(
      503,
      "terms_unavailable",
      "The provider terms document is unreachable.",
    );
  }
  if (!termsResponse.ok) {
    throw new BrokerApiError(
      503,
      "terms_unavailable",
      `The provider terms document returned HTTP ${termsResponse.status}.`,
    );
  }

  const computedTermsHash = await sha256Prefixed(termsResponse.bodyText);
  const acceptedTermsHash = input.override_terms_hash ?? computedTermsHash;
  step(
    "terms",
    true,
    `Fetched ${termsUrl} and computed ${computedTermsHash}.`,
  );

  const acceptedAt = nowEpoch;
  await insertTosAcceptance(db, {
    id: `tos_${newUlid()}`,
    session_id: session.id,
    agent_id: agent.id,
    provider_origin: origin,
    audience: discovery.audience,
    terms_url: termsUrl,
    terms_version: discovery.terms.version,
    terms_sha256: acceptedTermsHash,
    accepted_at: acceptedAt,
  });
  step("tos_acceptance", true, "Recorded the Terms of Service acceptance.");

  const acceptanceEmail = buildTosAcceptanceEmail(
    session,
    agent,
    discovery,
    origin,
    termsUrl,
    acceptedTermsHash,
  );
  await insertVirtualInbox(db, {
    id: `msg_${newUlid()}`,
    session_id: session.id,
    recipient: agent.email,
    kind: "tos_acceptance",
    subject: acceptanceEmail.subject,
    body: acceptanceEmail.body,
    created_at: acceptedAt,
  });
  step("inbox", true, `Delivered a virtual ToS copy to ${agent.email}.`);

  const requestedPurpose = input.purpose ?? "signup";
  const purpose =
    negative === "wrong_purpose"
      ? requestedPurpose === "signup"
        ? "login"
        : "signup"
      : requestedPurpose;
  const lifetime = purpose === "signup" ? 300 : 120;

  let iat = nowEpoch;
  let exp = nowEpoch + lifetime;
  if (negative === "expired") {
    iat = nowEpoch - 960;
    exp = nowEpoch - 660;
  }

  const audience = ((): string => {
    if (negative === "wrong_aud") return "wrong-audience-test";
    return input.override_audience?.trim() ?? discovery.audience;
  })();

  const masterTermsHash = await sha256Prefixed(MASTER_SANDBOX_TERMS);
  const claimsRaw: Record<string, unknown> = {
    iss: config.issuer,
    sub: agent.id,
    aud: audience,
    jti: `jti_${newUlid()}`,
    iat,
    exp,
    purpose,
    agent: {
      id: agent.id,
      name: agent.name,
      email: agent.email,
      harness: agent.harness,
    },
    human: {
      id: session.human_id,
      name: session.human_name,
      email: session.human_email,
      verified: true,
    },
    delegation: {
      master_tos_version: MASTER_TERMS_VERSION,
      master_tos_hash: masterTermsHash,
      accepted_rp_tos_url: termsUrl,
      accepted_rp_tos_hash:
        negative === "wrong_tos_hash"
          ? `sha256:${"0".repeat(64)}`
          : acceptedTermsHash,
      accepted_rp_tos_version:
        negative === "stale_tos_version"
          ? "1999-01-01-stale"
          : discovery.terms.version,
      accepted_at: acceptedAt,
      scopes: discovery.required_scopes,
    },
  };

  const claims = AgentAssertionClaimsSchema.parse(claimsRaw);
  // `signBrokerJwt` wraps `signCompactJws` with the active broker key lifecycle.
  const assertion = await signBrokerJwt(
    db,
    config,
    claims as unknown as Record<string, unknown>,
    ASSERTION_JWT_TYP,
  );
  step(
    "assertion",
    true,
    `Signed ${ASSERTION_JWT_TYP} with jti ${claims.jti} (${purpose}, ${exp - iat}s).`,
  );

  const targetEndpoint =
    purpose === "login"
      ? (discovery.endpoints.agent_login ?? discovery.endpoints.agent_signup)
      : discovery.endpoints.agent_signup;

  return {
    assertion,
    decoded_header: decodeProtectedHeader(assertion) as Record<string, unknown>,
    decoded_claims: decodeJwt(assertion) as Record<string, unknown>,
    discovery,
    target_endpoint: targetEndpoint,
    terms_sha256: computedTermsHash,
    attestation_summary: attestationSummary,
    trace,
  };
}

/**
 * Tries Contract A (AIP) discovery and minting first; when AIP discovery
 * returns 404 or 410 and `negative_vector` is unset/`"none"`, falls back to
 * auth.md / ID-JAG negotiation.
 */
export async function mintOrNegotiateIdentity(
  db: SqliteDb,
  config: BrokerConfig,
  input: MintAssertionInput,
  now: Date = new Date(),
): Promise<MintAssertionResult | AuthMdNegotiationResult> {
  const negative: NegativeVector = input.negative_vector ?? "none";
  if (negative !== "none") {
    return mintSandboxAssertion(db, config, input, now);
  }

  try {
    return await mintSandboxAssertion(db, config, input, now);
  } catch (error) {
    if (
      error instanceof BrokerApiError &&
      error.code === "invalid_discovery" &&
      (error.extra.discovery_status === 404 || error.extra.discovery_status === 410)
    ) {
      const nowEpoch = nowEpochSeconds(now);
      const session = await requireLiveSession(db, input.session_id, nowEpoch);
      const agent = await requireLiveAgent(db, session, input.agent_id, nowEpoch);
      assertAgentActive(agent);
      const origin = assertSafeUrl(input.service_url.trim(), {
        allowLoopback: config.allowLoopback,
      }).origin;
      const policy = resolveSessionProviderPolicy(session, origin);
      const negotiated = await negotiateAuthMdSignup(db, config, {
        session,
        agent,
        origin,
        policy,
        requireFreshAuth: input.require_fresh_auth,
        nowEpoch,
      });
      if (negotiated !== null) {
        return negotiated;
      }
    }
    throw error;
  }
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

export function registerSandboxRoutes(
  app: Hono,
  db: SqliteDb,
  config: BrokerConfig,
): void {
  app.post("/api/sandbox/sessions", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    const created = await createSandboxSession(db);
    return jsonNoStore(c, {
      session: sessionJson(created.session),
      agent: agentJson(created.agent),
    });
  });

  app.get("/api/sandbox/sessions/:id", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    const nowEpoch = nowEpochSeconds();
    const session = await requireLiveSession(db, c.req.param("id"), nowEpoch);
    const [agents, acceptances, receipts, inboxCount] = await Promise.all([
      sandboxAgentsBySession(db, session.id),
      tosAcceptancesBySession(db, session.id),
      signupReceiptsBySession(db, session.id),
      countVirtualInboxBySession(db, session.id),
    ]);

    return jsonNoStore(c, {
      session: sessionJson(session),
      policy: {
        default_rp_policy: session.default_rp_policy,
        trusted_brokers: parseStringArray(session.trusted_brokers_json),
        provider_policies: parseProviderPolicies(session.provider_policies_json),
      },
      agents: agents.map(agentJson),
      tos_acceptances: acceptances,
      receipts,
      inbox_count: inboxCount,
    });
  });

  app.patch("/api/sandbox/sessions/:id/policy", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    const nowEpoch = nowEpochSeconds();
    const session = await requireLiveSession(db, c.req.param("id"), nowEpoch);
    const body = await readJsonObject(c);

    const patchSchema = z.object({
      default_rp_policy: SandboxPolicySchema.optional(),
      trusted_brokers: z.array(z.string()).max(50).optional(),
      provider_policies: z.record(SandboxPolicySchema).optional(),
    });
    const parsed = patchSchema.safeParse(body);
    if (!parsed.success) {
      throw new BrokerApiError(
        400,
        "invalid_request",
        "The policy patch is invalid.",
        { extra: { issues: schemaIssues(parsed.error) } },
      );
    }

    const defaultPolicy =
      parsed.data.default_rp_policy ??
      (SandboxPolicySchema.safeParse(session.default_rp_policy).success
        ? (session.default_rp_policy as SandboxPolicy)
        : "verify");
    const trustedBrokers =
      parsed.data.trusted_brokers === undefined
        ? parseStringArray(session.trusted_brokers_json)
        : canonicalBrokerList(parsed.data.trusted_brokers, config.allowLoopback);
    const providerPolicies =
      parsed.data.provider_policies === undefined
        ? parseProviderPolicies(session.provider_policies_json)
        : canonicalProviderPolicies(
            parsed.data.provider_policies,
            config.allowLoopback,
          );

    await updateSandboxSessionPolicy(db, session.id, {
      default_rp_policy: defaultPolicy,
      trusted_brokers_json: JSON.stringify(trustedBrokers),
      provider_policies_json: JSON.stringify(providerPolicies),
    });

    return jsonNoStore(c, {
      session: {
        ...sessionJson(session),
        default_rp_policy: defaultPolicy,
        trusted_brokers: trustedBrokers,
        provider_policies: providerPolicies,
      },
    });
  });

  app.post("/api/sandbox/sessions/:id/auth-time", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    const nowEpoch = nowEpochSeconds();
    const session = await requireLiveSession(db, c.req.param("id"), nowEpoch);
    const body = await readJsonObject(c);
    const parsed = z
      .object({
        last_authenticated_at: z.number().int().nonnegative().optional(),
        age_seconds: z.number().int().nonnegative().optional(),
      })
      .strict()
      .safeParse(body);
    if (!parsed.success) {
      throw new BrokerApiError(
        400,
        "invalid_request",
        "`last_authenticated_at` and `age_seconds` must be non-negative integers.",
        { extra: { issues: schemaIssues(parsed.error) } },
      );
    }

    const authTime =
      parsed.data.last_authenticated_at ??
      (parsed.data.age_seconds !== undefined
        ? Math.max(0, nowEpoch - parsed.data.age_seconds)
        : nowEpoch);
    await updateSandboxSessionAuthTime(db, session.id, authTime);
    return jsonNoStore(c, {
      ok: true,
      session_id: session.id,
      last_authenticated_at: authTime,
    });
  });

  app.post("/api/sandbox/agents/:id/status", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    const body = await readJsonObject(c);
    const parsed = z
      .object({
        status: z.enum(["active", "suspended", "revoked"]),
        revoke_shared_sessions: z.boolean().optional(),
      })
      .safeParse(body);
    if (!parsed.success) {
      throw new BrokerApiError(
        400,
        "invalid_request",
        "`status` must be active, suspended, or revoked.",
      );
    }

    const nowEpoch = nowEpochSeconds();
    const agent = await sandboxAgentById(db, c.req.param("id"));
    if (agent === null || agent.expires_at <= nowEpoch) {
      throw new BrokerApiError(404, "agent_not_found", "Sandbox agent not found.");
    }

    await updateSandboxAgentStatus(db, agent.id, parsed.data.status);
    const updated = await sandboxAgentById(db, agent.id);
    const updatedAgent = updated ?? { ...agent, status: parsed.data.status };

    if (parsed.data.status === "revoked" || parsed.data.status === "suspended") {
      const session = await sandboxSessionById(db, updatedAgent.session_id);
      const revocations =
        session === null
          ? { set_deliveries: [], skipped_shared: [] }
          : await pushAuthMdSetRevocations(db, config, {
              session,
              agent: updatedAgent,
              revokeSharedSessions: parsed.data.revoke_shared_sessions === true,
              nowEpoch,
            });
      return jsonNoStore(c, {
        agent: agentJson(updatedAgent),
        set_deliveries: revocations.set_deliveries,
        skipped_shared: revocations.skipped_shared,
      });
    }

    return jsonNoStore(c, {
      agent: agentJson(updatedAgent),
    });
  });

  app.post("/api/sandbox/mint-assertion", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    const body = await readJsonObject(c);
    const parsed = MintAssertionInputSchema.safeParse(body);
    if (!parsed.success) {
      throw new BrokerApiError(
        400,
        "invalid_request",
        "The mint request is invalid.",
        { extra: { issues: schemaIssues(parsed.error) } },
      );
    }

    const result = await mintOrNegotiateIdentity(db, config, parsed.data);
    return jsonNoStore(c, result);
  });
}
