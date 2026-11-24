/**
 * Minimal zero-broker-account provider (Agent Identity Protocol v2.3.0).
 * This file is the whole provider: discovery, terms, signup, and two SQLite
 * queries. It has no attestation, signing key, broker account, or receipts.
 * Brokers that require attestation (`verify` / `strict`) block it, `no_verify`
 * allows it, and `blocked` refuses it.
 */
import { AgentSignupDiscoverySchema, PROTOCOL_NAME, PROTOCOL_VERSION } from "@agentregistrar/discovery";
import { Hono } from "hono";
import { jsx } from "hono/jsx";
import { Card, DemoLayout, EndpointList, apiError, htmlPage, jsonNoStore, resolveNetworkLinks, robotsMiddleware, robotsTxtResponse } from "@demo-network/demo-ui";
import { AgentAssertionClaimsSchema, sha256Prefixed, verifyCompactJwsWithJwks } from "@demo-network/shared-protocol";
import type { SqliteDb } from "@demo-network/sqlite";
import { DISCOVERY_PATH, ProviderApiError, REQUIRED_SCOPES, SIGNUP_PATH, TERMS_PATH, TERMS_VERSION, loadUnverifiedConfig, newUlid, nowEpochSeconds, type UnverifiedConfig, type UnverifiedEnv } from "./config.ts";

export interface UnverifiedAppConfig extends UnverifiedConfig { db: SqliteDb }

const TERMS_BODY = [
  `Unverified Provider Demo Terms of Service — ${TERMS_VERSION}`,
  "",
  "This provider is part of the Agent Registrar Demo Network and is simulated.",
  "It is not connected to agentregistrar.dev and provides no real accounts or",
  "services. All agents, humans, and email addresses are disposable test data.",
  "",
  "This provider demonstrates the minimum a relying party must implement: fetch",
  "the broker JWKS, verify a Contract A assertion, check scopes and the exact",
  "terms hash, and create a local account. It publishes no attestation, so",
  "brokers that require one will block it.",
  "",
  "No real email is sent. Do not submit personal data or secrets. Data may be",
  "deleted at any time and no warranty is provided.",
  "",
].join("\n");

const ACCOUNT_LOOKUP = "SELECT id FROM accounts WHERE broker_issuer = ? AND agent_id = ? AND audience = ?";

function randomHex(byteLength: number): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(byteLength)), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function discoveryDocument(config: UnverifiedConfig): unknown {
  const parsed = AgentSignupDiscoverySchema.safeParse({
    protocol: PROTOCOL_NAME,
    protocol_version: PROTOCOL_VERSION,
    audience: config.audience,
    provider_name: config.providerName,
    ...(config.devLoopback ? {} : { provider_url: config.origin }),
    contact: config.contact,
    issuer_allowlist: [config.brokerIssuer],
    required_scopes: [...REQUIRED_SCOPES],
    terms: { version: TERMS_VERSION, url: `${config.origin}${TERMS_PATH}` },
    endpoints: { agent_signup: `${config.origin}${SIGNUP_PATH}` },
  });
  if (!parsed.success) throw new ProviderApiError(500, "invalid_discovery", "Invalid discovery document.");
  return parsed.data;
}

function landingPage(config: UnverifiedConfig): ReturnType<typeof jsx> {
  return jsx(DemoLayout, {
    indexable: false,
    title: config.providerName,
    description: "Minimal conformant provider with no broker account.",
    network: resolveNetworkLinks(config.env),
  },
    jsx("div", { class: "stack" },
      jsx("h1", null, "Unverified Provider"),
      jsx("p", null, "The smallest conformant Agent Identity Protocol v2.3.0 relying party: one app.ts, two SQLite tables, and no broker account, signing key, attestation, or receipt."),
      jsx("p", null, "Brokers that require attestation (`verify` / `strict`) block this provider; `no_verify` allows it; `blocked` refuses it."),
      jsx(Card, { title: "Protocol surface" }, jsx(EndpointList, { endpoints: [
        { method: "GET", path: DISCOVERY_PATH, description: "Contract D.1 discovery (no attestation)" },
        { method: "GET", path: TERMS_PATH, description: "Exact plain-text terms hashed by the broker" },
        { method: "POST", path: SIGNUP_PATH, description: "Assertion -> local account + one-time credential" },
        { method: "GET", path: "/health", description: "Readiness probe" },
      ] })),
      jsx("ul", { class: "demo-footer-links" },
        jsx("li", null, jsx("a", { href: `${config.origin}${DISCOVERY_PATH}` }, "Discovery")),
        jsx("li", null, jsx("a", { href: `${config.origin}${TERMS_PATH}` }, "Terms of service")),
        jsx("li", null, jsx("a", { href: `${config.origin}/health` }, "Health"))),
      jsx("p", { class: "card-subtitle" }, "Simulated host. Disposable data may be deleted at any time."),
    ));
}

function readBearer(header: string | undefined): string | null {
  const token = /^Bearer\s+(.+)$/i.exec(header?.trim() ?? "")?.[1]?.trim();
  return token === undefined || token === "" ? null : token;
}

async function verifyAssertion(config: UnverifiedConfig, authorization: string | undefined) {
  const token = readBearer(authorization);
  if (token === null) throw new ProviderApiError(401, "invalid_assertion", "A bearer assertion is required.");
  let payload: Record<string, unknown>;
  try {
    const verified = await verifyCompactJwsWithJwks(token, config.jwksUri, {
      typ: "agent-id+jwt", issuer: config.brokerIssuer, audience: config.audience, allowLoopback: config.allowLoopback,
    });
    payload = verified.payload as Record<string, unknown>;
  } catch {
    throw new ProviderApiError(401, "invalid_assertion", "The assertion signature or claims are invalid.");
  }
  const parsed = AgentAssertionClaimsSchema.safeParse(payload);
  if (!parsed.success) throw new ProviderApiError(401, "invalid_assertion", "The assertion claims are invalid.");
  const claims = parsed.data;
  if (claims.purpose !== "signup" || claims.sub !== claims.agent.id) {
    throw new ProviderApiError(400, "invalid_assertion", "A `signup` assertion for `agent.id` is required.");
  }
  const missing = config.requiredScopes.filter((scope) => !claims.delegation.scopes.includes(scope));
  if (missing.length > 0) {
    throw new ProviderApiError(403, "insufficient_scope", "Missing delegated scopes.", { extra: { missing_scopes: missing } });
  }
  return claims;
}

type AssertionClaims = Awaited<ReturnType<typeof verifyAssertion>>;
async function resolveAccount(db: SqliteDb, config: UnverifiedConfig, claims: AssertionClaims, now: number) {
  const params = [config.brokerIssuer, claims.agent.id, config.audience];
  const existing = await db.queryOne<{ id: string }>(ACCOUNT_LOOKUP, params);
  if (existing !== null) return { account: existing, created: false };

  const account = { id: `acct_${newUlid()}`, accepted_tos_sha256: await sha256Prefixed(TERMS_BODY) };
  const inserted = await db.execute(
    `INSERT OR IGNORE INTO accounts (
      id, agent_id, broker_issuer, audience, agent_name, human_email,
      accepted_tos_version, accepted_tos_sha256, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [account.id, claims.agent.id, config.brokerIssuer, config.audience, claims.agent.name,
      claims.human.email, TERMS_VERSION, account.accepted_tos_sha256, now],
  );
  if (inserted.changes === 0) {
    const raced = await db.queryOne<{ id: string }>(ACCOUNT_LOOKUP, params);
    if (raced !== null) return { account: raced, created: false };
  }
  return { account, created: inserted.changes > 0 };
}

async function handleSignup(db: SqliteDb, config: UnverifiedConfig, authorization: string | undefined) {
  const claims = await verifyAssertion(config, authorization);
  const now = nowEpochSeconds();
  const credential = { token: `unv_${randomHex(16)}`, one_time: true };
  if (claims.delegation.accepted_rp_tos_hash !== (await sha256Prefixed(TERMS_BODY))) {
    throw new ProviderApiError(400, "terms_hash_mismatch", "The assertion accepted different terms.", {
      extra: { expected_terms_version: TERMS_VERSION, terms_url: `${config.origin}${TERMS_PATH}` },
    });
  }
  const reservation = await db.execute(
    "INSERT OR IGNORE INTO jti_replays (jti, agent_id, purpose, created_at) VALUES (?, ?, ?, ?)",
    [claims.jti, claims.agent.id, "signup", now],
  );

  if (reservation.changes === 0) {
    const replay = await db.queryOne<{ agent_id: string; purpose: string }>(
      "SELECT agent_id, purpose FROM jti_replays WHERE jti = ?", [claims.jti],
    );
    if (replay === null || replay.agent_id !== claims.agent.id || replay.purpose !== "signup") {
      throw new ProviderApiError(409, "invalid_assertion", "This assertion jti was already used by a different agent.");
    }
    const { account } = await resolveAccount(db, config, claims, now);
    return { status: 200 as const, body: { account_id: account.id, audience: config.audience, resolution: "existing", credential, verified: false } };
  }

  const { account, created } = await resolveAccount(db, config, claims, now);
  return {
    status: created ? (201 as const) : (200 as const),
    body: { account_id: account.id, audience: config.audience, resolution: created ? "created" : "existing", credential, verified: false },
  };
}

/** Creates the Hono application for one resolved provider configuration. */
export function createUnverifiedProviderApp(config: UnverifiedAppConfig): Hono {
  const { db } = config;
  const app = new Hono();
  app.use("*", robotsMiddleware({ indexable: false }));
  app.get("/robots.txt", () => robotsTxtResponse({ indexable: false }));
  app.get("/health", (c) => jsonNoStore(c, { ok: true, role: "provider-unverified", origin: config.origin, audience: config.audience, verified: false }));
  app.get("/", (c) => htmlPage(c, landingPage(config).toString(), { indexable: false }));
  app.get(DISCOVERY_PATH, (c) => {
    const response = jsonNoStore(c, discoveryDocument(config));
    response.headers.set("Access-Control-Allow-Origin", "*");
    return response;
  });
  app.get(TERMS_PATH, (c) => c.body(TERMS_BODY, 200, {
    "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff", "X-Terms-Version": TERMS_VERSION,
  }));
  app.post(SIGNUP_PATH, async (c) => {
    const result = await handleSignup(db, config, c.req.header("authorization"));
    return jsonNoStore(c, result.body, result.status);
  });
  app.all(SIGNUP_PATH, (c) => {
    const response = apiError(c, "method_not_allowed", "This endpoint only accepts POST requests.", 405);
    response.headers.set("Allow", "POST");
    return response;
  });
  app.notFound((c) => apiError(c, "not_found", "No route matches this request.", 404));
  app.onError((error, c) => {
    if (error instanceof ProviderApiError) return apiError(c, error.code, error.message, error.status, error.extra);
    console.error("[provider-unverified] unhandled_error", error instanceof Error ? error.message : String(error));
    return apiError(c, "internal_error", "An unexpected error occurred.", 500);
  });
  return app;
}

/** Convenience loader used by both entrypoints. */
export function createUnverifiedProviderAppFromEnv(env: UnverifiedEnv, db: SqliteDb): Hono {
  return createUnverifiedProviderApp({ ...loadUnverifiedConfig(env), db });
}
