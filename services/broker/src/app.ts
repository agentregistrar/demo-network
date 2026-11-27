/**
 * Reusable sandbox broker Hono application (Agent Identity Protocol v2.3.0).
 *
 * Two deployments share this code: Sandbox Broker Alpha and Sandbox Broker
 * Beta. `worker.ts` binds it to D1; `node.ts` binds it to Node 22 SQLite.
 */
import {
  BrokerMetadataSchema,
  ED25519_PUBLIC_KEY_PATTERN,
  KEY_ID_PATTERN,
} from "@agentregistrar/discovery";
import { Hono, type Context } from "hono";
import { jsx } from "hono/jsx";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { z } from "zod";

import {
  Card,
  DemoLayout,
  EndpointList,
  apiError,
  htmlPage,
  jsonNoStore,
  resolveNetworkLinks,
  robotsMiddleware,
  robotsTxtResponse,
} from "@demo-network/demo-ui";
import { canonicalOrigin, sha256Hex } from "@demo-network/shared-protocol";
import type { SqliteDb } from "@demo-network/sqlite";

import { handleAbuseReport } from "./abuse.ts";
import {
  createAttestationStatusResponse,
  ensureProviderAttestation,
  issueAttestation,
} from "./attestation.ts";
import { registerAuthMdApprovalRoutes } from "./auth-md.ts";
import { registerEphemeralProviderRoutes } from "./ephemeral-providers.ts";
import { registerInboxRoutes } from "./inbox.ts";
import { registerMcpRoutes } from "./mcp.ts";
import { registerSandboxRoutes, sandboxCors } from "./sandbox.ts";
import {
  ADMIN_BOOTSTRAP_PATH,
  ABUSE_PATH,
  ATTESTATION_STATUS_PATH,
  BrokerApiError,
  JWKS_PATH,
  METADATA_CACHE_CONTROL,
  METADATA_PATH,
  PROVIDER_ATTESTATION_PATH,
  PROVIDER_VERIFICATION_PATH,
  SIGNUP_RECEIPT_PATH,
  constantTimeEqual,
  isLoopbackHttpOrigin,
  isRecord,
  loadBrokerConfig,
  nowEpochSeconds,
  projectMetadataDocument,
  type BrokerConfig,
  type BrokerEnv,
  type DemoProviderKind,
} from "./config.ts";
import { activeBrokerKid, listBrokerPublicJwks } from "./keys.ts";
import { acceptSignupReceipt } from "./receipts.ts";
import {
  insertProvider,
  isUniqueViolation,
  providerByApiKeyHash,
  providerByOrigin,
  providerByOriginAudience,
  providerKeys,
  updateProviderBootstrap,
  upsertProviderKey,
  type ProviderRow,
} from "./store.ts";

/** Runtime configuration for one broker instance. */
export interface BrokerAppConfig extends BrokerConfig {
  db: SqliteDb;
}

/** Shape of the Contract I broker metadata document served by this broker. */
export interface BrokerMetadataDocument {
  issuer: string;
  jwks_uri: string;
  attestation_status_uri: string;
  abuse_endpoint: string;
  signup_receipt_endpoint: string;
  protocol_versions: string[];
  contact: string;
}

const PROVIDER_NAME_MAX_LENGTH = 128;
const AUDIENCE_MAX_LENGTH = 256;

const BootstrapBodySchema = z
  .object({
    demo_provider: z.enum(["reference", "federated"]).optional(),
    kind: z.enum(["reference", "federated"]).optional(),
    name: z.string().min(1).max(PROVIDER_NAME_MAX_LENGTH).optional(),
    origin: z.string().min(1).max(2_048).optional(),
    provider_origin: z.string().min(1).max(2_048).optional(),
    audience: z.string().min(1).max(AUDIENCE_MAX_LENGTH).optional(),
    provider_audience: z.string().min(1).max(AUDIENCE_MAX_LENGTH).optional(),
    attestation_mode: z.enum(["broker", "provider"]).optional(),
    mode: z.enum(["broker", "provider"]).optional(),
    assurance_level: z.enum(["domain", "entity"]).optional(),
    provider: z
      .object({
        origin: z.string().min(1).max(2_048).optional(),
        audience: z.string().min(1).max(AUDIENCE_MAX_LENGTH).optional(),
        name: z.string().min(1).max(PROVIDER_NAME_MAX_LENGTH).optional(),
        attestation_mode: z.enum(["broker", "provider"]).optional(),
        assurance_level: z.enum(["domain", "entity"]).optional(),
      })
      .passthrough()
      .optional(),
    key: z.object({ kid: z.string(), x: z.string() }).optional(),
    public_key: z.object({ kid: z.string(), x: z.string() }).optional(),
    public_jwk: z.object({ kid: z.string(), x: z.string() }).optional(),
    kid: z.string().optional(),
    x: z.string().optional(),
  })
  .passthrough();

function apiJson(
  c: Context,
  body: unknown,
  status: ContentfulStatusCode,
  headers: Record<string, string>,
): Response {
  return c.body(JSON.stringify(body), status, {
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    ...headers,
  });
}

function publicJson(c: Context, body: unknown): Response {
  return apiJson(c, body, 200, {
    "Cache-Control": METADATA_CACHE_CONTROL,
    "Access-Control-Allow-Origin": "*",
  });
}

function corsNoStoreJson(
  c: Context,
  body: unknown,
  status: ContentfulStatusCode = 200,
): Response {
  return apiJson(c, body, status, {
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
  });
}

function corsError(
  c: Context,
  code: string,
  message: string,
  status: ContentfulStatusCode,
): Response {
  const response = apiError(c, code, message, status);
  response.headers.set("Access-Control-Allow-Origin", "*");
  return response;
}

function readBearer(header: string | undefined): string | null {
  if (header === undefined) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  const token = match?.[1]?.trim();
  return token === undefined || token === "" ? null : token;
}

async function readJsonObject(
  c: Context,
): Promise<Record<string, unknown>> {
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

function canonicalProviderOrigin(raw: string, allowLoopback: boolean): string {
  const trimmed = raw.trim();
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new BrokerApiError(400, "invalid_origin", "`origin` must be an absolute URL.");
  }

  const canonical = url.origin;
  if (trimmed.replace(/\/+$/, "") !== canonical) {
    throw new BrokerApiError(
      400,
      "invalid_origin",
      "`origin` must be canonical (lowercase, no path, query, fragment, or userinfo).",
    );
  }
  const loopback =
    allowLoopback &&
    url.protocol === "http:" &&
    isLoopbackHttpOrigin(canonical);
  if (url.protocol !== "https:" && !loopback) {
    throw new BrokerApiError(
      400,
      "invalid_origin",
      "`origin` must use HTTPS; HTTP is allowed only for localhost/127.0.0.1 when SANDBOX_ALLOW_LOOPBACK=true.",
    );
  }
  return canonical;
}

function canonicalAudience(raw: string): string {
  const audience = raw.trim();
  if (
    audience === "" ||
    audience.length > AUDIENCE_MAX_LENGTH ||
    /\s/.test(audience)
  ) {
    throw new BrokerApiError(
      400,
      "invalid_audience",
      "`audience` must be a non-empty, whitespace-free service identifier.",
    );
  }
  return audience;
}

function generateProviderApiKey(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `bpk_${hex}`;
}

function defaultProviderName(kind: DemoProviderKind): string {
  return kind === "federated" ? "Federated Provider" : "Reference Provider";
}

/** Builds and validates the public Contract I metadata document. */
export function buildBrokerMetadataDocument(
  config: BrokerConfig,
): BrokerMetadataDocument {
  const document: BrokerMetadataDocument = {
    issuer: config.issuer,
    jwks_uri: config.jwksUri,
    attestation_status_uri: config.attestationStatusUri,
    abuse_endpoint: config.abuseUri,
    signup_receipt_endpoint: config.signupReceiptUri,
    protocol_versions: ["2.0"],
    contact: config.contact,
  };

  // The public schema requires HTTPS origins. Local development may use
  // http://localhost, so validate a fixed projection while serving the real
  // configured document unchanged.
  const candidate = config.devLoopback
    ? projectMetadataDocument(document as unknown as Record<string, unknown>)
    : (document as unknown as Record<string, unknown>);
  const parsed = BrokerMetadataSchema.safeParse(candidate);
  if (!parsed.success) {
    throw new BrokerApiError(
      500,
      "invalid_metadata",
      "The broker metadata document is not Contract I conformant.",
    );
  }
  return document;
}

function landingPage(config: BrokerConfig): ReturnType<typeof jsx> {
  const network = resolveNetworkLinks(config.env);
  const children = jsx(
    "div",
    { class: "stack" },
    jsx("h1", null, config.label),
    jsx(
      "p",
      null,
      "A disposable Agent Identity Protocol v2.3.0 broker for the demo network. ",
      "It issues short-lived RP attestations, signs attestation status documents, ",
      "accepts signed signup receipts, and records authenticated abuse reports. ",
      "No real accounts or email are involved.",
    ),
    jsx(
      "p",
      null,
      "Issuer: ",
      jsx("code", null, config.issuer),
    ),
    jsx(
      Card,
      { title: "Protocol endpoints" },
      jsx(EndpointList, {
        endpoints: [
          {
            method: "GET",
            path: METADATA_PATH,
            description: "Contract I broker metadata",
          },
          {
            method: "GET",
            path: JWKS_PATH,
            description: "Active and retired broker signing keys",
          },
          {
            method: "GET",
            path: PROVIDER_VERIFICATION_PATH,
            description: "Broker-managed Contract G attestation source",
          },
          {
            method: "GET",
            path: ATTESTATION_STATUS_PATH,
            description: "Signed five-minute attestation status",
          },
          {
            method: "POST",
            path: SIGNUP_RECEIPT_PATH,
            description: "Contract F signed signup receipts",
          },
          {
            method: "POST",
            path: ABUSE_PATH,
            description: "Contract D.2 authenticated abuse reports",
          },
          {
            method: "GET",
            path: "/api/provider/v1/attestation",
            description: "Provider-managed attestation (bearer key)",
          },
          { method: "GET", path: "/health", description: "Readiness probe" },
          {
            method: "GET",
            path: "/inbox",
            description: "Virtual inbox (sandbox onboarding)",
          },
          {
            method: "POST",
            path: "/api/sandbox/sessions",
            description: "Create a disposable sandbox session",
          },
          {
            method: "POST",
            path: "/mcp",
            description: "Disposable sandbox MCP endpoint (bearer token)",
          },
        ],
      }),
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
          jsx("a", { href: config.jwksUri }, "JWKS"),
        ),
        jsx(
          "li",
          null,
          jsx("a", { href: `${config.issuer}${METADATA_PATH}` }, "Broker metadata"),
        ),
        jsx(
          "li",
          null,
          jsx("a", { href: `${config.issuer}/health` }, "Health"),
        ),
        jsx(
          "li",
          null,
          jsx("a", { href: `${config.issuer}/inbox` }, "Virtual inbox"),
        ),
      ),
    ),
    jsx(
      "p",
      { class: "card-subtitle" },
      `Sandbox role: ${config.label}. This host is not connected to agentregistrar.dev.`,
    ),
  );

  return jsx(
    DemoLayout,
    {
      indexable: false,
      title: config.label,
      description:
        "Disposable Agent Identity Protocol v2.3.0 sandbox broker for the demo network.",
      network,
    },
    children,
  );
}

/** Creates the Hono application for one resolved broker configuration. */
export function createBrokerApp(config: BrokerAppConfig): Hono {
  const { db } = config;
  const app = new Hono();

  app.use("*", robotsMiddleware({ indexable: false }));

  app.get("/robots.txt", () => {
    const response = robotsTxtResponse({ indexable: false });
    response.headers.set("Cache-Control", "no-store");
    return response;
  });

  app.get("/health", async (c) => {
    const kid = await activeBrokerKid(db, config);
    const response = jsonNoStore(c, {
      ok: true,
      role: "broker",
      label: config.label,
      issuer: config.issuer,
      active_kid: kid,
      allow_loopback: config.allowLoopback,
    });
    response.headers.set("Access-Control-Allow-Origin", "*");
    return response;
  });

  app.get("/", async (c) => {
    const page = landingPage(config);
    return htmlPage(c, page.toString(), { indexable: false });
  });

  app.get(METADATA_PATH, (c) => {
    return publicJson(c, buildBrokerMetadataDocument(config));
  });

  app.get(JWKS_PATH, async (c) => {
    const keys = await listBrokerPublicJwks(db, config);
    return publicJson(c, { keys });
  });

  const emptyCorsPreflight = (c: Context): Response =>
    c.body(null, 204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "authorization, content-type",
      "Access-Control-Max-Age": "600",
    });

  app.options(PROVIDER_VERIFICATION_PATH, emptyCorsPreflight);
  app.options(ATTESTATION_STATUS_PATH, emptyCorsPreflight);

  app.get(PROVIDER_VERIFICATION_PATH, async (c) => {
    const rawOrigin = c.req.query("origin");
    const rawAudience = c.req.query("audience");
    if (
      rawOrigin === undefined ||
      rawOrigin.trim() === "" ||
      rawAudience === undefined ||
      rawAudience.trim() === ""
    ) {
      return corsError(
        c,
        "invalid_request",
        "Query parameters `origin` and `audience` are required.",
        400,
      );
    }

    let origin: string;
    try {
      origin = canonicalOrigin(rawOrigin);
    } catch {
      return corsError(c, "invalid_request", "`origin` must be an http(s) origin.", 400);
    }

    const provider = await providerByOriginAudience(
      db,
      origin,
      rawAudience.trim(),
    );
    if (provider === null) {
      return corsError(c, "provider_not_found", "Unknown provider.", 404);
    }
    if (provider.attestation_mode !== "broker") {
      return corsError(
        c,
        "attestation_not_broker_managed",
        "This provider publishes its own attestations.",
        404,
      );
    }
    if (provider.origin_verified_at === null) {
      return corsError(c, "provider_not_verified", "The provider is not verified.", 404);
    }
    if (provider.status === "suspended") {
      return corsError(c, "provider_suspended", "The provider is suspended.", 403);
    }
    if (provider.status === "revoked") {
      return corsError(c, "provider_revoked", "The provider is revoked.", 403);
    }

    const attestation = await ensureProviderAttestation(db, config, provider);
    return corsNoStoreJson(c, { attestation: attestation.jws });
  });

  app.get(ATTESTATION_STATUS_PATH, async (c) => {
    const jti = c.req.query("jti");
    if (jti === undefined || jti.trim() === "") {
      return corsError(
        c,
        "invalid_request",
        "Query parameter `jti` is required.",
        400,
      );
    }
    const response = await createAttestationStatusResponse(db, config, jti.trim());
    return corsNoStoreJson(c, response);
  });

  const providerAttestation = async (c: Context): Promise<Response> => {
    const token = readBearer(c.req.header("authorization"));
    if (token === null) {
      return apiError(c, "invalid_api_key", "A provider API key is required.", 401);
    }

    const hash = await sha256Hex(token);
    const provider = await providerByApiKeyHash(db, hash);
    if (provider === null) {
      // Never disclose whether the key exists.
      return apiError(c, "invalid_api_key", "A provider API key is required.", 401);
    }
    if (provider.status === "suspended") {
      return apiError(c, "provider_suspended", "The provider is suspended.", 403);
    }
    if (provider.status === "revoked") {
      return apiError(c, "provider_revoked", "The provider is revoked.", 403);
    }
    if (provider.attestation_mode !== "provider") {
      return apiError(
        c,
        "attestation_not_provider_managed",
        "This provider uses broker-managed attestations.",
        403,
      );
    }
    if (provider.origin_verified_at === null) {
      return apiError(c, "provider_not_verified", "The provider is not verified.", 403);
    }

    const attestation = await issueAttestation(db, config, provider);
    return jsonNoStore(c, {
      attestation: attestation.jws,
      jti: attestation.jti,
      origin: attestation.origin,
      audience: attestation.audience,
      issued_at: attestation.issued_at,
      expires_at: attestation.expires_at,
    });
  };

  app.get(PROVIDER_ATTESTATION_PATH, providerAttestation);
  app.post(PROVIDER_ATTESTATION_PATH, providerAttestation);

  app.post(SIGNUP_RECEIPT_PATH, async (c) => {
    const body = await readJsonObject(c);
    const result = await acceptSignupReceipt(db, config, body);
    return jsonNoStore(c, result.body, result.status);
  });

  app.post(ABUSE_PATH, async (c) => {
    const body = await readJsonObject(c);
    const result = await handleAbuseReport(
      db,
      config,
      body,
      c.req.header("authorization"),
    );
    return jsonNoStore(c, result.body, result.status);
  });

  app.post(ADMIN_BOOTSTRAP_PATH, async (c) => {
    if (config.adminToken === null) {
      return apiError(
        c,
        "admin_disabled",
        "The admin bootstrap endpoint is not configured.",
        503,
      );
    }
    const token = readBearer(c.req.header("authorization"));
    if (token === null || !constantTimeEqual(token, config.adminToken)) {
      return apiError(c, "unauthorized", "A valid admin bearer token is required.", 401);
    }

    const body = await readJsonObject(c);
    const parsed = BootstrapBodySchema.safeParse(body);
    if (!parsed.success) {
      throw new BrokerApiError(
        400,
        "invalid_request",
        "The bootstrap body is invalid.",
      );
    }
    const input = parsed.data;

    const kind: DemoProviderKind =
      input.demo_provider ?? input.kind ?? config.demoProvider;
    const nested = input.provider;
    const originRaw = input.origin ?? input.provider_origin ?? nested?.origin;
    const audienceRaw =
      input.audience ?? input.provider_audience ?? nested?.audience;
    if (originRaw === undefined) {
      throw new BrokerApiError(400, "invalid_request", "`origin` is required.");
    }
    if (audienceRaw === undefined) {
      throw new BrokerApiError(400, "invalid_request", "`audience` is required.");
    }

    const origin = canonicalProviderOrigin(originRaw, config.allowLoopback);
    const audience = canonicalAudience(audienceRaw);
    const name = (input.name ?? nested?.name)?.trim() || defaultProviderName(kind);
    if (name.length > PROVIDER_NAME_MAX_LENGTH) {
      throw new BrokerApiError(
        400,
        "invalid_request",
        `\`name\` must be at most ${PROVIDER_NAME_MAX_LENGTH} characters.`,
      );
    }
    const mode =
      input.attestation_mode ??
      input.mode ??
      nested?.attestation_mode ??
      (kind === "federated" ? "provider" : "broker");
    const assuranceLevel =
      input.assurance_level ?? nested?.assurance_level ?? "domain";

    const keyInput =
      input.key ??
      input.public_key ??
      input.public_jwk ??
      (input.kid !== undefined && input.x !== undefined
        ? { kid: input.kid, x: input.x }
        : undefined);
    if (keyInput !== undefined) {
      if (!KEY_ID_PATTERN.test(keyInput.kid)) {
        throw new BrokerApiError(
          400,
          "invalid_key",
          "`kid` must be 1-64 characters of [A-Za-z0-9._-].",
        );
      }
      if (!ED25519_PUBLIC_KEY_PATTERN.test(keyInput.x)) {
        throw new BrokerApiError(
          400,
          "invalid_key",
          "`x` must be a base64url 32-byte Ed25519 public key.",
        );
      }
    }

    const now = nowEpochSeconds();
    const existing = await providerByOrigin(db, origin);
    const providerId = existing?.id ?? crypto.randomUUID();
    const existingKeys =
      existing === null ? [] : await providerKeys(db, providerId);
    if (keyInput === undefined && existingKeys.length === 0) {
      throw new BrokerApiError(
        400,
        "invalid_key",
        "A provider Ed25519 public key `{ kid, x }` is required.",
      );
    }
    if (keyInput !== undefined) {
      const alreadyPresent = existingKeys.some(
        (key) => key.kid === keyInput.kid && key.public_key_x === keyInput.x,
      );
      if (!alreadyPresent && existingKeys.length >= 8) {
        throw new BrokerApiError(
          409,
          "key_limit_exceeded",
          "At most eight provider keys may be active.",
        );
      }
    }

    let apiKey: string | undefined;
    if (mode === "provider") {
      apiKey = generateProviderApiKey();
    }
    const apiKeyHash = apiKey === undefined ? null : await sha256Hex(apiKey);

    const provider: ProviderRow = {
      id: providerId,
      name,
      origin,
      audience,
      assurance_level: assuranceLevel,
      attestation_mode: mode,
      status: "active",
      origin_verify_token: existing?.origin_verify_token ?? null,
      origin_verified_at: now,
      api_key_hash: apiKeyHash,
      is_ephemeral: 0,
      created_at: existing?.created_at ?? now,
      expires_at: null,
    };

    try {
      if (existing === null) {
        await insertProvider(db, provider);
      } else {
        await updateProviderBootstrap(db, provider);
      }
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new BrokerApiError(
          409,
          "provider_conflict",
          "That origin or audience is already bound to another provider.",
        );
      }
      throw error;
    }

    if (keyInput !== undefined) {
      await upsertProviderKey(db, {
        id: crypto.randomUUID(),
        provider_id: providerId,
        kid: keyInput.kid,
        public_key_x: keyInput.x,
        purposes_json: '["receipt","abuse"]',
        status: "active",
        created_at: now,
      });
    }

    return jsonNoStore(c, {
      provider_id: providerId,
      ...(apiKey === undefined ? {} : { provider_api_key: apiKey }),
    });
  });

  app.use("/api/sandbox/*", sandboxCors);
  registerInboxRoutes(app, db, config);
  registerSandboxRoutes(app, db, config);
  registerAuthMdApprovalRoutes(app, db, config);
  registerEphemeralProviderRoutes(app, db, config);
  registerMcpRoutes(app, db, config);

  app.notFound((c) => {
    const response = apiError(c, "not_found", "No route matches this request.", 404);
    if (c.req.path.startsWith("/api/sandbox/")) {
      response.headers.set("Access-Control-Allow-Origin", "*");
    }
    return response;
  });

  app.onError((error, c) => {
    if (error instanceof BrokerApiError) {
      const response = apiError(
        c,
        error.code,
        error.message,
        error.status,
        error.extra,
      );
      if (
        error.cors ||
        c.req.path.startsWith("/api/sandbox/") ||
        c.req.path === "/mcp"
      ) {
        response.headers.set("Access-Control-Allow-Origin", "*");
      }
      return response;
    }
    console.error(
      "[broker] unhandled_error",
      error instanceof Error ? error.message : String(error),
    );
    const response = apiError(c, "internal_error", "An unexpected error occurred.", 500);
    if (c.req.path.startsWith("/api/sandbox/") || c.req.path === "/mcp") {
      response.headers.set("Access-Control-Allow-Origin", "*");
    }
    return response;
  });

  return app;
}

/** Convenience loader used by both entrypoints. */
export function createBrokerAppFromEnv(
  env: BrokerEnv,
  db: SqliteDb,
): Hono {
  return createBrokerApp({ ...loadBrokerConfig(env), db });
}
