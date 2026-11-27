/**
 * Auth.md v0.6.0 Relying Party Hono application.
 *
 * Implements RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server
 * Metadata with `agent_auth`, `/auth.md` agent runbook, ID-JAG (`oauth-id-jag+jwt`)
 * + service_auth + anonymous registration, human claim confirmation UI, OAuth2
 * token & revocation endpoints, and RFC 8935 / WorkOS SET push revocation.
 *
 * This module contains zero `node:*` imports so it runs on both Cloudflare
 * Workers (D1) and Node 22 (built-in SQLite).
 */
import { Hono, type Context } from "hono";
import { jsx } from "hono/jsx";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { z } from "zod";

import {
  Badge,
  Card,
  DemoLayout,
  EndpointList,
  htmlPage,
  jsonNoStore,
  resolveNetworkLinks,
  robotsMiddleware,
  robotsTxtResponse,
} from "@demo-network/demo-ui";
import {
  AUTH_MD_CLAIM_GRANT_TYPE,
  IDENTITY_ASSERTION_REVOKED_EVENT,
  ID_JAG_ASSERTION_TYPE,
  JWT_BEARER_GRANT_TYPE,
  JwsVerificationError,
  SafeHttpError,
  decodeJwtUnverified,
  sha256Hex,
  sha256Prefixed,
  verifyIdJagWithJwks,
  verifySecEventJwtWithJwks,
  type IdJagClaims,
} from "@demo-network/shared-protocol";
import type { SqliteDb } from "@demo-network/sqlite";

import {
  ACCESS_TOKEN_TTL_SECONDS,
  ADMIN_CONFIG_PATH,
  AS_METADATA_PATH,
  AUTH_MD_PATH,
  CLAIM_COMPLETE_PATH,
  CLAIM_START_PATH,
  CLAIM_TTL_SECONDS,
  CLAIM_UI_PATH,
  CLOCK_SKEW_TOLERANCE_SECONDS,
  EVENT_NOTIFY_PATH,
  IDENTITY_PATH,
  JWKS_PATH,
  PRM_PATH,
  ProviderAuthMdError,
  REGISTRATION_TTL_SECONDS,
  RESOURCE_PATH,
  REVOKE_PATH,
  TERMS_PATH,
  TOKEN_PATH,
  constantTimeEqual,
  isRecord,
  loadAuthMdProviderConfig,
  newUlid,
  nowEpochSeconds,
  randomHex,
  resolveOrigin,
  type ProviderAuthMdConfig,
  type ProviderAuthMdEnv,
} from "./config.ts";
import { publicSigningJwk, signServiceIdJag, verifyServiceIdJag } from "./keys.ts";
import {
  CONFIG_KEY_ADVERTISE_OP_TOS_URI,
  CONFIG_KEY_MAX_AUTH_AGE,
  CONFIG_KEY_TRUSTED_ISSUERS,
  accessTokenByHash,
  activeAdvertiseOpTosUri,
  activeMaxAuthAgeSeconds,
  activeReadyRegistrationForDelegation,
  activeTrustedIssuers,
  delegationByIssSub,
  deleteConfigValue,
  deleteDelegationsByUserId,
  insertAccessToken,
  insertRegistration,
  markRegistrationClaimed,
  normalizeEmail,
  refreshRegistrationClaim,
  registrationByClaimTokenHash,
  registrationByClaimViewTokenHash,
  registrationById,
  reserveUsedJti,
  revokeAccessTokenByHash,
  revokeForDelegation,
  setConfigValue,
  upsertDelegation,
  upsertUserByEmail,
  userByEmail,
  userById,
  type RegistrationRow,
  type UserRow,
} from "./store.ts";

export interface ProviderAuthMdAppConfig extends ProviderAuthMdConfig {
  db: SqliteDb;
}

const ACCESS_TOKEN_PREFIX = ["am", "_at_"].join("");
const CLAIM_TOKEN_PREFIX = ["am", "_ct_"].join("");
const CLAIM_VIEW_TOKEN_PREFIX = ["am", "_cvt_"].join("");

const AdminConfigSchema = z
  .object({
    reset: z.boolean().optional(),
    trusted_issuers: z.array(z.string().min(1)).optional(),
    id_jag_max_auth_age_seconds: z.number().int().min(0).optional(),
    advertise_op_tos_uri: z.boolean().optional(),
    seed_existing_user: z
      .object({
        email: z.string().email(),
        name: z.string().min(1).max(256).optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

function readBearer(header: string | undefined): string | null {
  if (header === undefined) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  const token = match?.[1]?.trim();
  return token === undefined || token === "" ? null : token;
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

function isAdminAuthorized(c: Context, config: ProviderAuthMdConfig): boolean {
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
    // Fall through to forwarded headers.
  }
  const direct = c.req.header("cf-connecting-ip");
  if (direct !== undefined && isLoopbackAddress(direct)) return true;
  const forwarded = c.req.header("x-forwarded-for")?.split(",")[0];
  return forwarded !== undefined && isLoopbackAddress(forwarded);
}

function generateSixDigitCode(): string {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  const value = (buf[0] ?? 0) % 1_000_000;
  return String(value).padStart(6, "0");
}

function oauthJson(
  c: Context,
  body: unknown,
  status: ContentfulStatusCode = 200,
): Response {
  return c.body(JSON.stringify(body), status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    Pragma: "no-cache",
    "X-Content-Type-Options": "nosniff",
  });
}

async function readJsonObject(c: Context): Promise<Record<string, unknown>> {
  let value: unknown;
  try {
    value = await c.req.json();
  } catch {
    throw new ProviderAuthMdError(
      400,
      "invalid_request",
      "The request body must be JSON.",
    );
  }
  if (!isRecord(value)) {
    throw new ProviderAuthMdError(
      400,
      "invalid_request",
      "The request body must be a JSON object.",
    );
  }
  return value;
}

async function readFormOrJsonParams(
  c: Context,
): Promise<{ params: Record<string, string>; isJson: boolean }> {
  const contentType = (c.req.header("content-type") ?? "").toLowerCase();
  if (contentType.includes("application/json")) {
    const obj = await readJsonObject(c);
    const params: Record<string, string> = {};
    for (const [key, value] of Object.entries(obj)) {
      if (typeof value === "string") {
        params[key] = value;
      } else if (typeof value === "number" || typeof value === "boolean") {
        params[key] = String(value);
      }
    }
    return { params, isJson: true };
  }

  let parsed: Record<string, unknown>;
  try {
    parsed = (await c.req.parseBody()) as Record<string, unknown>;
  } catch {
    throw new ProviderAuthMdError(
      400,
      "invalid_request",
      "The request body could not be parsed.",
    );
  }
  const params: Record<string, string> = {};
  for (const [key, value] of Object.entries(parsed)) {
    if (typeof value === "string") {
      params[key] = value;
    }
  }
  return { params, isJson: false };
}

function wantsJsonResponse(c: Context, bodyIsJson: boolean): boolean {
  if (bodyIsJson) return true;
  const accept = (c.req.header("accept") ?? "").toLowerCase();
  return accept.includes("application/json");
}

function buildTermsText(config: ProviderAuthMdConfig): string {
  return [
    `${config.providerName} Terms of Service`,
    "",
    `Origin: ${config.origin}`,
    `Protected Resource: ${config.resource}`,
    "",
    "This service is a simulated relying party in the Agent Registrar Demo Network",
    "implementing the auth.md v0.6.0 agent registration and OAuth 2.0 ID-JAG flow.",
    "All accounts, delegations, registrations, and tokens are disposable test data.",
    "",
    "By registering or claiming an agent delegation, the human authorizes the agent",
    "to access the simulated API scopes (api.read, api.write) on the human's behalf.",
    "Delegations and issued credentials may be revoked at any time via /oauth2/revoke",
    "or Security Event Tokens delivered to /agent/event/notify.",
    "",
    "No real email is sent, no real billing occurs, and data may be deleted at any time.",
    "",
  ].join("\n");
}

function buildAuthMdDocument(
  config: ProviderAuthMdConfig,
  trustedIssuers: string[],
  maxAuthAge: number,
  advertiseOpTosUri: boolean,
): string {
  const issuerList = trustedIssuers.map((issuer) => `- \`${issuer}\``).join("\n");
  const tosSection = advertiseOpTosUri
    ? `\n- **Terms of Service (\`op_tos_uri\`)**: \`GET ${config.origin}${TERMS_PATH}\``
    : "";

  return `# ${config.providerName} — auth.md (v0.6.0)

This service implements **auth.md v0.6.0** agent registration, OAuth 2.0 Identity
Assertion (ID-JAG / \`oauth-id-jag+jwt\`) verification, human claim confirmation,
bearer token exchange, and Security Event Token (SET) revocation.

- **Origin / Issuer**: \`${config.origin}\`
- **Protected Resource**: \`${config.resource}\`
- **Supported Scopes**: \`${config.scopesSupported.join("`, `")}\`
- **Pre-claim Anonymous Scopes**: \`${config.preClaimScopes.join("`, `")}\`
- **Post-claim Scopes**: \`${config.postClaimScopes.join("`, `")}\`
- **ID-JAG Max Auth Age**: \`${maxAuthAge}\` seconds${tosSection}

## Discovery

- **Protected Resource Metadata (RFC 9728)**: \`GET ${config.origin}${PRM_PATH}\`
- **Authorization Server Metadata (RFC 8414 + \`agent_auth\`)**: \`GET ${config.origin}${AS_METADATA_PATH}\`
- **JWKS (ES256)**: \`GET ${config.origin}${JWKS_PATH}\`

### Trusted Identity Assertion Issuers

${issuerList}

## 1. Agent Identity Registration (\`POST ${config.origin}${IDENTITY_PATH}\`)

### Option A: \`identity_assertion\` (ID-JAG)

\`\`\`http
POST ${config.origin}${IDENTITY_PATH}
Content-Type: application/json

{
  "type": "identity_assertion",
  "assertion_type": "${ID_JAG_ASSERTION_TYPE}",
  "assertion": "<ES256 oauth-id-jag+jwt>"
}
\`\`\`

- \`200 OK\`: Returns \`registration_id\`, service-signed \`identity_assertion\`, \`assertion_expires\`, and \`scopes\`.
- \`401 Unauthorized\` with \`WWW-Authenticate: AgentAuth error="login_required", max_age="${maxAuthAge}"\`: \`auth_time\` is missing or older than \`max_age\`; re-authenticate the human and mint a fresh ID-JAG.
- \`401 Unauthorized\` with \`WWW-Authenticate: AgentAuth error="interaction_required"\`: An existing account matches \`email\` with no prior \`(iss, sub)\` delegation. Direct the human to \`claim.verification_uri\` (\`${config.origin}${CLAIM_UI_PATH}?claim_attempt_token=...\`) to enter \`claim.user_code\`, then poll \`POST ${config.origin}${TOKEN_PATH}\` using \`claim_token\`.

### Option B: \`service_auth\`

\`\`\`http
POST ${config.origin}${IDENTITY_PATH}
Content-Type: application/json

{
  "type": "service_auth",
  "login_hint": "user@example.com"
}
\`\`\`

Returns \`200 OK\` with \`status: "pending_claim"\`, \`claim_token\`, and \`claim\` (\`user_code\`, \`verification_uri\`).

### Option C: \`anonymous\`

\`\`\`http
POST ${config.origin}${IDENTITY_PATH}
Content-Type: application/json

{
  "type": "anonymous"
}
\`\`\`

Returns \`200 OK\` with \`status: "pending_claim"\`, a service-signed \`identity_assertion\` valid for \`pre_claim_scopes\` (\`${config.preClaimScopes.join(" ")}\`), and a \`claim_token\` to upgrade to \`post_claim_scopes\` after human confirmation.

## 2. Claim Confirmation

- Refresh/re-initiate claim: \`POST ${config.origin}${CLAIM_START_PATH}\` with \`{ "claim_token": "...", "email": "..." }\`
- Human browser UI: \`GET ${config.origin}${CLAIM_UI_PATH}?claim_attempt_token=...\`
- Complete claim: \`POST ${config.origin}${CLAIM_COMPLETE_PATH}\` with \`claim_attempt_token\` (or \`claim_token\`) and \`user_code\`

## 3. OAuth 2.0 Token Exchange (\`POST ${config.origin}${TOKEN_PATH}\`)

Accepts \`application/x-www-form-urlencoded\` or \`application/json\`:

1. **JWT Bearer (\`ready\` / \`claimed\` / \`anonymous\` pre-claim)**:
   - \`grant_type=${JWT_BEARER_GRANT_TYPE}\`
   - \`assertion=<service-signed oauth-id-jag+jwt>\`
2. **Claim Grant (after human confirmation)**:
   - \`grant_type=${AUTH_MD_CLAIM_GRANT_TYPE}\`
   - \`claim_token=<claim_token>\`

## 4. Protected Resource & Revocation

- Call \`GET ${config.origin}${RESOURCE_PATH}\` with \`Authorization: Bearer <access_token>\`.
- Revoke a token: \`POST ${config.origin}${REVOKE_PATH}\` with \`token=<access_token>\`.
- Push revocation via Security Event Token (\`application/secevent+jwt\`): \`POST ${config.origin}${EVENT_NOTIFY_PATH}\`.
`;
}

function mapIdJagVerificationError(error: unknown): {
  code: string;
  message: string;
} {
  if (error instanceof JwsVerificationError) {
    if (error.code === "verification_failed") {
      const cause = error.cause as
        | { code?: unknown; claim?: unknown; message?: unknown }
        | undefined;
      const joseCode = typeof cause?.code === "string" ? cause.code : "";
      const joseClaim = typeof cause?.claim === "string" ? cause.claim : "";

      if (joseCode === "ERR_JWT_EXPIRED" || /expired|"exp"/i.test(error.message)) {
        return { code: "expired", message: "The identity assertion has expired." };
      }
      if (
        (joseCode === "ERR_JWT_CLAIM_VALIDATION_FAILED" && joseClaim === "aud") ||
        /aud/i.test(error.message)
      ) {
        return {
          code: "invalid_audience",
          message: "The identity assertion audience does not match this service.",
        };
      }
      if (
        joseCode === "ERR_JWS_SIGNATURE_VERIFICATION_FAILED" ||
        /signature/i.test(error.message)
      ) {
        return {
          code: "invalid_signature",
          message: "The identity assertion signature is invalid.",
        };
      }
      return {
        code: "invalid_request",
        message: error.message,
      };
    }

    if (error.code === "unknown_kid" || error.code === "invalid_jwks") {
      return {
        code: "invalid_signature",
        message: error.message,
      };
    }

    return {
      code: "invalid_request",
      message: error.message,
    };
  }

  if (error instanceof z.ZodError) {
    return {
      code: "invalid_request",
      message: "The identity assertion claims are malformed.",
    };
  }

  if (error instanceof SafeHttpError) {
    return {
      code: "invalid_request",
      message: `Failed to fetch issuer JWKS: ${error.message}`,
    };
  }

  return {
    code: "invalid_request",
    message: "The identity assertion could not be verified.",
  };
}

function landingPage(
  config: ProviderAuthMdConfig,
  trustedIssuers: string[],
  maxAuthAge: number,
  advertiseOpTosUri: boolean,
): ReturnType<typeof jsx> {
  const network = resolveNetworkLinks(config.env);
  const children = jsx(
    "div",
    { class: "stack" },
    jsx("h1", null, config.providerName),
    jsx(
      "p",
      null,
      "Simulated relying party implementing auth.md v0.6.0, RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata (agent_auth), ES256 ID-JAG verification, human claim confirmation, and SET revocation.",
    ),
    jsx(
      "p",
      null,
      jsx(Badge, { tone: "info" }, "auth.md v0.6.0"),
      " ",
      jsx("code", null, config.resource),
    ),
    jsx(
      Card,
      { title: "Protocol endpoints" },
      jsx(EndpointList, {
        endpoints: [
          { method: "GET", path: AUTH_MD_PATH, description: "Agent auth.md v0.6.0 runbook" },
          { method: "GET", path: PRM_PATH, description: "RFC 9728 Protected Resource Metadata" },
          { method: "GET", path: AS_METADATA_PATH, description: "RFC 8414 AS Metadata with agent_auth" },
          { method: "GET", path: JWKS_PATH, description: "ES256 (P-256) public JWKS" },
          { method: "GET", path: TERMS_PATH, description: "Terms of service (with X-Terms-Sha256)" },
          { method: "POST", path: IDENTITY_PATH, description: "Register via identity_assertion, service_auth, or anonymous" },
          { method: "POST", path: CLAIM_START_PATH, description: "Initiate or refresh a claim ceremony" },
          { method: "GET", path: CLAIM_UI_PATH, description: "Human claim confirmation UI" },
          { method: "POST", path: CLAIM_COMPLETE_PATH, description: "Verify user_code and complete claim" },
          { method: "POST", path: TOKEN_PATH, description: "OAuth 2.0 token exchange (jwt-bearer / claim)" },
          { method: "POST", path: REVOKE_PATH, description: "OAuth 2.0 token revocation" },
          { method: "POST", path: EVENT_NOTIFY_PATH, description: "Security Event Token (secevent+jwt) push endpoint" },
          { method: "GET", path: RESOURCE_PATH, description: "Protected mock resource (Bearer access token)" },
        ],
      }),
    ),
    jsx(
      Card,
      { title: "Runtime configuration" },
      jsx(
        "p",
        null,
        "Trusted issuers: ",
        jsx("code", null, trustedIssuers.join(", ")),
      ),
      jsx(
        "p",
        null,
        "ID-JAG max_age: ",
        jsx("code", null, `${maxAuthAge}s`),
        " · Advertise op_tos_uri: ",
        jsx("code", null, String(advertiseOpTosUri)),
      ),
      jsx(
        "p",
        null,
        jsx("a", { href: `${config.origin}${AUTH_MD_PATH}` }, "Read /auth.md"),
        " · ",
        jsx("a", { href: `${config.origin}${PRM_PATH}` }, "PRM"),
        " · ",
        jsx("a", { href: `${config.origin}${AS_METADATA_PATH}` }, "AS Metadata"),
        " · ",
        jsx("a", { href: `${config.origin}${JWKS_PATH}` }, "JWKS"),
      ),
    ),
  );

  return jsx(
    DemoLayout,
    {
      indexable: false,
      variant: "demo",
      title: config.providerName,
      description: "auth.md v0.6.0 relying party provider for the Agent Registrar Demo Network.",
      network,
    },
    children,
  );
}

function claimFormPage(
  config: ProviderAuthMdConfig,
  options: {
    claimAttemptToken?: string;
    registration?: RegistrationRow | null;
    errorMessage?: string;
    completed?: { registrationId: string; email: string | null };
  },
): ReturnType<typeof jsx> {
  const network = resolveNetworkLinks(config.env);
  const reg = options.registration ?? null;

  let body: ReturnType<typeof jsx>;
  if (options.completed !== undefined) {
    body = jsx(
      "div",
      { class: "stack" },
      jsx("h1", null, "Claim confirmed"),
      jsx(
        Card,
        { title: "Agent delegation approved" },
        jsx(
          "p",
          null,
          jsx(Badge, { tone: "good" }, "claimed"),
          " Registration ",
          jsx("code", null, options.completed.registrationId),
          " has been confirmed.",
        ),
        options.completed.email
          ? jsx("p", null, "Bound account: ", jsx("code", null, options.completed.email))
          : null,
        jsx(
          "p",
          null,
          "Your agent can now exchange its ",
          jsx("code", null, "claim_token"),
          " at ",
          jsx("code", null, `POST ${TOKEN_PATH}`),
          ".",
        ),
      ),
    );
  } else {
    body = jsx(
      "div",
      { class: "stack" },
      jsx("h1", null, "Confirm agent claim"),
      options.errorMessage
        ? jsx(
            Card,
            { title: "Confirmation error" },
            jsx("p", null, jsx(Badge, { tone: "bad" }, "error"), " ", options.errorMessage),
          )
        : null,
      jsx(
        Card,
        { title: "Enter verification code" },
        reg
          ? jsx(
              "p",
              null,
              "Registration: ",
              jsx("code", null, reg.id),
              " (",
              jsx("code", null, reg.kind),
              ") · Status: ",
              jsx(
                Badge,
                { tone: reg.status === "claimed" ? "good" : reg.status === "pending_claim" ? "warn" : "bad" },
                reg.status,
              ),
            )
          : null,
        reg?.login_hint
          ? jsx("p", null, "Account email: ", jsx("code", null, reg.login_hint))
          : null,
        jsx(
          "form",
          { method: "post", action: CLAIM_COMPLETE_PATH, class: "stack" },
          options.claimAttemptToken
            ? jsx("input", {
                type: "hidden",
                name: "claim_attempt_token",
                value: options.claimAttemptToken,
              })
            : jsx(
                "label",
                null,
                "Claim attempt token ",
                jsx("input", {
                  type: "text",
                  name: "claim_attempt_token",
                  required: true,
                  placeholder: "am_cvt_...",
                }),
              ),
          jsx(
            "label",
            null,
            "6-digit user code ",
            jsx("input", {
              type: "text",
              name: "user_code",
              required: true,
              pattern: "[0-9]{6}",
              maxlength: 6,
              placeholder: "123456",
            }),
          ),
          jsx("button", { type: "submit" }, "Confirm claim"),
        ),
      ),
    );
  }

  return jsx(
    DemoLayout,
    {
      indexable: false,
      variant: "demo",
      title: "Claim confirmation",
      description: "Confirm an agent registration claim on Demo auth.md Provider.",
      network,
    },
    body,
  );
}

/** Creates the Hono application for `provider-authmd`. */
export function createAuthMdProviderApp(
  config: ProviderAuthMdAppConfig,
): Hono {
  const { db } = config;
  const app = new Hono();

  app.use("*", robotsMiddleware({ indexable: false }));

  app.get("/robots.txt", () => {
    const response = robotsTxtResponse({ indexable: false });
    response.headers.set("Cache-Control", "no-store");
    return response;
  });

  app.get("/health", async (c) => {
    const [trustedIssuers, advertiseOpTosUri, maxAuthAge] = await Promise.all([
      activeTrustedIssuers(db, config),
      activeAdvertiseOpTosUri(db),
      activeMaxAuthAgeSeconds(db, config),
    ]);
    return jsonNoStore(c, {
      ok: true,
      role: "provider-authmd",
      origin: config.origin,
      resource: config.resource,
      trusted_issuers: trustedIssuers,
      advertise_op_tos_uri: advertiseOpTosUri,
      id_jag_max_auth_age_seconds: maxAuthAge,
    });
  });

  app.get("/", async (c) => {
    const [trustedIssuers, advertiseOpTosUri, maxAuthAge] = await Promise.all([
      activeTrustedIssuers(db, config),
      activeAdvertiseOpTosUri(db),
      activeMaxAuthAgeSeconds(db, config),
    ]);
    const page = landingPage(
      config,
      trustedIssuers,
      maxAuthAge,
      advertiseOpTosUri,
    );
    return htmlPage(c, page.toString(), { indexable: false });
  });

  app.get(AUTH_MD_PATH, async (c) => {
    const [trustedIssuers, advertiseOpTosUri, maxAuthAge] = await Promise.all([
      activeTrustedIssuers(db, config),
      activeAdvertiseOpTosUri(db),
      activeMaxAuthAgeSeconds(db, config),
    ]);
    const markdown = buildAuthMdDocument(
      config,
      trustedIssuers,
      maxAuthAge,
      advertiseOpTosUri,
    );
    return c.body(markdown, 200, {
      "Content-Type": "text/markdown; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
  });

  const corsOptions = (c: Context) =>
    c.body(null, 204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, OPTIONS",
      "Access-Control-Allow-Headers": "accept",
      "Access-Control-Max-Age": "600",
    });

  app.options(PRM_PATH, corsOptions);
  app.get(PRM_PATH, (c) => {
    const response = jsonNoStore(c, {
      resource: config.resource,
      resource_name: config.providerName,
      authorization_servers: [config.origin],
      scopes_supported: [...config.scopesSupported],
      bearer_methods_supported: ["header"],
    });
    response.headers.set("Access-Control-Allow-Origin", "*");
    return response;
  });

  app.options(AS_METADATA_PATH, corsOptions);
  app.get(AS_METADATA_PATH, async (c) => {
    const advertiseOpTosUri = await activeAdvertiseOpTosUri(db);
    const metadata: Record<string, unknown> = {
      issuer: config.origin,
      token_endpoint: `${config.origin}${TOKEN_PATH}`,
      revocation_endpoint: `${config.origin}${REVOKE_PATH}`,
      grant_types_supported: [
        JWT_BEARER_GRANT_TYPE,
        AUTH_MD_CLAIM_GRANT_TYPE,
      ],
      scopes_supported: [...config.scopesSupported],
      ...(advertiseOpTosUri ? { op_tos_uri: `${config.origin}${TERMS_PATH}` } : {}),
      agent_auth: {
        skill: `${config.origin}${AUTH_MD_PATH}`,
        identity_endpoint: `${config.origin}${IDENTITY_PATH}`,
        claim_endpoint: `${config.origin}${CLAIM_START_PATH}`,
        events_endpoint: `${config.origin}${EVENT_NOTIFY_PATH}`,
        identity_types_supported: [
          "anonymous",
          "identity_assertion",
          "service_auth",
        ],
        identity_assertion: {
          assertion_types_supported: [ID_JAG_ASSERTION_TYPE],
        },
        events_supported: [IDENTITY_ASSERTION_REVOKED_EVENT],
      },
    };
    const response = jsonNoStore(c, metadata);
    response.headers.set("Access-Control-Allow-Origin", "*");
    return response;
  });

  app.options(JWKS_PATH, corsOptions);
  app.get(JWKS_PATH, async (c) => {
    const publicJwk = await publicSigningJwk(config);
    const response = jsonNoStore(c, { keys: [publicJwk] });
    response.headers.set("Access-Control-Allow-Origin", "*");
    return response;
  });

  app.get(TERMS_PATH, async (c) => {
    const termsText = buildTermsText(config);
    return c.body(termsText, 200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Terms-Sha256": await sha256Prefixed(termsText),
    });
  });

  app.get(RESOURCE_PATH, async (c) => {
    const wwwAuthenticate = `Bearer resource_metadata="${config.origin}${PRM_PATH}"`;
    const bearer = readBearer(c.req.header("authorization"));
    if (bearer === null) {
      const response = jsonNoStore(
        c,
        {
          error: "unauthorized",
          error_description: "A valid bearer access token is required.",
        },
        401,
      );
      response.headers.set("WWW-Authenticate", wwwAuthenticate);
      return response;
    }

    const now = nowEpochSeconds();
    const tokenHash = await sha256Hex(bearer);
    const tokenRow = await accessTokenByHash(db, tokenHash);
    if (
      tokenRow === null ||
      tokenRow.revoked !== 0 ||
      tokenRow.expires_at <= now
    ) {
      const response = jsonNoStore(
        c,
        {
          error: "invalid_token",
          error_description: "The bearer token is missing, expired, or revoked.",
        },
        401,
      );
      response.headers.set("WWW-Authenticate", wwwAuthenticate);
      return response;
    }

    const reg = await registrationById(db, tokenRow.registration_id);
    if (reg === null || reg.status === "revoked" || reg.status === "expired") {
      const response = jsonNoStore(
        c,
        {
          error: "invalid_token",
          error_description: "The associated registration is no longer active.",
        },
        401,
      );
      response.headers.set("WWW-Authenticate", wwwAuthenticate);
      return response;
    }

    const user =
      tokenRow.user_id !== null ? await userById(db, tokenRow.user_id) : null;
    let scopes: string[] = [];
    try {
      const parsed = JSON.parse(tokenRow.scopes_json) as unknown;
      if (Array.isArray(parsed)) {
        scopes = parsed.filter((s): s is string => typeof s === "string");
      }
    } catch {
      scopes = [];
    }

    return jsonNoStore(c, {
      message: "Success — credential accepted.",
      user:
        user === null
          ? null
          : {
              id: user.id,
              email: user.email,
              email_verified: user.email_verified === 1,
              name: user.name,
            },
      credential: {
        registration_id: tokenRow.registration_id,
        scopes,
        source: tokenRow.source,
        iss: tokenRow.iss,
        sub: tokenRow.sub,
        aud: tokenRow.aud,
        expires_at: tokenRow.expires_at,
      },
    });
  });

  app.post(IDENTITY_PATH, async (c) => {
    const body = await readJsonObject(c);
    const now = nowEpochSeconds();
    const identityType = body.type;

    if (identityType === "identity_assertion") {
      if (body.assertion_type !== ID_JAG_ASSERTION_TYPE) {
        return jsonNoStore(
          c,
          {
            error: "invalid_request",
            message: `assertion_type must be "${ID_JAG_ASSERTION_TYPE}".`,
          },
          400,
        );
      }
      if (typeof body.assertion !== "string" || body.assertion.trim() === "") {
        return jsonNoStore(
          c,
          {
            error: "invalid_request",
            message: "assertion must be a non-empty JWT string.",
          },
          400,
        );
      }
      const assertion = body.assertion.trim();

      // 1. Peek `iss` and verify it is in active trusted issuers.
      let unverifiedIss: string;
      try {
        const decoded = decodeJwtUnverified(assertion);
        if (
          typeof decoded.payload.iss !== "string" ||
          decoded.payload.iss.trim() === ""
        ) {
          return jsonNoStore(
            c,
            {
              error: "invalid_request",
              message: "Identity assertion is missing an iss claim.",
            },
            400,
          );
        }
        unverifiedIss = decoded.payload.iss.trim();
      } catch {
        return jsonNoStore(
          c,
          {
            error: "invalid_request",
            message: "Malformed identity assertion JWT.",
          },
          400,
        );
      }

      const trustedIssuers = await activeTrustedIssuers(db, config);
      if (!trustedIssuers.includes(unverifiedIss)) {
        return jsonNoStore(
          c,
          {
            error: "issuer_not_enabled",
            message: `Issuer "${unverifiedIss}" is not enabled in trusted_issuers.`,
          },
          400,
        );
      }

      // 2. Verify ES256 signature via `${iss}/.well-known/jwks.json`.
      let claims: IdJagClaims;
      try {
        const verified = await verifyIdJagWithJwks(
          assertion,
          `${unverifiedIss}${JWKS_PATH}`,
          {
            issuer: unverifiedIss,
            audience: config.origin,
            allowLoopback: config.allowLoopback,
          },
        );
        claims = verified.claims;
      } catch (error) {
        const mapped = mapIdJagVerificationError(error);
        return jsonNoStore(
          c,
          {
            error: mapped.code,
            message: mapped.message,
          },
          400,
        );
      }

      // 3. Check jti replay via used_jtis.
      const jtiExpiresAt = Math.max(claims.exp, now + 3_600);
      const reserved = await reserveUsedJti(db, claims.jti, jtiExpiresAt);
      if (!reserved) {
        return jsonNoStore(
          c,
          {
            error: "replay_detected",
            message: "This identity assertion jti has already been used.",
          },
          400,
        );
      }

      // 4. Check verified email.
      if (
        claims.email_verified !== true ||
        typeof claims.email !== "string" ||
        claims.email.trim() === ""
      ) {
        return jsonNoStore(
          c,
          {
            error: "missing_verified_email",
            message:
              "Identity assertion must include email_verified: true and a valid email.",
          },
          400,
        );
      }

      // 5. Check auth_time freshness against activeMaxAuthAgeSeconds.
      const maxAge = await activeMaxAuthAgeSeconds(db, config);
      if (
        typeof claims.auth_time !== "number" ||
        now - claims.auth_time > maxAge + CLOCK_SKEW_TOLERANCE_SECONDS ||
        now - claims.auth_time < -CLOCK_SKEW_TOLERANCE_SECONDS
      ) {
        const description =
          "Human authentication is older than max_age; re-authentication is required.";
        const response = jsonNoStore(
          c,
          {
            error: "login_required",
            error_description: description,
            max_age: maxAge,
          },
          401,
        );
        response.headers.set(
          "WWW-Authenticate",
          `AgentAuth error="login_required", max_age="${maxAge}", error_description="${description}"`,
        );
        return response;
      }

      const email = normalizeEmail(claims.email);
      const delegation = await delegationByIssSub(db, claims.iss, claims.sub);

      if (delegation !== null) {
        const user = await userById(db, delegation.user_id);
        let registration = await activeReadyRegistrationForDelegation(
          db,
          claims.iss,
          claims.sub,
          config.origin,
          now,
        );
        if (registration === null) {
          registration = {
            id: `reg_${newUlid()}`,
            kind: "id_jag",
            status: "ready",
            user_id: delegation.user_id,
            iss: claims.iss,
            sub: claims.sub,
            aud: config.origin,
            login_hint: user?.email ?? email,
            claim_token_hash: null,
            claim_view_token_hash: null,
            user_code: null,
            claim_expires_at: null,
            created_at: now,
            expires_at: now + REGISTRATION_TTL_SECONDS,
          };
          await insertRegistration(db, registration);
        }

        const signed = await signServiceIdJag(config, {
          sub: registration.id,
          iat: now,
          email: user?.email ?? email,
          email_verified: true,
        });

        return jsonNoStore(c, {
          registration_id: registration.id,
          registration_type: "identity_assertion",
          identity_assertion: signed.token,
          assertion_expires: signed.exp,
          scopes: [...config.postClaimScopes],
        });
      }

      // Check for an existing user with the same email (no delegation yet -> interaction_required).
      const existingUser = await userByEmail(db, email);
      if (existingUser !== null) {
        const regId = `reg_${newUlid()}`;
        const userCode = generateSixDigitCode();
        const claimToken = `${CLAIM_TOKEN_PREFIX}${randomHex(24)}`;
        const claimViewToken = `${CLAIM_VIEW_TOKEN_PREFIX}${randomHex(24)}`;
        const claimExpiresAt = now + CLAIM_TTL_SECONDS;
        const claimUrl = `${config.origin}${CLAIM_UI_PATH}?claim_attempt_token=${encodeURIComponent(claimViewToken)}`;

        await insertRegistration(db, {
          id: regId,
          kind: "id_jag",
          status: "pending_claim",
          user_id: existingUser.id,
          iss: claims.iss,
          sub: claims.sub,
          aud: config.origin,
          login_hint: existingUser.email,
          claim_token_hash: await sha256Hex(claimToken),
          claim_view_token_hash: await sha256Hex(claimViewToken),
          user_code: userCode,
          claim_expires_at: claimExpiresAt,
          created_at: now,
          expires_at: now + REGISTRATION_TTL_SECONDS,
        });

        const description =
          "An account already exists for this email; human claim confirmation is required.";
        const response = jsonNoStore(
          c,
          {
            error: "interaction_required",
            error_description: description,
            registration_id: regId,
            registration_type: "identity_assertion",
            claim_url: claimUrl,
            claim_token: claimToken,
            claim_token_expires: claimExpiresAt,
            post_claim_scopes: [...config.postClaimScopes],
            claim: {
              user_code: userCode,
              expires_in: CLAIM_TTL_SECONDS,
              verification_uri: claimUrl,
              interval: 5,
            },
          },
          401,
        );
        response.headers.set(
          "WWW-Authenticate",
          `AgentAuth error="interaction_required", error_description="${description}"`,
        );
        return response;
      }

      // JIT-create user + delegation + ready registration.
      const user: UserRow = await upsertUserByEmail(db, {
        id: `usr_${newUlid()}`,
        email,
        email_verified: 1,
        name: typeof claims.name === "string" ? claims.name : null,
        created_at: now,
      });
      await upsertDelegation(db, claims.iss, claims.sub, user.id, now);

      const regId = `reg_${newUlid()}`;
      await insertRegistration(db, {
        id: regId,
        kind: "id_jag",
        status: "ready",
        user_id: user.id,
        iss: claims.iss,
        sub: claims.sub,
        aud: config.origin,
        login_hint: user.email,
        claim_token_hash: null,
        claim_view_token_hash: null,
        user_code: null,
        claim_expires_at: null,
        created_at: now,
        expires_at: now + REGISTRATION_TTL_SECONDS,
      });

      const signed = await signServiceIdJag(config, {
        sub: regId,
        iat: now,
        email: user.email,
        email_verified: true,
      });

      return jsonNoStore(c, {
        registration_id: regId,
        registration_type: "identity_assertion",
        identity_assertion: signed.token,
        assertion_expires: signed.exp,
        scopes: [...config.postClaimScopes],
      });
    }

    if (identityType === "service_auth") {
      if (typeof body.login_hint !== "string" || body.login_hint.trim() === "") {
        return jsonNoStore(
          c,
          {
            error: "invalid_request",
            message: "login_hint is required for service_auth registration.",
          },
          400,
        );
      }
      const loginHint = normalizeEmail(body.login_hint);
      const regId = `reg_${newUlid()}`;
      const userCode = generateSixDigitCode();
      const claimToken = `${CLAIM_TOKEN_PREFIX}${randomHex(24)}`;
      const claimViewToken = `${CLAIM_VIEW_TOKEN_PREFIX}${randomHex(24)}`;
      const claimExpiresAt = now + CLAIM_TTL_SECONDS;
      const claimUrl = `${config.origin}${CLAIM_UI_PATH}?claim_attempt_token=${encodeURIComponent(claimViewToken)}`;

      await insertRegistration(db, {
        id: regId,
        kind: "service_auth",
        status: "pending_claim",
        user_id: null,
        iss: null,
        sub: null,
        aud: config.origin,
        login_hint: loginHint,
        claim_token_hash: await sha256Hex(claimToken),
        claim_view_token_hash: await sha256Hex(claimViewToken),
        user_code: userCode,
        claim_expires_at: claimExpiresAt,
        created_at: now,
        expires_at: now + REGISTRATION_TTL_SECONDS,
      });

      return jsonNoStore(c, {
        registration_id: regId,
        registration_type: "service_auth",
        status: "pending_claim",
        claim_url: claimUrl,
        claim_token: claimToken,
        claim_token_expires: claimExpiresAt,
        post_claim_scopes: [...config.postClaimScopes],
        claim: {
          user_code: userCode,
          expires_in: CLAIM_TTL_SECONDS,
          verification_uri: claimUrl,
          interval: 5,
        },
      });
    }

    if (identityType === "anonymous") {
      const regId = `reg_${newUlid()}`;
      const userCode = generateSixDigitCode();
      const claimToken = `${CLAIM_TOKEN_PREFIX}${randomHex(24)}`;
      const claimViewToken = `${CLAIM_VIEW_TOKEN_PREFIX}${randomHex(24)}`;
      const claimExpiresAt = now + CLAIM_TTL_SECONDS;
      const claimUrl = `${config.origin}${CLAIM_UI_PATH}?claim_attempt_token=${encodeURIComponent(claimViewToken)}`;

      await insertRegistration(db, {
        id: regId,
        kind: "anonymous",
        status: "pending_claim",
        user_id: null,
        iss: null,
        sub: null,
        aud: config.origin,
        login_hint: null,
        claim_token_hash: await sha256Hex(claimToken),
        claim_view_token_hash: await sha256Hex(claimViewToken),
        user_code: userCode,
        claim_expires_at: claimExpiresAt,
        created_at: now,
        expires_at: now + REGISTRATION_TTL_SECONDS,
      });

      const signed = await signServiceIdJag(config, {
        sub: regId,
        iat: now,
      });

      return jsonNoStore(c, {
        registration_id: regId,
        registration_type: "anonymous",
        status: "pending_claim",
        identity_assertion: signed.token,
        assertion_expires: signed.exp,
        scopes: [...config.preClaimScopes],
        pre_claim_scopes: [...config.preClaimScopes],
        post_claim_scopes: [...config.postClaimScopes],
        claim_url: claimUrl,
        claim_token: claimToken,
        claim_token_expires: claimExpiresAt,
        claim: {
          user_code: userCode,
          expires_in: CLAIM_TTL_SECONDS,
          verification_uri: claimUrl,
          interval: 5,
        },
      });
    }

    return jsonNoStore(
      c,
      {
        error: "unsupported_identity_type",
        message:
          'type must be one of "identity_assertion", "service_auth", or "anonymous".',
      },
      400,
    );
  });

  app.post(CLAIM_START_PATH, async (c) => {
    const { params } = await readFormOrJsonParams(c);
    const claimToken = params.claim_token?.trim();
    if (claimToken === undefined || claimToken === "") {
      return jsonNoStore(
        c,
        {
          error: "invalid_request",
          message: "claim_token is required.",
        },
        400,
      );
    }

    const now = nowEpochSeconds();
    const reg = await registrationByClaimTokenHash(
      db,
      await sha256Hex(claimToken),
    );
    if (reg === null) {
      return jsonNoStore(
        c,
        { error: "invalid_token", message: "Unknown claim_token." },
        400,
      );
    }
    if (
      reg.status === "revoked" ||
      reg.status === "expired" ||
      reg.expires_at <= now
    ) {
      return jsonNoStore(
        c,
        {
          error: "expired_token",
          message: "This registration has expired or been revoked.",
        },
        400,
      );
    }
    if (reg.status === "claimed" || reg.status === "ready") {
      return jsonNoStore(
        c,
        {
          error: "already_claimed",
          message: "This registration has already been claimed.",
        },
        400,
      );
    }

    const nextEmail =
      params.email !== undefined && params.email.trim() !== ""
        ? normalizeEmail(params.email)
        : reg.login_hint;
    const userCode = generateSixDigitCode();
    const claimViewToken = `${CLAIM_VIEW_TOKEN_PREFIX}${randomHex(24)}`;
    const claimExpiresAt = now + CLAIM_TTL_SECONDS;
    const claimUrl = `${config.origin}${CLAIM_UI_PATH}?claim_attempt_token=${encodeURIComponent(claimViewToken)}`;

    await refreshRegistrationClaim(db, reg.id, {
      login_hint: nextEmail,
      claim_view_token_hash: await sha256Hex(claimViewToken),
      user_code: userCode,
      claim_expires_at: claimExpiresAt,
    });

    return jsonNoStore(c, {
      registration_id: reg.id,
      status: "pending_claim",
      claim_url: claimUrl,
      claim_token: claimToken,
      claim_token_expires: claimExpiresAt,
      claim: {
        user_code: userCode,
        expires_in: CLAIM_TTL_SECONDS,
        verification_uri: claimUrl,
        interval: 5,
      },
    });
  });

  app.get(CLAIM_UI_PATH, async (c) => {
    const attemptToken =
      c.req.query("claim_attempt_token")?.trim() ??
      c.req.query("token")?.trim();
    const registration =
      attemptToken !== undefined && attemptToken !== ""
        ? await registrationByClaimViewTokenHash(
            db,
            await sha256Hex(attemptToken),
          )
        : null;

    const page = claimFormPage(config, {
      claimAttemptToken: attemptToken,
      registration,
    });
    return htmlPage(c, page.toString(), { indexable: false });
  });

  app.post(CLAIM_COMPLETE_PATH, async (c) => {
    const { params, isJson } = await readFormOrJsonParams(c);
    const preferJson = wantsJsonResponse(c, isJson);
    const attemptToken = params.claim_attempt_token?.trim();
    const claimToken = params.claim_token?.trim();
    const userCode = params.user_code?.trim();
    const now = nowEpochSeconds();

    const fail = (
      status: ContentfulStatusCode,
      code: string,
      message: string,
    ): Response => {
      if (preferJson) {
        return jsonNoStore(c, { error: code, message }, status);
      }
      const page = claimFormPage(config, {
        claimAttemptToken: attemptToken,
        errorMessage: message,
      });
      return c.body(`<!DOCTYPE html>${page.toString()}`, status, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      });
    };

    if (
      (attemptToken === undefined || attemptToken === "") &&
      (claimToken === undefined || claimToken === "")
    ) {
      return fail(
        400,
        "invalid_request",
        "claim_attempt_token or claim_token is required.",
      );
    }
    if (userCode === undefined || userCode === "") {
      return fail(400, "invalid_request", "user_code is required.");
    }

    const reg =
      attemptToken !== undefined && attemptToken !== ""
        ? await registrationByClaimViewTokenHash(
            db,
            await sha256Hex(attemptToken),
          )
        : await registrationByClaimTokenHash(
            db,
            await sha256Hex(claimToken ?? ""),
          );

    if (reg === null) {
      return fail(400, "invalid_token", "Claim registration was not found.");
    }
    if (
      reg.status === "revoked" ||
      reg.status === "expired" ||
      reg.expires_at <= now ||
      (reg.claim_expires_at !== null && reg.claim_expires_at <= now)
    ) {
      return fail(
        400,
        "expired_token",
        "This claim attempt has expired or been revoked.",
      );
    }
    if (reg.status !== "pending_claim") {
      return fail(
        400,
        "already_claimed",
        "This registration is no longer pending claim.",
      );
    }
    if (reg.user_code === null || !constantTimeEqual(userCode, reg.user_code)) {
      return fail(400, "invalid_code", "The user_code does not match.");
    }

    let user: UserRow | null =
      reg.user_id !== null ? await userById(db, reg.user_id) : null;
    if (user === null) {
      const email =
        reg.login_hint !== null && reg.login_hint !== ""
          ? reg.login_hint
          : `anon-${reg.id}@demo.invalid`;
      user = await upsertUserByEmail(db, {
        id: `usr_${newUlid()}`,
        email,
        email_verified: 1,
        name: null,
        created_at: now,
      });
    }

    if (reg.kind === "id_jag" && reg.iss !== null && reg.sub !== null) {
      await upsertDelegation(db, reg.iss, reg.sub, user.id, now);
    }

    await markRegistrationClaimed(db, reg.id, user.id);

    if (preferJson) {
      return jsonNoStore(c, {
        ok: true,
        registration_id: reg.id,
        status: "claimed",
      });
    }

    const page = claimFormPage(config, {
      completed: { registrationId: reg.id, email: user.email },
    });
    return htmlPage(c, page.toString(), { indexable: false });
  });

  app.post(TOKEN_PATH, async (c) => {
    const { params } = await readFormOrJsonParams(c);
    const grantType = params.grant_type?.trim();
    const now = nowEpochSeconds();

    if (grantType === JWT_BEARER_GRANT_TYPE) {
      const assertion = params.assertion?.trim();
      if (assertion === undefined || assertion === "") {
        return oauthJson(
          c,
          {
            error: "invalid_request",
            error_description: "assertion is required for jwt-bearer grant.",
          },
          400,
        );
      }

      let verified;
      try {
        verified = await verifyServiceIdJag(config, assertion);
      } catch (error) {
        const message =
          error instanceof ProviderAuthMdError
            ? error.message
            : "The assertion is invalid.";
        return oauthJson(
          c,
          { error: "invalid_grant", error_description: message },
          400,
        );
      }

      const reg = await registrationById(db, verified.sub);
      if (
        reg === null ||
        reg.status === "revoked" ||
        reg.status === "expired" ||
        reg.expires_at <= now
      ) {
        return oauthJson(
          c,
          {
            error: "invalid_grant",
            error_description: "Registration is missing, revoked, or expired.",
          },
          400,
        );
      }
      if (reg.kind !== "anonymous" && reg.status === "pending_claim") {
        return oauthJson(
          c,
          {
            error: "invalid_grant",
            error_description: "Registration claim is still pending.",
          },
          400,
        );
      }

      const scopes =
        reg.kind === "anonymous" && reg.status === "pending_claim"
          ? [...config.preClaimScopes]
          : [...config.postClaimScopes];

      const accessToken = `${ACCESS_TOKEN_PREFIX}${randomHex(16)}`;
      await insertAccessToken(db, {
        token_hash: await sha256Hex(accessToken),
        registration_id: reg.id,
        user_id: reg.user_id,
        scopes_json: JSON.stringify(scopes),
        source: "jwt_bearer",
        iss: reg.iss,
        sub: reg.sub,
        aud: reg.aud,
        revoked: 0,
        created_at: now,
        expires_at: now + ACCESS_TOKEN_TTL_SECONDS,
      });

      return oauthJson(c, {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        scope: scopes.join(" "),
      });
    }

    if (grantType === AUTH_MD_CLAIM_GRANT_TYPE) {
      const claimToken = params.claim_token?.trim();
      if (claimToken === undefined || claimToken === "") {
        return oauthJson(
          c,
          {
            error: "invalid_request",
            error_description: "claim_token is required for claim grant.",
          },
          400,
        );
      }

      const reg = await registrationByClaimTokenHash(
        db,
        await sha256Hex(claimToken),
      );
      if (reg === null) {
        return oauthJson(
          c,
          {
            error: "invalid_grant",
            error_description: "Unknown claim_token.",
          },
          400,
        );
      }
      if (
        reg.status === "revoked" ||
        reg.status === "expired" ||
        reg.expires_at <= now ||
        (reg.status === "pending_claim" &&
          reg.claim_expires_at !== null &&
          reg.claim_expires_at <= now)
      ) {
        return oauthJson(
          c,
          {
            error: "expired_token",
            error_description: "The claim token has expired or been revoked.",
          },
          400,
        );
      }
      if (reg.status === "pending_claim") {
        return oauthJson(
          c,
          {
            error: "authorization_pending",
            error_description: "Human claim confirmation is still pending.",
          },
          400,
        );
      }

      const scopes = [...config.postClaimScopes];
      const user =
        reg.user_id !== null ? await userById(db, reg.user_id) : null;
      const accessToken = `${ACCESS_TOKEN_PREFIX}${randomHex(16)}`;
      await insertAccessToken(db, {
        token_hash: await sha256Hex(accessToken),
        registration_id: reg.id,
        user_id: reg.user_id,
        scopes_json: JSON.stringify(scopes),
        source: "claim",
        iss: reg.iss,
        sub: reg.sub,
        aud: reg.aud,
        revoked: 0,
        created_at: now,
        expires_at: now + ACCESS_TOKEN_TTL_SECONDS,
      });

      const signed = await signServiceIdJag(config, {
        sub: reg.id,
        iat: now,
        email: user?.email ?? reg.login_hint ?? undefined,
        email_verified: user !== null ? user.email_verified === 1 : undefined,
      });

      return oauthJson(c, {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        scope: scopes.join(" "),
        identity_assertion: signed.token,
        assertion_expires: signed.exp,
      });
    }

    return oauthJson(
      c,
      {
        error: "unsupported_grant_type",
        error_description: `Unsupported grant_type: ${grantType ?? "(missing)"}.`,
      },
      400,
    );
  });

  app.post(REVOKE_PATH, async (c) => {
    const { params } = await readFormOrJsonParams(c);
    const token = params.token?.trim();
    if (token !== undefined && token !== "") {
      await revokeAccessTokenByHash(db, await sha256Hex(token));
    }
    return oauthJson(c, { ok: true }, 200);
  });

  app.post(EVENT_NOTIFY_PATH, async (c) => {
    const rawToken = (await c.req.text()).trim();
    if (rawToken === "") {
      return jsonNoStore(
        c,
        { err: "invalid_request", description: "Request body must contain a SET JWT." },
        400,
      );
    }

    let unverifiedIss: string;
    try {
      const decoded = decodeJwtUnverified(rawToken);
      if (
        typeof decoded.payload.iss !== "string" ||
        decoded.payload.iss.trim() === ""
      ) {
        return jsonNoStore(
          c,
          { err: "invalid_issuer", description: "SET payload is missing iss." },
          400,
        );
      }
      unverifiedIss = decoded.payload.iss.trim();
    } catch {
      return jsonNoStore(
        c,
        { err: "invalid_request", description: "Malformed SET compact JWS." },
        400,
      );
    }

    const trustedIssuers = await activeTrustedIssuers(db, config);
    if (!trustedIssuers.includes(unverifiedIss)) {
      return jsonNoStore(
        c,
        {
          err: "invalid_issuer",
          description: `Issuer "${unverifiedIss}" is not in trusted_issuers.`,
        },
        400,
      );
    }

    let claims;
    try {
      const verified = await verifySecEventJwtWithJwks(
        rawToken,
        `${unverifiedIss}${JWKS_PATH}`,
        {
          issuer: unverifiedIss,
          audience: config.origin,
          allowLoopback: config.allowLoopback,
        },
      );
      claims = verified.claims;
    } catch (error) {
      return jsonNoStore(
        c,
        {
          err: "authentication_failed",
          description:
            error instanceof Error ? error.message : "SET verification failed.",
        },
        400,
      );
    }

    const now = nowEpochSeconds();
    const jtiExpiresAt = Math.max(claims.exp ?? now + 86_400, now + 86_400);
    const reserved = await reserveUsedJti(db, claims.jti, jtiExpiresAt);
    if (!reserved) {
      return jsonNoStore(
        c,
        { err: "invalid_request", description: "Duplicate SET jti." },
        400,
      );
    }

    if (
      Object.prototype.hasOwnProperty.call(
        claims.events,
        IDENTITY_ASSERTION_REVOKED_EVENT,
      )
    ) {
      await revokeForDelegation(db, claims.iss, claims.sub, claims.aud);
    }

    return c.body(null, 202);
  });

  app.post(ADMIN_CONFIG_PATH, async (c) => {
    if (!isAdminAuthorized(c, config)) {
      return jsonNoStore(
        c,
        {
          error: "unauthorized",
          message: "A demo admin bearer token or loopback request is required.",
        },
        401,
      );
    }

    const parsed = AdminConfigSchema.safeParse(await readJsonObject(c));
    if (!parsed.success) {
      return jsonNoStore(
        c,
        { error: "invalid_request", message: "The admin config body is invalid." },
        400,
      );
    }
    const input = parsed.data;
    const now = nowEpochSeconds();

    if (input.reset === true) {
      await deleteConfigValue(db, CONFIG_KEY_TRUSTED_ISSUERS);
      await deleteConfigValue(db, CONFIG_KEY_MAX_AUTH_AGE);
      await deleteConfigValue(db, CONFIG_KEY_ADVERTISE_OP_TOS_URI);
    }

    if (input.trusted_issuers !== undefined) {
      const normalizedIssuers: string[] = [];
      for (const rawIssuer of input.trusted_issuers) {
        try {
          const { origin } = resolveOrigin(
            rawIssuer.trim(),
            "trusted_issuers",
            config.allowLoopback,
          );
          if (!normalizedIssuers.includes(origin)) {
            normalizedIssuers.push(origin);
          }
        } catch (error) {
          return jsonNoStore(
            c,
            {
              error: "invalid_request",
              message:
                error instanceof Error
                  ? error.message
                  : "Invalid issuer origin in trusted_issuers.",
            },
            400,
          );
        }
      }
      await setConfigValue(
        db,
        CONFIG_KEY_TRUSTED_ISSUERS,
        JSON.stringify(normalizedIssuers),
        now,
      );
    }

    if (input.id_jag_max_auth_age_seconds !== undefined) {
      await setConfigValue(
        db,
        CONFIG_KEY_MAX_AUTH_AGE,
        String(input.id_jag_max_auth_age_seconds),
        now,
      );
    }

    if (input.advertise_op_tos_uri !== undefined) {
      await setConfigValue(
        db,
        CONFIG_KEY_ADVERTISE_OP_TOS_URI,
        input.advertise_op_tos_uri ? "true" : "false",
        now,
      );
    }

    let seededUserId: string | undefined;
    if (input.seed_existing_user !== undefined) {
      const user = await upsertUserByEmail(db, {
        id: `usr_${newUlid()}`,
        email: input.seed_existing_user.email,
        email_verified: 1,
        name: input.seed_existing_user.name ?? null,
        created_at: now,
      });
      await deleteDelegationsByUserId(db, user.id);
      seededUserId = user.id;
    }

    const [trustedIssuers, maxAuthAge, advertiseOpTosUri] = await Promise.all([
      activeTrustedIssuers(db, config),
      activeMaxAuthAgeSeconds(db, config),
      activeAdvertiseOpTosUri(db),
    ]);

    return jsonNoStore(c, {
      ok: true,
      trusted_issuers: trustedIssuers,
      id_jag_max_auth_age_seconds: maxAuthAge,
      advertise_op_tos_uri: advertiseOpTosUri,
      ...(seededUserId !== undefined ? { seeded_user_id: seededUserId } : {}),
    });
  });

  app.notFound((c) => {
    return jsonNoStore(
      c,
      { error: "not_found", message: "No route matches this request." },
      404,
    );
  });

  app.onError((error, c) => {
    if (error instanceof ProviderAuthMdError) {
      const response = c.body(
        JSON.stringify({
          error: error.code,
          message: error.message,
          ...error.extra,
        }),
        error.status,
        {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          ...error.headers,
        },
      );
      if (error.cors) response.headers.set("Access-Control-Allow-Origin", "*");
      return response;
    }
    console.error(
      "[provider-authmd] unhandled_error",
      error instanceof Error ? error.message : String(error),
    );
    return jsonNoStore(
      c,
      { error: "internal_error", message: "An unexpected error occurred." },
      500,
    );
  });

  return app;
}

/** Convenience loader used by entrypoints. */
export function createAuthMdProviderAppFromEnv(
  env: ProviderAuthMdEnv,
  db: SqliteDb,
): Hono {
  return createAuthMdProviderApp({ ...loadAuthMdProviderConfig(env), db });
}
