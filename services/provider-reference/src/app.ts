/**
 * Reusable Reference Provider Hono application (Agent Identity Protocol
 * v2.3.0). The same app powers the demo network and the production first-signup
 * playground; `worker.ts` binds it to D1 and `node.ts` to Node 22 SQLite.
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
  ValidatorSnippet,
  apiError,
  htmlPage,
  jsonNoStore,
  resolveNetworkLinks,
  robotsMiddleware,
  robotsTxtResponse,
} from "@demo-network/demo-ui";
import type { SqliteDb } from "@demo-network/sqlite";

import { handleAbuseReport } from "./abuse.ts";
import {
  APPROVE_PATH,
  DEMO_ABUSE_PATH,
  DEMO_CONFIG_PATH,
  DEMO_OUTBOX_PATH,
  DISCOVERY_PATH,
  LOGIN_PATH,
  ORIGIN_VERIFY_PATH,
  SIGNUP_PATH,
  SKILL_PATH,
  TERMS_PATH,
  WIDGETS_PATH,
  ProviderApiError,
  constantTimeEqual,
  isRecord,
  loadProviderConfig,
  nowEpochSeconds,
  type ProviderConfig,
  type ProviderEnv,
} from "./config.ts";
import { buildDiscoveryDocument } from "./discovery.ts";
import {
  STEP_UP_CONFIG_KEY,
  handleApprovalDecision,
  handleLogin,
  readApprovalBody,
} from "./login.ts";
import {
  deliverOutboxById,
  outboxPublicView,
} from "./receipt-outbox.ts";
import { handleSignup } from "./signup.ts";
import { SKILL_MARKDOWN, skillContentHash } from "./skill.ts";
import {
  approvalById,
  configValue,
  configValues,
  deleteConfigLike,
  deleteConfigValue,
  outboxCounts,
  recentOutbox,
  setConfigValue,
  type PendingApprovalRow,
} from "./store.ts";
import {
  DEFAULT_TERMS_SHA256,
  activeTermsVersion,
  normalizeDemoSession,
  setTermsVersion,
  termsDocument,
  termsRuntimeState,
} from "./terms.ts";
import { registerWidgetRoutes } from "./widgets.ts";

/** Runtime configuration for one provider instance. */
export interface ProviderAppConfig extends ProviderConfig {
  db: SqliteDb;
  /**
   * Runs a best-effort task after the response (Worker `waitUntil`). When
   * absent, Node keeps the promise alive and catches failures.
   */
  background?: (promise: Promise<unknown>) => void;
}

/** `runtime_config` key for the origin-verification challenge token. */
const ORIGIN_VERIFY_CONFIG_KEY = "origin_verify_token";
const DEMO_OUTBOX_LIMIT = 25;
const TERMS_VERSION_MAX_LENGTH = 64;

const DemoConfigSchema = z
  .object({
    reset: z.boolean().optional(),
    session: z.string().trim().min(1).max(128).optional(),
    terms_version: z
      .union([z.string().trim().min(1).max(TERMS_VERSION_MAX_LENGTH), z.null()])
      .optional(),
    step_up_required: z
      .union([z.boolean(), z.enum(["true", "false", "1", "0"]), z.null()])
      .optional(),
  })
  .strict();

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
    throw new ProviderApiError(
      400,
      "invalid_request",
      "The request body must be JSON.",
    );
  }
  if (!isRecord(value)) {
    throw new ProviderApiError(
      400,
      "invalid_request",
      "The request body must be a JSON object.",
    );
  }
  return value;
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
function isAdminAuthorized(c: Context, config: ProviderConfig): boolean {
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

function requireAdmin(c: Context, config: ProviderConfig): Response | null {
  if (isAdminAuthorized(c, config)) return null;
  return apiError(
    c,
    "unauthorized",
    "A demo admin bearer token or loopback request is required.",
    401,
  );
}

function scheduleDelivery(
  config: ProviderAppConfig,
  id: string,
): void {
  const task = deliverOutboxById(config.db, config, id)
    .then((outcome) => {
      if (outcome === "retry") {
        console.log(JSON.stringify({ event: "provider.outbox.retry", id }));
      }
    })
    .catch((error: unknown) => {
      console.error(
        "[provider] outbox immediate delivery failed",
        error instanceof Error ? error.message : String(error),
      );
    });
  if (config.background !== undefined) {
    config.background(task);
  }
}

function landingPage(
  config: ProviderConfig,
  terms: { version: string; sha256: string; url: string },
): ReturnType<typeof jsx> {
  const network = resolveNetworkLinks(config.env);
  const playground = config.variant === "playground";
  const children = jsx(
    "div",
    { class: "stack" },
    jsx(
      "h1",
      null,
      playground ? "First-Signup Playground Provider" : config.providerName,
    ),
    jsx(
      "p",
      null,
      playground
        ? "The official Agent Registrar first-signup playground. It is a simulated relying party for Agent Identity Protocol v2.3.0; all accounts, agents, widgets, and email addresses are disposable test data."
        : "A complete Agent Identity Protocol v2.3.0 relying party for the demo network. It verifies Contract A assertions, enforces terms hashes, signs Contract E receipts, and serves a mock widget API after signup. No real accounts or email are involved.",
    ),
    jsx(
      "p",
      null,
      jsx(Badge, { tone: "info" }, "Broker-managed attestation"),
      " ",
      jsx("code", null, config.brokerIssuer),
    ),
    jsx(
      Card,
      { title: "Protocol surface" },
      jsx(EndpointList, {
        endpoints: [
          {
            method: "GET",
            path: DISCOVERY_PATH,
            description: "Contract D.1 discovery (no-store, CORS *)",
          },
          {
            method: "GET",
            path: TERMS_PATH,
            description: "Exact plain-text terms; `?session=` selects an override",
          },
          {
            method: "GET",
            path: SKILL_PATH,
            description: "Hash-pinned agent API guide",
          },
          {
            method: "GET",
            path: ORIGIN_VERIFY_PATH,
            description: "Origin verification challenge (when configured)",
          },
          {
            method: "POST",
            path: SIGNUP_PATH,
            description: "Contract A signup -> Contract E receipt + session",
          },
          {
            method: "POST",
            path: LOGIN_PATH,
            description: "Day-2 login with terms and step-up gates",
          },
          {
            method: "GET",
            path: `${APPROVE_PATH}/:id`,
            description: "Human step-up approval page",
          },
          {
            method: "GET",
            path: WIDGETS_PATH,
            description: "Mock widget API (session bearer token)",
          },
          {
            method: "GET",
            path: "/health",
            description: "Readiness probe",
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
          jsx(
            "a",
            { href: `${config.origin}${DISCOVERY_PATH}` },
            "Contract D.1 discovery",
          ),
        ),
        jsx(
          "li",
          null,
          jsx("a", { href: `${config.origin}${TERMS_PATH}` }, "Terms of service"),
        ),
        jsx(
          "li",
          null,
          jsx("a", { href: `${config.origin}${SKILL_PATH}` }, "SKILL.md"),
        ),
        jsx(
          "li",
          null,
          jsx("a", { href: `${config.origin}/health` }, "Health"),
        ),
        jsx(
          "li",
          null,
          jsx(
            "a",
            { href: `${config.origin}${ORIGIN_VERIFY_PATH}` },
            "Origin verification challenge",
          ),
        ),
      ),
    ),
    jsx(
      Card,
      { title: "Terms and context hashes" },
      jsx(
        "p",
        null,
        "Active terms version: ",
        jsx("code", null, terms.version),
        playground ? null : " · Default version hash: ",
        playground ? null : jsx("code", null, DEFAULT_TERMS_SHA256),
      ),
      jsx(
        "p",
        { class: "card-subtitle" },
        "Served terms SHA-256: ",
        jsx("code", null, terms.sha256),
      ),
      jsx(
        "p",
        null,
        jsx("a", { href: terms.url }, "Read the current terms"),
        " · ",
        jsx("a", { href: `${config.origin}${SKILL_PATH}` }, "Read SKILL.md"),
      ),
    ),
    jsx(
      Card,
      { title: "Demo controls" },
      jsx(
        "p",
        null,
        "The Hub Scenario Runner uses ",
        jsx("code", null, `POST ${DEMO_CONFIG_PATH}`),
        " to bump terms or require step-up, ",
        jsx("code", null, DEMO_OUTBOX_PATH),
        " to inspect receipt delivery, and ",
        jsx("code", null, DEMO_ABUSE_PATH),
        " to send a signed Contract D.2 report. These routes require the demo admin token or a loopback request.",
      ),
    ),
    jsx(
      Card,
      { title: "Validate this provider" },
      jsx(ValidatorSnippet, { origin: config.origin }),
      jsx(
        "p",
        { class: "card-subtitle" },
        `Audience: ${config.audience} · Variant: ${config.variant}`,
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
      variant: config.variant,
      title: config.providerName,
      description:
        "Agent Identity Protocol v2.3.0 reference provider for the Agent Registrar demo network.",
      network,
    },
    children,
  );
}

function approvalPage(
  config: ProviderConfig,
  approval: PendingApprovalRow,
): ReturnType<typeof jsx> {
  const network = resolveNetworkLinks(config.env);
  return jsx(
    DemoLayout,
    {
      indexable: false,
      variant: config.variant,
      title: "Human approval",
      description: "Approve or deny a Day-2 agent login.",
      network,
    },
    jsx(
      "div",
      { class: "stack" },
      jsx("h1", null, "Approve Day-2 login"),
      jsx(
        Card,
        { title: "Pending request" },
        jsx("p", null, "Approval id: ", jsx("code", null, approval.id)),
        jsx("p", null, "Account: ", jsx("code", null, approval.account_id)),
        jsx("p", null, "Agent: ", jsx("code", null, approval.agent_id)),
        jsx(
          "p",
          null,
          "Status: ",
          jsx(
            Badge,
            {
              tone:
                approval.status === "approved"
                  ? "good"
                  : approval.status === "denied"
                    ? "bad"
                    : "warn",
            },
            approval.status,
          ),
        ),
        jsx("p", null, approvalPanel(approval)),
        approval.status === "pending"
          ? jsx(
              "div",
              { class: "approval-actions" },
              jsx(
                "button",
                { id: "approve-button", type: "button" },
                "Approve",
              ),
              " ",
              jsx("button", { id: "deny-button", type: "button" }, "Deny"),
            )
          : null,
        approval.status === "pending"
          ? jsx("p", { id: "approval-result" }, "")
          : null,
        approval.status === "pending"
          ? jsx("script", {
              dangerouslySetInnerHTML: { __html: approvalScript(approval.id) },
            })
          : null,
      ),
      jsx(
        "p",
        { class: "card-subtitle" },
        "This page simulates the human accountability step. A human approves the agent's Day-2 login; no real identity provider is involved.",
      ),
    ),
  );
}

function approvalPanel(approval: PendingApprovalRow): string {
  if (approval.status !== "pending") {
    return approval.status === "approved"
      ? "Approved. Retry the same login assertion to receive a fresh session."
      : "Denied. A new login attempt requires a new human approval.";
  }
  return "Approve or deny this request. The decision is recorded with the approval id.";
}

function approvalScript(approvalId: string): string {
  return `
(function () {
  var path = ${JSON.stringify(`${APPROVE_PATH}/${approvalId}`)};
  var result = document.getElementById("approval-result");
  function decide(action) {
    return fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ action: action })
    }).then(function (response) {
      return response.json().then(function (body) {
        if (!response.ok) {
          throw new Error((body && body.error && body.error.message) || "Request failed");
        }
        result.textContent = "Decision recorded: " + body.status + ". Reloading…";
        setTimeout(function () { window.location.reload(); }, 800);
      });
    }).catch(function (error) {
      result.textContent = error.message;
    });
  }
  var approve = document.getElementById("approve-button");
  var deny = document.getElementById("deny-button");
  if (approve) approve.addEventListener("click", function () { decide("approve"); });
  if (deny) deny.addEventListener("click", function () { decide("deny"); });
})();
`;
}

/** Creates the Hono application for one resolved provider configuration. */
export function createProviderApp(config: ProviderAppConfig): Hono {
  const { db } = config;
  const app = new Hono();

  app.use("*", robotsMiddleware({ indexable: false }));

  app.get("/robots.txt", () => {
    const response = robotsTxtResponse({ indexable: false });
    response.headers.set("Cache-Control", "no-store");
    return response;
  });

  app.get("/health", async (c) => {
    const runtime = await termsRuntimeState(db);
    const counts = await outboxCounts(db);
    return jsonNoStore(c, {
      ok: true,
      role: "provider-reference",
      variant: config.variant,
      origin: config.origin,
      audience: config.audience,
      terms_version: runtime.termsVersion,
      step_up_required: runtime.stepUpRequired,
      outbox_counts: counts,
    });
  });

  app.get("/", async (c) => {
    const terms = await termsDocument(db, config);
    const page = landingPage(config, terms);
    return htmlPage(c, page.toString(), { indexable: false });
  });

  const discoveryResponse = async (c: Context): Promise<Response> => {
    const version = await activeTermsVersion(db);
    const response = jsonNoStore(c, buildDiscoveryDocument(config, version));
    response.headers.set("Access-Control-Allow-Origin", "*");
    response.headers.set("Cache-Control", "no-store");
    return response;
  };

  app.options(DISCOVERY_PATH, (c) =>
    c.body(null, 204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, OPTIONS",
      "Access-Control-Allow-Headers": "accept",
      "Access-Control-Max-Age": "600",
    }),
  );
  app.get(DISCOVERY_PATH, discoveryResponse);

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
    const rawSession = c.req.query("session");
    let session: string | undefined;
    if (rawSession !== undefined && rawSession.trim() !== "") {
      session = normalizeDemoSession(rawSession);
      if (session === undefined) {
        throw new ProviderApiError(
          400,
          "invalid_request",
          "`session` must be 1-128 characters of [A-Za-z0-9._:-].",
        );
      }
    }
    const terms = await termsDocument(db, config, session);
    return c.body(terms.body, 200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Terms-Version": terms.version,
      "X-Terms-Sha256": terms.sha256,
    });
  });

  app.get(SKILL_PATH, async (c) => {
    return c.body(SKILL_MARKDOWN, 200, {
      "Content-Type": "text/markdown; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Content-SHA256": await skillContentHash(),
    });
  });

  app.get("/auth.md", (c) => {
    const body = `# ${config.providerName} — Reverse Discovery

This relying party uses **Agent Identity Protocol (wire protocol_version "2.0")** (spec v2.3.0, \`agent-signup\`), not
the OAuth \`auth.md\` registration endpoints.

## Discovery

Fetch the Contract D.1 discovery document:

\`\`\`http
GET ${config.origin}/.well-known/agent-signup.json
\`\`\`

- Signup endpoint: \`${config.origin}${SIGNUP_PATH}\`
- Login endpoint: \`${config.origin}${LOGIN_PATH}\`
- Terms of service: \`${config.origin}${TERMS_PATH}\`
- Agent skill guide: \`${config.origin}${SKILL_PATH}\`

## Broker MCP Signup

Use the broker's MCP server at \`${config.brokerIssuer}/mcp\` and invoke the
\`identity_signup\` tool with \`service_url: "${config.origin}"\`. The tool returns a
\`prepared_request\` containing the signed Contract A assertion ready to \`POST\`
to this provider.
`;
    return c.body(body, 200, {
      "Content-Type": "text/markdown; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
  });

  app.post(SIGNUP_PATH, async (c) => {
    const result = await handleSignup(db, config, {
      authorization: c.req.header("authorization"),
      demoSession: c.req.header("x-demo-session"),
    });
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

  app.post(LOGIN_PATH, async (c) => {
    const result = await handleLogin(db, config, {
      authorization: c.req.header("authorization"),
      demoSession: c.req.header("x-demo-session"),
      stepUpHeader: c.req.header("x-demo-step-up"),
    });
    return jsonNoStore(c, result.body, result.status);
  });

  app.all(LOGIN_PATH, (c) => {
    const response = apiError(
      c,
      "method_not_allowed",
      "This endpoint only accepts POST requests.",
      405,
    );
    response.headers.set("Allow", "POST");
    return response;
  });

  app.get(`${APPROVE_PATH}/:id`, async (c) => {
    const id = c.req.param("id");
    const approval = await approvalById(db, id);
    if (approval === null) {
      return apiError(c, "approval_not_found", "Approval not found.", 404);
    }
    const page = approvalPage(config, approval);
    return htmlPage(c, page.toString(), {
      indexable: false,
      allowInlineScript: approval.status === "pending",
    });
  });

  app.post(`${APPROVE_PATH}/:id`, async (c) => {
    const body = readApprovalBody(await readJsonObject(c));
    const result = await handleApprovalDecision(
      db,
      c.req.param("id"),
      body,
      new Date(),
    );
    return jsonNoStore(c, result.body, result.status);
  });

  registerWidgetRoutes(app, db, config);

  app.post(DEMO_ABUSE_PATH, async (c) => {
    const denied = requireAdmin(c, config);
    if (denied !== null) return denied;
    const body = await readJsonObject(c);
    const result = await handleAbuseReport(config, body);
    return jsonNoStore(
      c,
      result.body,
      result.status as ContentfulStatusCode,
    );
  });

  app.post(DEMO_CONFIG_PATH, async (c) => {
    const denied = requireAdmin(c, config);
    if (denied !== null) return denied;

    const parsed = DemoConfigSchema.safeParse(await readJsonObject(c));
    if (!parsed.success) {
      throw new ProviderApiError(
        400,
        "invalid_request",
        "The demo config body is invalid.",
      );
    }
    const input = parsed.data;
    let session: string | undefined;
    if (input.session !== undefined) {
      session = normalizeDemoSession(input.session);
      if (session === undefined) {
        throw new ProviderApiError(
          400,
          "invalid_request",
          "`session` must be 1-128 characters of [A-Za-z0-9._:-].",
        );
      }
    }

    const now = nowEpochSeconds();
    if (input.reset === true) {
      await deleteConfigValue(db, "terms_version");
      await deleteConfigValue(db, STEP_UP_CONFIG_KEY);
      await deleteConfigLike(db, "terms_version:");
    } else {
      if (input.terms_version !== undefined) {
        await setTermsVersion(
          db,
          input.terms_version,
          now,
          session,
        );
      }
      if (input.step_up_required !== undefined) {
        if (input.step_up_required === null) {
          await deleteConfigValue(db, STEP_UP_CONFIG_KEY);
        } else {
          const enabled =
            input.step_up_required === true ||
            input.step_up_required === "true" ||
            input.step_up_required === "1";
          await setConfigValue(
            db,
            STEP_UP_CONFIG_KEY,
            enabled ? "true" : "false",
            now,
          );
        }
      }
    }

    const configRows = await configValues(db);
    const overrides: Record<string, string> = {};
    for (const row of configRows) {
      if (row.key.startsWith("terms_version:")) {
        overrides[row.key] = row.value;
      }
    }
    const runtime = await termsRuntimeState(db, session);
    return jsonNoStore(c, {
      ok: true,
      terms_version: runtime.termsVersion,
      step_up_required: runtime.stepUpRequired,
      overrides,
    });
  });

  app.get(DEMO_OUTBOX_PATH, async (c) => {
    const denied = requireAdmin(c, config);
    if (denied !== null) return denied;
    const rows = await recentOutbox(db, DEMO_OUTBOX_LIMIT);
    return jsonNoStore(c, {
      counts: await outboxCounts(db),
      outbox: rows.map(outboxPublicView),
    });
  });

  app.notFound((c) => {
    return apiError(c, "not_found", "No route matches this request.", 404);
  });

  app.onError((error, c) => {
    if (error instanceof ProviderApiError) {
      const response = apiError(
        c,
        error.code,
        error.message,
        error.status,
        error.extra,
      );
      if (error.cors) response.headers.set("Access-Control-Allow-Origin", "*");
      return response;
    }
    console.error(
      "[provider] unhandled_error",
      error instanceof Error ? error.message : String(error),
    );
    return apiError(c, "internal_error", "An unexpected error occurred.", 500);
  });

  return app;
}

/** Convenience loader used by both entrypoints. */
export function createProviderAppFromEnv(
  env: ProviderEnv,
  db: SqliteDb,
  background?: (promise: Promise<unknown>) => void,
): Hono {
  return createProviderApp({ ...loadProviderConfig(env), db, background });
}
