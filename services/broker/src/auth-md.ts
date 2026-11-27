/**
 * Auth.md / ID-JAG negotiation, human 1-click approval & re-auth UI, and
 * Security Event Token (SET) revocation push for sandbox agents.
 */
import { Hono, type Context } from "hono";
import { jsx } from "hono/jsx";
import { decodeJwt, decodeProtectedHeader } from "jose";
import { z } from "zod";

import {
  Card,
  DemoLayout,
  htmlPage,
  jsonNoStore,
  resolveNetworkLinks,
} from "@demo-network/demo-ui";
import {
  ID_JAG_ASSERTION_TYPE,
  ID_JAG_TYP,
  IDENTITY_ASSERTION_REVOKED_EVENT,
  IdJagClaimsSchema,
  SECEVENT_CONTENT_TYPE,
  SECEVENT_TYP,
  discoverAuthMd,
  safeFetch,
  sha256Prefixed,
  type AuthMdDiscoveryResult,
} from "@demo-network/shared-protocol";
import type { SqliteDb } from "@demo-network/sqlite";

import {
  BrokerApiError,
  isRecord,
  newUlid,
  nowEpochSeconds,
  type BrokerConfig,
} from "./config.ts";
import { signBrokerEs256Jwt } from "./keys.ts";
import { MASTER_TERMS_VERSION, type SandboxPolicy } from "./sandbox.ts";
import {
  activeAuthMdAssertionsByAgent,
  authMdApprovalById,
  countOtherActiveAgentsForAuthMdService,
  insertAuthMdApproval,
  insertAuthMdAssertion,
  insertAuthMdProspectSignal,
  insertTosAcceptance,
  insertVirtualInbox,
  latestApprovedAuthMdOrigin,
  markAuthMdAssertionsRevoked,
  providerByOrigin,
  sandboxSessionById,
  updateAuthMdApprovalStatus,
  updateSandboxSessionAuthTime,
  type AuthMdApprovalRow,
  type SandboxAgentRow,
  type SandboxSessionRow,
} from "./store.ts";

const APPROVAL_TTL_SECONDS = 900;

export interface AuthMdServiceInfo {
  resource: string;
  issuer: string;
  identity_endpoint: string;
  token_endpoint: string;
  claim_endpoint: string | null;
  revocation_endpoint: string | null;
  events_endpoint: string | null;
  skill_url: string | null;
  scopes_supported: string[];
  identity_types_supported: string[];
}

export interface AuthMdNegotiationResult {
  protocol: "auth.md";
  assertion: string;
  assertion_jti: string;
  decoded_header: Record<string, unknown>;
  decoded_claims: Record<string, unknown>;
  signup_request: {
    method: "POST";
    url: string;
    headers: { "Content-Type": "application/json" };
    body: string;
  };
  auth_md: AuthMdServiceInfo;
  tos_status: "hashed" | "not_published";
  tos_url: string | null;
  tos_sha256: string | null;
  fallback_login_hint: string;
  next_steps: {
    on_200: string;
    on_401_interaction_required: string;
    on_401_login_required: string;
    on_400_issuer_not_enabled: string;
  };
}

export interface NegotiateAuthMdInput {
  session: SandboxSessionRow;
  agent: SandboxAgentRow;
  origin: string;
  policy: SandboxPolicy;
  requireFreshAuth?: boolean;
  nowEpoch: number;
}

export interface SetDeliveryResult {
  as_issuer: string;
  events_endpoint: string;
  jti: string;
  ok: boolean;
  status: number;
  error?: string;
}

export interface SkippedSharedSession {
  as_issuer: string;
  events_endpoint: string;
  other_active_agents: number;
  reason: string;
}

export interface PushAuthMdRevocationsResult {
  set_deliveries: SetDeliveryResult[];
  skipped_shared: SkippedSharedSession[];
}

function buildAuthMdServiceInfo(discovery: AuthMdDiscoveryResult): AuthMdServiceInfo {
  const { prm, asMetadata, agentAuth } = discovery;
  const agentAuthRevocation =
    isRecord(agentAuth) && typeof agentAuth.revocation_endpoint === "string"
      ? agentAuth.revocation_endpoint
      : null;

  return {
    resource: prm.resource,
    issuer: asMetadata.issuer,
    identity_endpoint: agentAuth.identity_endpoint,
    token_endpoint: asMetadata.token_endpoint,
    claim_endpoint: agentAuth.claim_endpoint ?? null,
    revocation_endpoint: asMetadata.revocation_endpoint ?? agentAuthRevocation,
    events_endpoint: agentAuth.events_endpoint ?? null,
    skill_url: agentAuth.skill ?? null,
    scopes_supported: prm.scopes_supported ?? asMetadata.scopes_supported ?? [],
    identity_types_supported: agentAuth.identity_types_supported,
  };
}

async function createPendingApproval(
  db: SqliteDb,
  sessionId: string,
  origin: string,
  resource: string,
  nowEpoch: number,
): Promise<string> {
  const id = `apr_${newUlid()}`;
  await insertAuthMdApproval(db, {
    id,
    session_id: sessionId,
    origin,
    resource,
    status: "pending",
    created_at: nowEpoch,
    approved_at: null,
    expires_at: nowEpoch + APPROVAL_TTL_SECONDS,
  });
  return id;
}

/**
 * Discovers an auth.md service and negotiates either a fallback instruction,
 * a human 1-click approval / re-auth prompt, or a signed ES256 ID-JAG.
 * Returns `null` when the target does not advertise auth.md.
 */
export async function negotiateAuthMdSignup(
  db: SqliteDb,
  config: BrokerConfig,
  input: NegotiateAuthMdInput,
): Promise<AuthMdNegotiationResult | null> {
  const { session, agent, origin, policy, requireFreshAuth, nowEpoch } = input;

  const discovery = await discoverAuthMd(origin, {
    allowLoopback: config.allowLoopback,
    timeoutMs: 3_000,
  });
  if (discovery === null) return null;

  if (policy === "blocked") {
    throw new BrokerApiError(
      403,
      "rp_blocked",
      "This provider is blocked by the sandbox session policy.",
    );
  }

  await insertAuthMdProspectSignal(db, {
    id: `sig_${newUlid()}`,
    origin,
    resource: discovery.prm.resource,
    as_issuer: discovery.asMetadata.issuer,
    identity_types_json: JSON.stringify(discovery.agentAuth.identity_types_supported),
    supports_id_jag: discovery.supportsIdJag ? 1 : 0,
    events_supported_json: JSON.stringify(discovery.agentAuth.events_supported ?? []),
    detected_at: nowEpoch,
  });

  const authMd = buildAuthMdServiceInfo(discovery);

  if (!discovery.supportsIdJag) {
    throw new BrokerApiError(
      400,
      "auth_md_fallback_available",
      "This service implements auth.md but does not advertise ID-JAG identity assertions.",
      {
        extra: {
          protocol: "auth.md",
          auth_md: authMd,
          human_email: session.human_email,
          agent_email: agent.email,
          next_step:
            "Use service_auth with human_email as login_hint (or anonymous) at identity_endpoint, then guide the human through the returned claim ceremony.",
        },
      },
    );
  }

  const provider = await providerByOrigin(db, origin);
  const verified =
    provider !== null &&
    provider.origin_verified_at !== null &&
    provider.status === "active";
  const approved =
    (await latestApprovedAuthMdOrigin(db, session.id, origin, nowEpoch)) !== null;

  if (requireFreshAuth === true) {
    const approvalId = await createPendingApproval(
      db,
      session.id,
      origin,
      discovery.prm.resource,
      nowEpoch,
    );
    throw new BrokerApiError(
      403,
      "auth_md_reauth_required",
      "The target auth.md service requires a fresh human authentication before issuing a new ID-JAG.",
      {
        extra: {
          approval_id: approvalId,
          approval_url: `${config.issuer}/approvals/auth-md/${approvalId}`,
          origin,
          resource: discovery.prm.resource,
          next_step:
            "Ask the human to confirm re-authentication at approval_url, then retry identity_signup.",
        },
      },
    );
  }

  if ((policy === "verify" || policy === "strict") && !verified && !approved) {
    const approvalId = await createPendingApproval(
      db,
      session.id,
      origin,
      discovery.prm.resource,
      nowEpoch,
    );
    throw new BrokerApiError(
      403,
      "auth_md_approval_required",
      "This unverified auth.md service requires 1-click human approval before asserting your identity.",
      {
        extra: {
          approval_id: approvalId,
          approval_url: `${config.issuer}/approvals/auth-md/${approvalId}`,
          origin,
          resource: discovery.prm.resource,
          next_step:
            "Ask the human to approve this auth.md service at approval_url, then retry identity_signup.",
        },
      },
    );
  }

  let tosStatus: "hashed" | "not_published" = "not_published";
  let tosUrl: string | null = null;
  let tosSha256: string | null = null;
  let delegation:
    | {
        master_tos_version: string;
        accepted_rp_tos_url: string;
        accepted_rp_tos_hash: string;
        accepted_at: number;
      }
    | undefined;

  if (discovery.tosUrl !== null) {
    try {
      const tosResponse = await safeFetch(discovery.tosUrl, {
        headers: { accept: "text/plain, text/html;q=0.9, */*;q=0.8" },
        allowLoopback: config.allowLoopback,
        timeoutMs: 3_000,
      });
      if (tosResponse.ok) {
        tosUrl = discovery.tosUrl;
        tosSha256 = await sha256Prefixed(tosResponse.bodyText);
        const termsVersion = discovery.agentAuth.terms?.version ?? "op_tos_uri";
        const serviceName = discovery.prm.resource_name ?? origin;

        await insertTosAcceptance(db, {
          id: `tos_${newUlid()}`,
          session_id: session.id,
          agent_id: agent.id,
          provider_origin: origin,
          audience: discovery.prm.resource,
          terms_url: tosUrl,
          terms_version: termsVersion,
          terms_sha256: tosSha256,
          accepted_at: nowEpoch,
        });

        await insertVirtualInbox(db, {
          id: `msg_${newUlid()}`,
          session_id: session.id,
          recipient: agent.email,
          kind: "tos_acceptance",
          subject: `Terms accepted (auth.md): ${serviceName}`,
          body: [
            `Hi ${agent.name},`,
            "",
            `${agent.name} (${agent.id}) accepted the Terms of Service for ${serviceName} (${origin}) on behalf of ${session.human_name} (${session.human_email}).`,
            "",
            `Resource: ${discovery.prm.resource}`,
            `Terms version: ${termsVersion}`,
            `Terms URL: ${tosUrl}`,
            `Content hash: ${tosSha256}`,
            "",
            "This receipt is a copy for the simulated human. No real email was sent,",
            "and this sandbox session expires within 24 hours.",
          ].join("\n"),
          created_at: nowEpoch,
        });

        tosStatus = "hashed";
        delegation = {
          master_tos_version: MASTER_TERMS_VERSION,
          accepted_rp_tos_url: tosUrl,
          accepted_rp_tos_hash: tosSha256,
          accepted_at: nowEpoch,
        };
      }
    } catch {
      // Opportunistic ToS ladder: continue without delegation if fetch fails.
    }
  }

  const jti = `jti_${newUlid()}`;
  const authTime =
    session.last_authenticated_at > 0
      ? session.last_authenticated_at
      : session.created_at;

  const rawClaims: Record<string, unknown> = {
    iss: config.issuer,
    sub: session.human_id,
    aud: discovery.asMetadata.issuer,
    resource: discovery.prm.resource,
    client_id: `${config.issuer}/.well-known/oauth-authorization-server`,
    jti,
    iat: nowEpoch,
    exp: nowEpoch + 300,
    auth_time: authTime,
    email: session.human_email,
    email_verified: true,
    name: session.human_name,
    agent_platform: agent.harness,
    agent_context_id: agent.id,
    agent_email: agent.email,
    agent_name: agent.name,
    ...(delegation !== undefined ? { delegation } : {}),
  };

  const validatedClaims = IdJagClaimsSchema.parse(rawClaims);
  const assertion = await signBrokerEs256Jwt(
    db,
    config,
    validatedClaims as unknown as Record<string, unknown>,
    ID_JAG_TYP,
  );

  await insertAuthMdAssertion(db, {
    jti,
    session_id: session.id,
    agent_id: agent.id,
    origin,
    resource: discovery.prm.resource,
    as_issuer: discovery.asMetadata.issuer,
    events_endpoint: discovery.agentAuth.events_endpoint ?? null,
    tos_url: tosUrl,
    tos_sha256: tosSha256,
    revoked_at: null,
    created_at: nowEpoch,
  });

  return {
    protocol: "auth.md",
    assertion,
    assertion_jti: jti,
    decoded_header: decodeProtectedHeader(assertion) as Record<string, unknown>,
    decoded_claims: decodeJwt(assertion) as Record<string, unknown>,
    signup_request: {
      method: "POST",
      url: discovery.agentAuth.identity_endpoint,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        type: "identity_assertion",
        assertion_type: ID_JAG_ASSERTION_TYPE,
        assertion,
      }),
    },
    auth_md: authMd,
    tos_status: tosStatus,
    tos_url: tosUrl,
    tos_sha256: tosSha256,
    fallback_login_hint: session.human_email,
    next_steps: {
      on_200: `POST signup_request to ${discovery.agentAuth.identity_endpoint}. On HTTP 200, read identity_assertion from the JSON response and exchange it with POST ${discovery.asMetadata.token_endpoint} using Content-Type: application/x-www-form-urlencoded and form body grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<identity_assertion>. Use the returned access_token as Authorization: Bearer <access_token> against ${discovery.prm.resource}.`,
      on_401_interaction_required: `If identity_endpoint returns HTTP 401 with error "interaction_required", do NOT retry identity_signup. Surface claim.verification_uri and claim.user_code from the 401 JSON response to the human so they can link their existing account at the service, then poll POST ${discovery.asMetadata.token_endpoint} with Content-Type: application/x-www-form-urlencoded and form body grant_type=urn:workos:agent-auth:grant-type:claim&claim_token=<claim_token> until it returns access_token.`,
      on_401_login_required: `If identity_endpoint returns HTTP 401 with error "login_required" (stale auth_time), call identity_signup again with require_fresh_auth: true. Surface the returned approval_url to the human to refresh auth_time, then call identity_signup again (without require_fresh_auth) and retry signup_request.`,
      on_400_issuer_not_enabled: `If identity_endpoint returns HTTP 400 with error "issuer_not_enabled" or "invalid_issuer", this service does not yet trust ${config.issuer} for ID-JAG. Fall back by calling POST ${discovery.agentAuth.identity_endpoint} with Content-Type: application/json and body {"type":"service_auth","login_hint":"${session.human_email}"} (or {"type":"anonymous"}), surface the returned claim.verification_uri and claim.user_code to the human, and then poll POST ${discovery.asMetadata.token_endpoint} with Content-Type: application/x-www-form-urlencoded and form body grant_type=urn:workos:agent-auth:grant-type:claim&claim_token=<claim_token> until it returns access_token.`,
    },
  };
}

/**
 * Pushes signed ES256 `secevent+jwt` identity assertion revocations to every
 * auth.md service this agent asserted into (skipping services shared with other
 * active agents in the same session unless `revokeSharedSessions` is true).
 */
export async function pushAuthMdSetRevocations(
  db: SqliteDb,
  config: BrokerConfig,
  input: {
    session: SandboxSessionRow;
    agent: SandboxAgentRow;
    revokeSharedSessions: boolean;
    nowEpoch: number;
  },
): Promise<PushAuthMdRevocationsResult> {
  const { session, agent, revokeSharedSessions, nowEpoch } = input;
  const assertions = await activeAuthMdAssertionsByAgent(db, agent.id);
  const targets = new Map<string, { as_issuer: string; events_endpoint: string }>();

  for (const row of assertions) {
    if (row.events_endpoint === null) continue;
    const key = `${row.as_issuer}\0${row.events_endpoint}`;
    if (!targets.has(key)) {
      targets.set(key, {
        as_issuer: row.as_issuer,
        events_endpoint: row.events_endpoint,
      });
    }
  }

  const set_deliveries: SetDeliveryResult[] = [];
  const skipped_shared: SkippedSharedSession[] = [];

  for (const { as_issuer, events_endpoint } of targets.values()) {
    const otherActiveCount = await countOtherActiveAgentsForAuthMdService(
      db,
      session.id,
      agent.id,
      as_issuer,
      events_endpoint,
    );
    if (otherActiveCount > 0 && !revokeSharedSessions) {
      skipped_shared.push({
        as_issuer,
        events_endpoint,
        other_active_agents: otherActiveCount,
        reason: "shared_session_preserved",
      });
      continue;
    }

    const jti = `set_${newUlid()}`;
    const setJwt = await signBrokerEs256Jwt(
      db,
      config,
      {
        iss: config.issuer,
        sub: session.human_id,
        aud: as_issuer,
        jti,
        iat: nowEpoch,
        events: {
          [IDENTITY_ASSERTION_REVOKED_EVENT]: {},
        },
      },
      SECEVENT_TYP,
    );

    let ok = false;
    let status = 0;
    let errorMessage: string | undefined;
    try {
      const response = await safeFetch(events_endpoint, {
        method: "POST",
        headers: {
          "Content-Type": SECEVENT_CONTENT_TYPE,
          Accept: "application/json",
        },
        body: setJwt,
        allowLoopback: config.allowLoopback,
        timeoutMs: 3_000,
      });
      status = response.status;
      ok = response.ok;
      if (!response.ok) {
        errorMessage = `HTTP ${response.status}`;
      }
    } catch (error) {
      errorMessage = error instanceof Error ? error.message : String(error);
    }

    await markAuthMdAssertionsRevoked(db, agent.id, as_issuer, nowEpoch);
    await insertVirtualInbox(db, {
      id: `msg_${newUlid()}`,
      session_id: session.id,
      recipient: session.human_email,
      kind: "auth_md_revocation",
      subject: `Auth.md revocation SET sent to ${as_issuer}`,
      body: [
        `Agent ${agent.name} (${agent.id}) was marked ${agent.status}.`,
        `Security Event Token (${jti}) pushed to ${events_endpoint}.`,
        `Authorization server: ${as_issuer}`,
        `Delivery: ${ok ? `HTTP ${status}` : (errorMessage ?? "failed")}`,
      ].join("\n"),
      created_at: nowEpoch,
    });

    set_deliveries.push({
      as_issuer,
      events_endpoint,
      jti,
      ok,
      status,
      ...(errorMessage !== undefined ? { error: errorMessage } : {}),
    });
  }

  return { set_deliveries, skipped_shared };
}

function prefersJson(c: Context): boolean {
  const accept = c.req.header("accept") ?? "";
  return accept.includes("application/json") && !accept.includes("text/html");
}

function approvalHtmlPage(
  config: BrokerConfig,
  approval: AuthMdApprovalRow,
  session: SandboxSessionRow | null,
  expired: boolean,
): ReturnType<typeof jsx> {
  const decided = approval.status !== "pending";
  const disabled = decided || expired;
  const actionUrl = `/approvals/auth-md/${approval.id}`;
  const inlineScript = `
(function () {
  var statusEl = document.getElementById("approval-status");
  var buttons = document.querySelectorAll("button[data-action]");
  function setButtonsDisabled(flag) {
    for (var i = 0; i < buttons.length; i += 1) {
      buttons[i].disabled = flag;
    }
  }
  for (var i = 0; i < buttons.length; i += 1) {
    buttons[i].addEventListener("click", function (event) {
      var action = event.currentTarget.getAttribute("data-action");
      setButtonsDisabled(true);
      statusEl.textContent = "Submitting " + action + "...";
      fetch(${JSON.stringify(actionUrl)}, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify({ action: action })
      })
        .then(function (res) {
          return res.json().then(function (data) {
            return { ok: res.ok, data: data };
          });
        })
        .then(function (result) {
          if (!result.ok) {
            var msg = result.data && result.data.error && result.data.error.message
              ? result.data.error.message
              : "Request failed.";
            statusEl.textContent = "Error: " + msg;
            setButtonsDisabled(false);
            return;
          }
          statusEl.textContent = "Decision recorded: " + result.data.status + " (auth_time=" + result.data.auth_time + "). You may now retry identity_signup.";
        })
        .catch(function (err) {
          statusEl.textContent = "Network error: " + String(err);
          setButtonsDisabled(false);
        });
    });
  }
})();
`;

  const children = jsx(
    "div",
    null,
    jsx("h1", null, "Auth.md Service Approval"),
    jsx(
      "p",
      null,
      "Confirm whether your disposable sandbox agent may present an ID-JAG identity assertion to this auth.md service.",
    ),
    jsx(
      Card,
      { title: "Request details" },
      jsx("p", null, "Approval ID: ", jsx("code", null, approval.id)),
      jsx("p", null, "Origin: ", jsx("code", null, approval.origin)),
      jsx("p", null, "Resource: ", jsx("code", null, approval.resource)),
      session === null
        ? null
        : jsx(
            "p",
            null,
            "Sandbox human: ",
            jsx("code", null, `${session.human_name} (${session.human_email})`),
          ),
      jsx(
        "p",
        { id: "approval-status" },
        expired
          ? "Status: expired"
          : `Status: ${approval.status}`,
      ),
      jsx(
        "div",
        { style: "display: flex; gap: 12px; margin-top: 16px;" },
        jsx(
          "button",
          {
            type: "button",
            "data-action": "approve",
            disabled,
            style:
              "padding: 10px 18px; border-radius: 8px; border: 1px solid #065f46; background: #052e24; color: #34d399; font-weight: 700; cursor: pointer;",
          },
          "Approve",
        ),
        jsx(
          "button",
          {
            type: "button",
            "data-action": "deny",
            disabled,
            style:
              "padding: 10px 18px; border-radius: 8px; border: 1px solid #991b1b; background: #2c0b0b; color: #f87171; font-weight: 700; cursor: pointer;",
          },
          "Deny",
        ),
      ),
    ),
    jsx("script", { dangerouslySetInnerHTML: { __html: inlineScript } }),
  );

  return jsx(
    DemoLayout,
    {
      indexable: false,
      title: "Auth.md Approval",
      description: "1-click sandbox human approval for an auth.md service.",
      network: resolveNetworkLinks(config.env),
    },
    children,
  );
}

const ApprovalActionBodySchema = z
  .object({
    action: z.enum(["approve", "deny"]),
  })
  .strict();

export function registerAuthMdApprovalRoutes(
  app: Hono,
  db: SqliteDb,
  config: BrokerConfig,
): void {
  app.get("/approvals/auth-md/:id", async (c) => {
    const approval = await authMdApprovalById(db, c.req.param("id"));
    if (approval === null) {
      if (prefersJson(c)) {
        throw new BrokerApiError(
          404,
          "approval_not_found",
          "Approval request not found.",
        );
      }
      const notFoundPage = jsx(
        DemoLayout,
        {
          indexable: false,
          title: "Approval Not Found",
          network: resolveNetworkLinks(config.env),
        },
        jsx(
          Card,
          { title: "Approval not found" },
          jsx("p", null, "No auth.md approval request matches that id."),
        ),
      );
      const rendered = await htmlPage(c, notFoundPage.toString(), {
        indexable: false,
      });
      return new Response(rendered.body, {
        status: 404,
        headers: rendered.headers,
      });
    }

    const nowEpoch = nowEpochSeconds();
    const expired = approval.expires_at <= nowEpoch;

    if (prefersJson(c)) {
      return jsonNoStore(c, {
        id: approval.id,
        session_id: approval.session_id,
        origin: approval.origin,
        resource: approval.resource,
        status: approval.status,
        created_at: approval.created_at,
        approved_at: approval.approved_at,
        expires_at: approval.expires_at,
        expired,
      });
    }

    const session = await sandboxSessionById(db, approval.session_id);
    const page = approvalHtmlPage(config, approval, session, expired);
    return htmlPage(c, page.toString(), {
      indexable: false,
      allowInlineScript: true,
    });
  });

  app.post("/approvals/auth-md/:id", async (c) => {
    const approval = await authMdApprovalById(db, c.req.param("id"));
    if (approval === null) {
      throw new BrokerApiError(
        404,
        "approval_not_found",
        "Approval request not found.",
      );
    }

    const nowEpoch = nowEpochSeconds();
    if (approval.expires_at <= nowEpoch) {
      throw new BrokerApiError(
        400,
        "approval_expired",
        "This approval request has expired.",
      );
    }

    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      throw new BrokerApiError(
        400,
        "invalid_request",
        "The request body must be JSON.",
      );
    }

    const parsed = ApprovalActionBodySchema.safeParse(body);
    if (!parsed.success) {
      throw new BrokerApiError(
        400,
        "invalid_request",
        "`action` must be 'approve' or 'deny'.",
      );
    }

    const status = parsed.data.action === "approve" ? "approved" : "denied";
    const approvedAt = status === "approved" ? nowEpoch : null;
    await updateAuthMdApprovalStatus(db, approval.id, status, approvedAt);
    if (status === "approved") {
      await updateSandboxSessionAuthTime(db, approval.session_id, nowEpoch);
    }

    return jsonNoStore(c, {
      ok: true,
      id: approval.id,
      status,
      origin: approval.origin,
      auth_time: nowEpoch,
    });
  });
}
