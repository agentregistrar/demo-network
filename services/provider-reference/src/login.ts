/**
 * Day-2 Contract A login, terms reacceptance, and human step-up approval.
 *
 * Login assertions are strictly single-use: a jti is recorded only when a
 * session is actually issued. A `202 human_action_required` response therefore
 * leaves the assertion retryable after approval, while a second successful use
 * of the same login JWT is rejected with `409 assertion_replayed`.
 */
import {
  HumanActionRequiredSchema,
  TermsReacceptanceRequiredSchema,
  type HumanActionRequired,
  type TermsReacceptanceRequired,
} from "@agentregistrar/discovery";

import type { SqliteDb } from "@demo-network/sqlite";

import {
  APPROVE_PATH,
  ProviderApiError,
  isRecord,
  newUlid,
  nowEpochSeconds,
  type ProviderConfig,
} from "./config.ts";
import {
  buildHandoff,
  createSession,
  demoSessionOrThrow,
  verifyAssertion,
} from "./signup.ts";
import {
  accountForAgent,
  approvalById,
  approvedApproval,
  configValue,
  insertApproval,
  jtiReplay,
  openApproval,
  releaseJti,
  reserveJti,
  setApprovalStatus,
  type PendingApprovalRow,
} from "./store.ts";
import { termsDocument } from "./terms.ts";

/** `runtime_config` key that forces human step-up on Day-2 login. */
export const STEP_UP_CONFIG_KEY = "step_up_required";

/** How long a pending approval link stays valid. */
export const APPROVAL_TTL_SECONDS = 600;

/** How long an approval remains usable for a retried login. */
export const APPROVED_APPROVAL_TTL_SECONDS = 3_600;

const APPROVAL_ID_PATTERN = /^apr_[A-Za-z0-9_-]{1,64}$/;

export interface LoginInput {
  authorization: string | undefined;
  demoSession?: string | undefined;
  stepUpHeader?: string | undefined;
  now?: Date;
}

export interface LoginResult {
  status: 200 | 202 | 409;
  body: Record<string, unknown>;
}

export interface ApprovalDecisionResult {
  status: 200;
  body: Record<string, unknown>;
}

function headerEnablesStepUp(value: string | undefined): boolean {
  if (value === undefined) return false;
  const normalized = value.trim().toLowerCase();
  return normalized === "1" || normalized === "true";
}

async function stepUpRequired(
  db: SqliteDb,
  header: string | undefined,
): Promise<boolean> {
  if (headerEnablesStepUp(header)) return true;
  const configured = await configValue(db, STEP_UP_CONFIG_KEY);
  return configured === "true" || configured === "1";
}

function termsRequiredResponse(terms: {
  version: string;
  url: string;
}): TermsReacceptanceRequired {
  const raw: Record<string, unknown> = {
    error: "terms_reacceptance_required",
    expected_terms_version: terms.version,
    terms_url: terms.url,
    error_description:
      "The provider terms changed. Accept the current terms and retry with a fresh login assertion.",
  };
  const parsed = TermsReacceptanceRequiredSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ProviderApiError(
      500,
      "terms_response_invalid",
      "The terms reacceptance response could not be produced.",
    );
  }
  return parsed.data;
}

function humanActionResponse(
  config: ProviderConfig,
  approval: PendingApprovalRow,
  now: number,
): HumanActionRequired {
  const raw: Record<string, unknown> = {
    error: "human_action_required",
    reason: "step_up_required",
    verification_url: `${config.origin}${APPROVE_PATH}/${approval.id}`,
    approval_id: approval.id,
    expires_in: Math.max(1, approval.expires_at - now),
    error_description:
      "A human must approve this Day-2 login before a new agent session is issued.",
  };
  const parsed = HumanActionRequiredSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ProviderApiError(
      500,
      "human_action_response_invalid",
      "The human action response could not be produced.",
    );
  }
  return parsed.data;
}

/** Handles `POST /api/login/agent`. */
export async function handleLogin(
  db: SqliteDb,
  config: ProviderConfig,
  input: LoginInput,
): Promise<LoginResult> {
  const now = nowEpochSeconds(input.now);
  const claims = await verifyAssertion(config, input.authorization, "login");
  const demoSession = demoSessionOrThrow(input.demoSession);

  const replay = await jtiReplay(db, claims.jti);
  if (replay !== null) {
    throw new ProviderApiError(
      409,
      "assertion_replayed",
      "This login assertion has already been used.",
    );
  }

  const account = await accountForAgent(
    db,
    config.brokerIssuer,
    claims.agent.id,
    config.audience,
  );
  if (account === null) {
    throw new ProviderApiError(
      404,
      "account_not_found",
      "No provider account exists for this agent.",
    );
  }

  const terms = await termsDocument(db, config, demoSession);
  if (claims.delegation.accepted_rp_tos_hash !== terms.sha256) {
    return {
      status: 409,
      body: termsRequiredResponse(terms) as unknown as Record<string, unknown>,
    };
  }

  if (await stepUpRequired(db, input.stepUpHeader)) {
    const approved = await approvedApproval(
      db,
      account.id,
      claims.agent.id,
      now,
    );
    if (approved === null) {
      let pending = await openApproval(db, account.id, claims.agent.id, now);
      if (pending === null) {
        pending = {
          id: `apr_${newUlid()}`,
          account_id: account.id,
          agent_id: claims.agent.id,
          status: "pending",
          expires_at: now + APPROVAL_TTL_SECONDS,
          created_at: now,
        };
        await insertApproval(db, pending);
      }
      return {
        status: 202,
        body: humanActionResponse(config, pending, now) as unknown as Record<
          string,
          unknown
        >,
      };
    }
  }

  const reserved = await reserveJti(db, {
    jti: claims.jti,
    agent_id: claims.agent.id,
    purpose: "login",
    created_at: now,
  });
  if (!reserved) {
    throw new ProviderApiError(
      409,
      "assertion_replayed",
      "This login assertion has already been used.",
    );
  }

  let session;
  try {
    session = await createSession(db, account, now);
  } catch (error) {
    await releaseJti(db, claims.jti).catch(() => undefined);
    throw error;
  }

  const handoff = buildHandoff(config, session.token, session.session.id);
  return {
    status: 200,
    body: {
      account_id: account.id,
      audience: config.audience,
      handoff,
    },
  };
}

function parseDecision(
  body: Record<string, unknown>,
): "approved" | "denied" | null {
  if (body.approved === true) return "approved";
  if (body.approved === false) return "denied";
  const action = body.action ?? body.decision;
  if (typeof action !== "string") return null;
  const normalized = action.trim().toLowerCase();
  if (normalized === "approve" || normalized === "approved") return "approved";
  if (normalized === "deny" || normalized === "denied") return "denied";
  return null;
}

/** Handles `POST /approve/:id` with `{ action: "approve" | "deny" }`. */
export async function handleApprovalDecision(
  db: SqliteDb,
  id: string,
  body: Record<string, unknown>,
  now: Date = new Date(),
): Promise<ApprovalDecisionResult> {
  if (!APPROVAL_ID_PATTERN.test(id)) {
    throw new ProviderApiError(
      404,
      "approval_not_found",
      "Approval not found.",
    );
  }
  const nowSeconds = nowEpochSeconds(now);
  const approval = await approvalByIdOrThrow(db, id);

  if (approval.status === "pending" && approval.expires_at <= nowSeconds) {
    throw new ProviderApiError(
      409,
      "approval_expired",
      "This approval link has expired.",
    );
  }

  const decision = parseDecision(body);
  if (decision === null) {
    throw new ProviderApiError(
      400,
      "invalid_request",
      '`action` must be "approve" or "deny" (or use `approved: true|false`).',
    );
  }

  if (approval.status !== "pending") {
    if (approval.status === decision) {
      return {
        status: 200,
        body: { ok: true, approval_id: approval.id, status: approval.status },
      };
    }
    throw new ProviderApiError(
      409,
      "approval_already_decided",
      `This approval is already ${approval.status}.`,
    );
  }

  const expiresAt =
    decision === "approved"
      ? nowSeconds + APPROVED_APPROVAL_TTL_SECONDS
      : nowSeconds;
  await setApprovalStatus(db, approval.id, decision, expiresAt);
  return {
    status: 200,
    body: { ok: true, approval_id: approval.id, status: decision },
  };
}

async function approvalByIdOrThrow(
  db: SqliteDb,
  id: string,
): Promise<PendingApprovalRow> {
  const approval = await approvalById(db, id);
  if (approval === null) {
    throw new ProviderApiError(
      404,
      "approval_not_found",
      "Approval not found.",
    );
  }
  return approval;
}

/** Validates an approval decision body at the route boundary. */
export function readApprovalBody(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) {
    throw new ProviderApiError(
      400,
      "invalid_request",
      "The request body must be a JSON object.",
    );
  }
  return value;
}
