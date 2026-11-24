/**
 * Live five-scenario runner for the Demo Hub.
 *
 * Every scenario creates a fresh disposable sandbox session on Broker Alpha and
 * then executes real HTTP requests against the configured hosts. Nothing is
 * mocked: each `TraceStep` records the actual method, URL, status, request
 * preview, response preview, and (where applicable) the decoded JWT. Failed
 * expectations stop the scenario with the exact response kept in the trace.
 */
import { z } from "zod";

import {
  decodeJwtUnverified,
  safeFetch,
  safePost,
  sha256Prefixed,
} from "@demo-network/shared-protocol";

import type { HubConfig } from "./config.ts";

const SESSIONS_PATH = "/api/sandbox/sessions";
const MINT_ASSERTION_PATH = "/api/sandbox/mint-assertion";
const SIGNUP_RECEIPT_PATH = "/api/broker/signup-receipt";
const DEMO_CONFIG_PATH = "/api/demo/config";
const DEMO_ABUSE_PATH = "/api/demo/report-abuse";
const OUTBOUND_TIMEOUT_MS = 5_000;
const INBOX_LIMIT = 50;
const BUMPED_TERMS_VERSION = "2026-11-25-demo";

/* ------------------------------------------------------------------------- */
/* Scenario catalog                                                          */
/* ------------------------------------------------------------------------- */

export const SCENARIO_IDS = [
  "same-broker",
  "cross-broker",
  "unverified-policy",
  "day2-lifecycle",
  "abuse-kill-switch",
] as const;

export type ScenarioId = (typeof SCENARIO_IDS)[number];

export interface ScenarioDefinition {
  id: ScenarioId;
  title: string;
  summary: string;
  proves: readonly string[];
}

export const SCENARIO_CATALOG: readonly ScenarioDefinition[] = [
  {
    id: "same-broker",
    title: "Same-broker signup",
    summary:
      "Broker Alpha mints a broker-attested signup assertion for the Reference Provider, which verifies terms, signs a receipt, and hands back a session token.",
    proves: [
      "Contract A assertion with a verified broker-managed attestation",
      "Contract E receipt and async Contract F delivery queue",
      "Hash-pinned SKILL.md context verified against the receipt",
      "Broker-free widget API call using only the handoff token",
      "ToS acceptance email in Broker Alpha's virtual inbox",
    ],
  },
  {
    id: "cross-broker",
    title: "Cross-broker federation",
    summary:
      "Alpha fails closed on a Beta-attested provider until Beta is trusted, rejects provider-mode attestations under strict, then mints with verify and ingests the Beta-attested receipt.",
    proves: [
      "rp_broker_untrusted before Beta is added to trusted_brokers",
      "rp_attestation_mode_not_allowed under the strict policy",
      "Signature verification through Beta's JWKS",
      "Federated Provider signup with a Beta-attested receipt",
      "Alpha accepts the receipt at its Contract F endpoint",
    ],
  },
  {
    id: "unverified-policy",
    title: "Unverified provider policy matrix",
    summary:
      "One sandbox session walks all four RP policies against the Unverified Provider: verify, strict, no_verify, and blocked.",
    proves: [
      "verify fails closed with rp_unverified",
      "strict fails closed with rp_unverified",
      "no_verify succeeds with verified:false and still logs the ToS email",
      "blocked fails closed with rp_blocked",
    ],
  },
  {
    id: "day2-lifecycle",
    title: "Day-2 lifecycle",
    summary:
      "Reference Provider login, exact replay rejection, session-scoped terms reacceptance, human step-up approval, and reuse of the same login assertion.",
    proves: [
      "Fresh login assertion succeeds with a new session",
      "The exact same login JWT is rejected with assertion_replayed",
      "A terms bump produces terms_reacceptance_required",
      "A re-mint with the session terms hash succeeds",
      "Step-up returns human_action_required with an approval link",
      "Approval lets the same login JWT succeed",
    ],
  },
  {
    id: "abuse-kill-switch",
    title: "Abuse kill switch",
    summary:
      "The Reference Provider sends a signed Contract D.2 report to Alpha after signup; Alpha suspends the agent and the next mint fails closed.",
    proves: [
      "Signed authenticated abuse report accepted by the broker",
      "Sandbox agent suspended immediately",
      "Subsequent mint rejected with agent_suspended",
      "Suspension notice written to the virtual inbox",
    ],
  },
];

export const RunScenarioBodySchema = z
  .object({ scenario: z.enum(SCENARIO_IDS) })
  .strict();

/* ------------------------------------------------------------------------- */
/* Trace and response types                                                  */
/* ------------------------------------------------------------------------- */

export interface DecodedJwt {
  header: unknown;
  claims: unknown;
}

export interface TraceStep {
  id: string;
  title: string;
  actor: string;
  method: string;
  url: string;
  /** HTTP status, or 0 when no response was received. */
  status: number;
  /** True when the response matched the expectation for this step. */
  ok: boolean;
  explanation: string;
  request_preview?: unknown;
  response_preview?: unknown;
  decoded_jwt?: DecodedJwt;
}

export interface VirtualEmail {
  id: string;
  recipient: string;
  kind: string;
  subject: string;
  body: string;
  created_at: number;
}

export interface ScenarioRunResult {
  ok: boolean;
  scenario: ScenarioId;
  session_id: string;
  summary: string;
  steps: TraceStep[];
  inbox: VirtualEmail[];
}

interface JsonResult {
  status: number;
  body: unknown;
  text: string;
  headers: Record<string, string>;
}

interface StepSpec {
  id: string;
  title: string;
  actor: string;
  method: "GET" | "POST" | "PATCH";
  url: string;
  body?: unknown;
  headers?: Record<string, string>;
  accept?: string;
  expectedStatus: readonly number[];
  expectedCode?: string;
  expect?: (result: JsonResult) => boolean | Promise<boolean>;
  success: string | ((result: JsonResult) => string);
  failureHint?: string;
  jwtFrom?: (result: JsonResult) => string | undefined;
  responsePreview?: (result: JsonResult) => unknown;
}

class StepFailure extends Error {
  readonly step: TraceStep;

  constructor(step: TraceStep) {
    super(step.explanation);
    this.name = "StepFailure";
    this.step = step;
  }
}

class ScenarioError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScenarioError";
  }
}

/* ------------------------------------------------------------------------- */
/* Small safe helpers                                                        */
/* ------------------------------------------------------------------------- */

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return isRecord(value) ? value : null;
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

function safeMessage(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(0, 300);
}

function requestRecord(value: unknown, label: string): Record<string, unknown> {
  const record = asRecord(value);
  if (record === null) {
    throw new ScenarioError(`${label} was not a JSON object.`);
  }
  return record;
}

function requiredString(
  record: Record<string, unknown>,
  key: string,
): string {
  const value = record[key];
  if (typeof value !== "string" || value === "") {
    throw new ScenarioError(`The response field \`${key}\` was missing or empty.`);
  }
  return value;
}

function errorCodeOf(body: unknown): string | null {
  const record = asRecord(body);
  if (record === null) return null;
  const error = record.error;
  if (typeof error === "string" && error !== "") return error;
  const errorRecord = asRecord(error);
  return asString(errorRecord?.code);
}

function errorMessageOf(body: unknown): string | null {
  const record = asRecord(body);
  if (record === null) return null;
  const errorRecord = asRecord(record.error);
  const fromError =
    asString(errorRecord?.message) ??
    asString(errorRecord?.error_description);
  if (fromError !== null) return fromError;
  return (
    asString(record.error_description) ??
    asString(record.message) ??
    null
  );
}

const REDACTED_KEYS = new Set([
  "access_token",
  "assertion",
  "authorization",
  "credential",
  "private_jwk",
  "provider_api_key",
  "report",
  "rp_attestation",
  "signup_token",
  "token",
]);

const PREVIEW_MAX_DEPTH = 7;
const PREVIEW_MAX_KEYS = 60;
const PREVIEW_MAX_ARRAY = 24;
const PREVIEW_MAX_STRING = 1_400;

/** Bounded, secret-redacting JSON preview for the Wire Inspector. */
function redactValue(value: unknown, depth = 0): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    return value.length > PREVIEW_MAX_STRING
      ? `${value.slice(0, PREVIEW_MAX_STRING)}… (${value.length} chars)`
      : value;
  }
  if (typeof value !== "object") return value;
  if (depth >= PREVIEW_MAX_DEPTH) return "<max depth>";

  if (Array.isArray(value)) {
    const items = value
      .slice(0, PREVIEW_MAX_ARRAY)
      .map((item) => redactValue(item, depth + 1));
    if (value.length > PREVIEW_MAX_ARRAY) {
      items.push(`… ${value.length - PREVIEW_MAX_ARRAY} more item(s)`);
    }
    return items;
  }

  const source = value as Record<string, unknown>;
  const preview: Record<string, unknown> = {};
  let count = 0;
  for (const [key, entry] of Object.entries(source)) {
    if (count >= PREVIEW_MAX_KEYS) {
      preview._truncated = true;
      break;
    }
    count += 1;
    if (REDACTED_KEYS.has(key.toLowerCase())) {
      preview[key] =
        typeof entry === "string"
          ? `<redacted ${entry.length} chars>`
          : "<redacted>";
    } else {
      preview[key] = redactValue(entry, depth + 1);
    }
  }
  return preview;
}

function previewHeaders(
  headers: Record<string, string>,
): Record<string, string> {
  const preview: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    preview[key] =
      key.toLowerCase() === "authorization" ? "Bearer <redacted>" : value;
  }
  return preview;
}

export function emailsFrom(body: unknown): VirtualEmail[] {
  const record = asRecord(body);
  const list = record?.emails;
  if (!Array.isArray(list)) return [];

  const emails: VirtualEmail[] = [];
  for (const item of list) {
    const email = asRecord(item);
    if (email === null) continue;
    emails.push({
      id: asString(email.id) ?? `msg_${emails.length + 1}`,
      recipient: asString(email.recipient) ?? "unknown",
      kind: asString(email.kind) ?? "message",
      subject: asString(email.subject) ?? "(no subject)",
      body: asString(email.body) ?? "",
      created_at:
        typeof email.created_at === "number" ? email.created_at : 0,
    });
  }
  return emails;
}

function adminHeaders(config: HubConfig): Record<string, string> {
  return config.adminToken === null
    ? {}
    : { authorization: `Bearer ${config.adminToken}` };
}

function mintBody(
  sessionId: string,
  agentId: string,
  serviceUrl: string,
  purpose: "signup" | "login",
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    session_id: sessionId,
    agent_id: agentId,
    service_url: serviceUrl,
    purpose,
    ...extra,
  };
}

function describeMint(result: JsonResult): string {
  const body = asRecord(result.body);
  const summary = asRecord(body?.attestation_summary);
  const mode = asString(summary?.mode);
  const required = summary?.required === true;
  const verified = summary?.verified === true;
  const attestation = required
    ? `${mode ?? "unknown"}-mode attestation ${verified ? "verified" : "not verified"}`
    : "attestation not required by this policy";
  return `Broker Alpha signed a fresh Contract A assertion with ${attestation}.`;
}

/* ------------------------------------------------------------------------- */
/* One HTTP step                                                             */
/* ------------------------------------------------------------------------- */

async function httpStep(
  config: HubConfig,
  steps: TraceStep[],
  spec: StepSpec,
): Promise<JsonResult> {
  const headers: Record<string, string> = {
    accept: spec.accept ?? "application/json",
    ...(spec.headers ?? {}),
  };
  if (spec.body !== undefined) headers["content-type"] = "application/json";

  const requestPreview = {
    method: spec.method,
    url: spec.url,
    headers: previewHeaders(headers),
    body: spec.body === undefined ? undefined : redactValue(spec.body),
  };

  let response;
  try {
    if (spec.method === "GET") {
      response = await safeFetch(spec.url, {
        headers,
        allowLoopback: config.allowLoopback,
        timeoutMs: OUTBOUND_TIMEOUT_MS,
      });
    } else if (spec.method === "POST") {
      response = await safePost(spec.url, spec.body ?? {}, {
        headers,
        allowLoopback: config.allowLoopback,
        timeoutMs: OUTBOUND_TIMEOUT_MS,
      });
    } else {
      response = await safeFetch(spec.url, {
        method: spec.method,
        headers,
        body: JSON.stringify(spec.body ?? {}),
        allowLoopback: config.allowLoopback,
        timeoutMs: OUTBOUND_TIMEOUT_MS,
      });
    }
  } catch (error) {
    const message = safeMessage(error);
    const step: TraceStep = {
      id: spec.id,
      title: spec.title,
      actor: spec.actor,
      method: spec.method,
      url: spec.url,
      status: 0,
      ok: false,
      explanation: `${spec.failureHint ?? "The request could not be completed."} Network error: ${message}`,
      request_preview: requestPreview,
      response_preview: { error: message },
    };
    steps.push(step);
    throw new StepFailure(step);
  }

  let body: unknown = null;
  if (response.bodyText.trim() !== "") {
    try {
      body = JSON.parse(response.bodyText) as unknown;
    } catch {
      body = null;
    }
  }

  const result: JsonResult = {
    status: response.status,
    body,
    text: response.bodyText,
    headers: response.headers,
  };
  const code = errorCodeOf(body);
  const statusOk = spec.expectedStatus.includes(response.status);
  const codeOk =
    spec.expectedCode === undefined || code === spec.expectedCode;

  let expectationOk = true;
  let expectationError: string | null = null;
  if (spec.expect !== undefined) {
    try {
      expectationOk = await spec.expect(result);
    } catch (error) {
      expectationOk = false;
      expectationError = safeMessage(error);
    }
  }
  const ok = statusOk && codeOk && expectationOk;

  let explanation: string;
  if (ok) {
    try {
      explanation =
        typeof spec.success === "function"
          ? spec.success(result)
          : spec.success;
    } catch {
      explanation = "Step completed.";
    }
  } else {
    const observed =
      response.status === 0
        ? "no response"
        : `HTTP ${response.status}${code === null ? "" : ` (${code})`}`;
    const expected = `${spec.expectedStatus.join(" or ")}${
      spec.expectedCode === undefined ? "" : ` with code ${spec.expectedCode}`
    }`;
    explanation = `${spec.failureHint ?? "The response did not match the expected protocol outcome."} Expected ${expected}; observed ${observed}.`;
    if (expectationError !== null) {
      explanation += ` ${expectationError}`;
    } else {
      const serverMessage = errorMessageOf(body);
      if (serverMessage !== null) explanation += ` Server said: ${serverMessage}`;
    }
  }

  const rawPreview =
    spec.responsePreview !== undefined
      ? spec.responsePreview(result)
      : body ?? response.bodyText.slice(0, 2_000);

  const step: TraceStep = {
    id: spec.id,
    title: spec.title,
    actor: spec.actor,
    method: spec.method,
    url: spec.url,
    status: response.status,
    ok,
    explanation,
    request_preview: requestPreview,
    response_preview: redactValue(rawPreview),
  };

  const jwt = spec.jwtFrom?.(result);
  if (jwt !== undefined) {
    try {
      const decoded = decodeJwtUnverified(jwt);
      step.decoded_jwt = { header: decoded.header, claims: decoded.payload };
    } catch {
      // Leave the JWT undecoded rather than fabricating a claim set.
    }
  }

  steps.push(step);
  if (!ok) throw new StepFailure(step);
  return result;
}

/* ------------------------------------------------------------------------- */
/* Runner                                                                    */
/* ------------------------------------------------------------------------- */

class ScenarioRunner {
  readonly steps: TraceStep[] = [];
  readonly config: HubConfig;
  sessionId = "";
  agentId = "";

  constructor(config: HubConfig) {
    this.config = config;
  }

  async http(spec: StepSpec): Promise<JsonResult> {
    return httpStep(this.config, this.steps, spec);
  }

  async createSandbox(): Promise<{ sessionId: string; agentId: string }> {
    const result = await this.http({
      id: "create-sandbox-session",
      title: "Create a fresh disposable sandbox session",
      actor: "Broker Alpha",
      method: "POST",
      url: `${this.config.alpha}${SESSIONS_PATH}`,
      body: {},
      expectedStatus: [200],
      expect: (response) => {
        const body = asRecord(response.body);
        const session = asRecord(body?.session);
        const agent = asRecord(body?.agent);
        return session !== null && agent !== null;
      },
      success:
        "Broker Alpha created a fresh 24-hour sandbox session with one active sandbox agent. No real account or email is involved.",
      failureHint: "The disposable sandbox session could not be created.",
    });

    const body = requestRecord(result.body, "sandbox session response");
    const session = requestRecord(body.session, "sandbox session object");
    const agent = requestRecord(body.agent, "sandbox agent object");
    this.sessionId = requiredString(session, "session_id");
    this.agentId = requiredString(agent, "agent_id");
    return { sessionId: this.sessionId, agentId: this.agentId };
  }

  async inboxStep(options: {
    id: string;
    title: string;
    expect: (result: JsonResult) => boolean;
    success: string | ((result: JsonResult) => string);
    failureHint: string;
  }): Promise<VirtualEmail[]> {
    const result = await this.http({
      id: options.id,
      title: options.title,
      actor: "Broker Alpha",
      method: "GET",
      url: `${this.config.alpha}${SESSIONS_PATH}/${encodeURIComponent(
        this.sessionId,
      )}/inbox`,
      expectedStatus: [200],
      expect: options.expect,
      success: options.success,
      failureHint: options.failureHint,
    });
    return emailsFrom(result.body);
  }

  async quietInbox(): Promise<VirtualEmail[]> {
    if (this.sessionId === "") return [];
    try {
      const response = await safeFetch(
        `${this.config.alpha}${SESSIONS_PATH}/${encodeURIComponent(
          this.sessionId,
        )}/inbox?limit=${INBOX_LIMIT}`,
        {
          headers: { accept: "application/json" },
          allowLoopback: this.config.allowLoopback,
          timeoutMs: OUTBOUND_TIMEOUT_MS,
        },
      );
      if (!response.ok) return [];
      return emailsFrom(JSON.parse(response.bodyText) as unknown);
    } catch {
      return [];
    }
  }

  result(
    scenario: ScenarioId,
    summary: string,
    inbox: VirtualEmail[],
  ): ScenarioRunResult {
    return {
      ok: true,
      scenario,
      session_id: this.sessionId,
      summary,
      steps: this.steps,
      inbox,
    };
  }

  async failure(
    scenario: ScenarioId,
    error: unknown,
  ): Promise<ScenarioRunResult> {
    const inbox = await this.quietInbox();
    const summary =
      error instanceof StepFailure
        ? `Scenario stopped at step "${error.step.id}": ${error.step.explanation}`
        : `Scenario aborted: ${safeMessage(error)}`;
    return {
      ok: false,
      scenario,
      session_id: this.sessionId,
      summary,
      steps: this.steps,
      inbox,
    };
  }
}

/* ------------------------------------------------------------------------- */
/* Scenario 1: same-broker                                                   */
/* ------------------------------------------------------------------------- */

async function runSameBroker(runner: ScenarioRunner): Promise<ScenarioRunResult> {
  const config = runner.config;
  const { sessionId, agentId } = await runner.createSandbox();

  const minted = await runner.http({
    id: "mint-signup-assertion",
    title: "Mint a broker-attested signup assertion",
    actor: "Broker Alpha",
    method: "POST",
    url: `${config.alpha}${MINT_ASSERTION_PATH}`,
    body: mintBody(sessionId, agentId, config.reference, "signup"),
    expectedStatus: [200],
    expect: (result) => {
      const body = asRecord(result.body);
      const summary = asRecord(body?.attestation_summary);
      return (
        body !== null &&
        typeof body.assertion === "string" &&
        summary !== null &&
        summary.required === true &&
        summary.verified === true &&
        summary.mode === "broker" &&
        summary.status === "active"
      );
    },
    jwtFrom: (result) =>
      asString(asRecord(result.body)?.assertion) ?? undefined,
    success: describeMint,
    failureHint:
      "Broker Alpha did not issue a broker-attested Reference Provider assertion.",
  });
  const mintRecord = requestRecord(minted.body, "mint response");
  const assertion = requiredString(mintRecord, "assertion");

  const signup = await runner.http({
    id: "reference-signup",
    title: "Sign up with the Reference Provider",
    actor: "Reference Provider",
    method: "POST",
    url: `${config.reference}/api/signup/agent`,
    headers: { authorization: `Bearer ${assertion}` },
    body: {},
    expectedStatus: [201],
    expect: (result) => {
      const body = asRecord(result.body);
      return (
        body !== null &&
        body.verified === true &&
        typeof body.signup_token === "string" &&
        asRecord(body.context) !== null &&
        asRecord(body.handoff) !== null
      );
    },
    success:
      "Reference Provider verified the Contract A assertion, matched the accepted terms hash, signed a Contract E receipt, returned a session handoff, and queued the receipt for Broker Alpha.",
    failureHint: "The Reference Provider rejected the signup.",
  });
  const signupRecord = requestRecord(signup.body, "Reference Provider signup");
  const context = requestRecord(signupRecord.context, "signup context");
  const contextUrl = requiredString(context, "url");
  const expectedHash = requiredString(context, "sha256");
  const handoff = requestRecord(signupRecord.handoff, "signup handoff");
  const handoffSession = requestRecord(handoff.session, "handoff session");
  const accessToken = requiredString(handoffSession, "access_token");

  await runner.http({
    id: "verify-skill-hash",
    title: "Verify the hash-pinned SKILL.md context",
    actor: "Reference Provider",
    method: "GET",
    url: contextUrl,
    accept: "text/markdown",
    expectedStatus: [200],
    expect: async (result) =>
      (await sha256Prefixed(result.text)) === expectedHash,
    success: (result) =>
      `Fetched ${result.text.length} bytes from ${contextUrl} and matched context.sha256 ${expectedHash}.`,
    failureHint:
      "The served SKILL.md did not match the Contract E context hash.",
  });

  await runner.http({
    id: "broker-free-widget-call",
    title: "Call the widget API with the provider session token",
    actor: "Reference Provider",
    method: "POST",
    url: `${config.reference}/api/widgets`,
    headers: { authorization: `Bearer ${accessToken}` },
    body: {
      name: "Live scenario widget",
      spec: { color: "blue", source: "demo-hub-scenario" },
    },
    expectedStatus: [201],
    expect: (result) => {
      const body = asRecord(result.body);
      const widget = asRecord(body?.widget);
      return widget !== null && typeof widget.id === "string";
    },
    success:
      "Reference Provider created a widget using only the handoff bearer token. No broker request was made after signup; the provider validates its own session store.",
    failureHint: "The broker-free widget call did not succeed.",
  });

  const inbox = await runner.inboxStep({
    id: "read-virtual-inbox",
    title: "Read the virtual human inbox",
    expect: (result) =>
      emailsFrom(result.body).some(
        (email) =>
          email.kind === "tos_acceptance" &&
          email.subject.includes("Reference Provider"),
      ),
    success: (result) =>
      `Broker Alpha's virtual inbox contains ${emailsFrom(result.body).length} disposable message(s), including the Reference Provider terms copy.`,
    failureHint:
      "The Reference Provider ToS acceptance email was missing from the virtual inbox.",
  });

  return runner.result(
    "same-broker",
    "Reference Provider signup completed with a verified broker assertion, a hash-pinned SKILL.md context, a broker-free widget call, and a ToS email in the virtual inbox.",
    inbox,
  );
}

/* ------------------------------------------------------------------------- */
/* Scenario 2: cross-broker                                                  */
/* ------------------------------------------------------------------------- */

async function patchPolicy(
  runner: ScenarioRunner,
  options: {
    id: string;
    title: string;
    body: Record<string, unknown>;
    success: string;
    failureHint: string;
    expect?: (result: JsonResult) => boolean;
  },
): Promise<JsonResult> {
  return runner.http({
    id: options.id,
    title: options.title,
    actor: "Broker Alpha",
    method: "PATCH",
    url: `${runner.config.alpha}${SESSIONS_PATH}/${encodeURIComponent(
      runner.sessionId,
    )}/policy`,
    body: options.body,
    expectedStatus: [200],
    expect: options.expect,
    success: options.success,
    failureHint: options.failureHint,
  });
}

async function runCrossBroker(
  runner: ScenarioRunner,
): Promise<ScenarioRunResult> {
  const config = runner.config;
  const { sessionId, agentId } = await runner.createSandbox();
  const federatedMint = (): Record<string, unknown> =>
    mintBody(sessionId, agentId, config.federated, "signup");

  await runner.http({
    id: "mint-before-trusting-beta",
    title: "Attempt a Federated Provider mint before trusting Beta",
    actor: "Broker Alpha",
    method: "POST",
    url: `${config.alpha}${MINT_ASSERTION_PATH}`,
    body: federatedMint(),
    expectedStatus: [403],
    expectedCode: "rp_broker_untrusted",
    success:
      "Broker Alpha fetched the Federated Provider discovery document, verified the Beta-issued attestation signature, and failed closed because Beta was not in the session's trusted_brokers list.",
    failureHint:
      "Alpha was expected to reject the Beta-attested provider before Beta was trusted.",
  });

  await patchPolicy(runner, {
    id: "trust-beta",
    title: "Add Broker Beta to trusted_brokers",
    body: { trusted_brokers: [config.beta] },
    expect: (result) => {
      const body = asRecord(result.body);
      const session = asRecord(body?.session);
      const trusted = session?.trusted_brokers;
      return Array.isArray(trusted) && trusted.includes(config.beta);
    },
    success:
      "The sandbox session now trusts Broker Beta as an attestation issuer. The trust decision is explicit per session.",
    failureHint: "Broker Alpha did not record Broker Beta as trusted.",
  });

  await patchPolicy(runner, {
    id: "switch-to-strict",
    title: "Switch the session policy to strict",
    body: { default_rp_policy: "strict" },
    expect: (result) => {
      const body = asRecord(result.body);
      const session = asRecord(body?.session);
      return session?.default_rp_policy === "strict";
    },
    success: "The session policy is now strict, which accepts broker-mode attestations only.",
    failureHint: "The strict policy was not applied.",
  });

  await runner.http({
    id: "strict-provider-mode-rejected",
    title: "Mint under strict with a provider-managed attestation",
    actor: "Broker Alpha",
    method: "POST",
    url: `${config.alpha}${MINT_ASSERTION_PATH}`,
    body: federatedMint(),
    expectedStatus: [403],
    expectedCode: "rp_attestation_mode_not_allowed",
    success:
      "Broker Alpha failed closed with rp_attestation_mode_not_allowed because the Federated Provider uses a provider-managed attestation and the session is strict.",
    failureHint: "The strict policy was expected to reject provider-mode attestation.",
  });

  await patchPolicy(runner, {
    id: "switch-back-to-verify",
    title: "Switch the session policy back to verify",
    body: { default_rp_policy: "verify" },
    expect: (result) => {
      const body = asRecord(result.body);
      const session = asRecord(body?.session);
      return session?.default_rp_policy === "verify";
    },
    success:
      "The session policy is verify again, which trusts a verified attestation from any trusted broker.",
    failureHint: "The verify policy was not restored.",
  });

  const minted = await runner.http({
    id: "mint-via-beta-jwks",
    title: "Mint through the trusted Beta attestation",
    actor: "Broker Alpha",
    method: "POST",
    url: `${config.alpha}${MINT_ASSERTION_PATH}`,
    body: federatedMint(),
    expectedStatus: [200],
    expect: (result) => {
      const body = asRecord(result.body);
      const summary = asRecord(body?.attestation_summary);
      return (
        body !== null &&
        typeof body.assertion === "string" &&
        summary !== null &&
        summary.verified === true &&
        summary.issuer === config.beta &&
        summary.mode === "provider" &&
        summary.status === "active"
      );
    },
    jwtFrom: (result) =>
      asString(asRecord(result.body)?.assertion) ?? undefined,
    success: (result) => {
      const body = asRecord(result.body);
      const summary = asRecord(body?.attestation_summary);
      return `Broker Alpha verified the Federated Provider attestation against Broker Beta's JWKS (jti ${asString(summary?.jti) ?? "unknown"}) and signed a Contract A assertion.`;
    },
    failureHint:
      "Broker Alpha did not accept the Beta-attested Federated Provider under verify.",
  });
  const mintRecord = requestRecord(minted.body, "cross-broker mint");
  const assertion = requiredString(mintRecord, "assertion");

  const signup = await runner.http({
    id: "federated-signup",
    title: "Sign up with the Federated Provider",
    actor: "Federated Provider",
    method: "POST",
    url: `${config.federated}/api/signup/agent`,
    headers: { authorization: `Bearer ${assertion}` },
    body: {},
    expectedStatus: [201],
    expect: (result) => {
      const body = asRecord(result.body);
      return (
        body !== null &&
        body.verified === true &&
        typeof body.signup_token === "string" &&
        typeof body.rp_attestation === "string"
      );
    },
    success:
      "Federated Provider verified Alpha's assertion, signed a Contract E receipt with its Beta-attested key, returned a session handoff, and queued the receipt for Alpha.",
    failureHint: "The Federated Provider rejected the cross-broker signup.",
  });
  const signupRecord = requestRecord(signup.body, "Federated Provider signup");
  const signupToken = requiredString(signupRecord, "signup_token");
  const rpAttestation = requiredString(signupRecord, "rp_attestation");

  await runner.http({
    id: "alpha-ingests-beta-receipt",
    title: "Post the Beta-attested receipt to Broker Alpha",
    actor: "Broker Alpha",
    method: "POST",
    url: `${config.alpha}${SIGNUP_RECEIPT_PATH}`,
    body: { signup_token: signupToken, rp_attestation: rpAttestation },
    expectedStatus: [201, 200],
    expect: (result) => {
      const body = asRecord(result.body);
      return (
        body !== null &&
        typeof body.receipt_jti === "string" &&
        body.receipt_jti.startsWith("srp_") &&
        typeof body.attestation_jti === "string"
      );
    },
    success: (result) => {
      const body = asRecord(result.body);
      const duplicate = body?.duplicate === true ? "idempotent replay" : "new receipt";
      return `Broker Alpha accepted the Beta-attested Contract F receipt ${asString(body?.receipt_jti) ?? ""} (${duplicate}, attestation ${asString(body?.attestation_jti) ?? "unknown"}).`;
    },
    failureHint:
      "Broker Alpha did not ingest the Beta-attested Federated Provider receipt.",
  });

  const inbox = await runner.quietInbox();
  return runner.result(
    "cross-broker",
    "Broker Alpha failed closed before trusting Beta, enforced broker-mode attestation under strict, then accepted a Federated Provider signup and ingested its Beta-attested receipt.",
    inbox,
  );
}

/* ------------------------------------------------------------------------- */
/* Scenario 3: unverified-policy                                             */
/* ------------------------------------------------------------------------- */

async function runUnverifiedPolicy(
  runner: ScenarioRunner,
): Promise<ScenarioRunResult> {
  const config = runner.config;
  const { sessionId, agentId } = await runner.createSandbox();
  const unverifiedMint = (): Record<string, unknown> =>
    mintBody(sessionId, agentId, config.unverified, "signup");

  await patchPolicy(runner, {
    id: "policy-verify",
    title: "Set policy: verify",
    body: { default_rp_policy: "verify" },
    success: "The session requires a verified attestation for every provider.",
    failureHint: "The verify policy was not applied.",
  });

  await runner.http({
    id: "verify-rejects-unverified",
    title: "Mint under verify against the Unverified Provider",
    actor: "Broker Alpha",
    method: "POST",
    url: `${config.alpha}${MINT_ASSERTION_PATH}`,
    body: unverifiedMint(),
    expectedStatus: [403],
    expectedCode: "rp_unverified",
    success:
      "Broker Alpha failed closed with rp_unverified because the Unverified Provider publishes no attestation and the policy requires one.",
    failureHint: "The verify policy was expected to reject the unverified provider.",
  });

  await patchPolicy(runner, {
    id: "policy-strict",
    title: "Set policy: strict",
    body: { default_rp_policy: "strict" },
    success: "The session now requires a broker-mode attestation.",
    failureHint: "The strict policy was not applied.",
  });

  await runner.http({
    id: "strict-rejects-unverified",
    title: "Mint under strict against the Unverified Provider",
    actor: "Broker Alpha",
    method: "POST",
    url: `${config.alpha}${MINT_ASSERTION_PATH}`,
    body: unverifiedMint(),
    expectedStatus: [403],
    expectedCode: "rp_unverified",
    success:
      "Broker Alpha failed closed with rp_unverified under strict as well; a provider with no attestation cannot satisfy either attestation-required policy.",
    failureHint: "The strict policy was expected to reject the unverified provider.",
  });

  await patchPolicy(runner, {
    id: "policy-no-verify",
    title: "Set policy: no_verify",
    body: { default_rp_policy: "no_verify" },
    success: "The session now permits providers without an attestation.",
    failureHint: "The no_verify policy was not applied.",
  });

  const minted = await runner.http({
    id: "no-verify-mints-unverified",
    title: "Mint under no_verify for the Unverified Provider",
    actor: "Broker Alpha",
    method: "POST",
    url: `${config.alpha}${MINT_ASSERTION_PATH}`,
    body: unverifiedMint(),
    expectedStatus: [200],
    expect: (result) => {
      const body = asRecord(result.body);
      const summary = asRecord(body?.attestation_summary);
      return (
        body !== null &&
        typeof body.assertion === "string" &&
        summary !== null &&
        summary.required === false &&
        summary.present === false
      );
    },
    jwtFrom: (result) =>
      asString(asRecord(result.body)?.assertion) ?? undefined,
    success:
      "Broker Alpha signed an assertion under no_verify without an attestation, and still recorded the Terms of Service acceptance in the virtual inbox.",
    failureHint: "The no_verify policy did not mint for the unverified provider.",
  });
  const mintRecord = requestRecord(minted.body, "unverified mint");
  const assertion = requiredString(mintRecord, "assertion");

  await runner.http({
    id: "unverified-signup",
    title: "Sign up with the Unverified Provider",
    actor: "Unverified Provider",
    method: "POST",
    url: `${config.unverified}/api/signup/agent`,
    headers: { authorization: `Bearer ${assertion}` },
    body: {},
    expectedStatus: [201],
    expect: (result) => {
      const body = asRecord(result.body);
      return (
        body !== null &&
        body.verified === false &&
        body.resolution === "created" &&
        asRecord(body.credential) !== null
      );
    },
    success:
      "Unverified Provider created a demo account and returned a one-time credential. The response explicitly reports verified:false, with no receipt and no broker account.",
    failureHint: "The Unverified Provider rejected the no_verify assertion.",
  });

  await patchPolicy(runner, {
    id: "policy-blocked",
    title: "Set policy: blocked",
    body: { default_rp_policy: "blocked" },
    success: "The session now blocks the provider before any attestation or terms work.",
    failureHint: "The blocked policy was not applied.",
  });

  await runner.http({
    id: "blocked-rejects-unverified",
    title: "Mint under blocked against the Unverified Provider",
    actor: "Broker Alpha",
    method: "POST",
    url: `${config.alpha}${MINT_ASSERTION_PATH}`,
    body: unverifiedMint(),
    expectedStatus: [403],
    expectedCode: "rp_blocked",
    success:
      "Broker Alpha failed closed with rp_blocked before contacting the provider or writing a terms acceptance.",
    failureHint: "The blocked policy was expected to refuse the provider.",
  });

  const inbox = await runner.inboxStep({
    id: "no-verify-tos-email",
    title: "Confirm the no_verify ToS email",
    expect: (result) => {
      const tosEmails = emailsFrom(result.body).filter(
        (email) => email.kind === "tos_acceptance",
      );
      return (
        tosEmails.length === 1 &&
        tosEmails[0]?.subject.includes("Unverified Provider") === true
      );
    },
    success:
      "The virtual inbox contains exactly one ToS acceptance email, created by the successful no_verify mint. The earlier verify, strict, and blocked attempts logged no acceptance.",
    failureHint:
      "The virtual inbox did not contain exactly one Unverified Provider ToS email.",
  });

  return runner.result(
    "unverified-policy",
    "The same sandbox session exercised verify, strict, no_verify, and blocked: attestation policies failed closed, no_verify created an unverified account, and blocked refused the provider.",
    inbox,
  );
}

/* ------------------------------------------------------------------------- */
/* Scenario 4: day2-lifecycle                                                */
/* ------------------------------------------------------------------------- */

async function resetReferenceDemoConfig(config: HubConfig): Promise<void> {
  try {
    await safePost(
      `${config.reference}${DEMO_CONFIG_PATH}`,
      { reset: true },
      {
        headers: adminHeaders(config),
        allowLoopback: config.allowLoopback,
        timeoutMs: OUTBOUND_TIMEOUT_MS,
      },
    );
  } catch {
    // Best-effort cleanup only. The explicit reset step is traced on success.
  }
}

async function runDay2Lifecycle(
  runner: ScenarioRunner,
): Promise<ScenarioRunResult> {
  const config = runner.config;
  const { sessionId, agentId } = await runner.createSandbox();
  const demoSessionHeaders = { "x-demo-session": sessionId };
  let resetDone = false;

  try {
    const signupMint = await runner.http({
      id: "mint-day2-signup",
      title: "Mint the initial signup assertion",
      actor: "Broker Alpha",
      method: "POST",
      url: `${config.alpha}${MINT_ASSERTION_PATH}`,
      body: mintBody(sessionId, agentId, config.reference, "signup"),
      expectedStatus: [200],
      jwtFrom: (result) =>
        asString(asRecord(result.body)?.assertion) ?? undefined,
      success: describeMint,
      failureHint: "The initial Reference Provider signup assertion failed.",
    });
    const signupAssertion = requiredString(
      requestRecord(signupMint.body, "signup mint"),
      "assertion",
    );

    await runner.http({
      id: "reference-signup",
      title: "Create the Reference Provider account",
      actor: "Reference Provider",
      method: "POST",
      url: `${config.reference}/api/signup/agent`,
      headers: { authorization: `Bearer ${signupAssertion}` },
      body: {},
      expectedStatus: [201],
      expect: (result) => asRecord(result.body)?.verified === true,
      success:
        "Reference Provider created the demo account that Day-2 login will use.",
      failureHint: "The Day-2 account could not be created.",
    });

    const loginMint = await runner.http({
      id: "mint-first-login",
      title: "Mint the first Day-2 login assertion",
      actor: "Broker Alpha",
      method: "POST",
      url: `${config.alpha}${MINT_ASSERTION_PATH}`,
      body: mintBody(sessionId, agentId, config.reference, "login"),
      expectedStatus: [200],
      jwtFrom: (result) =>
        asString(asRecord(result.body)?.assertion) ?? undefined,
      success: describeMint,
      failureHint: "The first Day-2 login assertion failed.",
    });
    const firstLoginAssertion = requiredString(
      requestRecord(loginMint.body, "login mint"),
      "assertion",
    );

    await runner.http({
      id: "day2-login",
      title: "Log in with the fresh login assertion",
      actor: "Reference Provider",
      method: "POST",
      url: `${config.reference}/api/login/agent`,
      headers: { authorization: `Bearer ${firstLoginAssertion}` },
      body: {},
      expectedStatus: [200],
      expect: (result) => asRecord(result.body)?.handoff !== undefined,
      success:
        "Reference Provider accepted the login assertion, issued a new session, and returned a fresh handoff. The login jti is now consumed.",
      failureHint: "The first Day-2 login did not succeed.",
    });

    await runner.http({
      id: "replay-exact-login-jwt",
      title: "Replay the exact same login JWT",
      actor: "Reference Provider",
      method: "POST",
      url: `${config.reference}/api/login/agent`,
      headers: { authorization: `Bearer ${firstLoginAssertion}` },
      body: {},
      expectedStatus: [409],
      expectedCode: "assertion_replayed",
      success:
        "Reference Provider rejected the reused jti with assertion_replayed. Login assertions are strictly single-use.",
      failureHint: "The replayed login assertion was expected to be rejected.",
    });

    await runner.http({
      id: "bump-terms-for-session",
      title: "Bump the Reference Provider terms for this demo session",
      actor: "Reference Provider",
      method: "POST",
      url: `${config.reference}${DEMO_CONFIG_PATH}`,
      headers: adminHeaders(config),
      body: { terms_version: BUMPED_TERMS_VERSION, session: sessionId },
      expectedStatus: [200],
      expect: (result) =>
        asRecord(result.body)?.terms_version === BUMPED_TERMS_VERSION,
      success:
        "Reference Provider published a session-scoped terms version. Other demo sessions keep the default terms.",
      failureHint: "The session-scoped terms bump was not applied.",
    });

    const staleMint = await runner.http({
      id: "mint-with-stale-terms",
      title: "Mint a login assertion before adapting to the new terms",
      actor: "Broker Alpha",
      method: "POST",
      url: `${config.alpha}${MINT_ASSERTION_PATH}`,
      body: mintBody(sessionId, agentId, config.reference, "login"),
      expectedStatus: [200],
      jwtFrom: (result) =>
        asString(asRecord(result.body)?.assertion) ?? undefined,
      success:
        "Broker Alpha hashed the provider's default terms and signed a login assertion that still carries the removed terms hash.",
      failureHint: "Broker Alpha could not mint the stale-terms login assertion.",
    });
    const staleAssertion = requiredString(
      requestRecord(staleMint.body, "stale-terms mint"),
      "assertion",
    );

    await runner.http({
      id: "login-requires-terms-reacceptance",
      title: "Attempt login with the stale terms hash",
      actor: "Reference Provider",
      method: "POST",
      url: `${config.reference}/api/login/agent`,
      headers: {
        ...demoSessionHeaders,
        authorization: `Bearer ${staleAssertion}`,
      },
      body: {},
      expectedStatus: [409],
      expectedCode: "terms_reacceptance_required",
      success:
        "Reference Provider rejected the stale terms hash with terms_reacceptance_required and named the new expected version.",
      failureHint: "The stale-terms login was expected to require reacceptance.",
    });

    const reminted = await runner.http({
      id: "mint-with-session-terms",
      title: "Re-mint with the session terms override",
      actor: "Broker Alpha",
      method: "POST",
      url: `${config.alpha}${MINT_ASSERTION_PATH}`,
      body: mintBody(sessionId, agentId, config.reference, "login", {
        override_terms_url: `${config.reference}/terms?session=${encodeURIComponent(
          sessionId,
        )}`,
      }),
      expectedStatus: [200],
      expect: (result) => {
        const body = asRecord(result.body);
        const claims = asRecord(body?.decoded_claims);
        const delegation = asRecord(claims?.delegation);
        const tosUrl = asString(delegation?.accepted_rp_tos_url);
        return tosUrl !== null && tosUrl.includes(`session=${sessionId}`);
      },
      jwtFrom: (result) =>
        asString(asRecord(result.body)?.assertion) ?? undefined,
      success:
        "Broker Alpha fetched the session-scoped terms URL, hashed the new bytes, and signed a login assertion carrying the exact accepted terms URL and hash.",
      failureHint:
        "The terms-override login assertion did not pin the session terms URL.",
    });
    const remintedAssertion = requiredString(
      requestRecord(reminted.body, "terms mint"),
      "assertion",
    );

    await runner.http({
      id: "login-after-terms-reacceptance",
      title: "Log in with the reaccepted session terms",
      actor: "Reference Provider",
      method: "POST",
      url: `${config.reference}/api/login/agent`,
      headers: {
        ...demoSessionHeaders,
        authorization: `Bearer ${remintedAssertion}`,
      },
      body: {},
      expectedStatus: [200],
      success:
        "Reference Provider accepted the updated terms hash and issued a new Day-2 session.",
      failureHint: "The terms-reacceptance login did not succeed.",
    });

    await runner.http({
      id: "enable-step-up",
      title: "Require human step-up on the next login",
      actor: "Reference Provider",
      method: "POST",
      url: `${config.reference}${DEMO_CONFIG_PATH}`,
      headers: adminHeaders(config),
      body: { step_up_required: true },
      expectedStatus: [200],
      expect: (result) => asRecord(result.body)?.step_up_required === true,
      success:
        "Reference Provider enabled the step-up gate for subsequent Day-2 logins.",
      failureHint: "The step-up toggle was not applied.",
    });

    const stepUpMint = await runner.http({
      id: "mint-step-up-login",
      title: "Mint a login assertion for the step-up gate",
      actor: "Broker Alpha",
      method: "POST",
      url: `${config.alpha}${MINT_ASSERTION_PATH}`,
      body: mintBody(sessionId, agentId, config.reference, "login", {
        override_terms_url: `${config.reference}/terms?session=${encodeURIComponent(
          sessionId,
        )}`,
      }),
      expectedStatus: [200],
      jwtFrom: (result) =>
        asString(asRecord(result.body)?.assertion) ?? undefined,
      success: describeMint,
      failureHint: "The step-up login assertion could not be minted.",
    });
    const stepUpAssertion = requiredString(
      requestRecord(stepUpMint.body, "step-up mint"),
      "assertion",
    );
    const stepUpHeaders = {
      ...demoSessionHeaders,
      "x-demo-step-up": "1",
    };

    const humanAction = await runner.http({
      id: "login-requires-human-action",
      title: "Log in while step-up is required",
      actor: "Reference Provider",
      method: "POST",
      url: `${config.reference}/api/login/agent`,
      headers: { ...stepUpHeaders, authorization: `Bearer ${stepUpAssertion}` },
      body: {},
      expectedStatus: [202],
      expect: (result) => {
        const body = asRecord(result.body);
        return (
          body?.error === "human_action_required" &&
          typeof body.approval_id === "string" &&
          typeof body.verification_url === "string"
        );
      },
      success:
        "Reference Provider returned 202 human_action_required with a pending approval id and verification URL. The login assertion was not consumed.",
      failureHint: "The step-up login was expected to require human action.",
    });
    const humanActionBody = requestRecord(humanAction.body, "human action");
    const approvalUrl = requiredString(humanActionBody, "verification_url");
    requiredString(humanActionBody, "approval_id");

    await runner.http({
      id: "open-approval-page",
      title: "Open the human approval page",
      actor: "Reference Provider",
      method: "GET",
      url: approvalUrl,
      accept: "text/html",
      expectedStatus: [200],
      success:
        "The approval page rendered a pending human decision for the agent login.",
      failureHint: "The approval page did not render.",
    });

    await runner.http({
      id: "approve-login",
      title: "Approve the pending login as the simulated human",
      actor: "Reference Provider",
      method: "POST",
      url: approvalUrl,
      body: { action: "approve" },
      expectedStatus: [200],
      expect: (result) => asRecord(result.body)?.status === "approved",
      success:
        "Reference Provider recorded the human approval. The original login assertion remains retryable.",
      failureHint: "The human approval decision was not recorded.",
    });

    await runner.http({
      id: "retry-same-login-jwt",
      title: "Retry the same login JWT after approval",
      actor: "Reference Provider",
      method: "POST",
      url: `${config.reference}/api/login/agent`,
      headers: { ...stepUpHeaders, authorization: `Bearer ${stepUpAssertion}` },
      body: {},
      expectedStatus: [200],
      success:
        "Reference Provider issued the Day-2 session on the retried assertion. The same login JWT now succeeds because 202 responses do not consume it.",
      failureHint: "The approved login assertion did not succeed on retry.",
    });

    await runner.http({
      id: "reset-provider-demo-config",
      title: "Reset Reference Provider demo configuration",
      actor: "Reference Provider",
      method: "POST",
      url: `${config.reference}${DEMO_CONFIG_PATH}`,
      headers: adminHeaders(config),
      body: { reset: true },
      expectedStatus: [200],
      success:
        "Reference Provider cleared the session terms override and the step-up toggle for later runs.",
      failureHint: "The provider demo configuration was not reset.",
    });
    resetDone = true;

    const inbox = await runner.quietInbox();
    return runner.result(
      "day2-lifecycle",
      "Day-2 login, replay rejection, session-scoped terms reacceptance, human step-up approval, and reuse of the same login assertion all behaved as specified.",
      inbox,
    );
  } finally {
    if (!resetDone) await resetReferenceDemoConfig(config);
  }
}

/* ------------------------------------------------------------------------- */
/* Scenario 5: abuse-kill-switch                                              */
/* ------------------------------------------------------------------------- */

async function runAbuseKillSwitch(
  runner: ScenarioRunner,
): Promise<ScenarioRunResult> {
  const config = runner.config;
  const { sessionId, agentId } = await runner.createSandbox();

  const minted = await runner.http({
    id: "mint-signup-assertion",
    title: "Mint a signup assertion for the Reference Provider",
    actor: "Broker Alpha",
    method: "POST",
    url: `${config.alpha}${MINT_ASSERTION_PATH}`,
    body: mintBody(sessionId, agentId, config.reference, "signup"),
    expectedStatus: [200],
    jwtFrom: (result) =>
      asString(asRecord(result.body)?.assertion) ?? undefined,
    success: describeMint,
    failureHint: "The abuse-scenario signup assertion failed.",
  });
  const assertion = requiredString(
    requestRecord(minted.body, "abuse mint"),
    "assertion",
  );

  await runner.http({
    id: "reference-signup",
    title: "Create the Reference Provider account",
    actor: "Reference Provider",
    method: "POST",
    url: `${config.reference}/api/signup/agent`,
    headers: { authorization: `Bearer ${assertion}` },
    body: {},
    expectedStatus: [201],
    expect: (result) => asRecord(result.body)?.verified === true,
    success:
      "Reference Provider created the demo account whose agent will be reported.",
    failureHint: "The abuse-scenario account could not be created.",
  });

  await runner.http({
    id: "report-abuse",
    title: "Send a signed Contract D.2 abuse report",
    actor: "Reference Provider",
    method: "POST",
    url: `${config.reference}${DEMO_ABUSE_PATH}`,
    headers: adminHeaders(config),
    body: {
      agent_id: agentId,
      reason:
        "Hub scenario: simulated authenticated abuse report for the sandbox agent.",
    },
    expectedStatus: [201, 200],
    expect: (result) => {
      const body = asRecord(result.body);
      return (
        body !== null &&
        body.ok === true &&
        body.suspended === true &&
        typeof body.jti === "string"
      );
    },
    success: (result) => {
      const body = asRecord(result.body);
      return `Reference Provider signed an abuse report and Broker Alpha accepted it (jti ${asString(body?.jti) ?? "unknown"}). The sandbox agent is now suspended.`;
    },
    failureHint: "Broker Alpha did not accept the abuse report.",
  });

  await runner.http({
    id: "mint-after-suspension",
    title: "Attempt another mint after suspension",
    actor: "Broker Alpha",
    method: "POST",
    url: `${config.alpha}${MINT_ASSERTION_PATH}`,
    body: mintBody(sessionId, agentId, config.reference, "signup"),
    expectedStatus: [403],
    expectedCode: "agent_suspended",
    success:
      "Broker Alpha rejected the suspended agent with agent_suspended before any discovery, attestation, or terms work.",
    failureHint: "The suspended sandbox agent was expected to be blocked.",
  });

  const inbox = await runner.inboxStep({
    id: "read-suspension-email",
    title: "Read the suspension notice in the virtual inbox",
    expect: (result) =>
      emailsFrom(result.body).some(
        (email) =>
          email.kind === "abuse_suspension" &&
          email.subject.includes("agent suspended"),
      ),
    success:
      "Broker Alpha wrote the abuse suspension notice to the virtual inbox, addressed to the suspended sandbox agent.",
    failureHint:
      "The abuse suspension notice was missing from the virtual inbox.",
  });

  return runner.result(
    "abuse-kill-switch",
    "Reference Provider sent a signed abuse report, Broker Alpha suspended the agent, and the next mint failed closed with agent_suspended.",
    inbox,
  );
}

/* ------------------------------------------------------------------------- */
/* Entry point                                                               */
/* ------------------------------------------------------------------------- */

/** Executes one scenario end to end with real HTTP requests. */
export async function runScenario(
  config: HubConfig,
  scenario: ScenarioId,
): Promise<ScenarioRunResult> {
  const runner = new ScenarioRunner(config);
  try {
    switch (scenario) {
      case "same-broker":
        return await runSameBroker(runner);
      case "cross-broker":
        return await runCrossBroker(runner);
      case "unverified-policy":
        return await runUnverifiedPolicy(runner);
      case "day2-lifecycle":
        return await runDay2Lifecycle(runner);
      case "abuse-kill-switch":
        return await runAbuseKillSwitch(runner);
    }
  } catch (error) {
    return runner.failure(scenario, error);
  }
}
