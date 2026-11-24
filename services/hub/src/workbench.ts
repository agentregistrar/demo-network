/**
 * Provider Integration Workbench APIs.
 *
 * The Workbench is a stateless set of Hub routes that help a prospective
 * provider validate its discovery document, mint genuine Contract A vectors
 * through the sandbox brokers, run an SSRF-safe live conformance probe, and
 * proxy the 24-hour ephemeral-provider onboarding and sandbox MCP flows.
 *
 * Every user-supplied URL passes through `assertSafeUrl` and every outbound
 * request uses `safeFetch`/`safePost` with the Hub's loopback policy. No
 * private relying-party key is accepted or transmitted: key binding forwards
 * only `kid`, `public_key_x`, and a proof-of-possession JWT.
 */
import { Hono, type Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { z } from "zod";

import {
  AgentHandoffSchema,
  AgentSignupDiscoverySchema,
  AttestationSourceDocumentSchema,
  KEY_POP_TYP,
  RECEIPT_JTI_PATTERN,
  RECEIPT_TYP,
  assertSafeUrl,
  decodeJwtUnverified,
  isLoopbackHost,
  safeFetch,
  safePost,
  sha256Prefixed,
  type AgentSignupDiscovery,
} from "@demo-network/shared-protocol";
import { apiError, jsonNoStore } from "@demo-network/demo-ui";

import type { HubConfig } from "./config.ts";

const DISCOVERY_PATH = "/.well-known/agent-signup.json";
const SESSION_PATH = "/api/sandbox/sessions";
const MINT_PATH = "/api/sandbox/mint-assertion";
const PROVIDERS_PATH = "/api/sandbox/providers";
const MCP_TOKEN_PATH = "/api/sandbox/mcp-token";
const OUTBOUND_TIMEOUT_MS = 8_000;
const MAX_BODY_PREVIEW = 1_600;
const DEFAULT_LOCAL_ENDPOINT = "http://localhost:3000";

/** The nine Workbench assertion vectors, in UI order. */
export const WORKBENCH_VECTORS = [
  "signup",
  "login",
  "expired",
  "wrong_aud",
  "untrusted_issuer_beta",
  "wrong_tos_hash",
  "stale_tos_version",
  "wrong_purpose",
  "replay_jti",
] as const;

export type WorkbenchVector = (typeof WORKBENCH_VECTORS)[number];

type NegativeVector =
  | "none"
  | "expired"
  | "wrong_aud"
  | "wrong_tos_hash"
  | "stale_tos_version"
  | "wrong_purpose";

interface VectorSpec {
  purpose: "signup" | "login";
  negative: NegativeVector;
  probePath: string;
  expectedStatus: readonly number[];
  expectedReplayStatus?: readonly number[];
}

const VECTOR_SPECS: Record<WorkbenchVector, VectorSpec> = {
  signup: {
    purpose: "signup",
    negative: "none",
    probePath: `${DEFAULT_LOCAL_ENDPOINT}/api/signup/agent`,
    expectedStatus: [200, 201],
  },
  login: {
    purpose: "login",
    negative: "none",
    probePath: `${DEFAULT_LOCAL_ENDPOINT}/api/login/agent`,
    expectedStatus: [200],
  },
  expired: {
    purpose: "signup",
    negative: "expired",
    probePath: `${DEFAULT_LOCAL_ENDPOINT}/api/signup/agent`,
    expectedStatus: [400, 401],
  },
  wrong_aud: {
    purpose: "signup",
    negative: "wrong_aud",
    probePath: `${DEFAULT_LOCAL_ENDPOINT}/api/signup/agent`,
    expectedStatus: [400, 401],
  },
  untrusted_issuer_beta: {
    purpose: "signup",
    negative: "none",
    probePath: `${DEFAULT_LOCAL_ENDPOINT}/api/signup/agent`,
    expectedStatus: [400, 401, 403],
  },
  wrong_tos_hash: {
    purpose: "signup",
    negative: "wrong_tos_hash",
    probePath: `${DEFAULT_LOCAL_ENDPOINT}/api/signup/agent`,
    expectedStatus: [400, 403, 409],
  },
  stale_tos_version: {
    purpose: "signup",
    negative: "stale_tos_version",
    probePath: `${DEFAULT_LOCAL_ENDPOINT}/api/signup/agent`,
    // Contract A only requires the RP to check accepted_rp_tos_url (and MAY
    // check the hash). A stale accepted_rp_tos_version alone is not a
    // mandatory signup failure when the URL and hash still match, so both a
    // deliberate rejection and a conformant acceptance are meaningful.
    expectedStatus: [200, 201, 400, 403, 409],
  },
  wrong_purpose: {
    purpose: "signup",
    negative: "wrong_purpose",
    probePath: `${DEFAULT_LOCAL_ENDPOINT}/api/signup/agent`,
    expectedStatus: [400, 401],
  },
  replay_jti: {
    purpose: "login",
    negative: "none",
    probePath: `${DEFAULT_LOCAL_ENDPOINT}/api/login/agent`,
    expectedStatus: [200],
    expectedReplayStatus: [400, 401, 403, 409],
  },
};

const ValidateDiscoveryBodySchema = z
  .object({
    url: z.string().min(1).max(2_048).optional(),
    discovery_json: z.string().min(1).max(262_144).optional(),
  })
  .strict()
  .refine(
    (value) =>
      (value.url === undefined) !== (value.discovery_json === undefined),
    { message: "Provide exactly one of `url` or `discovery_json`." },
  );

const MintVectorBodySchema = z
  .object({
    audience: z
      .string()
      .min(1)
      .max(256)
      .refine((value) => !/\s/.test(value), {
        message: "`audience` must be whitespace-free.",
      }),
    target_url: z.string().min(1).max(2_048).optional(),
    terms_url: z.string().min(1).max(2_048).optional(),
    terms_hash: z
      .string()
      .regex(/^sha256:[0-9a-f]{64}$/, "must be sha256:<64 lowercase hex>")
      .optional(),
    terms_version: z.string().min(1).max(128).optional(),
    vector: z.enum(WORKBENCH_VECTORS),
    execute_live: z.boolean().optional(),
  })
  .strict();

const CreateEphemeralProviderBodySchema = z
  .object({
    name: z.string().min(1).max(128),
    origin: z.string().min(1).max(2_048),
    audience: z.string().min(1).max(256),
    attestation_mode: z.enum(["broker", "provider"]).optional(),
  })
  .strict();

const BindEphemeralKeyBodySchema = z
  .object({
    kid: z.string().min(1).max(64),
    public_key_x: z.string().min(1).max(128),
    pop_jwt: z.string().min(1).max(16_384),
  })
  .strict();

const GenerateTestKeyBodySchema = z
  .object({
    origin: z.string().min(1).max(2_048).optional(),
    kid: z
      .string()
      .min(1)
      .max(64)
      .regex(/^[A-Za-z0-9._-]+$/)
      .optional(),
  })
  .strict();

const McpTokenBodySchema = z
  .object({
    session_id: z.string().min(1).max(128).optional(),
    agent_id: z.string().min(1).max(128).optional(),
  })
  .strict();

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

class WorkbenchError extends Error {
  readonly status: 400 | 502;
  readonly code: string;
  readonly extra: Record<string, unknown>;

  constructor(
    status: 400 | 502,
    code: string,
    message: string,
    extra: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "WorkbenchError";
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return isRecord(value) ? value : null;
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

function errorMessage(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(0, 300);
}

function parseJsonText(text: string): unknown {
  if (text.trim() === "") return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

function bodyPreview(text: string): string {
  if (text.length <= MAX_BODY_PREVIEW) return text;
  return `${text.slice(0, MAX_BODY_PREVIEW)}… (${text.length} characters)`;
}

function schemaIssues(error: z.ZodError): Array<{ path: string; message: string }> {
  return error.issues.slice(0, 24).map((issue) => ({
    path: issue.path.length === 0 ? "(root)" : issue.path.join("."),
    message: issue.message,
  }));
}

async function readJsonObject(
  c: Context,
): Promise<Record<string, unknown> | null> {
  let value: unknown;
  try {
    value = await c.req.json();
  } catch {
    return null;
  }
  return isRecord(value) ? value : null;
}

async function readOptionalJsonObject(
  c: Context,
): Promise<Record<string, unknown> | null> {
  const text = await c.req.text();
  if (text.trim() === "") return {};
  try {
    const value = JSON.parse(text) as unknown;
    return isRecord(value) ? value : null;
  } catch {
    return null;
  }
}

function workbenchFailure(c: Context, error: unknown): Response {
  if (error instanceof WorkbenchError) {
    return apiError(c, error.code, error.message, error.status, error.extra);
  }
  console.error(
    "[hub] workbench_error",
    error instanceof Error ? error.message : String(error),
  );
  return apiError(c, "internal_error", "An unexpected error occurred.", 500);
}

interface UpstreamResult {
  status: number;
  text: string;
  body: unknown;
}

async function sendJson(
  config: HubConfig,
  method: "POST" | "PATCH",
  url: string,
  body: unknown,
): Promise<UpstreamResult> {
  const response = await safeFetch(url, {
    method,
    headers: {
      accept: "application/json",
      "content-type": "application/json",
    },
    body: JSON.stringify(body),
    allowLoopback: config.allowLoopback,
    timeoutMs: OUTBOUND_TIMEOUT_MS,
  });
  return {
    status: response.status,
    text: response.bodyText,
    body: parseJsonText(response.bodyText),
  };
}

async function postJson(
  config: HubConfig,
  url: string,
  body: unknown,
): Promise<UpstreamResult> {
  const response = await safePost(url, body, {
    headers: { accept: "application/json" },
    allowLoopback: config.allowLoopback,
    timeoutMs: OUTBOUND_TIMEOUT_MS,
  });
  return {
    status: response.status,
    text: response.bodyText,
    body: parseJsonText(response.bodyText),
  };
}

function upstreamBody(result: UpstreamResult): unknown {
  return result.body ?? bodyPreview(result.text);
}

/* ------------------------------------------------------------------------- */
/* Discovery validation                                                      */
/* ------------------------------------------------------------------------- */

interface TermsCheck {
  url: string;
  version: string;
  sha256: string | null;
  bytes: number | null;
  fetched: boolean;
  error: string | null;
}

interface AttestationCheck {
  mode: string | null;
  uri: string | null;
  present: boolean;
  verified: false;
  signature_checked: false;
  fetched: boolean;
  typ?: string | null;
  jti?: string | null;
  iss?: string | null;
  expires_at?: number | null;
  status?: string | null;
  error: string | null;
}

function schemaWarnings(
  discovery: AgentSignupDiscovery,
  alphaListed: boolean,
  config: HubConfig,
): string[] {
  const warnings: string[] = [];
  if (!alphaListed) {
    warnings.push(
      `Sandbox Broker Alpha (${config.alpha}) is not in issuer_allowlist; Alpha-minted assertions will be rejected.`,
    );
  }
  if (discovery.attestation === undefined) {
    warnings.push(
      "No attestation source is published; a broker using the verify or strict policy will reject this provider.",
    );
  }
  if (discovery.endpoints.agent_login === undefined) {
    warnings.push(
      "No endpoints.agent_login is published; Day-2 login cannot be exercised.",
    );
  }
  if (discovery.provider_url === undefined) {
    warnings.push(
      "No provider_url is published; humans and agents have no canonical landing page to inspect.",
    );
  }
  return warnings;
}

function schemaTips(
  discovery: AgentSignupDiscovery,
  alphaListed: boolean,
  config: HubConfig,
): string[] {
  const tips: string[] = [
    `Serve this document at <origin>${DISCOVERY_PATH} with Content-Type application/json.`,
    "Accept the exact bytes you serve from terms.url; the broker hashes the response body for Contract A.",
    "Keep `tos:accept` in required_scopes and verify that hash before creating any account.",
  ];
  if (!alphaListed) {
    tips.push(
      `Add ${config.alpha} to issuer_allowlist to test assertions minted by Sandbox Broker Alpha.`,
    );
  }
  if (discovery.attestation === undefined) {
    tips.push(
      "Add a Contract G attestation source, or test only with a no_verify sandbox session until it is ready.",
    );
  }
  tips.push(
    "For production, add https://agentregistrar.dev to issuer_allowlist and register in the real Provider Portal.",
  );
  return tips;
}

async function checkTerms(
  config: HubConfig,
  discovery: AgentSignupDiscovery,
): Promise<TermsCheck> {
  const base: TermsCheck = {
    url: discovery.terms.url,
    version: discovery.terms.version,
    sha256: null,
    bytes: null,
    fetched: false,
    error: null,
  };

  let response;
  try {
    response = await safeFetch(discovery.terms.url, {
      headers: { accept: "text/plain, text/html;q=0.9, */*;q=0.8" },
      allowLoopback: config.allowLoopback,
      timeoutMs: OUTBOUND_TIMEOUT_MS,
    });
  } catch {
    return { ...base, error: "The terms document is unreachable." };
  }
  if (!response.ok) {
    return {
      ...base,
      error: `The terms document returned HTTP ${response.status}.`,
    };
  }

  return {
    ...base,
    fetched: true,
    sha256: await sha256Prefixed(response.bodyText),
    bytes: new TextEncoder().encode(response.bodyText).byteLength,
  };
}

async function checkAttestation(
  config: HubConfig,
  discovery: AgentSignupDiscovery,
): Promise<AttestationCheck> {
  const source = discovery.attestation;
  if (source === undefined) {
    return {
      mode: null,
      uri: null,
      present: false,
      verified: false,
      signature_checked: false,
      fetched: false,
      error: null,
    };
  }

  const base: AttestationCheck = {
    mode: source.mode,
    uri: source.uri,
    present: true,
    verified: false,
    signature_checked: false,
    fetched: false,
    error: null,
  };

  let response;
  try {
    response = await safeFetch(source.uri, {
      headers: { accept: "application/json" },
      allowLoopback: config.allowLoopback,
      timeoutMs: OUTBOUND_TIMEOUT_MS,
    });
  } catch {
    return { ...base, error: "The attestation source is unreachable." };
  }
  if (!response.ok) {
    return {
      ...base,
      error: `The attestation source returned HTTP ${response.status}.`,
    };
  }

  const raw = parseJsonText(response.bodyText);
  const parsed = AttestationSourceDocumentSchema.safeParse(raw);
  if (!parsed.success) {
    return {
      ...base,
      error: "The attestation source is not a Contract G source document.",
    };
  }

  try {
    const decoded = decodeJwtUnverified(parsed.data.attestation);
    const payload = decoded.payload as Record<string, unknown>;
    return {
      ...base,
      fetched: true,
      typ: typeof decoded.header.typ === "string" ? decoded.header.typ : null,
      jti: asString(payload.jti),
      iss: asString(payload.iss),
      expires_at: typeof payload.exp === "number" ? payload.exp : null,
      status:
        asString(payload.status) ??
        "decoded_not_verified",
      error: null,
    };
  } catch {
    return {
      ...base,
      error: "The attestation JWS could not be decoded.",
    };
  }
}

function hintTerms(discovery: AgentSignupDiscovery): TermsCheck {
  return {
    url: discovery.terms.url,
    version: discovery.terms.version,
    sha256: null,
    bytes: null,
    fetched: false,
    error: null,
  };
}

function hintAttestation(discovery: AgentSignupDiscovery): AttestationCheck {
  const source = discovery.attestation;
  if (source === undefined) {
    return {
      mode: null,
      uri: null,
      present: false,
      verified: false,
      signature_checked: false,
      fetched: false,
      error: null,
    };
  }
  return {
    mode: source.mode,
    uri: source.uri,
    present: true,
    verified: false,
    signature_checked: false,
    fetched: false,
    status: "not_checked",
    error: null,
  };
}

async function validateDiscoveryUrl(
  c: Context,
  config: HubConfig,
  rawUrl: string,
): Promise<Response> {
  let target: URL;
  try {
    target = assertSafeUrl(rawUrl.trim(), {
      allowLoopback: config.allowLoopback,
    });
  } catch {
    return apiError(
      c,
      "invalid_url",
      "`url` must be an SSRF-safe http(s) origin (loopback HTTP is allowed only in local development).",
      400,
    );
  }

  const origin = target.origin;
  const discoveryUrl = `${origin}${DISCOVERY_PATH}`;

  let response;
  try {
    response = await safeFetch(discoveryUrl, {
      headers: { accept: "application/json" },
      allowLoopback: config.allowLoopback,
      timeoutMs: OUTBOUND_TIMEOUT_MS,
    });
  } catch {
    return jsonNoStore(c, {
      valid: false,
      mode: "url",
      origin,
      discovery_url: discoveryUrl,
      alpha_listed: null,
      errors: [
        { path: "url", message: "The discovery document is unreachable." },
      ],
      warnings: [],
      tips: ["Confirm the provider is running and reachable from this Hub."],
    });
  }

  if (!response.ok) {
    return jsonNoStore(c, {
      valid: false,
      mode: "url",
      origin,
      discovery_url: discoveryUrl,
      alpha_listed: null,
      errors: [
        {
          path: "url",
          message: `The discovery document returned HTTP ${response.status}.`,
        },
      ],
      warnings: [],
      tips: [`The document must be served at ${discoveryUrl}.`],
    });
  }

  const raw = parseJsonText(response.bodyText);
  const parsed = AgentSignupDiscoverySchema.safeParse(raw);
  if (!parsed.success) {
    return jsonNoStore(c, {
      valid: false,
      mode: "url",
      origin,
      discovery_url: discoveryUrl,
      alpha_listed: null,
      errors: schemaIssues(parsed.error),
      warnings: [],
      tips: [
        "The document must be a JSON object matching Contract D.1 (agent-identity-protocol v2.0).",
      ],
    });
  }

  const discovery = parsed.data;
  const alphaListed = discovery.issuer_allowlist.includes(config.alpha);
  const [terms, attestation] = await Promise.all([
    checkTerms(config, discovery),
    checkAttestation(config, discovery),
  ]);
  const warnings = schemaWarnings(discovery, alphaListed, config);
  if (terms.error !== null) {
    warnings.push(`Terms check failed: ${terms.error}`);
  }
  if (attestation.error !== null) {
    warnings.push(`Attestation check failed: ${attestation.error}`);
  }

  return jsonNoStore(c, {
    valid: true,
    mode: "url",
    origin,
    discovery_url: discoveryUrl,
    alpha_listed: alphaListed,
    errors: [],
    warnings,
    tips: schemaTips(discovery, alphaListed, config),
    document: discovery,
    terms,
    attestation,
  });
}

function validateDiscoveryJson(
  c: Context,
  config: HubConfig,
  rawJson: string,
): Response {
  let raw: unknown;
  try {
    raw = JSON.parse(rawJson) as unknown;
  } catch (error) {
    return jsonNoStore(c, {
      valid: false,
      mode: "json",
      alpha_listed: null,
      errors: [
        {
          path: "(root)",
          message: `The pasted text is not valid JSON: ${errorMessage(error)}`,
        },
      ],
      warnings: [],
      tips: [
        "Paste the complete JSON object served at /.well-known/agent-signup.json.",
      ],
    });
  }

  const parsed = AgentSignupDiscoverySchema.safeParse(raw);
  if (!parsed.success) {
    return jsonNoStore(c, {
      valid: false,
      mode: "json",
      alpha_listed: null,
      errors: schemaIssues(parsed.error),
      warnings: [],
      tips: [
        "Required fields are protocol, protocol_version, audience, provider_name, issuer_allowlist, required_scopes, terms, and endpoints.agent_signup.",
        "Removed vendor fields (instance_catalog, endpoints.provision, endpoints.email_signup, endpoints.verify_otp, endpoints.broker_signup_receipt, rp_attestation) are rejected.",
      ],
    });
  }

  const discovery = parsed.data;
  const alphaListed = discovery.issuer_allowlist.includes(config.alpha);
  return jsonNoStore(c, {
    valid: true,
    mode: "json",
    alpha_listed: alphaListed,
    errors: [],
    warnings: schemaWarnings(discovery, alphaListed, config),
    tips: schemaTips(discovery, alphaListed, config),
    document: discovery,
    terms: hintTerms(discovery),
    attestation: hintAttestation(discovery),
  });
}

/* ------------------------------------------------------------------------- */
/* Assertion minting and live probing                                        */
/* ------------------------------------------------------------------------- */

interface WorkbenchSession {
  sessionId: string;
  agentId: string;
}

async function createWorkbenchSession(
  config: HubConfig,
  broker: string,
): Promise<WorkbenchSession> {
  let result: UpstreamResult;
  try {
    result = await postJson(config, `${broker}${SESSION_PATH}`, {});
  } catch (error) {
    throw new WorkbenchError(
      502,
      "upstream_unavailable",
      "The sandbox broker is unreachable.",
      { detail: errorMessage(error) },
    );
  }
  if (result.status !== 200) {
    throw new WorkbenchError(
      502,
      "session_create_failed",
      "The sandbox broker could not create a disposable session.",
      { upstream_status: result.status, upstream_body: upstreamBody(result) },
    );
  }

  const body = asRecord(result.body);
  const session = asRecord(body?.session);
  const agent = asRecord(body?.agent);
  const sessionId = asString(session?.id) ?? asString(session?.session_id);
  const agentId = asString(agent?.id) ?? asString(agent?.agent_id);
  if (sessionId === null || agentId === null) {
    throw new WorkbenchError(
      502,
      "upstream_invalid_response",
      "The sandbox broker returned an incomplete session.",
    );
  }
  return { sessionId, agentId };
}

async function setNoVerifyPolicy(
  config: HubConfig,
  broker: string,
  sessionId: string,
): Promise<void> {
  let result: UpstreamResult;
  try {
    result = await sendJson(
      config,
      "PATCH",
      `${broker}${SESSION_PATH}/${encodeURIComponent(sessionId)}/policy`,
      { default_rp_policy: "no_verify" },
    );
  } catch (error) {
    throw new WorkbenchError(
      502,
      "upstream_unavailable",
      "The sandbox broker is unreachable while configuring the session.",
      { detail: errorMessage(error) },
    );
  }
  if (result.status !== 200) {
    throw new WorkbenchError(
      502,
      "session_policy_failed",
      "The sandbox broker could not configure the session policy.",
      { upstream_status: result.status, upstream_body: upstreamBody(result) },
    );
  }
}

interface MintSpec {
  purpose: "signup" | "login";
  negative: NegativeVector;
  audience: string;
  termsUrl?: string;
  termsHash?: string;
}

async function mintThroughBroker(
  config: HubConfig,
  broker: string,
  session: WorkbenchSession,
  serviceUrl: string,
  spec: MintSpec,
): Promise<Record<string, unknown>> {
  const mintInput: Record<string, unknown> = {
    session_id: session.sessionId,
    agent_id: session.agentId,
    service_url: serviceUrl,
    purpose: spec.purpose,
    negative_vector: spec.negative,
    override_audience: spec.audience,
  };
  if (spec.termsUrl !== undefined) {
    mintInput.override_terms_url = spec.termsUrl;
  }
  if (spec.termsHash !== undefined) {
    mintInput.override_terms_hash = spec.termsHash;
  }

  let result: UpstreamResult;
  try {
    result = await postJson(config, `${broker}${MINT_PATH}`, mintInput);
  } catch (error) {
    throw new WorkbenchError(
      502,
      "upstream_unavailable",
      "The sandbox broker is unreachable while minting the assertion.",
      { detail: errorMessage(error) },
    );
  }
  if (result.status !== 200) {
    throw new WorkbenchError(
      502,
      "mint_failed",
      "The sandbox broker could not mint the requested vector.",
      {
        upstream_status: result.status,
        upstream_body: upstreamBody(result),
      },
    );
  }

  const body = asRecord(result.body);
  const assertion = asString(body?.assertion);
  if (body === null || assertion === null) {
    throw new WorkbenchError(
      502,
      "upstream_invalid_response",
      "The sandbox broker returned no assertion.",
    );
  }
  return body;
}

function expectedProviderBehavior(
  vector: WorkbenchVector,
  audience: string,
): string {
  switch (vector) {
    case "signup":
      return `Must verify the Ed25519 signature against Alpha's JWKS, require iss to be the Alpha issuer, require aud to equal "${audience}", require purpose "signup", and reject an expired assertion. On success it must return 200/201 with account_id, a Contract D.2 handoff, and a signed signup_token after matching the accepted terms hash.`;
    case "login":
      return `Must verify the Ed25519 signature, issuer, audience "${audience}", non-expired exp, and purpose "login" for an existing account, then return 200 with a fresh session. A brand-new sandbox agent has no account yet; the live probe attempts a signup first when the provider discovery advertises endpoints.agent_signup.`;
    case "expired":
      return `Must reject with 401 or 400 because exp is in the past. The signature is genuine; expiry must still be enforced before any account lookup or token issuance.`;
    case "wrong_aud":
      return `Must reject with 401 or 400 because aud is "wrong-audience-test" instead of this provider's audience "${audience}".`;
    case "untrusted_issuer_beta":
      return `A provider wired only to Alpha must reject with 401/400 because iss is Sandbox Broker Beta's issuer. The Ed25519 signature is valid, but the issuer is not trusted by that provider.`;
    case "wrong_tos_hash":
      return `Must reject with 400, 403, or 409 because delegation.accepted_rp_tos_hash does not match the SHA-256 of the terms document currently served at terms.url.`;
    case "stale_tos_version":
      return `accepted_rp_tos_version is stale while accepted_rp_tos_url and the terms hash still match. Rejecting with 400/403/409 is a valid terms-freshness choice, but Contract A only mandates checking accepted_rp_tos_url (hashing is a MAY), so a 200/201 acceptance is also conformant when the provider's current terms bytes are unchanged. The grade accepts either outcome and reports which one occurred.`;
    case "wrong_purpose":
      return `Must reject with 400 or 401 because the assertion carries purpose "login" but is sent to the signup endpoint. Purpose must be checked, not inferred from the endpoint.`;
    case "replay_jti":
      return `Must reject the second use of the exact same login JWT with 400, 401, 403, or 409 (for example assertion_replayed). A fresh sandbox agent needs an existing account, so the live probe attempts a signup first when discovery advertises endpoints.agent_signup.`;
  }
}

function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function buildCurlCommand(
  url: string,
  assertion: string,
): string {
  return [
    `curl -i -X POST ${shellQuote(url)} \\`,
    `  -H 'Authorization: Bearer ${assertion}' \\`,
    `  -H 'Content-Type: application/json' \\`,
    `  -d '{}'`,
  ].join("\n");
}

interface GradeCheck {
  id: string;
  ok: boolean;
  detail: string;
}

interface ProbeResult {
  status: number;
  text: string;
  body: unknown;
}

interface GradeResponse {
  status: number;
  body_preview: string;
}

async function probeAssertion(
  config: HubConfig,
  url: string,
  assertion: string,
): Promise<ProbeResult> {
  try {
    const response = await safePost(url, {}, {
      headers: {
        accept: "application/json",
        authorization: `Bearer ${assertion}`,
      },
      allowLoopback: config.allowLoopback,
      timeoutMs: OUTBOUND_TIMEOUT_MS,
    });
    return {
      status: response.status,
      text: response.bodyText,
      body: parseJsonText(response.bodyText),
    };
  } catch (error) {
    return {
      status: 0,
      text: `Network error: ${errorMessage(error)}`,
      body: null,
    };
  }
}

function gradeResponse(result: ProbeResult): GradeResponse {
  return {
    status: result.status,
    body_preview: bodyPreview(result.text),
  };
}

function isSuccessStatus(status: number): boolean {
  return status >= 200 && status < 300;
}

async function verifySignupToken(
  config: HubConfig,
  token: string,
): Promise<{ ok: boolean; detail: string }> {
  let decoded;
  try {
    decoded = decodeJwtUnverified(token);
  } catch {
    return { ok: false, detail: "signup_token is not a decodable compact JWS" };
  }

  const header = decoded.header as Record<string, unknown>;
  const claims = decoded.payload as Record<string, unknown>;
  const service = asRecord(claims.service);
  const failures: string[] = [];

  if (header.typ !== RECEIPT_TYP) {
    failures.push(`header.typ must be ${RECEIPT_TYP}`);
  }
  const headerKid = asString(header.kid);
  const serviceKid = asString(service?.key_id);
  if (serviceKid === null) {
    failures.push("claims.service.key_id is missing");
  } else if (headerKid !== serviceKid) {
    failures.push("header.kid must equal claims.service.key_id");
  }
  const issuer = asString(claims.iss);
  const serviceOrigin = asString(service?.origin);
  if (serviceOrigin === null) {
    failures.push("claims.service.origin is missing");
  } else if (issuer !== serviceOrigin) {
    failures.push("claims.iss must equal claims.service.origin");
  }
  const jti = asString(claims.jti);
  if (jti === null || !RECEIPT_JTI_PATTERN.test(jti)) {
    failures.push("claims.jti must match the Contract E receipt jti pattern");
  }

  return failures.length === 0
    ? {
        ok: true,
        detail: `signup_token header and claims match Contract E (kid ${headerKid ?? "missing"}, jti ${jti ?? "missing"}).`,
      }
    : { ok: false, detail: failures.join("; ") };
}

async function verifyContextHash(
  config: HubConfig,
  context: Record<string, unknown>,
): Promise<{ ok: boolean; detail: string }> {
  const url = asString(context.url);
  const expected = asString(context.sha256);
  if (url === null || expected === null) {
    return {
      ok: false,
      detail: "context must contain string url and sha256 fields",
    };
  }

  let target: URL;
  try {
    target = assertSafeUrl(url, { allowLoopback: config.allowLoopback });
  } catch {
    return { ok: false, detail: `context.url is not SSRF-safe: ${url}` };
  }

  let response;
  try {
    response = await safeFetch(target.href, {
      headers: { accept: "*/*" },
      allowLoopback: config.allowLoopback,
      timeoutMs: OUTBOUND_TIMEOUT_MS,
    });
  } catch {
    return { ok: false, detail: `context.url is unreachable: ${url}` };
  }
  if (!response.ok) {
    return {
      ok: false,
      detail: `context.url returned HTTP ${response.status}: ${url}`,
    };
  }

  const actual = await sha256Prefixed(response.bodyText);
  return actual === expected
    ? {
        ok: true,
        detail: `context.url SHA-256 matches (${actual}).`,
      }
    : {
        ok: false,
        detail: `context.url SHA-256 mismatch: expected ${expected}, fetched ${actual}.`,
      };
}

interface GradeResult {
  pass: boolean;
  checks: GradeCheck[];
  responses: GradeResponse[];
  first_status: number;
  second_status?: number;
  expected_status: readonly number[];
  expected_replay_status?: readonly number[];
  setup?: Record<string, unknown>;
}

async function gradeLiveProbe(
  config: HubConfig,
  vector: WorkbenchVector,
  spec: VectorSpec,
  session: WorkbenchSession,
  broker: string,
  serviceUrl: string,
  mintInput: z.infer<typeof MintVectorBodySchema>,
  assertion: string,
  mintBody: Record<string, unknown>,
  probeUrl: string,
): Promise<GradeResult> {
  const checks: GradeCheck[] = [];
  const discovery = asRecord(mintBody.discovery);
  const endpoints = asRecord(discovery?.endpoints);
  let setup: Record<string, unknown> | undefined;

  // Login and replay vectors need an existing provider account. When the
  // provider advertises a signup endpoint, provision one through the broker so
  // the first login is meaningful instead of returning account_not_found.
  if (
    (vector === "login" || vector === "replay_jti") &&
    endpoints !== null
  ) {
    const signupEndpoint = asString(endpoints.agent_signup);
    if (signupEndpoint === null) {
      checks.push({
        id: "login_account_setup",
        ok: false,
        detail:
          "Discovery does not advertise endpoints.agent_signup, so the probe could not provision an account for the login vector.",
      });
    } else {
      try {
        const signupMint = await mintThroughBroker(
          config,
          broker,
          session,
          serviceUrl,
          {
            purpose: "signup",
            negative: "none",
            audience: mintInput.audience,
            termsUrl: mintInput.terms_url?.trim(),
            termsHash: mintInput.terms_hash,
          },
        );
        const signupAssertion = asString(signupMint.assertion);
        if (signupAssertion === null) {
          throw new WorkbenchError(
            502,
            "upstream_invalid_response",
            "The broker returned no signup assertion for account setup.",
          );
        }
        const setupProbe = await probeAssertion(
          config,
          signupEndpoint,
          signupAssertion,
        );
        const setupBody = asRecord(setupProbe.body);
        const setupOk =
          isSuccessStatus(setupProbe.status) &&
          asString(setupBody?.account_id) !== null;
        setup = {
          status: setupProbe.status,
          body_preview: bodyPreview(setupProbe.text),
        };
        checks.push({
          id: "login_account_setup",
          ok: setupOk,
          detail: setupOk
            ? `Provisioned the account with a genuine signup assertion (HTTP ${setupProbe.status}).`
            : `The setup signup did not create an account (HTTP ${setupProbe.status}); login will likely fail closed.`,
        });
      } catch (error) {
        const detail =
          error instanceof Error ? error.message : String(error);
        setup = { error: detail };
        checks.push({
          id: "login_account_setup",
          ok: false,
          detail: `The account setup signup failed: ${detail}`,
        });
      }
    }
  }

  const first = await probeAssertion(config, probeUrl, assertion);
  const second =
    vector === "replay_jti"
      ? await probeAssertion(config, probeUrl, assertion)
      : null;
  const responses = [gradeResponse(first)];
  if (second !== null) responses.push(gradeResponse(second));

  const firstStatusId =
    vector === "replay_jti" ? "http_status_first" : "http_status";
  checks.push({
    id: firstStatusId,
    ok: spec.expectedStatus.includes(first.status),
    detail: `Expected HTTP ${spec.expectedStatus.join("/")}; received ${
      first.status === 0 ? "no response" : first.status
    }.`,
  });

  if (second !== null) {
    const replayExpected = spec.expectedReplayStatus ?? [400, 401, 409];
    checks.push({
      id: "replay_rejected",
      ok: replayExpected.includes(second.status),
      detail: `The exact same JWT was sent twice. Expected the second use to be rejected with HTTP ${replayExpected.join(
        "/",
      )}; received ${second.status === 0 ? "no response" : second.status}.`,
    });
  }

  // account_id must be present on success and absent on a rejection.
  const accountIssues: string[] = [];
  for (const [index, result] of [first, second].entries()) {
    if (result === null) continue;
    const label = index === 0 ? "first" : "second";
    const accountId = asString(asRecord(result.body)?.account_id);
    if (isSuccessStatus(result.status)) {
      if (accountId === null) {
        accountIssues.push(`${label} response succeeded without account_id`);
      }
    } else if (accountId !== null) {
      accountIssues.push(
        `${label} response was rejected but still returned account_id`,
      );
    }
  }
  checks.push({
    id: "account_id",
    ok: accountIssues.length === 0,
    detail:
      accountIssues.length === 0
        ? "account_id is present on success responses and absent on rejections."
        : accountIssues.join("; "),
  });

  // handoff, when present, must satisfy Contract D.2.
  const handoffIssues: string[] = [];
  let handoffSeen = false;
  for (const [index, result] of [first, second].entries()) {
    if (result === null) continue;
    const body = asRecord(result.body);
    if (body === null || !("handoff" in body)) continue;
    handoffSeen = true;
    const parsed = AgentHandoffSchema.safeParse(body.handoff);
    if (!parsed.success) {
      handoffIssues.push(
        `${
          index === 0 ? "first" : "second"
        } response handoff is not Contract D.2 conformant`,
      );
    }
  }
  checks.push({
    id: "handoff",
    ok: handoffIssues.length === 0,
    detail:
      handoffIssues.length > 0
        ? handoffIssues.join("; ")
        : handoffSeen
          ? "handoff parsed with AgentHandoffSchema."
          : "No handoff object was returned (optional).",
  });

  // context.url, when present, must hash to context.sha256.
  const contextIssues: string[] = [];
  let contextSeen = false;
  for (const [index, result] of [first, second].entries()) {
    if (result === null) continue;
    const body = asRecord(result.body);
    if (body === null || !("context" in body)) continue;
    contextSeen = true;
    const context = asRecord(body.context);
    if (context === null) {
      contextIssues.push(
        `${index === 0 ? "first" : "second"} response context is not an object`,
      );
      continue;
    }
    const verified = await verifyContextHash(config, context);
    if (!verified.ok) {
      contextIssues.push(
        `${index === 0 ? "first" : "second"} response: ${verified.detail}`,
      );
    }
  }
  checks.push({
    id: "context_hash",
    ok: contextIssues.length === 0,
    detail:
      contextIssues.length > 0
        ? contextIssues.join("; ")
        : contextSeen
          ? "context.url SHA-256 verified against the fetched document."
          : "No context object was returned (optional).",
  });

  // signup_token, when present, must be a Contract E receipt for this service.
  const tokenIssues: string[] = [];
  let tokenSeen = false;
  for (const [index, result] of [first, second].entries()) {
    if (result === null) continue;
    const body = asRecord(result.body);
    const token = asString(body?.signup_token);
    if (token === null) {
      if (body !== null && "signup_token" in body) {
        tokenIssues.push(
          `${index === 0 ? "first" : "second"} response signup_token is not a string`,
        );
      }
      continue;
    }
    tokenSeen = true;
    const verified = await verifySignupToken(config, token);
    if (!verified.ok) {
      tokenIssues.push(
        `${index === 0 ? "first" : "second"} response: ${verified.detail}`,
      );
    }
  }
  checks.push({
    id: "signup_token",
    ok: tokenIssues.length === 0,
    detail:
      tokenIssues.length > 0
        ? tokenIssues.join("; ")
        : tokenSeen
          ? "signup_token header and claims match Contract E."
          : "No signup_token was returned (optional for this response).",
  });

  return {
    pass: checks.every((check) => check.ok),
    checks,
    responses,
    first_status: first.status,
    ...(second === null ? {} : { second_status: second.status }),
    expected_status: spec.expectedStatus,
    ...(spec.expectedReplayStatus === undefined
      ? {}
      : { expected_replay_status: spec.expectedReplayStatus }),
    ...(setup === undefined ? {} : { setup }),
  };
}

async function mintVector(
  c: Context,
  config: HubConfig,
  input: z.infer<typeof MintVectorBodySchema>,
): Promise<Response> {
  if (input.execute_live === true && input.target_url === undefined) {
    return apiError(
      c,
      "invalid_request",
      "`target_url` is required when `execute_live` is true.",
      400,
    );
  }

  const trimmedTarget = input.target_url?.trim();
  let targetOrigin: string | null = null;
  if (trimmedTarget !== undefined) {
    try {
      targetOrigin = assertSafeUrl(trimmedTarget, {
        allowLoopback: config.allowLoopback,
      }).origin;
    } catch {
      let validLoopbackCurlTarget = false;
      if (input.execute_live !== true) {
        try {
          const parsedLoopback = assertSafeUrl(trimmedTarget, {
            allowLoopback: true,
          });
          validLoopbackCurlTarget = isLoopbackHost(parsedLoopback.hostname);
        } catch {
          validLoopbackCurlTarget = false;
        }
      }
      if (!validLoopbackCurlTarget) {
        return apiError(
          c,
          "invalid_url",
          "`target_url` must be an SSRF-safe http(s) URL; loopback HTTP is allowed only in local development.",
          400,
        );
      }
    }
  }

  const termsUrl = input.terms_url?.trim();
  if (termsUrl !== undefined) {
    try {
      assertSafeUrl(termsUrl, { allowLoopback: config.allowLoopback });
    } catch {
      return apiError(
        c,
        "invalid_url",
        "`terms_url` must be an SSRF-safe http(s) URL; loopback HTTP is allowed only in local development.",
        400,
      );
    }
  }

  const spec = VECTOR_SPECS[input.vector];
  const mintedBy = input.vector === "untrusted_issuer_beta" ? "beta" : "alpha";
  const broker = mintedBy === "beta" ? config.beta : config.alpha;
  const serviceUrl = targetOrigin ?? config.reference;
  const probeUrl = trimmedTarget ?? spec.probePath;

  try {
    const session = await createWorkbenchSession(config, broker);
    // The Workbench is an assertion generator, not a policy test. A no_verify
    // session lets it mint against providers that have not published an
    // attestation yet (and lets Beta mint the untrusted-issuer vector).
    await setNoVerifyPolicy(config, broker, session.sessionId);

    const mintBody = await mintThroughBroker(config, broker, session, serviceUrl, {
      purpose: spec.purpose,
      negative: spec.negative,
      audience: input.audience.trim(),
      termsUrl,
      termsHash: input.terms_hash,
    });

    const assertion = asString(mintBody.assertion);
    if (assertion === null) {
      throw new WorkbenchError(
        502,
        "upstream_invalid_response",
        "The sandbox broker returned no assertion.",
      );
    }
    const decodedHeader =
      asRecord(mintBody.decoded_header) ??
      (decodeJwtUnverified(assertion).header as unknown as Record<string, unknown>);
    const decodedClaims =
      asRecord(mintBody.decoded_claims) ??
      (decodeJwtUnverified(assertion).payload as unknown as Record<string, unknown>);

    let grade: GradeResult | null = null;
    if (input.execute_live === true) {
      grade = await gradeLiveProbe(
        config,
        input.vector,
        spec,
        session,
        broker,
        serviceUrl,
        input,
        assertion,
        mintBody,
        probeUrl,
      );
    }

    return jsonNoStore(c, {
      vector: input.vector,
      assertion,
      decoded_header: decodedHeader,
      decoded_claims: decodedClaims,
      expected_provider_behavior: expectedProviderBehavior(
        input.vector,
        input.audience.trim(),
      ),
      curl_command: buildCurlCommand(probeUrl, assertion),
      curl_target: probeUrl,
      session_id: session.sessionId,
      agent_id: session.agentId,
      minted_by: mintedBy,
      broker_origin: broker,
      session_policy: "no_verify",
      service_url: serviceUrl,
      target_endpoint: asString(mintBody.target_endpoint),
      terms_sha256: asString(mintBody.terms_sha256),
      terms_version: input.terms_version ?? null,
      terms_version_note:
        input.terms_version === undefined
          ? null
          : "terms_version is informational only; the broker signs the discovery or override terms version it actually fetched.",
      attestation_summary: mintBody.attestation_summary ?? null,
      trace: mintBody.trace ?? null,
      ...(grade === null ? {} : { grade }),
    });
  } catch (error) {
    return workbenchFailure(c, error);
  }
}

/* ------------------------------------------------------------------------- */
/* Ephemeral provider onboarding proxy                                       */
/* ------------------------------------------------------------------------- */

async function proxyAlpha(
  c: Context,
  config: HubConfig,
  path: string,
  method: "GET" | "POST",
  body: Record<string, unknown> | undefined,
): Promise<Response> {
  const url = `${config.alpha}${path}`;
  let result: UpstreamResult;
  try {
    if (method === "GET") {
      const response = await safeFetch(url, {
        headers: { accept: "application/json" },
        allowLoopback: config.allowLoopback,
        timeoutMs: OUTBOUND_TIMEOUT_MS,
      });
      result = {
        status: response.status,
        text: response.bodyText,
        body: parseJsonText(response.bodyText),
      };
    } else {
      result = await postJson(config, url, body ?? {});
    }
  } catch (error) {
    return apiError(
      c,
      "upstream_unavailable",
      "Sandbox Broker Alpha is unreachable.",
      502,
      { detail: errorMessage(error) },
    );
  }

  if (result.body === null) {
    return apiError(
      c,
      "upstream_invalid_response",
      "Sandbox Broker Alpha returned a non-JSON response.",
      502,
      { upstream_status: result.status },
    );
  }

  return jsonNoStore(
    c,
    result.body,
    result.status as ContentfulStatusCode,
  );
}

function generateTestKeySnippet(
  config: HubConfig,
  origin: string,
  kid: string,
): { snippet: string; claims: Record<string, unknown>; shape: Record<string, unknown> } {
  const originLiteral = JSON.stringify(origin);
  const issuerLiteral = JSON.stringify(config.alpha);
  const kidLiteral = JSON.stringify(kid);
  const typLiteral = JSON.stringify(KEY_POP_TYP);

  const snippet = `// Save as generate-pop.mjs, then run: node generate-pop.mjs
// Requires Node 22 and jose: npm install jose
import { generateKeyPair, exportJWK, SignJWT } from "jose";

const origin = ${originLiteral};
const alphaIssuer = ${issuerLiteral};
const kid = ${kidLiteral};
const now = Math.floor(Date.now() / 1000);

const { privateKey, publicKey } = await generateKeyPair("EdDSA", {
  crv: "Ed25519",
  extractable: true,
});
const publicJwk = await exportJWK(publicKey);
const popJwt = await new SignJWT({
  iss: origin,
  aud: alphaIssuer,
  sub: kid,
  iat: now,
  exp: now + 600,
})
  .setProtectedHeader({ alg: "EdDSA", typ: ${typLiteral}, kid })
  .sign(privateKey);

console.log(JSON.stringify({
  kid,
  public_key_x: publicJwk.x,
  pop_jwt: popJwt,
}, null, 2));
`;

  return {
    snippet,
    claims: {
      iss: origin,
      aud: config.alpha,
      sub: kid,
      iat: "Unix seconds at generation time",
      exp: "iat + 600 seconds",
    },
    shape: {
      kid,
      public_key_x: "<base64url Ed25519 public key `x` from the generated JWK>",
      pop_jwt: "<compact JWS produced by the snippet>",
    },
  };
}

/* ------------------------------------------------------------------------- */
/* Sandbox MCP snippets                                                      */
/* ------------------------------------------------------------------------- */

function mcpSnippets(
  token: string,
  mcpUrl: string,
): Record<string, string> {
  const cursorConfig = JSON.stringify(
    {
      mcpServers: {
        "agentregistrar-sandbox": {
          url: mcpUrl,
          headers: { Authorization: `Bearer ${token}` },
        },
      },
    },
    null,
    2,
  );

  const genericJson = JSON.stringify(
    {
      url: mcpUrl,
      headers: { Authorization: `Bearer ${token}` },
    },
    null,
    2,
  );

  const initializeCurl = [
    `curl -sS -X POST ${shellQuote(mcpUrl)} \\`,
    `  -H 'Authorization: Bearer ${token}' \\`,
    `  -H 'Content-Type: application/json' \\`,
    `  -H 'Accept: application/json, text/event-stream' \\`,
    `  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"agentregistrar-workbench","version":"0.1.0"}}}'`,
  ].join("\n");

  return {
    claude_code: `claude mcp add --transport http agentregistrar-sandbox ${mcpUrl} --header "Authorization: Bearer ${token}"`,
    cursor: cursorConfig,
    generic: genericJson,
    initialize_curl: initializeCurl,
  };
}

/* ------------------------------------------------------------------------- */
/* Routes                                                                    */
/* ------------------------------------------------------------------------- */

/** Mounts every `/api/workbench/*` route on the Hub app. */
export function registerWorkbenchRoutes(app: Hono, config: HubConfig): void {
  app.post("/api/workbench/validate-discovery", async (c) => {
    const body = await readJsonObject(c);
    if (body === null) {
      return apiError(
        c,
        "invalid_request",
        "The request body must be a JSON object.",
        400,
      );
    }

    const parsed = ValidateDiscoveryBodySchema.safeParse(body);
    if (!parsed.success) {
      return apiError(
        c,
        "invalid_request",
        "Provide exactly one of `url` or `discovery_json`.",
        400,
        { issues: schemaIssues(parsed.error) },
      );
    }

    if (parsed.data.url !== undefined) {
      return validateDiscoveryUrl(c, config, parsed.data.url);
    }
    return validateDiscoveryJson(
      c,
      config,
      parsed.data.discovery_json as string,
    );
  });

  app.post("/api/workbench/mint-vector", async (c) => {
    const body = await readJsonObject(c);
    if (body === null) {
      return apiError(
        c,
        "invalid_request",
        "The request body must be a JSON object.",
        400,
      );
    }

    const parsed = MintVectorBodySchema.safeParse(body);
    if (!parsed.success) {
      return apiError(
        c,
        "invalid_request",
        "The mint request is invalid.",
        400,
        { issues: schemaIssues(parsed.error) },
      );
    }

    return mintVector(c, config, parsed.data);
  });

  app.post("/api/workbench/ephemeral/providers", async (c) => {
    const body = await readJsonObject(c);
    if (body === null) {
      return apiError(
        c,
        "invalid_request",
        "The request body must be a JSON object.",
        400,
      );
    }
    const parsed = CreateEphemeralProviderBodySchema.safeParse(body);
    if (!parsed.success) {
      return apiError(
        c,
        "invalid_request",
        "`name`, `origin`, and `audience` are required; `attestation_mode` is optional.",
        400,
        { issues: schemaIssues(parsed.error) },
      );
    }

    let origin: string;
    try {
      origin = assertSafeUrl(parsed.data.origin.trim(), {
        allowLoopback: config.allowLoopback,
      }).origin;
    } catch {
      return apiError(
        c,
        "invalid_origin",
        "`origin` must be an SSRF-safe canonical http(s) origin; loopback HTTP is allowed only in local development.",
        400,
      );
    }

    return proxyAlpha(
      c,
      config,
      PROVIDERS_PATH,
      "POST",
      { ...parsed.data, origin },
    );
  });

  app.post(
    "/api/workbench/ephemeral/providers/:id/verify-origin",
    async (c) => {
      const id = encodeURIComponent(c.req.param("id"));
      return proxyAlpha(
        c,
        config,
        `${PROVIDERS_PATH}/${id}/verify-origin`,
        "POST",
        {},
      );
    },
  );

  app.post("/api/workbench/ephemeral/providers/:id/keys", async (c) => {
    const body = await readJsonObject(c);
    if (body === null) {
      return apiError(
        c,
        "invalid_request",
        "The request body must be a JSON object.",
        400,
      );
    }
    const parsed = BindEphemeralKeyBodySchema.safeParse(body);
    if (!parsed.success) {
      return apiError(
        c,
        "invalid_request",
        "Only `kid`, `public_key_x`, and `pop_jwt` are accepted; never send a private key.",
        400,
        { issues: schemaIssues(parsed.error) },
      );
    }
    const id = encodeURIComponent(c.req.param("id"));
    return proxyAlpha(
      c,
      config,
      `${PROVIDERS_PATH}/${id}/keys`,
      "POST",
      parsed.data as unknown as Record<string, unknown>,
    );
  });

  app.post(
    "/api/workbench/ephemeral/providers/:id/attestation",
    async (c) => {
      const id = encodeURIComponent(c.req.param("id"));
      return proxyAlpha(
        c,
        config,
        `${PROVIDERS_PATH}/${id}/attestation`,
        "POST",
        {},
      );
    },
  );

  app.get("/api/workbench/ephemeral/providers/:id/receipts", async (c) => {
    const id = encodeURIComponent(c.req.param("id"));
    return proxyAlpha(
      c,
      config,
      `${PROVIDERS_PATH}/${id}/receipts`,
      "GET",
      undefined,
    );
  });

  app.post("/api/workbench/ephemeral/generate-test-key", async (c) => {
    const body = await readOptionalJsonObject(c);
    if (body === null) {
      return apiError(
        c,
        "invalid_request",
        "The request body must be a JSON object when provided.",
        400,
      );
    }
    const parsed = GenerateTestKeyBodySchema.safeParse(body);
    if (!parsed.success) {
      return apiError(c, "invalid_request", "The request is invalid.", 400, {
        issues: schemaIssues(parsed.error),
      });
    }

    let origin = "https://your-provider.example";
    if (parsed.data.origin !== undefined) {
      try {
        origin = assertSafeUrl(parsed.data.origin.trim(), {
          allowLoopback: config.allowLoopback,
        }).origin;
      } catch {
        return apiError(
          c,
          "invalid_url",
          "`origin` must be an SSRF-safe http(s) origin; loopback HTTP is allowed only in local development.",
          400,
        );
      }
    }

    const kid = parsed.data.kid ?? "provider-key-1";
    const generated = generateTestKeySnippet(config, origin, kid);
    return jsonNoStore(c, {
      kid,
      provider_origin: origin,
      alpha_issuer: config.alpha,
      claims: generated.claims,
      shape: generated.shape,
      snippet: generated.snippet,
      run_command: "node generate-pop.mjs",
      install: "npm install jose",
      notes: [
        "The private key never leaves your machine; only kid, public_key_x, and pop_jwt are sent to Sandbox Broker Alpha.",
        "The PoP JWT must use typ agent-rp-key-pop+jwt, iss equal to your provider origin, aud equal to the Alpha issuer, and sub equal to the kid.",
        "The PoP exp must be in the future; iat may be present and must not be more than 60 seconds ahead.",
      ],
    });
  });

  app.post("/api/workbench/mcp-token", async (c) => {
    const body = await readOptionalJsonObject(c);
    if (body === null) {
      return apiError(
        c,
        "invalid_request",
        "The request body must be a JSON object when provided.",
        400,
      );
    }
    const parsed = McpTokenBodySchema.safeParse(body);
    if (!parsed.success) {
      return apiError(c, "invalid_request", "The request is invalid.", 400, {
        issues: schemaIssues(parsed.error),
      });
    }

    let result: UpstreamResult;
    try {
      result = await postJson(
        config,
        `${config.alpha}${MCP_TOKEN_PATH}`,
        parsed.data,
      );
    } catch (error) {
      return apiError(
        c,
        "upstream_unavailable",
        "Sandbox Broker Alpha is unreachable.",
        502,
        { detail: errorMessage(error) },
      );
    }

    if (result.status !== 200) {
      if (result.body === null) {
        return apiError(
          c,
          "upstream_invalid_response",
          "Sandbox Broker Alpha returned a non-JSON response.",
          502,
          { upstream_status: result.status },
        );
      }
      return jsonNoStore(
        c,
        result.body,
        result.status as ContentfulStatusCode,
      );
    }

    const responseBody = asRecord(result.body);
    const token = asString(responseBody?.token);
    const mcpUrl = asString(responseBody?.mcp_url);
    const sessionId = asString(responseBody?.session_id);
    const agentId = asString(responseBody?.agent_id);
    if (
      token === null ||
      mcpUrl === null ||
      sessionId === null ||
      agentId === null
    ) {
      return apiError(
        c,
        "upstream_invalid_response",
        "Sandbox Broker Alpha returned an incomplete MCP token response.",
        502,
      );
    }

    return jsonNoStore(c, {
      token,
      mcp_url: mcpUrl,
      session_id: sessionId,
      agent_id: agentId,
      expires_at: responseBody?.expires_at ?? null,
      snippets: mcpSnippets(token, mcpUrl),
      inbox_url: `${config.alpha}/inbox?session_id=${encodeURIComponent(sessionId)}`,
      notes: [
        "This bearer token is a disposable two-hour sandbox credential. Do not use it in production.",
        "The token is returned exactly as minted by Sandbox Broker Alpha.",
      ],
    });
  });
}
