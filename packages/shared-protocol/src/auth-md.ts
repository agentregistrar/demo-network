/**
 * Auth.md / OAuth Identity Assertion (ID-JAG) and Security Event Token (SET)
 * protocol schemas, discovery, signing, and verification helpers.
 */
import type { ProtectedHeaderParameters } from "jose";
import { z } from "zod";

import {
  type Es256PrivateJwk,
  signCompactJws,
  verifyCompactJwsWithJwks,
} from "./crypto.ts";
import { safeFetch } from "./http.ts";
import { canonicalOrigin } from "./origin.ts";

export const ID_JAG_TYP = "oauth-id-jag+jwt";
export const ID_JAG_ASSERTION_TYPE = "urn:ietf:params:oauth:token-type:id-jag";
export const JWT_BEARER_GRANT_TYPE =
  "urn:ietf:params:oauth:grant-type:jwt-bearer";
export const AUTH_MD_CLAIM_GRANT_TYPE =
  "urn:workos:agent-auth:grant-type:claim";
export const SECEVENT_TYP = "secevent+jwt";
export const SECEVENT_CONTENT_TYPE = "application/secevent+jwt";
export const IDENTITY_ASSERTION_REVOKED_EVENT =
  "https://schemas.workos.com/events/agent/auth/identity/assertion/revoked";

export const OAuthProtectedResourceMetadataSchema = z
  .object({
    resource: z.string().url(),
    resource_name: z.string().optional(),
    resource_logo_uri: z.string().url().optional(),
    authorization_servers: z.array(z.string().url()).min(1),
    scopes_supported: z.array(z.string()).optional(),
    bearer_methods_supported: z.array(z.string()).optional(),
  })
  .passthrough();

export type OAuthProtectedResourceMetadata = z.infer<
  typeof OAuthProtectedResourceMetadataSchema
>;

export const AgentAuthMetadataSchema = z
  .object({
    skill: z.string().url().optional(),
    identity_endpoint: z.string().url(),
    claim_endpoint: z.string().url().optional(),
    events_endpoint: z.string().url().optional(),
    identity_types_supported: z.array(z.string()).default([]),
    identity_assertion: z
      .object({
        assertion_types_supported: z.array(z.string()).default([]),
      })
      .passthrough()
      .optional(),
    events_supported: z.array(z.string()).optional(),
    terms: z
      .object({
        url: z.string().url(),
        version: z.string().optional(),
      })
      .passthrough()
      .optional(),
  })
  .passthrough();

export type AgentAuthMetadata = z.infer<typeof AgentAuthMetadataSchema>;

export const OAuthAuthorizationServerMetadataSchema = z
  .object({
    issuer: z.string().url(),
    token_endpoint: z.string().url(),
    revocation_endpoint: z.string().url().optional(),
    grant_types_supported: z.array(z.string()).optional(),
    scopes_supported: z.array(z.string()).optional(),
    op_tos_uri: z.string().url().optional(),
    agent_auth: AgentAuthMetadataSchema.optional(),
  })
  .passthrough();

export type OAuthAuthorizationServerMetadata = z.infer<
  typeof OAuthAuthorizationServerMetadataSchema
>;

export const IdJagDelegationSchema = z.object({
  master_tos_version: z.string().min(1),
  accepted_rp_tos_url: z.string().url(),
  accepted_rp_tos_hash: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  accepted_at: z.number().int(),
});

export type IdJagDelegation = z.infer<typeof IdJagDelegationSchema>;

export const IdJagClaimsSchema = z
  .object({
    iss: z.string().min(1),
    sub: z.string().min(1),
    aud: z.string().min(1),
    resource: z.string().min(1).optional(),
    client_id: z.string().min(1).optional(),
    jti: z.string().min(1),
    iat: z.number().int(),
    exp: z.number().int(),
    auth_time: z.number().int(),
    email: z.string().email().optional(),
    email_verified: z.boolean().optional(),
    name: z.string().min(1).optional(),
    agent_platform: z.string().min(1).optional(),
    agent_context_id: z.string().min(1).optional(),
    agent_email: z.string().email().optional(),
    agent_name: z.string().min(1).optional(),
    delegation: IdJagDelegationSchema.optional(),
  })
  .passthrough();

export type IdJagClaims = z.infer<typeof IdJagClaimsSchema>;

export const SecEventClaimsSchema = z
  .object({
    iss: z.string().min(1),
    sub: z.string().min(1),
    aud: z.string().min(1),
    jti: z.string().min(1),
    iat: z.number().int(),
    exp: z.number().int().optional(),
    events: z
      .record(z.unknown())
      .refine(
        (obj) => Object.keys(obj).length > 0,
        "events must be a non-empty object",
      ),
  })
  .passthrough();

export type SecEventClaims = z.infer<typeof SecEventClaimsSchema>;

export interface AuthMdDiscoveryResult {
  origin: string;
  prm: OAuthProtectedResourceMetadata;
  asMetadata: OAuthAuthorizationServerMetadata;
  agentAuth: AgentAuthMetadata;
  supportsIdJag: boolean;
  tosUrl: string | null;
}

async function fetchParsedJson<T>(
  url: string,
  schema: z.ZodType<T, z.ZodTypeDef, unknown>,
  opts: { allowLoopback?: boolean; timeoutMs: number },
): Promise<T | null> {
  try {
    const response = await safeFetch(url, {
      headers: { accept: "application/json" },
      allowLoopback: opts.allowLoopback,
      timeoutMs: opts.timeoutMs,
    });
    if (!response.ok) return null;

    const json: unknown = JSON.parse(response.bodyText);
    const parsed = schema.safeParse(json);
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

/**
 * Discovers an RP's Auth.md OAuth Protected Resource Metadata and Authorization
 * Server `agent_auth` capabilities. Returns `null` when discovery fails or the
 * target does not advertise `agent_auth`.
 */
export async function discoverAuthMd(
  origin: string,
  opts?: { allowLoopback?: boolean; timeoutMs?: number },
): Promise<AuthMdDiscoveryResult | null> {
  let baseOrigin: string;
  try {
    baseOrigin = canonicalOrigin(origin);
  } catch {
    return null;
  }

  const fetchOpts = {
    allowLoopback: opts?.allowLoopback,
    timeoutMs: opts?.timeoutMs ?? 3_000,
  };

  const prm = await fetchParsedJson(
    `${baseOrigin}/.well-known/oauth-protected-resource`,
    OAuthProtectedResourceMetadataSchema,
    fetchOpts,
  );
  if (prm === null) return null;

  const firstAs = prm.authorization_servers[0];
  if (firstAs === undefined) return null;

  const asBase = firstAs.replace(/\/+$/, "");
  const asMetadata = await fetchParsedJson(
    `${asBase}/.well-known/oauth-authorization-server`,
    OAuthAuthorizationServerMetadataSchema,
    fetchOpts,
  );
  if (asMetadata === null || asMetadata.agent_auth === undefined) {
    return null;
  }

  const agentAuth = asMetadata.agent_auth;
  const supportsIdJag =
    agentAuth.identity_types_supported.includes("identity_assertion") &&
    (agentAuth.identity_assertion?.assertion_types_supported.includes(
      ID_JAG_ASSERTION_TYPE,
    ) ??
      false);
  const tosUrl = asMetadata.op_tos_uri ?? agentAuth.terms?.url ?? null;

  return {
    origin: baseOrigin,
    prm,
    asMetadata,
    agentAuth,
    supportsIdJag,
    tosUrl,
  };
}

/** Signs an ES256 `oauth-id-jag+jwt` Identity Assertion. */
export async function signIdJag(
  claims: IdJagClaims,
  privateJwk: Es256PrivateJwk,
  kid?: string,
): Promise<string> {
  const validated = IdJagClaimsSchema.parse(claims);
  return signCompactJws(validated, privateJwk, {
    alg: "ES256",
    typ: ID_JAG_TYP,
    kid: kid ?? privateJwk.kid,
  });
}

export interface VerifyAuthMdJwtOptions {
  issuer: string | string[];
  audience: string | string[];
  allowLoopback?: boolean;
  clockToleranceSeconds?: number;
  currentDate?: Date;
}

/** Verifies an ES256 `oauth-id-jag+jwt` against a remote JWKS. */
export async function verifyIdJagWithJwks(
  jwt: string,
  jwksUrl: string,
  opts: VerifyAuthMdJwtOptions,
): Promise<{ protectedHeader: ProtectedHeaderParameters; claims: IdJagClaims }> {
  const verified = await verifyCompactJwsWithJwks(jwt, jwksUrl, {
    alg: "ES256",
    typ: ID_JAG_TYP,
    ...opts,
  });
  const claims = IdJagClaimsSchema.parse(verified.payload);
  return { protectedHeader: verified.protectedHeader, claims };
}

/** Signs an ES256 `secevent+jwt` Security Event Token. */
export async function signSecEventJwt(
  claims: SecEventClaims,
  privateJwk: Es256PrivateJwk,
  kid?: string,
): Promise<string> {
  const validated = SecEventClaimsSchema.parse(claims);
  return signCompactJws(validated, privateJwk, {
    alg: "ES256",
    typ: SECEVENT_TYP,
    kid: kid ?? privateJwk.kid,
  });
}

/** Verifies an ES256 `secevent+jwt` against a remote JWKS without requiring `exp`. */
export async function verifySecEventJwtWithJwks(
  jwt: string,
  jwksUrl: string,
  opts: VerifyAuthMdJwtOptions,
): Promise<{
  protectedHeader: ProtectedHeaderParameters;
  claims: SecEventClaims;
}> {
  const verified = await verifyCompactJwsWithJwks(jwt, jwksUrl, {
    alg: "ES256",
    typ: SECEVENT_TYP,
    requireExp: false,
    ...opts,
  });
  const claims = SecEventClaimsSchema.parse(verified.payload);
  return { protectedHeader: verified.protectedHeader, claims };
}
