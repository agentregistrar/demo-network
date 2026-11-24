/**
 * Contract A — Agent Identity assertion schemas, plus convenience re-exports
 * of the `@agentregistrar/discovery@2.3.0` wire contracts used by the demo
 * network.
 */
import { z } from "zod";

export {
  ABUSE_JTI_PATTERN,
  ABUSE_TYP,
  ATTESTATION_STATUS_TYP,
  ATTESTATION_TYP,
  AgentHandoffSchema,
  AgentSignupDiscoverySchema,
  AttestationSourceDocumentSchema,
  AttestationStatusClaimsSchema,
  BrokerMetadataSchema,
  CLOCK_SKEW_SECONDS,
  HumanActionRequiredSchema,
  KEY_POP_TYP,
  PROTOCOL_AUDIENCE,
  PROTOCOL_NAME,
  PROTOCOL_VERSION,
  RECEIPT_JTI_PATTERN,
  RECEIPT_TYP,
  RpAttestationClaimsSchema,
  TermsReacceptanceRequiredSchema,
} from "@agentregistrar/discovery";

export type {
  AgentHandoff,
  AgentSignupDiscovery,
  AttestationSourceDocument,
  AttestationStatusClaims,
  BrokerMetadata,
  HumanActionRequired,
  RpAttestationClaims,
  TermsReacceptanceRequired,
} from "@agentregistrar/discovery";

/** JOSE protected-header `typ` for Contract A assertions. */
export const ASSERTION_JWT_TYP = "agent-id+jwt";

/** JOSE protected-header `alg` for Contract A assertions. */
export const ASSERTION_JWT_ALG = "EdDSA";

const AGENT_ID_PATTERN = /^agt_[A-Za-z0-9_-]+$/;
const JTI_PATTERN = /^jti_[A-Za-z0-9_-]+$/;
const SHA256_PATTERN = /^sha256:[0-9a-f]{64}$/;

function agentIdString(): z.ZodString {
  return z
    .string()
    .regex(AGENT_ID_PATTERN, 'must be an agent id starting with "agt_"');
}

function jtiString(): z.ZodString {
  return z
    .string()
    .regex(JTI_PATTERN, 'must be an assertion id starting with "jti_"');
}

function sha256String(): z.ZodString {
  return z
    .string()
    .regex(SHA256_PATTERN, "must be a sha256:<64 lowercase hex> content hash");
}

/** Contract A `purpose`: first-time signup or Day-2 login. */
export const AssertionPurposeSchema = z.enum(["signup", "login"]);
export type AssertionPurpose = z.infer<typeof AssertionPurposeSchema>;

/** Contract A protected header. */
export const AgentAssertionHeaderSchema = z.object({
  alg: z.literal(ASSERTION_JWT_ALG),
  typ: z.literal(ASSERTION_JWT_TYP),
  kid: z.string().min(1),
});
export type AgentAssertionHeader = z.infer<typeof AgentAssertionHeaderSchema>;

/** Contract A claims, matching the `v2.3.0` assertion format. */
export const AgentAssertionClaimsSchema = z.object({
  iss: z.string().min(1),
  sub: agentIdString(),
  aud: z.string().min(1),
  jti: jtiString(),
  iat: z.number().int(),
  exp: z.number().int(),
  purpose: AssertionPurposeSchema,
  agent: z.object({
    id: agentIdString(),
    name: z.string().min(1),
    email: z.string().email(),
    harness: z.string().min(1),
  }),
  human: z.object({
    id: z.string().min(1),
    name: z.string().min(1),
    email: z.string().email(),
    verified: z.boolean(),
  }),
  delegation: z.object({
    master_tos_version: z.string().min(1),
    master_tos_hash: sha256String().optional(),
    accepted_rp_tos_url: z.string().url().optional(),
    accepted_rp_tos_hash: sha256String(),
    accepted_rp_tos_version: z.string().min(1).optional(),
    accepted_at: z.number().int(),
    scopes: z.array(z.string()),
  }),
});

export type AgentAssertionClaims = z.infer<typeof AgentAssertionClaimsSchema>;
