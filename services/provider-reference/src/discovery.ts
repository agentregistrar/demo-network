/**
 * Contract D.1 discovery document for the Reference Provider.
 *
 * The document is a parameter document, not a capability catalog: widget
 * routes and the SKILL.md stay out of discovery and are pinned through the
 * Contract E `context` hash. Local HTTP origins are allowed by the published
 * schema only for `http://localhost` / `http://127.0.0.1`, so the document is
 * validated as built and served unchanged.
 */
import {
  AgentSignupDiscoverySchema,
  PROTOCOL_NAME,
  PROTOCOL_VERSION,
  type AgentSignupDiscovery,
} from "@agentregistrar/discovery";

import {
  DISCOVERY_PATH,
  LOGIN_PATH,
  SIGNUP_PATH,
  TERMS_PATH,
  ProviderApiError,
  type ProviderConfig,
} from "./config.ts";

/** Public path of the discovery document. */
export { DISCOVERY_PATH };

/** Builds and strictly validates the Contract D.1 document. */
export function buildDiscoveryDocument(
  config: ProviderConfig,
  termsVersion: string,
): AgentSignupDiscovery {
  const raw: Record<string, unknown> = {
    protocol: PROTOCOL_NAME,
    protocol_version: PROTOCOL_VERSION,
    audience: config.audience,
    provider_name: config.providerName,
    // `provider_url` is omitted for http loopback origins; the published schema
    // requires HTTPS there (the rest of the discovery document supports the
    // documented localhost development exception).
    ...(config.devLoopback ? {} : { provider_url: config.origin }),
    contact: config.contact,
    issuer_allowlist: [config.brokerIssuer],
    required_scopes: [...config.requiredScopes],
    attestation: {
      mode: "broker",
      uri: config.providerVerificationUri,
    },
    terms: {
      version: termsVersion,
      url: `${config.origin}${TERMS_PATH}`,
    },
    endpoints: {
      agent_signup: `${config.origin}${SIGNUP_PATH}`,
      agent_login: `${config.origin}${LOGIN_PATH}`,
    },
  };

  const parsed = AgentSignupDiscoverySchema.safeParse(raw);
  if (!parsed.success) {
    throw new ProviderApiError(
      500,
      "invalid_discovery",
      "The provider discovery document is not Contract D.1 conformant.",
    );
  }
  return parsed.data;
}
