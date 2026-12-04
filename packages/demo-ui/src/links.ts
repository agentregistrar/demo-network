/**
 * Canonical public links for the Agent Registrar demo network.
 *
 * Product links are fixed. Network host links are resolved per deployment from
 * the environment, falling back to the live demo origins from the plan.
 */

/** The production Agent Registrar broker. Never simulated by this repo. */
export const PRODUCTION_BROKER_URL = "https://agentregistrar.dev";

/** Public developer documentation for the production product. */
export const DOCS_URL = "https://agentregistrar.dev/docs/";

/** Documentation for this demo network specifically. */
export const DEMO_DOCS_URL = "https://agentregistrar.dev/docs/demo/";

/** Public Apache-2.0 protocol specification repository. */
export const SPEC_URL = "https://github.com/agentregistrar/spec";

/** This repository. */
export const DEMO_REPO_URL = "https://github.com/agentregistrar/demo-network";

/** Version-pinned public discovery package used by validators and clients. */
export const DISCOVERY_PACKAGE = "@agentregistrar/discovery@2.3.0";

/** Resolved origins for every host in the demo network. */
export interface NetworkLinks {
  readonly hub: string;
  readonly brokerAlpha: string;
  readonly brokerBeta: string;
  readonly rpDirectory: string;
  readonly providerReference: string;
  readonly providerFederated: string;
  readonly providerUnverified: string;
  readonly providerAuthMd: string;
}

/**
 * Any environment-shaped record. Values that are not strings, or that are
 * empty after trimming, are ignored by {@link resolveNetworkLinks}.
 */
export type NetworkEnv = { readonly [name: string]: unknown };

/**
 * Any object accepted as an environment bag, including typed Hono bindings.
 * Values are read structurally; missing, non-string, and empty entries are
 * ignored.
 */
export type NetworkEnvInput = object;

/** Environment variable names understood by {@link resolveNetworkLinks}. */
export const NETWORK_LINK_ENV_VARS = {
  hub: "HUB_URL",
  brokerAlpha: "BROKER_ALPHA_URL",
  brokerBeta: "BROKER_BETA_URL",
  rpDirectory: "RP_DIRECTORY_URL",
  providerReference: "PROVIDER_REFERENCE_URL",
  providerFederated: "PROVIDER_FEDERATED_URL",
  providerUnverified: "PROVIDER_UNVERIFIED_URL",
  providerAuthMd: "PROVIDER_AUTHMD_URL",
} as const satisfies Record<keyof NetworkLinks, string>;

/** Live demo origins, matching the host map in the plan. */
export const LIVE_NETWORK_LINKS: NetworkLinks = {
  hub: "https://agentregistrardemobroker.com",
  brokerAlpha: "https://alpha.agentregistrardemobroker.com",
  brokerBeta: "https://beta.agentregistrardemobroker.com",
  rpDirectory: "https://agentregistrardemorp.com",
  providerReference: "https://reference.agentregistrardemorp.com",
  providerFederated: "https://federated.agentregistrardemorp.com",
  providerUnverified: "https://unverified.agentregistrardemorp.com",
  providerAuthMd: "https://authmd.agentregistrardemorp.com",
};

/**
 * Alias kept for callers that use the layout without an environment. The
 * returned object is immutable by type; treat it as shared configuration.
 */
export const DEFAULT_NETWORK_LINKS: NetworkLinks = LIVE_NETWORK_LINKS;

function readEnv(env: NetworkEnvInput, name: string, fallback: string): string {
  const value = (env as NetworkEnv)[name];
  if (typeof value !== "string") return fallback;
  const trimmed = value.trim();
  return trimmed === "" ? fallback : trimmed;
}

/**
 * Resolves the eight demo host origins from `HUB_URL`, `BROKER_ALPHA_URL`,
 * `BROKER_BETA_URL`, `RP_DIRECTORY_URL`, `PROVIDER_REFERENCE_URL`,
 * `PROVIDER_FEDERATED_URL`, `PROVIDER_UNVERIFIED_URL`, and `PROVIDER_AUTHMD_URL`.
 *
 * Missing, non-string, and empty values fall back to the live demo origins.
 */
export function resolveNetworkLinks(env: NetworkEnvInput = {}): NetworkLinks {
  return {
    hub: readEnv(env, NETWORK_LINK_ENV_VARS.hub, LIVE_NETWORK_LINKS.hub),
    brokerAlpha: readEnv(
      env,
      NETWORK_LINK_ENV_VARS.brokerAlpha,
      LIVE_NETWORK_LINKS.brokerAlpha,
    ),
    brokerBeta: readEnv(
      env,
      NETWORK_LINK_ENV_VARS.brokerBeta,
      LIVE_NETWORK_LINKS.brokerBeta,
    ),
    rpDirectory: readEnv(
      env,
      NETWORK_LINK_ENV_VARS.rpDirectory,
      LIVE_NETWORK_LINKS.rpDirectory,
    ),
    providerReference: readEnv(
      env,
      NETWORK_LINK_ENV_VARS.providerReference,
      LIVE_NETWORK_LINKS.providerReference,
    ),
    providerFederated: readEnv(
      env,
      NETWORK_LINK_ENV_VARS.providerFederated,
      LIVE_NETWORK_LINKS.providerFederated,
    ),
    providerUnverified: readEnv(
      env,
      NETWORK_LINK_ENV_VARS.providerUnverified,
      LIVE_NETWORK_LINKS.providerUnverified,
    ),
    providerAuthMd: readEnv(
      env,
      NETWORK_LINK_ENV_VARS.providerAuthMd,
      LIVE_NETWORK_LINKS.providerAuthMd,
    ),
  };
}
