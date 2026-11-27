/**
 * Interactive Demo Hub configuration.
 *
 * The Hub is stateless. It needs its own indexed origin, the six peer origins
 * it probes and drives, and an optional operator token forwarded only to the
 * providers' demo-control routes. HTTPS is required except for local
 * development: loopback HTTP is accepted only when
 * `SANDBOX_ALLOW_LOOPBACK=true`.
 */
import type { NetworkLinks } from "@demo-network/demo-ui";

/** Structural environment accepted by the Worker and Node entrypoints. */
export interface HubEnv {
  HUB_ORIGIN?: string;
  BROKER_ALPHA_URL?: string;
  BROKER_BETA_URL?: string;
  RP_DIRECTORY_URL?: string;
  PROVIDER_REFERENCE_URL?: string;
  PROVIDER_FEDERATED_URL?: string;
  PROVIDER_UNVERIFIED_URL?: string;
  PROVIDER_AUTHMD_URL?: string;
  DEMO_ADMIN_TOKEN?: string;
  SANDBOX_ALLOW_LOOPBACK?: string;
  PORT?: string;
  [name: string]: unknown;
}

/** Fully resolved Hub configuration. */
export interface HubConfig {
  env: HubEnv;
  origin: string;
  alpha: string;
  beta: string;
  rpDirectory: string;
  reference: string;
  federated: string;
  unverified: string;
  authmd: string;
  adminToken: string | null;
  allowLoopback: boolean;
  /** True when `origin` is a local http://localhost development origin. */
  devLoopback: boolean;
  network: NetworkLinks;
}

export const DEFAULT_HUB_ORIGIN = "https://agentregistrardemobroker.com";
export const DEFAULT_BROKER_ALPHA_URL =
  "https://alpha.agentregistrardemobroker.com";
export const DEFAULT_BROKER_BETA_URL =
  "https://beta.agentregistrardemobroker.com";
export const DEFAULT_RP_DIRECTORY_URL = "https://agentregistrardemorp.com";
export const DEFAULT_PROVIDER_REFERENCE_URL =
  "https://reference.agentregistrardemorp.com";
export const DEFAULT_PROVIDER_FEDERATED_URL =
  "https://federated.agentregistrardemorp.com";
export const DEFAULT_PROVIDER_UNVERIFIED_URL =
  "https://unverified.agentregistrardemorp.com";
export const DEFAULT_PROVIDER_AUTHMD_URL =
  "https://authmd.agentregistrardemorp.com";

const DEV_HOSTNAMES = new Set(["localhost", "127.0.0.1"]);

/** A configuration problem surfaced as a 500 by the app error handler. */
export class HubConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HubConfigError";
  }
}

function readString(env: HubEnv, name: string): string | undefined {
  const value = env[name];
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}

function readFlag(env: HubEnv, name: string): boolean {
  const value = readString(env, name)?.toLowerCase();
  return value === "true" || value === "1";
}

/**
 * Canonicalizes and validates a public origin, failing closed. Only
 * `http://localhost` and `http://127.0.0.1` may use plain HTTP, and only when
 * loopback development is explicitly enabled.
 */
export function resolvePublicOrigin(
  raw: string | undefined,
  fallback: string,
  name: string,
  allowLoopback: boolean,
): { origin: string; devLoopback: boolean } {
  const value = raw ?? fallback;
  if (value.includes("*")) {
    throw new HubConfigError(`${name} must be configured as a canonical origin.`);
  }

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new HubConfigError(`${name} is not a valid URL origin.`);
  }

  if (
    url.username !== "" ||
    url.password !== "" ||
    url.search !== "" ||
    url.hash !== "" ||
    (url.pathname !== "/" && url.pathname !== "")
  ) {
    throw new HubConfigError(
      `${name} must not contain userinfo, a path, a query, or a fragment.`,
    );
  }

  const devLoopback =
    allowLoopback &&
    url.protocol === "http:" &&
    DEV_HOSTNAMES.has(url.hostname.toLowerCase());

  if (url.protocol !== "https:" && !devLoopback) {
    throw new HubConfigError(
      `${name} must use HTTPS; HTTP is allowed only for localhost/127.0.0.1 when SANDBOX_ALLOW_LOOPBACK=true.`,
    );
  }

  return { origin: url.origin, devLoopback };
}

/** Resolves and validates every environment-derived Hub setting. */
export function loadHubConfig(env: HubEnv): HubConfig {
  const allowLoopback = readFlag(env, "SANDBOX_ALLOW_LOOPBACK");
  const { origin, devLoopback } = resolvePublicOrigin(
    readString(env, "HUB_ORIGIN"),
    DEFAULT_HUB_ORIGIN,
    "HUB_ORIGIN",
    allowLoopback,
  );
  const { origin: alpha } = resolvePublicOrigin(
    readString(env, "BROKER_ALPHA_URL"),
    DEFAULT_BROKER_ALPHA_URL,
    "BROKER_ALPHA_URL",
    allowLoopback,
  );
  const { origin: beta } = resolvePublicOrigin(
    readString(env, "BROKER_BETA_URL"),
    DEFAULT_BROKER_BETA_URL,
    "BROKER_BETA_URL",
    allowLoopback,
  );
  const { origin: rpDirectory } = resolvePublicOrigin(
    readString(env, "RP_DIRECTORY_URL"),
    DEFAULT_RP_DIRECTORY_URL,
    "RP_DIRECTORY_URL",
    allowLoopback,
  );
  const { origin: reference } = resolvePublicOrigin(
    readString(env, "PROVIDER_REFERENCE_URL"),
    DEFAULT_PROVIDER_REFERENCE_URL,
    "PROVIDER_REFERENCE_URL",
    allowLoopback,
  );
  const { origin: federated } = resolvePublicOrigin(
    readString(env, "PROVIDER_FEDERATED_URL"),
    DEFAULT_PROVIDER_FEDERATED_URL,
    "PROVIDER_FEDERATED_URL",
    allowLoopback,
  );
  const { origin: unverified } = resolvePublicOrigin(
    readString(env, "PROVIDER_UNVERIFIED_URL"),
    DEFAULT_PROVIDER_UNVERIFIED_URL,
    "PROVIDER_UNVERIFIED_URL",
    allowLoopback,
  );
  const { origin: authmd } = resolvePublicOrigin(
    readString(env, "PROVIDER_AUTHMD_URL"),
    DEFAULT_PROVIDER_AUTHMD_URL,
    "PROVIDER_AUTHMD_URL",
    allowLoopback,
  );

  return {
    env,
    origin,
    alpha,
    beta,
    rpDirectory,
    reference,
    federated,
    unverified,
    authmd,
    adminToken: readString(env, "DEMO_ADMIN_TOKEN") ?? null,
    allowLoopback,
    devLoopback,
    network: {
      hub: origin,
      brokerAlpha: alpha,
      brokerBeta: beta,
      rpDirectory,
      providerReference: reference,
      providerFederated: federated,
      providerUnverified: unverified,
      providerAuthMd: authmd,
    },
  };
}
