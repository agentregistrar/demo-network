/**
 * Demo RP Directory configuration.
 *
 * The directory is stateless: it only needs its own public origin, the four
 * provider origins it links to, and the Hub origin used for the funnel CTA.
 * HTTPS is required except for the documented local-development exception:
 * loopback HTTP origins are accepted only when `SANDBOX_ALLOW_LOOPBACK=true`.
 */

/** Structural environment accepted by the Worker and Node entrypoints. */
export interface RpDirectoryEnv {
  RP_DIRECTORY_ORIGIN?: string;
  PROVIDER_REFERENCE_URL?: string;
  PROVIDER_FEDERATED_URL?: string;
  PROVIDER_UNVERIFIED_URL?: string;
  PROVIDER_AUTHMD_URL?: string;
  HUB_URL?: string;
  SANDBOX_ALLOW_LOOPBACK?: string;
  PORT?: string;
  [name: string]: unknown;
}

/** One simulated provider shown on the directory page. */
export interface DirectoryProvider {
  /** Stable key used for CSS classes and probe labels. */
  key: "reference" | "federated" | "unverified" | "authmd";
  protocol?: "aip" | "auth.md";
  name: string;
  origin: string;
  summary: string;
}

/** Fully resolved directory configuration. */
export interface RpDirectoryConfig {
  env: RpDirectoryEnv;
  origin: string;
  hub: string;
  allowLoopback: boolean;
  /** True when `origin` is a local http://localhost development origin. */
  devLoopback: boolean;
  providers: readonly DirectoryProvider[];
}

export const DEFAULT_RP_DIRECTORY_ORIGIN = "https://agentregistrardemorp.com";
export const DEFAULT_HUB_URL = "https://agentregistrardemobroker.com";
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
export class DirectoryConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DirectoryConfigError";
  }
}

function readString(
  env: RpDirectoryEnv,
  name: string,
): string | undefined {
  const value = env[name];
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}

function readFlag(env: RpDirectoryEnv, name: string): boolean {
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
    throw new DirectoryConfigError(
      `${name} must be configured as a canonical origin.`,
    );
  }

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new DirectoryConfigError(`${name} is not a valid URL origin.`);
  }

  if (
    url.username !== "" ||
    url.password !== "" ||
    url.search !== "" ||
    url.hash !== "" ||
    (url.pathname !== "/" && url.pathname !== "")
  ) {
    throw new DirectoryConfigError(
      `${name} must not contain userinfo, a path, a query, or a fragment.`,
    );
  }

  const devLoopback =
    allowLoopback &&
    url.protocol === "http:" &&
    DEV_HOSTNAMES.has(url.hostname.toLowerCase());

  if (url.protocol !== "https:" && !devLoopback) {
    throw new DirectoryConfigError(
      `${name} must use HTTPS; HTTP is allowed only for localhost/127.0.0.1 when SANDBOX_ALLOW_LOOPBACK=true.`,
    );
  }

  return { origin: url.origin, devLoopback };
}

/** Resolves and validates every environment-derived directory setting. */
export function loadRpDirectoryConfig(
  env: RpDirectoryEnv,
): RpDirectoryConfig {
  const allowLoopback = readFlag(env, "SANDBOX_ALLOW_LOOPBACK");
  const { origin, devLoopback } = resolvePublicOrigin(
    readString(env, "RP_DIRECTORY_ORIGIN"),
    DEFAULT_RP_DIRECTORY_ORIGIN,
    "RP_DIRECTORY_ORIGIN",
    allowLoopback,
  );
  const { origin: hub } = resolvePublicOrigin(
    readString(env, "HUB_URL"),
    DEFAULT_HUB_URL,
    "HUB_URL",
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
    hub,
    allowLoopback,
    devLoopback,
    providers: [
      {
        key: "reference",
        protocol: "aip",
        name: "Reference Provider",
        origin: reference,
        summary:
          "Full v2.3.0 relying party with broker-managed attestation, Day-2 login, terms reacceptance, human step-up, and a signed signup receipt outbox.",
      },
      {
        key: "federated",
        protocol: "aip",
        name: "Federated Provider",
        origin: federated,
        summary:
          "Cross-broker relying party. Broker Alpha asserts the agent while Broker Beta attests this provider's receipt key, proving federated receipts.",
      },
      {
        key: "unverified",
        protocol: "aip",
        name: "Unverified Provider",
        origin: unverified,
        summary:
          "Minimal conformant relying party with no attestation. It shows why the default verify policy fails closed for unproven providers.",
      },
      {
        key: "authmd",
        protocol: "auth.md",
        name: "auth.md Provider",
        origin: authmd,
        summary:
          "Simulated WorkOS auth.md v0.6.0 service with ES256 ID-JAG verification, claim ceremony, and RFC 8935 SET revocation.",
      },
    ],
  };
}
