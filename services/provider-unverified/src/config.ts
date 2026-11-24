/**
 * Minimal unverified provider configuration.
 *
 * There is no signing key, no broker account, and no attestation. The provider
 * only needs its own origin, audience, the assertion broker issuer whose JWKS
 * it trusts, and local storage.
 */
export interface UnverifiedEnv {
  PROVIDER_ORIGIN?: string;
  PROVIDER_AUDIENCE?: string;
  BROKER_ISSUER?: string;
  SANDBOX_ALLOW_LOOPBACK?: string;
  PORT?: string;
  SQLITE_PATH?: string;
  [name: string]: unknown;
}

export interface UnverifiedConfig {
  env: UnverifiedEnv;
  origin: string;
  audience: string;
  brokerIssuer: string;
  allowLoopback: boolean;
  /** True when `origin` is the local http://localhost development origin. */
  devLoopback: boolean;
  providerName: string;
  contact: string;
  jwksUri: string;
  requiredScopes: readonly string[];
}

/** A stable, typed HTTP error surfaced by the provider API. */
export class ProviderApiError extends Error {
  readonly status: 400 | 401 | 403 | 404 | 409 | 500 | 503;
  readonly code: string;
  readonly extra: Record<string, unknown>;

  constructor(
    status: ProviderApiError["status"],
    code: string,
    message: string,
    options: { extra?: Record<string, unknown> } = {},
  ) {
    super(message);
    this.name = "ProviderApiError";
    this.status = status;
    this.code = code;
    this.extra = options.extra ?? {};
  }
}

export const DISCOVERY_PATH = "/.well-known/agent-signup.json";
export const TERMS_PATH = "/terms";
export const SIGNUP_PATH = "/api/signup/agent";
export const JWKS_PATH = "/.well-known/jwks.json";

export const DEFAULT_PROVIDER_ORIGIN = "https://unverified.agentregistrardemorp.com";
export const DEFAULT_AUDIENCE = "demo-unverified";
export const DEFAULT_BROKER_ISSUER = "https://alpha.agentregistrardemobroker.com";
export const DEFAULT_PROVIDER_NAME = "Unverified Provider";
export const DEFAULT_CONTACT = "security@agentregistrardemorp.com";

/** Active demo terms version, published in discovery. */
export const TERMS_VERSION = "2026-11-24";

export const REQUIRED_SCOPES = ["identity:read", "tos:accept"] as const;

const DEV_HOSTNAMES = new Set(["localhost", "127.0.0.1"]);

/** Current time in whole UTC epoch seconds. */
export function nowEpochSeconds(now: Date = new Date()): number {
  return Math.floor(now.getTime() / 1_000);
}

const CROCKFORD_BASE32 = "0123456789abcdefghjkmnpqrstvwxyz";

function encodeUlidTime(milliseconds: number): string {
  let value = milliseconds;
  let encoded = "";
  for (let index = 0; index < 10; index += 1) {
    encoded = (CROCKFORD_BASE32[value % 32] ?? "0") + encoded;
    value = Math.floor(value / 32);
  }
  return encoded;
}

/** Generates a 26-character lowercase Crockford-base32 ULID from Web Crypto. */
export function newUlid(): string {
  const time = encodeUlidTime(Date.now());
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let random = "";
  for (let index = 0; index < 16; index += 1) {
    random += CROCKFORD_BASE32[(bytes[index] ?? 0) & 31] ?? "0";
  }
  return `${time}${random}`;
}

function readString(env: UnverifiedEnv, name: string): string | undefined {
  const value = env[name];
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}

function readFlag(env: UnverifiedEnv, name: string): boolean {
  const value = readString(env, name)?.toLowerCase();
  return value === "true" || value === "1";
}

function configurationError(message: string): never {
  throw new ProviderApiError(500, "invalid_configuration", message);
}

/** Canonicalizes and validates a public origin, failing closed. */
export function resolveOrigin(
  raw: string | undefined,
  name: string,
  allowLoopback: boolean,
): { origin: string; devLoopback: boolean } {
  if (raw === undefined || raw.includes("*")) {
    configurationError(`${name} must be configured as a canonical origin.`);
  }

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    configurationError(`${name} is not a valid URL origin.`);
  }

  if (
    url.username !== "" ||
    url.password !== "" ||
    url.search !== "" ||
    url.hash !== "" ||
    (url.pathname !== "/" && url.pathname !== "")
  ) {
    configurationError(
      `${name} must not contain userinfo, a path, a query, or a fragment.`,
    );
  }

  const devLoopback =
    allowLoopback &&
    url.protocol === "http:" &&
    DEV_HOSTNAMES.has(url.hostname.toLowerCase());

  if (url.protocol !== "https:" && !devLoopback) {
    configurationError(
      `${name} must use HTTPS; HTTP is allowed only for localhost/127.0.0.1 when SANDBOX_ALLOW_LOOPBACK=true.`,
    );
  }

  return { origin: url.origin, devLoopback };
}

function resolveAudience(raw: string | undefined): string {
  const audience = raw ?? DEFAULT_AUDIENCE;
  if (audience.length > 256 || /\s/.test(audience)) {
    configurationError(
      "PROVIDER_AUDIENCE must be a 1-256 character whitespace-free identifier.",
    );
  }
  return audience;
}

/** Resolves and validates every environment-derived provider setting. */
export function loadUnverifiedConfig(env: UnverifiedEnv): UnverifiedConfig {
  const allowLoopback = readFlag(env, "SANDBOX_ALLOW_LOOPBACK");
  const { origin, devLoopback } = resolveOrigin(
    readString(env, "PROVIDER_ORIGIN") ?? DEFAULT_PROVIDER_ORIGIN,
    "PROVIDER_ORIGIN",
    allowLoopback,
  );
  const { origin: brokerIssuer } = resolveOrigin(
    readString(env, "BROKER_ISSUER") ?? DEFAULT_BROKER_ISSUER,
    "BROKER_ISSUER",
    allowLoopback,
  );

  return {
    env,
    origin,
    audience: resolveAudience(readString(env, "PROVIDER_AUDIENCE")),
    brokerIssuer,
    allowLoopback,
    devLoopback,
    providerName: DEFAULT_PROVIDER_NAME,
    contact: DEFAULT_CONTACT,
    jwksUri: `${brokerIssuer}${JWKS_PATH}`,
    requiredScopes: REQUIRED_SCOPES,
  };
}
