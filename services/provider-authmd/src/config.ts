/**
 * Auth.md v0.6.0 Provider configuration and shared utility helpers.
 *
 * This module contains zero `node:*` imports so it can execute in both
 * Cloudflare Workers and Node 22.
 */

export interface ProviderAuthMdEnv {
  PROVIDER_ORIGIN?: string;
  PROVIDER_NAME?: string;
  TRUSTED_ISSUERS?: string;
  AUTHMD_KEY_ID?: string;
  AUTHMD_PRIVATE_JWK?: string;
  ID_JAG_MAX_AUTH_AGE_SECONDS?: string;
  DEMO_ADMIN_TOKEN?: string;
  SANDBOX_ALLOW_LOOPBACK?: string;
  PORT?: string;
  SQLITE_PATH?: string;
  [name: string]: unknown;
}

export interface ProviderAuthMdConfig {
  env: ProviderAuthMdEnv;
  origin: string;
  resource: string;
  providerName: string;
  trustedIssuers: string[];
  keyId: string;
  privateJwkRaw: string | undefined;
  idJagMaxAuthAgeSeconds: number;
  adminToken: string | null;
  allowLoopback: boolean;
  devLoopback: boolean;
  port: number;
  scopesSupported: readonly string[];
  preClaimScopes: readonly string[];
  postClaimScopes: readonly string[];
}

export class ProviderAuthMdError extends Error {
  readonly status: 400 | 401 | 403 | 404 | 409 | 500;
  readonly code: string;
  readonly extra: Record<string, unknown>;
  readonly cors: boolean;
  readonly headers: Record<string, string>;

  constructor(
    status: ProviderAuthMdError["status"],
    code: string,
    message: string,
    options: {
      extra?: Record<string, unknown>;
      cors?: boolean;
      headers?: Record<string, string>;
    } = {},
  ) {
    super(message);
    this.name = "ProviderAuthMdError";
    this.status = status;
    this.code = code;
    this.extra = options.extra ?? {};
    this.cors = options.cors === true;
    this.headers = options.headers ?? {};
  }
}

export const DEFAULT_PROVIDER_ORIGIN = "http://127.0.0.1:4114";
export const DEFAULT_PROVIDER_NAME = "Demo auth.md Provider";
export const DEFAULT_TRUSTED_ISSUERS = "http://127.0.0.1:4101";
export const DEFAULT_AUTHMD_KEY_ID = "authmd-es256-1";
export const DEFAULT_ID_JAG_MAX_AUTH_AGE_SECONDS = 3_600;
export const DEFAULT_PORT = 4114;

export const SCOPES_SUPPORTED = ["api.read", "api.write"] as const;
export const PRE_CLAIM_SCOPES = ["api.read"] as const;
export const POST_CLAIM_SCOPES = ["api.read", "api.write"] as const;

export const AUTH_MD_PATH = "/auth.md";
export const PRM_PATH = "/.well-known/oauth-protected-resource";
export const AS_METADATA_PATH = "/.well-known/oauth-authorization-server";
export const JWKS_PATH = "/.well-known/jwks.json";
export const TERMS_PATH = "/terms";
export const RESOURCE_PATH = "/api/resource";
export const IDENTITY_PATH = "/agent/identity";
export const CLAIM_START_PATH = "/agent/identity/claim";
export const CLAIM_COMPLETE_PATH = "/agent/identity/claim/complete";
export const CLAIM_UI_PATH = "/claim";
export const TOKEN_PATH = "/oauth2/token";
export const REVOKE_PATH = "/oauth2/revoke";
export const EVENT_NOTIFY_PATH = "/agent/event/notify";
export const ADMIN_CONFIG_PATH = "/api/admin/config";

export const REGISTRATION_TTL_SECONDS = 86_400;
export const CLAIM_TTL_SECONDS = 900;
export const ACCESS_TOKEN_TTL_SECONDS = 3_600;
export const ASSERTION_TTL_SECONDS = 3_600;
export const CLOCK_SKEW_TOLERANCE_SECONDS = 60;

const DEV_HOSTNAMES = new Set(["localhost", "127.0.0.1"]);
const KEY_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;
const CROCKFORD_BASE32 = "0123456789abcdefghjkmnpqrstvwxyz";

/** True for an object with string keys (never arrays). */
export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Current time in whole UTC epoch seconds. */
export function nowEpochSeconds(now: Date = new Date()): number {
  return Math.floor(now.getTime() / 1_000);
}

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

/** Generates lowercase hexadecimal random bytes from Web Crypto. */
export function randomHex(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

/** Constant-time-ish string equality over UTF-8 bytes. */
export function constantTimeEqual(left: string, right: string): boolean {
  const a = new TextEncoder().encode(left);
  const b = new TextEncoder().encode(right);
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let index = 0; index < a.length; index += 1) {
    difference |= (a[index] ?? 0) ^ (b[index] ?? 0);
  }
  return difference === 0;
}

function readString(
  env: ProviderAuthMdEnv,
  name: string,
): string | undefined {
  const value = env[name];
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}

function configurationError(message: string): never {
  throw new ProviderAuthMdError(500, "invalid_configuration", message);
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

function resolveTrustedIssuers(
  raw: string | undefined,
  allowLoopback: boolean,
): string[] {
  const input = raw ?? DEFAULT_TRUSTED_ISSUERS;
  const parts = input
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "");

  if (parts.length === 0) {
    configurationError("TRUSTED_ISSUERS must include at least one origin.");
  }

  const seen = new Set<string>();
  const resolved: string[] = [];
  for (const part of parts) {
    const { origin } = resolveOrigin(part, "TRUSTED_ISSUERS", allowLoopback);
    if (!seen.has(origin)) {
      seen.add(origin);
      resolved.push(origin);
    }
  }
  return resolved;
}

function resolveProviderName(raw: string | undefined): string {
  const name = raw ?? DEFAULT_PROVIDER_NAME;
  if (name.length > 128) {
    configurationError("PROVIDER_NAME must be at most 128 characters.");
  }
  return name;
}

function resolveKeyId(raw: string | undefined): string {
  const kid = raw ?? DEFAULT_AUTHMD_KEY_ID;
  if (!KEY_ID_PATTERN.test(kid)) {
    configurationError(
      "AUTHMD_KEY_ID must be 1-64 characters of [A-Za-z0-9._-].",
    );
  }
  return kid;
}

function resolveMaxAuthAge(raw: string | undefined): number {
  if (raw === undefined) return DEFAULT_ID_JAG_MAX_AUTH_AGE_SECONDS;
  if (!/^\d+$/.test(raw)) {
    configurationError(
      "ID_JAG_MAX_AUTH_AGE_SECONDS must be a non-negative integer.",
    );
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    configurationError(
      "ID_JAG_MAX_AUTH_AGE_SECONDS must be a non-negative integer.",
    );
  }
  return parsed;
}

function resolvePort(raw: string | undefined): number {
  if (raw === undefined) return DEFAULT_PORT;
  const parsed = Number.parseInt(raw, 10);
  return Number.isInteger(parsed) && parsed > 0 && parsed < 65_536
    ? parsed
    : DEFAULT_PORT;
}

/** Resolves and validates environment-derived config for `provider-authmd`. */
export function loadAuthMdProviderConfig(
  env: ProviderAuthMdEnv,
): ProviderAuthMdConfig {
  const explicitLoopback = readString(
    env,
    "SANDBOX_ALLOW_LOOPBACK",
  )?.toLowerCase();
  const rawOrigin = readString(env, "PROVIDER_ORIGIN");
  const allowLoopback =
    explicitLoopback === "true" || explicitLoopback === "1"
      ? true
      : explicitLoopback === "false" || explicitLoopback === "0"
        ? false
        : rawOrigin === undefined;

  const { origin, devLoopback } = resolveOrigin(
    rawOrigin ?? DEFAULT_PROVIDER_ORIGIN,
    "PROVIDER_ORIGIN",
    allowLoopback,
  );

  const trustedIssuers = resolveTrustedIssuers(
    readString(env, "TRUSTED_ISSUERS"),
    allowLoopback,
  );

  return {
    env,
    origin,
    resource: `${origin}/api/`,
    providerName: resolveProviderName(readString(env, "PROVIDER_NAME")),
    trustedIssuers,
    keyId: resolveKeyId(readString(env, "AUTHMD_KEY_ID")),
    privateJwkRaw: readString(env, "AUTHMD_PRIVATE_JWK"),
    idJagMaxAuthAgeSeconds: resolveMaxAuthAge(
      readString(env, "ID_JAG_MAX_AUTH_AGE_SECONDS"),
    ),
    adminToken: readString(env, "DEMO_ADMIN_TOKEN") ?? null,
    allowLoopback,
    devLoopback,
    port: resolvePort(readString(env, "PORT")),
    scopesSupported: SCOPES_SUPPORTED,
    preClaimScopes: PRE_CLAIM_SCOPES,
    postClaimScopes: POST_CLAIM_SCOPES,
  };
}
