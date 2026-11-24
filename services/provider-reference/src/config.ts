/**
 * Reference Provider configuration, protocol constants, and the local
 * development origin projection used by every signed document.
 *
 * `PROVIDER_ORIGIN` is the source for the Contract E `iss`, `service.origin`,
 * and the terms/context URLs. `BROKER_ISSUER` is the source for the Contract E
 * `aud`, the Contract A issuer allowlist, and every broker endpoint. Both are
 * canonicalized to origins. HTTPS is always required except for the documented
 * local-development exception: `http://localhost` / `http://127.0.0.1` is
 * accepted only when `SANDBOX_ALLOW_LOOPBACK=true`, and only for validation
 * purposes is it projected onto `https://provider.invalid`. Documents are
 * always served and signed with the configured origin unchanged.
 */
import { KEY_ID_PATTERN } from "@agentregistrar/discovery";

/** One codebase powers the demo network and the production playground. */
export type ProviderVariant = "demo" | "playground";

/** Structural environment accepted by the Worker and Node entrypoints. */
export interface ProviderEnv {
  PROVIDER_VARIANT?: string;
  PROVIDER_ORIGIN?: string;
  PROVIDER_AUDIENCE?: string;
  PROVIDER_NAME?: string;
  PROVIDER_CONTACT?: string;
  BROKER_ISSUER?: string;
  RP_PRIVATE_JWK?: string;
  REFERENCE_RP_PRIVATE_JWK?: string;
  PLAYGROUND_RP_PRIVATE_JWK?: string;
  RP_KEY_ID?: string;
  ORIGIN_VERIFY_TOKEN?: string;
  DEMO_ADMIN_TOKEN?: string;
  SANDBOX_ALLOW_LOOPBACK?: string;
  PORT?: string;
  SQLITE_PATH?: string;
  [name: string]: unknown;
}

/** Fully resolved provider configuration (without the database handle). */
export interface ProviderConfig {
  env: ProviderEnv;
  variant: ProviderVariant;
  origin: string;
  audience: string;
  providerName: string;
  contact: string;
  brokerIssuer: string;
  allowLoopback: boolean;
  /** True when `origin` is the local http://localhost development origin. */
  devLoopback: boolean;
  keyId: string;
  privateJwkRaw: string | undefined;
  originVerifyToken: string | null;
  adminToken: string | null;
  jwksUri: string;
  brokerMetadataUri: string;
  providerVerificationUri: string;
  abuseUri: string;
  signupReceiptUri: string;
  requiredScopes: readonly string[];
}

/** A stable, typed HTTP error surfaced by the provider API. */
export class ProviderApiError extends Error {
  readonly status: 400 | 401 | 403 | 404 | 409 | 422 | 500 | 502 | 503;
  readonly code: string;
  readonly extra: Record<string, unknown>;
  readonly cors: boolean;

  constructor(
    status: ProviderApiError["status"],
    code: string,
    message: string,
    options: { extra?: Record<string, unknown>; cors?: boolean } = {},
  ) {
    super(message);
    this.name = "ProviderApiError";
    this.status = status;
    this.code = code;
    this.extra = options.extra ?? {};
    this.cors = options.cors === true;
  }
}

export const PROTOCOL_VERSION = "2.0";
export const DISCOVERY_PATH = "/.well-known/agent-signup.json";
export const ORIGIN_VERIFY_PATH = "/.well-known/agent-signup-verify.txt";
export const TERMS_PATH = "/terms";
export const SKILL_PATH = "/docs/SKILL.md";
export const SIGNUP_PATH = "/api/signup/agent";
export const LOGIN_PATH = "/api/login/agent";
export const APPROVE_PATH = "/approve";
export const WIDGETS_PATH = "/api/widgets";
export const DEMO_CONFIG_PATH = "/api/demo/config";
export const DEMO_OUTBOX_PATH = "/api/demo/outbox";
export const DEMO_ABUSE_PATH = "/api/demo/report-abuse";

export const JWKS_PATH = "/.well-known/jwks.json";
export const BROKER_METADATA_PATH = "/.well-known/agent-broker.json";
export const PROVIDER_VERIFICATION_PATH = "/api/broker/provider-verification";
export const ABUSE_PATH = "/api/broker/report-abuse";
export const SIGNUP_RECEIPT_PATH = "/api/broker/signup-receipt";

export const DEFAULT_BROKER_ISSUER = "https://alpha.agentregistrardemobroker.com";
export const PLAYGROUND_BROKER_ISSUER = "https://agentregistrar.dev";
export const DEFAULT_PROVIDER_ORIGIN = "https://reference.agentregistrardemorp.com";
export const DEFAULT_AUDIENCE = "demo-reference";
export const DEFAULT_KEY_ID = "ref-key-1";
export const PLAYGROUND_KEY_ID = "playground-key-1";
export const DEFAULT_PROVIDER_NAME = "Reference Provider";
export const PLAYGROUND_PROVIDER_NAME = "Agent Registrar Playground Provider";
export const DEFAULT_CONTACT = "security@agentregistrardemorp.com";
export const PLAYGROUND_CONTACT = "security@agentregistrar.dev";

export const REQUIRED_SCOPES = ["identity:read", "tos:accept"] as const;

/** The fixed placeholder used only when validating local-development origins. */
export const PROJECTED_ORIGIN = "https://provider.invalid";

const DEV_HOSTNAMES = new Set(["localhost", "127.0.0.1"]);
const EMAIL_PATTERN = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

/** True for an object with string keys (never arrays). */
export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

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

/**
 * Generates a 26-character lowercase Crockford-base32 ULID from Web Crypto.
 * Mirrors `ulid().toLowerCase()` without importing the `ulid` package, whose
 * ESM entry instantiates a PRNG at module load using `window` or Node's
 * `require` and therefore cannot run in Cloudflare Workers.
 */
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

/** True for a canonical `http://localhost` / `http://127.0.0.1` origin. */
export function isLoopbackHttpOrigin(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      url.protocol === "http:" &&
      DEV_HOSTNAMES.has(url.hostname.toLowerCase()) &&
      value === url.origin
    );
  } catch {
    return false;
  }
}

/** True for any absolute `http://localhost` / `http://127.0.0.1` URL. */
export function isLoopbackHttpUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === "http:" && DEV_HOSTNAMES.has(url.hostname.toLowerCase());
  } catch {
    return false;
  }
}

/** Reads a trimmed string environment value, or `undefined` when empty. */
function readString(env: ProviderEnv, name: string): string | undefined {
  const value = env[name];
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}

function readFlag(env: ProviderEnv, name: string): boolean {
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

function resolveVariant(raw: string | undefined): ProviderVariant {
  if (raw === undefined) return "demo";
  if (raw === "demo" || raw === "playground") return raw;
  configurationError('PROVIDER_VARIANT must be "demo" or "playground".');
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

function resolveProviderName(raw: string | undefined, variant: ProviderVariant): string {
  const name =
    raw ?? (variant === "playground" ? PLAYGROUND_PROVIDER_NAME : DEFAULT_PROVIDER_NAME);
  if (name.length > 128) {
    configurationError("PROVIDER_NAME must be at most 128 characters.");
  }
  return name;
}

function resolveContact(raw: string | undefined, variant: ProviderVariant): string {
  const contact =
    raw ?? (variant === "playground" ? PLAYGROUND_CONTACT : DEFAULT_CONTACT);
  if (contact.length > 256) {
    configurationError("PROVIDER_CONTACT must be at most 256 characters.");
  }
  if (EMAIL_PATTERN.test(contact)) return contact;

  try {
    const url = new URL(contact);
    if (
      url.protocol === "https:" &&
      url.username === "" &&
      url.password === "" &&
      url.search === "" &&
      url.hash === ""
    ) {
      return contact;
    }
  } catch {
    // Fall through to the configuration error below.
  }
  configurationError("PROVIDER_CONTACT must be an email address or an HTTPS URL.");
}

function resolveKeyId(raw: string | undefined, variant: ProviderVariant): string {
  const configured = raw ?? (variant === "playground" ? PLAYGROUND_KEY_ID : DEFAULT_KEY_ID);
  if (!KEY_ID_PATTERN.test(configured)) {
    configurationError("RP_KEY_ID must be 1-64 characters of [A-Za-z0-9._-].");
  }
  return configured;
}

function resolvePrivateJwk(
  env: ProviderEnv,
  variant: ProviderVariant,
): string | undefined {
  const direct = readString(env, "RP_PRIVATE_JWK");
  if (direct !== undefined) return direct;
  return readString(
    env,
    variant === "playground" ? "PLAYGROUND_RP_PRIVATE_JWK" : "REFERENCE_RP_PRIVATE_JWK",
  );
}

/** Resolves and validates every environment-derived provider setting. */
export function loadProviderConfig(env: ProviderEnv): ProviderConfig {
  const allowLoopback = readFlag(env, "SANDBOX_ALLOW_LOOPBACK");
  const variant = resolveVariant(readString(env, "PROVIDER_VARIANT"));

  const defaultBrokerIssuer =
    variant === "playground" ? PLAYGROUND_BROKER_ISSUER : DEFAULT_BROKER_ISSUER;
  const { origin, devLoopback } = resolveOrigin(
    readString(env, "PROVIDER_ORIGIN") ?? DEFAULT_PROVIDER_ORIGIN,
    "PROVIDER_ORIGIN",
    allowLoopback,
  );
  const { origin: brokerIssuer } = resolveOrigin(
    readString(env, "BROKER_ISSUER") ?? defaultBrokerIssuer,
    "BROKER_ISSUER",
    allowLoopback,
  );

  const audience = resolveAudience(readString(env, "PROVIDER_AUDIENCE"));
  const keyId = resolveKeyId(readString(env, "RP_KEY_ID"), variant);

  return {
    env,
    variant,
    origin,
    audience,
    providerName: resolveProviderName(readString(env, "PROVIDER_NAME"), variant),
    contact: resolveContact(readString(env, "PROVIDER_CONTACT"), variant),
    brokerIssuer,
    allowLoopback,
    devLoopback,
    keyId,
    privateJwkRaw: resolvePrivateJwk(env, variant),
    originVerifyToken: readString(env, "ORIGIN_VERIFY_TOKEN") ?? null,
    adminToken: readString(env, "DEMO_ADMIN_TOKEN") ?? null,
    jwksUri: `${brokerIssuer}${JWKS_PATH}`,
    brokerMetadataUri: `${brokerIssuer}${BROKER_METADATA_PATH}`,
    providerVerificationUri: `${brokerIssuer}${PROVIDER_VERIFICATION_PATH}?origin=${encodeURIComponent(
      origin,
    )}&audience=${encodeURIComponent(audience)}`,
    abuseUri: `${brokerIssuer}${ABUSE_PATH}`,
    signupReceiptUri: `${brokerIssuer}${SIGNUP_RECEIPT_PATH}`,
    requiredScopes: REQUIRED_SCOPES,
  };
}

/**
 * Projects a localhost HTTP URL onto the fixed HTTPS placeholder while keeping
 * its path and query. Used only for schema validation, never for output.
 */
export function projectLoopbackUrl(value: string): string {
  if (!isLoopbackHttpUrl(value)) return value;
  const url = new URL(value);
  return `${PROJECTED_ORIGIN}${url.pathname}${url.search}`;
}

/** Projects one origin-valued claim field for local-development validation. */
export function projectLoopbackOrigin(value: string): string {
  return isLoopbackHttpOrigin(value) ? PROJECTED_ORIGIN : value;
}

/** Projects Contract E claims for local-development validation. */
export function projectReceiptClaims(
  claims: Record<string, unknown>,
): Record<string, unknown> {
  const projected: Record<string, unknown> = { ...claims };
  if (typeof claims.iss === "string") {
    projected.iss = projectLoopbackOrigin(claims.iss);
  }
  if (typeof claims.aud === "string") {
    projected.aud = projectLoopbackOrigin(claims.aud);
  }

  const service = claims.service;
  if (isRecord(service)) {
    const projectedService: Record<string, unknown> = { ...service };
    if (typeof service.origin === "string") {
      projectedService.origin = projectLoopbackOrigin(service.origin);
    }
    if (typeof service.provider_url === "string") {
      projectedService.provider_url = projectLoopbackUrl(service.provider_url);
    }
    projected.service = projectedService;
  }

  const tos = claims.tos;
  if (isRecord(tos) && typeof tos.url === "string") {
    projected.tos = { ...tos, url: projectLoopbackUrl(tos.url) };
  }

  const context = claims.context;
  if (isRecord(context) && typeof context.url === "string") {
    projected.context = { ...context, url: projectLoopbackUrl(context.url) };
  }

  return projected;
}

/** Projects Contract D.2 claims for local-development validation. */
export function projectAbuseClaims(
  claims: Record<string, unknown>,
): Record<string, unknown> {
  const projected: Record<string, unknown> = { ...claims };
  if (typeof claims.iss === "string") {
    projected.iss = projectLoopbackOrigin(claims.iss);
  }
  if (typeof claims.aud === "string") {
    projected.aud = projectLoopbackOrigin(claims.aud);
  }
  return projected;
}

/**
 * Projects Contract I broker metadata for local-development validation. The
 * returned copy is never used for outbound routing.
 */
export function projectBrokerMetadataDocument(
  document: Record<string, unknown>,
): Record<string, unknown> {
  const projected: Record<string, unknown> = { ...document };
  if (typeof document.issuer === "string") {
    projected.issuer = projectLoopbackOrigin(document.issuer);
  }
  for (const field of [
    "jwks_uri",
    "attestation_status_uri",
    "abuse_endpoint",
    "signup_receipt_endpoint",
  ]) {
    const value = document[field];
    if (typeof value === "string") projected[field] = projectLoopbackUrl(value);
  }
  return projected;
}

/** Projects Contract G attestation claims for local-development validation. */
export function projectAttestationClaims(
  claims: Record<string, unknown>,
): Record<string, unknown> {
  const projected: Record<string, unknown> = { ...claims };
  if (typeof claims.iss === "string") {
    projected.iss = projectLoopbackOrigin(claims.iss);
  }
  const rp = claims.rp;
  if (isRecord(rp) && typeof rp.origin === "string") {
    projected.rp = { ...rp, origin: projectLoopbackOrigin(rp.origin) };
  }
  return projected;
}

/** Length-independent-ish constant-time string comparison. */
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
