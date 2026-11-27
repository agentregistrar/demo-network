/**
 * Broker configuration, protocol constants, and the local-development origin
 * projection used by every signed document.
 *
 * `BROKER_ISSUER` is the single source for the Contract I `issuer`, the
 * attestation/status `iss`, and every metadata URI. It is canonicalized to an
 * origin. HTTPS is always required except for the documented local-development
 * exception: `http://localhost` / `http://127.0.0.1` is accepted only when
 * `SANDBOX_ALLOW_LOOPBACK=true`, and only for validation purposes does it get
 * projected onto `https://broker.invalid`. Documents are always served and
 * signed with the configured origin unchanged.
 */
import { KEY_ID_PATTERN } from "@agentregistrar/discovery";

/** The two demo providers registered by the local bootstrap flow. */
export type DemoProviderKind = "reference" | "federated";

/** Structural environment accepted by the Worker and Node entrypoints. */
export interface BrokerEnv {
  BROKER_LABEL?: string;
  BROKER_ISSUER?: string;
  BROKER_CONTACT?: string;
  BROKER_KEY_ID?: string;
  BROKER_PRIVATE_JWK?: string;
  BROKER_ES256_KEY_ID?: string;
  BROKER_ES256_PRIVATE_JWK?: string;
  BROKER_ADMIN_TOKEN?: string;
  DEMO_ADMIN_TOKEN?: string;
  DEMO_PROVIDER?: string;
  DEMO_PROVIDER_CONTACT_EMAIL?: string;
  SANDBOX_ALLOW_LOOPBACK?: string;
  BROKER_ALPHA_PRIVATE_JWK?: string;
  BROKER_BETA_PRIVATE_JWK?: string;
  BROKER_ALPHA_ES256_PRIVATE_JWK?: string;
  BROKER_BETA_ES256_PRIVATE_JWK?: string;
  HUB_URL?: string;
  BROKER_ALPHA_URL?: string;
  BROKER_BETA_URL?: string;
  RP_DIRECTORY_URL?: string;
  PROVIDER_REFERENCE_URL?: string;
  PROVIDER_FEDERATED_URL?: string;
  PROVIDER_UNVERIFIED_URL?: string;
  PROVIDER_AUTHMD_URL?: string;
  [name: string]: unknown;
}

/** Fully resolved broker configuration (without the database handle). */
export interface BrokerConfig {
  env: BrokerEnv;
  issuer: string;
  label: string;
  contact: string;
  /** Email carried as `rp.contact.email` on attestations. */
  providerContactEmail: string;
  allowLoopback: boolean;
  /** True when `issuer` is the local http://localhost development origin. */
  devLoopback: boolean;
  keyId: string;
  privateJwkRaw: string | undefined;
  es256KeyId: string;
  es256PrivateJwkRaw: string | undefined;
  adminToken: string | null;
  demoProvider: DemoProviderKind;
  jwksUri: string;
  attestationStatusUri: string;
  abuseUri: string;
  signupReceiptUri: string;
}

/** A stable, typed HTTP error surfaced by the broker API. */
export class BrokerApiError extends Error {
  readonly status: 400 | 401 | 403 | 404 | 409 | 500 | 503;
  readonly code: string;
  readonly extra: Record<string, unknown>;
  readonly cors: boolean;

  constructor(
    status: BrokerApiError["status"],
    code: string,
    message: string,
    options: { extra?: Record<string, unknown>; cors?: boolean } = {},
  ) {
    super(message);
    this.name = "BrokerApiError";
    this.status = status;
    this.code = code;
    this.extra = options.extra ?? {};
    this.cors = options.cors === true;
  }
}

export const PROTOCOL_VERSION = "2.0";
export const METADATA_PATH = "/.well-known/agent-broker.json";
export const JWKS_PATH = "/.well-known/jwks.json";
export const PROVIDER_VERIFICATION_PATH = "/api/broker/provider-verification";
export const ATTESTATION_STATUS_PATH = "/api/broker/attestation-status";
export const SIGNUP_RECEIPT_PATH = "/api/broker/signup-receipt";
export const ABUSE_PATH = "/api/broker/report-abuse";
export const PROVIDER_ATTESTATION_PATH = "/api/provider/v1/attestation";
export const ADMIN_BOOTSTRAP_PATH = "/api/admin/bootstrap-provider";

export const DEFAULT_LABEL = "Sandbox Broker";
export const DEFAULT_CONTACT = "security@agentregistrardemobroker.com";
export const DEFAULT_KEY_ID = "broker-demo-1";
export const DEFAULT_ES256_KEY_ID = "broker-demo-es256-1";
export const METADATA_CACHE_CONTROL = "public, max-age=300";

/** The fixed placeholder used only when validating local-development origins. */
export const PROJECTED_ORIGIN = "https://broker.invalid";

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
 *
 * This mirrors `ulid().toLowerCase()` without importing the `ulid` package:
 * that package's ESM entry instantiates a PRNG at module load using `window`
 * or Node's `require`, and Cloudflare Workers provides neither.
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
function readString(env: BrokerEnv, name: string): string | undefined {
  const value = env[name];
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}

function readFlag(env: BrokerEnv, name: string): boolean {
  const value = readString(env, name)?.toLowerCase();
  return value === "true" || value === "1";
}

function slug(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
}

function inferDemoProvider(label: string): DemoProviderKind {
  const normalized = label.toLowerCase();
  if (normalized.includes("beta") || normalized.includes("federated")) {
    return "federated";
  }
  return "reference";
}

function configurationError(message: string): never {
  throw new BrokerApiError(500, "invalid_configuration", message);
}

/** Canonicalizes and validates the public broker origin, failing closed. */
function resolveIssuer(
  raw: string | undefined,
  allowLoopback: boolean,
): { issuer: string; devLoopback: boolean } {
  if (raw === undefined || raw.includes("*")) {
    configurationError("BROKER_ISSUER must be configured as a canonical origin.");
  }

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    configurationError("BROKER_ISSUER is not a valid URL origin.");
  }

  if (
    url.username !== "" ||
    url.password !== "" ||
    url.search !== "" ||
    url.hash !== "" ||
    (url.pathname !== "/" && url.pathname !== "")
  ) {
    configurationError(
      "BROKER_ISSUER must not contain userinfo, a path, a query, or a fragment.",
    );
  }

  const devLoopback =
    allowLoopback &&
    url.protocol === "http:" &&
    DEV_HOSTNAMES.has(url.hostname.toLowerCase());

  if (url.protocol !== "https:" && !devLoopback) {
    configurationError(
      "BROKER_ISSUER must use HTTPS; HTTP is allowed only for localhost/127.0.0.1 when SANDBOX_ALLOW_LOOPBACK=true.",
    );
  }

  return { issuer: url.origin, devLoopback };
}

function resolveContact(raw: string | undefined): string {
  const contact = raw ?? DEFAULT_CONTACT;
  if (contact.length > 256) {
    configurationError("BROKER_CONTACT must be at most 256 characters.");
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
  configurationError("BROKER_CONTACT must be an email address or an HTTPS URL.");
}

function resolveKeyId(env: BrokerEnv, label: string): string {
  const configured = readString(env, "BROKER_KEY_ID");
  if (configured !== undefined) {
    if (!KEY_ID_PATTERN.test(configured)) {
      configurationError(
        "BROKER_KEY_ID must be 1-64 characters of [A-Za-z0-9._-].",
      );
    }
    return configured;
  }
  const derived = `broker-${slug(label) || "demo"}-1`.slice(0, 64);
  return KEY_ID_PATTERN.test(derived) ? derived : DEFAULT_KEY_ID;
}

function resolvePrivateJwk(
  env: BrokerEnv,
  label: string,
): string | undefined {
  const direct = readString(env, "BROKER_PRIVATE_JWK");
  if (direct !== undefined) return direct;

  // Compatibility with the repo-wide .env variable names. The broker label
  // decides which sandbox key belongs to this deployment.
  const normalized = label.toLowerCase();
  if (normalized.includes("beta")) {
    return readString(env, "BROKER_BETA_PRIVATE_JWK");
  }
  if (normalized.includes("alpha")) {
    return readString(env, "BROKER_ALPHA_PRIVATE_JWK");
  }
  return undefined;
}

function resolveEs256KeyId(env: BrokerEnv, label: string): string {
  const configured = readString(env, "BROKER_ES256_KEY_ID");
  if (configured !== undefined) {
    if (!KEY_ID_PATTERN.test(configured)) {
      configurationError(
        "BROKER_ES256_KEY_ID must be 1-64 characters of [A-Za-z0-9._-].",
      );
    }
    return configured;
  }
  const derived = `broker-${slug(label) || "demo"}-es256-1`.slice(0, 64);
  return KEY_ID_PATTERN.test(derived) ? derived : DEFAULT_ES256_KEY_ID;
}

function resolveEs256PrivateJwk(
  env: BrokerEnv,
  label: string,
): string | undefined {
  const direct = readString(env, "BROKER_ES256_PRIVATE_JWK");
  if (direct !== undefined) return direct;

  const normalized = label.toLowerCase();
  if (normalized.includes("beta")) {
    return readString(env, "BROKER_BETA_ES256_PRIVATE_JWK");
  }
  if (normalized.includes("alpha")) {
    return readString(env, "BROKER_ALPHA_ES256_PRIVATE_JWK");
  }
  return undefined;
}

/** Resolves and validates every environment-derived broker setting. */
export function loadBrokerConfig(env: BrokerEnv): BrokerConfig {
  const allowLoopback = readFlag(env, "SANDBOX_ALLOW_LOOPBACK");
  const { issuer, devLoopback } = resolveIssuer(
    readString(env, "BROKER_ISSUER"),
    allowLoopback,
  );
  const label = readString(env, "BROKER_LABEL") ?? DEFAULT_LABEL;
  const contact = resolveContact(readString(env, "BROKER_CONTACT"));
  const providerContactEmail =
    readString(env, "DEMO_PROVIDER_CONTACT_EMAIL") ?? DEFAULT_CONTACT;

  if (!EMAIL_PATTERN.test(providerContactEmail)) {
    configurationError(
      "DEMO_PROVIDER_CONTACT_EMAIL must be a valid email address.",
    );
  }

  const configuredDemoProvider = readString(env, "DEMO_PROVIDER")?.toLowerCase();
  const demoProvider: DemoProviderKind =
    configuredDemoProvider === "reference" || configuredDemoProvider === "federated"
      ? configuredDemoProvider
      : inferDemoProvider(label);

  const adminToken =
    readString(env, "BROKER_ADMIN_TOKEN") ??
    readString(env, "DEMO_ADMIN_TOKEN") ??
    null;

  return {
    env,
    issuer,
    label,
    contact,
    providerContactEmail,
    allowLoopback,
    devLoopback,
    keyId: resolveKeyId(env, label),
    privateJwkRaw: resolvePrivateJwk(env, label),
    es256KeyId: resolveEs256KeyId(env, label),
    es256PrivateJwkRaw: resolveEs256PrivateJwk(env, label),
    adminToken,
    demoProvider,
    jwksUri: `${issuer}${JWKS_PATH}`,
    attestationStatusUri: `${issuer}${ATTESTATION_STATUS_PATH}`,
    abuseUri: `${issuer}${ABUSE_PATH}`,
    signupReceiptUri: `${issuer}${SIGNUP_RECEIPT_PATH}`,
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

/**
 * Projects Contract I metadata for local-development validation. The returned
 * copy is never served; `buildBrokerMetadata` serves the configured document.
 */
export function projectMetadataDocument(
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

/** Projects Contract G claims for local-development validation. */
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

/** Projects Contract I status claims for local-development validation. */
export function projectAttestationStatusClaims(
  claims: Record<string, unknown>,
): Record<string, unknown> {
  const projected: Record<string, unknown> = { ...claims };
  if (typeof claims.iss === "string") {
    projected.iss = projectLoopbackOrigin(claims.iss);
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
