/**
 * Ed25519 / ES256 / JWS helpers for Agent Identity Protocol assertions,
 * attestations, ID-JAGs, and Security Event Tokens.
 */
import {
  SignJWT,
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
} from "jose";
import type {
  JWK,
  JWTPayload,
  JWTVerifyResult,
  ProtectedHeaderParameters,
} from "jose";

import { safeFetch } from "./http.ts";

/** Public Ed25519 JWK with the parameters required on the wire. */
export interface Ed25519PublicJwk extends JWK {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  alg: "EdDSA";
  use: "sig";
  kid: string;
}

/** Private Ed25519 JWK. Never commit or log this value. */
export interface Ed25519PrivateJwk extends Ed25519PublicJwk {
  d: string;
}

export interface Ed25519KeyPair {
  kid: string;
  privateJwk: Ed25519PrivateJwk;
  publicJwk: Ed25519PublicJwk;
}

/** Public ES256 (P-256) JWK with the parameters required on the wire. */
export interface Es256PublicJwk extends JWK {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  alg: "ES256";
  use: "sig";
  kid: string;
}

/** Private ES256 (P-256) JWK. Never commit or log this value. */
export interface Es256PrivateJwk extends Es256PublicJwk {
  d: string;
}

export interface Es256KeyPair {
  kid: string;
  privateJwk: Es256PrivateJwk;
  publicJwk: Es256PublicJwk;
}

export type JwsVerificationErrorCode =
  | "invalid_jws"
  | "unsupported_alg"
  | "unexpected_typ"
  | "missing_kid"
  | "unknown_kid"
  | "invalid_jwks"
  | "verification_failed";

/** Error thrown by the JWS verification helpers. */
export class JwsVerificationError extends Error {
  readonly code: JwsVerificationErrorCode;

  constructor(
    code: JwsVerificationErrorCode,
    message: string,
    options?: { cause?: unknown },
  ) {
    super(
      message,
      options?.cause === undefined ? undefined : { cause: options.cause },
    );
    this.name = "JwsVerificationError";
    this.code = code;
  }
}

export const DEFAULT_JWKS_CACHE_TTL_MS = 5 * 60 * 1000;
export const DEFAULT_CLOCK_TOLERANCE_SECONDS = 60;

interface JwksCacheEntry {
  keys: JWK[];
  fetchedAt: number;
}

const jwksCache = new Map<string, JwksCacheEntry>();

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function requireString(value: unknown, name: string): string {
  if (typeof value !== "string" || value === "") {
    throw new Error(`Generated JWK is missing "${name}"`);
  }
  return value;
}

/**
 * Generates an extractable Ed25519 key pair and returns canonical OKP JWKs
 * with `alg: "EdDSA"`, `use: "sig"`, and the supplied `kid`.
 */
export async function generateEd25519KeyPair(
  kid: string,
): Promise<Ed25519KeyPair> {
  if (kid === "") throw new Error("kid is required");

  const { privateKey, publicKey } = await generateKeyPair("EdDSA", {
    crv: "Ed25519",
    extractable: true,
  });

  const [rawPrivate, rawPublic] = await Promise.all([
    exportJWK(privateKey),
    exportJWK(publicKey),
  ]);

  const publicJwk: Ed25519PublicJwk = {
    kty: "OKP",
    crv: "Ed25519",
    x: requireString(rawPublic.x, "x"),
    alg: "EdDSA",
    use: "sig",
    kid,
  };

  const privateJwk: Ed25519PrivateJwk = {
    ...publicJwk,
    d: requireString(rawPrivate.d, "d"),
  };

  return { kid, privateJwk, publicJwk };
}

/**
 * Generates an extractable ES256 (P-256) key pair and returns canonical EC JWKs
 * with `alg: "ES256"`, `use: "sig"`, and the supplied `kid`.
 */
export async function generateEs256KeyPair(
  kid: string,
): Promise<Es256KeyPair> {
  if (kid === "") throw new Error("kid is required");

  const { privateKey, publicKey } = await generateKeyPair("ES256", {
    crv: "P-256",
    extractable: true,
  });

  const [rawPrivate, rawPublic] = await Promise.all([
    exportJWK(privateKey),
    exportJWK(publicKey),
  ]);

  const publicJwk: Es256PublicJwk = {
    kty: "EC",
    crv: "P-256",
    x: requireString(rawPublic.x, "x"),
    y: requireString(rawPublic.y, "y"),
    alg: "ES256",
    use: "sig",
    kid,
  };

  const privateJwk: Es256PrivateJwk = {
    ...publicJwk,
    d: requireString(rawPrivate.d, "d"),
  };

  return { kid, privateJwk, publicJwk };
}

/** Removes the private `d` parameter from an ES256 private JWK. */
export function exportPublicEs256Jwk(
  privateJwk: Es256PrivateJwk,
): Es256PublicJwk {
  const { d: _privateKey, ...publicJwk } = privateJwk;
  return publicJwk;
}

/** Removes the private `d` parameter from a JWK. */
export function exportPublicJwk(privateJwk: Ed25519PrivateJwk): Ed25519PublicJwk;
export function exportPublicJwk(privateJwk: Es256PrivateJwk): Es256PublicJwk;
export function exportPublicJwk(privateJwk: JWK): JWK;
export function exportPublicJwk(privateJwk: JWK): JWK {
  const { d: _privateKey, ...publicJwk } = privateJwk;
  return publicJwk;
}

/** Returns lowercase hexadecimal SHA-256 for a UTF-8 string or raw bytes. */
export async function sha256Hex(
  input: string | Uint8Array,
): Promise<string> {
  const bytes =
    typeof input === "string"
      ? new TextEncoder().encode(input)
      : new Uint8Array(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

/** Returns a `sha256:<64 lowercase hex>` content hash. */
export async function sha256Prefixed(
  input: string | Uint8Array,
): Promise<string> {
  return `sha256:${await sha256Hex(input)}`;
}

export interface SignCompactJwsOptions {
  typ: string;
  kid: string;
  alg?: "EdDSA" | "ES256";
}

/**
 * Signs a compact JWS with an Ed25519 or ES256 private JWK. Defaults to
 * `alg: "EdDSA"` when `opts.alg` is omitted.
 */
export async function signCompactJws(
  payload: JWTPayload | Record<string, unknown>,
  privateJwk: Ed25519PrivateJwk | Es256PrivateJwk | JWK,
  opts: SignCompactJwsOptions,
): Promise<string> {
  if (opts.kid === "") throw new Error("kid is required");
  if (opts.typ === "") throw new Error("typ is required");

  const alg = opts.alg ?? "EdDSA";
  const key = await importJWK(privateJwk, alg);
  return await new SignJWT(payload as JWTPayload)
    .setProtectedHeader({ alg, typ: opts.typ, kid: opts.kid })
    .sign(key);
}

export interface FetchJwksOptions {
  allowLoopback?: boolean;
  cacheTtlMs?: number;
  forceRefresh?: boolean;
}

function parseJwks(bodyText: string): JWK[] {
  let document: unknown;
  try {
    document = JSON.parse(bodyText);
  } catch (error) {
    throw new JwsVerificationError(
      "invalid_jwks",
      "JWKS response is not valid JSON",
      { cause: error },
    );
  }

  if (
    typeof document !== "object" ||
    document === null ||
    !("keys" in document) ||
    !Array.isArray((document as { keys: unknown }).keys)
  ) {
    throw new JwsVerificationError(
      "invalid_jwks",
      "JWKS document must be an object with a keys array",
    );
  }

  const keys = (document as { keys: unknown[] }).keys.filter(
    (key): key is JWK =>
      typeof key === "object" &&
      key !== null &&
      typeof (key as { kty?: unknown }).kty === "string",
  );

  if (keys.length === 0) {
    throw new JwsVerificationError("invalid_jwks", "JWKS document has no keys");
  }

  return keys;
}

/**
 * Fetches a JWKS through {@link safeFetch} and caches the parsed keys for five
 * minutes by default.
 */
export async function fetchJwks(
  jwksUrl: string,
  opts: FetchJwksOptions = {},
): Promise<JWK[]> {
  const cacheTtlMs = opts.cacheTtlMs ?? DEFAULT_JWKS_CACHE_TTL_MS;
  const cached = jwksCache.get(jwksUrl);
  if (
    opts.forceRefresh !== true &&
    cached !== undefined &&
    Date.now() - cached.fetchedAt < cacheTtlMs
  ) {
    return cached.keys;
  }

  const response = await safeFetch(jwksUrl, {
    headers: { accept: "application/json" },
    allowLoopback: opts.allowLoopback,
  });

  if (!response.ok) {
    throw new JwsVerificationError(
      "invalid_jwks",
      `JWKS request failed with status ${response.status}`,
    );
  }

  const keys = parseJwks(response.bodyText);
  jwksCache.set(jwksUrl, { keys, fetchedAt: Date.now() });
  return keys;
}

/** Clears the process-local JWKS cache. */
export function clearJwksCache(): void {
  jwksCache.clear();
}

export interface VerifyCompactJwsOptions {
  /** Required protected-header `typ`, for example `"agent-id+jwt"`. */
  typ: string;
  /** Expected `iss` value or values. Required. */
  issuer: string | string[];
  /** Expected `aud` value or values. Required. */
  audience: string | string[];
  alg?: "EdDSA" | "ES256";
  requireExp?: boolean;
  clockToleranceSeconds?: number;
  jwksCacheTtlMs?: number;
  allowLoopback?: boolean;
  currentDate?: Date;
}

export interface VerifiedCompactJws {
  protectedHeader: ProtectedHeaderParameters;
  payload: JWTPayload;
  result: JWTVerifyResult;
}

function selectKey(
  keys: JWK[],
  kid: string,
  alg: "EdDSA" | "ES256",
): JWK | undefined {
  return keys.find((key) => {
    if (key.kid !== kid) return false;
    if (alg === "ES256") {
      return key.kty === "EC" && key.crv === "P-256";
    }
    return key.kty === "OKP" && key.crv === "Ed25519";
  });
}

/**
 * Verifies a compact JWS against a remote JWKS.
 *
 * Enforces the expected `alg` (default `"EdDSA"`), the requested `typ`, an
 * `iss`/`aud` match, `exp` (required unless `requireExp` is `false`), and
 * `nbf` when present, with a 60 second default clock skew. The JWKS is fetched
 * only through {@link safeFetch} and cached for five minutes.
 */
export async function verifyCompactJwsWithJwks(
  jws: string,
  jwksUrl: string,
  opts: VerifyCompactJwsOptions,
): Promise<VerifiedCompactJws> {
  const expectedAlg = opts.alg ?? "EdDSA";

  let protectedHeader: ProtectedHeaderParameters;
  try {
    protectedHeader = decodeProtectedHeader(jws);
  } catch (error) {
    throw new JwsVerificationError("invalid_jws", "Malformed compact JWS", {
      cause: error,
    });
  }

  if (protectedHeader.alg !== expectedAlg) {
    throw new JwsVerificationError(
      "unsupported_alg",
      `Unsupported JWS algorithm: ${String(protectedHeader.alg)}`,
    );
  }

  if (protectedHeader.typ !== opts.typ) {
    throw new JwsVerificationError(
      "unexpected_typ",
      `Unexpected JWS typ: ${String(protectedHeader.typ)}`,
    );
  }

  const kid =
    typeof protectedHeader.kid === "string" ? protectedHeader.kid : "";
  if (kid === "") {
    throw new JwsVerificationError("missing_kid", "JWS header has no kid");
  }

  const fetchOptions: FetchJwksOptions = {
    allowLoopback: opts.allowLoopback,
    cacheTtlMs: opts.jwksCacheTtlMs,
  };

  let keys = await fetchJwks(jwksUrl, fetchOptions);
  let jwk = selectKey(keys, kid, expectedAlg);

  if (jwk === undefined) {
    keys = await fetchJwks(jwksUrl, { ...fetchOptions, forceRefresh: true });
    jwk = selectKey(keys, kid, expectedAlg);
  }

  if (jwk === undefined) {
    throw new JwsVerificationError(
      "unknown_kid",
      `No ${expectedAlg === "ES256" ? "ES256" : "Ed25519"} key with kid "${kid}" in JWKS`,
    );
  }

  const key = await importJWK(jwk, expectedAlg);

  try {
    const result = await jwtVerify(jws, key, {
      algorithms: [expectedAlg],
      typ: opts.typ,
      issuer: opts.issuer,
      audience: opts.audience,
      clockTolerance:
        opts.clockToleranceSeconds ?? DEFAULT_CLOCK_TOLERANCE_SECONDS,
      requiredClaims: opts.requireExp === false ? [] : ["exp"],
      currentDate: opts.currentDate,
    });

    return { protectedHeader, payload: result.payload, result };
  } catch (error) {
    throw new JwsVerificationError(
      "verification_failed",
      `JWS verification failed: ${errorMessage(error)}`,
      { cause: error },
    );
  }
}

/**
 * Decodes a compact JWS without verifying the signature. Intended for the
 * Wire Inspector and local debugging, never for authorization decisions.
 */
export function decodeJwtUnverified(jws: string): {
  header: ProtectedHeaderParameters;
  payload: JWTPayload;
} {
  return {
    header: decodeProtectedHeader(jws),
    payload: decodeJwt(jws),
  };
}
