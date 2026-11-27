/**
 * ES256 (P-256) signing and self-verification helpers for `provider-authmd`.
 *
 * Private key material (`d`) is never logged or persisted in SQLite.
 * This module contains zero `node:*` imports.
 */
import {
  decodeProtectedHeader,
  exportJWK,
  importJWK,
  jwtVerify,
  type JWK,
  type JWTPayload,
} from "jose";

import {
  ID_JAG_TYP,
  exportPublicEs256Jwk,
  signCompactJws,
  type Es256PrivateJwk,
  type Es256PublicJwk,
} from "@demo-network/shared-protocol";

import {
  ASSERTION_TTL_SECONDS,
  CLOCK_SKEW_TOLERANCE_SECONDS,
  ProviderAuthMdError,
  isRecord,
  nowEpochSeconds,
  type ProviderAuthMdConfig,
} from "./config.ts";

export interface ServiceIdJagInput {
  sub: string;
  iat?: number;
  exp?: number;
  email?: string;
  email_verified?: boolean;
}

export interface VerifiedServiceIdJag {
  jti: string;
  iss: string;
  sub: string;
  aud: string;
  iat?: number;
  exp: number;
  email?: string;
  email_verified?: boolean;
  payload: JWTPayload;
}

function keyUnavailable(message: string): never {
  throw new ProviderAuthMdError(500, "signing_key_unavailable", message);
}

/**
 * Parses and validates an ES256 (P-256) private JWK, verifying via `jose`
 * import/export that the public coordinates match the private key.
 * Never logs or exposes `d`.
 */
export async function parseEs256PrivateJwk(
  raw: string | undefined,
  kid: string,
): Promise<Es256PrivateJwk> {
  if (raw === undefined) {
    keyUnavailable(
      "No auth.md signing key is configured; set AUTHMD_PRIVATE_JWK.",
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    keyUnavailable("AUTHMD_PRIVATE_JWK is not valid JSON.");
  }
  if (!isRecord(parsed)) {
    keyUnavailable("AUTHMD_PRIVATE_JWK must be a JWK object.");
  }

  if (
    parsed.kty !== "EC" ||
    parsed.crv !== "P-256" ||
    typeof parsed.x !== "string" ||
    parsed.x === "" ||
    typeof parsed.y !== "string" ||
    parsed.y === "" ||
    typeof parsed.d !== "string" ||
    parsed.d === ""
  ) {
    keyUnavailable("AUTHMD_PRIVATE_JWK must be a P-256 EC private JWK.");
  }

  try {
    const imported = await importJWK(
      {
        kty: "EC",
        crv: "P-256",
        x: parsed.x,
        y: parsed.y,
        d: parsed.d,
        alg: "ES256",
        ext: true,
      } as JWK,
      "ES256",
    );
    const exported = await exportJWK(imported);
    if (
      exported.kty !== "EC" ||
      exported.crv !== "P-256" ||
      exported.x !== parsed.x ||
      exported.y !== parsed.y
    ) {
      keyUnavailable("AUTHMD_PRIVATE_JWK public and private halves do not match.");
    }
  } catch (error) {
    if (error instanceof ProviderAuthMdError) throw error;
    keyUnavailable("AUTHMD_PRIVATE_JWK could not be imported.");
  }

  return {
    kty: "EC",
    crv: "P-256",
    x: parsed.x,
    y: parsed.y,
    d: parsed.d,
    alg: "ES256",
    use: "sig",
    kid,
  };
}

/** Returns the canonical public ES256 JWK published at `/.well-known/jwks.json`. */
export async function publicSigningJwk(
  config: ProviderAuthMdConfig,
): Promise<Es256PublicJwk> {
  const privateJwk = await parseEs256PrivateJwk(
    config.privateJwkRaw,
    config.keyId,
  );
  return exportPublicEs256Jwk(privateJwk);
}

/**
 * Signs a service-issued `oauth-id-jag+jwt` whose `sub` is the registration id.
 */
export async function signServiceIdJag(
  config: ProviderAuthMdConfig,
  input: ServiceIdJagInput,
): Promise<{ token: string; exp: number }> {
  const privateJwk = await parseEs256PrivateJwk(
    config.privateJwkRaw,
    config.keyId,
  );
  const iat = input.iat ?? nowEpochSeconds();
  const exp = input.exp ?? iat + ASSERTION_TTL_SECONDS;

  const claims: Record<string, unknown> = {
    iss: config.origin,
    sub: input.sub,
    aud: config.origin,
    jti: `jti_${crypto.randomUUID()}`,
    iat,
    exp,
  };
  if (input.email !== undefined) {
    claims.email = input.email;
  }
  if (input.email_verified !== undefined) {
    claims.email_verified = input.email_verified;
  }

  try {
    const token = await signCompactJws(claims, privateJwk, {
      alg: "ES256",
      typ: ID_JAG_TYP,
      kid: config.keyId,
    });
    return { token, exp };
  } catch {
    throw new ProviderAuthMdError(
      500,
      "signing_failed",
      "The identity assertion could not be signed.",
    );
  }
}

/**
 * Verifies a service-issued `oauth-id-jag+jwt` against the provider's own
 * ES256 public key.
 */
export async function verifyServiceIdJag(
  config: ProviderAuthMdConfig,
  token: string,
): Promise<VerifiedServiceIdJag> {
  let header: ReturnType<typeof decodeProtectedHeader>;
  try {
    header = decodeProtectedHeader(token);
  } catch {
    throw new ProviderAuthMdError(
      400,
      "invalid_grant",
      "Malformed identity assertion.",
    );
  }

  if (header.alg !== "ES256" || header.typ !== ID_JAG_TYP) {
    throw new ProviderAuthMdError(
      400,
      "invalid_grant",
      "Identity assertion header alg/typ mismatch.",
    );
  }

  const publicJwk = await publicSigningJwk(config);
  const key = await importJWK(publicJwk, "ES256");

  try {
    const result = await jwtVerify(token, key, {
      algorithms: ["ES256"],
      typ: ID_JAG_TYP,
      issuer: config.origin,
      audience: config.origin,
      clockTolerance: CLOCK_SKEW_TOLERANCE_SECONDS,
      requiredClaims: ["exp", "sub", "jti"],
    });
    const payload = result.payload;
    if (
      typeof payload.sub !== "string" ||
      payload.sub === "" ||
      typeof payload.jti !== "string" ||
      payload.jti === "" ||
      typeof payload.exp !== "number"
    ) {
      throw new Error("missing required claims");
    }

    return {
      jti: payload.jti,
      iss: config.origin,
      sub: payload.sub,
      aud: config.origin,
      iat: typeof payload.iat === "number" ? payload.iat : undefined,
      exp: payload.exp,
      email: typeof payload.email === "string" ? payload.email : undefined,
      email_verified:
        typeof payload.email_verified === "boolean"
          ? payload.email_verified
          : undefined,
      payload,
    };
  } catch (error) {
    if (error instanceof ProviderAuthMdError) throw error;
    throw new ProviderAuthMdError(
      400,
      "invalid_grant",
      "The identity assertion is invalid or expired.",
    );
  }
}
