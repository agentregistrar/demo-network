/**
 * 24-hour self-serve ephemeral provider onboarding.
 *
 * A provider proves control of its origin with a random challenge token, binds
 * an Ed25519 receipt/abuse key with a proof-of-possession JWS, and either hosts
 * the resulting Contract G attestation itself (`provider` mode) or links to
 * this broker's stable verification route (`broker` mode).
 */
import {
  COMPACT_JWS_PATTERN,
  ED25519_PUBLIC_KEY_PATTERN,
  KEY_ID_PATTERN,
  KEY_POP_TYP,
} from "@agentregistrar/discovery";
import { Hono, type Context } from "hono";
import { compactVerify, decodeProtectedHeader, importJWK, type JWK } from "jose";
import { z } from "zod";

import { jsonNoStore } from "@demo-network/demo-ui";
import { safeFetch, sha256Hex } from "@demo-network/shared-protocol";
import type { SqliteDb } from "@demo-network/sqlite";

import { issueAttestation } from "./attestation.ts";
import {
  BrokerApiError,
  constantTimeEqual,
  isRecord,
  nowEpochSeconds,
  type BrokerConfig,
} from "./config.ts";
import {
  canonicalSandboxOrigin,
  enforceSandboxRateLimit,
} from "./sandbox.ts";
import {
  insertProvider,
  isUniqueViolation,
  providerByAudience,
  providerByOrigin,
  providerById,
  providerKeys,
  signupReceiptsByProviderOrigin,
  updateProviderApiKeyHash,
  updateProviderOriginVerified,
  upsertProviderKey,
  type ProviderRow,
} from "./store.ts";

/** Ephemeral providers live for exactly 24 hours. */
export const EPHEMERAL_PROVIDER_TTL_SECONDS = 86_400;
const PROVIDER_NAME_MAX_LENGTH = 128;
const AUDIENCE_MAX_LENGTH = 256;
const VERIFY_PATH = "/.well-known/agent-signup-verify.txt";

const CreateProviderBodySchema = z
  .object({
    name: z.string().min(1).max(PROVIDER_NAME_MAX_LENGTH),
    origin: z.string().min(1).max(2_048),
    audience: z.string().min(1).max(AUDIENCE_MAX_LENGTH),
    attestation_mode: z.enum(["broker", "provider"]).optional(),
  })
  .strict();

const BindKeyBodySchema = z
  .object({
    kid: z.string().min(1).max(64),
    public_key_x: z.string().min(1).max(128),
    pop_jwt: z.string().min(1).max(16_384),
  })
  .strict();

function randomHex(bytes: number): string {
  const buffer = new Uint8Array(bytes);
  crypto.getRandomValues(buffer);
  return Array.from(buffer, (value) => value.toString(16).padStart(2, "0")).join("");
}

function generateProviderApiKey(): string {
  return `bpk_${randomHex(32)}`;
}

async function readJsonObject(c: Context): Promise<Record<string, unknown>> {
  let value: unknown;
  try {
    value = await c.req.json();
  } catch {
    throw new BrokerApiError(400, "invalid_request", "The request body must be JSON.");
  }
  if (!isRecord(value)) {
    throw new BrokerApiError(400, "invalid_request", "The request body must be a JSON object.");
  }
  return value;
}

async function requireEphemeralProvider(
  db: SqliteDb,
  providerId: string,
  nowEpoch: number,
): Promise<ProviderRow> {
  const provider = await providerById(db, providerId);
  if (
    provider === null ||
    provider.is_ephemeral !== 1 ||
    provider.expires_at === null ||
    provider.expires_at <= nowEpoch
  ) {
    throw new BrokerApiError(404, "provider_not_found", "Ephemeral provider not found.");
  }
  return provider;
}

async function verifyKeyPop(
  config: BrokerConfig,
  provider: ProviderRow,
  kid: string,
  publicKeyX: string,
  popJwt: string,
  nowEpoch: number,
): Promise<void> {
  try {
    const header = decodeProtectedHeader(popJwt);
    if (header.alg !== "EdDSA" || header.typ !== KEY_POP_TYP) {
      throw new Error("header");
    }
    const key = await importJWK(
      { kty: "OKP", crv: "Ed25519", x: publicKeyX } as JWK,
      "EdDSA",
    );
    const verified = await compactVerify(popJwt, key, { algorithms: ["EdDSA"] });
    const parsed = JSON.parse(new TextDecoder().decode(verified.payload)) as unknown;
    if (!isRecord(parsed)) throw new Error("payload");
    if (parsed.iss !== provider.origin) throw new Error("iss");
    if (parsed.aud !== config.issuer) throw new Error("aud");
    if (parsed.sub !== kid) throw new Error("sub");
    if (typeof parsed.exp !== "number" || parsed.exp <= nowEpoch) {
      throw new Error("exp");
    }
    if (
      parsed.iat !== undefined &&
      (typeof parsed.iat !== "number" || parsed.iat > nowEpoch + 60)
    ) {
      throw new Error("iat");
    }
  } catch {
    throw new BrokerApiError(
      401,
      "invalid_key_pop",
      "The proof-of-possession JWS is invalid.",
    );
  }
}

export function registerEphemeralProviderRoutes(
  app: Hono,
  db: SqliteDb,
  config: BrokerConfig,
): void {
  app.post("/api/sandbox/providers", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    const parsed = CreateProviderBodySchema.safeParse(await readJsonObject(c));
    if (!parsed.success) {
      throw new BrokerApiError(
        400,
        "invalid_request",
        "`name`, `origin`, and `audience` are required; `attestation_mode` is optional.",
      );
    }

    const origin = canonicalSandboxOrigin(parsed.data.origin, config.allowLoopback);
    const name = parsed.data.name.trim();
    if (name === "") {
      throw new BrokerApiError(400, "invalid_request", "`name` must not be blank.");
    }
    const audience = parsed.data.audience.trim();
    if (audience === "" || /\s/.test(audience)) {
      throw new BrokerApiError(
        400,
        "invalid_audience",
        "`audience` must be a non-empty, whitespace-free service identifier.",
      );
    }

    if ((await providerByOrigin(db, origin)) !== null) {
      throw new BrokerApiError(
        409,
        "provider_conflict",
        "That origin is already registered with this broker.",
      );
    }
    if ((await providerByAudience(db, audience)) !== null) {
      throw new BrokerApiError(
        409,
        "provider_conflict",
        "That audience is already registered with this broker.",
      );
    }

    const nowEpoch = nowEpochSeconds();
    const expiresAt = nowEpoch + EPHEMERAL_PROVIDER_TTL_SECONDS;
    const challengeToken = randomHex(16);
    const provider: ProviderRow = {
      id: crypto.randomUUID(),
      name,
      origin,
      audience,
      assurance_level: "domain",
      attestation_mode: parsed.data.attestation_mode ?? "broker",
      status: "active",
      origin_verify_token: challengeToken,
      origin_verified_at: null,
      api_key_hash: null,
      is_ephemeral: 1,
      created_at: nowEpoch,
      expires_at: expiresAt,
    };

    try {
      await insertProvider(db, provider);
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new BrokerApiError(
          409,
          "provider_conflict",
          "That origin or audience is already registered with this broker.",
        );
      }
      throw error;
    }

    return jsonNoStore(c, {
      provider_id: provider.id,
      challenge_url: `${origin}${VERIFY_PATH}`,
      challenge_token: challengeToken,
      expires_at: expiresAt,
    });
  });

  app.post("/api/sandbox/providers/:id/verify-origin", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    const nowEpoch = nowEpochSeconds();
    const provider = await requireEphemeralProvider(db, c.req.param("id"), nowEpoch);

    if (provider.origin_verified_at !== null) {
      return jsonNoStore(c, {
        provider_id: provider.id,
        origin: provider.origin,
        origin_verified_at: provider.origin_verified_at,
        already_verified: true,
      });
    }
    if (provider.origin_verify_token === null) {
      throw new BrokerApiError(
        400,
        "origin_verification_failed",
        "This provider has no origin challenge token.",
      );
    }

    let response;
    try {
      response = await safeFetch(`${provider.origin}${VERIFY_PATH}`, {
        headers: { accept: "text/plain" },
        allowLoopback: config.allowLoopback,
        maxBodyBytes: 4_096,
      });
    } catch {
      throw new BrokerApiError(
        400,
        "origin_verification_failed",
        "The origin verification document is unreachable.",
      );
    }

    if (
      !response.ok ||
      !constantTimeEqual(response.bodyText.trim(), provider.origin_verify_token)
    ) {
      throw new BrokerApiError(
        400,
        "origin_verification_failed",
        "The origin verification document does not contain the challenge token.",
      );
    }

    await updateProviderOriginVerified(db, provider.id, nowEpoch);
    return jsonNoStore(c, {
      provider_id: provider.id,
      origin: provider.origin,
      origin_verified_at: nowEpoch,
      already_verified: false,
    });
  });

  app.post("/api/sandbox/providers/:id/keys", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    const nowEpoch = nowEpochSeconds();
    const provider = await requireEphemeralProvider(db, c.req.param("id"), nowEpoch);

    const parsed = BindKeyBodySchema.safeParse(await readJsonObject(c));
    if (!parsed.success) {
      throw new BrokerApiError(
        400,
        "invalid_request",
        "`kid`, `public_key_x`, and `pop_jwt` are required.",
      );
    }
    if (!KEY_ID_PATTERN.test(parsed.data.kid)) {
      throw new BrokerApiError(
        400,
        "invalid_key",
        "`kid` must be 1-64 characters of [A-Za-z0-9._-].",
      );
    }
    if (!ED25519_PUBLIC_KEY_PATTERN.test(parsed.data.public_key_x)) {
      throw new BrokerApiError(
        400,
        "invalid_key",
        "`public_key_x` must be a base64url 32-byte Ed25519 public key.",
      );
    }
    if (!COMPACT_JWS_PATTERN.test(parsed.data.pop_jwt)) {
      throw new BrokerApiError(
        401,
        "invalid_key_pop",
        "`pop_jwt` must be a compact JWS.",
      );
    }

    const existingKeys = await providerKeys(db, provider.id);
    const alreadyBound = existingKeys.some(
      (key) => key.kid === parsed.data.kid,
    );
    if (!alreadyBound && existingKeys.length >= 8) {
      throw new BrokerApiError(
        409,
        "key_limit_exceeded",
        "At most eight provider keys may be active.",
      );
    }

    await verifyKeyPop(
      config,
      provider,
      parsed.data.kid,
      parsed.data.public_key_x,
      parsed.data.pop_jwt,
      nowEpoch,
    );

    await upsertProviderKey(db, {
      id: crypto.randomUUID(),
      provider_id: provider.id,
      kid: parsed.data.kid,
      public_key_x: parsed.data.public_key_x,
      purposes_json: '["receipt","abuse"]',
      status: "active",
      created_at: nowEpoch,
    });

    return jsonNoStore(c, {
      provider_id: provider.id,
      origin: provider.origin,
      kid: parsed.data.kid,
      purposes: ["receipt", "abuse"],
    });
  });

  app.post("/api/sandbox/providers/:id/attestation", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    const nowEpoch = nowEpochSeconds();
    const provider = await requireEphemeralProvider(db, c.req.param("id"), nowEpoch);

    if (provider.status !== "active") {
      throw new BrokerApiError(
        403,
        "provider_not_active",
        `Provider is ${provider.status}.`,
      );
    }
    if (provider.origin_verified_at === null) {
      throw new BrokerApiError(
        403,
        "provider_not_verified",
        "Verify the provider origin before requesting an attestation.",
      );
    }
    const keys = await providerKeys(db, provider.id);
    if (keys.length === 0) {
      throw new BrokerApiError(
        409,
        "provider_key_required",
        "Bind at least one Ed25519 provider key before requesting an attestation.",
      );
    }

    const attestation = await issueAttestation(db, config, provider);

    if (provider.attestation_mode === "provider") {
      let apiKey: string | undefined;
      if (provider.api_key_hash === null) {
        apiKey = generateProviderApiKey();
        await updateProviderApiKeyHash(db, provider.id, await sha256Hex(apiKey));
      }
      return jsonNoStore(c, {
        provider_id: provider.id,
        mode: "provider",
        attestation: attestation.jws,
        ...(apiKey === undefined ? {} : { api_key: apiKey }),
        api_key_issued: apiKey !== undefined,
        jti: attestation.jti,
        issued_at: attestation.issued_at,
        expires_at: attestation.expires_at,
      });
    }

    const sourceUri = `${config.issuer}/api/broker/provider-verification?origin=${encodeURIComponent(
      provider.origin,
    )}&audience=${encodeURIComponent(provider.audience)}`;
    return jsonNoStore(c, {
      provider_id: provider.id,
      mode: "broker",
      attestation_source_uri: sourceUri,
      jti: attestation.jti,
      issued_at: attestation.issued_at,
      expires_at: attestation.expires_at,
    });
  });

  app.get("/api/sandbox/providers/:id/receipts", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    const provider = await requireEphemeralProvider(
      db,
      c.req.param("id"),
      nowEpochSeconds(),
    );
    const receipts = await signupReceiptsByProviderOrigin(db, provider.origin);
    return jsonNoStore(c, {
      provider_id: provider.id,
      origin: provider.origin,
      audience: provider.audience,
      count: receipts.length,
      receipts,
    });
  });
}
