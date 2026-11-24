/**
 * Registers and verifies the two sandbox providers used by the demo network.
 *
 * Local development (`pnpm dev`) calls this script twice:
 *   1. `--register-only` after Alpha/Beta are healthy, before the providers
 *      start. This writes the Broker Beta provider API key to
 *      `./data/local-bootstrap.json` with mode 0600.
 *   2. `--verify-only` after all seven hosts are healthy and the Federated
 *      Provider has refreshed its attestation.
 *
 * Docker Compose uses the default mode: register, wait for the Federated
 * Provider, refresh its Broker Beta attestation, then verify both sources.
 *
 * The script uses only Node built-ins and global fetch so it runs under Node 22
 * TypeScript type stripping without a build step. Private keys and API keys are
 * never printed.
 */
import {
  chmodSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import {
  createPrivateKey,
  createPublicKey,
} from "node:crypto";
import { dirname, resolve } from "node:path";

interface ProviderRegistration {
  demo_provider: "reference" | "federated";
  name: string;
  origin: string;
  audience: string;
  attestation_mode: "broker" | "provider";
  key: { kid: string; x: string };
}

interface BootstrapFile {
  beta_provider_api_key: string;
}

interface EndpointResult {
  ok: boolean;
  status: number;
  body: unknown;
  text: string;
  error: string | null;
}

const FLAGS = new Set(process.argv.slice(2));
const KNOWN_FLAGS = new Set([
  "--register-only",
  "--verify-only",
  "--refresh",
  "--help",
]);

for (const flag of FLAGS) {
  if (!KNOWN_FLAGS.has(flag)) {
    console.error(`FAIL unknown argument: ${flag}`);
    process.exit(2);
  }
}
if (FLAGS.has("--help")) {
  console.log(
    "Usage: node scripts/local-bootstrap.ts [--register-only|--verify-only] [--refresh]",
  );
  process.exit(0);
}
if (FLAGS.has("--register-only") && FLAGS.has("--verify-only")) {
  console.error("FAIL --register-only and --verify-only are mutually exclusive.");
  process.exit(2);
}

const REGISTER_ONLY = FLAGS.has("--register-only");
const VERIFY_ONLY = FLAGS.has("--verify-only");
const REFRESH_REQUESTED = FLAGS.has("--refresh");

function readEnv(name: string): string | undefined {
  const value = process.env[name];
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}

function stripTrailingSlash(value: string): string {
  return value.endsWith("/") ? value.slice(0, -1) : value;
}

const ALPHA = stripTrailingSlash(
  readEnv("ALPHA_URL") ??
    readEnv("BROKER_ALPHA_URL") ??
    "http://127.0.0.1:4101",
);
const BETA = stripTrailingSlash(
  readEnv("BETA_URL") ??
    readEnv("BROKER_BETA_URL") ??
    "http://127.0.0.1:4102",
);
const REFERENCE = stripTrailingSlash(
  readEnv("REFERENCE_URL") ??
    readEnv("PROVIDER_REFERENCE_URL") ??
    "http://127.0.0.1:4111",
);
const FEDERATED = stripTrailingSlash(
  readEnv("FEDERATED_URL") ??
    readEnv("PROVIDER_FEDERATED_URL") ??
    "http://127.0.0.1:4112",
);
const REFERENCE_AUDIENCE = readEnv("REFERENCE_AUDIENCE") ?? "demo-reference";
const FEDERATED_AUDIENCE = readEnv("FEDERATED_AUDIENCE") ?? "demo-federated";
const REFERENCE_KID = readEnv("REFERENCE_KID") ?? "ref-key-1";
const FEDERATED_KID = readEnv("FEDERATED_KID") ?? "fed-key-1";
const ADMIN_TOKEN =
  readEnv("DEMO_ADMIN_TOKEN") ?? readEnv("BROKER_ADMIN_TOKEN") ?? "";
const DATA_FILE = resolve(
  process.cwd(),
  readEnv("BOOTSTRAP_DATA_FILE") ?? "data/local-bootstrap.json",
);
const VERIFY_TIMEOUT_MS = 120_000;
const REQUEST_TIMEOUT_MS = 10_000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

function compactJws(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const parts = value.split(".");
  return parts.length === 3 && parts.every((part) => part.length > 0)
    ? value
    : null;
}

function safeMessage(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(0, 240);
}

async function request(
  url: string,
  init: RequestInit = {},
  timeoutMs: number = REQUEST_TIMEOUT_MS,
): Promise<EndpointResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      ...init,
      redirect: "manual",
      signal: controller.signal,
    });
    const text = await response.text();
    let body: unknown = null;
    try {
      body = JSON.parse(text) as unknown;
    } catch {
      body = null;
    }
    return {
      ok: response.ok,
      status: response.status,
      body,
      text,
      error: null,
    };
  } catch (error) {
    return {
      ok: false,
      status: 0,
      body: null,
      text: "",
      error: safeMessage(error),
    };
  } finally {
    clearTimeout(timer);
  }
}

async function waitForHealth(
  origin: string,
  timeoutMs: number = VERIFY_TIMEOUT_MS,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const result = await request(`${origin}/health`, {}, 2_000);
    if (result.ok && isRecord(result.body) && result.body.ok === true) {
      return true;
    }
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 500));
  }
  return false;
}

function publicXFromPrivateJwk(raw: string): string {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new Error("The configured private JWK is not valid JSON.");
  }
  if (!isRecord(parsed)) {
    throw new Error("The configured private JWK is not a JSON object.");
  }
  const privateKey = createPrivateKey({
    key: parsed as unknown as JsonWebKey,
    format: "jwk",
  });
  const publicJwk = createPublicKey(privateKey).export({ format: "jwk" });
  const x = publicJwk.x;
  if (typeof x !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(x)) {
    throw new Error("The configured private JWK has no usable Ed25519 public x.");
  }
  return x;
}

function resolvePublicX(
  explicitName: string,
  privateName: string,
): string {
  const explicit = readEnv(explicitName);
  if (explicit !== undefined) {
    if (!/^[A-Za-z0-9_-]{43}$/.test(explicit)) {
      throw new Error(`${explicitName} must be a base64url 32-byte Ed25519 key.`);
    }
    return explicit;
  }
  const privateRaw = readEnv(privateName);
  if (privateRaw === undefined) {
    throw new Error(
      `Set ${explicitName} or ${privateName} before registering the demo provider.`,
    );
  }
  return publicXFromPrivateJwk(privateRaw);
}

function readBootstrapFile(): BootstrapFile | null {
  try {
    const raw = readFileSync(DATA_FILE, "utf8");
    const parsed = JSON.parse(raw) as unknown;
    if (!isRecord(parsed)) return null;
    const key = asString(parsed.beta_provider_api_key);
    return key === null ? null : { beta_provider_api_key: key };
  } catch {
    return null;
  }
}

function writeBootstrapFile(key: string): void {
  mkdirSync(dirname(DATA_FILE), { recursive: true });
  const payload: BootstrapFile = { beta_provider_api_key: key };
  writeFileSync(DATA_FILE, `${JSON.stringify(payload)}\n`, { mode: 0o600 });
  chmodSync(DATA_FILE, 0o600);
}

async function register(
  broker: string,
  registration: ProviderRegistration,
): Promise<EndpointResult> {
  const headers: Record<string, string> = {
    accept: "application/json",
    "content-type": "application/json",
  };
  if (ADMIN_TOKEN !== "") headers.authorization = `Bearer ${ADMIN_TOKEN}`;

  let last: EndpointResult | null = null;
  for (let attempt = 1; attempt <= 12; attempt += 1) {
    last = await request(`${broker}/api/admin/bootstrap-provider`, {
      method: "POST",
      headers,
      body: JSON.stringify(registration),
    });
    if (last.ok) return last;
    if (last.status >= 400 && last.status < 500 && last.status !== 409) {
      return last;
    }
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 1_000));
  }
  return (
    last ?? {
      ok: false,
      status: 0,
      body: null,
      text: "",
      error: "no registration attempt completed",
    }
  );
}

function describeFailure(result: EndpointResult): string {
  if (result.error !== null) return result.error;
  if (isRecord(result.body) && isRecord(result.body.error)) {
    const code = asString(result.body.error.code);
    const message = asString(result.body.error.message);
    return [code, message].filter((entry) => entry !== null).join(": ");
  }
  return `HTTP ${result.status}`;
}

async function registerProviders(): Promise<string> {
  let referenceX: string;
  let federatedX: string;
  try {
    referenceX = resolvePublicX(
      "REFERENCE_RP_PUBLIC_X",
      "REFERENCE_RP_PRIVATE_JWK",
    );
    federatedX = resolvePublicX(
      "FEDERATED_RP_PUBLIC_X",
      "FEDERATED_RP_PRIVATE_JWK",
    );
  } catch (error) {
    console.error(`FAIL ${safeMessage(error)}`);
    process.exit(1);
  }

  const referenceResult = await register(ALPHA, {
    demo_provider: "reference",
    name: "Reference Provider",
    origin: REFERENCE,
    audience: REFERENCE_AUDIENCE,
    attestation_mode: "broker",
    key: { kid: REFERENCE_KID, x: referenceX },
  });
  if (!referenceResult.ok) {
    console.error(
      `FAIL Alpha registration (Reference Provider): ${describeFailure(referenceResult)}`,
    );
    process.exit(1);
  }
  console.log("PASS registered Reference Provider on Broker Alpha (broker attestation).");

  const federatedResult = await register(BETA, {
    demo_provider: "federated",
    name: "Federated Provider",
    origin: FEDERATED,
    audience: FEDERATED_AUDIENCE,
    attestation_mode: "provider",
    key: { kid: FEDERATED_KID, x: federatedX },
  });
  if (!federatedResult.ok) {
    console.error(
      `FAIL Beta registration (Federated Provider): ${describeFailure(federatedResult)}`,
    );
    process.exit(1);
  }
  const apiKey =
    isRecord(federatedResult.body) && typeof federatedResult.body.provider_api_key === "string"
      ? federatedResult.body.provider_api_key
      : null;
  if (apiKey === null || apiKey === "") {
    console.error(
      "FAIL Beta registration succeeded but returned no provider_api_key.",
    );
    process.exit(1);
  }
  writeBootstrapFile(apiKey);
  console.log(
    "PASS registered Federated Provider on Broker Beta (provider attestation).",
  );
  console.log(`PASS wrote ${DATA_FILE} with mode 0600 (key value not printed).`);
  return apiKey;
}

async function waitForStatus(
  url: string,
  headers: Record<string, string>,
): Promise<EndpointResult> {
  const deadline = Date.now() + VERIFY_TIMEOUT_MS;
  let last: EndpointResult = {
    ok: false,
    status: 0,
    body: null,
    text: "",
    error: "not attempted",
  };
  while (Date.now() < deadline) {
    last = await request(url, { headers }, 8_000);
    if (last.status === 200) return last;
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 750));
  }
  return last;
}

function sourceDocument(result: EndpointResult): string | null {
  if (!result.ok || !isRecord(result.body)) return null;
  return compactJws(result.body.attestation);
}

async function refreshFederated(): Promise<boolean> {
  if (!(await waitForHealth(FEDERATED))) {
    console.error("FAIL Federated Provider did not become healthy.");
    return false;
  }
  const headers: Record<string, string> = { accept: "application/json" };
  if (ADMIN_TOKEN !== "") headers.authorization = `Bearer ${ADMIN_TOKEN}`;

  const deadline = Date.now() + VERIFY_TIMEOUT_MS;
  let last: EndpointResult | null = null;
  while (Date.now() < deadline) {
    last = await request(`${FEDERATED}/api/admin/refresh-attestation`, {
      method: "POST",
      headers,
    });
    if (last.ok && isRecord(last.body) && last.body.ok === true) {
      console.log("PASS Federated Provider refreshed its Broker Beta attestation.");
      return true;
    }
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 1_000));
  }
  console.error(
    `FAIL Federated attestation refresh: ${
      last === null ? "no attempt completed" : describeFailure(last)
    }`,
  );
  return false;
}

async function verifySources(apiKey: string | null): Promise<boolean> {
  let failures = 0;

  const alphaUrl = `${ALPHA}/api/broker/provider-verification?origin=${encodeURIComponent(
    REFERENCE,
  )}&audience=${encodeURIComponent(REFERENCE_AUDIENCE)}`;
  const alphaResult = await waitForStatus(alphaUrl, {
    accept: "application/json",
  });
  if (sourceDocument(alphaResult) !== null) {
    console.log("PASS Alpha broker-managed attestation source returns 200 + attestation.");
  } else {
    failures += 1;
    console.error(
      `FAIL Alpha broker-managed attestation source: ${describeFailure(alphaResult)}`,
    );
  }

  if (apiKey !== null) {
    const betaResult = await waitForStatus(`${BETA}/api/provider/v1/attestation`, {
      accept: "application/json",
      authorization: `Bearer ${apiKey}`,
    });
    if (sourceDocument(betaResult) !== null) {
      console.log("PASS Beta provider-managed attestation API returns 200 + attestation.");
    } else {
      failures += 1;
      console.error(
        `FAIL Beta provider-managed attestation API: ${describeFailure(betaResult)}`,
      );
    }
  } else {
    console.log(
      "SKIP Beta provider-managed attestation API (no local provider API key file).",
    );
  }

  const federatedResult = await waitForStatus(
    `${FEDERATED}/.well-known/agent-rp-attestation.json`,
    { accept: "application/json" },
  );
  if (sourceDocument(federatedResult) !== null) {
    console.log("PASS Federated provider-hosted attestation source returns 200 + attestation.");
  } else {
    failures += 1;
    console.error(
      `FAIL Federated provider-hosted attestation source: ${describeFailure(federatedResult)}`,
    );
  }

  if (failures === 0) {
    console.log("PASS both attestation sources verified.");
    return true;
  }
  console.error(`FAIL ${failures} attestation source check(s) failed.`);
  return false;
}

async function main(): Promise<void> {
  let apiKey: string | null = null;

  if (!VERIFY_ONLY) {
    apiKey = await registerProviders();
    if (REGISTER_ONLY) return;
  } else {
    apiKey = readBootstrapFile()?.beta_provider_api_key ?? null;
  }

  if (!VERIFY_ONLY || REFRESH_REQUESTED) {
    if (!(await refreshFederated())) process.exit(1);
  }

  if (!(await verifySources(apiKey))) process.exit(1);
  console.log("PASS local bootstrap complete.");
}

main().catch((error: unknown) => {
  console.error(`FAIL local bootstrap crashed: ${safeMessage(error)}`);
  process.exit(1);
});
