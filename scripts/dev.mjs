#!/usr/bin/env node
/**
 * Local seven-service runner (`pnpm dev`).
 *
 * Starts the exact Node 22 entrypoints under `services/*` with disposable
 * SQLite databases, generates four ephemeral Ed25519 signing keys, registers
 * the two demo providers, refreshes the Federated Provider's Broker Beta
 * attestation, verifies both attestation sources, and prints the local URL
 * table. SIGINT/SIGTERM stop every child and remove the listeners cleanly.
 *
 * Every run starts from a clean `./data` directory so an ephemeral signing key
 * can never disagree with an attestation cached by an earlier run. Set
 * `KEEP_DEMO_DATA=1` to preserve the SQLite files.
 */
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DATA_ROOT = join(ROOT, "data");
const BOOTSTRAP_FILE = join(DATA_ROOT, "local-bootstrap.json");

const HUB_ORIGIN = "http://127.0.0.1:4100";
const ALPHA_ORIGIN = "http://127.0.0.1:4101";
const BETA_ORIGIN = "http://127.0.0.1:4102";
const DIRECTORY_ORIGIN = "http://127.0.0.1:4103";
const REFERENCE_ORIGIN = "http://127.0.0.1:4111";
const FEDERATED_ORIGIN = "http://127.0.0.1:4112";
const UNVERIFIED_ORIGIN = "http://127.0.0.1:4113";
const AUTHMD_ORIGIN = "http://127.0.0.1:4114";

const READY_TIMEOUT_MS = 120_000;
const REFRESH_TIMEOUT_MS = 120_000;
const SHUTDOWN_GRACE_MS = 6_000;
const MAX_TAIL_LINES = 80;

const adminToken =
  process.env.DEMO_ADMIN_TOKEN?.trim() || randomBytes(32).toString("hex");
const referenceVerifyToken = randomBytes(24).toString("hex");
const federatedVerifyToken = randomBytes(24).toString("hex");

const services = new Map();
let shuttingDown = false;
let ready = false;
let launcherWatchdog = null;

function log(message) {
  console.log(message);
}

/**
 * `pnpm run` does not reliably forward a signal sent to the pnpm process on
 * every platform. When launched through a lifecycle script, start a tiny
 * detached watchdog that stops this runner if the launcher exits. Interactive
 * Ctrl+C still reaches the runner's own SIGINT handler directly.
 */
function installLauncherWatchdog() {
  if (
    typeof process.env.npm_lifecycle_script !== "string" ||
    !process.env.npm_lifecycle_script.includes("scripts/dev.mjs")
  ) {
    return;
  }
  const launcherPid = process.ppid;
  const childPid = process.pid;
  const script = `
    const timer = setInterval(() => {
      try {
        process.kill(Number(process.argv[1]), 0);
      } catch {
        try { process.kill(Number(process.argv[2]), "SIGTERM"); } catch {}
        clearInterval(timer);
        process.exit(0);
      }
    }, 750);
  `;
  launcherWatchdog = spawn(
    process.execPath,
    ["-e", script, String(launcherPid), String(childPid)],
    { detached: true, stdio: "ignore" },
  );
  launcherWatchdog.unref();
}

function sleep(ms) {
  return new Promise((resolvePromise) => setTimeout(resolvePromise, ms));
}

function generateSigningKey(kid) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privateJwk = privateKey.export({ format: "jwk" });
  const publicJwk = publicKey.export({ format: "jwk" });
  if (typeof publicJwk.x !== "string") {
    throw new Error("Ed25519 public JWK did not contain an x coordinate.");
  }
  return {
    kid,
    privateJwkJson: JSON.stringify({ ...privateJwk, kid }),
    publicX: publicJwk.x,
  };
}

function generateEs256SigningKey(kid) {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const privateJwk = privateKey.export({ format: "jwk" });
  return {
    kid,
    privateJwkJson: JSON.stringify({
      ...privateJwk,
      alg: "ES256",
      use: "sig",
      kid,
    }),
  };
}

function resetDisposableData() {
  if (process.env.KEEP_DEMO_DATA === "1") {
    mkdirSync(DATA_ROOT, { recursive: true });
    log("[dev] KEEP_DEMO_DATA=1: preserving ./data");
    return;
  }
  rmSync(DATA_ROOT, { recursive: true, force: true });
  mkdirSync(DATA_ROOT, { recursive: true });
  log("[dev] reset disposable local SQLite data under ./data");
}

function networkLinks() {
  return {
    HUB_URL: HUB_ORIGIN,
    BROKER_ALPHA_URL: ALPHA_ORIGIN,
    BROKER_BETA_URL: BETA_ORIGIN,
    RP_DIRECTORY_URL: DIRECTORY_ORIGIN,
    PROVIDER_REFERENCE_URL: REFERENCE_ORIGIN,
    PROVIDER_FEDERATED_URL: FEDERATED_ORIGIN,
    PROVIDER_UNVERIFIED_URL: UNVERIFIED_ORIGIN,
    PROVIDER_AUTHMD_URL: AUTHMD_ORIGIN,
  };
}

function commonEnv() {
  return {
    ...networkLinks(),
    SANDBOX_ALLOW_LOOPBACK: "true",
    DEMO_ADMIN_TOKEN: adminToken,
  };
}

function rememberLine(service, line) {
  service.tail.push(line);
  if (service.tail.length > MAX_TAIL_LINES) service.tail.shift();
}

function pipePrefixed(stream, label, service) {
  let buffer = "";
  stream.setEncoding("utf8");
  stream.on("data", (chunk) => {
    buffer += chunk;
    let index = buffer.indexOf("\n");
    while (index !== -1) {
      const line = buffer.slice(0, index);
      buffer = buffer.slice(index + 1);
      rememberLine(service, line);
      console.log(`[${label}] ${line}`);
      index = buffer.indexOf("\n");
    }
  });
  stream.on("end", () => {
    if (buffer.trim() !== "") {
      rememberLine(service, buffer);
      console.log(`[${label}] ${buffer}`);
      buffer = "";
    }
  });
}

function serviceTail(service) {
  return service.tail.length === 0
    ? "(no output)"
    : service.tail.slice(-25).join("\n");
}

function startService(key, options) {
  const env = { ...process.env, ...options.env, ...commonEnv() };
  const child = spawn(process.execPath, ["src/node.ts"], {
    cwd: options.cwd,
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });
  const service = {
    key,
    label: options.label,
    origin: options.origin,
    child,
    tail: [],
    exit: null,
  };
  services.set(key, service);
  pipePrefixed(child.stdout, options.label, service);
  pipePrefixed(child.stderr, options.label, service);
  child.on("exit", (code, signal) => {
    service.exit = { code, signal };
    if (shuttingDown) return;
    const detail = signal === null ? `code ${code}` : `signal ${signal}`;
    console.error(`[${options.label}] exited unexpectedly (${detail})`);
    if (ready) {
      console.error(serviceTail(service));
      void shutdown(1);
    }
  });
  log(`[dev] started ${options.label} on ${options.origin}`);
  return service;
}

async function waitForHealth(service) {
  const deadline = Date.now() + READY_TIMEOUT_MS;
  let last = "no response";
  while (Date.now() < deadline) {
    if (service.exit !== null) {
      const detail =
        service.exit.signal === null
          ? `code ${service.exit.code}`
          : `signal ${service.exit.signal}`;
      throw new Error(
        `${service.label} exited before becoming healthy (${detail}).\n${serviceTail(service)}`,
      );
    }
    try {
      const response = await fetch(`${service.origin}/health`, {
        signal: AbortSignal.timeout(2_500),
      });
      if (response.ok) {
        const body = await response.json();
        if (body !== null && body.ok === true) return;
        last = `HTTP ${response.status} without ok:true`;
      } else {
        last = `HTTP ${response.status}`;
      }
    } catch (error) {
      last = error instanceof Error ? error.message : String(error);
    }
    await sleep(500);
  }
  throw new Error(
    `${service.label} was not healthy within ${READY_TIMEOUT_MS / 1_000}s (${last}).\n${serviceTail(
      service,
    )}`,
  );
}

function runBootstrapStep(args, extraEnv) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(
      process.execPath,
      [join(ROOT, "scripts", "local-bootstrap.ts"), ...args],
      {
        cwd: ROOT,
        env: { ...process.env, ...commonEnv(), ...extraEnv },
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    const tail = [];
    let output = "";
    const consume = (chunk) => {
      output += chunk;
      let index = output.indexOf("\n");
      while (index !== -1) {
        const line = output.slice(0, index);
        output = output.slice(index + 1);
        tail.push(line);
        if (tail.length > MAX_TAIL_LINES) tail.shift();
        console.log(`[bootstrap] ${line}`);
        index = output.indexOf("\n");
      }
    };
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", consume);
    child.stderr.on("data", consume);
    child.on("exit", (code) => {
      if (output.trim() !== "") {
        console.log(`[bootstrap] ${output}`);
      }
      if (code === 0) {
        resolvePromise();
      } else {
        rejectPromise(
          new Error(
            `local-bootstrap ${args.join(" ")} exited with code ${code}.\n${tail
              .slice(-25)
              .join("\n")}`,
          ),
        );
      }
    });
  });
}

async function refreshFederatedAttestation() {
  const deadline = Date.now() + REFRESH_TIMEOUT_MS;
  let last = "no attempt completed";
  while (Date.now() < deadline) {
    try {
      const response = await fetch(
        `${FEDERATED_ORIGIN}/api/admin/refresh-attestation`,
        {
          method: "POST",
          headers: {
            accept: "application/json",
            authorization: `Bearer ${adminToken}`,
          },
          signal: AbortSignal.timeout(8_000),
        },
      );
      const body = await response.json().catch(() => null);
      if (response.ok && body !== null && body.ok === true) {
        log(
          `[dev] Federated Provider refreshed Broker Beta attestation (jti ${body.attestation_jti ?? "unknown"}).`,
        );
        return;
      }
      last =
        body !== null && typeof body.error === "object" && body.error !== null
          ? `${body.error.code ?? "error"}: ${body.error.message ?? ""}`
          : `HTTP ${response.status}`;
    } catch (error) {
      last = error instanceof Error ? error.message : String(error);
    }
    await sleep(750);
  }
  throw new Error(
    `Federated attestation refresh did not succeed within ${REFRESH_TIMEOUT_MS / 1_000}s (${last}).`,
  );
}

async function stopChildren(exitCode) {
  const children = [...services.values()].filter(
    (service) => service.exit === null,
  );
  if (children.length === 0) return;
  for (const service of children) {
    try {
      service.child.kill("SIGTERM");
    } catch {
      // Already gone.
    }
  }
  const deadline = Date.now() + SHUTDOWN_GRACE_MS;
  while (Date.now() < deadline) {
    if (children.every((service) => service.exit !== null)) return;
    await sleep(100);
  }
  for (const service of services.values()) {
    if (service.exit === null) {
      try {
        service.child.kill("SIGKILL");
      } catch {
        // Already gone.
      }
    }
  }
  if (exitCode !== 0) {
    log("[dev] force-stopped remaining child processes");
  }
}

async function shutdown(exitCode) {
  if (shuttingDown) return;
  shuttingDown = true;
  if (launcherWatchdog !== null) {
    try {
      process.kill(launcherWatchdog.pid, "SIGTERM");
    } catch {
      // Already exited.
    }
  }
  log(`[dev] stopping ${services.size} local service(s)...`);
  await stopChildren(exitCode);
  log("[dev] stopped");
  process.exit(exitCode);
}

process.on("SIGINT", () => {
  void shutdown(0);
});
process.on("SIGTERM", () => {
  void shutdown(0);
});

function startBrokers(keys) {
  startService("alpha", {
    label: "alpha",
    origin: ALPHA_ORIGIN,
    cwd: join(ROOT, "services", "broker"),
    env: {
      BROKER_LABEL: "Sandbox Broker Alpha",
      BROKER_ISSUER: ALPHA_ORIGIN,
      BROKER_KEY_ID: "broker-alpha-1",
      BROKER_ES256_KEY_ID: "broker-alpha-es256-1",
      DEMO_PROVIDER: "reference",
      BROKER_ADMIN_TOKEN: adminToken,
      BROKER_ALPHA_PRIVATE_JWK: keys.alphaPrivateJwk,
      BROKER_ALPHA_ES256_PRIVATE_JWK: keys.alphaEs256PrivateJwk,
      PORT: "4101",
      SQLITE_PATH: join(DATA_ROOT, "alpha", "broker.sqlite"),
    },
  });
  startService("beta", {
    label: "beta",
    origin: BETA_ORIGIN,
    cwd: join(ROOT, "services", "broker"),
    env: {
      BROKER_LABEL: "Sandbox Broker Beta",
      BROKER_ISSUER: BETA_ORIGIN,
      BROKER_KEY_ID: "broker-beta-1",
      DEMO_PROVIDER: "federated",
      BROKER_ADMIN_TOKEN: adminToken,
      BROKER_BETA_PRIVATE_JWK: keys.betaPrivateJwk,
      PORT: "4102",
      SQLITE_PATH: join(DATA_ROOT, "beta", "broker.sqlite"),
    },
  });
}

function printTable() {
  const rows = [
    ["Hub + Workbench", HUB_ORIGIN, "indexed"],
    ["Sandbox Broker Alpha", ALPHA_ORIGIN, "broker"],
    ["Sandbox Broker Beta", BETA_ORIGIN, "broker"],
    ["Demo RP Directory", DIRECTORY_ORIGIN, "directory"],
    ["Reference Provider", REFERENCE_ORIGIN, "broker attestation"],
    ["Federated Provider", FEDERATED_ORIGIN, "provider attestation"],
    ["Unverified Provider", UNVERIFIED_ORIGIN, "no attestation"],
    ["auth.md Provider", AUTHMD_ORIGIN, "auth.md v0.6.0 / ID-JAG"],
  ];
  const width = Math.max(...rows.map((row) => row[0].length));
  log("");
  log("Demo Network is ready:");
  log("");
  for (const [label, url, note] of rows) {
    log(`  ${label.padEnd(width)}  ${url.padEnd(24)}  ${note}`);
  }
  log("");
  log("  Workbench:  http://127.0.0.1:4100/workbench");
  log("  Smoke test: pnpm smoke");
  log("  Press Ctrl+C to stop all eight services.");
  log("");
}

async function main() {
  installLauncherWatchdog();
  log("[dev] generating ephemeral Ed25519 and ES256 signing keys (values are not logged)");
  const alphaKey = generateSigningKey("broker-alpha-1");
  const alphaEs256Key = generateEs256SigningKey("broker-alpha-es256-1");
  const betaKey = generateSigningKey("broker-beta-1");
  const referenceKey = generateSigningKey("ref-key-1");
  const federatedKey = generateSigningKey("fed-key-1");
  const authmdEs256Key = generateEs256SigningKey("authmd-es256-1");

  resetDisposableData();

  startBrokers({
    alphaPrivateJwk: alphaKey.privateJwkJson,
    alphaEs256PrivateJwk: alphaEs256Key.privateJwkJson,
    betaPrivateJwk: betaKey.privateJwkJson,
  });
  const alpha = services.get("alpha");
  const beta = services.get("beta");
  await Promise.all([waitForHealth(alpha), waitForHealth(beta)]);

  await runBootstrapStep(["--register-only"], {
    ALPHA_URL: ALPHA_ORIGIN,
    BETA_URL: BETA_ORIGIN,
    REFERENCE_URL: REFERENCE_ORIGIN,
    FEDERATED_URL: FEDERATED_ORIGIN,
    REFERENCE_RP_PUBLIC_X: referenceKey.publicX,
    FEDERATED_RP_PUBLIC_X: federatedKey.publicX,
  });

  if (!existsSync(BOOTSTRAP_FILE)) {
    throw new Error("local-bootstrap did not write data/local-bootstrap.json");
  }
  const bootstrap = JSON.parse(readFileSync(BOOTSTRAP_FILE, "utf8"));
  if (
    bootstrap === null ||
    typeof bootstrap.beta_provider_api_key !== "string" ||
    bootstrap.beta_provider_api_key === ""
  ) {
    throw new Error("data/local-bootstrap.json contains no Beta provider API key.");
  }

  // The provider group starts only after the Beta provider API key exists.
  startService("reference", {
    label: "reference",
    origin: REFERENCE_ORIGIN,
    cwd: join(ROOT, "services", "provider-reference"),
    env: {
      PROVIDER_ORIGIN: REFERENCE_ORIGIN,
      PROVIDER_AUDIENCE: "demo-reference",
      BROKER_ISSUER: ALPHA_ORIGIN,
      RP_KEY_ID: "ref-key-1",
      RP_PRIVATE_JWK: referenceKey.privateJwkJson,
      ORIGIN_VERIFY_TOKEN: referenceVerifyToken,
      PORT: "4111",
      SQLITE_PATH: join(DATA_ROOT, "reference", "provider.sqlite"),
    },
  });
  startService("federated", {
    label: "federated",
    origin: FEDERATED_ORIGIN,
    cwd: join(ROOT, "services", "provider-federated"),
    env: {
      PROVIDER_ORIGIN: FEDERATED_ORIGIN,
      PROVIDER_AUDIENCE: "demo-federated",
      ASSERTION_BROKER_ISSUER: ALPHA_ORIGIN,
      ATTESTATION_BROKER_ISSUER: BETA_ORIGIN,
      BETA_PROVIDER_API_KEY: bootstrap.beta_provider_api_key,
      RP_KEY_ID: "fed-key-1",
      RP_PRIVATE_JWK: federatedKey.privateJwkJson,
      ORIGIN_VERIFY_TOKEN: federatedVerifyToken,
      PORT: "4112",
      SQLITE_PATH: join(DATA_ROOT, "federated", "provider.sqlite"),
    },
  });
  startService("unverified", {
    label: "unverified",
    origin: UNVERIFIED_ORIGIN,
    cwd: join(ROOT, "services", "provider-unverified"),
    env: {
      PROVIDER_ORIGIN: UNVERIFIED_ORIGIN,
      PROVIDER_AUDIENCE: "demo-unverified",
      BROKER_ISSUER: ALPHA_ORIGIN,
      PORT: "4113",
      SQLITE_PATH: join(DATA_ROOT, "unverified", "provider.sqlite"),
    },
  });
  startService("provider-authmd", {
    label: "provider-authmd",
    origin: AUTHMD_ORIGIN,
    cwd: join(ROOT, "services", "provider-authmd"),
    env: {
      PROVIDER_ORIGIN: AUTHMD_ORIGIN,
      PROVIDER_NAME: "Demo auth.md Provider",
      TRUSTED_ISSUERS: ALPHA_ORIGIN,
      AUTHMD_KEY_ID: "authmd-es256-1",
      AUTHMD_PRIVATE_JWK: authmdEs256Key.privateJwkJson,
      PORT: "4114",
      SQLITE_PATH: join(DATA_ROOT, "authmd", "provider.sqlite"),
    },
  });
  startService("hub", {
    label: "hub",
    origin: HUB_ORIGIN,
    cwd: join(ROOT, "services", "hub"),
    env: {
      HUB_ORIGIN,
      BROKER_ALPHA_URL: ALPHA_ORIGIN,
      BROKER_BETA_URL: BETA_ORIGIN,
      RP_DIRECTORY_URL: DIRECTORY_ORIGIN,
      PROVIDER_REFERENCE_URL: REFERENCE_ORIGIN,
      PROVIDER_FEDERATED_URL: FEDERATED_ORIGIN,
      PROVIDER_UNVERIFIED_URL: UNVERIFIED_ORIGIN,
      PROVIDER_AUTHMD_URL: AUTHMD_ORIGIN,
      PORT: "4100",
    },
  });
  startService("rp-directory", {
    label: "rp-directory",
    origin: DIRECTORY_ORIGIN,
    cwd: join(ROOT, "services", "rp-directory"),
    env: {
      RP_DIRECTORY_ORIGIN: DIRECTORY_ORIGIN,
      HUB_URL: HUB_ORIGIN,
      PROVIDER_REFERENCE_URL: REFERENCE_ORIGIN,
      PROVIDER_FEDERATED_URL: FEDERATED_ORIGIN,
      PROVIDER_UNVERIFIED_URL: UNVERIFIED_ORIGIN,
      PROVIDER_AUTHMD_URL: AUTHMD_ORIGIN,
      PORT: "4103",
    },
  });

  await Promise.all([...services.values()].map((service) => waitForHealth(service)));
  log("[dev] all eight services report healthy");

  await refreshFederatedAttestation();

  await runBootstrapStep(["--verify-only"], {
    ALPHA_URL: ALPHA_ORIGIN,
    BETA_URL: BETA_ORIGIN,
    REFERENCE_URL: REFERENCE_ORIGIN,
    FEDERATED_URL: FEDERATED_ORIGIN,
  });

  ready = true;
  printTable();
  await new Promise(() => {
    // The child processes and signal handlers keep the runner alive.
  });
}

main().catch(async (error) => {
  console.error(`[dev] startup failed: ${error instanceof Error ? error.message : String(error)}`);
  await shutdown(1);
});
