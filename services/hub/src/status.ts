/**
 * Bounded live status for all eight demo hosts.
 *
 * Peer host probes go through the SSRF-safe fetcher with a five-second timeout
 * and a 64 KiB body cap, while Hub reports itself directly without an outbound
 * self-request. Results are cached in-isolate for ten seconds. Signatures are
 * never verified here: status is a reachability and document-shape check,
 * never an authorization decision.
 */
import { safeFetch } from "@demo-network/shared-protocol";

import type { HubConfig } from "./config.ts";

/** In-isolate cache lifetime for the whole status report. */
export const STATUS_CACHE_TTL_MS = 10_000;
const PROBE_TIMEOUT_MS = 5_000;
const ERROR_MAX_LENGTH = 240;

export type StatusTargetKey =
  | "hub"
  | "alpha"
  | "beta"
  | "rp_directory"
  | "reference"
  | "federated"
  | "unverified"
  | "authmd";

export type TargetProbeStatus = "up" | "degraded" | "unreachable";

export interface HostStatus {
  label: string;
  role: string;
  origin: string;
  status: TargetProbeStatus;
  health_ok: boolean;
  latency_ms: number;
  /** Contract D.1 attestation mode (`broker`, `provider`, `none`), when known. */
  attestation_mode: string | null;
  detail: Record<string, unknown>;
  error: string | null;
}

export interface NetworkStatus {
  ok: true;
  checked_at: string;
  all_reachable: boolean;
  cache: {
    cached: boolean;
    age_ms: number;
  };
  targets: Record<StatusTargetKey, HostStatus>;
}

interface JsonProbe {
  status: number;
  json: unknown;
  error: string | null;
}

interface StatusCacheEntry {
  key: string;
  fetchedAtMs: number;
  targets: Record<StatusTargetKey, HostStatus>;
}

let cache: StatusCacheEntry | null = null;
let inFlight: { key: string; promise: Promise<StatusCacheEntry> } | null = null;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return isRecord(value) ? value : null;
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

function errorMessage(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(
    0,
    ERROR_MAX_LENGTH,
  );
}

async function probeJson(
  url: string,
  allowLoopback: boolean,
): Promise<JsonProbe> {
  try {
    const response = await safeFetch(url, {
      headers: { accept: "application/json" },
      allowLoopback,
      timeoutMs: PROBE_TIMEOUT_MS,
    });
    let json: unknown = null;
    try {
      json = JSON.parse(response.bodyText) as unknown;
    } catch {
      json = null;
    }
    return { status: response.status, json, error: null };
  } catch (error) {
    return { status: 0, json: null, error: errorMessage(error) };
  }
}

function firstError(...probes: JsonProbe[]): string | null {
  for (const probe of probes) {
    if (probe.error !== null) return probe.error;
  }
  return null;
}

function healthOk(probe: JsonProbe): boolean {
  return probe.status === 200 && asRecord(probe.json)?.ok === true;
}

function healthRole(probe: JsonProbe): string | null {
  return asString(asRecord(probe.json)?.role);
}

function statusFrom(healthy: boolean, auxiliaryOk: boolean): TargetProbeStatus {
  if (!healthy) return "unreachable";
  return auxiliaryOk ? "up" : "degraded";
}

/**
 * Returns Hub's own status directly without an outbound self-probe, avoiding
 * Cloudflare Workers same-zone subrequest loop/522 errors on Custom Domains.
 */
function probeHub(config: HubConfig): HostStatus {
  return {
    label: "Demo Hub",
    role: "hub",
    origin: config.origin,
    status: "up",
    health_ok: true,
    latency_ms: 0,
    attestation_mode: null,
    detail: { self: true },
    error: null,
  };
}

async function probeBroker(
  label: string,
  origin: string,
  allowLoopback: boolean,
): Promise<HostStatus> {
  const startedAt = Date.now();
  const [health, metadata, jwks] = await Promise.all([
    probeJson(`${origin}/health`, allowLoopback),
    probeJson(`${origin}/.well-known/agent-broker.json`, allowLoopback),
    probeJson(`${origin}/.well-known/jwks.json`, allowLoopback),
  ]);

  const healthy = healthOk(health);
  const healthRecord = asRecord(health.json);
  const metadataRecord = asRecord(metadata.json);
  const jwksRecord = asRecord(jwks.json);
  const keys = jwksRecord?.keys;
  const metadataOk =
    metadata.status === 200 && metadataRecord?.issuer === origin;
  const jwksOk = jwks.status === 200 && Array.isArray(keys);

  return {
    label,
    role: healthRole(health) ?? "broker",
    origin,
    status: statusFrom(healthy, metadataOk && jwksOk),
    health_ok: healthy,
    latency_ms: Date.now() - startedAt,
    attestation_mode: null,
    detail: {
      active_kid: asString(healthRecord?.active_kid),
      metadata_issuer: asString(metadataRecord?.issuer),
      signup_receipt_endpoint: asString(
        metadataRecord?.signup_receipt_endpoint,
      ),
      abuse_endpoint: asString(metadataRecord?.abuse_endpoint),
      jwks_keys: Array.isArray(keys) ? keys.length : null,
    },
    error: healthy
      ? !metadataOk
        ? metadata.error ?? `Broker metadata probe returned HTTP ${metadata.status}.`
        : !jwksOk
          ? jwks.error ?? `JWKS probe returned HTTP ${jwks.status}.`
          : null
      : firstError(health, metadata, jwks) ??
        `Health probe returned HTTP ${health.status}.`,
  };
}

async function probeProvider(
  label: string,
  role: string,
  origin: string,
  allowLoopback: boolean,
): Promise<HostStatus> {
  const startedAt = Date.now();
  const [health, discovery] = await Promise.all([
    probeJson(`${origin}/health`, allowLoopback),
    probeJson(`${origin}/.well-known/agent-signup.json`, allowLoopback),
  ]);

  const healthy = healthOk(health);
  const discoveryRecord = asRecord(discovery.json);
  const attestation = asRecord(discoveryRecord?.attestation);
  const discoveryOk = discovery.status === 200 && discoveryRecord !== null;
  const attestationMode = attestation !== null
    ? asString(attestation.mode)
    : discoveryOk
      ? "none"
      : null;
  const terms = asRecord(discoveryRecord?.terms);

  return {
    label,
    role: healthRole(health) ?? role,
    origin,
    status: statusFrom(healthy, discoveryOk),
    health_ok: healthy,
    latency_ms: Date.now() - startedAt,
    attestation_mode: attestationMode,
    detail: {
      provider_name: asString(discoveryRecord?.provider_name),
      audience: asString(discoveryRecord?.audience),
      terms_version: asString(terms?.version),
      issuer_allowlist: Array.isArray(discoveryRecord?.issuer_allowlist)
        ? discoveryRecord.issuer_allowlist.length
        : null,
    },
    error: healthy
      ? discoveryOk
        ? null
        : discovery.error ??
          `Discovery probe returned HTTP ${discovery.status}.`
      : firstError(health, discovery) ??
        `Health probe returned HTTP ${health.status}.`,
  };
}

async function probeAuthMdProvider(
  label: string,
  origin: string,
  allowLoopback: boolean,
): Promise<HostStatus> {
  const startedAt = Date.now();
  const [health, prm, asMetadata] = await Promise.all([
    probeJson(`${origin}/health`, allowLoopback),
    probeJson(`${origin}/.well-known/oauth-protected-resource`, allowLoopback),
    probeJson(`${origin}/.well-known/oauth-authorization-server`, allowLoopback),
  ]);

  const healthy = healthOk(health);
  const prmRecord = asRecord(prm.json);
  const asRecordObj = asRecord(asMetadata.json);
  const agentAuth = asRecord(asRecordObj?.agent_auth);
  const prmOk = prm.status === 200 && asString(prmRecord?.resource) !== null;
  const asOk = asMetadata.status === 200 && agentAuth !== null;
  const auxiliaryOk = prmOk && asOk;

  return {
    label,
    role: healthRole(health) ?? "provider-authmd",
    origin,
    status: statusFrom(healthy, auxiliaryOk),
    health_ok: healthy,
    latency_ms: Date.now() - startedAt,
    attestation_mode: auxiliaryOk ? "auth.md" : null,
    detail: {
      resource: asString(prmRecord?.resource),
      issuer: asString(asRecordObj?.issuer),
      identity_endpoint: asString(agentAuth?.identity_endpoint),
      identity_types_supported: Array.isArray(agentAuth?.identity_types_supported)
        ? agentAuth.identity_types_supported
        : null,
    },
    error: healthy
      ? !prmOk
        ? prm.error ?? `PRM probe returned HTTP ${prm.status}.`
        : !asOk
          ? asMetadata.error ??
            `AS metadata probe returned HTTP ${asMetadata.status}.`
          : null
      : firstError(health, prm, asMetadata) ??
        `Health probe returned HTTP ${health.status}.`,
  };
}

async function probeDirectory(
  origin: string,
  allowLoopback: boolean,
): Promise<HostStatus> {
  const startedAt = Date.now();
  const health = await probeJson(`${origin}/health`, allowLoopback);
  const healthy = healthOk(health);
  return {
    label: "RP Directory",
    role: healthRole(health) ?? "rp-directory",
    origin,
    status: healthy ? "up" : "unreachable",
    health_ok: healthy,
    latency_ms: Date.now() - startedAt,
    attestation_mode: null,
    detail: {},
    error: healthy
      ? null
      : health.error ?? `Health probe returned HTTP ${health.status}.`,
  };
}

async function probeAll(
  config: HubConfig,
): Promise<Record<StatusTargetKey, HostStatus>> {
  const [
    hub,
    alpha,
    beta,
    rpDirectory,
    reference,
    federated,
    unverified,
    authmd,
  ] = await Promise.all([
    probeHub(config),
    probeBroker("Broker Alpha", config.alpha, config.allowLoopback),
    probeBroker("Broker Beta", config.beta, config.allowLoopback),
    probeDirectory(config.rpDirectory, config.allowLoopback),
    probeProvider(
      "Reference Provider",
      "provider-reference",
      config.reference,
      config.allowLoopback,
    ),
    probeProvider(
      "Federated Provider",
      "provider-federated",
      config.federated,
      config.allowLoopback,
    ),
    probeProvider(
      "Unverified Provider",
      "provider-unverified",
      config.unverified,
      config.allowLoopback,
    ),
    probeAuthMdProvider(
      "auth.md Provider",
      config.authmd,
      config.allowLoopback,
    ),
  ]);

  return {
    hub,
    alpha,
    beta,
    rp_directory: rpDirectory,
    reference,
    federated,
    unverified,
    authmd,
  };
}

function buildReport(
  entry: StatusCacheEntry,
  cached: boolean,
): NetworkStatus {
  const ageMs = Math.max(0, Date.now() - entry.fetchedAtMs);
  return {
    ok: true,
    checked_at: new Date(entry.fetchedAtMs).toISOString(),
    all_reachable: Object.values(entry.targets).every(
      (target) => target.status === "up",
    ),
    cache: { cached, age_ms: ageMs },
    targets: entry.targets,
  };
}

/**
 * Returns the bounded status report, reusing a ten-second in-isolate cache.
 * Concurrent callers share one probe pass.
 */
export async function getNetworkStatus(
  config: HubConfig,
  options: { force?: boolean } = {},
): Promise<NetworkStatus> {
  const key = [
    config.origin,
    config.alpha,
    config.beta,
    config.rpDirectory,
    config.reference,
    config.federated,
    config.unverified,
    config.authmd,
  ].join("|");
  const now = Date.now();

  if (
    options.force !== true &&
    cache !== null &&
    cache.key === key &&
    now - cache.fetchedAtMs < STATUS_CACHE_TTL_MS
  ) {
    return buildReport(cache, true);
  }

  if (inFlight !== null && inFlight.key === key) {
    return buildReport(await inFlight.promise, true);
  }

  const pending = probeAll(config).then((targets) => {
    const entry: StatusCacheEntry = {
      key,
      fetchedAtMs: Date.now(),
      targets,
    };
    cache = entry;
    return entry;
  });
  inFlight = { key, promise: pending };

  try {
    return buildReport(await pending, false);
  } finally {
    if (inFlight !== null && inFlight.promise === pending) inFlight = null;
  }
}

/** Clears the isolate-local status cache (used by local verification). */
export function clearStatusCache(): void {
  cache = null;
  inFlight = null;
}
