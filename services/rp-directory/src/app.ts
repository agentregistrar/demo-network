/**
 * Demo RP Directory Hono application.
 *
 * A single stateless page lists the four simulated relying parties hosted
 * under `agentregistrardemorp.com`, probes each one through the SSRF-safe
 * fetcher, caches the result for ten seconds per isolate, and funnels visitors
 * to the interactive Hub and the production Agent Registrar service.
 */
import { Hono } from "hono";
import { jsx } from "hono/jsx";

import {
  Badge,
  Card,
  DemoLayout,
  EndpointList,
  PRODUCTION_BROKER_URL,
  ValidatorSnippet,
  apiError,
  htmlPage,
  jsonNoStore,
  resolveNetworkLinks,
  robotsMiddleware,
  robotsTxtResponse,
} from "@demo-network/demo-ui";
import { safeFetch } from "@demo-network/shared-protocol";

import {
  DirectoryConfigError,
  loadRpDirectoryConfig,
  type DirectoryProvider,
  type RpDirectoryConfig,
  type RpDirectoryEnv,
} from "./config.ts";

const HEALTH_PATH = "/health";
const DISCOVERY_PATH = "/.well-known/agent-signup.json";
const AUTH_MD_PATH = "/auth.md";
const PRM_PATH = "/.well-known/oauth-protected-resource";
const AS_METADATA_PATH = "/.well-known/oauth-authorization-server";
const TERMS_PATH = "/terms";

/** In-isolate cache lifetime for provider probes. */
export const DIRECTORY_CACHE_TTL_MS = 10_000;
const PROBE_TIMEOUT_MS = 5_000;

type ProbeStatus = "up" | "degraded" | "unreachable";

interface ProviderProbe {
  key: DirectoryProvider["key"];
  protocol: "aip" | "auth.md";
  name: string;
  origin: string;
  summary: string;
  status: ProbeStatus;
  health_ok: boolean;
  attestation_mode: string | null;
  audience: string | null;
  provider_name: string | null;
  latency_ms: number;
  error: string | null;
}

interface ProbeSnapshot {
  providers: ProviderProbe[];
  fetchedAtMs: number;
}

interface JsonProbe {
  status: number;
  json: unknown;
  error: string | null;
}

let cache: ProbeSnapshot | null = null;
let inFlight: Promise<ProbeSnapshot> | null = null;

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
  return error instanceof Error ? error.message : String(error);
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
    return {
      status: 0,
      json: null,
      error: errorMessage(error).slice(0, 240),
    };
  }
}

async function probeProvider(
  provider: DirectoryProvider,
  allowLoopback: boolean,
): Promise<ProviderProbe> {
  const startedAt = Date.now();
  const protocol: "aip" | "auth.md" =
    provider.protocol ?? (provider.key === "authmd" ? "auth.md" : "aip");

  if (protocol === "auth.md") {
    const [health, prm, asMetadata] = await Promise.all([
      probeJson(`${provider.origin}${HEALTH_PATH}`, allowLoopback),
      probeJson(`${provider.origin}${PRM_PATH}`, allowLoopback),
      probeJson(`${provider.origin}${AS_METADATA_PATH}`, allowLoopback),
    ]);

    const healthRecord = asRecord(health.json);
    const healthOk = health.status === 200 && healthRecord?.ok === true;
    const prmRecord = asRecord(prm.json);
    const asRecordObj = asRecord(asMetadata.json);
    const agentAuth = asRecord(asRecordObj?.agent_auth);
    const prmOk = prm.status === 200 && asString(prmRecord?.resource) !== null;
    const asOk = asMetadata.status === 200 && agentAuth !== null;
    const discoveryOk = prmOk && asOk;

    const status: ProbeStatus = healthOk
      ? discoveryOk
        ? "up"
        : "degraded"
      : "unreachable";

    let error: string | null = null;
    if (!healthOk) {
      error = health.error ?? `Health probe returned HTTP ${health.status}.`;
    } else if (!prmOk) {
      error = prm.error ?? `PRM probe returned HTTP ${prm.status}.`;
    } else if (!asOk) {
      error =
        asMetadata.error ??
        `AS metadata probe returned HTTP ${asMetadata.status}.`;
    }

    return {
      key: provider.key,
      protocol,
      name: provider.name,
      origin: provider.origin,
      summary: provider.summary,
      status,
      health_ok: healthOk,
      attestation_mode: discoveryOk ? "auth.md" : null,
      audience: asString(prmRecord?.resource),
      provider_name: asString(prmRecord?.resource_name) ?? provider.name,
      latency_ms: Date.now() - startedAt,
      error,
    };
  }

  const [health, discovery] = await Promise.all([
    probeJson(`${provider.origin}${HEALTH_PATH}`, allowLoopback),
    probeJson(`${provider.origin}${DISCOVERY_PATH}`, allowLoopback),
  ]);

  const healthRecord = asRecord(health.json);
  const healthOk = health.status === 200 && healthRecord?.ok === true;
  const discoveryRecord = asRecord(discovery.json);
  const discoveryOk = discovery.status === 200 && discoveryRecord !== null;
  const attestation = asRecord(discoveryRecord?.attestation);
  const attestationMode = attestation !== null
    ? asString(attestation.mode)
    : discoveryOk
      ? "none"
      : null;

  const status: ProbeStatus = healthOk
    ? discoveryOk
      ? "up"
      : "degraded"
    : "unreachable";

  let error: string | null = null;
  if (!healthOk) {
    error = health.error ?? `Health probe returned HTTP ${health.status}.`;
  } else if (!discoveryOk) {
    error =
      discovery.error ?? `Discovery probe returned HTTP ${discovery.status}.`;
  }

  return {
    key: provider.key,
    protocol,
    name: provider.name,
    origin: provider.origin,
    summary: provider.summary,
    status,
    health_ok: healthOk,
    attestation_mode: attestationMode,
    audience: asString(discoveryRecord?.audience),
    provider_name: asString(discoveryRecord?.provider_name),
    latency_ms: Date.now() - startedAt,
    error,
  };
}

async function probeAll(config: RpDirectoryConfig): Promise<ProviderProbe[]> {
  return Promise.all(
    config.providers.map((provider) =>
      probeProvider(provider, config.allowLoopback),
    ),
  );
}

interface CachedSnapshot {
  snapshot: ProbeSnapshot;
  cached: boolean;
}

async function getProviderSnapshot(
  config: RpDirectoryConfig,
): Promise<CachedSnapshot> {
  const now = Date.now();
  if (cache !== null && now - cache.fetchedAtMs < DIRECTORY_CACHE_TTL_MS) {
    return { snapshot: cache, cached: true };
  }

  if (inFlight !== null) {
    return { snapshot: await inFlight, cached: true };
  }

  const pending = probeAll(config).then((providers) => {
    const snapshot: ProbeSnapshot = { providers, fetchedAtMs: Date.now() };
    cache = snapshot;
    return snapshot;
  });
  inFlight = pending;

  try {
    return { snapshot: await pending, cached: false };
  } finally {
    if (inFlight === pending) inFlight = null;
  }
}

/** Clears the isolate-local probe cache (used by local verification). */
export function clearDirectoryCache(): void {
  cache = null;
  inFlight = null;
}

function statusTone(status: ProbeStatus): "good" | "warn" | "bad" {
  if (status === "up") return "good";
  if (status === "degraded") return "warn";
  return "bad";
}

function attestationLabel(mode: string | null): string {
  if (mode === null) return "attestation mode unknown";
  if (mode === "auth.md") return "auth.md v0.6.0 / ID-JAG";
  if (mode === "broker") return "broker-managed attestation";
  if (mode === "provider") return "provider-managed attestation";
  if (mode === "none") return "no attestation";
  return `${mode} attestation`;
}

function providerCard(probe: ProviderProbe): ReturnType<typeof jsx> {
  const isAuthMd = probe.protocol === "auth.md";
  const endpoints = isAuthMd
    ? [
        {
          method: "GET",
          path: `${probe.origin}/`,
          description: "Provider landing page and protocol surface",
        },
        {
          method: "GET",
          path: `${probe.origin}${AUTH_MD_PATH}`,
          description: "Agent auth.md v0.6.0 runbook",
        },
        {
          method: "GET",
          path: `${probe.origin}${PRM_PATH}`,
          description: "RFC 9728 Protected Resource Metadata",
        },
        {
          method: "GET",
          path: `${probe.origin}${AS_METADATA_PATH}`,
          description: "RFC 8414 Authorization Server Metadata (agent_auth)",
        },
        {
          method: "GET",
          path: `${probe.origin}${TERMS_PATH}`,
          description: "Terms of service",
        },
      ]
    : [
        {
          method: "GET",
          path: `${probe.origin}/`,
          description: "Provider landing page and protocol surface",
        },
        {
          method: "GET",
          path: `${probe.origin}${DISCOVERY_PATH}`,
          description: "Contract D.1 discovery document",
        },
        {
          method: "GET",
          path: `${probe.origin}${TERMS_PATH}`,
          description: "Exact plain-text terms hashed by the broker",
        },
      ];

  const footerLinks = isAuthMd
    ? jsx(
        "ul",
        { class: "demo-footer-links" },
        jsx(
          "li",
          null,
          jsx("a", { href: `${probe.origin}/` }, "Provider home"),
        ),
        jsx(
          "li",
          null,
          jsx("a", { href: `${probe.origin}${AUTH_MD_PATH}` }, "auth.md runbook"),
        ),
        jsx(
          "li",
          null,
          jsx(
            "a",
            { href: `${probe.origin}${PRM_PATH}` },
            "Protected resource metadata",
          ),
        ),
        jsx(
          "li",
          null,
          jsx(
            "a",
            { href: `${probe.origin}${AS_METADATA_PATH}` },
            "Authorization server metadata",
          ),
        ),
        jsx(
          "li",
          null,
          jsx("a", { href: `${probe.origin}${TERMS_PATH}` }, "Terms of service"),
        ),
      )
    : jsx(
        "ul",
        { class: "demo-footer-links" },
        jsx(
          "li",
          null,
          jsx("a", { href: `${probe.origin}/` }, "Provider home"),
        ),
        jsx(
          "li",
          null,
          jsx(
            "a",
            { href: `${probe.origin}${DISCOVERY_PATH}` },
            "Discovery document",
          ),
        ),
        jsx(
          "li",
          null,
          jsx("a", { href: `${probe.origin}${TERMS_PATH}` }, "Terms of service"),
        ),
      );

  return jsx(
    Card,
    { title: probe.name },
    jsx(
      "p",
      null,
      jsx(Badge, { tone: statusTone(probe.status) }, probe.status),
      " ",
      jsx("code", null, probe.origin),
    ),
    jsx("p", null, probe.summary),
    jsx(
      "p",
      { class: "card-subtitle" },
      `${attestationLabel(probe.attestation_mode)}${
        probe.audience === null ? "" : ` · audience ${probe.audience}`
      } · health ${probe.health_ok ? "ok" : "unavailable"}`,
    ),
    probe.error === null
      ? null
      : jsx(
          "p",
          { class: "card-subtitle" },
          "Last probe error: ",
          jsx("code", null, probe.error),
        ),
    jsx(EndpointList, { endpoints }),
    footerLinks,
    isAuthMd ? null : jsx(ValidatorSnippet, { origin: probe.origin }),
  );
}

function directoryPage(
  config: RpDirectoryConfig,
  snapshot: ProbeSnapshot,
  cached: boolean,
): ReturnType<typeof jsx> {
  const network = resolveNetworkLinks(config.env);
  const checkedAt = new Date(snapshot.fetchedAtMs).toISOString();
  const children = jsx(
    "div",
    { class: "stack" },
    jsx("h1", null, "Demo Providers Directory"),
    jsx(
      "p",
      null,
      "agentregistrardemorp.com hosts simulated relying parties for the Agent Registrar Demo Network. These are not independent adopters, production services, or a certification list. Every account, agent, session, and email address is disposable test data.",
    ),
    jsx(
      "p",
      null,
      "The four simulated relying parties cover the Agent Identity Protocol v2.3.0 wire contract (Reference, Federated, and Unverified providers) alongside WorkOS auth.md v0.6.0 / ID-JAG interoperability (auth.md Provider). The live probe below shows whether each host is reachable and which discovery profile it publishes. Discovery is checked for reachability only; signatures are not verified on this page.",
    ),
    jsx(
      "p",
      { class: "card-subtitle" },
      `Probes are cached for ${DIRECTORY_CACHE_TTL_MS / 1_000} seconds · checked ${checkedAt}${
        cached ? " (cached)" : ""
      }`,
    ),
    ...snapshot.providers.map((probe) => providerCard(probe)),
    jsx(
      Card,
      { title: "Run the live protocol scenarios" },
      jsx(
        "p",
        null,
        "The Interactive Demo Hub runs real HTTP flows against these providers and two sandbox brokers, with a Wire Inspector and a Virtual Human Inbox. Each run creates a fresh disposable sandbox session.",
      ),
      jsx(
        "p",
        null,
        jsx("a", { href: config.hub }, "Open the Demo Hub & Provider Workbench"),
        " →",
      ),
    ),
    jsx(
      Card,
      { title: "Use the production service" },
      jsx(
        "p",
        null,
        "The demo network is isolated from production and is not the Agent Registrar service. For real agent signups, broker-backed verification, and provider onboarding, use ",
        jsx("a", { href: PRODUCTION_BROKER_URL }, "agentregistrar.dev"),
        ".",
      ),
    ),
    jsx(
      "p",
      { class: "card-subtitle" },
      "Simulated environment. Disposable data may be deleted at any time; no real email is sent.",
    ),
  );

  return jsx(
    DemoLayout,
    {
      indexable: false,
      active: "directory",
      title: "Demo Providers Directory",
      description:
        "Four simulated relying parties (Agent Identity Protocol v2.3.0 and auth.md v0.6.0 / ID-JAG) in the Agent Registrar Demo Network.",
      network,
    },
    children,
  );
}

/** Creates the Hono application for one resolved directory configuration. */
export function createRpDirectoryApp(config: RpDirectoryConfig): Hono {
  const app = new Hono();

  app.use("*", robotsMiddleware({ indexable: false }));

  app.get("/robots.txt", () => {
    const response = robotsTxtResponse({ indexable: false });
    response.headers.set("Cache-Control", "no-store");
    return response;
  });

  app.get(HEALTH_PATH, (c) => jsonNoStore(c, { ok: true, role: "rp-directory" }));

  app.get("/", async (c) => {
    const { snapshot, cached } = await getProviderSnapshot(config);
    const page = directoryPage(config, snapshot, cached);
    return htmlPage(c, page.toString(), { indexable: false });
  });

  app.notFound((c) => apiError(c, "not_found", "No route matches this request.", 404));

  app.onError((error, c) => {
    if (error instanceof DirectoryConfigError) {
      return apiError(c, "invalid_configuration", error.message, 500);
    }
    console.error(
      "[rp-directory] unhandled_error",
      error instanceof Error ? error.message : String(error),
    );
    return apiError(c, "internal_error", "An unexpected error occurred.", 500);
  });

  return app;
}

/** Convenience loader used by both entrypoints. */
export function createRpDirectoryAppFromEnv(env: RpDirectoryEnv): Hono {
  return createRpDirectoryApp(loadRpDirectoryConfig(env));
}
