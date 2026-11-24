/**
 * Plain-text Reference Provider terms plus the runtime-config version switch.
 *
 * The exact bytes returned by `GET /terms` are hashed by the broker into every
 * signup assertion and by this provider into every Contract E receipt. A single
 * trailing newline is part of the document. `?session=` / `X-Demo-Session`
 * selects an isolated `terms_version:<session>` override so demo scenarios can
 * bump terms without disturbing other sessions.
 */
import { sha256Prefixed } from "@demo-network/shared-protocol";
import type { SqliteDb } from "@demo-network/sqlite";

import {
  TERMS_PATH,
  type ProviderConfig,
  type ProviderVariant,
} from "./config.ts";
import {
  configValue,
  deleteConfigValue,
  setConfigValue,
} from "./store.ts";

/** Current default demo terms version. */
export const DEFAULT_TERMS_VERSION = "2026-11-24";

/** Base `runtime_config` key for the active terms version. */
export const TERMS_VERSION_CONFIG_KEY = "terms_version";

/** Prefix for isolated per-session terms overrides. */
export const TERMS_SESSION_CONFIG_PREFIX = "terms_version:";

/** Maximum accepted demo session identifier length. */
export const TERMS_SESSION_MAX_LENGTH = 128;

const DEMO_SESSION_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

/**
 * SHA-256 of {@link buildTermsBody}(`DEFAULT_TERMS_VERSION`). Documented on the
 * landing page; `pnpm` runtime verification recomputes it from the served
 * bytes. Update this constant whenever the default terms text changes.
 */
export const DEFAULT_TERMS_SHA256 =
  "sha256:3a57c4c5c9f0b77d7cc3254de60aae42b7f15377aee091b141bd266a2f3f2e83";

export interface TermsDocument {
  version: string;
  body: string;
  sha256: string;
  url: string;
}

export interface TermsRuntimeState {
  termsVersion: string;
  stepUpRequired: boolean;
}

/** `runtime_config` key for one session-scoped terms override. */
export function termsSessionConfigKey(sessionId: string): string {
  return `${TERMS_SESSION_CONFIG_PREFIX}${sessionId}`;
}

/** Returns a canonical demo session id, or `undefined` when invalid/empty. */
export function normalizeDemoSession(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  const value = raw.trim();
  if (value === "") return undefined;
  if (!DEMO_SESSION_PATTERN.test(value)) return undefined;
  return value;
}

/** Builds the exact plain-text terms document for a version and variant. */
export function buildTermsBody(
  version: string,
  variant: ProviderVariant = "demo",
): string {
  if (variant === "playground") {
    const lines = [
      `Agent Registrar Playground Terms of Service — ${version}`,
      "",
      "This service is the official Agent Registrar First-Signup Playground",
      "connected to agentregistrar.dev. It is a simulated relying party for the",
      "Agent Identity Protocol v2.3.0 and does not offer real products, billing, or",
      "production services. All playground accounts, agents, widgets, and email",
      "addresses use disposable test data.",
      "",
      "By accepting these terms, the human delegating to an agent authorizes that",
      "agent to create a playground account and use the mock widget API on the",
      "human's behalf. The human remains accountable for the agent's actions. The",
      "agent may present a signed Agent Identity Protocol assertion issued by",
      "agentregistrar.dev.",
      "",
      "Playground accounts and sessions are subject to automatic expiration. No",
      "real billing occurs, no real email is sent, and no sensitive personal data or",
      "secrets should be submitted. Users and agents must not use this playground",
      "for unlawful activity or to attack other systems.",
      "",
      "The active terms version is published in the provider's discovery document,",
      "and the exact bytes served here are hashed into each signup assertion and",
      "receipt.",
      "",
      "No warranty of any kind is provided. Playground data may be deleted at any",
      "time.",
      "",
    ];
    return lines.join("\n");
  }

  const lines = [
    `Reference Provider Demo Terms of Service — ${version}`,
    "",
    "This Reference Provider is part of the Agent Registrar Demo Network. It is a",
    "simulated relying party used to demonstrate the Agent Identity Protocol",
    "v2.3.0. It is not connected to agentregistrar.dev and it does not provide real",
    "products, accounts, or services. All humans, agents, widgets, and email",
    "addresses are disposable test data.",
    "",
    "By accepting these terms, the human delegating to an agent authorizes that",
    "agent to create a demo account and use the mock widget API on the human's",
    "behalf. The human remains accountable for the agent's actions. The agent may",
    "present a signed Agent Identity Protocol assertion issued by an allowlisted",
    "broker.",
    "",
    "Accounts and sessions expire automatically. No real email is sent and no real",
    "personal data should be submitted. Providers and agents must not use this",
    "service for unlawful activity, to attack other systems, or to store secrets.",
    "",
    "These terms may be bumped by the demo operator to exercise the protocol's",
    "terms-reacceptance flow. The active version is published in the provider's",
    "discovery document, and the exact bytes served here are hashed into each",
    "signup assertion and receipt.",
    "",
    "No warranty of any kind is provided. Data may be deleted at any time.",
    "",
  ];
  return lines.join("\n");
}

/** Resolves the active terms version for an optional demo session. */
export async function activeTermsVersion(
  db: SqliteDb,
  sessionId?: string,
): Promise<string> {
  if (sessionId !== undefined) {
    const override = await configValue(db, termsSessionConfigKey(sessionId));
    if (override !== null && override.trim() !== "") return override.trim();
  }
  const configured = await configValue(db, TERMS_VERSION_CONFIG_KEY);
  if (configured !== null && configured.trim() !== "") return configured.trim();
  return DEFAULT_TERMS_VERSION;
}

/** Resolves the active terms document, including its exact-byte hash. */
export async function termsDocument(
  db: SqliteDb,
  config: ProviderConfig,
  sessionId?: string,
): Promise<TermsDocument> {
  const version = await activeTermsVersion(db, sessionId);
  const body = buildTermsBody(version, config.variant);
  const suffix =
    sessionId === undefined ? "" : `?session=${encodeURIComponent(sessionId)}`;
  return {
    version,
    body,
    sha256: await sha256Prefixed(body),
    url: `${config.origin}${TERMS_PATH}${suffix}`,
  };
}

/** Reads the terms version and step-up toggle used by `/health`. */
export async function termsRuntimeState(
  db: SqliteDb,
  sessionId?: string,
): Promise<TermsRuntimeState> {
  const termsVersion = await activeTermsVersion(db, sessionId);
  const stepUp = await configValue(db, "step_up_required");
  return {
    termsVersion,
    stepUpRequired: stepUp === "true" || stepUp === "1",
  };
}

/** Sets or clears the base terms version (`null` clears it). */
export async function setTermsVersion(
  db: SqliteDb,
  value: string | null,
  now: number,
  sessionId?: string,
): Promise<void> {
  const key =
    sessionId === undefined ? TERMS_VERSION_CONFIG_KEY : termsSessionConfigKey(sessionId);
  if (value === null) {
    await deleteConfigValue(db, key);
    return;
  }
  await setConfigValue(db, key, value, now);
}
