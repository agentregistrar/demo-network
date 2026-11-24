/**
 * Provider Integration Workbench page.
 *
 * The page is indexed (the Hub is the only indexed demo host) and ships one
 * inline, dependency-free script. All untrusted or server-provided values are
 * rendered with `textContent` by the client script; this markup only contains
 * authored content and static placeholders.
 */
import {
  Card,
  DemoLayout,
  EndpointList,
  PRODUCTION_BROKER_URL,
} from "@demo-network/demo-ui";

import type { HubConfig } from "../config.ts";
import { WORKBENCH_VECTORS, type WorkbenchVector } from "../workbench.ts";
import { WORKBENCH_SCRIPT } from "./workbench-script.ts";

const WORKBENCH_STYLES = String.raw`
.wb-intro {
  max-width: 78ch;
}

.wb-callout {
  margin: 0 0 18px;
  padding: 14px 16px;
  border: 1px solid var(--dn-border-strong);
  border-left: 4px solid var(--dn-accent);
  border-radius: 8px;
  background: var(--dn-panel-strong);
}

.wb-callout h2 {
  margin: 0 0 6px;
  font-size: 16px;
}

.wb-callout p:last-child {
  margin-bottom: 0;
}

.wb-callout-accent {
  border-color: var(--dn-accent);
  background: #082f49;
}

.wb-panel {
  scroll-margin-top: 12px;
}

.wb-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin: 0 0 14px;
}

.wb-tab {
  padding: 7px 13px;
  border: 1px solid var(--dn-border-strong);
  border-radius: 7px;
  background: transparent;
  color: var(--dn-muted);
  font: inherit;
  font-size: 13px;
  font-weight: 700;
  cursor: pointer;
}

.wb-tab[aria-selected="true"] {
  border-color: var(--dn-accent);
  background: #082f49;
  color: var(--dn-bright);
}

.wb-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
  margin: 0 0 14px;
}

.wb-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px;
}

.wb-field {
  display: flex;
  flex-direction: column;
  gap: 5px;
  min-width: 0;
}

.wb-label {
  color: var(--dn-muted);
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.02em;
  text-transform: uppercase;
}

.wb-input,
.wb-select,
.wb-textarea {
  width: 100%;
  padding: 9px 11px;
  border: 1px solid var(--dn-border-strong);
  border-radius: 7px;
  background: var(--dn-panel-strong);
  color: var(--dn-bright);
  font-family: var(--dn-mono);
  font-size: 13px;
}

.wb-textarea {
  min-height: 120px;
  resize: vertical;
  line-height: 1.5;
}

.wb-input:focus,
.wb-select:focus,
.wb-textarea:focus {
  outline: 2px solid var(--dn-accent);
  outline-offset: 1px;
}

.wb-help {
  margin: 0;
  color: var(--dn-muted);
  font-size: 12px;
}

.wb-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.wb-button {
  padding: 8px 14px;
  border: 1px solid var(--dn-border-strong);
  border-radius: 7px;
  background: var(--dn-panel-strong);
  color: var(--dn-bright);
  font: inherit;
  font-size: 13px;
  font-weight: 700;
  cursor: pointer;
}

.wb-button:hover:not(:disabled) {
  border-color: var(--dn-accent);
  color: var(--dn-accent);
}

.wb-button:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.wb-button-primary {
  border-color: var(--dn-accent);
  background: var(--dn-accent);
  color: var(--dn-accent-ink);
}

.wb-button-primary:hover:not(:disabled) {
  background: #7dd3fc;
  color: var(--dn-accent-ink);
}

.wb-button-small {
  padding: 4px 9px;
  font-size: 11px;
}

.wb-result {
  margin: 16px 0 0;
  padding-top: 14px;
  border-top: 1px solid var(--dn-border);
}

.wb-result:empty {
  display: none;
}

.wb-muted {
  color: var(--dn-muted);
  font-size: 13px;
}

.wb-status {
  margin: 0 0 8px;
  font-weight: 700;
}

.wb-status-good {
  color: var(--dn-good);
}

.wb-status-bad {
  color: var(--dn-bad);
}

.wb-status-warn {
  color: var(--dn-warn);
}

.wb-list {
  margin: 0 0 12px;
  padding-left: 18px;
  color: var(--dn-text);
  font-size: 13px;
}

.wb-list li {
  margin: 0 0 4px;
}

.wb-error {
  color: var(--dn-bad);
}

.wb-pre {
  margin: 8px 0 14px;
  padding: 10px 12px;
  max-height: 420px;
  overflow: auto;
  border: 1px solid var(--dn-border);
  border-radius: 6px;
  background: #080e1a;
  color: #e2e8f0;
  font-family: var(--dn-mono);
  font-size: 12px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
}

.wb-code-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin: 14px 0 0;
}

.wb-code-head h3 {
  margin: 0;
  font-size: 14px;
}

.wb-checks {
  margin: 0 0 14px;
  padding: 0;
  list-style: none;
}

.wb-check {
  display: flex;
  gap: 8px;
  padding: 6px 0;
  border-bottom: 1px solid var(--dn-border);
  font-size: 13px;
}

.wb-check:last-child {
  border-bottom: 0;
}

.wb-check-mark {
  flex: 0 0 auto;
  font-family: var(--dn-mono);
  font-weight: 700;
}

.wb-check-ok .wb-check-mark {
  color: var(--dn-good);
}

.wb-check-bad .wb-check-mark {
  color: var(--dn-bad);
}

.wb-check-id {
  color: var(--dn-muted);
  font-family: var(--dn-mono);
  font-size: 11px;
}

.wb-subpanel {
  margin: 16px 0 0;
  padding: 14px 16px;
  border: 1px solid var(--dn-border);
  border-radius: 8px;
  background: var(--dn-panel-strong);
}

.wb-subpanel h3 {
  margin: 0 0 8px;
}

.wb-kv {
  display: grid;
  grid-template-columns: minmax(130px, max-content) 1fr;
  gap: 4px 14px;
  margin: 0 0 12px;
  font-size: 13px;
}

.wb-kv dt {
  color: var(--dn-muted);
}

.wb-kv dd {
  margin: 0;
  overflow-wrap: anywhere;
}

.wb-inbox-link {
  display: inline-block;
  margin: 8px 0 0;
  font-weight: 700;
}

@media (max-width: 640px) {
  .wb-kv {
    grid-template-columns: 1fr;
    gap: 2px;
  }
  .wb-kv dd {
    margin: 0 0 8px;
  }
}
`;

const VECTOR_LABELS: Record<WorkbenchVector, string> = {
  signup: "signup — valid first-time signup",
  login: "login — valid Day-2 login",
  expired: "expired — exp in the past",
  wrong_aud: "wrong_aud — aud is not this provider",
  untrusted_issuer_beta: "untrusted_issuer_beta — Beta-signed, Alpha-only provider",
  wrong_tos_hash: "wrong_tos_hash — accepted terms hash is wrong",
  stale_tos_version: "stale_tos_version — stale version (URL/hash still current)",
  wrong_purpose: "wrong_purpose — login assertion sent to signup",
  replay_jti: "replay_jti — same login JWT used twice",
};

/** Renders the indexed Provider Integration Workbench. */
export function renderWorkbenchPage(config: HubConfig): string {
  return (
    <DemoLayout
      indexable={true}
      active="hub"
      title="Provider Workbench"
      description="Validate Agent Identity Protocol v2.3.0 discovery and terms, mint genuine positive and negative Contract A assertions, run an SSRF-safe live probe, and try 24-hour ephemeral provider onboarding and sandbox MCP."
      network={config.network}
    >
      <style dangerouslySetInnerHTML={{ __html: WORKBENCH_STYLES }} />

      <div class="stack">
        <h1>Provider Integration Workbench</h1>
        <p class="wb-intro">
          Validate your <code>/.well-known/agent-signup.json</code> and terms,
          mint real Ed25519-signed Contract A assertions through Sandbox Broker
          Alpha or Beta, and probe your own signup and login endpoints. Nothing
          here uses production Agent Registrar data, real email, or a real
          account.
        </p>

        <noscript>
          <div class="wb-callout">
            <h2>JavaScript is disabled</h2>
            <p>
              The interactive panels need JavaScript. The same routes are
              available as JSON APIs: <code>POST /api/workbench/validate-discovery</code>,{" "}
              <code>POST /api/workbench/mint-vector</code>, the{" "}
              <code>/api/workbench/ephemeral/*</code> proxy routes, and{" "}
              <code>POST /api/workbench/mcp-token</code>. All{" "}
              <code>/api/workbench/*</code> responses are marked{" "}
              <code>noindex, follow</code>.
            </p>
          </div>
        </noscript>

        <section id="panel-validate" class="wb-panel">
          <Card
            title="1. Validate discovery & terms"
            subtitle="Strict Contract D.1 validation. The URL mode also fetches and hashes your terms document and decodes any Contract G attestation source without claiming a signature check."
          >
            <div class="wb-tabs" role="tablist" aria-label="Discovery input mode">
              <button
                type="button"
                class="wb-tab"
                role="tab"
                aria-selected="true"
                data-wb-tab="url"
              >
                Live URL
              </button>
              <button
                type="button"
                class="wb-tab"
                role="tab"
                aria-selected="false"
                data-wb-tab="json"
              >
                Paste JSON for localhost
              </button>
            </div>

            <div id="wb-validate-url-panel">
              <form class="wb-form" data-wb-form="validate-url">
                <label class="wb-field">
                  <span class="wb-label">Provider origin or discovery URL</span>
                  <input
                    id="wb-validate-url"
                    class="wb-input"
                    type="url"
                    inputmode="url"
                    autocomplete="off"
                    spellcheck={false}
                    placeholder="https://staging.example.com"
                  />
                  <span class="wb-help">
                    The Hub fetches <code>/.well-known/agent-signup.json</code>{" "}
                    from this origin through the SSRF-safe fetcher.
                  </span>
                </label>
                <div class="wb-actions">
                  <button
                    type="button"
                    id="wb-validate-url-button"
                    class="wb-button wb-button-primary"
                  >
                    Validate live URL
                  </button>
                </div>
              </form>
            </div>

            <div id="wb-validate-json-panel">
              <form class="wb-form" data-wb-form="validate-json">
                <label class="wb-field">
                  <span class="wb-label">Paste the discovery JSON</span>
                  <textarea
                    id="wb-validate-json"
                    class="wb-textarea"
                    spellcheck={false}
                    placeholder={'{\n  "protocol": "agent-identity-protocol",\n  "protocol_version": "2.0",\n  ...\n}'}
                  ></textarea>
                  <span class="wb-help">
                    Use this mode while developing on localhost. No network
                    request is made for the pasted document.
                  </span>
                </label>
                <div class="wb-actions">
                  <button
                    type="button"
                    id="wb-validate-json-button"
                    class="wb-button wb-button-primary"
                  >
                    Validate pasted JSON
                  </button>
                </div>
              </form>
            </div>

            <div
              id="wb-validate-result"
              class="wb-result"
              aria-live="polite"
            >
              <p class="wb-muted">No validation yet.</p>
            </div>
          </Card>
        </section>

        <section id="panel-vectors" class="wb-panel">
          <Card
            title="2. Test signup, login & negative vectors"
            subtitle="Each mint creates a fresh disposable sandbox session, signs a real Contract A JWT, and returns a copyable curl command. The live probe adds a structured conformance checklist."
          >
            <form class="wb-form" data-wb-form="mint">
              <div class="wb-row">
                <label class="wb-field">
                  <span class="wb-label">Vector</span>
                  <select id="wb-mint-vector" class="wb-select">
                    {WORKBENCH_VECTORS.map((vector) => (
                      <option value={vector} key={vector}>
                        {VECTOR_LABELS[vector]}
                      </option>
                    ))}
                  </select>
                </label>
                <label class="wb-field">
                  <span class="wb-label">Provider audience</span>
                  <input
                    id="wb-mint-audience"
                    class="wb-input"
                    type="text"
                    autocomplete="off"
                    spellcheck={false}
                    value="demo-reference"
                  />
                  <span class="wb-help">
                    Written to <code>aud</code> (the reference demo audience is
                    <code> demo-reference</code>).
                  </span>
                </label>
              </div>

              <label class="wb-field">
                <span class="wb-label">Target URL (optional)</span>
                <input
                  id="wb-mint-target-url"
                  class="wb-input"
                  type="url"
                  inputmode="url"
                  autocomplete="off"
                  spellcheck={false}
                  placeholder="http://localhost:3000/api/signup/agent"
                />
                <span class="wb-help">
                  Used for discovery lookup and the live probe. Leave blank to
                  mint against the Reference Provider and print a localhost
                  curl placeholder.
                </span>
              </label>

              <details class="wb-subpanel">
                <summary class="wb-label">Terms overrides (optional)</summary>
                <div class="wb-row">
                  <label class="wb-field">
                    <span class="wb-label">Terms URL</span>
                    <input
                      id="wb-mint-terms-url"
                      class="wb-input"
                      type="url"
                      inputmode="url"
                      autocomplete="off"
                      spellcheck={false}
                      placeholder="https://staging.example.com/terms"
                    />
                  </label>
                  <label class="wb-field">
                    <span class="wb-label">Terms SHA-256</span>
                    <input
                      id="wb-mint-terms-hash"
                      class="wb-input"
                      type="text"
                      autocomplete="off"
                      spellcheck={false}
                      placeholder="sha256:…"
                    />
                  </label>
                  <label class="wb-field">
                    <span class="wb-label">Terms version (informational)</span>
                    <input
                      id="wb-mint-terms-version"
                      class="wb-input"
                      type="text"
                      autocomplete="off"
                      spellcheck={false}
                      placeholder="2026-11-24"
                    />
                  </label>
                </div>
              </details>

              <div class="wb-actions">
                <button
                  type="button"
                  id="wb-mint-button"
                  class="wb-button wb-button-primary"
                >
                  Mint assertion
                </button>
                <button
                  type="button"
                  id="wb-mint-live-button"
                  class="wb-button"
                >
                  Mint &amp; run live probe
                </button>
              </div>
            </form>

            <div id="wb-mint-result" class="wb-result" aria-live="polite">
              <p class="wb-muted">No assertion minted yet.</p>
            </div>
          </Card>
        </section>

        <section id="panel-ephemeral" class="wb-panel">
          <Card
            title="3. 24-hour ephemeral provider sandbox"
            subtitle="Register a staging origin with Sandbox Broker Alpha, host its challenge file, verify the origin, bind an Ed25519 public key with a local proof-of-possession JWT, then inspect the attestation and incoming receipts."
          >
            <form class="wb-form" data-wb-form="ephemeral-create">
              <div class="wb-row">
                <label class="wb-field">
                  <span class="wb-label">Provider name</span>
                  <input
                    id="wb-ephemeral-name"
                    class="wb-input"
                    type="text"
                    autocomplete="off"
                    placeholder="Staging Provider"
                  />
                </label>
                <label class="wb-field">
                  <span class="wb-label">Provider origin</span>
                  <input
                    id="wb-ephemeral-origin"
                    class="wb-input"
                    type="url"
                    inputmode="url"
                    autocomplete="off"
                    spellcheck={false}
                    placeholder="https://staging.example.com"
                  />
                </label>
                <label class="wb-field">
                  <span class="wb-label">Audience</span>
                  <input
                    id="wb-ephemeral-audience"
                    class="wb-input"
                    type="text"
                    autocomplete="off"
                    spellcheck={false}
                    placeholder="staging-provider"
                  />
                </label>
                <label class="wb-field">
                  <span class="wb-label">Attestation mode</span>
                  <select id="wb-ephemeral-mode" class="wb-select">
                    <option value="broker">broker — Alpha serves the source</option>
                    <option value="provider">provider — you host the source</option>
                  </select>
                </label>
              </div>
              <div class="wb-actions">
                <button
                  type="button"
                  id="wb-ephemeral-create-button"
                  class="wb-button wb-button-primary"
                >
                  Register 24h provider
                </button>
              </div>
            </form>

            <div
              id="wb-ephemeral-state"
              class="wb-result"
              aria-live="polite"
            >
              <p class="wb-muted">
                Register a provider to reveal its challenge instructions.
              </p>
            </div>

            <div class="wb-subpanel">
              <h3>Origin verification</h3>
              <p class="wb-help">
                Host the exact challenge token at
                <code> /.well-known/agent-signup-verify.txt</code> on your
                origin, then ask Alpha to verify it.
              </p>
              <div class="wb-actions">
                <button
                  type="button"
                  id="wb-ephemeral-verify-button"
                  class="wb-button"
                  disabled
                >
                  Verify origin
                </button>
              </div>
            </div>

            <div class="wb-subpanel">
              <h3>Bind an Ed25519 key</h3>
              <p class="wb-help">
                Generate the key and PoP JWT locally. Only{" "}
                <code>kid</code>, <code>public_key_x</code>, and{" "}
                <code>pop_jwt</code> are sent to the broker; a private key is
                never accepted or transmitted.
              </p>
              <div class="wb-actions">
                <button
                  type="button"
                  id="wb-ephemeral-keygen-button"
                  class="wb-button"
                  disabled
                >
                  Generate local PoP snippet
                </button>
              </div>
              <div
                id="wb-ephemeral-key-snippet"
                class="wb-result"
                aria-live="polite"
              ></div>

              <form class="wb-form" data-wb-form="ephemeral-key">
                <div class="wb-row">
                  <label class="wb-field">
                    <span class="wb-label">Key ID</span>
                    <input
                      id="wb-ephemeral-kid"
                      class="wb-input"
                      type="text"
                      autocomplete="off"
                      spellcheck={false}
                      value="provider-key-1"
                    />
                  </label>
                  <label class="wb-field">
                    <span class="wb-label">Public key x</span>
                    <input
                      id="wb-ephemeral-public-key"
                      class="wb-input"
                      type="text"
                      autocomplete="off"
                      spellcheck={false}
                      placeholder="base64url Ed25519 public key"
                    />
                  </label>
                </div>
                <label class="wb-field">
                  <span class="wb-label">PoP JWT</span>
                  <textarea
                    id="wb-ephemeral-pop-jwt"
                    class="wb-textarea"
                    spellcheck={false}
                    placeholder="eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXJwLWtleS1wb3AranZ0In0…"
                  ></textarea>
                </label>
                <div class="wb-actions">
                  <button
                    type="button"
                    id="wb-ephemeral-bind-button"
                    class="wb-button"
                    disabled
                  >
                    Bind public key
                  </button>
                </div>
              </form>
            </div>

            <div class="wb-subpanel">
              <h3>Attestation and receipts</h3>
              <p class="wb-help">
                Attestation issuance requires a verified origin and at least
                one bound key. Receipts are Contract F signup receipts Alpha has
                received for this provider origin.
              </p>
              <div class="wb-actions">
                <button
                  type="button"
                  id="wb-ephemeral-attestation-button"
                  class="wb-button"
                  disabled
                >
                  Issue / show attestation
                </button>
                <button
                  type="button"
                  id="wb-ephemeral-receipts-button"
                  class="wb-button"
                  disabled
                >
                  Inspect receipts
                </button>
              </div>
            </div>

            <div
              id="wb-ephemeral-result"
              class="wb-result"
              aria-live="polite"
            ></div>
          </Card>
        </section>

        <section id="panel-mcp" class="wb-panel">
          <Card
            title="4. 1-click sandbox MCP"
            subtitle="Mint a disposable two-hour bearer token bound to a fresh sandbox session and copy a ready-to-use Streamable HTTP MCP configuration for Claude Code, Cursor, or a generic client."
          >
            <div class="wb-actions">
              <button
                type="button"
                id="wb-mcp-button"
                class="wb-button wb-button-primary"
              >
                Mint sandbox MCP token
              </button>
            </div>
            <div id="wb-mcp-result" class="wb-result" aria-live="polite">
              <p class="wb-muted">
                Each click creates a fresh disposable session and agent.
              </p>
            </div>
          </Card>
        </section>

        <div class="wb-callout wb-callout-accent">
          <h2>Everything passing?</h2>
          <p>
            Add <code>https://agentregistrar.dev</code> to your{" "}
            <code>issuer_allowlist</code> and register in the real Provider
            Portal →{" "}
            <a href={PRODUCTION_BROKER_URL}>agentregistrar.dev</a>.
          </p>
        </div>

        <Card title="Workbench API surface">
          <EndpointList
            endpoints={[
              {
                method: "POST",
                path: "/api/workbench/validate-discovery",
                description: "Validate a live URL or pasted Contract D.1 JSON",
              },
              {
                method: "POST",
                path: "/api/workbench/mint-vector",
                description: "Mint one of nine real signed assertion vectors",
              },
              {
                method: "POST",
                path: "/api/workbench/ephemeral/providers",
                description: "Register a 24-hour staging provider with Alpha",
              },
              {
                method: "POST",
                path: "/api/workbench/ephemeral/generate-test-key",
                description: "Copy a local Ed25519 + PoP JWT snippet",
              },
              {
                method: "POST",
                path: "/api/workbench/mcp-token",
                description: "Mint a disposable sandbox MCP bearer token",
              },
            ]}
          />
          <p class="wb-help">
            Sandbox Broker Alpha: <code>{config.alpha}</code>. Sandbox Broker
            Beta: <code>{config.beta}</code>.
          </p>
        </Card>
      </div>

      <script dangerouslySetInnerHTML={{ __html: WORKBENCH_SCRIPT }} />
    </DemoLayout>
  ).toString();
}
