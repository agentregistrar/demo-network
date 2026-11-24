/**
 * Indexed Hub landing page and Workbench placeholder.
 *
 * The Hub is the only indexed host in the demo network. Its landing page
 * explains the isolated environment, renders the live seven-host status strip,
 * exposes one button per real-HTTP scenario, and provides the Wire Inspector
 * and Virtual Human Inbox panels driven by the inline client script.
 */
import {
  Card,
  DemoLayout,
  EndpointList,
  PRODUCTION_BROKER_URL,
} from "@demo-network/demo-ui";

import type { HubConfig } from "../config.ts";
import {
  SCENARIO_CATALOG,
  type ScenarioDefinition,
} from "../scenarios.ts";
import { HUB_CLIENT_SCRIPT } from "./client-script.ts";

const HUB_STYLES = String.raw`
.hub-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  margin: 0 0 22px;
}

.hub-action {
  display: inline-block;
  padding: 10px 16px;
  border: 1px solid var(--dn-border-strong);
  border-radius: 8px;
  background: var(--dn-panel);
  color: var(--dn-bright);
  font-weight: 700;
}

.hub-action:hover {
  border-color: var(--dn-accent);
  color: var(--dn-bright);
  text-decoration: none;
}

.hub-action-primary {
  border-color: var(--dn-accent);
  background: var(--dn-accent);
  color: var(--dn-accent-ink);
}

.hub-action-primary:hover {
  background: #7dd3fc;
  color: var(--dn-accent-ink);
}

.status-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(148px, 1fr));
  gap: 8px;
}

.status-chip {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 9px 11px;
  border: 1px solid var(--dn-border);
  border-radius: 8px;
  background: var(--dn-panel-strong);
  color: var(--dn-text);
  font-size: 13px;
}

.status-chip:hover { text-decoration: none; border-color: var(--dn-border-strong); }
.status-name { font-weight: 700; color: var(--dn-bright); }
.status-state { font-family: var(--dn-mono); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
.status-mode { color: var(--dn-muted); font-size: 11px; }
.status-up { border-left: 3px solid var(--dn-good); }
.status-up .status-state { color: var(--dn-good); }
.status-degraded { border-left: 3px solid var(--dn-warn); }
.status-degraded .status-state { color: var(--dn-warn); }
.status-unreachable { border-left: 3px solid var(--dn-bad); }
.status-unreachable .status-state { color: var(--dn-bad); }
.status-meta { margin: 12px 0 0; color: var(--dn-muted); font-size: 12px; }
.status-error { margin: 0; color: var(--dn-bad); font-size: 13px; }

.scenario-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
  gap: 14px;
}

.scenario-card {
  display: flex;
  flex-direction: column;
  padding: 16px 18px;
  border: 1px solid var(--dn-border);
  border-radius: 10px;
  background: var(--dn-panel);
}

.scenario-card h3 { margin: 0 0 8px; }

.scenario-card p {
  flex: 1 1 auto;
  margin: 0 0 12px;
  color: var(--dn-text);
  font-size: 14px;
}

.scenario-proves {
  margin: 0 0 14px;
  padding-left: 18px;
  color: var(--dn-muted);
  font-size: 13px;
}

.scenario-proves li { margin: 0 0 3px; }

.scenario-run {
  align-self: flex-start;
  padding: 8px 14px;
  border: 1px solid var(--dn-accent);
  border-radius: 7px;
  background: transparent;
  color: var(--dn-accent);
  font: inherit;
  font-weight: 700;
  cursor: pointer;
}

.scenario-run:hover { background: #082f49; }
.scenario-run:disabled { opacity: 0.55; cursor: progress; }

.run-result { margin: 18px 0 8px; }
.run-summary { margin: 0 0 8px; font-weight: 700; }
.run-pass { color: var(--dn-good); }
.run-fail { color: var(--dn-bad); }

.wire-step {
  margin: 0 0 10px;
  border: 1px solid var(--dn-border);
  border-radius: 8px;
  background: var(--dn-panel-strong);
  overflow: hidden;
}

.wire-step-failed { border-color: #991b1b; }

.wire-step summary {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 12px;
  padding: 10px 12px;
  cursor: pointer;
  list-style: none;
}

.wire-step summary::-webkit-details-marker { display: none; }
.wire-step[open] summary { border-bottom: 1px solid var(--dn-border); }
.wire-index { min-width: 20px; color: var(--dn-muted); font-family: var(--dn-mono); font-size: 12px; }
.wire-actor { color: var(--dn-bright); font-weight: 700; font-size: 13px; }
.wire-title { color: var(--dn-text); font-size: 13px; }
.wire-method { color: var(--dn-accent); font-family: var(--dn-mono); font-size: 12px; font-weight: 700; }
.wire-url { color: var(--dn-muted); font-family: var(--dn-mono); font-size: 11px; word-break: break-all; }
.wire-status { padding: 1px 7px; border-radius: 999px; font-family: var(--dn-mono); font-size: 11px; font-weight: 700; }
.wire-ok { background: #052e24; color: var(--dn-good); }
.wire-bad { background: #2c0b0b; color: var(--dn-bad); }
.wire-expect { color: var(--dn-muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }

.wire-explanation { margin: 0; padding: 12px 14px 0; color: var(--dn-text); font-size: 13px; }
.wire-section-title { margin: 14px 14px 0; color: var(--dn-muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }

.wire-json {
  margin: 6px 14px 14px;
  padding: 10px 12px;
  max-height: 360px;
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

.inbox-email {
  margin: 0 0 12px;
  padding: 14px 16px;
  border: 1px solid var(--dn-border);
  border-radius: 8px;
  background: var(--dn-panel-strong);
}

.inbox-email h3 { margin: 0 0 4px; }
.inbox-meta { margin: 0 0 8px; color: var(--dn-muted); font-family: var(--dn-mono); font-size: 11px; }
.inbox-body { margin: 0; color: var(--dn-text); font-family: var(--dn-mono); font-size: 12px; line-height: 1.55; white-space: pre-wrap; }
.inbox-empty { margin: 0; color: var(--dn-muted); font-size: 14px; }

@media (max-width: 640px) {
  .wire-url { width: 100%; }
}
`;

function scenarioCard(scenario: ScenarioDefinition) {
  return (
    <article class="scenario-card">
      <h3>{scenario.title}</h3>
      <p>{scenario.summary}</p>
      <ul class="scenario-proves">
        {scenario.proves.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
      <button
        type="button"
        class="scenario-run"
        data-scenario={scenario.id}
      >
        Run scenario
      </button>
    </article>
  );
}

/** Renders the indexed Hub landing page markup. */
export function renderHomePage(config: HubConfig): string {
  return (
    <DemoLayout
      indexable={true}
      active="hub"
      title="Interactive Demo Hub"
      description="Run real Agent Identity Protocol v2.3.0 signup, federation, policy, Day-2, and abuse scenarios across the seven-host Agent Registrar demo network."
      network={config.network}
    >
      <style dangerouslySetInnerHTML={{ __html: HUB_STYLES }} />

      <div class="stack">
        <h1>Agent Registrar Demo Network</h1>
        <p>
          An isolated, Apache-2.0 demonstration of the Agent Identity Protocol
          v2.3.0 across two sandbox brokers, a directory, and three simulated
          relying parties. Every run executes real HTTP between the live hosts
          in this network. No real account, payment, production Agent Registrar
          data, or email is involved.
        </p>
        <p>
          Start with a guided wire-level scenario below, or open the Provider
          Integration Workbench to validate discovery and generate example
          assertions. Disposable sandbox data expires within 24 hours and may be
          deleted at any time.
        </p>

        <div class="hub-actions">
          <a class="hub-action hub-action-primary" href="#scenarios">
            Explore live scenarios
          </a>
          <a class="hub-action" href="/workbench">
            Provider Integration Workbench
          </a>
        </div>

        <Card
          title="Live network status"
          subtitle="Bounded five-second probes of all seven hosts, cached for ten seconds per isolate. Discovery reachability only; signatures are not verified here."
        >
          <div
            id="status-strip"
            class="status-strip"
            data-status-url="/api/status"
            aria-live="polite"
          >
            <span class="status-mode">Loading live status...</span>
          </div>
          <p id="status-meta" class="status-meta">
            Fetching /api/status.
          </p>
          <noscript>
            <p class="status-mode">
              Live status needs JavaScript. The JSON report is available at
              <a href="/api/status">/api/status</a>.
            </p>
          </noscript>
        </Card>

        <section id="scenarios">
          <h2>Run a live protocol scenario</h2>
          <p>
            Each button creates a fresh disposable sandbox session on Broker
            Alpha and then drives the other hosts with real requests. The Wire
            Inspector below shows every method, URL, status, pretty-printed
            JSON body, and decoded JWT. The Virtual Human Inbox shows the
            disposable terms copies and security notices produced by the run.
          </p>
          <div class="scenario-grid">
            {SCENARIO_CATALOG.map((scenario) => scenarioCard(scenario))}
          </div>
        </section>

        <section id="run-result" class="run-result" hidden aria-live="polite">
          <h2>Run result</h2>
          <p id="run-summary" class="run-summary"></p>
          <p class="card-subtitle">
            Sandbox session: <code id="run-session"></code>
          </p>
        </section>

        <section id="wire-inspector">
          <h2>Wire Inspector</h2>
          <p class="card-subtitle">
            Expand any step to inspect the exact request and response. Bearer
            tokens and raw assertions are redacted in previews; decoded JWT
            headers and claims are shown separately.
          </p>
          <div id="wire-steps" class="wire-steps">
            <p class="inbox-empty">Run a scenario to inspect its requests.</p>
          </div>
        </section>

        <section id="inbox-panel">
          <h2>Virtual Human Inbox</h2>
          <p class="card-subtitle">
            Broker Alpha stores a disposable copy of each accepted Terms of
            Service and each security notice for the simulated human. Nothing
            here sends real email.
          </p>
          <div id="inbox-emails">
            <p class="inbox-empty">No run yet.</p>
          </div>
        </section>

        <Card title="What the demo hosts expose">
          <EndpointList
            endpoints={[
              {
                method: "GET",
                path: `${config.alpha}/.well-known/agent-broker.json`,
                description: "Broker Alpha Contract I metadata",
              },
              {
                method: "GET",
                path: `${config.beta}/.well-known/agent-broker.json`,
                description: "Broker Beta Contract I metadata",
              },
              {
                method: "GET",
                path: `${config.reference}/.well-known/agent-signup.json`,
                description: "Reference Provider Contract D.1 discovery",
              },
              {
                method: "GET",
                path: `${config.federated}/.well-known/agent-signup.json`,
                description: "Federated Provider discovery (provider-mode attestation)",
              },
              {
                method: "GET",
                path: `${config.unverified}/.well-known/agent-signup.json`,
                description: "Unverified Provider discovery (no attestation)",
              },
              {
                method: "GET",
                path: `${config.rpDirectory}/`,
                description: "Demo RP Directory",
              },
            ]}
          />
        </Card>

        <Card title="Production">
          <p>
            This network is a simulation. For the real broker, agent signup, and
            provider onboarding, use{" "}
            <a href={PRODUCTION_BROKER_URL}>agentregistrar.dev</a>. The demo is
            not connected to production and never verifies production
            credentials.
          </p>
        </Card>
      </div>

      <script
        dangerouslySetInnerHTML={{ __html: HUB_CLIENT_SCRIPT }}
      />
    </DemoLayout>
  ).toString();
}

/** Renders the placeholder page that Task 08 will replace with the Workbench. */
export function renderWorkbenchPage(config: HubConfig): string {
  return (
    <DemoLayout
      indexable={true}
      active="hub"
      title="Provider Integration Workbench"
      description="The Provider Integration Workbench for the Agent Registrar Demo Network."
      network={config.network}
    >
      <div class="stack">
        <h1>Provider Integration Workbench</h1>
        <p>
          The workbench will provide a discovery and terms validator, positive
          and negative assertion generation with copyable curl commands, an
          ephemeral provider onboarding flow, and a one-click sandbox MCP
          panel. It is built in the next step of this demo network.
        </p>
        <p>
          Until then, the landing page already runs the full five-scenario live
          protocol runner with a Wire Inspector and Virtual Human Inbox.
        </p>
        <p>
          <a href="/">Back to the Interactive Demo Hub</a>
        </p>
        <Card title="Available now">
          <EndpointList
            endpoints={[
              {
                method: "GET",
                path: "/api/status",
                description: "Bounded live status for all seven demo hosts",
              },
              {
                method: "POST",
                path: "/api/scenarios/run",
                description: "Run a real-HTTP protocol scenario",
              },
              {
                method: "GET",
                path: "/health",
                description: "Hub readiness probe",
              },
            ]}
          />
        </Card>
      </div>
    </DemoLayout>
  ).toString();
}
