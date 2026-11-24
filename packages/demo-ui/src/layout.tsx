/**
 * Shared Hono JSX chrome for every host in the demo network.
 *
 * The layout makes the simulated environment unmistakable, keeps a single
 * funnel back to production, and embeds all CSS inline so the strict CSP in
 * `responses.ts` works without external assets.
 */

import type { Child, FC } from "hono/jsx";
import {
  DEMO_REPO_URL,
  DISCOVERY_PACKAGE,
  DOCS_URL,
  PRODUCTION_BROKER_URL,
  SPEC_URL,
  DEFAULT_NETWORK_LINKS,
  type NetworkLinks,
} from "./links.ts";
import { DEMO_STYLES } from "./styles.ts";

/** Exact persistent banner text for demo hosts. */
export const DEMO_BANNER_TEXT =
  "DEMO / SANDBOX NETWORK — Simulated protocol environment · Disposable test data · Not connected to agentregistrar.dev";

/** Exact persistent banner text for `playground.agentregistrar.dev`. */
export const PLAYGROUND_BANNER_TEXT =
  "FIRST-SIGNUP PLAYGROUND — Official Agent Registrar test provider · Disposable test data";

export type DemoVariant = "demo" | "playground";

export interface DemoLayoutProps {
  /** The Hub is indexed; every other demo host passes `false`. */
  indexable: boolean;
  /** Switches the top banner for the production first-signup playground. */
  variant?: DemoVariant;
  /** Page title, without the shared suffix. */
  title?: string;
  /** Optional meta description. */
  description?: string;
  /** Resolved host origins; defaults to the live demo network. */
  network?: NetworkLinks;
  /** Highlights the current nav item. */
  active?: "hub" | "directory";
  children?: Child;
}

/**
 * Full page chrome: robot meta tag, persistent sandbox banner, network nav,
 * main content, and the production funnel footer.
 */
export const DemoLayout: FC<DemoLayoutProps> = ({
  indexable,
  variant = "demo",
  title,
  description,
  network = DEFAULT_NETWORK_LINKS,
  active,
  children,
}) => {
  const banner =
    variant === "playground" ? PLAYGROUND_BANNER_TEXT : DEMO_BANNER_TEXT;
  const robots = indexable ? "index, follow" : "noindex, follow";
  const pageTitle = title
    ? `${title} · Agent Registrar Demo Network`
    : "Agent Registrar Demo Network";

  return (
    <html lang="en">
      <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="robots" content={robots} />
        <title>{pageTitle}</title>
        {description ? <meta name="description" content={description} /> : null}
        <style dangerouslySetInnerHTML={{ __html: DEMO_STYLES }} />
      </head>
      <body>
        <header
          class={
            variant === "playground"
              ? "demo-banner demo-banner-playground"
              : "demo-banner"
          }
        >
          {banner}
        </header>

        <nav class="demo-nav" aria-label="Demo network">
          <a
            href={network.hub}
            aria-current={active === "hub" ? "page" : undefined}
          >
            {"Demo Hub & Workbench"}
          </a>
          <a
            href={network.rpDirectory}
            aria-current={active === "directory" ? "page" : undefined}
          >
            {"Providers Directory"}
          </a>
          <span class="demo-nav-spacer" />
          <a class="demo-cta" href={PRODUCTION_BROKER_URL}>
            {"Use real Agent Registrar →"}
          </a>
        </nav>

        <main class="demo-main">{children}</main>

        <footer class="demo-footer">
          <div class="demo-footer-inner">
            <p class="demo-footer-note">
              {
                "Simulated Agent Identity Protocol v2.3.0 environment for demonstrations. Disposable test data only; no real accounts, real email, or production Agent Registrar data are involved."
              }
            </p>
            <ul class="demo-footer-links">
              <li>
                <a href={PRODUCTION_BROKER_URL}>{"Production Broker"}</a>
              </li>
              <li>
                <a href={DOCS_URL}>{"Developer Docs"}</a>
              </li>
              <li>
                <a href={SPEC_URL}>{"Apache-2.0 Spec v2.3.0"}</a>
              </li>
              <li>
                <a href={DEMO_REPO_URL}>
                  {"Open-Source Demo Repo & Docker Setup"}
                </a>
              </li>
            </ul>
          </div>
        </footer>
      </body>
    </html>
  );
};

export type BadgeTone = "neutral" | "good" | "warn" | "bad" | "info";

export interface BadgeProps {
  tone?: BadgeTone;
  children?: Child;
}

/** Small status pill used by health strips and scenario lists. */
export const Badge: FC<BadgeProps> = ({ tone = "neutral", children }) => (
  <span class={`badge badge-${tone}`}>{children}</span>
);

export interface CardProps {
  title?: string;
  subtitle?: string;
  children?: Child;
}

/** Bordered content panel. */
export const Card: FC<CardProps> = ({ title, subtitle, children }) => (
  <section class="card">
    {title ? <h2>{title}</h2> : null}
    {subtitle ? <p class="card-subtitle">{subtitle}</p> : null}
    {children}
  </section>
);

export interface CodeBlockProps {
  /** Code to display. Takes precedence over `children`. */
  code?: string;
  /** Short label shown above the code. */
  label?: string;
  children?: Child;
}

/** Escaped, horizontally scrollable code panel. */
export const CodeBlock: FC<CodeBlockProps> = ({ code, label, children }) => (
  <div class="code-block">
    {label ? <div class="code-block-label">{label}</div> : null}
    <pre>
      <code>{code ?? children}</code>
    </pre>
  </div>
);

export interface EndpointItem {
  /** Optional HTTP method, for example `GET`. */
  method?: string;
  path: string;
  description?: string;
}

export interface EndpointListProps {
  endpoints: EndpointItem[];
}

/** Compact list of protocol or demo endpoints. */
export const EndpointList: FC<EndpointListProps> = ({ endpoints }) => (
  <ul class="endpoint-list">
    {endpoints.map((endpoint, index) => (
      <li key={`${endpoint.method ?? "GET"} ${endpoint.path} ${index}`}>
        <code class="endpoint-path">
          {endpoint.method ? (
            <span class="endpoint-method">{endpoint.method}</span>
          ) : null}
          {endpoint.path}
        </code>
        {endpoint.description ? (
          <span class="endpoint-desc">{endpoint.description}</span>
        ) : null}
      </li>
    ))}
  </ul>
);

export interface ValidatorSnippetProps {
  /** The provider origin to validate, for example `https://reference.agentregistrardemorp.com`. */
  origin: string;
  label?: string;
}

/** Copyable discovery-validator command for a provider origin. */
export const ValidatorSnippet: FC<ValidatorSnippetProps> = ({
  origin,
  label = "Validate discovery document",
}) => {
  const base = origin.trim().replace(/\/+$/, "");
  return (
    <CodeBlock
      label={label}
      code={`npx ${DISCOVERY_PACKAGE} validate ${base}`}
    />
  );
};
