/**
 * Inline stylesheet for every demo host.
 *
 * Kept as a single string so pages can embed it in a `<style>` element under a
 * strict CSP. No external fonts, scripts, or stylesheets are referenced.
 */
export const DEMO_STYLES = `
:root {
  color-scheme: dark;
  --dn-bg: #0b1120;
  --dn-panel: #111827;
  --dn-panel-strong: #0f172a;
  --dn-border: #24324d;
  --dn-border-strong: #334155;
  --dn-text: #dbe4f0;
  --dn-muted: #94a3b8;
  --dn-bright: #f8fafc;
  --dn-accent: #38bdf8;
  --dn-accent-strong: #0ea5e9;
  --dn-accent-ink: #04121f;
  --dn-good: #34d399;
  --dn-warn: #fbbf24;
  --dn-bad: #f87171;
  --dn-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
  --dn-sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
}

*, *::before, *::after { box-sizing: border-box; }

html { background: var(--dn-bg); }

body {
  margin: 0;
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  background: var(--dn-bg);
  color: var(--dn-text);
  font-family: var(--dn-sans);
  font-size: 15px;
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
}

a { color: var(--dn-accent); text-decoration: none; }
a:hover { color: #7dd3fc; text-decoration: underline; }

code, pre, kbd { font-family: var(--dn-mono); }

h1, h2, h3 { color: var(--dn-bright); line-height: 1.25; }
h1 { margin: 0 0 12px; font-size: 28px; letter-spacing: -0.015em; }
h2 { margin: 0 0 10px; font-size: 19px; }
h3 { margin: 0 0 8px; font-size: 16px; }
p { margin: 0 0 14px; }

.demo-banner {
  position: sticky;
  top: 0;
  z-index: 10;
  padding: 10px 20px;
  background: #2b1a05;
  border-bottom: 1px solid #92400e;
  color: #fcd34d;
  font-family: var(--dn-mono);
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.02em;
  text-align: center;
}

.demo-banner-playground {
  background: #052e2b;
  border-bottom-color: #0f766e;
  color: #5eead4;
}

.demo-nav {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 22px;
  padding: 12px 20px;
  background: var(--dn-panel);
  border-bottom: 1px solid var(--dn-border);
}

.demo-nav a {
  color: var(--dn-muted);
  font-size: 14px;
  font-weight: 600;
}

.demo-nav a:hover { color: var(--dn-bright); text-decoration: none; }
.demo-nav a[aria-current="page"] { color: var(--dn-bright); }
.demo-nav-spacer { flex: 1 1 auto; }

.demo-nav a.demo-cta {
  padding: 8px 15px;
  border-radius: 999px;
  background: var(--dn-accent);
  color: var(--dn-accent-ink);
  font-weight: 700;
  white-space: nowrap;
}

.demo-nav a.demo-cta:hover {
  background: #7dd3fc;
  color: var(--dn-accent-ink);
  text-decoration: none;
}

.demo-main {
  flex: 1 1 auto;
  width: 100%;
  max-width: 1040px;
  margin: 0 auto;
  padding: 34px 20px 52px;
}

.demo-main > :first-child { margin-top: 0; }

.card {
  margin: 0 0 16px;
  padding: 18px 20px;
  background: var(--dn-panel);
  border: 1px solid var(--dn-border);
  border-radius: 10px;
}

.card > :last-child { margin-bottom: 0; }
.card-subtitle { margin: -4px 0 14px; color: var(--dn-muted); font-size: 14px; }

.badge {
  display: inline-block;
  padding: 2px 9px;
  border: 1px solid var(--dn-border-strong);
  border-radius: 999px;
  background: var(--dn-panel-strong);
  color: var(--dn-muted);
  font-family: var(--dn-mono);
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.03em;
  vertical-align: middle;
}

.badge-good { border-color: #065f46; background: #052e24; color: var(--dn-good); }
.badge-warn { border-color: #92400e; background: #2b1a05; color: var(--dn-warn); }
.badge-bad { border-color: #991b1b; background: #2c0b0b; color: var(--dn-bad); }
.badge-info { border-color: #075985; background: #082f49; color: var(--dn-accent); }

.code-block {
  margin: 0 0 16px;
  overflow: hidden;
  border: 1px solid var(--dn-border);
  border-radius: 8px;
  background: var(--dn-panel-strong);
}

.code-block-label {
  padding: 6px 12px;
  border-bottom: 1px solid var(--dn-border);
  color: var(--dn-muted);
  font-family: var(--dn-mono);
  font-size: 11px;
  letter-spacing: 0.06em;
  text-transform: uppercase;
}

.code-block pre {
  margin: 0;
  padding: 12px 14px;
  overflow-x: auto;
  color: #e2e8f0;
  font-size: 13px;
  line-height: 1.55;
}

.endpoint-list {
  margin: 0 0 16px;
  padding: 0;
  overflow: hidden;
  list-style: none;
  border: 1px solid var(--dn-border);
  border-radius: 8px;
}

.endpoint-list li {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 2px 14px;
  padding: 9px 12px;
  background: var(--dn-panel);
  border-bottom: 1px solid var(--dn-border);
}

.endpoint-list li:last-child { border-bottom: 0; }
.endpoint-path { color: #e2e8f0; font-size: 13px; }

.endpoint-method {
  display: inline-block;
  min-width: 46px;
  margin-right: 8px;
  color: var(--dn-accent);
  font-weight: 700;
}

.endpoint-desc { color: var(--dn-muted); font-size: 13px; }

.demo-footer {
  padding: 26px 20px 34px;
  background: #080e1a;
  border-top: 1px solid var(--dn-border);
}

.demo-footer-inner { max-width: 1040px; margin: 0 auto; }

.demo-footer-note {
  max-width: 78ch;
  margin: 0;
  color: var(--dn-muted);
  font-size: 13px;
}

.demo-footer-links {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 24px;
  margin: 16px 0 0;
  padding: 0;
  list-style: none;
}

.demo-footer-links a {
  color: var(--dn-text);
  font-size: 13px;
  font-weight: 600;
  border-bottom: 1px dotted var(--dn-border-strong);
}

.demo-footer-links a:hover { color: var(--dn-bright); text-decoration: none; }

@media (max-width: 640px) {
  .demo-banner { padding: 9px 14px; font-size: 11px; text-align: left; }
  .demo-nav { padding: 10px 16px; gap: 8px 16px; }
  .demo-main { padding: 24px 16px 38px; }
  h1 { font-size: 24px; }
}
`;
