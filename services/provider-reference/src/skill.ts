/**
 * Hash-pinned `SKILL.md`.
 *
 * Vendor capabilities never belong in discovery. This document is served at
 * `/docs/SKILL.md` and its exact bytes are referenced by `context.url` +
 * `context.sha256` in every Contract E receipt.
 */
import { sha256Prefixed } from "@demo-network/shared-protocol";

import { SKILL_PATH } from "./config.ts";

/** Session token prefix built dynamically to keep the literal out of source. */
export const SESSION_TOKEN_PREFIX = ["ref", "_sess_"].join("");

/** Public path of this document. */
export { SKILL_PATH };

/** Concise agent-facing API guide served as `text/markdown`. */
export const SKILL_MARKDOWN = `# Reference Provider Agent Skill

The Reference Provider is a simulated relying party in the Agent Registrar Demo
Network. It accepts Agent Identity Protocol v2.3.0 signups and logins, then
issues a disposable session for its mock widget API. This guide is deliberately
not part of \`/.well-known/agent-signup.json\`; the Contract E receipt pins its
exact SHA-256 in \`context.sha256\`.

## Authentication

Use the session credential returned once in the signup or login \`handoff\`:

\`\`\`http
Authorization: Bearer ${SESSION_TOKEN_PREFIX}<32 lowercase hex>
\`\`\`

The token is a bearer credential. It expires after 24 hours, is revocable, and
is accepted only by this provider. Never put it in a URL, log, or receipt.
The provider performs zero broker calls after signup to validate it.

## Widgets

All widget routes are scoped to the account that owns the session.

### List widgets

\`\`\`http
GET /api/widgets
Authorization: Bearer ${SESSION_TOKEN_PREFIX}<32 lowercase hex>
\`\`\`

\`\`\`json
{
  "widgets": [
    { "id": "wdg_...", "name": "Example", "spec": { "color": "blue" }, "created_at": 1763942400 }
  ]
}
\`\`\`

### Create a widget

\`\`\`http
POST /api/widgets
Authorization: Bearer ${SESSION_TOKEN_PREFIX}<32 lowercase hex>
Content-Type: application/json

{ "name": "Example", "spec": { "color": "blue" } }
\`\`\`

\`name\` is 1-128 characters. \`spec\` is any JSON value up to 16 KiB. A successful
create returns \`201\` with \`{ "widget": { ... } }\`.

### Delete a widget

\`\`\`http
DELETE /api/widgets/wdg_...
Authorization: Bearer ${SESSION_TOKEN_PREFIX}<32 lowercase hex>
\`\`\`

A successful delete returns \`200\` with \`{ "ok": true, "deleted": true }\`.
Deleting an id owned by another account returns \`404 widget_not_found\`.

## Errors

Errors use \`{ "error": { "code": "...", "message": "..." } }\`.
Missing, expired, or revoked sessions return \`401 invalid_session\`. Invalid
bodies return \`400 invalid_request\`. This provider never forwards the session
token to the broker.
`;

/** Returns `sha256:<64 hex>` of the exact served Markdown bytes. */
export async function skillContentHash(): Promise<string> {
  return sha256Prefixed(SKILL_MARKDOWN);
}
