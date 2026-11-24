/**
 * Virtual inbox: a JSON API for the sandbox session and a clean HTML page for
 * a human who wants to watch disposable email arrive.
 *
 * Nothing here sends real email. Messages come from ToS acceptances, abuse
 * suspension alerts, and other sandbox events.
 */
import { Hono } from "hono";
import { jsx } from "hono/jsx";

import {
  Card,
  DemoLayout,
  htmlPage,
  jsonNoStore,
  resolveNetworkLinks,
} from "@demo-network/demo-ui";
import type { SqliteDb } from "@demo-network/sqlite";

import type { BrokerConfig } from "./config.ts";
import {
  enforceSandboxRateLimit,
  loadLiveSandboxSession,
} from "./sandbox.ts";
import {
  virtualInboxBySession,
  type VirtualInboxRow,
} from "./store.ts";

const INBOX_PAGE_LIMIT = 100;

function formatTimestamp(epochSeconds: number): string {
  return new Date(epochSeconds * 1_000).toISOString();
}

function emailCard(email: VirtualInboxRow): ReturnType<typeof jsx> {
  return jsx(
    "article",
    { class: "card" },
    jsx("h3", null, email.subject),
    jsx(
      "p",
      { class: "card-subtitle" },
      `To ${email.recipient} · ${formatTimestamp(email.created_at)} · ${email.kind}`,
    ),
    jsx("pre", { style: "white-space: pre-wrap; margin: 0;" }, email.body),
  );
}

function inboxPage(
  config: BrokerConfig,
  sessionId: string | null,
  emails: VirtualInboxRow[],
  notice: string | null,
): ReturnType<typeof jsx> {
  const children = jsx(
    "div",
    null,
    jsx("h1", null, "Sandbox Virtual Inbox"),
    jsx(
      "p",
      null,
      "Every message here is simulated. Sandbox sessions and their mail expire within 24 hours; no real email address is ever contacted.",
    ),
    notice === null ? null : jsx("p", { class: "card-subtitle" }, notice),
    sessionId === null
      ? null
      : jsx(
          "p",
          { class: "card-subtitle" },
          "Session: ",
          jsx("code", null, sessionId),
        ),
    emails.length === 0
      ? jsx(
          Card,
          { title: "No emails yet" },
          jsx(
            "p",
            null,
            sessionId === null
              ? "Add `?session_id=ses_...` to this URL after creating a sandbox session with `POST /api/sandbox/sessions`."
              : "This session has no virtual email yet. Mint an assertion against a provider to receive a copy of the accepted terms.",
          ),
        )
      : jsx(
          "div",
          null,
          emails.map((email) => emailCard(email)),
        ),
  );

  return jsx(
    DemoLayout,
    {
      indexable: false,
      title: "Virtual Inbox",
      description:
        "Disposable sandbox inbox for the Agent Registrar demo network. No real email.",
      network: resolveNetworkLinks(config.env),
    },
    children,
  );
}

export function registerInboxRoutes(
  app: Hono,
  db: SqliteDb,
  config: BrokerConfig,
): void {
  app.get("/api/sandbox/sessions/:id/inbox", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    const session = await loadLiveSandboxSession(db, c.req.param("id"));
    const emails = await virtualInboxBySession(db, session.id, INBOX_PAGE_LIMIT);
    return jsonNoStore(c, {
      session_id: session.id,
      count: emails.length,
      emails,
    });
  });

  app.get("/inbox", async (c) => {
    const rawSessionId = c.req.query("session_id")?.trim() ?? "";
    const sessionId = rawSessionId === "" ? null : rawSessionId;

    let emails: VirtualInboxRow[] = [];
    let notice: string | null = null;
    if (sessionId !== null) {
      try {
        const session = await loadLiveSandboxSession(db, sessionId);
        emails = await virtualInboxBySession(db, session.id, INBOX_PAGE_LIMIT);
      } catch {
        notice =
          "No active sandbox session matches that id. It may have expired; create a new session to continue.";
      }
    } else {
      notice = "Pass a sandbox `session_id` in the URL to read its disposable email.";
    }

    const page = inboxPage(config, sessionId, emails, notice);
    return htmlPage(c, page.toString(), { indexable: false });
  });
}
