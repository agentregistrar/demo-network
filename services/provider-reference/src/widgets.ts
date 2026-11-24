/**
 * Mock widget API, authenticated only by the `ref` session bearer token.
 *
 * The SHA-256 of the token is looked up in `sessions`; no broker call is made
 * on any widget request. Every query is scoped to the authenticated account.
 */
import { Hono, type Context } from "hono";
import { z } from "zod";

import { apiError, jsonNoStore } from "@demo-network/demo-ui";
import { sha256Hex } from "@demo-network/shared-protocol";
import type { SqliteDb } from "@demo-network/sqlite";

import {
  ProviderApiError,
  isRecord,
  nowEpochSeconds,
  type ProviderConfig,
} from "./config.ts";
import { SESSION_TOKEN_PREFIX } from "./signup.ts";
import {
  accountById,
  deleteWidget,
  insertWidget,
  sessionByTokenHash,
  widgetsByAccount,
  type AccountRow,
  type SessionRow,
  type WidgetRow,
} from "./store.ts";

/** Maximum JSON-encoded spec size. */
export const WIDGET_SPEC_MAX_BYTES = 16_384;

const WIDGET_ID_PATTERN = /^wdg_[A-Za-z0-9_-]{1,64}$/;
const TOKEN_HEX_PATTERN = /^[0-9a-f]{32}$/;

const CreateWidgetSchema = z
  .object({
    name: z.string().trim().min(1).max(128),
    spec: z.unknown(),
  })
  .strict();

interface WidgetAuth {
  account: AccountRow;
  session: SessionRow;
}

function readBearer(header: string | undefined): string | null {
  if (header === undefined) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  const token = match?.[1]?.trim();
  return token === undefined || token === "" ? null : token;
}

function invalidSession(c: Context): Response {
  return apiError(
    c,
    "invalid_session",
    "A valid provider session bearer token is required.",
    401,
  );
}

async function authenticate(
  c: Context,
  db: SqliteDb,
  now: number,
): Promise<WidgetAuth | Response> {
  const token = readBearer(c.req.header("authorization"));
  if (token === null) return invalidSession(c);
  if (!token.startsWith(SESSION_TOKEN_PREFIX)) return invalidSession(c);
  const suffix = token.slice(SESSION_TOKEN_PREFIX.length);
  if (!TOKEN_HEX_PATTERN.test(suffix)) return invalidSession(c);

  const session = await sessionByTokenHash(db, await sha256Hex(token));
  if (session === null) return invalidSession(c);
  if (session.revoked_at !== null || session.expires_at <= now) {
    return invalidSession(c);
  }

  const account = await accountById(db, session.account_id);
  if (account === null) return invalidSession(c);
  return { account, session };
}

function widgetJson(row: WidgetRow): Record<string, unknown> {
  let spec: unknown = null;
  try {
    spec = JSON.parse(row.spec) as unknown;
  } catch {
    spec = null;
  }
  return {
    id: row.id,
    name: row.name,
    spec,
    created_at: row.created_at,
  };
}

async function readJsonObject(c: Context): Promise<Record<string, unknown>> {
  let value: unknown;
  try {
    value = await c.req.json();
  } catch {
    throw new ProviderApiError(400, "invalid_request", "The request body must be JSON.");
  }
  if (!isRecord(value)) {
    throw new ProviderApiError(
      400,
      "invalid_request",
      "The request body must be a JSON object.",
    );
  }
  return value;
}

/** Registers `GET`, `POST`, and `DELETE /api/widgets` routes. */
export function registerWidgetRoutes(
  app: Hono,
  db: SqliteDb,
  _config: ProviderConfig,
): void {
  app.get("/api/widgets", async (c) => {
    const auth = await authenticate(c, db, nowEpochSeconds());
    if (auth instanceof Response) return auth;
    const rows = await widgetsByAccount(db, auth.account.id);
    return jsonNoStore(c, { widgets: rows.map(widgetJson) });
  });

  app.post("/api/widgets", async (c) => {
    const auth = await authenticate(c, db, nowEpochSeconds());
    if (auth instanceof Response) return auth;

    const body = await readJsonObject(c);
    const parsed = CreateWidgetSchema.safeParse(body);
    if (!parsed.success) {
      throw new ProviderApiError(
        400,
        "invalid_request",
        "`name` (1-128 characters) and `spec` are required.",
      );
    }

    let serialized: string | undefined;
    try {
      serialized = JSON.stringify(parsed.data.spec);
    } catch {
      throw new ProviderApiError(
        400,
        "invalid_request",
        "`spec` must be JSON-serializable.",
      );
    }
    if (serialized === undefined) {
      throw new ProviderApiError(400, "invalid_request", "`spec` is required.");
    }
    if (new TextEncoder().encode(serialized).byteLength > WIDGET_SPEC_MAX_BYTES) {
      throw new ProviderApiError(
        400,
        "invalid_request",
        `\`spec\` must be at most ${WIDGET_SPEC_MAX_BYTES} JSON bytes.`,
      );
    }

    const widget: WidgetRow = {
      id: `wdg_${crypto.randomUUID().replace(/-/g, "")}`,
      account_id: auth.account.id,
      name: parsed.data.name,
      spec: serialized,
      created_at: nowEpochSeconds(),
    };
    await insertWidget(db, widget);
    return jsonNoStore(c, { widget: widgetJson(widget) }, 201);
  });

  app.delete("/api/widgets/:id", async (c) => {
    const auth = await authenticate(c, db, nowEpochSeconds());
    if (auth instanceof Response) return auth;

    const id = c.req.param("id");
    if (!WIDGET_ID_PATTERN.test(id)) {
      throw new ProviderApiError(404, "widget_not_found", "Widget not found.");
    }
    const changes = await deleteWidget(db, auth.account.id, id);
    if (changes === 0) {
      throw new ProviderApiError(404, "widget_not_found", "Widget not found.");
    }
    return jsonNoStore(c, { ok: true, deleted: true });
  });
}
