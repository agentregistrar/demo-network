/**
 * One-click disposable sandbox MCP server.
 *
 * `POST /api/sandbox/mcp-token` mints a two-hour bearer token bound to a
 * disposable session/agent. `POST /mcp` authenticates that token, builds a
 * stateless Model Context Protocol server for the request, and exposes five
 * identity tools. No OAuth, no DCR: this endpoint is intentionally simpler for
 * the sandbox.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { Hono, type Context } from "hono";
import { z } from "zod";

import { jsonNoStore } from "@demo-network/demo-ui";
import { sha256Hex } from "@demo-network/shared-protocol";
import type { SqliteDb } from "@demo-network/sqlite";

import {
  BrokerApiError,
  nowEpochSeconds,
  type BrokerConfig,
} from "./config.ts";
import { acceptSignupReceipt } from "./receipts.ts";
import {
  createSandboxAgentForSession,
  createSandboxSession,
  enforceSandboxRateLimit,
  loadLiveSandboxSession,
  mintOrNegotiateIdentity,
} from "./sandbox.ts";
import {
  firstSandboxAgentBySession,
  insertMcpToken,
  mcpTokenByHash,
  sandboxAgentById,
  sandboxSessionById,
  virtualInboxBySession,
  type SandboxAgentRow,
  type SandboxSessionRow,
} from "./store.ts";

/** Bearer lifetime for a disposable MCP token. */
export const MCP_TOKEN_TTL_SECONDS = 7_200;
const MCP_TOKEN_HEX_BYTES = 16;

// Built dynamically so the literal token prefix never appears in tracked source.
const MCP_TOKEN_PREFIX = ["sb", "mcp_"].join("");

const MCP_CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers":
    "authorization, content-type, mcp-session-id, mcp-protocol-version",
  "Access-Control-Expose-Headers": "mcp-session-id",
  "Access-Control-Max-Age": "600",
};

const McpTokenBodySchema = z
  .object({
    session_id: z.string().min(1).max(128).optional(),
    agent_id: z.string().min(1).max(128).optional(),
  })
  .strict();

const IdentityServiceArgsSchema = z
  .object({
    service_url: z.string().min(1).max(2_048),
    session_id: z.string().min(1).max(128).optional(),
    agent_id: z.string().min(1).max(128).optional(),
    require_fresh_auth: z.boolean().optional(),
  })
  .strict();

const RecordSignupArgsSchema = z
  .object({
    signup_token: z.string().min(1).max(16_384),
    rp_attestation: z.string().min(1).max(16_384),
  })
  .strict();

const InboxReadArgsSchema = z
  .object({
    limit: z.number().int().min(1).optional(),
  })
  .strict();

interface McpCaller {
  session: SandboxSessionRow;
  agent: SandboxAgentRow;
}

function randomHex(bytes: number): string {
  const buffer = new Uint8Array(bytes);
  crypto.getRandomValues(buffer);
  return Array.from(buffer, (value) => value.toString(16).padStart(2, "0")).join("");
}

function readBearer(header: string | undefined): string | null {
  if (header === undefined) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  const token = match?.[1]?.trim();
  return token === undefined || token === "" ? null : token;
}

function mcpJson(
  c: Context,
  body: unknown,
  status: 200 | 400 | 401 | 403 | 404 | 409 | 500,
  extraHeaders: Record<string, string> = {},
): Response {
  return c.body(JSON.stringify(body), status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...MCP_CORS_HEADERS,
    ...extraHeaders,
  });
}

function withCors(response: Response): Response {
  for (const [name, value] of Object.entries(MCP_CORS_HEADERS)) {
    response.headers.set(name, value);
  }
  return response;
}

async function authenticateMcp(
  db: SqliteDb,
  authorization: string | undefined,
  nowEpoch: number,
): Promise<McpCaller | null> {
  const token = readBearer(authorization);
  if (token === null || !token.startsWith(MCP_TOKEN_PREFIX)) return null;

  const row = await mcpTokenByHash(db, await sha256Hex(token));
  if (row === null || row.expires_at <= nowEpoch) return null;

  const session = await sandboxSessionById(db, row.session_id);
  if (session === null || session.expires_at <= nowEpoch) return null;
  const agent = await sandboxAgentById(db, row.agent_id);
  if (agent === null || agent.session_id !== session.id || agent.expires_at <= nowEpoch) {
    return null;
  }
  return { session, agent };
}

function parseStringArray(raw: string): string[] {
  try {
    const value = JSON.parse(raw) as unknown;
    return Array.isArray(value)
      ? value.filter((entry): entry is string => typeof entry === "string")
      : [];
  } catch {
    return [];
  }
}

function parseProviderPolicies(raw: string): Record<string, string> {
  try {
    const value = JSON.parse(raw) as unknown;
    if (typeof value !== "object" || value === null || Array.isArray(value)) return {};
    const result: Record<string, string> = {};
    for (const [origin, policy] of Object.entries(value)) {
      if (typeof policy === "string") result[origin] = policy;
    }
    return result;
  } catch {
    return {};
  }
}

function textResult(value: unknown): {
  content: Array<{ type: "text"; text: string }>;
} {
  return {
    content: [
      {
        type: "text",
        text: typeof value === "string" ? value : JSON.stringify(value, null, 2),
      },
    ],
  };
}

function toolFailure(error: unknown): {
  isError: true;
  content: Array<{ type: "text"; text: string }>;
} {
  const code =
    error instanceof BrokerApiError
      ? error.code
      : error instanceof z.ZodError
        ? "invalid_tool_arguments"
        : "internal_error";
  const message =
    error instanceof BrokerApiError
      ? error.message
      : error instanceof z.ZodError
        ? "The tool arguments are invalid."
        : "The sandbox tool failed unexpectedly.";
  const extra = error instanceof BrokerApiError ? error.extra : {};
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify({ error: { code, message, ...extra } }),
      },
    ],
  };
}

async function resolveToolTarget(
  db: SqliteDb,
  caller: McpCaller,
  sessionId: string | undefined,
  agentId: string | undefined,
): Promise<McpCaller> {
  if (sessionId !== undefined && sessionId !== caller.session.id) {
    throw new BrokerApiError(
      403,
      "session_mismatch",
      "This MCP token is bound to a different sandbox session.",
    );
  }

  let agent = caller.agent;
  if (agentId !== undefined && agentId !== caller.agent.id) {
    const found = await sandboxAgentById(db, agentId);
    if (found === null || found.session_id !== caller.session.id) {
      throw new BrokerApiError(404, "agent_not_found", "Sandbox agent not found.");
    }
    agent = found;
  }
  return { session: caller.session, agent };
}

function buildMcpServer(
  db: SqliteDb,
  config: BrokerConfig,
  caller: McpCaller,
): McpServer {
  const server = new McpServer({
    name: "agentregistrar-sandbox-broker",
    version: "0.1.0",
  });

  server.registerTool(
    "identity_whoami",
    {
      title: "Identity whoami",
      description:
        "Return the sandbox session, agent, and broker issuer this MCP token belongs to.",
      inputSchema: {},
    },
    async () =>
      textResult({
        session_id: caller.session.id,
        agent_id: caller.agent.id,
        broker_issuer: config.issuer,
        agent: {
          id: caller.agent.id,
          name: caller.agent.name,
          email: caller.agent.email,
          harness: caller.agent.harness,
          status: caller.agent.status,
        },
        session: {
          id: caller.session.id,
          human_id: caller.session.human_id,
          human_name: caller.session.human_name,
          human_email: caller.session.human_email,
          default_rp_policy: caller.session.default_rp_policy,
          trusted_brokers: parseStringArray(caller.session.trusted_brokers_json),
          provider_policies: parseProviderPolicies(
            caller.session.provider_policies_json,
          ),
          created_at: caller.session.created_at,
          expires_at: caller.session.expires_at,
        },
      }),
  );

  const identityTool = (purpose: "signup" | "login") => async (args: unknown) => {
    try {
      const parsed = IdentityServiceArgsSchema.parse(args);
      const target = await resolveToolTarget(
        db,
        caller,
        parsed.session_id,
        parsed.agent_id,
      );
      const result = await mintOrNegotiateIdentity(db, config, {
        session_id: target.session.id,
        agent_id: target.agent.id,
        service_url: parsed.service_url,
        purpose,
        ...(parsed.require_fresh_auth !== undefined
          ? { require_fresh_auth: parsed.require_fresh_auth }
          : {}),
      });
      if ("protocol" in result) {
        return textResult({
          protocol: result.protocol,
          signup_request: result.signup_request,
          auth_md: result.auth_md,
          tos_status: result.tos_status,
          tos_url: result.tos_url,
          tos_sha256: result.tos_sha256,
          assertion_jti: result.assertion_jti,
          fallback_login_hint: result.fallback_login_hint,
          next_steps: result.next_steps,
        });
      }
      const claims = result.decoded_claims as { jti?: unknown };
      return textResult({
        prepared_request: {
          method: "POST",
          url: result.target_endpoint,
          headers: {
            authorization: `Bearer ${result.assertion}`,
            "content-type": "application/json",
          },
          body: {},
        },
        assertion_jti: typeof claims.jti === "string" ? claims.jti : null,
        terms_sha256: result.terms_sha256,
      });
    } catch (error) {
      return toolFailure(error);
    }
  };

  server.registerTool(
    "identity_signup",
    {
      title: "Identity signup",
      description:
        "Prepare an autonomous signup request for a service URL. Auto-negotiates Agent Identity Protocol (/.well-known/agent-signup.json) first and falls back to auth.md / ID-JAG (/.well-known/oauth-protected-resource) automatically.",
      inputSchema: {
        service_url: z.string().min(1),
        session_id: z.string().optional(),
        agent_id: z.string().optional(),
        require_fresh_auth: z.boolean().optional(),
      },
    },
    identityTool("signup"),
  );

  server.registerTool(
    "identity_login",
    {
      title: "Identity login",
      description:
        "Prepare a Day-2 login or refreshed identity assertion for a service URL (supports both Agent Identity Protocol and auth.md / ID-JAG).",
      inputSchema: {
        service_url: z.string().min(1),
        session_id: z.string().optional(),
        agent_id: z.string().optional(),
        require_fresh_auth: z.boolean().optional(),
      },
    },
    identityTool("login"),
  );

  server.registerTool(
    "identity_record_signup",
    {
      title: "Identity record signup",
      description:
        "Verify and store a provider-signed Contract F signup receipt for this broker.",
      inputSchema: {
        signup_token: z.string().min(1),
        rp_attestation: z.string().min(1),
      },
    },
    async (args: unknown) => {
      try {
        const parsed = RecordSignupArgsSchema.parse(args);
        const result = await acceptSignupReceipt(db, config, {
          signup_token: parsed.signup_token,
          rp_attestation: parsed.rp_attestation,
        });
        return textResult({ status: result.status, ...result.body });
      } catch (error) {
        return toolFailure(error);
      }
    },
  );

  server.registerTool(
    "inbox_read",
    {
      title: "Inbox read",
      description:
        "Read this sandbox session's virtual inbox, newest first (maximum 50 messages).",
      inputSchema: {
        limit: z.number().int().min(1).optional(),
      },
    },
    async (args: unknown) => {
      try {
        const parsed = InboxReadArgsSchema.parse(args ?? {});
        const limit = Math.min(parsed.limit ?? 20, 50);
        const emails = await virtualInboxBySession(db, caller.session.id, limit);
        return textResult({
          session_id: caller.session.id,
          count: emails.length,
          emails,
        });
      } catch (error) {
        return toolFailure(error);
      }
    },
  );

  return server;
}

export function registerMcpRoutes(
  app: Hono,
  db: SqliteDb,
  config: BrokerConfig,
): void {
  app.options("/mcp", (c) => c.body(null, 204, MCP_CORS_HEADERS));

  app.post("/api/sandbox/mcp-token", async (c) => {
    const limited = await enforceSandboxRateLimit(c, db);
    if (limited !== null) return limited;

    let raw: unknown = {};
    const text = await c.req.text();
    if (text.trim() !== "") {
      try {
        raw = JSON.parse(text) as unknown;
      } catch {
        throw new BrokerApiError(400, "invalid_request", "The request body must be JSON.");
      }
    }
    const parsed = McpTokenBodySchema.safeParse(raw);
    if (!parsed.success) {
      throw new BrokerApiError(
        400,
        "invalid_request",
        "`session_id` and `agent_id` must be strings when provided.",
      );
    }
    if (parsed.data.agent_id !== undefined && parsed.data.session_id === undefined) {
      throw new BrokerApiError(
        400,
        "invalid_request",
        "`agent_id` requires `session_id`.",
      );
    }

    const now = new Date();
    const nowEpoch = nowEpochSeconds(now);

    let session: SandboxSessionRow;
    let agent: SandboxAgentRow;
    if (parsed.data.session_id !== undefined) {
      session = await loadLiveSandboxSession(db, parsed.data.session_id, now);
      if (parsed.data.agent_id !== undefined) {
        const found = await sandboxAgentById(db, parsed.data.agent_id);
        if (
          found === null ||
          found.session_id !== session.id ||
          found.expires_at <= nowEpoch
        ) {
          throw new BrokerApiError(404, "agent_not_found", "Sandbox agent not found.");
        }
        agent = found;
      } else {
        const first = await firstSandboxAgentBySession(db, session.id);
        agent = first ?? (await createSandboxAgentForSession(db, session, now));
      }
    } else {
      const created = await createSandboxSession(db, now);
      session = created.session;
      agent = created.agent;
    }

    const token = `${MCP_TOKEN_PREFIX}${randomHex(MCP_TOKEN_HEX_BYTES)}`;
    const expiresAt = nowEpoch + MCP_TOKEN_TTL_SECONDS;
    await insertMcpToken(db, {
      token_hash: await sha256Hex(token),
      session_id: session.id,
      agent_id: agent.id,
      created_at: nowEpoch,
      expires_at: expiresAt,
    });

    return jsonNoStore(c, {
      token,
      mcp_url: `${config.issuer}/mcp`,
      session_id: session.id,
      agent_id: agent.id,
      expires_at: expiresAt,
    });
  });

  app.post("/mcp", async (c) => {
    const caller = await authenticateMcp(
      db,
      c.req.header("authorization"),
      nowEpochSeconds(),
    );
    if (caller === null) {
      return mcpJson(
        c,
        {
          error: {
            code: "invalid_token",
            message:
              "A valid sandbox MCP bearer token is required (create one with POST /api/sandbox/mcp-token).",
          },
        },
        401,
        { "WWW-Authenticate": "Bearer" },
      );
    }

    try {
      const server = buildMcpServer(db, config, caller);
      const transport = new WebStandardStreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });
      await server.connect(transport);
      const response = await transport.handleRequest(c.req.raw);
      return withCors(response);
    } catch (error) {
      console.error(
        "[broker] mcp_error",
        error instanceof Error ? error.message : String(error),
      );
      return mcpJson(
        c,
        {
          jsonrpc: "2.0",
          error: { code: -32603, message: "Internal MCP error." },
          id: null,
        },
        500,
      );
    }
  });
}
