/**
 * Cloudflare D1 adapter.
 *
 * `D1Database` is declared structurally rather than imported from
 * `@cloudflare/workers-types` so this package typechecks in Node and Workers
 * projects without polluting global types.
 */
import type { SqliteDb, SqliteValue } from "./index.ts";

/** Result metadata returned by a D1 statement. */
export interface D1Result<T = Record<string, unknown>> {
  results?: T[];
  success?: boolean;
  meta?: {
    changes?: number;
    [key: string]: unknown;
  };
}

/** A prepared D1 statement. */
export interface D1PreparedStatement {
  bind(...values: readonly unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(columnName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
  run(): Promise<D1Result>;
}

/** The structural subset of a Cloudflare D1 binding used by this package. */
export interface D1Database {
  prepare(query: string): D1PreparedStatement;
  batch<T = Record<string, unknown>>(
    statements: D1PreparedStatement[],
  ): Promise<Array<D1Result<T>>>;
  exec(query: string): Promise<{ count: number; duration: number }>;
}

/**
 * Converts caller-supplied parameters into SQLite-safe values.
 *
 * `undefined` becomes `NULL`, booleans become `0`/`1`, and `Date` values become
 * ISO strings. Unknown object types are rejected rather than silently
 * stringified.
 */
export function normalizeSqlParams(
  params?: readonly unknown[],
): SqliteValue[] {
  if (!params) return [];

  return params.map((param, index) => {
    if (param === undefined || param === null) return null;
    if (
      typeof param === "string" ||
      typeof param === "number" ||
      typeof param === "bigint"
    ) {
      return param;
    }
    if (typeof param === "boolean") return param ? 1 : 0;
    if (param instanceof Uint8Array) return param;
    if (param instanceof Date) return param.toISOString();
    throw new TypeError(
      `Unsupported SQLite parameter at index ${index}: ${typeof param}`,
    );
  });
}

/**
 * Splits a multi-statement SQL script into single-line statements, stripping
 * comments and collapsing whitespace outside quoted strings/identifiers so
 * Cloudflare D1 can execute migrations reliably.
 */
function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < sql.length; i += 1) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    if (inSingle) {
      current += ch;
      if (ch === "'") {
        if (next === "'") {
          current += next;
          i += 1;
        } else {
          inSingle = false;
        }
      }
      continue;
    }

    if (inDouble) {
      current += ch;
      if (ch === '"') {
        if (next === '"') {
          current += next;
          i += 1;
        } else {
          inDouble = false;
        }
      }
      continue;
    }

    if (ch === "-" && next === "-") {
      while (i < sql.length && sql[i] !== "\n") i += 1;
      current += " ";
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i < sql.length && !(sql[i] === "*" && sql[i + 1] === "/")) i += 1;
      i += 1;
      current += " ";
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      current += ch;
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      current += ch;
      continue;
    }

    if (ch === ";") {
      const trimmed = current.trim();
      if (trimmed.length > 0) statements.push(trimmed);
      current = "";
      continue;
    }

    if (/\s/.test(ch)) {
      if (current.length > 0 && !current.endsWith(" ")) {
        current += " ";
      }
      continue;
    }

    current += ch;
  }

  const trailing = current.trim();
  if (trailing.length > 0) statements.push(trailing);
  return statements;
}

/** Creates a {@link SqliteDb} backed by a Cloudflare D1 binding. */
export function createD1Adapter(d1: D1Database): SqliteDb {
  const bind = (
    sql: string,
    params?: readonly unknown[],
  ): D1PreparedStatement => {
    const statement = d1.prepare(sql);
    const values = normalizeSqlParams(params);
    return values.length > 0 ? statement.bind(...values) : statement;
  };

  return {
    async query<T = Record<string, unknown>>(
      sql: string,
      params?: unknown[],
    ): Promise<T[]> {
      const result = await bind(sql, params).all<T>();
      return result.results ?? [];
    },

    async queryOne<T = Record<string, unknown>>(
      sql: string,
      params?: unknown[],
    ): Promise<T | null> {
      const result = await bind(sql, params).all<T>();
      return result.results?.[0] ?? null;
    },

    async execute(
      sql: string,
      params?: unknown[],
    ): Promise<{ changes: number }> {
      const result = await bind(sql, params).run();
      return { changes: result.meta?.changes ?? 0 };
    },

    async batch(
      statements: Array<{ sql: string; params?: unknown[] }>,
    ): Promise<void> {
      if (statements.length === 0) return;
      await d1.batch(statements.map((statement) => bind(statement.sql, statement.params)));
    },

    async execRaw(sql: string): Promise<void> {
      const statements = splitSqlStatements(sql);
      if (statements.length === 0) return;
      await d1.batch(statements.map((statement) => d1.prepare(statement)));
    },
  };
}
