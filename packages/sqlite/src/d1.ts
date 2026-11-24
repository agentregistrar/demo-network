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
      await d1.exec(sql);
    },
  };
}
