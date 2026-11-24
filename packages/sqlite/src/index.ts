/**
 * A minimal async SQLite interface shared by Cloudflare D1 and Node 22
 * built-in SQLite adapters.
 *
 * This module intentionally contains no Node built-in imports so it can be
 * bundled for Cloudflare Workers. Import the Node adapter from
 * `@demo-network/sqlite/node` instead.
 */

/** Values accepted by the SQLite adapters after normalization. */
export type SqliteValue = string | number | bigint | null | Uint8Array;

/** A single SQL statement with optional positional parameters. */
export interface SqliteStatement {
  sql: string;
  params?: unknown[];
}

/** The narrow database surface used by demo services. */
export interface SqliteDb {
  /** Runs a query and returns all rows. */
  query<T = Record<string, unknown>>(
    sql: string,
    params?: unknown[],
  ): Promise<T[]>;

  /** Runs a query and returns the first row, or `null`. */
  queryOne<T = Record<string, unknown>>(
    sql: string,
    params?: unknown[],
  ): Promise<T | null>;

  /** Runs a write statement and returns the number of changed rows. */
  execute(sql: string, params?: unknown[]): Promise<{ changes: number }>;

  /** Runs several statements as one unit where the driver supports it. */
  batch(statements: Array<{ sql: string; params?: unknown[] }>): Promise<void>;

  /** Executes a multi-statement SQL script (used for migrations). */
  execRaw(sql: string): Promise<void>;
}

export {
  createD1Adapter,
  normalizeSqlParams,
} from "./d1.ts";
export type {
  D1Database,
  D1PreparedStatement,
  D1Result,
} from "./d1.ts";
export { applyMigrations } from "./migrate.ts";
export type { Migration } from "./migrate.ts";
