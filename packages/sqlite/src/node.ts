/**
 * Node 22 `node:sqlite` adapter.
 *
 * This file is reachable only through the `@demo-network/sqlite/node` subpath
 * export. Never import it from Worker code or from the package root.
 */
import { DatabaseSync } from "node:sqlite";

import { normalizeSqlParams } from "./index.ts";
import type { SqliteDb } from "./index.ts";

export { applyMigrations } from "./migrate.ts";
export type { Migration } from "./migrate.ts";
export type {
  SqliteDb,
  SqliteStatement,
  SqliteValue,
} from "./index.ts";

/**
 * Opens (or creates) a SQLite database file with WAL journaling and foreign
 * keys enabled. Pass `":memory:"` for an ephemeral in-process database.
 */
export function createNodeSqliteAdapter(filePath: string): SqliteDb {
  const db = new DatabaseSync(filePath);
  db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;");

  return {
    async query<T = Record<string, unknown>>(
      sql: string,
      params?: unknown[],
    ): Promise<T[]> {
      const statement = db.prepare(sql);
      const rows = statement.all(...normalizeSqlParams(params));
      return rows as unknown as T[];
    },

    async queryOne<T = Record<string, unknown>>(
      sql: string,
      params?: unknown[],
    ): Promise<T | null> {
      const statement = db.prepare(sql);
      const row = statement.get(...normalizeSqlParams(params));
      return (row ?? null) as unknown as T | null;
    },

    async execute(
      sql: string,
      params?: unknown[],
    ): Promise<{ changes: number }> {
      const statement = db.prepare(sql);
      const result = statement.run(...normalizeSqlParams(params));
      return { changes: Number(result.changes) };
    },

    async batch(
      statements: Array<{ sql: string; params?: unknown[] }>,
    ): Promise<void> {
      if (statements.length === 0) return;

      db.exec("BEGIN");
      try {
        for (const statement of statements) {
          db.prepare(statement.sql).run(...normalizeSqlParams(statement.params));
        }
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    },

    async execRaw(sql: string): Promise<void> {
      db.exec(sql);
    },
  };
}
