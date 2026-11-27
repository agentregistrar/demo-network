/**
 * Idempotent, dialect-neutral schema migrations.
 */
import type { SqliteDb } from "./index.ts";

/** A named migration script. Names must be unique and stable. */
export interface Migration {
  name: string;
  sql: string;
}

const MIGRATIONS_TABLE = `CREATE TABLE IF NOT EXISTS _migrations (
  name TEXT PRIMARY KEY,
  applied_at INTEGER NOT NULL
);`;

/**
 * Applies every migration that has not been recorded in `_migrations`, in the
 * order supplied, and returns the names that were applied.
 *
 * Re-running with the same list is a no-op. Each script runs through
 * `execRaw` so it may contain multiple statements; recording the version is a
 * separate statement because explicit transactions are not portable across
 * D1 and Node's built-in SQLite.
 */
export async function applyMigrations(
  db: SqliteDb,
  migrations: Migration[],
): Promise<string[]> {
  const seen = new Set<string>();
  for (const migration of migrations) {
    if (seen.has(migration.name)) {
      throw new Error(`Duplicate migration name: ${migration.name}`);
    }
    seen.add(migration.name);
  }

  await db.execRaw(MIGRATIONS_TABLE);

  const appliedRows = await db.query<{ name: string }>(
    "SELECT name FROM _migrations",
  );
  const applied = new Set(appliedRows.map((row) => row.name));

  // Backfill migrations already applied by Wrangler (`d1_migrations`) so they
  // are not re-executed when switching to `applyMigrations`.
  const d1MigrationsTable = await db.queryOne<{ name: string }>(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'd1_migrations'",
  );
  if (d1MigrationsTable) {
    const d1Rows = await db.query<{ name: string }>(
      "SELECT name FROM d1_migrations",
    );
    for (const row of d1Rows) {
      const normalized = row.name.replace(/\.sql$/, "");
      if (seen.has(normalized) && !applied.has(normalized)) {
        await db.execute(
          "INSERT OR IGNORE INTO _migrations (name, applied_at) VALUES (?, ?)",
          [normalized, Date.now()],
        );
        applied.add(normalized);
      }
    }
  }

  const newlyApplied: string[] = [];

  for (const migration of migrations) {
    if (applied.has(migration.name)) continue;

    await db.execRaw(migration.sql);
    await db.execute(
      "INSERT INTO _migrations (name, applied_at) VALUES (?, ?)",
      [migration.name, Date.now()],
    );

    applied.add(migration.name);
    newlyApplied.push(migration.name);
  }

  return newlyApplied;
}
