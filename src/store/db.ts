import { chmodSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import Database from "better-sqlite3";
import { dbPath } from "../paths.js";
import { Approvals } from "./approvals.js";
import { Audit } from "./audit.js";
import { Pins } from "./pins.js";
import { SharedTaint } from "./taint.js";

const SCHEMA_VERSION = 2;

const MIGRATION_1 = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  session_id TEXT NOT NULL,
  server TEXT NOT NULL,
  tool TEXT NOT NULL,
  args TEXT NOT NULL,
  provenance TEXT NOT NULL,
  decision TEXT NOT NULL,
  findings TEXT NOT NULL,
  approval TEXT,
  latency_ms INTEGER,
  result_bytes INTEGER,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  session_id TEXT NOT NULL,
  server TEXT NOT NULL,
  tool TEXT NOT NULL,
  args TEXT NOT NULL,
  provenance TEXT NOT NULL,
  findings TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  decided_at TEXT,
  decided_by TEXT,
  reason TEXT
);
CREATE INDEX IF NOT EXISTS approvals_status ON approvals(status);
CREATE TABLE IF NOT EXISTS pins (
  server TEXT NOT NULL,
  name TEXT NOT NULL,
  hash TEXT NOT NULL,
  description TEXT NOT NULL,
  previous_description TEXT,
  pending_hash TEXT,
  pending_description TEXT,
  status TEXT NOT NULL,
  reasons TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (server, name)
);
`;

const MIGRATION_2 = `
CREATE TABLE IF NOT EXISTS taint (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  group_key TEXT NOT NULL,
  session_id TEXT NOT NULL,
  ts INTEGER NOT NULL,
  server TEXT NOT NULL,
  tool TEXT NOT NULL,
  call_id TEXT NOT NULL,
  label TEXT NOT NULL,
  text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS taint_group ON taint(group_key, id);
CREATE INDEX IF NOT EXISTS taint_ts ON taint(ts);
`;

export interface Store {
  db: Database.Database;
  audit: Audit;
  approvals: Approvals;
  pins: Pins;
  taint: SharedTaint;
  close(): void;
}

/** One SQLite file shared by every proxy process and the UI; WAL lets them read and write concurrently. */
export function openStore(file: string = dbPath()): Store {
  // The database holds copies of tool output and the approval queue: owner-only, also when it exists.
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  chmodSync(dirname(file), 0o700);
  if (!existsSync(file)) writeFileSync(file, "", { mode: 0o600 });
  chmodSync(file, 0o600);
  const db = new Database(file);
  db.pragma("journal_mode = WAL");
  // SQLite creates -wal and -shm with the database's mode; files left by older versions are fixed here.
  for (const extra of [`${file}-wal`, `${file}-shm`]) if (existsSync(extra)) chmodSync(extra, 0o600);
  db.pragma("secure_delete = ON");
  db.pragma("busy_timeout = 5000");
  db.pragma("foreign_keys = ON");
  db.exec(MIGRATION_1);
  db.exec(MIGRATION_2);
  // Before any ALTER: a store written by a newer Firebreak is refused, not changed (issue #20).
  const version = db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as
    | { value: string }
    | undefined;
  if (version && Number(version.value) > SCHEMA_VERSION) {
    throw new Error(`${file} was written by a newer Firebreak (schema ${version.value}); upgrade firebreak`);
  }
  // The pinned definition (issue #13). Nullable columns that 0.2.0 ignores, so no schema version bump;
  // IMMEDIATE so two processes opening the store at once do not both add them.
  db.transaction(() => {
    const columns = (db.prepare("PRAGMA table_info(pins)").all() as { name: string }[]).map((c) => c.name);
    for (const column of ["definition", "pending_definition"])
      if (!columns.includes(column)) db.exec(`ALTER TABLE pins ADD COLUMN ${column} TEXT`);
  }).immediate();
  db.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?)").run(
    String(SCHEMA_VERSION),
  );
  return {
    db,
    audit: new Audit(db),
    approvals: new Approvals(db),
    pins: new Pins(db),
    taint: new SharedTaint(db),
    close: () => db.close(),
  };
}

export const nowIso = (): string => new Date().toISOString();
