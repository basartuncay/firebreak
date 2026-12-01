import { createHash } from "node:crypto";
import type Database from "better-sqlite3";
import type { ToolDef } from "../classify.js";
import { scanDescription, toolText } from "../policy/poisoning.js";
import { canonicalJson } from "./audit.js";

export type PinCheck = "ok" | "new" | "changed" | "suspicious" | "quarantined";

export interface Pin {
  server: string;
  name: string;
  hash: string;
  description: string;
  previousDescription?: string;
  pendingDescription?: string;
  status: "pinned" | "suspicious" | "quarantined";
  reasons: string[];
  firstSeen: string;
  updatedAt: string;
}

interface Row {
  server: string;
  name: string;
  hash: string;
  description: string;
  previous_description: string | null;
  pending_hash: string | null;
  pending_description: string | null;
  definition: string | null;
  pending_definition: string | null;
  status: Pin["status"];
  reasons: string;
  first_seen: string;
  updated_at: string;
}

const fromRow = (r: Row): Pin => ({
  server: r.server,
  name: r.name,
  hash: r.hash,
  description: r.description,
  ...(r.previous_description != null ? { previousDescription: r.previous_description } : {}),
  ...(r.pending_description != null ? { pendingDescription: r.pending_description } : {}),
  status: r.status,
  reasons: JSON.parse(r.reasons),
  firstSeen: r.first_seen,
  updatedAt: r.updated_at,
});

/** What the model reads about a tool and what Firebreak classifies it by: name, text, schema, annotations. */
const pinText = (def: ToolDef): string =>
  canonicalJson({
    name: def.name,
    title: def.title ?? null,
    description: def.description ?? "",
    inputSchema: def.inputSchema ?? null,
    annotations: def.annotations ?? null,
  });

const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");

export const toolHash = (def: ToolDef): string => sha256(pinText(def));

/** The hash Firebreak 0.1.1 and earlier stored, before title and annotations were pinned. */
const legacyToolHash = (def: ToolDef): string =>
  createHash("sha256")
    .update(
      canonicalJson({
        name: def.name,
        description: def.description ?? "",
        inputSchema: def.inputSchema ?? null,
      }),
    )
    .digest("hex");

/** Trust on first use: the first definition seen is pinned; any later change is quarantined until approved. */
export class Pins {
  constructor(private readonly db: Database.Database) {}

  /** Atomic across processes: two clients listing the same new tool at once both get the same answer. */
  check(server: string, def: ToolDef): { status: PinCheck; reasons: string[] } {
    return this.db.transaction(() => this.checkUnlocked(server, def)).immediate();
  }

  private checkUnlocked(server: string, def: ToolDef): { status: PinCheck; reasons: string[] } {
    const text = pinText(def);
    const hash = sha256(text);
    const description = def.description ?? "";
    const now = new Date().toISOString();
    const row = this.db.prepare("SELECT * FROM pins WHERE server = ? AND name = ?").get(server, def.name) as
      | Row
      | undefined;

    if (row && row.hash !== hash && row.hash === legacyToolHash(def)) {
      // Pinned by an older version with the same name, description and schema: adopt the new hash.
      // Title and annotations are seen for the first time, so they get the scan any new pin gets.
      this.db.prepare("UPDATE pins SET hash = ? WHERE server = ? AND name = ?").run(hash, server, def.name);
      row.hash = hash;
      const reasons = scanDescription(toolText(def));
      if (reasons.length && row.status !== "suspicious") {
        // Also when quarantined: serving the approved definition again would lift the quarantine below.
        this.db
          .prepare(
            "UPDATE pins SET status = 'suspicious', reasons = ?, pending_hash = NULL, pending_description = NULL, pending_definition = NULL, updated_at = ? WHERE server = ? AND name = ?",
          )
          .run(JSON.stringify(reasons), now, server, def.name);
        row.status = "suspicious";
        row.reasons = JSON.stringify(reasons);
      }
    }

    if (!row) {
      const reasons = scanDescription(toolText(def));
      const status = reasons.length ? "suspicious" : "pinned";
      this.db
        .prepare(
          `INSERT INTO pins (server, name, hash, description, definition, status, reasons, first_seen, updated_at)
           VALUES (?,?,?,?,?,?,?,?,?)`,
        )
        .run(server, def.name, hash, description, text, status, JSON.stringify(reasons), now, now);
      return { status: reasons.length ? "suspicious" : "new", reasons };
    }

    if (row.hash === hash) {
      // Pins from 0.2.0 and earlier have no stored definition: keep the one that matches the hash.
      if (row.definition !== text)
        this.db
          .prepare("UPDATE pins SET definition = ? WHERE server = ? AND name = ?")
          .run(text, server, def.name);
      if (row.status === "quarantined") {
        // Changed back to the approved definition: lift the quarantine.
        this.db
          .prepare(
            "UPDATE pins SET status = 'pinned', pending_hash = NULL, pending_description = NULL, pending_definition = NULL, updated_at = ? WHERE server = ? AND name = ?",
          )
          .run(now, server, def.name);
        return { status: "ok", reasons: [] };
      }
      const reasons = JSON.parse(row.reasons) as string[];
      return { status: row.status === "suspicious" ? "suspicious" : "ok", reasons };
    }

    this.db
      .prepare(
        `UPDATE pins SET status = 'quarantined', pending_hash = ?, pending_description = ?, pending_definition = ?,
           reasons = ?, updated_at = ? WHERE server = ? AND name = ?`,
      )
      .run(
        hash,
        description,
        text,
        JSON.stringify(["definition-changed", ...scanDescription(toolText(def))]),
        now,
        server,
        def.name,
      );
    return { status: "quarantined", reasons: ["definition-changed"] };
  }

  /** Stored status of a tool, without its definition (a call can arrive before any tools/list). */
  status(server: string, name: string): Pin["status"] | undefined {
    const row = this.db.prepare("SELECT status FROM pins WHERE server = ? AND name = ?").get(server, name) as
      | { status: Pin["status"] }
      | undefined;
    return row?.status;
  }

  /**
   * Stored status and the pinned name and annotations, for a call made before this process saw tools/list
   * (the client served it from its cache). The definition is used only while it still hashes to the pin,
   * so a copy that is out of step (an older version approved a change, a hand edit) is ignored.
   */
  stored(server: string, name: string): { status: Pin["status"]; def?: ToolDef } | undefined {
    const row = this.db
      .prepare("SELECT status, hash, definition FROM pins WHERE server = ? AND name = ?")
      .get(server, name) as Pick<Row, "status" | "hash" | "definition"> | undefined;
    if (!row) return undefined;
    if (row.definition == null || sha256(row.definition) !== row.hash) return { status: row.status };
    const { annotations } = JSON.parse(row.definition) as ToolDef;
    return { status: row.status, def: { name, ...(annotations != null ? { annotations } : {}) } };
  }

  /** Accept the latest seen definition of a tool as the new pin. */
  approve(server: string, name: string): boolean {
    const row = this.db.prepare("SELECT * FROM pins WHERE server = ? AND name = ?").get(server, name) as
      | Row
      | undefined;
    if (!row) return false;
    const now = new Date().toISOString();
    if (row.pending_hash) {
      this.db
        .prepare(
          `UPDATE pins SET previous_description = description, hash = pending_hash, description = pending_description,
             definition = pending_definition, pending_hash = NULL, pending_description = NULL,
             pending_definition = NULL, status = 'pinned', reasons = '[]', updated_at = ?
           WHERE server = ? AND name = ?`,
        )
        .run(now, server, name);
    } else {
      this.db
        .prepare(
          "UPDATE pins SET status = 'pinned', reasons = '[]', updated_at = ? WHERE server = ? AND name = ?",
        )
        .run(now, server, name);
    }
    return true;
  }

  list(): Pin[] {
    return (this.db.prepare("SELECT * FROM pins ORDER BY server, name").all() as Row[]).map((r) => {
      const pin = fromRow(r);
      // While quarantined, show the approved text as "previous" and the new text as current.
      if (r.status === "quarantined" && r.pending_description != null) {
        return { ...pin, previousDescription: r.description, description: r.pending_description };
      }
      return pin;
    });
  }
}
