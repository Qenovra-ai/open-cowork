import { chmodSync, existsSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { AgentCheckpoint } from "./index.ts";

/**
 * Persistent SQLite Checkpoint Store (`0600`, WAL) (OCW-004 / v3.0.0).
 * Enables tasks to survive control-plane restarts and resume from exact turns.
 */
export class CheckpointStore {
  private readonly db: DatabaseSync;
  private readonly dbPath: string;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    if (dbPath !== ":memory:") {
      mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
    }
    this.db = new DatabaseSync(dbPath);
    if (dbPath !== ":memory:" && existsSync(dbPath)) {
      chmodSync(dbPath, 0o600);
    }
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA secure_delete = ON;
      CREATE TABLE IF NOT EXISTS checkpoints (
        session_id TEXT PRIMARY KEY,
        turn INTEGER NOT NULL,
        state TEXT NOT NULL,
        messages_json TEXT NOT NULL,
        total_cost_usd REAL NOT NULL,
        artifacts_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
  }

  save(cp: AgentCheckpoint): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO checkpoints (session_id, turn, state, messages_json, total_cost_usd, artifacts_json, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(session_id) DO UPDATE SET
           turn = excluded.turn,
           state = excluded.state,
           messages_json = excluded.messages_json,
           total_cost_usd = excluded.total_cost_usd,
           artifacts_json = excluded.artifacts_json,
           updated_at = excluded.updated_at`,
      )
      .run(
        cp.sessionId,
        cp.turn,
        cp.state,
        JSON.stringify(cp.messages),
        cp.totalCostUsd,
        JSON.stringify(cp.artifacts),
        now,
      );
  }

  load(sessionId: string): AgentCheckpoint | undefined {
    const row = this.db
      .prepare(`SELECT * FROM checkpoints WHERE session_id = ?`)
      .get(sessionId) as Record<string, string | number> | undefined;
    if (!row) return undefined;
    return {
      sessionId: String(row.session_id),
      turn: Number(row.turn),
      state: String(row.state) as AgentCheckpoint["state"],
      messages: JSON.parse(String(row.messages_json)) as AgentCheckpoint["messages"],
      totalCostUsd: Number(row.total_cost_usd),
      artifacts: JSON.parse(String(row.artifacts_json)) as string[],
    };
  }

  delete(sessionId: string): void {
    this.db.prepare(`DELETE FROM checkpoints WHERE session_id = ?`).run(sessionId);
    if (this.dbPath !== ":memory:") {
      this.db.exec("VACUUM;");
    }
  }

  list(): Array<{ sessionId: string; turn: number; state: string; totalCostUsd: number }> {
    const rows = this.db
      .prepare(`SELECT session_id, turn, state, total_cost_usd FROM checkpoints ORDER BY updated_at DESC`)
      .all() as Array<Record<string, string | number>>;
    return rows.map((r) => ({
      sessionId: String(r.session_id),
      turn: Number(r.turn),
      state: String(r.state),
      totalCostUsd: Number(r.total_cost_usd),
    }));
  }

  close(): void {
    this.db.close();
  }
}
