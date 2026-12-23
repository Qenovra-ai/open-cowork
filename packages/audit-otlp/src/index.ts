import { DatabaseSync } from "node:sqlite";
import { chmodSync, existsSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { randomUUID } from "node:crypto";
import type { SecretScrubber } from "../../credential-vault/src/index.ts";

export interface AuditEventInput {
  readonly sessionId: string;
  readonly parentSessionId?: string;
  readonly clientType: "cli" | "desktop" | "daemon" | "mobile" | "trigger";
  readonly deviceId: string;
  readonly eventType: string;
  readonly keyAlias?: string;
  readonly virtualKeyHash?: string;
  readonly toolName?: string;
  readonly policyDecision?: "allow" | "deny" | "ask";
  readonly details?: Record<string, unknown>;
}

export interface SessionRecord {
  readonly id: string;
  readonly parentSessionId: string | null;
  readonly workspacePath: string;
  readonly state: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

/**
 * Host-side SQLite (0600, WAL, secure_delete=ON) session & audit store (OCW-007 / OCW-028).
 * Guarantees atomic cascade purge of parent + child transcripts (THREAT-08 / TEST-AUD-01).
 */
export class AuditStore {
  readonly dbPath: string;
  private readonly db: DatabaseSync;
  private readonly scrubber: SecretScrubber | undefined;
  private readonly onEvent: ((ev: Record<string, unknown>) => void) | undefined;

  constructor(
    dbPath: string,
    options: {
      scrubber?: SecretScrubber;
      onEvent?: (ev: Record<string, unknown>) => void;
    } = {},
  ) {
    this.dbPath = dbPath;
    this.scrubber = options.scrubber;
    this.onEvent = options.onEvent;

    if (dbPath !== ":memory:") {
      mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
    }
    this.db = new DatabaseSync(dbPath);
    if (dbPath !== ":memory:" && existsSync(dbPath)) {
      chmodSync(dbPath, 0o600);
    }
    this.init();
    if (dbPath !== ":memory:") {
      this.enforceStrictPerms();
    }
  }

  private enforceStrictPerms(): void {
    for (const suffix of ["", "-wal", "-shm"]) {
      const p = `${this.dbPath}${suffix}`;
      if (existsSync(p)) {
        chmodSync(p, 0o600);
      }
    }
  }

  private init(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA secure_delete = ON;

      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        parent_session_id TEXT REFERENCES sessions(id) ON DELETE CASCADE,
        workspace_path TEXT NOT NULL,
        state TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS turns (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
        role TEXT NOT NULL,
        content_json TEXT NOT NULL,
        trust_label TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_events (
        event_id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
        parent_session_id TEXT,
        timestamp TEXT NOT NULL,
        client_type TEXT NOT NULL,
        device_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        key_alias TEXT,
        virtual_key_hash TEXT,
        tool_name TEXT,
        policy_decision TEXT,
        details_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS virtual_keys (
        key_hash TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        session_id TEXT REFERENCES sessions(id) ON DELETE CASCADE,
        max_usd REAL NOT NULL,
        spent_usd REAL NOT NULL DEFAULT 0,
        max_steps INTEGER NOT NULL,
        used_steps INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
    `);
  }

  createSession(
    id: string,
    workspacePath: string,
    parentSessionId?: string,
  ): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO sessions (id, parent_session_id, workspace_path, state, created_at, updated_at)
         VALUES (?, ?, ?, 'idle', ?, ?)`,
      )
      .run(id, parentSessionId ?? null, workspacePath, now, now);
  }

  updateSessionState(id: string, state: string): void {
    this.db
      .prepare(`UPDATE sessions SET state = ?, updated_at = ? WHERE id = ?`)
      .run(state, new Date().toISOString(), id);
  }

  getSession(id: string): SessionRecord | undefined {
    const row = this.db
      .prepare(`SELECT * FROM sessions WHERE id = ?`)
      .get(id) as Record<string, string | null> | undefined;
    if (!row) return undefined;
    return {
      id: row.id as string,
      parentSessionId: row.parent_session_id ?? null,
      workspacePath: row.workspace_path as string,
      state: row.state as string,
      createdAt: row.created_at as string,
      updatedAt: row.updated_at as string,
    };
  }

  listSessions(): SessionRecord[] {
    const rows = this.db
      .prepare(`SELECT * FROM sessions ORDER BY created_at DESC`)
      .all() as Array<Record<string, string | null>>;
    return rows.map((row) => ({
      id: row.id as string,
      parentSessionId: row.parent_session_id ?? null,
      workspacePath: row.workspace_path as string,
      state: row.state as string,
      createdAt: row.created_at as string,
      updatedAt: row.updated_at as string,
    }));
  }

  appendTurn(
    sessionId: string,
    role: string,
    content: unknown,
    trustLabel: "system_trusted" | "user_trusted" | "untrusted_data",
  ): string {
    const id = randomUUID();
    const rawJson = JSON.stringify(content);
    const safeJson = this.scrubber ? this.scrubber.scrub(rawJson) : rawJson;
    this.db
      .prepare(
        `INSERT INTO turns (id, session_id, role, content_json, trust_label, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(id, sessionId, role, safeJson, trustLabel, new Date().toISOString());
    return id;
  }

  logEvent(input: AuditEventInput): string {
    const eventId = randomUUID();
    const timestamp = new Date().toISOString();
    const rawDetails = JSON.stringify(input.details ?? {});
    const safeDetails = this.scrubber ? this.scrubber.scrub(rawDetails) : rawDetails;

    this.db
      .prepare(
        `INSERT INTO audit_events
         (event_id, session_id, parent_session_id, timestamp, client_type, device_id, event_type,
          key_alias, virtual_key_hash, tool_name, policy_decision, details_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        eventId,
        input.sessionId,
        input.parentSessionId ?? null,
        timestamp,
        input.clientType,
        input.deviceId,
        input.eventType,
        input.keyAlias ?? null,
        input.virtualKeyHash ?? null,
        input.toolName ?? null,
        input.policyDecision ?? null,
        safeDetails,
      );

    if (this.onEvent) {
      this.onEvent({
        event_id: eventId,
        timestamp,
        session_id: input.sessionId,
        parent_session_id: input.parentSessionId ?? null,
        client_type: input.clientType,
        device_id: input.deviceId,
        event_type: input.eventType,
        key_alias: input.keyAlias ?? null,
        tool_name: input.toolName ?? null,
        policy_decision: input.policyDecision ?? null,
        details: JSON.parse(safeDetails),
      });
    }
    if (this.dbPath !== ":memory:") {
      this.enforceStrictPerms();
    }
    return eventId;
  }

  countRecordsForSession(sessionId: string): {
    sessions: number;
    turns: number;
    auditEvents: number;
  } {
    const s = (
      this.db.prepare(`SELECT COUNT(*) AS c FROM sessions WHERE id = ? OR parent_session_id = ?`).get(sessionId, sessionId) as { c: number }
    ).c;
    const t = (
      this.db
        .prepare(
          `SELECT COUNT(*) AS c FROM turns WHERE session_id = ? OR session_id IN (SELECT id FROM sessions WHERE parent_session_id = ?)`,
        )
        .get(sessionId, sessionId) as { c: number }
    ).c;
    const a = (
      this.db
        .prepare(
          `SELECT COUNT(*) AS c FROM audit_events WHERE session_id = ? OR parent_session_id = ?`,
        )
        .get(sessionId, sessionId) as { c: number }
    ).c;
    return { sessions: s, turns: t, auditEvents: a };
  }

  /**
   * Atomically cascades deletion across parent, all child sub-agents, turns,
   * virtual keys, and audit events, then runs incremental wipe check (TEST-AUD-01).
   */
  deleteSessionCascade(sessionId: string): void {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db.prepare(`DELETE FROM sessions WHERE id = ?`).run(sessionId);
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    // Reclaim freed pages to ensure deleted transcript bytes do not linger.
    this.db.exec("VACUUM");
    if (this.dbPath !== ":memory:") {
      this.enforceStrictPerms();
    }
  }

  close(): void {
    this.db.close();
  }
}
