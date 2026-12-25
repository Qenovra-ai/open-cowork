import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { assessPromptInjection } from "./pi-defense.ts";
import type { TrustLabel } from "./memory.ts";

/**
 * Persistent Approval-Gated Long-Term Memory Store (`0600` SQLite WAL) (OCW-006 / v4.0.0).
 *
 * Security invariants:
 *   - Every proposed memory entry is screened by `assessPromptInjection()`.
 *   - High-risk injection payloads are rejected outright (ERR_MEMORY_POISONING).
 *   - Untrusted proposals ALWAYS enter `pending` status — explicit human approval
 *     is required before promotion to `approved` long-term memory.
 *   - Tenant-scoped search, export, deletion, and full `VACUUM` purge.
 */
export type MemoryStatus = "pending" | "approved" | "rejected";

export interface StoredMemoryEntry {
  readonly id: string;
  readonly tenantId: string;
  readonly scope: "project" | "global";
  readonly key: string;
  readonly content: string;
  readonly source: string;
  readonly trustLabel: TrustLabel;
  readonly status: MemoryStatus;
  readonly piRiskScore: number;
  readonly createdAt: string;
  readonly reviewedAt: string | null;
  readonly reviewedBy: string | null;
}

export class MemoryStore {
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
      CREATE TABLE IF NOT EXISTS memory_entries (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        scope TEXT NOT NULL,
        mem_key TEXT NOT NULL,
        content TEXT NOT NULL,
        source TEXT NOT NULL,
        trust_label TEXT NOT NULL,
        status TEXT NOT NULL,
        pi_risk_score INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        reviewed_at TEXT,
        reviewed_by TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_mem_tenant_status ON memory_entries(tenant_id, status);
    `);
  }

  propose(params: {
    tenantId?: string;
    scope?: "project" | "global";
    key: string;
    content: string;
    source?: string;
    trustLabel?: TrustLabel;
  }): StoredMemoryEntry {
    const key = params.key.trim();
    const content = params.content.trim();
    if (!key || !content) {
      throw new Error("ERR_MEMORY_INVALID: key and content are required.");
    }
    if (content.length > 8000) {
      throw new Error("ERR_MEMORY_TOO_LARGE: content exceeds 8000 characters.");
    }

    const pi = assessPromptInjection(content);
    if (pi.verdict === "block") {
      throw new Error(
        `ERR_MEMORY_POISONING: rejected high-risk prompt injection (score=${pi.riskScore}): ${pi.signals.join("; ")}`,
      );
    }

    const entry: StoredMemoryEntry = {
      id: `mem_${randomBytes(6).toString("hex")}`,
      tenantId: params.tenantId?.trim() || "default",
      scope: params.scope ?? "project",
      key: key.slice(0, 120),
      content,
      source: params.source?.trim() || "user",
      trustLabel: params.trustLabel ?? "untrusted_data",
      status: "pending",
      piRiskScore: pi.riskScore,
      createdAt: new Date().toISOString(),
      reviewedAt: null,
      reviewedBy: null,
    };

    this.db
      .prepare(
        `INSERT INTO memory_entries (
          id, tenant_id, scope, mem_key, content, source, trust_label, status,
          pi_risk_score, created_at, reviewed_at, reviewed_by
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        entry.id,
        entry.tenantId,
        entry.scope,
        entry.key,
        entry.content,
        entry.source,
        entry.trustLabel,
        entry.status,
        entry.piRiskScore,
        entry.createdAt,
        entry.reviewedAt,
        entry.reviewedBy,
      );
    return entry;
  }

  get(id: string): StoredMemoryEntry | undefined {
    const row = this.db
      .prepare(`SELECT * FROM memory_entries WHERE id = ?`)
      .get(id) as Record<string, string | number | null> | undefined;
    return row ? this.mapRow(row) : undefined;
  }

  approve(id: string, reviewer = "user"): StoredMemoryEntry {
    const existing = this.get(id);
    if (!existing) throw new Error(`ERR_MEMORY_NOT_FOUND: ${id}`);
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE memory_entries SET status = 'approved', trust_label = 'user_trusted', reviewed_at = ?, reviewed_by = ? WHERE id = ?`,
      )
      .run(now, reviewer, id);
    return this.get(id)!;
  }

  reject(id: string, reviewer = "user"): StoredMemoryEntry {
    const existing = this.get(id);
    if (!existing) throw new Error(`ERR_MEMORY_NOT_FOUND: ${id}`);
    const now = new Date().toISOString();
    this.db
      .prepare(`UPDATE memory_entries SET status = 'rejected', reviewed_at = ?, reviewed_by = ? WHERE id = ?`)
      .run(now, reviewer, id);
    return this.get(id)!;
  }

  list(options: { tenantId?: string; status?: MemoryStatus } = {}): StoredMemoryEntry[] {
    const clauses: string[] = [];
    const args: string[] = [];
    if (options.tenantId) {
      clauses.push("tenant_id = ?");
      args.push(options.tenantId);
    }
    if (options.status) {
      clauses.push("status = ?");
      args.push(options.status);
    }
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = this.db
      .prepare(`SELECT * FROM memory_entries ${where} ORDER BY created_at DESC`)
      .all(...args) as Array<Record<string, string | number | null>>;
    return rows.map((r) => this.mapRow(r));
  }

  /** Keyword-scored search over approved (or optionally pending) memories inside a tenant. */
  search(
    query: string,
    options: { tenantId?: string; includePending?: boolean; limit?: number } = {},
  ): StoredMemoryEntry[] {
    const limit = Math.max(1, Math.min(options.limit ?? 10, 50));
    const tokens = query
      .toLowerCase()
      .split(/\W+/)
      .filter((t) => t.length >= 2);
    const pool = this.list({
      ...(options.tenantId ? { tenantId: options.tenantId } : {}),
    }).filter((e) => e.status === "approved" || (options.includePending && e.status === "pending"));

    if (tokens.length === 0) return pool.slice(0, limit);

    return pool
      .map((entry) => {
        const hay = `${entry.key} ${entry.content} ${entry.source}`.toLowerCase();
        let score = 0;
        for (const tok of tokens) {
          if (entry.key.toLowerCase().includes(tok)) score += 3;
          if (hay.includes(tok)) score += 1;
        }
        return { entry, score };
      })
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score || b.entry.createdAt.localeCompare(a.entry.createdAt))
      .slice(0, limit)
      .map((x) => x.entry);
  }

  exportMarkdown(tenantId = "default"): string {
    const approved = this.list({ tenantId, status: "approved" });
    if (approved.length === 0) return "# Approved Memory\n\n_No approved memories._\n";
    return [
      "# Approved Memory",
      "",
      ...approved.map(
        (m) => `## ${m.key} (${m.scope})\n\n${m.content}\n\n_Approved by ${m.reviewedBy ?? "user"} on ${m.reviewedAt ?? m.createdAt}_\n`,
      ),
    ].join("\n");
  }

  delete(id: string): boolean {
    const res = this.db.prepare(`DELETE FROM memory_entries WHERE id = ?`).run(id) as { changes: number };
    if (this.dbPath !== ":memory:") this.db.exec("VACUUM;");
    return Number(res.changes) > 0;
  }

  purgeTenant(tenantId: string): number {
    const res = this.db.prepare(`DELETE FROM memory_entries WHERE tenant_id = ?`).run(tenantId) as {
      changes: number;
    };
    if (this.dbPath !== ":memory:") this.db.exec("VACUUM;");
    return Number(res.changes);
  }

  close(): void {
    this.db.close();
  }

  private mapRow(r: Record<string, string | number | null>): StoredMemoryEntry {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      scope: String(r.scope) as "project" | "global",
      key: String(r.mem_key),
      content: String(r.content),
      source: String(r.source),
      trustLabel: String(r.trust_label) as TrustLabel,
      status: String(r.status) as MemoryStatus,
      piRiskScore: Number(r.pi_risk_score),
      createdAt: String(r.created_at),
      reviewedAt: r.reviewed_at ? String(r.reviewed_at) : null,
      reviewedBy: r.reviewed_by ? String(r.reviewed_by) : null,
    };
  }
}
