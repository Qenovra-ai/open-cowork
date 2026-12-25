import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { LedgerEntry } from "./index.ts";

function hashEntry(e: Omit<LedgerEntry, "entryHash">): string {
  const canonical = JSON.stringify([
    e.index,
    e.timestamp,
    e.tenantId,
    e.actor,
    e.action,
    e.detail,
    e.prevHash,
  ]);
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

/**
 * Durable 0600 SQLite WAL Hash-Chained Audit Ledger (OCW-031 / v4.0.0).
 * Survives control-plane restarts and detects any external SQL tampering
 * against the stored SHA-256 hash chain.
 */
export class PersistentAuditLedger {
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
      CREATE TABLE IF NOT EXISTS audit_ledger (
        idx INTEGER PRIMARY KEY,
        timestamp TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        detail TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_audit_ledger_tenant ON audit_ledger(tenant_id);
    `);
  }

  append(params: { tenantId: string; actor: string; action: string; detail: string }): LedgerEntry {
    const last = this.db
      .prepare(`SELECT idx, entry_hash FROM audit_ledger ORDER BY idx DESC LIMIT 1`)
      .get() as { idx: number; entry_hash: string } | undefined;

    const base: Omit<LedgerEntry, "entryHash"> = {
      index: last ? Number(last.idx) + 1 : 0,
      timestamp: new Date().toISOString(),
      tenantId: params.tenantId,
      actor: params.actor,
      action: params.action,
      detail: params.detail,
      prevHash: last ? String(last.entry_hash) : "0".repeat(64),
    };
    const entry: LedgerEntry = { ...base, entryHash: hashEntry(base) };

    this.db
      .prepare(
        `INSERT INTO audit_ledger (idx, timestamp, tenant_id, actor, action, detail, prev_hash, entry_hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        entry.index,
        entry.timestamp,
        entry.tenantId,
        entry.actor,
        entry.action,
        entry.detail,
        entry.prevHash,
        entry.entryHash,
      );
    return entry;
  }

  list(tenantFilter?: string): LedgerEntry[] {
    const rows = tenantFilter
      ? (this.db
          .prepare(`SELECT * FROM audit_ledger WHERE tenant_id = ? ORDER BY idx ASC`)
          .all(tenantFilter) as Array<Record<string, string | number>>)
      : (this.db
          .prepare(`SELECT * FROM audit_ledger ORDER BY idx ASC`)
          .all() as Array<Record<string, string | number>>);
    return rows.map((r) => ({
      index: Number(r.idx),
      timestamp: String(r.timestamp),
      tenantId: String(r.tenant_id),
      actor: String(r.actor),
      action: String(r.action),
      detail: String(r.detail),
      prevHash: String(r.prev_hash),
      entryHash: String(r.entry_hash),
    }));
  }

  verifyChain(): { valid: boolean; count: number; brokenAt?: number; reason?: string } {
    const rows = this.list();
    let expectedPrev = "0".repeat(64);
    for (let i = 0; i < rows.length; i++) {
      const e = rows[i]!;
      if (e.index !== i) {
        return { valid: false, count: rows.length, brokenAt: i, reason: "index_mismatch" };
      }
      if (e.prevHash !== expectedPrev) {
        return { valid: false, count: rows.length, brokenAt: i, reason: "prev_hash_mismatch" };
      }
      const { entryHash, ...base } = e;
      if (hashEntry(base) !== entryHash) {
        return { valid: false, count: rows.length, brokenAt: i, reason: "entry_hash_mismatch" };
      }
      expectedPrev = entryHash;
    }
    return { valid: true, count: rows.length };
  }

  exportJsonl(tenantFilter?: string): string {
    return this.list(tenantFilter)
      .map((e) => JSON.stringify(e))
      .join("\n");
  }

  exportCsv(tenantFilter?: string): string {
    const esc = (v: unknown) => `"${String(v).replaceAll('"', '""')}"`;
    const head = "index,timestamp,tenantId,actor,action,detail,prevHash,entryHash";
    const rows = this.list(tenantFilter).map((e) =>
      [e.index, e.timestamp, e.tenantId, e.actor, e.action, e.detail, e.prevHash, e.entryHash]
        .map(esc)
        .join(","),
    );
    return [head, ...rows].join("\n");
  }

  exportComplianceBundle(tenantFilter?: string): {
    generatedAt: string;
    storage: string;
    chainVerification: ReturnType<PersistentAuditLedger["verifyChain"]>;
    jsonl: string;
    manifestSha256: string;
    entryCount: number;
  } {
    const jsonl = this.exportJsonl(tenantFilter);
    const entryCount = jsonl ? jsonl.split("\n").length : 0;
    const manifestSha256 = createHash("sha256").update(jsonl, "utf8").digest("hex");
    return {
      generatedAt: new Date().toISOString(),
      storage: this.dbPath === ":memory:" ? "sqlite-memory" : "sqlite-wal-0600",
      chainVerification: this.verifyChain(),
      jsonl,
      manifestSha256,
      entryCount,
    };
  }

  close(): void {
    this.db.close();
  }
}
