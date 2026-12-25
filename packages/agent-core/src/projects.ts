import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { PolicyMode } from "./policy-engine.ts";
import { validateHostMountPath } from "../../sandbox-drivers/src/index.ts";

/**
 * Cowork-Compatible Projects Store (`0600` SQLite WAL) (v5.0.0).
 * Groups folder-scoped workspaces, custom instructions, default permission mode,
 * and shared project memory under isolated tenant boundaries.
 */
export interface CoworkProject {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly customInstructions: string;
  readonly folderPath: string | null;
  readonly defaultMode: PolicyMode;
  readonly tenantId: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface SlashCommandSpec {
  readonly command: string;
  readonly label: string;
  readonly description: string;
  readonly category: "deliverable" | "workspace" | "browser" | "security";
  readonly example: string;
}

export const COWORK_SLASH_COMMANDS: readonly SlashCommandSpec[] = [
  { command: "/brief", label: "Workspace Brief", description: "Summarize workspace files into workspace-brief.md", category: "workspace", example: "/brief Summarize key highlights and risks" },
  { command: "/docx", label: "Word Report", description: "Generate a styled corporate .docx document in bubblewrap", category: "deliverable", example: "/docx Q4 Executive Strategy Report" },
  { command: "/xlsx", label: "Excel Spreadsheet", description: "Generate a styled .xlsx workbook with SUM formulas", category: "deliverable", example: "/xlsx Quarterly Metrics & Budget" },
  { command: "/pptx", label: "Slide Deck", description: "Generate a styled 16:9 .pptx presentation", category: "deliverable", example: "/pptx Product Roadmap Overview" },
  { command: "/pdf", label: "PDF Report", description: "Generate a paginated PDF 1.4 deliverable inside sandbox", category: "deliverable", example: "/pdf Security Architecture Brief" },
  { command: "/artifact", label: "HTML Artifact", description: "Package a strict CSP sandboxed interactive HTML artifact", category: "deliverable", example: "/artifact Interactive KPI Dashboard" },
  { command: "/snapshot", label: "Browser Snapshot", description: "Inspect a web page via ephemeral Chrome with SSRF guard", category: "browser", example: "/snapshot https://example.com" },
  { command: "/diff", label: "Unified Diff", description: "Compute a line diff inside the working folder", category: "workspace", example: "/diff Compare before and after drafts" },
  { command: "/eval", label: "Security Evals", description: "Run the 27-case adversarial PI, quarantine & policy suite", category: "security", example: "/eval" },
  { command: "/scan", label: "Plugin Scan", description: "Run static SCAN-01..06 checks on a SKILL.md payload", category: "security", example: "/scan Check weekly-brief skill safety" },
];

export class ProjectStore {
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
      CREATE TABLE IF NOT EXISTS projects (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        custom_instructions TEXT NOT NULL,
        folder_path TEXT,
        default_mode TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_proj_tenant ON projects(tenant_id);
    `);
  }

  create(params: {
    name: string;
    description?: string;
    customInstructions?: string;
    folderPath?: string | null;
    defaultMode?: PolicyMode;
    tenantId?: string;
  }): CoworkProject {
    const name = params.name.trim();
    if (!name || name.length > 80) {
      throw new Error("ERR_PROJECT_INVALID: name must be 1..80 characters.");
    }
    let validatedFolder: string | null = null;
    if (params.folderPath && params.folderPath.trim()) {
      validatedFolder = validateHostMountPath(params.folderPath.trim());
    }
    const now = new Date().toISOString();
    const proj: CoworkProject = {
      id: `prj_${randomBytes(5).toString("hex")}`,
      name,
      description: (params.description ?? "").trim().slice(0, 400),
      customInstructions: (params.customInstructions ?? "").trim().slice(0, 4000),
      folderPath: validatedFolder,
      defaultMode: params.defaultMode ?? "ask",
      tenantId: params.tenantId?.trim() || "default",
      createdAt: now,
      updatedAt: now,
    };
    this.db
      .prepare(
        `INSERT INTO projects (
          id, name, description, custom_instructions, folder_path, default_mode, tenant_id, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        proj.id,
        proj.name,
        proj.description,
        proj.customInstructions,
        proj.folderPath,
        proj.defaultMode,
        proj.tenantId,
        proj.createdAt,
        proj.updatedAt,
      );
    return proj;
  }

  get(id: string): CoworkProject | undefined {
    const row = this.db
      .prepare(`SELECT * FROM projects WHERE id = ?`)
      .get(id) as Record<string, string | null> | undefined;
    return row ? this.mapRow(row) : undefined;
  }

  list(tenantId?: string): CoworkProject[] {
    const rows = tenantId
      ? (this.db
          .prepare(`SELECT * FROM projects WHERE tenant_id = ? ORDER BY updated_at DESC`)
          .all(tenantId) as Array<Record<string, string | null>>)
      : (this.db
          .prepare(`SELECT * FROM projects ORDER BY updated_at DESC`)
          .all() as Array<Record<string, string | null>>);
    return rows.map((r) => this.mapRow(r));
  }

  delete(id: string): boolean {
    const res = this.db.prepare(`DELETE FROM projects WHERE id = ?`).run(id) as { changes: number };
    if (this.dbPath !== ":memory:") this.db.exec("VACUUM;");
    return Number(res.changes) > 0;
  }

  close(): void {
    this.db.close();
  }

  private mapRow(r: Record<string, string | null>): CoworkProject {
    return {
      id: String(r.id),
      name: String(r.name),
      description: String(r.description ?? ""),
      customInstructions: String(r.custom_instructions ?? ""),
      folderPath: r.folder_path ? String(r.folder_path) : null,
      defaultMode: String(r.default_mode) as PolicyMode,
      tenantId: String(r.tenant_id),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }
}
