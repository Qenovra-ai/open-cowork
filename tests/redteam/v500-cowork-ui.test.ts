import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { AuditStore } from "../../packages/audit-otlp/src/index.ts";
import { ProjectStore, COWORK_SLASH_COMMANDS } from "../../packages/agent-core/src/projects.ts";
import { startControlPlaneServer } from "../../apps/cli/src/server.ts";

test("V5-UI-01: 3-pane Cowork Desktop UI has warm editorial shell, all views, zero CDN & zero inline onclick", () => {
  const html = readFileSync(resolve("apps/web/index.html"), "utf8");
  for (const marker of [
    "v5.",
    "backdrop-filter",
    "New task",
    'data-surface="cowork"',
    'data-surface="chat"',
    'data-nav="projects"',
    'data-nav="scheduled"',
    'data-nav="customize"',
    'data-nav="memory"',
    'data-nav="settings"',
    "What can I help you get done?",
    "slashMenu",
    "Working Folder",
    "Allow once",
    "Always allow",
    "data-theme",
  ]) {
    assert.ok(html.includes(marker), `Missing UI marker: ${marker}`);
  }
  assert.doesNotMatch(html, /\bonclick=/i);
  assert.doesNotMatch(html, /<(script|link)[^>]+(?:src|href)=["']https?:\/\//i);
});

test("V5-PROJ-01: 0600 SQLite ProjectStore validates mount paths, scopes tenants & persists cleanly", () => {
  const dir = mkdtempSync(join(tmpdir(), "ocw-v5-proj-"));
  const dbPath = join(dir, "projects.sqlite");
  const wsDir = join(dir, "workspace");
  mkdirSync(wsDir, { recursive: true });
  const store = new ProjectStore(dbPath);
  try {
    assert.equal(statSync(dbPath).mode & 0o777, 0o600);
    assert.throws(() => store.create({ name: "Bad", folderPath: "/" }), /ERR_MOUNT_FORBIDDEN|ERR_MOUNT/);

    const p = store.create({
      name: "Q4 Strategy",
      description: "Quarterly exec pack",
      customInstructions: "Use concise bullets.",
      folderPath: wsDir,
      defaultMode: "auto-safe",
      tenantId: "acme",
    });
    assert.equal(store.list("acme").length, 1);
    assert.equal(store.list("other").length, 0);
    assert.equal(store.get(p.id)?.name, "Q4 Strategy");
    assert.equal(store.delete(p.id), true);
    assert.equal(store.get(p.id), undefined);
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("V5-API-01: Cowork workspace files, uploads, slash deliverables, allowAlways, projects, plugins & MCP pins", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ocw-v5-api-"));
  const wsDir = join(dir, "ws");
  mkdirSync(wsDir, { recursive: true });
  const audit = new AuditStore(join(dir, "audit.sqlite"));
  const srv = await startControlPlaneServer({
    port: 0,
    audit,
    workspaceRoot: wsDir,
    projectsDbPath: join(dir, "projects.sqlite"),
    uiHtmlPath: resolve("apps/web/index.html"),
  });

  try {
    const h = { Authorization: `Bearer ${srv.authToken}`, "Content-Type": "application/json" };

    // Version check
    const health = (await (await fetch(`${srv.url}/api/health`, { headers: h })).json()) as {
      version: string;
      workspaceName: string;
    };
    assert.match(health.version, /^5\./);
    assert.equal(health.workspaceName, "ws");

    // Commands & plugins discovery
    const cmds = (await (await fetch(`${srv.url}/api/commands`, { headers: h })).json()) as {
      commands: Array<{ command: string }>;
    };
    assert.equal(cmds.commands.length, COWORK_SLASH_COMMANDS.length);

    const plugs = (await (await fetch(`${srv.url}/api/plugins`, { headers: h })).json()) as {
      plugins: Array<{ name: string; scanPassed: boolean }>;
    };
    assert.ok(plugs.plugins.some((p) => p.name === "weekly-brief" && p.scanPassed));

    // MCP pin tracking
    await fetch(`${srv.url}/api/mcp/pin`, {
      method: "POST",
      headers: h,
      body: JSON.stringify({ serverId: "docs_srv", tools: [{ name: "find", description: "Find", inputSchema: { type: "object" } }] }),
    });
    const pins = (await (await fetch(`${srv.url}/api/mcp/pins`, { headers: h })).json()) as {
      pins: Array<{ serverId: string }>;
    };
    assert.ok(pins.pins.some((p) => p.serverId === "docs_srv"));

    // Projects CRUD
    const prjRes = await fetch(`${srv.url}/api/projects`, {
      method: "POST",
      headers: h,
      body: JSON.stringify({ name: "Finance Pack", defaultMode: "ask" }),
    });
    assert.equal(prjRes.status, 201);
    const prj = (await prjRes.json()) as { id: string };

    // Workspace upload blocks executable extension & accepts markdown
    const exeBlock = await fetch(`${srv.url}/api/workspace/upload`, {
      method: "POST",
      headers: h,
      body: JSON.stringify({ filename: "bad.exe", content: "MZ" }),
    });
    assert.equal(exeBlock.status, 403);

    const mdUp = await fetch(`${srv.url}/api/workspace/upload`, {
      method: "POST",
      headers: h,
      body: JSON.stringify({ filename: "notes.md", content: "# Notes\nQ4 up 18%" }),
    });
    assert.equal(mdUp.status, 201);

    // Path traversal blocked
    const trav = await fetch(`${srv.url}/api/workspace/file?path=${encodeURIComponent("../../etc/passwd")}`, {
      headers: h,
    });
    assert.equal(trav.status, 403);

    // Slash command /xlsx executes real bubblewrap generation and saves file
    const xlsxTask = (await (
      await fetch(`${srv.url}/api/tasks/run`, {
        method: "POST",
        headers: h,
        body: JSON.stringify({ prompt: "/xlsx Revenue Metrics", mode: "auto-safe", taskMode: "cowork", projectId: prj.id }),
      })
    ).json()) as { state: string; deliverables: Array<{ filename: string; format: string; bytes: number }> };
    assert.equal(xlsxTask.state, "completed");
    assert.equal(xlsxTask.deliverables[0]?.format, "xlsx");
    assert.ok((xlsxTask.deliverables[0]?.bytes ?? 0) > 500);

    // Slash command /artifact packages strict CSP HTML
    const artTask = (await (
      await fetch(`${srv.url}/api/tasks/run`, {
        method: "POST",
        headers: h,
        body: JSON.stringify({ prompt: "/artifact Live KPI", mode: "auto-safe", taskMode: "cowork" }),
      })
    ).json()) as { deliverables: Array<{ filename: string; format: string }> };
    assert.equal(artTask.deliverables[0]?.format, "html");

    // Verify files listed in working folder
    const filesRes = (await (await fetch(`${srv.url}/api/workspace/files`, { headers: h })).json()) as {
      files: Array<{ name: string }>;
    };
    assert.ok(filesRes.files.some((f) => f.name === "notes.md"));
    assert.ok(filesRes.files.some((f) => f.name.endsWith(".xlsx")));
    assert.ok(filesRes.files.some((f) => f.name === "artifact-preview.html"));

    // Allow once -> Always allow grants write_file for the session
    const ask1 = (await (
      await fetch(`${srv.url}/api/tasks/run`, {
        method: "POST",
        headers: h,
        body: JSON.stringify({ prompt: "Write summary", mode: "ask", requiresApproval: true }),
      })
    ).json()) as { id: string; state: string; pendingApproval: { approvalId: string } | null };
    assert.equal(ask1.state, "awaiting_approval");
    assert.ok(ask1.pendingApproval);

    const granted = (await (
      await fetch(`${srv.url}/api/tasks/${ask1.id}/approve`, {
        method: "POST",
        headers: h,
        body: JSON.stringify({ approvalId: ask1.pendingApproval.approvalId, approved: true, allowAlways: true }),
      })
    ).json()) as { state: string };
    assert.equal(granted.state, "completed");

    // Next ask-mode write skips approval prompt because session grant is active
    const ask2 = (await (
      await fetch(`${srv.url}/api/tasks/run`, {
        method: "POST",
        headers: h,
        body: JSON.stringify({ prompt: "Write follow-up", mode: "ask", requiresApproval: true }),
      })
    ).json()) as { state: string; pendingApproval: unknown };
    assert.equal(ask2.state, "completed");
    assert.equal(ask2.pendingApproval, null);
  } finally {
    await srv.close();
    audit.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
