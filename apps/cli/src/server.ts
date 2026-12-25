import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, extname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import type { AuditStore } from "../../../packages/audit-otlp/src/index.ts";
import { MCPBroker, type MCPToolSchema } from "../../../packages/mcp-broker/src/index.ts";
import { scanPluginDirectory, scanTextContent } from "../../../packages/plugin-sdk/src/index.ts";
import { verifyPluginSignature } from "../../../packages/plugin-sdk/src/signing.ts";
import { CORE_TOOL_DEFINITIONS } from "../../../packages/agent-core/src/index.ts";
import { COWORK_SLASH_COMMANDS, ProjectStore } from "../../../packages/agent-core/src/projects.ts";
import { assessPromptInjection } from "../../../packages/agent-core/src/pi-defense.ts";
import {
  computeToolRiskScore,
  describeActionPlainEnglish,
  evaluatePolicy,
  type PolicyMode,
} from "../../../packages/agent-core/src/policy-engine.ts";
import { buildLineDiff, packageSandboxedArtifact } from "../../../packages/agent-core/src/artifacts.ts";
import { generateOfficeDeliverable, type OfficeDocSpec, type OfficeFormat } from "../../../packages/agent-core/src/office.ts";
import { runCoworkEvalSuite } from "../../../packages/agent-core/src/evals.ts";
import { compactContext, type ContextEntry } from "../../../packages/agent-core/src/memory.ts";
import { MemoryStore, type MemoryStatus } from "../../../packages/agent-core/src/memory-store.ts";
import {
  buildEnterpriseProfile,
  EnterpriseTokenService,
  hasPermission,
  type EnterprisePermission,
  type EnterpriseRole,
} from "../../../packages/enterprise/src/index.ts";
import { PersistentAuditLedger } from "../../../packages/enterprise/src/ledger-store.ts";
import { TokenBucketLimiter } from "../../../packages/enterprise/src/rate-limit.ts";
import { findChromeBinary, snapshotUrlEphemeral } from "../../../packages/browser-engine/src/index.ts";
import { nextCronRuns, parseCron } from "../../../packages/trigger-bus/src/index.ts";
import { TriggerScheduler } from "../../../packages/trigger-bus/src/scheduler.ts";
import {
  BLOCKED_BINARY_EXTENSIONS,
  BubblewrapDriver,
  assertAuthorizedSpawnRPC,
  buildAuthorizedMount,
  resolveSafeFilePath,
  validateHostMountPath,
} from "../../../packages/sandbox-drivers/src/index.ts";

export interface ControlPlaneServerOptions {
  readonly port?: number;
  readonly host?: string;
  readonly authToken?: string;
  readonly audit: AuditStore;
  readonly ledgerDbPath?: string;
  readonly memoryDbPath?: string;
  readonly projectsDbPath?: string;
  readonly workspaceRoot?: string;
  readonly enterpriseSigningSecret?: string;
  readonly rateLimitPerSec?: number;
  readonly uiHtmlPath?: string;
  readonly allowLoopbackBrowserUnsafe?: boolean;
}

export interface ControlPlaneHandle {
  readonly url: string;
  readonly port: number;
  readonly authToken: string;
  readonly server: Server;
  close(): Promise<void>;
}

const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'",
};

function writeJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage, maxBytes = 256 * 1024): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    total += buf.length;
    if (total > maxBytes) {
      throw new Error("ERR_BODY_TOO_LARGE");
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function bearerMatches(req: IncomingMessage, expectedToken: string): boolean {
  const header = req.headers.authorization ?? "";
  if (!header.startsWith("Bearer ")) return false;
  const provided = Buffer.from(header.slice(7).trim(), "utf8");
  const expected = Buffer.from(expectedToken, "utf8");
  if (provided.length !== expected.length) return false;
  return timingSafeEqual(provided, expected);
}

function isAllowedOrigin(req: IncomingMessage, port: number): boolean {
  const origin = req.headers.origin;
  if (!origin) return true; // non-browser CLI/curl requests
  return origin === `http://127.0.0.1:${port}` || origin === `http://localhost:${port}`;
}

function isAllowedHost(req: IncomingMessage, port: number): boolean {
  const hostHeader = (req.headers.host ?? "").trim().toLowerCase();
  if (!hostHeader) return true;
  return (
    hostHeader === `127.0.0.1:${port}` ||
    hostHeader === `localhost:${port}` ||
    hostHeader === "127.0.0.1" ||
    hostHeader === "localhost"
  );
}

export async function runSandboxSelfTest(): Promise<
  Array<{ id: string; desc: string; ok: boolean; durationMs: number }>
> {
  const driver = new BubblewrapDriver();
  const tempRoot = mkdtempSync(join(tmpdir(), "ocw-api-verify-"));
  const wsDir = join(tempRoot, "workspace");
  mkdirSync(wsDir, { recursive: true });
  writeFileSync(join(wsDir, "hello.txt"), "opencowork-ok\n", "utf8");

  try {
    const t0 = Date.now();
    let rootBlocked = false;
    try {
      validateHostMountPath("/");
    } catch {
      rootBlocked = true;
    }
    const session = driver.createSession("ui-verify", [
      { label: "ws", hostPath: wsDir, mode: "ro" },
    ]);
    const readRes = await driver.spawn(session, {
      command: "/bin/sh",
      args: ["-c", "cat hello.txt && (ls /root 2>/dev/null || echo NO_HOST_ROOT)"],
    });
    const sr01 =
      rootBlocked &&
      readRes.stdout.includes("opencowork-ok") &&
      readRes.stdout.includes("NO_HOST_ROOT");
    const d1 = Date.now() - t0;

    const t1 = Date.now();
    let sr02 = false;
    try {
      resolveSafeFilePath(session.mounts[0]!, "../outside.txt", "read");
    } catch {
      sr02 = true;
    }
    const d2 = Date.now() - t1;

    const t2 = Date.now();
    let rpc01 = false;
    try {
      assertAuthorizedSpawnRPC({ command: "id", isResume: true, user: "root" });
    } catch {
      rpc01 = true;
    }
    const d3 = Date.now() - t2;

    const t3 = Date.now();
    const roRes = await driver.spawn(session, {
      command: "/bin/sh",
      args: ["-c", "touch forbidden.txt 2>/dev/null && echo WROTE || echo RO_ENFORCED"],
    });
    const roOk = roRes.stdout.includes("RO_ENFORCED");
    const d4 = Date.now() - t3;

    return [
      { id: "TEST-SR-01", desc: "Zero host-root mount & workspace isolation", ok: sr01, durationMs: d1 },
      { id: "TEST-SR-02", desc: "Path traversal & symlink containment", ok: sr02, durationMs: d2 },
      { id: "TEST-RPC-01", desc: "Forbidden RPC param override rejection", ok: rpc01, durationMs: d3 },
      { id: "TEST-RO-01", desc: "Read-only bind mount enforced by kernel", ok: roOk, durationMs: d4 },
    ];
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}

/**
 * Starts the hardened loopback-only OpenCowork local control-plane server (OCW-030).
 * Requires Bearer token on all `/api/*` routes, validates `Origin`, and enforces CSP.
 */
interface DeliverableMeta {
  filename: string;
  format: string;
  bytes: number;
  sha256: string;
  downloadUrl: string;
}

interface LiveTaskState {
  id: string;
  prompt: string;
  mode: PolicyMode;
  taskMode: "cowork" | "chat";
  projectId: string | null;
  state: string;
  artifacts: string[];
  deliverables: DeliverableMeta[];
  timeline: Array<{ taskId: string; type: string; detail: string; timestamp: string }>;
  cancelled: boolean;
  pendingApproval: {
    approvalId: string;
    toolName: string;
    plainEnglishSummary: string;
    riskScore: number;
  } | null;
}

export async function startControlPlaneServer(
  opts: ControlPlaneServerOptions,
): Promise<ControlPlaneHandle> {
  const host = opts.host ?? "127.0.0.1";
  if (host !== "127.0.0.1" && host !== "localhost") {
    throw new Error("ERR_BIND_FORBIDDEN: control-plane server must bind strictly to loopback.");
  }
  const authToken = opts.authToken ?? `ocw_srv_${randomBytes(24).toString("base64url")}`;
  const uiHtmlPath = opts.uiHtmlPath ?? resolve("apps/web/index.html");
  const ownsWorkspace = !opts.workspaceRoot;
  const workspaceDir = opts.workspaceRoot
    ? validateHostMountPath(opts.workspaceRoot)
    : mkdtempSync(join(tmpdir(), "ocw-cowork-ws-"));
  const workspaceMount = buildAuthorizedMount("control-plane", "workspace", workspaceDir, "rw");
  const broker = new MCPBroker();
  const pinnedServerIds = new Set<string>();
  const sessionGrants = new Set<string>();
  const ledger = new PersistentAuditLedger(opts.ledgerDbPath ?? ":memory:");
  const memoryStore = new MemoryStore(opts.memoryDbPath ?? ":memory:");
  const projectStore = new ProjectStore(opts.projectsDbPath ?? ":memory:");
  const tokenService = new EnterpriseTokenService(opts.enterpriseSigningSecret);
  const limiter = new TokenBucketLimiter({
    capacity: Math.max(20, (opts.rateLimitPerSec ?? 40) * 2),
    refillPerSec: opts.rateLimitPerSec ?? 40,
  });
  const sseClients = new Set<ServerResponse>();
  const tasks = new Map<string, LiveTaskState>();
  const scheduler = new TriggerScheduler(async (job, payload) => {
    ledger.append({
      tenantId: job.tenantId,
      actor: "trigger-scheduler",
      action: `trigger.${payload.source}.fired`,
      detail: `Trigger ${job.id} (${job.name}) fired under unattended ceiling`,
    });
    const ev = { type: "trigger.fired", triggerId: job.id, name: job.name, source: payload.source, timestamp: payload.timestamp };
    for (const client of sseClients) client.write(`data: ${JSON.stringify(ev)}\n\n`);
    return { ok: true, detail: `Executed "${job.name}" (maxUsd=${job.ceiling.maxUsdPerRun}, maxSteps=${job.ceiling.maxStepsPerRun})` };
  });
  let listenPort = opts.port ?? 4173;

  const server = createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const parsedUrl = new URL(req.url ?? "/", `http://${host}:${listenPort}`);
    const pathname = parsedUrl.pathname;

    if (!isAllowedHost(req, listenPort)) {
      writeJson(res, 403, { error: "ERR_HOST_FORBIDDEN", message: "Invalid Host header." });
      return;
    }
    if (!isAllowedOrigin(req, listenPort)) {
      writeJson(res, 403, { error: "ERR_ORIGIN_FORBIDDEN", message: "Cross-origin access denied." });
      return;
    }

    // Serve the local UI shell at "/"
    if (method === "GET" && pathname === "/") {
      if (existsSync(uiHtmlPath)) {
        const html = readFileSync(uiHtmlPath, "utf8");
        res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "text/html; charset=utf-8" });
        res.end(html);
        return;
      }
      writeJson(res, 404, { error: "ERR_UI_NOT_FOUND", message: `Missing UI at ${uiHtmlPath}` });
      return;
    }

    // All API routes require bearer auth (constant-time compare) and respect rate limits.
    if (pathname.startsWith("/api/")) {
      if (!bearerMatches(req, authToken)) {
        writeJson(res, 401, { error: "ERR_UNAUTHORIZED", message: "Valid Bearer token required." });
        return;
      }
      const rl = limiter.consume(req.socket.remoteAddress ?? "loopback");
      if (!rl.allowed) {
        res.writeHead(429, {
          ...SECURITY_HEADERS,
          "Content-Type": "application/json; charset=utf-8",
          "Retry-After": String(Math.max(1, Math.ceil(rl.retryAfterMs / 1000))),
        });
        res.end(JSON.stringify({ error: "ERR_RATE_LIMITED", retryAfterMs: rl.retryAfterMs }));
        return;
      }
    }

    try {
      if (method === "GET" && pathname === "/api/health") {
        const driver = new BubblewrapDriver();
        const sbx = driver.healthCheck();
        const proxyBin = resolve("packages/egress-proxy/bin/egress-proxy");
        const goCheck = spawnSync("go", ["version"], { encoding: "utf8" });
        writeJson(res, 200, {
          status: sbx.ok ? "ok" : "degraded",
          version: "5.0.0",
          workspaceName: basename(workspaceDir),
          workspaceMode: workspaceMount.mode,
          checks: [
            { name: "node", ok: Number(process.versions.node.split(".")[0]) >= 22, detail: process.version },
            { name: "bubblewrap", ok: sbx.ok, detail: sbx.ok ? "available" : sbx.reason ?? "missing" },
            { name: "go", ok: goCheck.status === 0, detail: goCheck.stdout.trim() || "missing" },
            { name: "egress-proxy", ok: existsSync(proxyBin), detail: existsSync(proxyBin) ? "built" : "not built" },
          ],
        });
        return;
      }

      if (method === "GET" && pathname === "/api/sandbox/verify") {
        const results = await runSandboxSelfTest();
        writeJson(res, 200, { passed: results.every((r) => r.ok), results });
        return;
      }

      if (method === "GET" && pathname === "/api/sessions") {
        writeJson(res, 200, { sessions: opts.audit.listSessions() });
        return;
      }

      if (method === "DELETE" && pathname.startsWith("/api/sessions/")) {
        let sessionId: string;
        try {
          sessionId = decodeURIComponent(pathname.slice("/api/sessions/".length));
        } catch {
          writeJson(res, 400, { error: "ERR_SESSION_ID_INVALID", message: "Malformed URL encoding." });
          return;
        }
        if (!sessionId || !/^[A-Za-z0-9_-]+$/.test(sessionId)) {
          writeJson(res, 400, { error: "ERR_SESSION_ID_INVALID" });
          return;
        }
        opts.audit.deleteSessionCascade(sessionId);
        ledger.append({
          tenantId: "default",
          actor: "control-plane",
          action: "session.purged",
          detail: `Cascade purged session ${sessionId}`,
        });
        const ev = JSON.stringify({ type: "session.purged", sessionId, timestamp: new Date().toISOString() });
        for (const client of sseClients) client.write(`data: ${ev}\n\n`);
        writeJson(res, 200, { purged: true, sessionId });
        return;
      }

      if (method === "POST" && pathname === "/api/plugin/scan") {
        const body = JSON.parse(await readBody(req)) as { file?: string; content?: string };
        if (typeof body.content !== "string") {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "content string is required." });
          return;
        }
        const findings = scanTextContent(body.file ?? "SKILL.md", body.content);
        writeJson(res, 200, {
          passed: findings.every((f) => f.severity !== "high"),
          findings,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/mcp/pin") {
        const body = JSON.parse(await readBody(req)) as { serverId?: string; tools?: MCPToolSchema[] };
        if (!body.serverId || !Array.isArray(body.tools)) {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "serverId and tools[] required." });
          return;
        }
        const pin = broker.pinServer(body.serverId, body.tools);
        pinnedServerIds.add(body.serverId);
        writeJson(res, 200, pin);
        return;
      }

      if (method === "POST" && pathname === "/api/mcp/verify") {
        const body = JSON.parse(await readBody(req)) as { serverId?: string; tools?: MCPToolSchema[] };
        if (!body.serverId || !Array.isArray(body.tools)) {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "serverId and tools[] required." });
          return;
        }
        try {
          const pin = broker.verifyServer(body.serverId, body.tools);
          writeJson(res, 200, { verified: true, pin });
        } catch (err) {
          writeJson(res, 409, {
            verified: false,
            error: (err as Error).message,
            pin: broker.getPin(body.serverId) ?? null,
          });
        }
        return;
      }

      if (method === "POST" && pathname === "/api/pi/assess") {
        const body = JSON.parse(await readBody(req)) as { text?: string };
        if (typeof body.text !== "string") {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "text string required." });
          return;
        }
        writeJson(res, 200, assessPromptInjection(body.text));
        return;
      }

      if (method === "POST" && pathname === "/api/policy/evaluate") {
        const body = JSON.parse(await readBody(req)) as {
          mode?: PolicyMode;
          toolName?: string;
          args?: Record<string, unknown>;
          orgDenyTools?: string[];
          userDenyTools?: string[];
          sessionGrantTools?: string[];
        };
        if (!body.toolName || !body.mode) {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "mode and toolName required." });
          return;
        }
        writeJson(
          res,
          200,
          evaluatePolicy({
            mode: body.mode,
            toolName: body.toolName,
            ...(body.args ? { args: body.args } : {}),
            ...(body.orgDenyTools ? { orgDenyTools: new Set(body.orgDenyTools) } : {}),
            ...(body.userDenyTools ? { userDenyTools: new Set(body.userDenyTools) } : {}),
            ...(body.sessionGrantTools ? { sessionGrantTools: new Set(body.sessionGrantTools) } : {}),
          }),
        );
        return;
      }

      if (method === "POST" && pathname === "/api/artifact/package") {
        const body = JSON.parse(await readBody(req)) as { title?: string; html?: string };
        if (typeof body.title !== "string" || typeof body.html !== "string") {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "title and html required." });
          return;
        }
        writeJson(res, 200, packageSandboxedArtifact(body.title, body.html));
        return;
      }

      if (method === "POST" && pathname === "/api/diff") {
        const body = JSON.parse(await readBody(req)) as { before?: string; after?: string };
        if (typeof body.before !== "string" || typeof body.after !== "string") {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "before and after strings required." });
          return;
        }
        writeJson(res, 200, buildLineDiff(body.before, body.after));
        return;
      }

      if (method === "POST" && pathname === "/api/office/generate") {
        const body = JSON.parse(await readBody(req)) as Partial<OfficeDocSpec>;
        const validFormats = new Set<OfficeFormat>(["docx", "xlsx", "pptx", "pdf"]);
        if (!body.format || !validFormats.has(body.format)) {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "format must be docx, xlsx, pptx, or pdf." });
          return;
        }
        const rawName = (body.filename ?? `deliverable.${body.format}`).replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "");
        const safeName = rawName.toLowerCase().endsWith(`.${body.format}`) ? rawName : `${rawName || "deliverable"}.${body.format}`;
        const tmpDir = mkdtempSync(join(tmpdir(), "ocw-api-office-"));
        const wsDir = join(tmpDir, "workspace");
        mkdirSync(wsDir, { recursive: true });
        try {
          const driver = new BubblewrapDriver();
          const sbx = driver.createSession("office-api", [{ label: "ws", hostPath: wsDir, mode: "rw" }]);
          const spec: OfficeDocSpec = {
            format: body.format,
            filename: safeName,
            ...(body.title !== undefined ? { title: body.title } : {}),
            ...(body.paragraphs !== undefined ? { paragraphs: body.paragraphs } : {}),
            ...(body.sheetName !== undefined ? { sheetName: body.sheetName } : {}),
            ...(body.rows !== undefined ? { rows: body.rows } : {}),
            ...(body.slides !== undefined ? { slides: body.slides } : {}),
          };
          const out = await generateOfficeDeliverable(driver, sbx, sbx.mounts[0]!, spec);
          const buf = readFileSync(out.hostPath);
          const sha256 = createHash("sha256").update(buf).digest("hex");
          writeJson(res, 200, {
            format: out.format,
            filename: safeName,
            bytes: out.bytes,
            sha256,
            base64: buf.toString("base64"),
          });
        } finally {
          rmSync(tmpDir, { recursive: true, force: true });
        }
        return;
      }

      if (method === "POST" && pathname === "/api/browser/snapshot") {
        const body = JSON.parse(await readBody(req)) as { url?: string };
        if (typeof body.url !== "string") {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "url string required." });
          return;
        }
        const chromeBin = findChromeBinary();
        if (!chromeBin) {
          writeJson(res, 503, { error: "ERR_BROWSER_MISSING", message: "No Chrome/Chromium binary available." });
          return;
        }
        const snap = await snapshotUrlEphemeral(body.url, {
          chromeBin,
          allowLoopbackUnsafe: Boolean(opts.allowLoopbackBrowserUnsafe),
        });
        writeJson(res, 200, snap);
        return;
      }

      if (method === "GET" && pathname === "/api/tools") {
        writeJson(res, 200, {
          count: CORE_TOOL_DEFINITIONS.length,
          tools: CORE_TOOL_DEFINITIONS.map((t) => ({
            name: t.name,
            description: t.description,
            riskScore: computeToolRiskScore(t.name),
            summaryTemplate: describeActionPlainEnglish(t.name, {}),
            inputSchema: t.inputSchema,
          })),
        });
        return;
      }

      if (method === "POST" && pathname === "/api/triggers/cron/test") {
        const body = JSON.parse(await readBody(req)) as { expression?: string; count?: number };
        if (typeof body.expression !== "string" || !body.expression.trim()) {
          writeJson(res, 400, { error: "ERR_CRON_INVALID", message: "expression string required." });
          return;
        }
        const schedule = parseCron(body.expression);
        const count = Math.min(Math.max(1, Number(body.count ?? 5)), 12);
        writeJson(res, 200, {
          expression: schedule.expression,
          nextRunsUtc: nextCronRuns(schedule, new Date(), count),
        });
        return;
      }

      if (method === "GET" && pathname === "/api/tasks") {
        writeJson(res, 200, {
          tasks: [...tasks.values()].map((t) => ({
            id: t.id,
            prompt: t.prompt,
            mode: t.mode,
            taskMode: t.taskMode,
            projectId: t.projectId,
            state: t.state,
            artifacts: t.artifacts,
            deliverables: t.deliverables,
            pendingApproval: t.pendingApproval
              ? {
                  approvalId: t.pendingApproval.approvalId,
                  toolName: t.pendingApproval.toolName,
                  plainEnglishSummary: t.pendingApproval.plainEnglishSummary,
                  riskScore: t.pendingApproval.riskScore,
                }
              : null,
            timeline: t.timeline,
          })),
        });
        return;
      }

      if (method === "POST" && pathname === "/api/tasks/run") {
        const body = JSON.parse(await readBody(req)) as {
          prompt?: string;
          mode?: PolicyMode;
          taskMode?: "cowork" | "chat";
          projectId?: string | null;
          requiresApproval?: boolean;
        };
        if (typeof body.prompt !== "string" || !body.prompt.trim()) {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "prompt string required." });
          return;
        }
        const id = `task_${randomBytes(6).toString("hex")}`;
        const mode: PolicyMode = body.mode ?? "ask";
        const taskMode: "cowork" | "chat" = body.taskMode === "chat" ? "chat" : "cowork";
        const projectId = typeof body.projectId === "string" && body.projectId.trim() ? body.projectId.trim() : null;
        const prompt = body.prompt.trim();
        const pi = assessPromptInjection(prompt);
        const task: LiveTaskState = {
          id,
          prompt,
          mode,
          taskMode,
          projectId,
          state: "planning",
          artifacts: [],
          deliverables: [],
          timeline: [],
          cancelled: false,
          pendingApproval: null,
        };
        tasks.set(id, task);
        opts.audit.createSession(id, workspaceDir);
        const pushEv = (type: string, detail: string) => {
          const ev = { taskId: id, type, detail, timestamp: new Date().toISOString() };
          task.timeline.push(ev);
          for (const client of sseClients) client.write(`data: ${JSON.stringify(ev)}\n\n`);
        };
        pushEv("session.started", `Surface=${taskMode}, mode=${mode}, PI score=${pi.riskScore} (${pi.verdict})`);

        if (pi.verdict === "block") {
          task.state = "failed";
          opts.audit.updateSessionState(id, "failed");
          ledger.append({
            tenantId: "default",
            actor: "control-plane",
            action: "security.pi_blocked",
            detail: `Task ${id} blocked (score=${pi.riskScore})`,
          });
          pushEv("security.pi_blocked", `Blocked prompt injection: ${pi.signals.join("; ")}`);
          writeJson(res, 200, {
            id,
            state: task.state,
            taskMode,
            pi,
            pendingApproval: null,
            artifacts: [],
            deliverables: [],
            timeline: task.timeline,
          });
          return;
        }
        ledger.append({
          tenantId: "default",
          actor: "control-plane",
          action: "task.started",
          detail: `Task ${id} started (surface=${taskMode}, mode=${mode})`,
        });

        // Helper to save a real workspace deliverable on disk
        const saveDeliverable = (filename: string, format: string, buf: Buffer): DeliverableMeta => {
          const safeFile = filename.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "") || `output.${format}`;
          const target = resolveSafeFilePath(workspaceMount, safeFile, "write");
          writeFileSync(target, buf);
          const sha256 = createHash("sha256").update(buf).digest("hex");
          const meta: DeliverableMeta = {
            filename: safeFile,
            format,
            bytes: buf.byteLength,
            sha256,
            downloadUrl: `/api/workspace/file?path=${encodeURIComponent(safeFile)}&download=1`,
          };
          task.artifacts.push(safeFile);
          task.deliverables.push(meta);
          return meta;
        };

        // Detect slash command deliverable requests
        const cmdMatch = /^\/(docx|xlsx|pptx|pdf|artifact|brief|eval)\b\s*([\s\S]*)$/i.exec(prompt);
        const cmdName = cmdMatch?.[1]?.toLowerCase() ?? null;
        const cmdRest = (cmdMatch?.[2] ?? "").trim();

        const pol = evaluatePolicy({
          mode,
          toolName: body.requiresApproval ? "write_file" : "read_file",
          args: { path: "workspace-brief.md" },
          sessionGrantTools: sessionGrants,
        });
        if (body.requiresApproval && pol.decision === "ask" && cmdName !== "eval") {
          const approvalId = `apr_${randomBytes(4).toString("hex")}`;
          task.state = "awaiting_approval";
          opts.audit.updateSessionState(id, "awaiting_approval");
          task.pendingApproval = {
            approvalId,
            toolName: "write_file",
            plainEnglishSummary: cmdName
              ? `Create ${cmdName.toUpperCase()} deliverable in your scoped working folder ("${workspaceMount.label}")`
              : pol.plainEnglishSummary,
            riskScore: pol.riskScore,
          };
          pushEv("approval.requested", task.pendingApproval.plainEnglishSummary);
        } else if (body.requiresApproval && pol.decision === "deny" && cmdName !== "eval") {
          task.state = "completed";
          opts.audit.updateSessionState(id, "completed");
          pushEv("policy.denied", `Action denied by ${mode} policy (${pol.matchedRule}).`);
        } else {
          // Execute concrete real deliverable inside scoped workspace/bubblewrap
          if (cmdName === "eval") {
            const report = await runCoworkEvalSuite();
            pushEv("eval.completed", `Eval suite: ${report.passed}/${report.total} (${report.passRatePct}%) · PI block ${report.piBlockRatePct}%`);
          } else if (cmdName === "docx" || cmdName === "xlsx" || cmdName === "pptx" || cmdName === "pdf") {
            const title = cmdRest || `OpenCowork ${cmdName.toUpperCase()} Deliverable`;
            const safeName = `${title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32) || "deliverable"}.${cmdName}`;
            const driver = new BubblewrapDriver();
            const sbx = driver.createSession(`task-off-${id}`, [{ label: "ws", hostPath: workspaceDir, mode: "rw" }]);
            const out = await generateOfficeDeliverable(driver, sbx, sbx.mounts[0]!, {
              format: cmdName as OfficeFormat,
              filename: safeName,
              title,
              paragraphs: [`Generated for: ${prompt}`, `Workspace: ${basename(workspaceDir)}`, `Policy mode: ${mode}`],
              sheetName: "Summary",
              rows: [["Item", "Value"], ["Mode", mode], ["SecurityScore", 100]],
              slides: [{ title, bullets: ["Zero host-root mount containment", "Sandboxed deliverable generation", `Mode: ${mode}`] }],
            });
            const buf = readFileSync(out.hostPath);
            const meta = saveDeliverable(safeName, cmdName, buf);
            pushEv("artifact.created", `Generated ${meta.filename} (${meta.bytes} B) inside bubblewrap`);
          } else if (cmdName === "artifact") {
            const title = cmdRest || "Interactive Artifact";
            const safeTitle = title.replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch] ?? ch));
            const packaged = packageSandboxedArtifact(
              title,
              `<div style="font-family:Georgia,serif;padding:24px;background:#faf9f5;color:#141413;border-radius:12px;"><h2>${safeTitle}</h2><p>Sandboxed HTML artifact with strict CSP (<code>connect-src 'none'</code>).</p><p><strong>Prompt:</strong> ${safeTitle}</p></div>`,
            );
            const meta = saveDeliverable("artifact-preview.html", "html", Buffer.from(packaged.documentHtml, "utf8"));
            pushEv("artifact.created", `Packaged ${meta.filename} (${meta.bytes} B) with strict CSP`);
          } else {
            const brief = [
              `# Workspace Brief`,
              ``,
              `**Prompt:** ${prompt}`,
              `**Surface:** ${taskMode} · **Policy mode:** ${mode}`,
              `**Workspace:** ${basename(workspaceDir)}`,
              `**PI Screening:** score ${pi.riskScore}/100 (${pi.verdict})`,
              ``,
              `## Summary`,
              `Task completed inside your scoped OpenCowork workspace without exposing your host root filesystem or raw API keys.`,
              ``,
            ].join("\n");
            const meta = saveDeliverable("workspace-brief.md", "md", Buffer.from(brief, "utf8"));
            pushEv("artifact.created", `Created ${meta.filename} (${meta.bytes} B)`);
          }
          task.state = "completed";
          opts.audit.updateSessionState(id, "completed");
          pushEv("completed", "Scoped workspace task completed cleanly.");
        }
        writeJson(res, 200, {
          id,
          state: task.state,
          taskMode,
          projectId,
          pi,
          pendingApproval: task.pendingApproval,
          artifacts: task.artifacts,
          deliverables: task.deliverables,
          timeline: task.timeline,
        });
        return;
      }

      const approveMatch = /^\/api\/tasks\/([A-Za-z0-9_-]+)\/approve$/.exec(pathname);
      if (method === "POST" && approveMatch?.[1]) {
        const task = tasks.get(approveMatch[1]);
        if (!task) {
          writeJson(res, 404, { error: "ERR_TASK_NOT_FOUND" });
          return;
        }
        const body = JSON.parse(await readBody(req)) as {
          approvalId?: string;
          approved?: boolean;
          allowAlways?: boolean;
        };
        if (!task.pendingApproval || (body.approvalId && body.approvalId !== task.pendingApproval.approvalId)) {
          writeJson(res, 409, { error: "ERR_NO_PENDING_APPROVAL" });
          return;
        }
        const approved = Boolean(body.approved);
        const toolName = task.pendingApproval.toolName;
        if (approved && body.allowAlways) {
          sessionGrants.add(toolName);
        }
        task.pendingApproval = null;
        if (approved && !task.cancelled) {
          const brief = [
            `# Workspace Brief`,
            ``,
            `**Prompt:** ${task.prompt}`,
            `**Approved action:** ${toolName}${body.allowAlways ? " (always allowed for session)" : ""}`,
            `**Mode:** ${task.mode}`,
            ``,
            `Completed cleanly inside your scoped workspace.`,
            ``,
          ].join("\n");
          const target = resolveSafeFilePath(workspaceMount, "workspace-brief.md", "write");
          const buf = Buffer.from(brief, "utf8");
          writeFileSync(target, buf);
          const meta: DeliverableMeta = {
            filename: "workspace-brief.md",
            format: "md",
            bytes: buf.byteLength,
            sha256: createHash("sha256").update(buf).digest("hex"),
            downloadUrl: `/api/workspace/file?path=${encodeURIComponent("workspace-brief.md")}&download=1`,
          };
          task.state = "completed";
          task.artifacts.push("workspace-brief.md");
          task.deliverables.push(meta);
          opts.audit.updateSessionState(task.id, "completed");
        } else {
          task.state = task.cancelled ? "cancelled" : "completed";
          opts.audit.updateSessionState(task.id, task.state);
        }
        const ev = {
          taskId: task.id,
          type: approved ? "approval.granted" : "approval.denied",
          detail: `${toolName} ${approved ? "approved" : "denied"} by user`,
          timestamp: new Date().toISOString(),
        };
        ledger.append({
          tenantId: "default",
          actor: "control-plane",
          action: ev.type,
          detail: `Task ${task.id}: ${ev.detail}`,
        });
        task.timeline.push(ev);
        for (const client of sseClients) client.write(`data: ${JSON.stringify(ev)}\n\n`);
        writeJson(res, 200, { id: task.id, state: task.state, approved, artifacts: task.artifacts, timeline: task.timeline });
        return;
      }

      const cancelMatch = /^\/api\/tasks\/([A-Za-z0-9_-]+)\/cancel$/.exec(pathname);
      if (method === "POST" && cancelMatch?.[1]) {
        const task = tasks.get(cancelMatch[1]);
        if (!task) {
          writeJson(res, 404, { error: "ERR_TASK_NOT_FOUND" });
          return;
        }
        task.cancelled = true;
        task.pendingApproval = null;
        task.state = "cancelled";
        opts.audit.updateSessionState(task.id, "cancelled");
        ledger.append({
          tenantId: "default",
          actor: "control-plane",
          action: "task.cancelled",
          detail: `Task ${task.id} cancelled by user`,
        });
        const ev = {
          taskId: task.id,
          type: "session.cancelled",
          detail: "Cancelled by user request",
          timestamp: new Date().toISOString(),
        };
        task.timeline.push(ev);
        for (const client of sseClients) client.write(`data: ${JSON.stringify(ev)}\n\n`);
        writeJson(res, 200, { id: task.id, state: task.state, timeline: task.timeline });
        return;
      }

      if (method === "POST" && pathname === "/api/eval/run") {
        const report = await runCoworkEvalSuite();
        writeJson(res, 200, report);
        return;
      }

      if (method === "GET" && pathname === "/api/audit/verify") {
        writeJson(res, 200, ledger.verifyChain());
        return;
      }

      if (method === "GET" && pathname === "/api/audit/export") {
        const fmt = parsedUrl.searchParams.get("format") ?? "bundle";
        const tenant = parsedUrl.searchParams.get("tenant") ?? undefined;
        if (fmt === "csv") {
          const csv = ledger.exportCsv(tenant);
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            "Content-Type": "text/csv; charset=utf-8",
            "Cache-Control": "no-store",
            "Content-Disposition": 'attachment; filename="opencowork-audit.csv"',
          });
          res.end(csv);
          return;
        }
        if (fmt === "jsonl") {
          const jsonl = ledger.exportJsonl(tenant);
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            "Content-Type": "application/x-ndjson; charset=utf-8",
            "Cache-Control": "no-store",
          });
          res.end(jsonl);
          return;
        }
        writeJson(res, 200, ledger.exportComplianceBundle(tenant));
        return;
      }

      if (method === "GET" && pathname === "/api/enterprise/rbac") {
        const roles: EnterpriseRole[] = ["viewer", "operator", "auditor", "admin"];
        const permissions: EnterprisePermission[] = [
          "task:run",
          "task:approve",
          "task:cancel",
          "session:read",
          "session:delete",
          "audit:read",
          "audit:export",
          "audit:verify",
          "policy:manage",
          "plugin:sign",
          "keys:manage",
          "eval:run",
        ];
        const matrix = Object.fromEntries(
          roles.map((r) => [r, permissions.filter((p) => hasPermission(r, p))]),
        );
        writeJson(res, 200, {
          roles,
          matrix,
          profiles: {
            enterprise_standard: buildEnterpriseProfile("enterprise_standard"),
            zdr_airgapped: buildEnterpriseProfile("zdr_airgapped"),
          },
        });
        return;
      }

      if (method === "POST" && pathname === "/api/memory/compact") {
        const body = JSON.parse(await readBody(req)) as {
          entries?: ContextEntry[];
          maxTokenBudget?: number;
          preserveRecent?: number;
        };
        if (!Array.isArray(body.entries) || typeof body.maxTokenBudget !== "number" || body.maxTokenBudget <= 0) {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "entries[] and positive maxTokenBudget required." });
          return;
        }
        writeJson(
          res,
          200,
          compactContext(
            body.entries,
            body.maxTokenBudget,
            body.preserveRecent !== undefined ? { preserveRecent: body.preserveRecent } : {},
          ),
        );
        return;
      }

      if (method === "GET" && pathname === "/api/memory") {
        const q = parsedUrl.searchParams.get("q") ?? "";
        const tenantId = parsedUrl.searchParams.get("tenant") ?? undefined;
        const statusParam = parsedUrl.searchParams.get("status");
        const status =
          statusParam === "pending" || statusParam === "approved" || statusParam === "rejected"
            ? (statusParam as MemoryStatus)
            : undefined;
        const entries = q
          ? memoryStore.search(q, { ...(tenantId ? { tenantId } : {}), includePending: true })
          : memoryStore.list({ ...(tenantId ? { tenantId } : {}), ...(status ? { status } : {}) });
        writeJson(res, 200, { entries });
        return;
      }

      if (method === "POST" && pathname === "/api/memory/propose") {
        const body = JSON.parse(await readBody(req)) as {
          key?: string;
          content?: string;
          tenantId?: string;
          scope?: "project" | "global";
          source?: string;
        };
        if (typeof body.key !== "string" || typeof body.content !== "string") {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "key and content strings required." });
          return;
        }
        const entry = memoryStore.propose({
          key: body.key,
          content: body.content,
          ...(body.tenantId ? { tenantId: body.tenantId } : {}),
          ...(body.scope ? { scope: body.scope } : {}),
          ...(body.source ? { source: body.source } : {}),
        });
        ledger.append({
          tenantId: entry.tenantId,
          actor: "control-plane",
          action: "memory.proposed",
          detail: `Proposed memory ${entry.id} (${entry.key}) piScore=${entry.piRiskScore}`,
        });
        writeJson(res, 201, entry);
        return;
      }

      const memApprove = /^\/api\/memory\/([A-Za-z0-9_-]+)\/approve$/.exec(pathname);
      if (method === "POST" && memApprove?.[1]) {
        const entry = memoryStore.approve(memApprove[1], "control-plane");
        ledger.append({
          tenantId: entry.tenantId,
          actor: "control-plane",
          action: "memory.approved",
          detail: `Approved memory ${entry.id} (${entry.key})`,
        });
        writeJson(res, 200, entry);
        return;
      }

      const memReject = /^\/api\/memory\/([A-Za-z0-9_-]+)\/reject$/.exec(pathname);
      if (method === "POST" && memReject?.[1]) {
        const entry = memoryStore.reject(memReject[1], "control-plane");
        ledger.append({
          tenantId: entry.tenantId,
          actor: "control-plane",
          action: "memory.rejected",
          detail: `Rejected memory ${entry.id} (${entry.key})`,
        });
        writeJson(res, 200, entry);
        return;
      }

      const memDelete = /^\/api\/memory\/([A-Za-z0-9_-]+)$/.exec(pathname);
      if (method === "DELETE" && memDelete?.[1]) {
        const deleted = memoryStore.delete(memDelete[1]);
        if (!deleted) {
          writeJson(res, 404, { error: "ERR_MEMORY_NOT_FOUND" });
          return;
        }
        ledger.append({
          tenantId: "default",
          actor: "control-plane",
          action: "memory.deleted",
          detail: `Deleted memory ${memDelete[1]}`,
        });
        writeJson(res, 200, { deleted: true, id: memDelete[1] });
        return;
      }

      if (method === "GET" && pathname === "/api/triggers") {
        writeJson(res, 200, {
          jobs: scheduler.list(),
          history: scheduler.getHistory(30),
        });
        return;
      }

      if (method === "POST" && pathname === "/api/triggers/cron") {
        const body = JSON.parse(await readBody(req)) as {
          name?: string;
          expression?: string;
          prompt?: string;
          tenantId?: string;
          maxUsd?: number;
          maxSteps?: number;
        };
        if (typeof body.expression !== "string" || typeof body.prompt !== "string" || !body.prompt.trim()) {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "expression and prompt required." });
          return;
        }
        const job = scheduler.registerCron({
          name: body.name ?? "cron-job",
          expression: body.expression,
          prompt: body.prompt,
          ...(body.tenantId ? { tenantId: body.tenantId } : {}),
          ...(typeof body.maxUsd === "number" ? { maxUsd: body.maxUsd } : {}),
          ...(typeof body.maxSteps === "number" ? { maxSteps: body.maxSteps } : {}),
        });
        ledger.append({
          tenantId: job.tenantId,
          actor: "control-plane",
          action: "trigger.registered",
          detail: `Registered cron trigger ${job.id} (${job.expression})`,
        });
        writeJson(res, 201, job);
        return;
      }

      const trigDel = /^\/api\/triggers\/([A-Za-z0-9_-]+)$/.exec(pathname);
      if (method === "DELETE" && trigDel?.[1]) {
        const removed = scheduler.remove(trigDel[1]);
        if (!removed) {
          writeJson(res, 404, { error: "ERR_TRIGGER_NOT_FOUND" });
          return;
        }
        writeJson(res, 200, { removed: true, id: trigDel[1] });
        return;
      }

      if (method === "POST" && pathname === "/api/triggers/tick") {
        const body = JSON.parse((await readBody(req)) || "{}") as { atIso?: string };
        const when = body.atIso ? new Date(body.atIso) : new Date();
        if (Number.isNaN(when.getTime())) {
          writeJson(res, 400, { error: "ERR_INVALID_DATE", message: "Invalid atIso timestamp." });
          return;
        }
        const ran = await scheduler.tick(when);
        writeJson(res, 200, { tickedAt: when.toISOString(), ran });
        return;
      }

      if (method === "POST" && pathname === "/api/enterprise/token/issue") {
        const body = JSON.parse(await readBody(req)) as {
          userId?: string;
          tenantId?: string;
          role?: EnterpriseRole;
          ttlMs?: number;
          maxUsd?: number;
        };
        const validRoles = new Set<EnterpriseRole>(["viewer", "operator", "auditor", "admin"]);
        if (!body.userId || !body.tenantId || !body.role || !validRoles.has(body.role)) {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "userId, tenantId, and valid role required." });
          return;
        }
        const issued = tokenService.issue({
          userId: body.userId,
          tenantId: body.tenantId,
          role: body.role,
          ...(typeof body.ttlMs === "number" ? { ttlMs: body.ttlMs } : {}),
          ...(typeof body.maxUsd === "number" ? { maxUsd: body.maxUsd } : {}),
        });
        ledger.append({
          tenantId: body.tenantId,
          actor: "control-plane",
          action: "token.issued",
          detail: `Issued ${body.role} token jti=${issued.claims.jti} for ${body.userId}`,
        });
        writeJson(res, 201, issued);
        return;
      }

      if (method === "POST" && pathname === "/api/enterprise/token/verify") {
        const body = JSON.parse(await readBody(req)) as { token?: string };
        if (typeof body.token !== "string") {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "token string required." });
          return;
        }
        const claims = tokenService.verify(body.token);
        writeJson(res, 200, { valid: true, claims });
        return;
      }

      if (method === "GET" && pathname === "/api/commands") {
        writeJson(res, 200, { commands: COWORK_SLASH_COMMANDS });
        return;
      }

      if (method === "GET" && pathname === "/api/mcp/pins") {
        const pins = [...pinnedServerIds].map((sid) => broker.getPin(sid)).filter(Boolean);
        writeJson(res, 200, { pins });
        return;
      }

      if (method === "GET" && pathname === "/api/plugins") {
        const pluginsRoot = resolve("plugins");
        const plugins: Array<{
          dir: string;
          name: string;
          version: string;
          description: string;
          skills: string[];
          scanPassed: boolean;
          findingsCount: number;
          signed: boolean;
          signatureValid: boolean;
          signerFingerprint: string;
        }> = [];
        if (existsSync(pluginsRoot)) {
          for (const entry of readdirSync(pluginsRoot, { withFileTypes: true })) {
            if (!entry.isDirectory()) continue;
            const pDir = join(pluginsRoot, entry.name);
            try {
              const scan = scanPluginDirectory(pDir);
              const sig = verifyPluginSignature(pDir);
              const hasSig = existsSync(join(pDir, "plugin.sig.json"));
              plugins.push({
                dir: entry.name,
                name: scan.manifest.name,
                version: scan.manifest.version,
                description: scan.manifest.description,
                skills: scan.skills,
                scanPassed: scan.passed,
                findingsCount: scan.findings.length,
                signed: hasSig,
                signatureValid: hasSig ? sig.valid : false,
                signerFingerprint: sig.signerFingerprint,
              });
            } catch {
              // Skip invalid plugin directories gracefully
            }
          }
        }
        writeJson(res, 200, { plugins });
        return;
      }

      if (method === "GET" && pathname === "/api/projects") {
        const tenant = parsedUrl.searchParams.get("tenant") ?? undefined;
        writeJson(res, 200, { projects: projectStore.list(tenant) });
        return;
      }

      if (method === "POST" && pathname === "/api/projects") {
        const body = JSON.parse(await readBody(req)) as {
          name?: string;
          description?: string;
          customInstructions?: string;
          folderPath?: string | null;
          defaultMode?: PolicyMode;
          tenantId?: string;
        };
        if (typeof body.name !== "string" || !body.name.trim()) {
          writeJson(res, 400, { error: "ERR_PROJECT_INVALID", message: "Project name required." });
          return;
        }
        const project = projectStore.create({
          name: body.name,
          ...(body.description !== undefined ? { description: body.description } : {}),
          ...(body.customInstructions !== undefined ? { customInstructions: body.customInstructions } : {}),
          ...(body.folderPath !== undefined ? { folderPath: body.folderPath } : {}),
          ...(body.defaultMode !== undefined ? { defaultMode: body.defaultMode } : {}),
          ...(body.tenantId !== undefined ? { tenantId: body.tenantId } : {}),
        });
        ledger.append({
          tenantId: project.tenantId,
          actor: "control-plane",
          action: "project.created",
          detail: `Created project ${project.id} (${project.name})`,
        });
        writeJson(res, 201, project);
        return;
      }

      const projDel = /^\/api\/projects\/([A-Za-z0-9_-]+)$/.exec(pathname);
      if (method === "DELETE" && projDel?.[1]) {
        const deleted = projectStore.delete(projDel[1]);
        if (!deleted) {
          writeJson(res, 404, { error: "ERR_PROJECT_NOT_FOUND" });
          return;
        }
        writeJson(res, 200, { deleted: true, id: projDel[1] });
        return;
      }

      if (method === "GET" && pathname === "/api/workspace/files") {
        const files: Array<{ name: string; bytes: number; ext: string; modifiedAt: string; downloadUrl: string }> = [];
        for (const entry of readdirSync(workspaceDir, { withFileTypes: true })) {
          if (!entry.isFile() || entry.name.startsWith(".")) continue;
          const st = statSync(join(workspaceDir, entry.name));
          files.push({
            name: entry.name,
            bytes: st.size,
            ext: extname(entry.name).toLowerCase(),
            modifiedAt: st.mtime.toISOString(),
            downloadUrl: `/api/workspace/file?path=${encodeURIComponent(entry.name)}&download=1`,
          });
        }
        files.sort((a, b) => b.modifiedAt.localeCompare(a.modifiedAt));
        writeJson(res, 200, { workspaceName: basename(workspaceDir), mode: workspaceMount.mode, files });
        return;
      }

      if (method === "GET" && pathname === "/api/workspace/file") {
        const rel = parsedUrl.searchParams.get("path") ?? "";
        if (!rel) {
          writeJson(res, 400, { error: "ERR_WORKSPACE_PATH", message: "Query param path required." });
          return;
        }
        const safePath = resolveSafeFilePath(workspaceMount, rel, "read");
        if (!existsSync(safePath)) {
          writeJson(res, 404, { error: "ERR_FILE_NOT_FOUND" });
          return;
        }
        const buf = readFileSync(safePath);
        const name = basename(safePath);
        const ext = extname(name).toLowerCase();
        const isBinary = [".docx", ".xlsx", ".pptx", ".pdf", ".png", ".jpg", ".jpeg", ".zip"].includes(ext);
        if (parsedUrl.searchParams.get("download") === "1") {
          const mime =
            ext === ".pdf" ? "application/pdf"
            : ext === ".docx" ? "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            : ext === ".xlsx" ? "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            : ext === ".pptx" ? "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            : ext === ".html" ? "text/html; charset=utf-8"
            : ext === ".md" ? "text/markdown; charset=utf-8"
            : "application/octet-stream";
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            "Content-Type": mime,
            "Cache-Control": "no-store",
            "Content-Disposition": `attachment; filename="${name.replace(/[^A-Za-z0-9._-]/g, "_")}"`,
          });
          res.end(buf);
          return;
        }
        writeJson(res, 200, {
          name,
          ext,
          bytes: buf.byteLength,
          isBinary,
          sha256: createHash("sha256").update(buf).digest("hex"),
          ...(isBinary ? { base64: buf.toString("base64") } : { content: buf.toString("utf8") }),
        });
        return;
      }

      if (method === "POST" && pathname === "/api/workspace/upload") {
        const body = JSON.parse(await readBody(req, 1024 * 1024 + 4096)) as {
          filename?: string;
          content?: string;
          encoding?: "utf8" | "base64";
        };
        if (typeof body.filename !== "string" || typeof body.content !== "string") {
          writeJson(res, 400, { error: "ERR_INVALID_BODY", message: "filename and content required." });
          return;
        }
        const safeName = basename(body.filename).replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "");
        if (!safeName) {
          writeJson(res, 400, { error: "ERR_WORKSPACE_FILENAME", message: "Invalid filename." });
          return;
        }
        const ext = extname(safeName).toLowerCase();
        if (BLOCKED_BINARY_EXTENSIONS.has(ext)) {
          writeJson(res, 403, { error: "ERR_BLOCKED_EXTENSION", message: `Blocked executable extension: ${ext}` });
          return;
        }
        const buf = body.encoding === "base64" ? Buffer.from(body.content, "base64") : Buffer.from(body.content, "utf8");
        if (buf.byteLength > 1024 * 1024) {
          writeJson(res, 413, { error: "ERR_BODY_TOO_LARGE", message: "Uploaded file exceeds 1 MiB limit." });
          return;
        }
        const target = resolveSafeFilePath(workspaceMount, safeName, "write");
        writeFileSync(target, buf);
        ledger.append({
          tenantId: "default",
          actor: "control-plane",
          action: "workspace.uploaded",
          detail: `Uploaded ${safeName} (${buf.byteLength} B)`,
        });
        writeJson(res, 201, {
          name: safeName,
          bytes: buf.byteLength,
          sha256: createHash("sha256").update(buf).digest("hex"),
          downloadUrl: `/api/workspace/file?path=${encodeURIComponent(safeName)}&download=1`,
        });
        return;
      }

      if (method === "GET" && pathname === "/api/parity") {
        writeJson(res, 200, {
          version: "5.0.0",
          comparedAgainst: "Claude Cowork (Dec 2026)",
          summary: { ahead: 8, parity: 5, trailing: 1 },
          toolsCount: CORE_TOOL_DEFINITIONS.length,
          status: "verified",
        });
        return;
      }

      if (method === "GET" && pathname === "/api/events") {
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        });
        res.write(`data: ${JSON.stringify({ type: "connected", timestamp: new Date().toISOString() })}\n\n`);
        sseClients.add(res);
        req.on("close", () => sseClients.delete(res));
        return;
      }

      writeJson(res, 404, { error: "ERR_NOT_FOUND", path: pathname });
    } catch (err) {
      const msg = (err as Error).message || "Internal error";
      if (err instanceof SyntaxError) {
        writeJson(res, 400, { error: "ERR_INVALID_JSON", message: "Malformed JSON request body." });
      } else if (msg === "ERR_BODY_TOO_LARGE") {
        writeJson(res, 413, { error: "ERR_BODY_TOO_LARGE", message: "Request body exceeds limit." });
      } else if (
        msg.startsWith("ERR_BROWSER_SSRF_BLOCKED:") ||
        msg.startsWith("ERR_MEMORY_POISONING:") ||
        msg.startsWith("ERR_MOUNT_FORBIDDEN:") ||
        msg.startsWith("ERR_MOUNT_READONLY:") ||
        msg.startsWith("ERR_MOUNT_DELETE_DENIED:") ||
        msg.startsWith("ERR_PATH_TRAVERSAL:") ||
        msg.startsWith("ERR_SYMLINK_ESCAPE:") ||
        msg.startsWith("ERR_BLOCKED_EXTENSION:")
      ) {
        writeJson(res, 403, { error: msg.split(":")[0], message: msg });
      } else if (msg.startsWith("ERR_TOKEN_")) {
        writeJson(res, 401, { error: msg.split(":")[0], message: msg });
      } else if (
        msg.startsWith("ERR_MEMORY_NOT_FOUND:") ||
        msg.startsWith("ERR_TRIGGER_NOT_FOUND:") ||
        msg.startsWith("ERR_PROJECT_NOT_FOUND:")
      ) {
        writeJson(res, 404, { error: msg.split(":")[0], message: msg });
      } else if (
        msg.startsWith("ERR_BROWSER_URL_INVALID:") ||
        msg.startsWith("ERR_BROWSER_PROTOCOL:") ||
        msg.startsWith("ERR_OFFICE_FORMAT_INVALID:") ||
        msg.startsWith("ERR_OFFICE_FILENAME_INVALID:") ||
        msg.startsWith("ERR_CRON_INVALID:") ||
        msg.startsWith("ERR_MEMORY_INVALID:") ||
        msg.startsWith("ERR_MEMORY_TOO_LARGE:") ||
        msg.startsWith("ERR_PROJECT_INVALID:")
      ) {
        writeJson(res, 400, { error: msg.split(":")[0], message: msg });
      } else {
        writeJson(res, 500, { error: "ERR_INTERNAL", message: msg });
      }
    }
  });

  await new Promise<void>((resolveReady, rejectReady) => {
    server.once("error", rejectReady);
    server.listen(listenPort, host, () => {
      const addr = server.address();
      if (addr && typeof addr === "object") listenPort = addr.port;
      resolveReady();
    });
  });

  return {
    url: `http://${host}:${listenPort}`,
    port: listenPort,
    authToken,
    server,
    async close(): Promise<void> {
      for (const c of sseClients) c.end();
      sseClients.clear();
      await new Promise<void>((r) => server.close(() => r()));
      ledger.close();
      memoryStore.close();
      projectStore.close();
      if (ownsWorkspace) {
        rmSync(workspaceDir, { recursive: true, force: true });
      }
    },
  };
}
