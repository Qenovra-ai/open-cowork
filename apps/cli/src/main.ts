#!/usr/bin/env -S node --experimental-strip-types --no-warnings=ExperimentalWarning
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { AuditStore } from "../../../packages/audit-otlp/src/index.ts";
import { CredentialVault } from "../../../packages/credential-vault/src/index.ts";
import { MultiKeyLLMRouter, type LLMPoolConfig } from "../../../packages/llm-router/src/index.ts";
import { hashToolSchemas, type MCPToolSchema } from "../../../packages/mcp-broker/src/index.ts";
import { scanPluginDirectory } from "../../../packages/plugin-sdk/src/index.ts";
import { BubblewrapDriver, assertAuthorizedSpawnRPC, resolveSafeFilePath, validateHostMountPath } from "../../../packages/sandbox-drivers/src/index.ts";
import { AgentRuntime } from "../../../packages/agent-core/src/index.ts";
import { startControlPlaneServer } from "./server.ts";

function usage(): void {
  console.log(`OpenCowork v0.3.0-alpha CLI

Usage:
  opencowork doctor
  opencowork sandbox verify
  opencowork keys status [--config <pools.json>]
  opencowork plugin scan <plugin-dir>
  opencowork mcp hash <tools.json>
  opencowork serve [--port 4173] [--db .opencowork/state.sqlite]
  opencowork run --workspace <dir> --config <pools.json> --pool <name> --prompt "<text>" [--mode ro|rw|rw-no-delete] [--max-usd <n>]
  opencowork session list [--db <path>]
  opencowork session delete <sessionId> [--db <path>]
`);
}

function parseFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

async function cmdDoctor(): Promise<number> {
  const driver = new BubblewrapDriver();
  const sbx = driver.healthCheck();
  const proxyBin = resolve("packages/egress-proxy/bin/egress-proxy");
  const goCheck = spawnSync("go", ["version"], { encoding: "utf8" });
  const checks = [
    { name: "node", ok: Number(process.versions.node.split(".")[0]) >= 22, detail: process.version },
    { name: "bubblewrap (Tier 1)", ok: sbx.ok, detail: sbx.ok ? "available" : sbx.reason ?? "missing" },
    { name: "go toolchain", ok: goCheck.status === 0, detail: goCheck.stdout.trim() || "missing" },
    { name: "egress-proxy binary", ok: existsSync(proxyBin), detail: existsSync(proxyBin) ? proxyBin : "not built (run pnpm run build:proxy)" },
  ];
  let allOk = true;
  for (const c of checks) {
    console.log(`${c.ok ? "[PASS]" : "[WARN]"} ${c.name}: ${c.detail}`);
    if (!c.ok && c.name.includes("bubblewrap")) allOk = false;
  }
  return allOk ? 0 : 1;
}

async function cmdSandboxVerify(): Promise<number> {
  const driver = new BubblewrapDriver();
  const tempRoot = mkdtempSync(join(tmpdir(), "ocw-verify-"));
  const wsDir = join(tempRoot, "workspace");
  mkdirSync(wsDir, { recursive: true });
  writeFileSync(join(wsDir, "hello.txt"), "opencowork-ok\n", "utf8");

  try {
    // 1. TEST-SR-01: Zero-root-mount & host path invisibility inside bwrap
    let rootBlocked = false;
    try {
      validateHostMountPath("/");
    } catch {
      rootBlocked = true;
    }
    const session = driver.createSession("verify-01", [
      { label: "ws", hostPath: wsDir, mode: "ro" },
    ]);
    const readRes = await driver.spawn(session, {
      command: "/bin/sh",
      args: ["-c", "cat hello.txt && (ls /root 2>/dev/null || echo NO_HOST_ROOT)"],
    });
    const sr01 = rootBlocked && readRes.stdout.includes("opencowork-ok") && readRes.stdout.includes("NO_HOST_ROOT");

    // 2. TEST-SR-02: Symlink escape blocked
    let sr02 = false;
    try {
      resolveSafeFilePath(session.mounts[0]!, "../outside.txt", "read");
    } catch {
      sr02 = true;
    }

    // 3. TEST-RPC-01: Forbidden caller RPC overrides rejected
    let rpc01 = false;
    try {
      assertAuthorizedSpawnRPC({ command: "id", isResume: true, user: "root" });
    } catch {
      rpc01 = true;
    }

    // 4. Read-only mount enforcement
    const roRes = await driver.spawn(session, {
      command: "/bin/sh",
      args: ["-c", "touch forbidden.txt 2>/dev/null && echo WROTE || echo RO_ENFORCED"],
    });
    const roOk = roRes.stdout.includes("RO_ENFORCED");

    const results = [
      { id: "TEST-SR-01", desc: "Zero host-root mount & workspace isolation", ok: sr01 },
      { id: "TEST-SR-02", desc: "Path traversal / symlink containment", ok: sr02 },
      { id: "TEST-RPC-01", desc: "Forbidden RPC param override rejection", ok: rpc01 },
      { id: "TEST-RO-01", desc: "Read-only bind mount enforced by kernel", ok: roOk },
    ];
    for (const r of results) {
      console.log(`${r.ok ? "[PASS]" : "[FAIL]"} ${r.id}: ${r.desc}`);
    }
    return results.every((r) => r.ok) ? 0 : 1;
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}

async function cmdKeysStatus(args: string[]): Promise<number> {
  const cfgPath = parseFlag(args, "--config");
  if (!cfgPath) {
    console.error("Missing --config <pools.json>");
    return 1;
  }
  const pools = JSON.parse(readFileSync(cfgPath, "utf8")) as LLMPoolConfig[];
  const vault = new CredentialVault();
  const router = new MultiKeyLLMRouter(vault, pools);
  console.log(JSON.stringify(router.getPoolStatus(), null, 2));
  return 0;
}

async function cmdRun(args: string[]): Promise<number> {
  const workspace = parseFlag(args, "--workspace");
  const cfgPath = parseFlag(args, "--config");
  const pool = parseFlag(args, "--pool") ?? "default";
  const prompt = parseFlag(args, "--prompt");
  const mode = (parseFlag(args, "--mode") ?? "rw-no-delete") as "ro" | "rw" | "rw-no-delete";
  const maxUsd = Number(parseFlag(args, "--max-usd") ?? "1.0");
  const dbPath = parseFlag(args, "--db") ?? ".opencowork/state.sqlite";

  if (!workspace || !cfgPath || !prompt) {
    usage();
    return 1;
  }

  const pools = JSON.parse(readFileSync(cfgPath, "utf8")) as LLMPoolConfig[];
  const vault = new CredentialVault();
  const router = new MultiKeyLLMRouter(vault, pools);
  const driver = new BubblewrapDriver();
  const audit = new AuditStore(dbPath, { scrubber: vault.scrubber });
  const sessionId = `sess_${Date.now()}`;

  try {
    const sbxSession = driver.createSession(sessionId, [
      { label: "workspace", hostPath: workspace, mode },
    ]);
    audit.createSession(sessionId, sbxSession.mounts[0]!.hostPath);
    const vk = router.issueVirtualKey({ label: sessionId, maxUsd, maxSteps: 12 });
    const runtime = new AgentRuntime(router, driver, audit);
    const res = await runtime.run({
      sessionId,
      pool,
      prompt,
      workspaceMount: sbxSession.mounts[0]!,
      sandboxSession: sbxSession,
      virtualKey: vk.token,
    });
    console.log(`\n[${res.state}] (${res.turns} turn(s))\n${res.finalText}`);
    return res.state === "completed" ? 0 : 1;
  } finally {
    audit.close();
  }
}

async function cmdSession(args: string[]): Promise<number> {
  const sub = args[0];
  const dbPath = parseFlag(args, "--db") ?? ".opencowork/state.sqlite";
  if (!existsSync(dbPath)) {
    console.log("No session database found at", dbPath);
    return 0;
  }
  const audit = new AuditStore(dbPath);
  try {
    if (sub === "list") {
      console.log(JSON.stringify(audit.listSessions(), null, 2));
      return 0;
    }
    if (sub === "delete" && args[1]) {
      audit.deleteSessionCascade(args[1]);
      console.log(`Purged session ${args[1]} and all child transcripts.`);
      return 0;
    }
    usage();
    return 1;
  } finally {
    audit.close();
  }
}

async function cmdPlugin(args: string[]): Promise<number> {
  if (args[0] !== "scan" || !args[1]) {
    usage();
    return 1;
  }
  const result = scanPluginDirectory(args[1]);
  console.log(JSON.stringify(result, null, 2));
  return result.passed ? 0 : 1;
}

async function cmdMcp(args: string[]): Promise<number> {
  if (args[0] !== "hash" || !args[1]) {
    usage();
    return 1;
  }
  const tools = JSON.parse(readFileSync(args[1], "utf8")) as MCPToolSchema[];
  console.log(hashToolSchemas(tools));
  return 0;
}

async function cmdServe(args: string[]): Promise<number> {
  const port = Number(parseFlag(args, "--port") ?? "4173");
  const dbPath = parseFlag(args, "--db") ?? ".opencowork/state.sqlite";
  const audit = new AuditStore(dbPath);
  const handle = await startControlPlaneServer({ port, audit });
  console.error(`OpenCowork Control Plane listening at ${handle.url}`);
  console.error(`Bearer Token (copy once): ${handle.authToken}`);
  await new Promise<void>((resolveStop) => {
    const shutdown = () => {
      void handle.close().then(() => {
        audit.close();
        resolveStop();
      });
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  });
  return 0;
}

const [, , cmd, ...rest] = process.argv;
let code = 0;
switch (cmd) {
  case "doctor":
    code = await cmdDoctor();
    break;
  case "sandbox":
    code = rest[0] === "verify" ? await cmdSandboxVerify() : 1;
    break;
  case "keys":
    code = rest[0] === "status" ? await cmdKeysStatus(rest.slice(1)) : 1;
    break;
  case "plugin":
    code = await cmdPlugin(rest);
    break;
  case "mcp":
    code = await cmdMcp(rest);
    break;
  case "serve":
    code = await cmdServe(rest);
    break;
  case "run":
    code = await cmdRun(rest);
    break;
  case "session":
    code = await cmdSession(rest);
    break;
  default:
    usage();
    code = cmd ? 1 : 0;
}
process.exit(code);
