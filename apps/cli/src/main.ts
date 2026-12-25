#!/usr/bin/env -S node --experimental-strip-types --no-warnings=ExperimentalWarning
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { AuditStore } from "../../../packages/audit-otlp/src/index.ts";
import { CredentialVault } from "../../../packages/credential-vault/src/index.ts";
import { MultiKeyLLMRouter, type LLMPoolConfig } from "../../../packages/llm-router/src/index.ts";
import { hashToolSchemas, type MCPToolSchema } from "../../../packages/mcp-broker/src/index.ts";
import { MCPStdioClient } from "../../../packages/mcp-broker/src/stdio-client.ts";
import { scanPluginDirectory } from "../../../packages/plugin-sdk/src/index.ts";
import {
  generatePluginKeyPair,
  signPluginDirectory,
  verifyPluginSignature,
} from "../../../packages/plugin-sdk/src/signing.ts";
import { runCoworkEvalSuite } from "../../../packages/agent-core/src/evals.ts";
import { MemoryStore } from "../../../packages/agent-core/src/memory-store.ts";
import { PersistentAuditLedger } from "../../../packages/enterprise/src/ledger-store.ts";
import {
  BubblewrapDriver,
  assertAuthorizedSpawnRPC,
  resolveSafeFilePath,
  startProxyBridge,
  validateHostMountPath,
  type ProxyBridgeHandle,
} from "../../../packages/sandbox-drivers/src/index.ts";
import { AgentRuntime } from "../../../packages/agent-core/src/index.ts";
import { startControlPlaneServer } from "./server.ts";

function usage(): void {
  console.log(`OpenCowork v5.1.0 CLI

Usage:
  opencowork doctor
  opencowork init [--dir .opencowork]
  opencowork sandbox verify
  opencowork eval
  opencowork keys status [--config <pools.json>]
  opencowork plugin scan <plugin-dir>
  opencowork plugin keygen --out <dir>
  opencowork plugin sign <plugin-dir> --key <private.pem> --pub <public.pem>
  opencowork plugin verify <plugin-dir> [--trust <fingerprint>]
  opencowork mcp hash <tools.json>
  opencowork mcp probe <command> [args...] [--pin <sha256>] [--workspace <dir>] [--bwrap]
  opencowork ledger verify [--db .opencowork/ledger.sqlite]
  opencowork memory list [--db .opencowork/memory.sqlite]
  opencowork memory search <query> [--db .opencowork/memory.sqlite]
  opencowork serve [--port 4173] [--db .opencowork/state.sqlite] [--ledger .opencowork/ledger.sqlite] [--memory .opencowork/memory.sqlite] [--projects .opencowork/projects.sqlite] [--workspace <dir>]
  opencowork run --workspace <dir> --config <pools.json> --pool <name> --prompt "<text>" [--policy <policy.json>] [--mode ro|rw|rw-no-delete] [--max-usd <n>]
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

async function getFreeLoopbackPort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((r) => probe.listen(0, "127.0.0.1", r));
  const port = (probe.address() as AddressInfo).port;
  await new Promise<void>((r) => probe.close(() => r()));
  return port;
}

async function cmdRun(args: string[]): Promise<number> {
  const workspace = parseFlag(args, "--workspace");
  const cfgPath = parseFlag(args, "--config");
  const pool = parseFlag(args, "--pool") ?? "default";
  const prompt = parseFlag(args, "--prompt");
  const policyPath = parseFlag(args, "--policy");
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

  let proxyProc: ChildProcess | undefined;
  let bridge: ProxyBridgeHandle | undefined;
  let proxyTmpDir: string | undefined;

  try {
    let proxyOptions: { proxySocketPath?: string; caCertPath?: string } = {};
    if (policyPath) {
      const proxyBin = resolve("packages/egress-proxy/bin/egress-proxy");
      if (!existsSync(proxyBin)) {
        throw new Error(`ERR_PROXY_MISSING: build Go proxy first (pnpm run build:proxy).`);
      }
      proxyTmpDir = mkdtempSync(join(tmpdir(), "ocw-proxy-"));
      const caPath = join(proxyTmpDir, "ca.pem");
      const sockPath = join(proxyTmpDir, "proxy.sock");
      const proxyPort = await getFreeLoopbackPort();
      proxyProc = spawn(
        proxyBin,
        ["-addr", `127.0.0.1:${proxyPort}`, "-policy", resolve(policyPath), "-ca-out", caPath],
        { stdio: ["ignore", "pipe", "pipe"] },
      );
      await new Promise<void>((resolveReady, rejectReady) => {
        const timer = setTimeout(() => rejectReady(new Error("Go egress-proxy startup timeout")), 5000);
        proxyProc!.stderr?.on("data", (chunk: Buffer) => {
          if (chunk.toString("utf8").includes("listening")) {
            clearTimeout(timer);
            resolveReady();
          }
        });
        proxyProc!.on("exit", (code) => {
          clearTimeout(timer);
          rejectReady(new Error(`Go egress-proxy exited early (${code})`));
        });
      });
      bridge = await startProxyBridge(sockPath, "127.0.0.1", proxyPort);
      proxyOptions = { proxySocketPath: sockPath, caCertPath: caPath };
    }

    const sbxSession = driver.createSession(
      sessionId,
      [{ label: "workspace", hostPath: workspace, mode }],
      proxyOptions,
    );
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
    if (bridge) await bridge.close();
    if (proxyProc) proxyProc.kill("SIGTERM");
    if (proxyTmpDir) rmSync(proxyTmpDir, { recursive: true, force: true });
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

async function cmdEval(): Promise<number> {
  const report = await runCoworkEvalSuite();
  console.log(JSON.stringify(report, null, 2));
  return report.failed === 0 ? 0 : 1;
}

async function cmdPlugin(args: string[]): Promise<number> {
  const sub = args[0];
  if (sub === "scan" && args[1]) {
    const result = scanPluginDirectory(args[1]);
    console.log(JSON.stringify(result, null, 2));
    return result.passed ? 0 : 1;
  }
  if (sub === "keygen") {
    const outDir = resolve(parseFlag(args, "--out") ?? ".opencowork/keys");
    mkdirSync(outDir, { recursive: true, mode: 0o700 });
    const kp = generatePluginKeyPair();
    const pubPath = join(outDir, "plugin-signing.pub.pem");
    const privPath = join(outDir, "plugin-signing.key.pem");
    writeFileSync(pubPath, kp.publicKeyPem, { encoding: "utf8", mode: 0o644 });
    writeFileSync(privPath, kp.privateKeyPem, { encoding: "utf8", mode: 0o600 });
    console.log(JSON.stringify({ fingerprint: kp.fingerprint, publicKey: pubPath, privateKey: privPath }, null, 2));
    return 0;
  }
  if (sub === "sign" && args[1]) {
    const privPath = parseFlag(args, "--key");
    const pubPath = parseFlag(args, "--pub");
    if (!privPath || !pubPath) {
      console.error("Missing --key <private.pem> --pub <public.pem>");
      return 1;
    }
    const env = signPluginDirectory(args[1], readFileSync(privPath, "utf8"), readFileSync(pubPath, "utf8"));
    console.log(JSON.stringify({ signed: true, signerFingerprint: env.signerFingerprint, files: Object.keys(env.files).length }, null, 2));
    return 0;
  }
  if (sub === "verify" && args[1]) {
    const trust = parseFlag(args, "--trust");
    const res = verifyPluginSignature(args[1], trust ? { trustedFingerprints: [trust] } : {});
    console.log(JSON.stringify(res, null, 2));
    return res.valid ? 0 : 1;
  }
  usage();
  return 1;
}

async function cmdMcp(args: string[]): Promise<number> {
  if (args[0] === "hash" && args[1]) {
    const tools = JSON.parse(readFileSync(args[1], "utf8")) as MCPToolSchema[];
    console.log(hashToolSchemas(tools));
    return 0;
  }
  if (args[0] === "probe" && args[1]) {
    const expectedHash = parseFlag(args, "--pin");
    const ws = parseFlag(args, "--workspace");
    const useBwrap = args.includes("--bwrap");
    const cmdArgs: string[] = [];
    for (let i = 2; i < args.length; i++) {
      const a = args[i]!;
      if (a === "--pin" || a === "--workspace") {
        i += 1;
        continue;
      }
      if (a === "--bwrap") continue;
      cmdArgs.push(a);
    }
    const client = new MCPStdioClient({
      serverId: "cli-probe",
      command: args[1],
      args: cmdArgs,
      useBubblewrap: useBwrap,
      ...(ws ? { workspacePath: resolve(ws) } : {}),
      ...(expectedHash ? { expectedSchemaHash: expectedHash } : {}),
    });
    try {
      const info = await client.connect();
      console.log(JSON.stringify({ ok: true, schemaHash: info.schemaHash, tools: info.tools }, null, 2));
      return 0;
    } finally {
      await client.close();
    }
  }
  usage();
  return 1;
}

async function cmdLedger(args: string[]): Promise<number> {
  if (args[0] !== "verify") {
    usage();
    return 1;
  }
  const dbPath = parseFlag(args, "--db") ?? ".opencowork/ledger.sqlite";
  if (!existsSync(dbPath)) {
    console.log(JSON.stringify({ valid: true, count: 0, note: `No ledger found at ${dbPath}` }, null, 2));
    return 0;
  }
  const ledger = new PersistentAuditLedger(dbPath);
  try {
    const ver = ledger.verifyChain();
    console.log(JSON.stringify(ver, null, 2));
    return ver.valid ? 0 : 1;
  } finally {
    ledger.close();
  }
}

async function cmdMemory(args: string[]): Promise<number> {
  const sub = args[0];
  const dbPath = parseFlag(args, "--db") ?? ".opencowork/memory.sqlite";
  if (!existsSync(dbPath)) {
    console.log(JSON.stringify({ entries: [], note: `No memory store found at ${dbPath}` }, null, 2));
    return 0;
  }
  const store = new MemoryStore(dbPath);
  try {
    if (sub === "list") {
      console.log(JSON.stringify({ entries: store.list() }, null, 2));
      return 0;
    }
    if (sub === "search" && args[1]) {
      console.log(JSON.stringify({ entries: store.search(args[1], { includePending: true }) }, null, 2));
      return 0;
    }
    usage();
    return 1;
  } finally {
    store.close();
  }
}

async function cmdServe(args: string[]): Promise<number> {
  const port = Number(parseFlag(args, "--port") ?? "4173");
  const dbPath = parseFlag(args, "--db") ?? ".opencowork/state.sqlite";
  const ledgerDbPath = parseFlag(args, "--ledger") ?? ".opencowork/ledger.sqlite";
  const memoryDbPath = parseFlag(args, "--memory") ?? ".opencowork/memory.sqlite";
  const projectsDbPath = parseFlag(args, "--projects") ?? ".opencowork/projects.sqlite";
  const workspaceRoot = parseFlag(args, "--workspace");
  const audit = new AuditStore(dbPath);
  const handle = await startControlPlaneServer({
    port,
    audit,
    ledgerDbPath,
    memoryDbPath,
    projectsDbPath,
    ...(workspaceRoot ? { workspaceRoot: resolve(workspaceRoot) } : {}),
  });
  console.error(`OpenCowork v5.1.0 Control Plane listening at ${handle.url}`);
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

async function cmdInit(args: string[]): Promise<number> {
  const targetDir = resolve(parseFlag(args, "--dir") ?? ".opencowork");
  mkdirSync(targetDir, { recursive: true, mode: 0o700 });

  const poolsExample = [
    {
      name: "reasoning",
      strategy: "priority-failover",
      cooldownBaseMs: 15000,
      keys: [
        {
          id: "anthropic_primary",
          provider: "anthropic",
          baseUrl: "https://api.anthropic.com",
          model: "claude-sonnet-4-6",
          secretRef: "secret_ref://env/ANTHROPIC_API_KEY",
          dailyBudgetUsd: 5.0,
        },
        {
          id: "openrouter_backup",
          provider: "openai-compatible",
          baseUrl: "https://openrouter.ai/api",
          model: "anthropic/claude-sonnet-4.6",
          secretRef: "secret_ref://env/OPENROUTER_API_KEY",
        },
      ],
    },
  ];

  const policyExample = {
    rules: [
      {
        id: "allow-github-read",
        host: "api.github.com",
        ports: [443],
        allow_methods: ["GET", "HEAD"],
        path_prefixes: ["/repos/"],
        mitm: true,
        inject_headers: {},
      },
    ],
  };

  const poolsPath = join(targetDir, "pools.example.json");
  const policyPath = join(targetDir, "policy.example.json");
  writeFileSync(poolsPath, JSON.stringify(poolsExample, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
  writeFileSync(policyPath, JSON.stringify(policyExample, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
  console.log(`Initialized OpenCowork config templates in ${targetDir}`);
  console.log(`  - ${poolsPath} (mode 0600, secret_ref:// only)`);
  console.log(`  - ${policyPath} (mode 0600, default-deny egress)`);
  return 0;
}

const [, , cmd, ...rest] = process.argv;
let code = 0;
switch (cmd) {
  case "doctor":
    code = await cmdDoctor();
    break;
  case "init":
    code = await cmdInit(rest);
    break;
  case "sandbox":
    code = rest[0] === "verify" ? await cmdSandboxVerify() : 1;
    break;
  case "eval":
    code = await cmdEval();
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
  case "ledger":
    code = await cmdLedger(rest);
    break;
  case "memory":
    code = await cmdMemory(rest);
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
