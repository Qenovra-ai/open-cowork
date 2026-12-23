import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import type { AuthorizedMount, MountMode } from "./path-guard.ts";
import { buildAuthorizedMount } from "./path-guard.ts";

export type IsolationTier = "tier1_os_sandbox" | "tier2_microvm";

export interface SandboxSession {
  readonly sessionId: string;
  readonly sessionName: string;
  readonly tier: IsolationTier;
  readonly mounts: readonly AuthorizedMount[];
  readonly proxyUrl?: string;
  readonly proxySocketPath?: string;
  readonly caCertPath?: string;
}

export interface SpawnRequest {
  readonly command: string;
  readonly args?: readonly string[];
  readonly cwdLabel?: string;
  readonly timeoutMs?: number;
  readonly env?: Readonly<Record<string, string>>;
}

export interface SpawnResult {
  readonly exitCode: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly durationMs: number;
  readonly timedOut: boolean;
}

export interface SandboxDriver {
  readonly name: string;
  readonly tier: IsolationTier;
  healthCheck(): { ok: boolean; reason?: string };
  createSession(
    sessionId: string,
    mounts: ReadonlyArray<{ label: string; hostPath: string; mode: MountMode }>,
    options?: { proxyUrl?: string; proxySocketPath?: string; caCertPath?: string },
  ): SandboxSession;
  spawn(session: SandboxSession, request: SpawnRequest): Promise<SpawnResult>;
}

/**
 * Forbidden caller-supplied RPC override fields (THREAT-03 / TEST-RPC-01).
 * Fixes the Armadin attack chain where caller-controlled `isResume`, `user`,
 * `uid`, `allowedDomains`, or `mounts` bypassed host-side containment.
 */
const FORBIDDEN_RPC_OVERRIDES = new Set([
  "isresume",
  "user",
  "uid",
  "gid",
  "alloweddomains",
  "mounts",
  "privileged",
  "unshare",
  "netmode",
]);

export function assertAuthorizedSpawnRPC(rawPayload: Record<string, unknown>): SpawnRequest {
  for (const key of Object.keys(rawPayload)) {
    if (FORBIDDEN_RPC_OVERRIDES.has(key.trim().toLowerCase())) {
      throw new Error(
        `ERR_RPC_PARAM_FORBIDDEN: caller-supplied override "${key}" is strictly prohibited by host policy (THREAT-03).`,
      );
    }
  }
  if (typeof rawPayload.command !== "string" || rawPayload.command.length === 0) {
    throw new Error("ERR_RPC_INVALID: command must be a non-empty string.");
  }
  const args = Array.isArray(rawPayload.args)
    ? rawPayload.args.map((a) => {
        if (typeof a !== "string") {
          throw new Error("ERR_RPC_INVALID: all args entries must be strings.");
        }
        return a;
      })
    : [];
  const cwdLabel = typeof rawPayload.cwdLabel === "string" ? rawPayload.cwdLabel : undefined;
  const timeoutMs =
    typeof rawPayload.timeoutMs === "number" && rawPayload.timeoutMs > 0
      ? Math.min(rawPayload.timeoutMs, 300_000)
      : 30_000;
  return { command: rawPayload.command, args, ...(cwdLabel ? { cwdLabel } : {}), timeoutMs };
}

/**
 * Tier 1 Linux SandboxDriver powered by bubblewrap (OCW-009 / ADR-003).
 * Fail-closed: if `bwrap` is missing, healthCheck() returns ok=false and spawn() throws.
 */
export class BubblewrapDriver implements SandboxDriver {
  readonly name = "bubblewrap";
  readonly tier: IsolationTier = "tier1_os_sandbox";
  private readonly bwrapBin: string;

  constructor(bwrapBin = "bwrap") {
    this.bwrapBin = bwrapBin;
  }

  healthCheck(): { ok: boolean; reason?: string } {
    const res = spawnSync(this.bwrapBin, ["--version"], { encoding: "utf8" });
    if (res.status !== 0) {
      return {
        ok: false,
        reason: `ERR_SANDBOX_UNAVAILABLE: "${this.bwrapBin}" is not available. Refusing silent fallback to unsandboxed host execution.`,
      };
    }
    return { ok: true };
  }

  createSession(
    sessionId: string,
    mounts: ReadonlyArray<{ label: string; hostPath: string; mode: MountMode }>,
    options: { proxyUrl?: string; proxySocketPath?: string; caCertPath?: string } = {},
  ): SandboxSession {
    const health = this.healthCheck();
    if (!health.ok) {
      throw new Error(health.reason);
    }
    if (!/^[A-Za-z0-9_-]+$/.test(sessionId)) {
      throw new Error(`ERR_SESSION_ID_INVALID: "${sessionId}"`);
    }
    const sessionName = `ocw-${sessionId.slice(0, 16)}`;
    const authorized = mounts.map((m) =>
      buildAuthorizedMount(sessionName, m.label, m.hostPath, m.mode),
    );
    return {
      sessionId,
      sessionName,
      tier: this.tier,
      mounts: authorized,
      ...(options.proxyUrl ? { proxyUrl: options.proxyUrl } : {}),
      ...(options.proxySocketPath ? { proxySocketPath: options.proxySocketPath } : {}),
      ...(options.caCertPath ? { caCertPath: options.caCertPath } : {}),
    };
  }

  buildArgs(session: SandboxSession, request: SpawnRequest): string[] {
    const args: string[] = [
      "--unshare-all",
      "--die-with-parent",
      "--new-session",
      "--clearenv",
      "--ro-bind",
      "/usr",
      "/usr",
      "--symlink",
      "usr/lib",
      "/lib",
      "--symlink",
      "usr/bin",
      "/bin",
      "--symlink",
      "usr/sbin",
      "/sbin",
    ];
    if (existsSync("/usr/lib64")) {
      args.push("--symlink", "usr/lib64", "/lib64");
    }
    args.push(
      "--proc",
      "/proc",
      "--dev",
      "/dev",
      "--tmpfs",
      "/tmp",
      "--tmpfs",
      "/run",
      "--dir",
      `/sessions/${session.sessionName}`,
      "--dir",
      `/sessions/${session.sessionName}/mnt`,
      "--setenv",
      "PATH",
      "/usr/local/bin:/usr/bin:/bin",
      "--setenv",
      "HOME",
      `/sessions/${session.sessionName}`,
      "--setenv",
      "TERM",
      "xterm-256color",
    );

    if (existsSync("/etc/ssl/certs")) {
      args.push("--ro-bind", "/etc/ssl/certs", "/etc/ssl/certs");
    }

    // Mount ONLY explicitly authorized workspace directories (ADR-003 / TEST-SR-01).
    for (const m of session.mounts) {
      if (m.mode === "ro") {
        args.push("--ro-bind", m.hostPath, m.vmPath);
      } else {
        args.push("--bind", m.hostPath, m.vmPath);
      }
    }

    // Inject public proxy CA cert (read-only) & proxy env vars — NEVER raw API keys!
    if (session.caCertPath && existsSync(session.caCertPath)) {
      args.push("--ro-bind", session.caCertPath, "/etc/ssl/opencowork-ca.pem");
      args.push("--setenv", "SSL_CERT_FILE", "/etc/ssl/opencowork-ca.pem");
      args.push("--setenv", "REQUESTS_CA_BUNDLE", "/etc/ssl/opencowork-ca.pem");
      args.push("--setenv", "NODE_EXTRA_CA_CERTS", "/etc/ssl/opencowork-ca.pem");
    }
    const useSocketRelay = Boolean(session.proxySocketPath && existsSync(session.proxySocketPath));
    if (useSocketRelay) {
      args.push("--dir", "/run/opencowork");
      args.push("--bind", session.proxySocketPath!, "/run/opencowork/proxy.sock");
      args.push("--setenv", "HTTP_PROXY", "http://127.0.0.1:3128");
      args.push("--setenv", "HTTPS_PROXY", "http://127.0.0.1:3128");
      args.push("--setenv", "http_proxy", "http://127.0.0.1:3128");
      args.push("--setenv", "https_proxy", "http://127.0.0.1:3128");
      args.push("--setenv", "OPENCOWORK_PROXY_SOCK", "/run/opencowork/proxy.sock");
    } else if (session.proxyUrl) {
      args.push("--setenv", "HTTP_PROXY", session.proxyUrl);
      args.push("--setenv", "HTTPS_PROXY", session.proxyUrl);
      args.push("--setenv", "http_proxy", session.proxyUrl);
      args.push("--setenv", "https_proxy", session.proxyUrl);
    }

    // Explicit sanitized caller env (never pass secret keys).
    if (request.env) {
      for (const [k, v] of Object.entries(request.env)) {
        if (!/^[A-Z0-9_]+$/.test(k)) continue;
        args.push("--setenv", k, v);
      }
    }

    const cwdMount = request.cwdLabel
      ? session.mounts.find((m) => m.label === request.cwdLabel)
      : session.mounts[0];
    if (cwdMount) {
      args.push("--chdir", cwdMount.vmPath);
    } else {
      args.push("--chdir", `/sessions/${session.sessionName}`);
    }

    if (useSocketRelay) {
      // Launch socat strictly inside the isolated netns to expose the host UDS on sandbox loopback:3128.
      args.push(
        "--",
        "/bin/sh",
        "-c",
        'socat TCP-LISTEN:3128,bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:/run/opencowork/proxy.sock >/dev/null 2>&1 & _ocw_pid=$!; trap "kill $_ocw_pid 2>/dev/null || true" EXIT; sleep 0.05; exec "$@"',
        "_",
        request.command,
        ...(request.args ?? []),
      );
    } else {
      args.push("--", request.command, ...(request.args ?? []));
    }
    return args;
  }

  spawn(session: SandboxSession, request: SpawnRequest): Promise<SpawnResult> {
    const health = this.healthCheck();
    if (!health.ok) {
      return Promise.reject(new Error(health.reason));
    }
    const start = Date.now();
    const bwrapArgs = this.buildArgs(session, request);
    const timeoutMs = request.timeoutMs ?? 30_000;

    return new Promise((resolvePromise) => {
      const child = spawn(this.bwrapBin, bwrapArgs, {
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      let timedOut = false;

      const timer = setTimeout(() => {
        timedOut = true;
        child.kill("SIGKILL");
      }, timeoutMs);

      child.stdout.on("data", (chunk: Buffer) => {
        stdout += chunk.toString("utf8");
      });
      child.stderr.on("data", (chunk: Buffer) => {
        stderr += chunk.toString("utf8");
      });
      child.on("close", (exitCode, signal) => {
        clearTimeout(timer);
        resolvePromise({
          exitCode,
          signal,
          stdout,
          stderr,
          durationMs: Date.now() - start,
          timedOut,
        });
      });
      child.on("error", (err) => {
        clearTimeout(timer);
        resolvePromise({
          exitCode: -1,
          signal: null,
          stdout,
          stderr: `${stderr}\n${err.message}`,
          durationMs: Date.now() - start,
          timedOut: false,
        });
      });
    });
  }
}
