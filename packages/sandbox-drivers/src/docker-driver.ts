import { spawn, spawnSync } from "node:child_process";
import type {
  IsolationTier,
  SandboxDriver,
  SandboxSession,
  SpawnRequest,
  SpawnResult,
} from "./bwrap-driver.ts";
import { buildAuthorizedMount, type MountMode } from "./path-guard.ts";

/**
 * Hardened Container SandboxDriver (Tier 1.5, OCW-008 / OCW-010).
 * Runs workloads with `--network=none`, `--read-only`, `--cap-drop=ALL`,
 * `no-new-privileges`, bounded memory/CPUs/PIDs, and workspace-only mounts.
 */
export class DockerDriver implements SandboxDriver {
  readonly name = "docker-hardened";
  readonly tier: IsolationTier = "tier1_os_sandbox";
  private readonly image: string;
  private readonly dockerBin: string;

  constructor(image = "alpine:3.20", dockerBin = "docker") {
    this.image = image;
    this.dockerBin = dockerBin;
  }

  healthCheck(): { ok: boolean; reason?: string } {
    const res = spawnSync(this.dockerBin, ["info", "--format", "{{.ServerVersion}}"], {
      encoding: "utf8",
    });
    if (res.status !== 0) {
      return {
        ok: false,
        reason: "ERR_SANDBOX_UNAVAILABLE: Docker daemon not reachable.",
      };
    }
    return { ok: true };
  }

  createSession(
    sessionId: string,
    mounts: ReadonlyArray<{ label: string; hostPath: string; mode: MountMode }>,
    options: { proxyUrl?: string; proxySocketPath?: string; caCertPath?: string } = {},
  ): SandboxSession {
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
      "run",
      "--rm",
      "--network=none",
      "--read-only",
      "--cap-drop=ALL",
      "--security-opt=no-new-privileges:true",
      "--pids-limit=128",
      "--memory=512m",
      "--cpus=1",
      "--user=65534:65534",
      "--tmpfs=/tmp:rw,noexec,nosuid,size=64m",
      "--name",
      `ocw-${session.sessionId}-${Date.now()}`,
    ];

    for (const m of session.mounts) {
      const modeFlag = m.mode === "ro" ? "ro" : "rw";
      args.push("-v", `${m.hostPath}:${m.vmPath}:${modeFlag}`);
    }
    const cwdMount = request.cwdLabel
      ? session.mounts.find((m) => m.label === request.cwdLabel)
      : session.mounts[0];
    if (cwdMount) {
      args.push("-w", cwdMount.vmPath);
    }

    if (request.env) {
      for (const [k, v] of Object.entries(request.env)) {
        if (!/^[A-Z0-9_]+$/.test(k)) continue;
        args.push("-e", `${k}=${v}`);
      }
    }
    args.push(this.image, request.command, ...(request.args ?? []));
    return args;
  }

  spawn(session: SandboxSession, request: SpawnRequest): Promise<SpawnResult> {
    const start = Date.now();
    const dockerArgs = this.buildArgs(session, request);
    const timeoutMs = request.timeoutMs ?? 30_000;
    return new Promise((resolvePromise) => {
      const child = spawn(this.dockerBin, dockerArgs, { stdio: ["ignore", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        child.kill("SIGKILL");
      }, timeoutMs);
      child.stdout.on("data", (c: Buffer) => { stdout += c.toString("utf8"); });
      child.stderr.on("data", (c: Buffer) => { stderr += c.toString("utf8"); });
      child.on("close", (exitCode, signal) => {
        clearTimeout(timer);
        resolvePromise({ exitCode, signal, stdout, stderr, durationMs: Date.now() - start, timedOut });
      });
    });
  }
}
