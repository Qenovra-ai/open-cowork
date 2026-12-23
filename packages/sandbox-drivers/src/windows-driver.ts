import { spawn, spawnSync } from "node:child_process";
import type {
  IsolationTier,
  SandboxDriver,
  SandboxSession,
  SpawnRequest,
  SpawnResult,
} from "./bwrap-driver.ts";
import type { AuthorizedMount, MountMode } from "./path-guard.ts";
import { validateWindowsMountPath, windowsPathToWslPath } from "./windows-path.ts";

export interface WindowsWSL2DriverOptions {
  readonly distroName?: string;
  readonly wslBin?: string;
  readonly userProfile?: string;
}

/**
 * Windows Tier 2 SandboxDriver powered by a dedicated private WSL2 distro
 * running OpenCowork's Linux `bubblewrap` containment stack (OCW-010 / ADR-003).
 *
 * Security invariants:
 *   1. Never falls back to unsandboxed PowerShell or cmd.exe.
 *   2. Rejects UNC, ADS, DOS device names, drive roots, system subtrees & credential dirs.
 *   3. Targets ONLY a dedicated distro (`opencowork-sandbox` by default) and passes
 *      strictly scoped `--ro-bind` / `--bind` workspace mounts into `bwrap --unshare-all`.
 */
export class WindowsWSL2Driver implements SandboxDriver {
  readonly name = "windows-wsl2-bwrap";
  readonly tier: IsolationTier = "tier2_microvm";
  private readonly distroName: string;
  private readonly wslBin: string;
  private readonly userProfile: string | undefined;

  constructor(options: WindowsWSL2DriverOptions = {}) {
    this.distroName = options.distroName ?? "opencowork-sandbox";
    this.wslBin = options.wslBin ?? "wsl.exe";
    this.userProfile = options.userProfile;
  }

  healthCheck(): { ok: boolean; reason?: string } {
    if (process.platform !== "win32") {
      return {
        ok: false,
        reason: `ERR_WIN_SANDBOX_UNAVAILABLE: WSL2 driver requires Windows host (current: ${process.platform}).`,
      };
    }
    const status = spawnSync(this.wslBin, ["-l", "-q"], { encoding: "utf8" });
    if (status.status !== 0) {
      return {
        ok: false,
        reason: "ERR_WIN_SANDBOX_UNAVAILABLE: wsl.exe is not installed or enabled. Refusing unsandboxed PowerShell fallback.",
      };
    }
    const distros = status.stdout
      .replace(/\0/g, "")
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!distros.includes(this.distroName)) {
      return {
        ok: false,
        reason: `ERR_WIN_SANDBOX_UNAVAILABLE: dedicated WSL2 distro "${this.distroName}" not imported. Refusing fallback to default distro or host shell.`,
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
    return this.buildSessionSpec(sessionId, mounts, options);
  }

  /** Pure helper to construct validated session specs (testable on Linux CI). */
  buildSessionSpec(
    sessionId: string,
    mounts: ReadonlyArray<{ label: string; hostPath: string; mode: MountMode }>,
    options: { proxyUrl?: string; proxySocketPath?: string; caCertPath?: string } = {},
  ): SandboxSession {
    if (!/^[A-Za-z0-9_-]+$/.test(sessionId)) {
      throw new Error(`ERR_SESSION_ID_INVALID: "${sessionId}"`);
    }
    const sessionName = `ocw-${sessionId.slice(0, 16)}`;
    const authorized: AuthorizedMount[] = mounts.map((m) => {
      if (!/^[A-Za-z0-9._-]+$/.test(m.label) || m.label.includes("..")) {
        throw new Error(`ERR_MOUNT_LABEL_INVALID: invalid mount label "${m.label}".`);
      }
      const winCanonical = validateWindowsMountPath(
        m.hostPath,
        this.userProfile ? { userProfile: this.userProfile } : {},
      );
      return {
        label: m.label,
        hostPath: winCanonical,
        vmPath: `/sessions/${sessionName}/mnt/${m.label}`,
        mode: m.mode,
      };
    });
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
      "-d",
      this.distroName,
      "--exec",
      "bwrap",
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
      "--proc",
      "/proc",
      "--dev",
      "/dev",
      "--tmpfs",
      "/tmp",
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
    ];

    for (const m of session.mounts) {
      const wslSrc = windowsPathToWslPath(m.hostPath);
      if (m.mode === "ro") {
        args.push("--ro-bind", wslSrc, m.vmPath);
      } else {
        args.push("--bind", wslSrc, m.vmPath);
      }
    }

    if (session.proxyUrl) {
      args.push(
        "--setenv",
        "HTTP_PROXY",
        session.proxyUrl,
        "--setenv",
        "HTTPS_PROXY",
        session.proxyUrl,
      );
    }

    const cwdMount = request.cwdLabel
      ? session.mounts.find((m) => m.label === request.cwdLabel)
      : session.mounts[0];
    args.push("--chdir", cwdMount ? cwdMount.vmPath : `/sessions/${session.sessionName}`);
    args.push("--", request.command, ...(request.args ?? []));
    return args;
  }

  spawn(session: SandboxSession, request: SpawnRequest): Promise<SpawnResult> {
    const health = this.healthCheck();
    if (!health.ok) {
      return Promise.reject(new Error(health.reason));
    }
    const start = Date.now();
    const wslArgs = this.buildArgs(session, request);
    const timeoutMs = request.timeoutMs ?? 30_000;

    return new Promise((resolvePromise) => {
      const child = spawn(this.wslBin, wslArgs, {
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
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
