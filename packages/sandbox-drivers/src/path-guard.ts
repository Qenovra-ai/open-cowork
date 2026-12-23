import { lstatSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { extname, isAbsolute, join, normalize, relative, resolve } from "node:path";
import { validateWindowsMountPath } from "./windows-path.ts";

export type MountMode = "ro" | "rw" | "rw-no-delete";

export interface AuthorizedMount {
  readonly label: string;
  readonly hostPath: string; // canonicalized realpath
  readonly vmPath: string;
  readonly mode: MountMode;
}

export const BLOCKED_BINARY_EXTENSIONS = new Set([
  ".exe",
  ".com",
  ".msi",
  ".bin",
  ".app",
  ".dmg",
  ".pkg",
  ".jar",
]);

/**
 * Zero-root-mount invariant (ADR-003 / THREAT-01 / TEST-SR-01).
 * Forbids mounting filesystem roots, $HOME directly, or sensitive system paths.
 */
const FORBIDDEN_SYSTEM_SUBTREES = [
  "/etc",
  "/private/etc",
  "/root",
  "/proc",
  "/sys",
  "/dev",
  "/boot",
  "/usr",
  "/sbin",
  "/bin",
  "/System",
  "/Library",
];

const FORBIDDEN_HOME_SUBDIRS = [
  ".ssh",
  ".aws",
  ".gnupg",
  ".kube",
  ".config/gcloud",
  ".docker",
];

export function validateHostMountPath(rawPath: string): string {
  if (!rawPath || typeof rawPath !== "string" || rawPath.includes("\0")) {
    throw new Error("ERR_MOUNT_INVALID: mount path must be a non-empty string without null bytes.");
  }
  if (process.platform === "win32") {
    validateWindowsMountPath(rawPath);
  }
  const canonical = realpathSync(resolve(rawPath));
  const home = realpathSync(homedir());

  if (canonical === "/" || canonical === "/var" || canonical === "/private/var") {
    throw new Error(
      `ERR_MOUNT_FORBIDDEN: mounting system path "${canonical}" violates zero-root-mount invariant.`,
    );
  }
  if (canonical === home) {
    throw new Error(
      `ERR_MOUNT_FORBIDDEN: mounting $HOME (${home}) directly is forbidden; select a scoped workspace folder.`,
    );
  }
  for (const forbidden of FORBIDDEN_SYSTEM_SUBTREES) {
    if (canonical === forbidden || canonical.startsWith(`${forbidden}/`)) {
      throw new Error(
        `ERR_MOUNT_FORBIDDEN: mounting system subtree "${canonical}" violates zero-root-mount invariant.`,
      );
    }
  }
  for (const sub of FORBIDDEN_HOME_SUBDIRS) {
    const blocked = resolve(home, sub);
    if (canonical === blocked || canonical.startsWith(`${blocked}/`)) {
      throw new Error(
        `ERR_MOUNT_FORBIDDEN: mounting credential directory "${canonical}" is forbidden.`,
      );
    }
  }
  const stat = lstatSync(canonical);
  if (!stat.isDirectory()) {
    throw new Error(`ERR_MOUNT_INVALID: mount target "${canonical}" must be a directory.`);
  }
  return canonical;
}

export function isPathInside(rootRealPath: string, candidatePath: string): boolean {
  const rel = relative(rootRealPath, candidatePath);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * Resolves a workspace-relative or absolute path strictly inside an authorized mount.
 * Prevents traversal (`../`) and symlink escapes (`TEST-SR-02`) by calling realpath()
 * on the target (or nearest existing parent for write creation) before prefix checks.
 */
export function resolveSafeFilePath(
  mount: AuthorizedMount,
  requestedPath: string,
  operation: "read" | "write" | "delete",
): string {
  if (operation === "write" && mount.mode === "ro") {
    throw new Error(`ERR_MOUNT_READONLY: write denied on read-only mount "${mount.label}".`);
  }
  if (operation === "delete" && (mount.mode === "ro" || mount.mode === "rw-no-delete")) {
    throw new Error(
      `ERR_MOUNT_DELETE_DENIED: delete denied on ${mount.mode} mount "${mount.label}".`,
    );
  }

  const rootReal = realpathSync(mount.hostPath);
  const candidate = isAbsolute(requestedPath)
    ? resolve(normalize(requestedPath))
    : resolve(rootReal, normalize(requestedPath));

  if (!isPathInside(rootReal, candidate)) {
    throw new Error(`ERR_PATH_TRAVERSAL: "${requestedPath}" escapes mount "${mount.label}".`);
  }

  // Verify extension guardrail for writes.
  if (operation === "write") {
    const ext = extname(candidate).toLowerCase();
    if (BLOCKED_BINARY_EXTENSIONS.has(ext)) {
      throw new Error(`ERR_BLOCKED_EXTENSION: writing "${ext}" files is blocked by policy.`);
    }
  }

  // Resolve symlinks strictly before authorizing access (TEST-SR-02).
  let checkTarget = candidate;
  const segmentsToReattach: string[] = [];
  while (true) {
    try {
      const resolvedTarget = realpathSync(checkTarget);
      if (!isPathInside(rootReal, resolvedTarget)) {
        throw new Error(
          `ERR_SYMLINK_ESCAPE: "${requestedPath}" resolves outside mount "${mount.label}".`,
        );
      }
      return segmentsToReattach.length > 0
        ? join(resolvedTarget, ...segmentsToReattach.reverse())
        : resolvedTarget;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        const parent = resolve(checkTarget, "..");
        if (parent === checkTarget) {
          throw new Error(`ERR_PATH_INVALID: cannot resolve "${requestedPath}".`);
        }
        segmentsToReattach.push(relative(parent, checkTarget));
        checkTarget = parent;
        continue;
      }
      throw err;
    }
  }
}

export function buildAuthorizedMount(
  sessionName: string,
  label: string,
  hostPath: string,
  mode: MountMode,
): AuthorizedMount {
  if (!/^[A-Za-z0-9._-]+$/.test(label) || label.includes("..")) {
    throw new Error(`ERR_MOUNT_LABEL_INVALID: invalid mount label "${label}".`);
  }
  const canonical = validateHostMountPath(hostPath);
  return {
    label,
    hostPath: canonical,
    vmPath: `/sessions/${sessionName}/mnt/${label}`,
    mode,
  };
}
