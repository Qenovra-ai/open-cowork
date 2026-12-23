/**
 * Windows NTFS & Win32 Path Security Guard (OCW-011 / ADR-003).
 *
 * Defends against Windows-specific sandbox containment bypasses:
 *   - UNC paths (`\\server\share`, `//server/share`, `\\?\UNC\...`)
 *   - Win32 device namespaces (`\\.\...`, `\\?\...`)
 *   - NTFS Alternate Data Streams (`foo.txt:stream`)
 *   - Reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`)
 *   - Trailing dots/spaces on segments (Win32 strips them silently)
 *   - Drive roots (`C:\`), Windows system subtrees, and `%USERPROFILE%` credential dirs
 */
const RESERVED_DOS_NAMES = new Set([
  "CON",
  "PRN",
  "AUX",
  "NUL",
  "COM1",
  "COM2",
  "COM3",
  "COM4",
  "COM5",
  "COM6",
  "COM7",
  "COM8",
  "COM9",
  "LPT1",
  "LPT2",
  "LPT3",
  "LPT4",
  "LPT5",
  "LPT6",
  "LPT7",
  "LPT8",
  "LPT9",
]);

const FORBIDDEN_WIN_SYSTEM_SUBTREES = [
  "\\windows",
  "\\program files",
  "\\program files (x86)",
  "\\programdata",
  "\\recovery",
  "\\system volume information",
  "\\$recycle.bin",
];

const FORBIDDEN_WIN_PROFILE_SUBDIRS = [
  ".ssh",
  ".aws",
  ".gnupg",
  ".kube",
  ".docker",
  ".config\\gcloud",
  "appdata\\roaming\\microsoft\\credentials",
  "appdata\\local\\microsoft\\credentials",
  "appdata\\roaming\\microsoft\\protect",
];

function normalizeWinSlashes(input: string): string {
  return input.replace(/\//g, "\\").replace(/\\+/g, "\\").replace(/\\+$/, "");
}

/**
 * Pure validator testable on Linux/macOS CI as well as Windows hosts.
 * Returns normalized backslash-delimited path (e.g. `C:\Users\alice\work`).
 */
export function validateWindowsMountPath(
  rawPath: string,
  options: { userProfile?: string } = {},
): string {
  if (!rawPath || typeof rawPath !== "string") {
    throw new Error("ERR_WIN_MOUNT_INVALID: mount path must be a non-empty string.");
  }
  if (/[\0-\x1f]/.test(rawPath)) {
    throw new Error("ERR_WIN_MOUNT_INVALID: mount path contains control characters or null byte.");
  }

  const trimmed = rawPath;
  if (/^\\\\|^\/\//.test(trimmed)) {
    throw new Error(
      `ERR_WIN_MOUNT_FORBIDDEN: UNC or device namespace paths are forbidden ("${rawPath}").`,
    );
  }

  // Must start with a single ASCII drive letter followed by :\ or :/
  const driveMatch = /^([A-Za-z]):[\\/](.*)$/.exec(trimmed);
  if (!driveMatch || !driveMatch[1]) {
    throw new Error(
      `ERR_WIN_MOUNT_INVALID: expected absolute drive path (e.g. C:\\workspace), got "${rawPath}".`,
    );
  }
  const drive = driveMatch[1].toUpperCase();
  const rest = driveMatch[2] ?? "";

  if (rest.includes(":")) {
    throw new Error(
      `ERR_WIN_MOUNT_FORBIDDEN: NTFS alternate data streams (':') are forbidden ("${rawPath}").`,
    );
  }

  const normalized = normalizeWinSlashes(`${drive}:\\${rest}`);
  if (/^[A-Z]:$/.test(normalized)) {
    throw new Error(
      `ERR_WIN_MOUNT_FORBIDDEN: mounting drive root "${drive}:\\" violates zero-root-mount invariant.`,
    );
  }

  const segments = rest.split(/[\\/]+/).filter((s) => s.length > 0);
  for (const seg of segments) {
    if (seg === "." || seg === "..") {
      throw new Error(
        `ERR_WIN_MOUNT_FORBIDDEN: relative traversal segment "${seg}" is forbidden.`,
      );
    }
    if (seg.endsWith(".") || seg.endsWith(" ")) {
      throw new Error(
        `ERR_WIN_MOUNT_FORBIDDEN: trailing dot or space in path segment "${seg}" is forbidden.`,
      );
    }
    const baseName = seg.split(".")[0]?.toUpperCase() ?? "";
    if (RESERVED_DOS_NAMES.has(baseName)) {
      throw new Error(
        `ERR_WIN_MOUNT_FORBIDDEN: reserved DOS device name "${seg}" is forbidden.`,
      );
    }
  }

  const lower = normalized.toLowerCase();
  const withoutDrive = lower.slice(2); // starts with "\"

  for (const sysDir of FORBIDDEN_WIN_SYSTEM_SUBTREES) {
    if (withoutDrive === sysDir || withoutDrive.startsWith(`${sysDir}\\`)) {
      throw new Error(
        `ERR_WIN_MOUNT_FORBIDDEN: mounting Windows system subtree "${normalized}" is prohibited.`,
      );
    }
  }

  const rawProfile = options.userProfile ?? (process.platform === "win32" ? process.env.USERPROFILE : undefined);
  if (rawProfile && /^[A-Za-z]:[\\/]/.test(rawProfile)) {
    const profileNorm = normalizeWinSlashes(rawProfile).toLowerCase();
    if (lower === profileNorm) {
      throw new Error(
        `ERR_WIN_MOUNT_FORBIDDEN: mounting user profile root "${normalized}" directly is prohibited.`,
      );
    }
    for (const rel of FORBIDDEN_WIN_PROFILE_SUBDIRS) {
      const blocked = `${profileNorm}\\${rel}`;
      if (lower === blocked || lower.startsWith(`${blocked}\\`)) {
        throw new Error(
          `ERR_WIN_MOUNT_FORBIDDEN: mounting Windows credential directory "${normalized}" is prohibited.`,
        );
      }
    }
  }

  return normalized;
}

/**
 * Converts a validated Windows drive path (`C:\Users\alice\work`) to an explicit
 * WSL2 mount path (`/mnt/c/Users/alice/work`) — used ONLY for the authorized
 * scoped subdirectory, never mounting `/mnt/c` itself.
 */
export function windowsPathToWslPath(validWinPath: string): string {
  const m = /^([A-Za-z]):\\(.*)$/.exec(validWinPath);
  if (!m || !m[1]) {
    throw new Error(`ERR_WIN_MOUNT_INVALID: invalid normalized Windows path "${validWinPath}".`);
  }
  const drive = m[1].toLowerCase();
  const rest = (m[2] ?? "").replace(/\\/g, "/");
  return `/mnt/${drive}/${rest}`;
}
