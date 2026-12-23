---
id: OCW-011
title: Filesystem Mounts and Path Security
status: Approved Draft
version: 1.0.0
module: 02-sandboxing
owner: Sandboxing Working Group
dependencies:
  - OCW-002
  - OCW-008
  - OCW-010
threats:
  - THREAT-01
  - THREAT-03
  - THREAT-04
requirements:
  - REQ-SBX-001
  - REQ-SBX-006
  - ADR-003
  - TEST-SR-01
  - TEST-SR-02
---

# 11 — Filesystem Mounts and Path Security

## 1. Purpose and the Zero-Root-Mount Invariant

In July 2026, **`THREAT-01` (`SharedRoot`)** revealed that Claude Cowork mounted the entire host filesystem at `/mnt/.virtiofs-root` inside the guest VM and relied on VM-side filtering to restrict access. Once an attacker gained root inside the guest, the entire host filesystem was exposed.

Per `ADR-003` and `REQ-SBX-001`, OpenCowork enforces the **Zero-Root-Mount Invariant**:

> **Strict Zero-Root-Mount Rule (`TEST-SR-01`):** OpenCowork **MUST NEVER** mount `/`, `/Users`, `/home`, `C:\`, `/Volumes`, or any `/mnt/.virtiofs-root` super-mount into a sandbox. Only explicitly user-authorized directories (validated against MDM allowlists/denylists) are bound individually as `/workspace/<alias>`.

## 2. Mount Modes and Host-Side Enforcement

| Mode | Read / List | Create / Write / Append | `unlink` / `rmdir` / `rename`-overwrite | Enforcement Layer |
| :--- | :--- | :--- | :--- | :--- |
| `ro` | Allowed | Denied (`EROFS`) | Denied (`EROFS`) | OS read-only bind / `virtiofs` RO export |
| `rw-no-delete` | Allowed | Allowed | **Denied (`EPERM`)** | **Host-side FileSystemController / FUSE-style VFS shim** |
| `rw` | Allowed | Allowed | Allowed (with Approval Gate for mass deletes) | Host-validated bind + destructive-op hook |

### 2.1 Why `rw-no-delete` Must Be Host-Enforced

Because a sandboxed process cannot be trusted to honor advisory file-deletion rules inside its own namespace, `rw-no-delete` **MUST** be enforced on the host side (`Trust Zone 1`):
- In Tier 2 (`virtiofsd` / `VZVirtualMachine`), when `mode === "rw-no-delete"`, the host `virtiofs` backend intercepts `FUSE_UNLINK`, `FUSE_RMDIR`, and `FUSE_RENAME2` (when target exists or `RENAME_EXCHANGE` would overwrite) and returns `-EPERM`, logging `mount.delete_blocked` to OTLP.
- In Tier 1 (`bwrap`), files created/edited under `rw-no-delete` are mediated through the host `FileSystemController` RPC/MCP layer (or an unprivileged host FUSE overlay mounted into the `bwrap` namespace) rather than exposing raw `unlink(2)` on the host directory.

## 3. Canonical Path Resolution and TOCTOU Defense (`TEST-SR-02`)

```mermaid
flowchart LR
    Req["Requested Path\n(from RPC / Tool / Mount API)"] --> Norm["1. Lexical Check\nReject NUL bytes, Windows ADS, UNC"]
    Norm --> Real["2. Host realpath() on Existing Prefix\nResolve all symlinks & '..'"]
    Real --> Prefix["3. Strict Boundary Check\nPath == root OR startsWith(root + sep)"]
    Prefix -->|"Mismatch"| Deny["REJECT: ERR_PATH_OUTSIDE_MOUNT"]
    Prefix -->|"Inside Root"| Open["4. Linux openat2(\nRESOLVE_BENEATH | RESOLVE_NO_SYMLINKS\n)"]
    Open -->|"Race / Symlink Swap"| Deny2["REJECT: ELOOP / EXDEV\nEmit Security Alert"]
    Open -->|"Verified FD"| Allow["Operate Strictly via Returned FD"]
```

### 3.1 Normative Path Validation Rules

1. **Pre-Mount `realpath()` Verification:** When registering a mount, the Host Broker calls `fs.realpathSync` (or OS equivalent) **before** comparing against forbidden system roots and MDM policies.
2. **Linux `openat2` Syscall Enforcement:** Every host-broker file operation inside a mounted workspace on Linux (`>= 5.6`) **MUST** use `openat2(dirfd, relpath, &how)` with:
   ```c
   struct open_how how = {
       .flags = requested_flags | O_CLOEXEC,
       .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
   };
   ```
   This eliminates Time-of-Check to Time-of-Use (TOCTOU) symlink-swap races (`TEST-SR-02`) where a sandboxed process replaces a subdirectory with a symlink to `/etc/shadow` between `realpath()` and `open()`.
3. **macOS Enforcement:** Open workspace root with `O_DIRECTORY | O_NOFOLLOW`, traverse segment-by-segment using `openat(cur_fd, segment, O_NOFOLLOW | O_CLOEXEC)`, and verify `fcntl(fd, F_GETPATH)` remains strictly prefixed by the canonical mount root.
4. **Windows NTFS Junction & Reparse-Point Denial:** On Windows, every path traversal **MUST** open segments with `FILE_FLAG_OPEN_REPARSE_POINT`, inspect `FILE_ATTRIBUTE_REPARSE_POINT`, and **reject** all NTFS junctions, symbolic links, Alternate Data Streams (`file.txt:stream`), and `\\?\` / UNC device paths (`\\.\PhysicalDrive0`).

## 4. Forbidden Mount Paths and Blocked Executable Extensions

### 4.1 Hardcoded Forbidden Host Roots (Never Mountable)

Even if explicitly selected by a user (unless overridden by an enterprise break-glass admin flag for non-root paths), the Host Broker **MUST** reject mounting:
- Filesystem roots: `/`, `C:\`, `D:\` (drive roots)
- OS & kernel paths: `/etc`, `/var`, `/usr`, `/bin`, `/sbin`, `/lib`, `/System`, `/Library`, `C:\Windows`, `C:\Program Files`
- Credential & key stores: `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.opencowork`, `~/Library/Keychains`, `%APPDATA%\OpenCowork`
- Browser profiles: `~/.config/google-chrome`, `~/Library/Application Support/Google/Chrome`, `%LOCALAPPDATA%\Google\Chrome\User Data` (`THREAT-10`)

### 4.2 Blocked Executable Extensions

To prevent accidental or prompt-injected dropping of host-runnable malware into synced folders (e.g., Desktop or Downloads), the Host Broker **MUST** block writing or renaming files with the following extensions inside `rw` / `rw-no-delete` mounts unless the user explicitly approves a `destructive` security prompt:

```text
.exe  .com  .msi  .bat  .cmd  .ps1  .vbs  .scr
.bin  .app  .dmg  .pkg  .command
.jar  .deb  .rpm  .appimage
```

Attempts by sandboxed tools to create or chmod `+x` these extensions trigger `ERR_BLOCKED_EXECUTABLE_EXTENSION` and emit a `warn` audit event.

## 5. MDM Mount Allowlists and Path Translation Schema

Enterprise administrators can restrict selectable workspace paths via MDM policy (`allowedMountPrefixes` and `deniedMountGlobs`).

### 5.1 Mount & Path Translation JSON Schema

```json
{
  "schemaVersion": "1.0",
  "sessionId": "0194b8c0-0001-7000-8000-000000000001",
  "mdmPolicy": {
    "allowedMountPrefixes": [
      "/Users/alex/Work",
      "/Users/alex/Documents/Reports"
    ],
    "deniedMountGlobs": [
      "**/.git/hooks/**",
      "**/*.pem",
      "**/*.key",
      "**/.env*"
    ],
    "maxMountsPerSession": 6
  },
  "activeMounts": [
    {
      "mountId": "mnt_01",
      "alias": "reports",
      "hostCanonicalPath": "/Users/alex/Documents/Reports/Q4",
      "guestPath": "/workspace/reports",
      "mode": "rw-no-delete",
      "enforcedBy": "host_virtiofs_filter"
    },
    {
      "mountId": "mnt_02",
      "alias": "reference-code",
      "hostCanonicalPath": "/Users/alex/Work/acme-core",
      "guestPath": "/workspace/reference-code",
      "mode": "ro",
      "enforcedBy": "kernel_ro_bind"
    }
  ]
}
```

### 5.2 Deterministic Path Translation Algorithm

When translating a tool argument `guestOrHostPath`:
1. Strip whitespace and reject NUL bytes.
2. Match against `activeMounts[].guestPath` (longest-prefix match) **or** canonicalized `hostCanonicalPath` when invoked from host UI.
3. Compute `relativePath` and verify `relativePath` contains no `..` segments after normalization.
4. Return `{ mountId, hostResolvedPath, guestResolvedPath, effectiveMode }`; if no active mount matches, **reject** with `ERR_PATH_NOT_MOUNTED`.
