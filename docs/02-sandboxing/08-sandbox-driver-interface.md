---
id: OCW-008
title: Sandbox Driver Interface and Capability Negotiation
status: Approved Draft
version: 1.0.0
module: 02-sandboxing
owner: Sandboxing Working Group
dependencies:
  - OCW-002
  - OCW-003
threats:
  - THREAT-01
  - THREAT-03
  - THREAT-07
requirements:
  - REQ-SBX-001
  - REQ-SBX-002
  - REQ-SBX-003
  - ADR-003
---

# 08 — Sandbox Driver Interface and Capability Negotiation

## 1. Purpose and Non-Negotiable Invariant

The `SandboxDriver` contract decouples the OpenCowork Host Control Plane from platform-specific OS and hypervisor isolation mechanisms while enforcing a **strict fail-closed security boundary**:

> **Fail-Closed Rule (`REQ-SBX-001`):** If no verified `tier1_os_sandbox` or `tier2_microvm` backend can be initialized on the host, the runtime **MUST** refuse execution with `ERR_SANDBOX_UNAVAILABLE`. OpenCowork **MUST NEVER** silently fall back to unsandboxed host execution.

## 2. Isolation Tiers and Driver Selection Matrix

| Tier | Identifier | Backends | Security Boundary | Typical Startup |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1 (OS Sandbox)** | `tier1_os_sandbox` | Linux `bubblewrap` + `seccomp-BPF` ([09](09-linux-bwrap-seccomp-backend.md)); macOS `seatbelt` / `srt` | Kernel namespaces, seccomp allowlist, filesystem bind filtering | `< 40 ms` |
| **Tier 2 (MicroVM)** | `tier2_microvm` | Linux Firecracker KVM; macOS `VZVirtualMachine`; Windows Hyper-V HCS / hardened WSL2 ([10](10-microvm-backends.md)) | Dedicated guest Linux kernel + hardware virtualization boundary | `150–450 ms` |

```mermaid
flowchart TD
    Req["Session Start\n(requestedTier, osPlatform)"] --> CheckPolicy{"Org MDM / Policy\nrequires Tier 2?"}
    CheckPolicy -->|"Yes"| TryT2["Probe Tier 2 MicroVM Driver"]
    CheckPolicy -->|"No (auto)"| PreferT2["Try Tier 2 if available\nelse Tier 1 OS Sandbox"]
    TryT2 -->|"Healthy"| Ready["Sandbox Ready"]
    TryT2 -->|"Unavailable / Unverified"| Fail["FAIL CLOSED\nERR_SANDBOX_UNAVAILABLE\n(Show Remediation Guide)"]
    PreferT2 -->|"Tier 2 Healthy"| Ready
    PreferT2 -->|"Tier 2 Absent"| TryT1["Probe Tier 1 OS Sandbox"]
    TryT1 -->|"Healthy"| Ready
    TryT1 -->|"Unavailable (e.g. Win32 no WSL2/HCS)"| Fail
```

## 3. Unified TypeScript Contract (Host Control Plane)

```typescript
export type IsolationTier = "tier1_os_sandbox" | "tier2_microvm";

export interface DriverCapabilities {
  tier: IsolationTier;
  backendName: "linux_bwrap" | "macos_srt" | "linux_firecracker" | "macos_vz" | "windows_hcs" | "windows_wsl2";
  supportsLiveMountAdd: boolean;
  supportsRwNoDelete: boolean;
  supportsPtyResize: boolean;
  supportsNetworkNamespaceIsolation: boolean;
  supportsSeccompBpf: boolean;
  maxMemoryMb: number;
  maxVcpus: number;
}

export interface SandboxMountSpec {
  mountId: string;
  /** Host canonical path validated via realpath() by Host Broker; NEVER "/" */
  hostCanonicalPath: string;
  /** Guest mount target under /workspace/<alias> */
  guestPath: string;
  mode: "ro" | "rw" | "rw-no-delete";
}

export interface SandboxCreateConfig {
  sessionId: string;
  /** Server-derived UID/GID; caller cannot override to 0 (THREAT-03) */
  guestUid: number;
  guestGid: number;
  mounts: SandboxMountSpec[];
  egressProxyEndpoint: {
    transport: "vsock" | "unix_socket" | "loopback_tcp";
    address: string;
    proxyAuthToken: string;
  };
  resources: {
    vcpus: number;
    memoryMb: number;
    pidsLimit: number;
    ephemeralDiskMb: number;
  };
}

export interface SpawnProcessRequest {
  sandboxId: string;
  processId: string;
  argv: string[];
  cwdGuestPath: string;
  env: Record<string, string>; // Scrubbed; NO host secrets allowed
  pty?: { cols: number; rows: number };
  timeoutMs: number;
}

export interface SandboxHealthReport {
  sandboxId: string;
  healthy: boolean;
  tier: IsolationTier;
  uptimeMs: number;
  guestHeartbeatAgeMs: number;
  memoryUsedBytes: number;
  activeProcesses: number;
  degradedReason?: string;
}

export interface SandboxDriver {
  capabilities(): DriverCapabilities;
  create(config: SandboxCreateConfig, signal: AbortSignal): Promise<{ sandboxId: string }>;
  mount(sandboxId: string, spec: SandboxMountSpec): Promise<void>;
  spawn(
    req: SpawnProcessRequest,
    onOutput: (stream: "stdout" | "stderr", chunk: Uint8Array) => void,
    signal: AbortSignal
  ): Promise<{ exitCode: number; signal: string | null; timedOut: boolean }>;
  writeStdin(sandboxId: string, processId: string, data: Uint8Array, eof?: boolean): Promise<void>;
  resize(sandboxId: string, processId: string, cols: number, rows: number): Promise<void>;
  kill(sandboxId: string, processId: string, sig: "SIGTERM" | "SIGKILL"): Promise<void>;
  destroy(sandboxId: string): Promise<void>;
  healthCheck(sandboxId: string): Promise<SandboxHealthReport>;
}
```

## 4. Unified Go Contract (Host Broker / Daemon Side)

The Go/Rust broker components mirror the exact interface semantics for low-level process and hypervisor orchestration:

```go
package sandbox

import (
	"context"
	"io"
)

type IsolationTier string

const (
	Tier1OSSandbox IsolationTier = "tier1_os_sandbox"
	Tier2MicroVM   IsolationTier = "tier2_microvm"
)

type MountMode string

const (
	MountRO         MountMode = "ro"
	MountRW         MountMode = "rw"
	MountRWNoDelete MountMode = "rw-no-delete"
)

type Capabilities struct {
	Tier                     IsolationTier `json:"tier"`
	BackendName              string        `json:"backendName"`
	SupportsLiveMountAdd     bool          `json:"supportsLiveMountAdd"`
	SupportsRWNoDelete       bool          `json:"supportsRwNoDelete"`
	SupportsPtyResize        bool          `json:"supportsPtyResize"`
	SupportsNetNsIsolation   bool          `json:"supportsNetNsIsolation"`
	SupportsSeccompBPF       bool          `json:"supportsSeccompBpf"`
}

type Driver interface {
	Capabilities() Capabilities
	Create(ctx context.Context, cfg CreateConfig) (string, error)
	Mount(ctx context.Context, sandboxID string, spec MountSpec) error
	Spawn(ctx context.Context, req SpawnRequest, stdout, stderr io.Writer) (ExitStatus, error)
	WriteStdin(ctx context.Context, sandboxID, processID string, data []byte, eof bool) error
	Resize(ctx context.Context, sandboxID, processID string, cols, rows uint16) error
	Kill(ctx context.Context, sandboxID, processID string, sig Signal) error
	Destroy(ctx context.Context, sandboxID string) error
	HealthCheck(ctx context.Context, sandboxID string) (HealthReport, error)
}
```

## 5. Lifecycle, Capability Negotiation, and Error Semantics

### 5.1 Pre-Flight Verification (`probe()`)

Before a session transitions out of `idle`, the Host Control Plane **MUST** execute a non-destructive pre-flight check on the chosen `SandboxDriver`:
- **Tier 1 Linux:** Verify `bwrap` binary signature/version, user namespace availability, and seccomp BPF filter compilation.
- **Tier 2 MicroVM:** Verify `/dev/kvm` (Linux), `Virtualization.framework` entitlement (macOS), or HCS/WSL2 service health (Windows), plus SHA-256 verification of the guest kernel and rootfs bundle.

### 5.2 Strict Capability Enforcement

- If a session requests `rw-no-delete` and the selected driver reports `supportsRwNoDelete === false`, the host **MUST** either route filesystem writes through the host-side `FileSystemController` ([11-filesystem-mounts-and-path-security.md](11-filesystem-mounts-and-path-security.md)) or fail closed with `ERR_CAPABILITY_UNSUPPORTED`. It **MUST NOT** silently upgrade `rw-no-delete` to `rw`.
- If a driver does not support `supportsLiveMountAdd === true`, adding a new workspace folder mid-session **MUST** trigger a clean sandbox restart (`destroy` -> `create` with updated mounts) while keeping the host agent loop alive (`ADR-001`).

### 5.3 Canonical Sandbox Error Codes

| Error Code | Trigger | Required Runtime Action |
| :--- | :--- | :--- |
| `ERR_SANDBOX_UNAVAILABLE` | No conforming Tier 1 or Tier 2 driver available | Abort turn pre-flight; display platform setup instructions |
| `ERR_SANDBOX_ROOT_MOUNT_FORBIDDEN` | Mount spec targets `/`, `/Users`, `/home`, or `C:\` | Reject immediately; emit `critical` security audit event (`THREAT-01`) |
| `ERR_SANDBOX_BOOT_TIMEOUT` | Guest fails `health.ping` within `5000ms` | Destroy partial VM, retry once, then fail closed |
| `ERR_SANDBOX_OOM_KILLED` | Guest process terminated by cgroup/VM memory limit | Return `untrusted_data` exit metadata; preserve host loop |
| `ERR_SANDBOX_RPC_AUTH_FAILED` | Mutual auth or server-side authz check rejected | Terminate sandbox immediately; emit `critical` audit event (`THREAT-03`) |
