---
id: OCW-009
title: Linux Bubblewrap and Seccomp-BPF Backend (Tier 1)
status: Approved Draft
version: 1.0.0
module: 02-sandboxing
owner: Sandboxing Working Group
dependencies:
  - OCW-002
  - OCW-008
  - OCW-011
threats:
  - THREAT-01
  - THREAT-02
  - THREAT-09
requirements:
  - REQ-SBX-001
  - REQ-SBX-004
  - TEST-SR-01
  - TEST-SR-03
---

# 09 — Linux Bubblewrap and Seccomp-BPF Backend (Tier 1)

## 1. Purpose and Threat Mitigation

On Linux hosts without KVM hardware virtualization (or in low-latency interactive/MCP modes), OpenCowork implements `tier1_os_sandbox` using **`bubblewrap` (`bwrap`)** combined with a **default-deny `seccomp-BPF` syscall filter**, Linux `cgroups v2` resource limits, and zero-direct-network namespace isolation.

In July 2026 (`THREAT-01` / `SharedRoot`), sandbox escapes abused unprivileged `unshare(CLONE_NEWUSER)` and `AF_NETLINK` sockets inside guests to escalate capabilities and reach kernel attack surfaces. This backend eliminates those vectors (`TEST-SR-03`) while preserving compatibility with Anthropic's open-source `@anthropic-ai/sandbox-runtime` (`srt`) semantics for local MCP servers ([17-mcp-broker-and-isolation.md](../04-extensibility/17-mcp-broker-and-isolation.md)).

## 2. Isolation Architecture

```mermaid
flowchart TB
    Broker["Host Broker\n(Trust Zone 1)"] -->|"1. Open seccomp BPF fd\n2. Create cgroup v2 leaf\n3. Spawn bwrap"| Bwrap["bubblewrap Launcher\n--unshare-all --die-with-parent --new-session"]
    Bwrap -->|"Applies PR_SET_NO_NEW_PRIVS=1\n& seccomp fd"| Child["Sandboxed Process\n(UID 65534 / Unprivileged)"]
    Child -->|"Read-only system libs"| RO["/usr /lib /bin (ro-bind)"]
    Child -->|"Scoped folder mounts"| WS["/workspace/<alias>\n(ro | rw | rw-no-delete)"]
    Child -->|"Ephemeral scratch"| TMP["/tmp (tmpfs nodev,nosuid)"]
    Child -->|"Unix socket / loopback bridge"| Proxy["Host Capability Egress Proxy\n(AF_INET/AF_NETLINK blocked)"]
```

## 3. Mandatory `bubblewrap` Invocation Flags

Every Tier 1 Linux invocation **MUST** construct `bwrap` arguments exclusively in the Host Broker (never from model or RPC caller strings):

```bash
bwrap \
  --unshare-all \
  --die-with-parent \
  --new-session \
  --clearenv \
  --setenv HOME /home/sandbox \
  --setenv TMPDIR /tmp \
  --setenv PATH /usr/local/bin:/usr/bin:/bin \
  --setenv HTTP_PROXY http://127.0.0.1:18080 \
  --setenv HTTPS_PROXY http://127.0.0.1:18080 \
  --setenv NO_PROXY "" \
  --proc /proc \
  --dev /dev \
  --tmpfs /tmp \
  --tmpfs /home/sandbox \
  --ro-bind /usr /usr \
  --ro-bind /lib /lib \
  --ro-bind-try /lib64 /lib64 \
  --ro-bind /bin /bin \
  --ro-bind /etc/resolv.conf /etc/resolv.conf \
  --ro-bind /etc/ssl/certs /etc/ssl/certs \
  --bind /run/opencowork/proxy-sock/sess_0194 /run/opencowork/proxy.sock \
  --ro-bind /home/alex/docs /workspace/docs \
  --seccomp 3 \
  --chdir /workspace/docs \
  -- /bin/sh -lc "..."
```

### 3.1 Normative Namespace & Environment Rules

1. **`--unshare-all`:** Unshares user, PID, IPC, UTS, cgroup, and network namespaces. Inside the sandbox, no host network interfaces (`eth0`, `wlan0`) exist—only `lo` or the host-mounted Unix domain socket to the Capability Proxy ([13-capability-egress-proxy.md](../03-networking-and-keys/13-capability-egress-proxy.md)).
2. **`--die-with-parent` & `--new-session`:** Guarantees the kernel sends `SIGKILL` to the sandbox PID 1 if the host broker dies, and calls `setsid()` to prevent `TIOCSTI` terminal-injection attacks against the parent PTY.
3. **`--clearenv`:** Strips all host environment variables (`AWS_SECRET_ACCESS_KEY`, `ANTHROPIC_API_KEY`, `SSH_AUTH_SOCK`, etc.) before injecting only scrubbed variables.
4. **Prohibited Flags:** `--share-net`, `--dev-bind / /`, and `--bind / /` are **strictly forbidden** (`TEST-SR-01`).

## 4. Default-Deny `seccomp-BPF` Allowlist Policy

OpenCowork **MUST NOT** rely on a permissive blocklist alone; it compiles a **default-deny (`SECCOMP_RET_KILL_PROCESS` or `SECCOMP_RET_ERRNO(EPERM)`)** BPF filter passed via `--seccomp <fd>` after `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` (`NoNewPrivileges=1`).

### 4.1 Explicitly Blocked Syscalls & Socket Families (`THREAT-01`, `TEST-SR-03`)

Even if a syscall appears in generic container defaults, the OpenCowork Tier 1 profile **MUST** explicitly block (`EPERM`) the following:

| Syscall / Argument Filter | Rationale | Threat Mitigated |
| :--- | :--- | :--- |
| `unshare`, `setns` | Prevent nested user/network namespace creation inside guest | `THREAT-01` |
| `clone` (with `CLONE_NEWUSER \| CLONE_NEWNET \| CLONE_NEWNS \| CLONE_NEWPID`), `clone3` | Block namespace escapes via `clone3` struct flags | `THREAT-01` |
| `socket(AF_NETLINK, ...)`, `socket(AF_PACKET, ...)`, `socket(AF_VSOCK, ...)` | Block netlink route/tc (`act_pedit`) kernel triggers and raw packet sockets | `THREAT-01` |
| `ptrace`, `process_vm_readv`, `process_vm_writev` | Prevent cross-process memory inspection within sandbox | `THREAT-01` |
| `mount`, `umount2`, `pivot_root`, `fsopen`, `fsmount`, `move_mount` | Block dynamic filesystem/overlayfs mounting | `THREAT-01` |
| `bpf`, `perf_event_open`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module` | Block kernel eBPF loading and module injection | `THREAT-01` |
| `userfaultfd` | Prevent race-condition heap spray exploitation | `THREAT-01` |
| `keyctl`, `add_key`, `request_key` | Prevent Linux kernel keyring access | `THREAT-02` |
| `io_uring_setup`, `io_uring_enter`, `io_uring_register` | Block `io_uring` kernel bypass surface | `THREAT-01` |

### 4.2 Policy Profile Schema (JSON)

```json
{
  "profileId": "ocw-tier1-linux-strict-v1",
  "defaultAction": "ERRNO_EPERM",
  "noNewPrivileges": true,
  "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
  "conditionalAllow": [
    {
      "syscall": "socket",
      "argIndex": 0,
      "op": "IN",
      "values": ["AF_UNIX", "AF_INET", "AF_INET6"]
    },
    {
      "syscall": "clone",
      "argIndex": 0,
      "op": "MASKED_EQ_ZERO",
      "mask": "CLONE_NEWUSER|CLONE_NEWNET|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWIPC|CLONE_NEWUTS|CLONE_NEWCGROUP"
    }
  ],
  "explicitDeny": [
    "unshare",
    "clone3",
    "setns",
    "ptrace",
    "mount",
    "umount2",
    "pivot_root",
    "bpf",
    "kexec_load",
    "kexec_file_load",
    "userfaultfd",
    "io_uring_setup",
    "init_module",
    "finit_module"
  ]
}
```

## 5. Compatibility with `@anthropic-ai/sandbox-runtime` (`srt`)

OpenCowork supports `@anthropic-ai/sandbox-runtime` (`srt`) as a standardized policy wrapper for local `stdio` MCP servers ([17-mcp-broker-and-isolation.md](../04-extensibility/17-mcp-broker-and-isolation.md)) and lightweight tool wrappers:
- OpenCowork translates `SandboxCreateConfig` into an `srt` configuration object (`filesystem.denyRead`, `filesystem.allowWrite`, `network.allowedDomains`, `network.httpProxyPort`).
- **Hardening Delta Over Vanilla `srt`:** When running on Linux, OpenCowork **MUST** layer its stricter default-deny `seccomp-BPF` profile (blocking `clone3`, `userfaultfd`, `io_uring_setup`, and `AF_NETLINK`) on top of `srt`, and **MUST** route `srt` proxy traffic through OpenCowork's host Capability Egress Proxy so path/method rules and credential stripping (`TEST-PX-01`, `TEST-PX-02`) apply uniformly.

## 6. `rlimit` and `cgroup v2` Resource Caps

Every Tier 1 sandbox runs inside a dedicated systemd scope or `cgroup v2` leaf (`/sys/fs/cgroup/opencowork.slice/sess_<id>`) enforced **outside** the sandbox:

| Resource | `cgroup v2` / `rlimit` Control | Interactive Default | Cron Default |
| :--- | :--- | :--- | :--- |
| **Memory** | `memory.max` + `memory.swap.max = 0` | `2048 MiB` | `1024 MiB` |
| **CPU** | `cpu.max` | `200000 100000` (2 cores) | `100000 100000` (1 core) |
| **Process Count** | `pids.max` | `128` | `64` |
| **File Descriptors** | `RLIMIT_NOFILE` | `1024` | `512` |
| **Max File Size** | `RLIMIT_FSIZE` | `512 MiB` | `256 MiB` |
| **Core Dumps** | `RLIMIT_CORE` | `0` (disabled) | `0` (disabled) |

If `cgroup v2` delegation is unavailable in a rootless container environment, the broker falls back to `setrlimit` (`RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, `RLIMIT_CORE`) and logs `sandbox.cgroup_delegation_absent` while maintaining full `bwrap` + `seccomp-BPF` enforcement.
