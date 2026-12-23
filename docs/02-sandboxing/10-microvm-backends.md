---
id: OCW-010
title: MicroVM Hypervisor Backends (Tier 2)
status: Approved Draft
version: 1.0.0
module: 02-sandboxing
owner: Sandboxing Working Group
dependencies:
  - OCW-002
  - OCW-008
  - OCW-011
  - OCW-012
threats:
  - THREAT-01
  - THREAT-03
  - THREAT-07
requirements:
  - REQ-SBX-001
  - REQ-SBX-002
  - REQ-SBX-005
  - TEST-SR-01
  - TEST-SR-03
---

# 10 — MicroVM Hypervisor Backends (Tier 2)

## 1. Purpose and Threat Context

Tier 2 (`tier2_microvm`) provides hardware-virtualized isolation with a dedicated minimal Linux guest kernel per session. It is the **default** tier on macOS (`Virtualization.framework`), Linux hosts with `/dev/kvm`, and Windows hosts with Hyper-V HCS, and is mandatory for enterprise high-assurance policies.

In July 2026 (`THREAT-01`), researchers escaped the Cowork VM by combining unrestricted `virtio-fs` host-root exposure (`/mnt/.virtiofs-root`), unprivileged `unshare(CLONE_NEWUSER)`, `AF_NETLINK`, and Linux traffic-control module autoloading (`act_pedit` / `CVE-2026-46331`). OpenCowork eliminates all parts of that chain structurally.

## 2. Multi-Platform Hypervisor Architecture

```mermaid
flowchart TB
    Driver["SandboxDriver (tier2_microvm)"] --> Linux["Linux KVM\nFirecracker v1.10+"]
    Driver --> Mac["macOS 14+ arm64\nApple Virtualization.framework\n(VZVirtualMachine)"]
    Driver --> Win["Windows 11\nHyper-V HCS (Primary)\nor Hardened WSL2 Utility VM"]

    Linux --> Guest["Verified Minimal Guest\nKernel + <500MB Rootfs\n(init = ocw-guestd)"]
    Mac --> Guest
    Win --> Guest

    Guest <-->|"vsock / named pipe\nFramed RPC (OCW-012)"| HostRPC["Host RPC Server\n(Strict Authz)"]
    Guest -->|"virtio-fs per-folder\n(Zero Root Mount)"| Mounts["Host Mount Controller\n(OCW-011)"]
    Guest -->|"vsock-to-proxy only\n(No eth0 / No internet)"| Proxy["Host Capability Proxy"]
```

## 3. Platform Backend Specifications

### 3.1 Linux: Firecracker (`/dev/kvm`)

- **VMM Binary:** Verified `firecracker` (`>= v1.10`) launched per session inside a dedicated host `jailer` sandbox (`--uid`, `--gid`, `--chroot-base-dir`, seccomp level 2).
- **Devices Attached:**
  - `rootfs` drive (`ext4` read-only base image, `is_root_device: true`, `is_read_only: true`).
  - `scratch` drive (ephemeral per-session sparse `ext4` disk for `/tmp` and `/home/sandbox`, destroyed on `session.destroy`).
  - `vsock` device (`guest_cid >= 3`, UDS host path with `0600` perms) for RPC (`port 5000`) and proxy tunneling (`port 5001`).
  - **No `net-iface` (TAP/tun) device** is attached by default—all outbound traffic traverses `vsock:5001` into the host Capability Proxy ([13-capability-egress-proxy.md](../03-networking-and-keys/13-capability-egress-proxy.md)).
  - Workspace folders are shared via `vhost-user-fs` (`virtiofsd` running with `--sandbox=namespace --seccomp` and `--shared-dir` pinned per folder; **never** `/`).

### 3.2 macOS (`arm64`, macOS 14+): Apple `Virtualization.framework`

- **API:** Native Swift/Rust helper using `VZVirtualMachineConfiguration` + `VZLinuxBootLoader` (or `VZEFIBootLoader` when required) with `com.apple.security.virtualization` entitlement.
- **Devices Attached:**
  - `VZVirtioBlockDeviceConfiguration` (read-only rootfs + ephemeral session sparse disk).
  - `VZVirtioSocketDeviceConfiguration` (`VZVirtioSocketListener` on host) for RPC (`5000`) and egress proxy (`5001`).
  - `VZVirtioFileSystemDeviceConfiguration` (`virtio-fs`) **strictly one share tag per explicitly authorized workspace directory** (e.g., tag `ocw_m0` -> `/Users/alex/project`). Mounting `/` or `/Users` is forbidden (`TEST-SR-01`).
  - **No `VZVirtioNetworkDeviceConfiguration`:** Removing the virtual NIC prevents raw guest socket bypasses; DNS and HTTP/HTTPS resolve solely over `vsock` to the host proxy.

### 3.3 Windows 11: Hyper-V HCS (Primary) & WSL2 Fallback

- **Primary (Hyper-V Host Compute Service / `hcsshim`):** Boots the signed OpenCowork Linux utility VM via Hyper-V isolation (`VmCompute`), exposing Plan9 / `virtio-fs` per-folder shares and Hyper-V sockets (`AF_HYPERV`) for RPC and egress proxy.
- **Fallback (Hardened WSL2 Distro):** When Hyper-V HCS is disabled by policy but WSL2 is enabled:
  - **Mandatory Hardening:** OpenCowork **MUST** disable Windows-host interop (`[interop] enabled=false, appendWindowsPath=false` in `/etc/wsl.conf`) and **MUST NOT** mount `/mnt/c` (`[automount] enabled=false`). Only explicitly selected workspace folders are bind-mounted into the isolated WSL2 mount namespace with `bwrap` + `seccomp-BPF` inside the WSL2 VM.
  - If neither HCS nor hardened WSL2 is available, the driver **MUST** fail closed (`ERR_SANDBOX_UNAVAILABLE`).

## 4. Minimal Hardened Guest Kernel and Rootfs (`< 500 MB`)

### 4.1 Rootfs Profile

- **Base Distribution:** Alpine Linux `3.21` (musl) or Debian `bookworm-slim` stripped image (`<= 380 MiB` compressed warm bundle, `<= 490 MiB` uncompressed ext4).
- **Preinstalled Toolchain:** `bash`, `coreutils`, `git`, `curl`, `ca-certificates`, `python3`, `nodejs` (v22), `ripgrep`, `jq`, and the static Go guest daemon `ocw-guestd` running as PID 1 (`init=/sbin/ocw-guestd`).
- **Removed Attack Surfaces:** Zero SUID/SGID binaries (`find / -perm /6000` empty), no SSH daemon, no `sudo`, no `docker` socket, no `strace`/`gdb` in production image.

### 4.2 Guest Kernel Hardening & `CVE-2026-46331` Mitigation (`TEST-SR-03`)

The OpenCowork guest Linux kernel (`6.12 LTS` custom minimal config) **MUST** enforce:

1. **Compile-Time Stripping:** `CONFIG_MODULES=n` (disables runtime kernel module autoloading completely, neutralizing `act_pedit` / `CVE-2026-46331` and `request_module` exploits), `CONFIG_USER_NS=n` (or runtime lock), `CONFIG_NET_CLS_ACT=n`, `CONFIG_NET_SCH_INGRESS=n`, `CONFIG_USERFAULTFD=n`, `CONFIG_KEXEC=n`.
2. **Boot-Time Kernel Cmdline & Sysctls:**

```text
console=ttyS0 reboot=k panic=1 pci=off nomodule init=/sbin/ocw-guestd lockdown=confidentiality
```

```ini
# /etc/sysctl.d/99-opencowork-hardening.conf (applied by ocw-guestd before dropping privs)
kernel.unprivileged_userns_clone = 0
kernel.modules_disabled = 1
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
kernel.yama.ptrace_scope = 3
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
```

3. **Guest Process Execution:** `ocw-guestd` forks tool commands under unprivileged UID `1000` (`sandbox`) with `PR_SET_NO_NEW_PRIVS=1` and the same Tier 1 `seccomp-BPF` filter ([09-linux-bwrap-seccomp-backend.md](09-linux-bwrap-seccomp-backend.md)) as defense-in-depth inside the VM.

## 5. Warm-Bundle Verification and Ephemeral Session Disks

### 5.1 Signed Warm Bundle (`zstd` + `SHA-256`)

Guest kernel and rootfs images are distributed as versioned `.ocw-vm-bundle.tar.zst` archives accompanied by a JSON manifest signed with Ed25519:

```json
{
  "bundleVersion": "1.2.0",
  "arch": "arm64",
  "platform": "darwin-vz",
  "createdAtIso": "2026-12-20T00:00:00Z",
  "artifacts": {
    "vmlinux": {
      "filename": "vmlinux-6.12.14-ocw",
      "sizeBytes": 18432512,
      "sha256": "a4f2c91e88d3b0b8e57d2c10f2f7b1a69e4d1234567890abcdef1234567890ab"
    },
    "rootfs": {
      "filename": "rootfs-alpine-3.21.ext4.zst",
      "sizeBytes": 142606336,
      "sha256": "7b91e04c55a123456789abcdef0123456789abcdef0123456789abcdef012345"
    }
  },
  "ed25519SignatureBase64": "mY3xK9pQ2vR8sT1wZ5aB7cD9eF1gH3jK5lM7nP9qR1sT3uV5wX7yZ9aB1cD3eF5gH7jK9lM1nP3qR5sT7uV9wA=="
}
```

- **Pre-Boot Verification:** Before booting any MicroVM, the host broker **MUST** verify the Ed25519 signature of the manifest and recompute `SHA-256` over the cached `vmlinux` and `rootfs.ext4` files. Mismatches **MUST** abort boot with `ERR_VM_IMAGE_INTEGRITY_FAILED`.

### 5.2 Ephemeral Session Disk Lifecycle

- At `SandboxDriver.create`, the host creates a sparse ephemeral `ext4` image (`~/.opencowork/runtime/<sandbox_id>/scratch.ext4`, mode `0600`, default `2 GiB` sparse cap) mounted at `/tmp` and `/home/sandbox` inside the guest.
- Base `rootfs.ext4` is mounted **strictly read-only** (`ro`) so sessions cannot persist changes across VM boots.
- On `SandboxDriver.destroy` (or host startup orphan sweep), `scratch.ext4` is unlinked immediately, leaving zero cross-session guest state.
