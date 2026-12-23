import { validateHostMountPath, type MountMode } from "./path-guard.ts";

/**
 * Tier 2 MicroVM Configuration Generators (OCW-010 / ADR-003 / THREAT-01).
 * Generates hardened configs for:
 *   - Linux Firecracker (KVM) — blocks unprivileged userns & module autoload (CVE-2026-46331)
 *   - macOS Apple Virtualization.framework (VZVirtualMachine)
 *   - Windows Hyper-V HCS
 *
 * Strictly enforces the zero-root-mount invariant across all hypervisors.
 */
export interface MicroVMMountSpec {
  readonly label: string;
  readonly hostPath: string;
  readonly mode: MountMode;
}

export function buildFirecrackerConfig(params: {
  kernelImagePath: string;
  rootfsPath: string;
  scratchDiskPath: string;
  vsockUdsPath: string;
  vcpuCount?: number;
  memSizeMib?: number;
  mounts: readonly MicroVMMountSpec[];
}): Record<string, unknown> {
  // Validate every mount strictly (zero host-root mount invariant).
  const validatedMounts = params.mounts.map((m) => ({
    label: m.label,
    hostPath: validateHostMountPath(m.hostPath),
    mode: m.mode,
  }));
  if (validatedMounts.length === 0) {
    throw new Error("ERR_MOUNT_REQUIRED: at least one explicit workspace mount is required.");
  }
  return {
    "boot-source": {
      kernel_image_path: params.kernelImagePath,
      // Hardened cmdline: zero module loading (blocks act_pedit / CVE-2026-46331), memory poison, no unpriv userns.
      boot_args:
        "console=ttyS0 reboot=k panic=1 pci=off init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 module.sig_enforce=1 sysctl.kernel.unprivileged_userns_clone=0",
    },
    drives: [
      { drive_id: "rootfs", path_on_host: params.rootfsPath, is_root_device: true, is_read_only: true },
      { drive_id: "scratch", path_on_host: params.scratchDiskPath, is_root_device: false, is_read_only: false },
    ],
    "machine-config": {
      vcpu_count: Math.max(1, Math.min(params.vcpuCount ?? 2, 8)),
      mem_size_mib: Math.max(256, Math.min(params.memSizeMib ?? 1024, 8192)),
      smt: false,
    },
    vsock: {
      guest_cid: 3,
      uds_path: params.vsockUdsPath,
    },
    "opencowork-virtiofs-mounts": validatedMounts,
    "network-interfaces": [], // Zero direct NIC — all egress traverses vsock capability proxy!
  };
}

export function buildDarwinVZProfile(params: {
  cpuCount?: number;
  memoryBytes?: number;
  mounts: readonly MicroVMMountSpec[];
}): Record<string, unknown> {
  const validatedMounts = params.mounts.map((m) => ({
    tag: `ocw_${m.label}`,
    hostPath: validateHostMountPath(m.hostPath),
    readOnly: m.mode === "ro",
    allowDelete: m.mode === "rw",
  }));
  return {
    platform: "darwin-arm64",
    framework: "Virtualization.framework",
    cpuCount: Math.max(1, Math.min(params.cpuCount ?? 2, 8)),
    memoryBytes: params.memoryBytes ?? 1024 * 1024 * 1024,
    networkDevices: [], // zero NAT NIC; vsock-only egress proxy
    virtiofsShares: validatedMounts,
    allowFullHostRootMount: false, // explicitly forbids SharedRoot (/mnt/.virtiofs-root)
  };
}

export function buildWindowsHCSProfile(params: {
  cpuCount?: number;
  memoryMb?: number;
  mounts: readonly MicroVMMountSpec[];
}): Record<string, unknown> {
  const validatedMounts = params.mounts.map((m) => ({
    name: m.label,
    hostPath: validateHostMountPath(m.hostPath),
    readOnly: m.mode === "ro",
    followReparsePoints: false, // denies NTFS junction escapes
  }));
  return {
    platform: "win32-x64",
    hypervisor: "HCS",
    cpuCount: Math.max(1, Math.min(params.cpuCount ?? 2, 8)),
    memoryMb: params.memoryMb ?? 1024,
    enableOutboundNat: false,
    plan9Shares: validatedMounts,
    enforceServerSideRpcAuthz: true, // closes Armadin RPC override gap
  };
}
