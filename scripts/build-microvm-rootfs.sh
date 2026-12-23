#!/usr/bin/env bash
# Reproducible minimal hardened rootfs specification for OpenCowork Tier 2 MicroVMs (OCW-010).
# Targets <500 MB uncompressed Alpine Linux with:
#   - Zero host-root mount support
#   - Unprivileged user namespaces disabled
#   - Kernel module autoload disabled (mitigates act_pedit / CVE-2026-46331)
#   - No direct network NIC (vsock proxy bridge only)
set -euo pipefail

OUT_DIR="${1:-./dist/microvm}"
mkdir -p "$OUT_DIR"

cat > "$OUT_DIR/sysctl-hardening.conf" <<'EOF'
kernel.unprivileged_userns_clone = 0
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.modules_disabled = 1
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
net.ipv4.conf.all.rp_filter = 1
EOF

echo "Hardened MicroVM sysctl policy written to $OUT_DIR/sysctl-hardening.conf"
echo "Note: Booting Firecracker requires Linux /dev/kvm on the target host."
