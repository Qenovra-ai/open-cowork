# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities. Report vulnerabilities privately via GitHub Private Vulnerability Reporting (or the repository security advisory mailbox once published).

## Response SLAs (`OCW-035`)

| Severity (CVSS 4.0) | Acknowledgement | Triage | Target Fix Release |
| :--- | :--- | :--- | :--- |
| **Critical** (sandbox escape, credential leak, RPC override) | 24 hours | 72 hours | **7 days** (+ regression test in `tests/redteam/`) |
| **High** | 48 hours | 5 days | 14 days |
| **Medium / Low** | 5 days | 10 days | Next scheduled release |

## Non-Negotiable Security Invariants

1. **Zero host-root mount (`ADR-003`):** Never mount `/` or `$HOME` directly into any sandbox or MicroVM.
2. **Zero plaintext credentials in sandboxes (`ADR-004`):** Keys live exclusively in the host Vault and are injected outbound by `packages/egress-proxy` after stripping caller auth headers.
3. **Server-side RPC authorization (`OCW-012`):** Caller-supplied `isResume`, `user`, `uid`, `gid`, `allowedDomains`, and `mounts` overrides are always rejected.
4. **Fail-closed sandboxing:** Missing `bubblewrap` / hypervisor never falls back silently to host execution.
