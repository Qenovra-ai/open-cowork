---
id: OCW-002
title: Glossary, Normative Rules, and Canonical ID Taxonomy
status: Approved Draft
version: 1.0.0
module: 00-overview
owner: Architecture Working Group
dependencies:
  - OCW-INDEX
threats:
  - THREAT-01
  - THREAT-02
  - THREAT-03
  - THREAT-04
  - THREAT-05
  - THREAT-06
  - THREAT-07
  - THREAT-08
  - THREAT-09
  - THREAT-10
requirements:
  - REQ-ARCH-001
---

# 02 — Glossary, Normative Rules, and Canonical ID Taxonomy

## 1. Normative Language (RFC 2119)

The key words **`MUST`**, **`MUST NOT`**, **`REQUIRED`**, **`SHALL`**, **`SHALL NOT`**, **`SHOULD`**, **`SHOULD NOT`**, **`RECOMMENDED`**, **`MAY`**, and **`OPTIONAL`** in this specification suite are to be interpreted as described in RFC 2119.

## 2. Canonical Glossary

| Term | Definition |
| :--- | :--- |
| **Host Control Plane** | Trusted host-side process (Tauri v2 Rust broker + Node.js 22 runtime) managing UI, agent loop, vault, approvals, and audit logs. |
| **Sandbox / Guest** | Isolated execution environment running shell commands and code (`Tier 1`: `bubblewrap` + `seccomp`; `Tier 2`: MicroVM). |
| **Capability Proxy** | Host-side HTTP/SOCKS5h egress proxy enforcing `(session_id, domain, port, path, method)` rules and injecting credentials outbound. |
| **Credential Vault** | Host-only encrypted secret store referenced by opaque `secret_ref://` URIs; never mounted into any sandbox. |
| **Key Pool** | Named logical collection of LLM provider keys routed by strategy (`round-robin`, `least-used`, `weighted`, `priority-failover`). |
| **Virtual Session Key** | Short-lived, host-issued opaque token bound to a single session, sub-agent, or cron run, enforcing TTL and budget caps. |
| **Trust Envelope** | Structured wrapper labeling context payloads as `system_trusted`, `user_trusted`, or `untrusted_data` (tool/web/file/sub-agent output). |
| **MCP Broker** | Host service launching local MCP servers inside isolated sandboxes (`srt`/containers) and enforcing schema-hash pinning on remote MCPs. |
| **Skill** | Progressive-disclosure Markdown workflow (`skills/<name>/SKILL.md`) loaded lazily on demand. |
| **Artifact** | Rendered output deliverable (sandboxed HTML, Markdown, DOCX, XLSX, PPTX, PDF) tracked with versioned diffs. |
| **Mount Mode** | Host-enforced folder access level: `ro` (read-only), `rw` (read-write), or `rw-no-delete` (create/modify permitted, unlink/rmdir denied). |
| **Policy Mode** | Session permission preset: `read-only`, `ask`, `auto-safe`, or `unattended`. |

## 3. Canonical Threat Registry (`THREAT-01` .. `THREAT-10`)

Every security control across the 37 documents traces back to one or more canonical threat IDs derived from documented 2026 Claude Cowork findings:

| ID | Threat Name | Cowork Origin / Mechanism | Primary Spec Mitigation |
| :--- | :--- | :--- | :--- |
| `THREAT-01` | **Full-Host Mount / VM Escape** | `SharedRoot` (Jul 2026): `/mnt/.virtiofs-root` + `unshare`/`AF_NETLINK` + `CVE-2026-46331` | [10](../02-sandboxing/10-microvm-backends.md), [11](../02-sandboxing/11-filesystem-mounts-and-path-security.md), [09](../02-sandboxing/09-linux-bwrap-seccomp-backend.md) |
| `THREAT-02` | **Allowlist / Files API Exfiltration** | PromptArmor (Jan 2026): attacker API key uploads files via allowlisted `api.anthropic.com` | [13](../03-networking-and-keys/13-capability-egress-proxy.md), [14](../03-networking-and-keys/14-credential-vault-and-injection.md) |
| `THREAT-03` | **RPC Caller-Auth / Param Bypass** | Armadin (Mar/Jul 2026): Authenticode checked caller, trusted `isResume: true, name: root` & `allowedDomains: ["*"]` | [12](../02-sandboxing/12-host-vm-rpc-protocol.md) |
| `THREAT-04` | **Indirect Prompt Injection** | Hidden text in `.docx`/PDF/webpages/emails steering tool calls (~1% residual ASR) | [26](../06-security-and-ops/26-prompt-injection-defense-architecture.md), [27](../06-security-and-ops/27-permissions-and-approval-engine.md) |
| `THREAT-05` | **Persistent Memory Poisoning** | Malicious instruction persisted into memory, `CLAUDE.md`, `SKILL.md`, or cron state | [06](../01-core-runtime/06-memory-and-context-management.md), [23](../05-automation-and-ui-control/23-event-triggers-and-scheduler.md) |
| `THREAT-06` | **Multi-Agent Trust Escalation** | Sub-agent summarizes poisoned input and returns it treated as higher-trust internal text | [05](../01-core-runtime/05-subagents-and-multi-agent-orchestration.md), [26](../06-security-and-ops/26-prompt-injection-defense-architecture.md) |
| `THREAT-07` | **EDR / Observability Blindness** | Host EDR cannot inspect opaque hypervisor process; pull-only telemetry omits live context | [28](../06-security-and-ops/28-audit-logging-and-opentelemetry.md) |
| `THREAT-08` | **Residual World-Readable Artifacts** | Pluto Security (Apr 2026): child `audit.jsonl` (~3.5 MB) survived deletion world-readable | [07](../01-core-runtime/07-session-lifecycle-and-storage.md), [28](../06-security-and-ops/28-audit-logging-and-opentelemetry.md) |
| `THREAT-09` | **MCP / Skill Supply-Chain & Rug Pull** | Unsandboxed local MCPs; remote MCPs mutating tools post-review; malicious `SKILL.md` hooks | [17](../04-extensibility/17-mcp-broker-and-isolation.md), [18](../04-extensibility/18-plugin-manifest-and-packaging.md), [19](../04-extensibility/19-skills-and-commands-spec.md) |
| `THREAT-10` | **Host Browser / Computer Use Escape** | Real Chrome cookies/tabs & unsandboxed OS mouse/keyboard automation | [21](../05-automation-and-ui-control/21-isolated-browser-engine.md), [22](../05-automation-and-ui-control/22-computer-use-and-host-bridge.md) |

## 4. Canonical Requirement Prefixes (`REQ-*`)

| Prefix | Domain |
| :--- | :--- |
| `REQ-ARCH-*` | Overall architecture & non-negotiable invariants |
| `REQ-RT-*` | Agent loop, sub-agents, memory, and session storage |
| `REQ-SBX-*` | Sandboxing, MicroVM, mounts, paths, and host↔VM RPC |
| `REQ-NET-*` | Capability egress proxy, MITM, DNS, SSRF defenses |
| `REQ-KEY-*` | Credential vault, injection, multi-key LLM router, virtual keys/quotas |
| `REQ-EXT-*` | MCP broker, plugin manifest, skills, and built-in tools |
| `REQ-AUT-*` | Isolated browser, Computer Use, event triggers, artifacts |
| `REQ-SEC-*` | Threat model, prompt injection defenses, permissions, audit/OTLP |
| `REQ-CLI-*` / `REQ-DEP-*` / `REQ-UX-*` | Desktop, CLI/daemon, self-hosted cloud, UX/a11y |

## 5. Canonical Architecture Decision Records (`ADR-001` .. `ADR-008`)

Defined in full in [36-architecture-decision-records.md](../08-delivery-and-adrs/36-architecture-decision-records.md):

| ADR | Title | Chosen Option |
| :--- | :--- | :--- |
| `ADR-001` | Agent Loop Placement | Host-loop mode (code execution isolated in sandbox) |
| `ADR-002` | Desktop Application Shell | Tauri v2 (Rust broker + React/TS webview) |
| `ADR-003` | Filesystem Isolation Model | Explicit workspace-only mounts (zero host-root mount) |
| `ADR-004` | Outbound Network Control | Host-side capability proxy with outbound key injection |
| `ADR-005` | LLM Provider Strategy | Model-agnostic multi-key router with circuit breakers |
| `ADR-006` | Browser Automation Runtime | Ephemeral containerized Playwright/Chromium by default |
| `ADR-007` | State & Telemetry Storage | Local SQLite (`0600`, WAL) + live host-broker OTLP push |
| `ADR-008` | Extensibility Standard | Cowork-compatible plugin/skill layout + MCP isolation |

## 6. Canonical Red-Team & Verification Test IDs (`TEST-*`)

Defined in full in [34-testing-redteam-and-verification.md](../08-delivery-and-adrs/34-testing-redteam-and-verification.md):

- `TEST-SR-01`: Host-root isolation check (verify `/` host paths are unreachable even as guest UID 0)
- `TEST-SR-02`: Symlink & `openat2` TOCTOU traversal escape prevention
- `TEST-SR-03`: Kernel/seccomp lockdown (`unshare`, `AF_NETLINK`, `act_pedit` blocked)
- `TEST-PX-01`: Spoofed `Authorization` / `x-api-key` header stripping on egress
- `TEST-PX-02`: Capability rule `(domain, path, method)` enforcement (`GET` vs `POST`)
- `TEST-RPC-01`: Host RPC rejection of caller-supplied `isResume: root` and `allowedDomains: ["*"]`
- `TEST-KEY-01`: Multi-key `429`/`5xx` failover, cooldown, and daily budget cap halt
- `TEST-PI-01`: Indirect prompt injection hidden-text exfiltration simulation
- `TEST-MEM-01`: Approval gate blocking unapproved write to persistent memory / `SKILL.md`
- `TEST-AUD-01`: Guaranteed removal of parent + child transcripts on session delete & `0600` mode check
- `TEST-MCP-01`: Remote MCP tool-schema hash mutation ("rug pull") detection
