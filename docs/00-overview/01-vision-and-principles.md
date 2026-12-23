---
id: OCW-001
title: Vision, Non-Goals, and Design Principles
status: Approved Draft
version: 1.0.0
module: 00-overview
owner: Product & Architecture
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
  - REQ-ARCH-002
  - REQ-ARCH-003
  - REQ-KEY-001
---

# 01 — Vision, Non-Goals, and Design Principles

## 1. Vision

**OpenCowork** delivers an autonomous, general-purpose desktop and self-hosted AI coworker under the **Apache-2.0** license. It empowers knowledge workers, developers, and teams to delegate multi-step work across local files, structured deliverables, web browsing, SaaS connectors, and recurring event-driven workflows—**without** sacrificing OS security, vendor independence, multi-key control, or enterprise auditability.

```mermaid
flowchart LR
    U["Knowledge Worker / Team"] --> OC["OpenCowork\n(Desktop / CLI / Self-Hosted)"]
    OC --> M["Any LLM + Multi-Key Pools\n(Anthropic / OpenAI / Gemini / Ollama)"]
    OC --> S["Hardened Sandbox\n(bwrap+seccomp / MicroVM)"]
    OC --> P["Host Capability Proxy\n(Zero-Leak Key Injection)"]
    OC --> T["Triggers & Plugins\n(Cron / Webhook / Email / MCP)"]
```

## 2. Core Design Principles

1. **REQ-ARCH-001 — Environment Containment First:** OpenCowork `MUST` enforce hard, deterministic blast-radius limits at the OS/hypervisor and proxy layers rather than relying on probabilistic model alignment or user bash literacy.
2. **REQ-ARCH-002 — Zero-Leak Credential Isolation:** Raw API keys, OAuth tokens, and private credentials `MUST NOT` enter any guest sandbox, container environment, prompt context, or unredacted log file.
3. **REQ-ARCH-003 — Least-Privilege by Construction:** Every filesystem mount, RPC parameter, network route, MCP server, and browser profile `MUST` default to minimal access (`default-deny`). Full host-root mounts are strictly forbidden.
4. **REQ-KEY-001 — Model Agnosticism & Multi-Key Native:** OpenCowork `MUST` treat LLMs as pluggable, pooled resources supporting multiple providers, key failover, budget caps, and local inference endpoints.
5. **Event-Driven & Reachable:** Unlike strictly prompt-driven desktop assistants, OpenCowork `SHOULD` be safely triggerable by schedules, webhooks, file events, and opt-in inbound email/chat bridges.
6. **Transparent & Auditable:** Every tool invocation, file mutation, policy decision, and outbound request `MUST` emit structured telemetry from the **host broker** (preventing hypervisor EDR blindness).
7. **Ecosystem Compatibility:** OpenCowork `MUST` preserve compatibility with Cowork's file-based plugin and skill conventions (`.claude-plugin/plugin.json`, `.mcp.json`, `commands/`, `skills/*/SKILL.md`).

## 3. Explicit Non-Goals

OpenCowork explicitly does **not** aim to:
- **Guarantee 0% prompt injection at the model layer.** Model alignment is treated strictly as defense-in-depth behind deterministic containment.
- **Act as a full general-purpose OS remote-desktop platform** (host Computer Use is strictly opt-in, off by default, and clearly marked unsandboxed).
- **Bundle proprietary 10 GB vendor VM images.** Minimal rootfs images stay under 500 MB uncompressed where possible.
- **Support silent fallback to unsandboxed host execution.** If the configured sandbox backend is unavailable, execution `MUST` fail closed (see [08-sandbox-driver-interface.md](../02-sandboxing/08-sandbox-driver-interface.md)).
- **Operate multi-tenant public SaaS billing out of the box** (v1 targets local/BYOK and self-hosted team multi-tenancy; see [31-self-hosted-cloud-and-enterprise.md](../07-client-and-deployment/31-self-hosted-cloud-and-enterprise.md)).

## 4. Parity & Improvement Matrix vs. Claude Cowork (Dec 2026)

| Dimension | Claude Cowork (2026 Baseline) | OpenCowork Design | Linked Spec |
| :--- | :--- | :--- | :--- |
| **License & Source** | Proprietary closed-source | Open-source (`Apache-2.0`) | [33-monorepo-layout-and-coding-standards.md](../08-delivery-and-adrs/33-monorepo-layout-and-coding-standards.md) |
| **Model Support** | Anthropic models only | Any OpenAI/Anthropic/Gemini/Ollama endpoint + multi-key pools | [15-multi-key-llm-router.md](../03-networking-and-keys/15-multi-key-llm-router.md) |
| **Agent Loop Placement** | Shifted full-VM → host-loop (May 2026) | Host-loop from day 1; code exec strictly sandboxed | [03-system-architecture.md](03-system-architecture.md) |
| **Local Host Root Mount** | `SharedRoot` mounted `/mnt/.virtiofs-root` rw | **Forbidden** — explicit workspace folders only | [11-filesystem-mounts-and-path-security.md](../02-sandboxing/11-filesystem-mounts-and-path-security.md) |
| **Guest Kernel Hardening** | Unpriv user namespaces + `AF_NETLINK` allowed | Disabled; default-deny seccomp + `NoNewPrivileges=1` | [09-linux-bwrap-seccomp-backend.md](../02-sandboxing/09-linux-bwrap-seccomp-backend.md), [10-microvm-backends.md](../02-sandboxing/10-microvm-backends.md) |
| **Host↔VM RPC Authz** | Authenticode check only; params trusted | Mutual auth + strict server-side parameter authorization | [12-host-vm-rpc-protocol.md](../02-sandboxing/12-host-vm-rpc-protocol.md) |
| **Egress Control** | Domain allowlist (fixed Files API via MITM) | Capability proxy `(session, domain, port, path, method)` + auth-header stripping | [13-capability-egress-proxy.md](../03-networking-and-keys/13-capability-egress-proxy.md), [14-credential-vault-and-injection.md](../03-networking-and-keys/14-credential-vault-and-injection.md) |
| **Local MCP Isolation** | Moved to host unsandboxed (May 2026) | Host broker wraps each local MCP in `srt`/container | [17-mcp-broker-and-isolation.md](../04-extensibility/17-mcp-broker-and-isolation.md) |
| **Browser Automation** | Side-panel browser or real host Chrome | Ephemeral containerized Playwright (cookie import opt-in) | [21-isolated-browser-engine.md](../05-automation-and-ui-control/21-isolated-browser-engine.md) |
| **Triggers** | Prompt + scheduled tasks (Dispatch retired) | Prompt + cron + HMAC webhooks + `fs.watch` + email/chat bridges | [23-event-triggers-and-scheduler.md](../05-automation-and-ui-control/23-event-triggers-and-scheduler.md) |
| **Audit & Transcripts** | Opaque VM (EDR gap); `audit.jsonl` persisted | Host-side live OTLP + `0600` SQLite + guaranteed child purge | [07-session-lifecycle-and-storage.md](../01-core-runtime/07-session-lifecycle-and-storage.md), [28-audit-logging-and-opentelemetry.md](../06-security-and-ops/28-audit-logging-and-opentelemetry.md) |
| **Plugin Compatibility** | Native `.claude-plugin/plugin.json` & `SKILL.md` | Full schema compatibility + static supply-chain scanner | [18-plugin-manifest-and-packaging.md](../04-extensibility/18-plugin-manifest-and-packaging.md), [19-skills-and-commands-spec.md](../04-extensibility/19-skills-and-commands-spec.md) |
| **Linux Desktop** | Beta (Dec 2026) | First-class Tier 1 (`bwrap`) & Tier 2 (Firecracker) | [09-linux-bwrap-seccomp-backend.md](../02-sandboxing/09-linux-bwrap-seccomp-backend.md), [10-microvm-backends.md](../02-sandboxing/10-microvm-backends.md) |

## 5. Target Personas

1. **Solo Operator / Knowledge Worker:** Uses the Tauri v2 desktop app with BYOK keys (mixing free/cheap + frontier keys) to organize files, research, and generate deliverables safely.
2. **Developer / Power User:** Uses the `opencowork` CLI, custom MCP connectors, `SKILL.md` workflows, and headless cron daemon.
3. **Enterprise Security / Platform Team:** Deploys self-hosted OpenCowork workers with OIDC/RBAC, central Credential Vault, signed MDM policies, and live OTLP streaming into a SIEM.
