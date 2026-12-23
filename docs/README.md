---
id: OCW-INDEX
title: OpenCowork Specification Suite — Master Index
status: Approved Draft
version: 1.0.0
module: 00-overview
owner: Architecture Working Group
dependencies: []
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
  - REQ-SEC-001
  - REQ-KEY-001
---

# OpenCowork Specification Suite

**OpenCowork** is an open-source (`Apache-2.0`), model-agnostic, multi-key desktop and self-hosted AI coworker designed for parity with Claude Cowork while architecturally eliminating its documented 2026 security, containment, observability, and workflow limitations.

> **Baseline Stack:** Tauri v2 (Rust host broker + React/TypeScript UI), TypeScript (Node.js 22) control plane & agent runtime, Go capability egress proxy & optional guest daemon, SQLite (`0600`, WAL) + OpenTelemetry, Cowork-compatible plugin/skill layout, and tiered sandboxing (`bubblewrap` + default-deny `seccomp`, and MicroVM backends).

---

## 1. Specification Dependency Graph

```mermaid
flowchart TD
    M0["Module 0: Foundations\n(01–03)"] --> M1["Module 1: Core Runtime\n(04–07)"]
    M0 --> M2["Module 2: Sandboxing\n(08–12)"]
    M0 --> M3["Module 3: Net & Multi-Key\n(13–16)"]
    M1 --> M4["Module 4: Extensibility\n(17–20)"]
    M2 --> M4
    M3 --> M4
    M1 --> M5["Module 5: Automation & UI\n(21–24)"]
    M3 --> M5
    M2 --> M6["Module 6: Security & Ops\n(25–28)"]
    M3 --> M6
    M4 --> M6
    M5 --> M6
    M1 --> M7["Module 7: Client & Deploy\n(29–32)"]
    M6 --> M7
    M6 --> M8["Module 8: Delivery & ADRs\n(33–36)"]
    M7 --> M8
```

---

## 2. Complete Document Registry (37 Documents)

### Module 0 — Index & Foundations (`docs/00-overview/`)
| ID | Document | Summary | Status |
| :--- | :--- | :--- | :--- |
| `OCW-INDEX` | [README.md](README.md) | Master index, reading paths, dependency graph, registry | Approved Draft |
| `OCW-001` | [01-vision-and-principles.md](00-overview/01-vision-and-principles.md) | Vision, non-goals, tenets, parity & delta matrix vs. Claude Cowork | Approved Draft |
| `OCW-002` | [02-glossary-and-taxonomy.md](00-overview/02-glossary-and-taxonomy.md) | RFC 2119 rules, glossary, canonical `THREAT-*` / `REQ-*` / `ADR-*` / `TEST-*` registries | Approved Draft |
| `OCW-003` | [03-system-architecture.md](00-overview/03-system-architecture.md) | C4 diagrams, host-loop vs. full-VM decision, trust boundaries, request flow | Approved Draft |

### Module 1 — Core Runtime & Agent Loop (`docs/01-core-runtime/`)
| ID | Document | Summary | Status |
| :--- | :--- | :--- | :--- |
| `OCW-004` | [04-agent-loop-and-state-machine.md](01-core-runtime/04-agent-loop-and-state-machine.md) | OODA loop, state machine, streaming events, checkpointing, cancellation | Approved Draft |
| `OCW-005` | [05-subagents-and-multi-agent-orchestration.md](01-core-runtime/05-subagents-and-multi-agent-orchestration.md) | Sub-agent spawning, DAG execution, untrusted return envelopes, fan-out limits | Approved Draft |
| `OCW-006` | [06-memory-and-context-management.md](01-core-runtime/06-memory-and-context-management.md) | 4-tier memory, compaction, provenance tags, approval-gated persistent writes | Approved Draft |
| `OCW-007` | [07-session-lifecycle-and-storage.md](01-core-runtime/07-session-lifecycle-and-storage.md) | SQLite DDL (`0600`), WAL, encryption option, TTLs, guaranteed child transcript purge | Approved Draft |

### Module 2 — Sandboxing & Containment (`docs/02-sandboxing/`)
| ID | Document | Summary | Status |
| :--- | :--- | :--- | :--- |
| `OCW-008` | [08-sandbox-driver-interface.md](02-sandboxing/08-sandbox-driver-interface.md) | `SandboxDriver` contract, capability negotiation, fail-closed policy | Approved Draft |
| `OCW-009` | [09-linux-bwrap-seccomp-backend.md](02-sandboxing/09-linux-bwrap-seccomp-backend.md) | Tier 1 `bubblewrap` namespaces, default-deny seccomp-BPF, `srt` compatibility | Approved Draft |
| `OCW-010` | [10-microvm-backends.md](02-sandboxing/10-microvm-backends.md) | Tier 2 Firecracker / `VZVirtualMachine` / HCS-WSL2, hardened minimal rootfs | Approved Draft |
| `OCW-011` | [11-filesystem-mounts-and-path-security.md](02-sandboxing/11-filesystem-mounts-and-path-security.md) | `ro`/`rw`/`rw-no-delete` mounts, zero-root-mount invariant, `realpath()`/`openat2` | Approved Draft |
| `OCW-012` | [12-host-vm-rpc-protocol.md](02-sandboxing/12-host-vm-rpc-protocol.md) | Framed RPC over vsock/UDS/named pipe, strict server-side parameter authorization | Approved Draft |

### Module 3 — Networking, Egress & Multi-Key Security (`docs/03-networking-and-keys/`)
| ID | Document | Summary | Status |
| :--- | :--- | :--- | :--- |
| `OCW-013` | [13-capability-egress-proxy.md](03-networking-and-keys/13-capability-egress-proxy.md) | 3-layer egress defense, `(session, domain, port, path, method)`, selective MITM | Approved Draft |
| `OCW-014` | [14-credential-vault-and-injection.md](03-networking-and-keys/14-credential-vault-and-injection.md) | Host vault, `secret_ref://`, outbound header injection, auth-header stripping | Approved Draft |
| `OCW-015` | [15-multi-key-llm-router.md](03-networking-and-keys/15-multi-key-llm-router.md) | Multi-provider pools, round-robin/failover, `429`/`5xx` breakers, task routing | Approved Draft |
| `OCW-016` | [16-virtual-session-keys-and-quotas.md](03-networking-and-keys/16-virtual-session-keys-and-quotas.md) | Virtual keys per session/cron/sub-agent, USD/token/step caps, attribution | Approved Draft |

### Module 4 — Extensibility: MCP, Plugins, Skills & Tools (`docs/04-extensibility/`)
| ID | Document | Summary | Status |
| :--- | :--- | :--- | :--- |
| `OCW-017` | [17-mcp-broker-and-isolation.md](04-extensibility/17-mcp-broker-and-isolation.md) | Host MCP broker, local `srt`/container wrapping, remote schema-hash pinning | Approved Draft |
| `OCW-018` | [18-plugin-manifest-and-packaging.md](04-extensibility/18-plugin-manifest-and-packaging.md) | Cowork-compatible plugin layout, JSON Schema, signing, org registries | Approved Draft |
| `OCW-019` | [19-skills-and-commands-spec.md](04-extensibility/19-skills-and-commands-spec.md) | `SKILL.md` schema, lazy loading, slash commands, static security scanner | Approved Draft |
| `OCW-020` | [20-builtin-tools-specification.md](04-extensibility/20-builtin-tools-specification.md) | Schemas, permissions, error codes, and trust labels for 13 built-in tools | Approved Draft |

### Module 5 — Browser, Computer Use, Triggers & Outputs (`docs/05-automation-and-ui-control/`)
| ID | Document | Summary | Status |
| :--- | :--- | :--- | :--- |
| `OCW-021` | [21-isolated-browser-engine.md](05-automation-and-ui-control/21-isolated-browser-engine.md) | Containerized Playwright/Chromium, a11y-tree DOM, cookie policy, CAPTCHA handoff | Approved Draft |
| `OCW-022` | [22-computer-use-and-host-bridge.md](05-automation-and-ui-control/22-computer-use-and-host-bridge.md) | Explicit opt-in unsandboxed host bridge, pre-flight checks, global kill switch | Approved Draft |
| `OCW-023` | [23-event-triggers-and-scheduler.md](05-automation-and-ui-control/23-event-triggers-and-scheduler.md) | Cron, HMAC webhooks, `fs.watch`, inbound email/chat bridges, idempotency | Approved Draft |
| `OCW-024` | [24-artifacts-docs-and-output-pipeline.md](05-automation-and-ui-control/24-artifacts-docs-and-output-pipeline.md) | Live HTML (sandboxed CSP), Office/PDF generation, versioned diffs, sharing | Approved Draft |

### Module 6 — Security, Governance & Observability (`docs/06-security-and-ops/`)
| ID | Document | Summary | Status |
| :--- | :--- | :--- | :--- |
| `OCW-025` | [25-threat-model-and-mitigation-matrix.md](06-security-and-ops/25-threat-model-and-mitigation-matrix.md) | STRIDE + MAESTRO matrix mapping `THREAT-01`..`THREAT-10` to `REQ-*` & `TEST-*` | Approved Draft |
| `OCW-026` | [26-prompt-injection-defense-architecture.md](06-security-and-ops/26-prompt-injection-defense-architecture.md) | Trust envelopes, classifier pipeline, canaries, dual-LLM quarantine | Approved Draft |
| `OCW-027` | [27-permissions-and-approval-engine.md](06-security-and-ops/27-permissions-and-approval-engine.md) | Policy modes, precedence rules, destructive-action gates, MDM schema | Approved Draft |
| `OCW-028` | [28-audit-logging-and-opentelemetry.md](06-security-and-ops/28-audit-logging-and-opentelemetry.md) | Live host-broker telemetry, redaction, OTLP HTTP/JSON & protobuf, Compliance API | Approved Draft |

### Module 7 — Client, Headless Daemon & Deployment (`docs/07-client-and-deployment/`)
| ID | Document | Summary | Status |
| :--- | :--- | :--- | :--- |
| `OCW-029` | [29-desktop-app-architecture.md](07-client-and-deployment/29-desktop-app-architecture.md) | Tauri v2 shell, Rust↔Webview IPC allowlist, CSP, encrypted mobile pairing | Approved Draft |
| `OCW-030` | [30-cli-and-headless-daemon.md](07-client-and-deployment/30-cli-and-headless-daemon.md) | `opencowork` CLI, `systemd`/`launchd` service, REST + SSE/WS API contract | Approved Draft |
| `OCW-031` | [31-self-hosted-cloud-and-enterprise.md](07-client-and-deployment/31-self-hosted-cloud-and-enterprise.md) | Docker Compose / K8s, OIDC/SCIM/RBAC, multi-tenancy, HIPAA/ZDR profile | Approved Draft |
| `OCW-032` | [32-ux-design-and-accessibility.md](07-client-and-deployment/32-ux-design-and-accessibility.md) | Non-technical flows, OODA timeline, diff viewer, approval cards, WCAG 2.2 AA | Approved Draft |

### Module 8 — Delivery, Testing & ADRs (`docs/08-delivery-and-adrs/`)
| ID | Document | Summary | Status |
| :--- | :--- | :--- | :--- |
| `OCW-033` | [33-monorepo-layout-and-coding-standards.md](08-delivery-and-adrs/33-monorepo-layout-and-coding-standards.md) | Repo layout, package boundaries, TS/Go/Rust standards, SBOM & pinning | Approved Draft |
| `OCW-034` | [34-testing-redteam-and-verification.md](08-delivery-and-adrs/34-testing-redteam-and-verification.md) | Unit/integration/sandbox-escape red-team suite (`TEST-*`) and benchmarks | Approved Draft |
| `OCW-035` | [35-phased-roadmap-and-mvp-scope.md](08-delivery-and-adrs/35-phased-roadmap-and-mvp-scope.md) | Phases 1–5 roadmap, exit criteria, release & contributor workflow | Approved Draft |
| `OCW-036` | [36-architecture-decision-records.md](08-delivery-and-adrs/36-architecture-decision-records.md) | Formal `ADR-001` through `ADR-008` with alternatives and revisit triggers | Approved Draft |

---

## 3. Recommended Reading Paths

| Role | Recommended Sequence |
| :--- | :--- |
| **Security Reviewer / Auditor** | `01` → `02` → `03` → `11` → `12` → `13` → `14` → `25` → `26` → `27` → `28` → `34` |
| **Runtime & Agent Engineer** | `02` → `03` → `04` → `05` → `06` → `07` → `15` → `16` → `20` → `33` |
| **Sandbox / Infra Engineer** | `03` → `08` → `09` → `10` → `11` → `12` → `13` → `31` → `34` |
| **Plugin / Skill Author** | `02` → `17` → `18` → `19` → `20` → `24` |
| **Frontend / Product / UX** | `01` → `04` → `21` → `24` → `27` → `29` → `32` |
| **Self-Hosted Operator** | `03` → `14` → `15` → `23` → `28` → `30` → `31` → `35` |

---

## 4. Document Authoring Convention

Every specification file in this repository conforms to:
1. YAML frontmatter declaring `id`, `title`, `status`, `version`, `module`, `owner`, `dependencies`, `threats`, and `requirements`.
2. Normative keywords per **RFC 2119** (`MUST`, `MUST NOT`, `SHOULD`, `MAY`).
3. Traceability linking threats (`THREAT-01`..`THREAT-10`) → requirements (`REQ-*`) → contracts/schemas → verification tests (`TEST-*`).
4. Validated Mermaid diagrams and parseable JSON/YAML/SQL/TypeScript code blocks.
