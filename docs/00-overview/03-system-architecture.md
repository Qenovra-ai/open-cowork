---
id: OCW-003
title: System Architecture and Trust Boundaries
status: Approved Draft
version: 1.0.0
module: 00-overview
owner: Architecture Working Group
dependencies:
  - OCW-001
  - OCW-002
threats:
  - THREAT-01
  - THREAT-02
  - THREAT-03
  - THREAT-06
  - THREAT-07
  - THREAT-09
  - THREAT-10
requirements:
  - REQ-ARCH-001
  - REQ-ARCH-002
  - REQ-ARCH-003
  - REQ-SBX-001
---

# 03 — System Architecture and Trust Boundaries

## 1. C4 Context Diagram

```mermaid
flowchart TB
    User["User (Desktop / CLI / Mobile)"]
    ExtTriggers["External Events\n(Cron / Webhooks / Email / Chat)"]
    OC["OpenCowork Platform\n(Host Control Plane + Sandboxes)"]
    LLMs["LLM Providers\n(Anthropic / OpenAI / Gemini / OpenRouter / Ollama)"]
    SaaS["External SaaS & APIs\n(GitHub / Slack / Notion / M365 / Web)"]
    SIEM["Enterprise SIEM / OTLP Collector"]

    User <-->|"Prompts, Approvals, Diffs"| OC
    ExtTriggers -->|"Signed Events"| OC
    OC <-->|"Multi-Key Router (HTTPS)"| LLMs
    OC <-->|"Capability Proxy / MCP"| SaaS
    OC -->|"Live OTLP Push"| SIEM
```

## 2. C4 Container Diagram (Host-Loop Architecture)

Per `ADR-001`, OpenCowork uses **host-loop mode**: the agent orchestration loop runs on the host control plane while all code execution, shell commands, untrusted scripts, and local MCP servers run inside isolated sandboxes.

```mermaid
flowchart TB
    subgraph T0["Trust Zone 0: Untrusted External Content"]
        ExtWeb["Web Pages / Docs / Emails / Remote MCP Responses"]
    end

    subgraph T1["Trust Zone 1: Host Control Plane (Trusted)"]
        UI["Desktop UI (Tauri v2 Webview)\nor CLI / Web Client"]
        Broker["Host Broker (Rust)\n• IPC Allowlist\n• File Mount Controller\n• Policy Enforcement"]
        Core["Agent Runtime (Node.js 22 / TS)\n• OODA Loop & Sub-Agents\n• Trust Envelopes\n• Approval Engine"]
        Router["Multi-Key LLM Router\n• Key Pools & Failover\n• Virtual Keys & Budgets"]
        Vault["Credential Vault\n(OS Keychain / Encrypted DB)"]
        Store["SQLite (0600, WAL)\n+ Live OTLP Exporter"]
        Trig["Trigger Bus\n(Cron / Webhook / fs.watch / Mail)"]
        Proxy["Capability Egress Proxy (Go / srt-proxy)\n• (session, domain, path, method)\n• Selective MITM + Key Injection"]
    end

    subgraph T2["Trust Zone 2: Isolated Execution (Semi-Trusted / Disposable)"]
        SBX["Sandbox Executor\nTier 1: bwrap + default-deny seccomp\nTier 2: Firecracker / VZ / HCS-WSL2"]
        MCP["Isolated MCP Runners\n(1 srt/container per server)"]
        Browser["Playwright Container\n(Ephemeral Chromium Profile)"]
    end

    subgraph T3["Trust Zone 3: Explicit Opt-In Host Control"]
        CU["Computer Use Bridge\n(Off by default; explicit badge)"]
    end

    UI <-->|"Typed IPC Allowlist"| Broker
    Broker <--> Core
    Trig --> Core
    Core <--> Router
    Router <--> Vault
    Core --> Store
    Broker --> Store
    Proxy --> Store
    Core <-->|"Framed RPC\n(server-enforced authz)"| SBX
    Core <-->|"stdio/HTTP via srt"| MCP
    Core <-->|"CDP/MCP over UDS"| Browser
    Core -.->|"Opt-in only"| CU
    SBX -->|"localhost proxy / vsock\n(no direct socket())"| Proxy
    MCP --> Proxy
    Browser --> Proxy
    Proxy <--> Vault
    Proxy <--> ExtWeb
```

## 3. Why Host-Loop Over Full-VM Mode?

| Criterion | Full-VM Mode (Cowork Jan 2026) | Host-Loop Mode (OpenCowork — `ADR-001`) |
| :--- | :--- | :--- |
| **VM Crash Resilience** | Entire UI freezes on VM startup failure | Host loop stays alive; reports exact error & offers retry |
| **Credential Isolation** | Requires MITM inside VM to guard token | Real keys **never leave host Vault / Router / Proxy** |
| **Local MCP Auditability** | Brittle dependencies rebuilt inside VM image | Host broker launches each MCP in its own pinned `srt`/container |
| **EDR / Live Telemetry** | Opaque hypervisor process hides activity | Host broker & proxy observe every mount op, RPC, and HTTP call live |
| **Risk Introduced** | None on host loop itself | Host loop parses tool outputs — mitigated by Trust Envelopes (`REQ-SEC-002`), strict schema validation, and no unsandboxed `exec` |

## 4. End-to-End Request Lifecycle

```mermaid
sequenceDiagram
    participant U as User
    participant Core as Agent Core (Host)
    participant R as Multi-Key LLM Router
    participant AE as Approval Engine
    participant RPC as Sandbox RPC Bridge
    participant SBX as Sandbox (Workspace Only)
    participant PX as Capability Egress Proxy
    participant O as Audit / OTLP

    U->>Core: Submit task + selected workspace folder
    Core->>O: Log session.started (client_type, device_id, virtual_key_id)
    Core->>R: Plan request (system + user + metadata)
    R-->>Core: Streaming tool call (e.g., exec_bash)
    Core->>AE: Evaluate policy (mode, tool, path, destructive flag)
    AE-->>Core: allow | ask_user | deny
    alt ask_user
        Core->>U: Plain-English approval card
        U-->>Core: Approve once / Session grant / Deny
    end
    Core->>RPC: Spawn(session_id, cmd, args) [NO root/domain overrides]
    RPC->>SBX: Execute as unprivileged UID inside workspace mount
    opt Outbound HTTP needed
        SBX->>PX: HTTPS request via proxy
        PX->>PX: Strip sandbox auth headers; check (domain,path,method)
        PX->>PX: Inject scoped secret_ref:// credential
        PX-->>SBX: Response (or 403 EGRESS_BLOCKED)
    end
    SBX-->>Core: stdout/stderr wrapped as untrusted_data envelope
    Core->>O: Emit tool.completed + egress.decision (redacted)
    Core-->>U: Diffs, artifacts, and final summary
```

## 5. Non-Negotiable Trust Boundary Invariants

1. **No Host-Root Visibility (`REQ-SBX-001`):** `THREAT-01` is neutralized structurally—only explicitly authorized host directories are mounted inside `SBX` via `realpath()`-verified, per-folder binds.
2. **Server-Computed Execution Parameters (`REQ-SBX-002`):** `THREAT-03` is neutralized because the host broker derives UID, mount list, seccomp profile, and egress policy server-side; the RPC client `MUST NOT` override them.
3. **One-Way Secret Flow (`REQ-KEY-002`):** `THREAT-02` is neutralized because the Vault pushes secrets solely to the Router, Proxy, and scoped MCP launchers; inbound auth headers from `SBX` are stripped before leaving the host.
4. **Live Broker Observability (`REQ-SEC-004`):** `THREAT-07` is neutralized because all I/O and egress traverse host-side choke points emitting structured OTLP events in real time.

## 6. Related Specifications

- Next in foundations: [04-agent-loop-and-state-machine.md](../01-core-runtime/04-agent-loop-and-state-machine.md)
- Sandbox details: [08-sandbox-driver-interface.md](../02-sandboxing/08-sandbox-driver-interface.md)
- Proxy & multi-key: [13-capability-egress-proxy.md](../03-networking-and-keys/13-capability-egress-proxy.md), [15-multi-key-llm-router.md](../03-networking-and-keys/15-multi-key-llm-router.md)
- Threat traceability: [25-threat-model-and-mitigation-matrix.md](../06-security-and-ops/25-threat-model-and-mitigation-matrix.md)
