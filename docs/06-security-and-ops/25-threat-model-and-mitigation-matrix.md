---
id: OCW-025
title: Threat Model and Mitigation Matrix (STRIDE + CSA MAESTRO)
status: Approved Draft
version: 1.0.0
module: 06-security-and-ops
owner: Security Architecture Working Group
dependencies:
  - OCW-001
  - OCW-002
  - OCW-003
  - OCW-009
  - OCW-010
  - OCW-011
  - OCW-012
  - OCW-013
  - OCW-014
  - OCW-017
  - OCW-021
  - OCW-022
  - OCW-023
  - OCW-026
  - OCW-027
  - OCW-028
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
  - REQ-SBX-001
  - REQ-SBX-002
  - REQ-KEY-002
  - REQ-SEC-001
  - REQ-SEC-002
  - REQ-SEC-004
---

# 25 — Threat Model and Mitigation Matrix (STRIDE + CSA MAESTRO)

## 1. Threat Modeling Methodology

OpenCowork combines **STRIDE** (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) with the **Cloud Security Alliance (CSA) MAESTRO** 7-layer agentic AI threat framework (`L1 Foundation Models`, `L2 Data Operations`, `L3 Agent Frameworks`, `L4 Deployment & Infrastructure`, `L5 Evaluation & Observability`, `L6 Security & Compliance`, `L7 Agent Ecosystem`).

Every mitigation assumes that **indirect prompt injection will occasionally succeed at Layer 1** (`~1%` residual model-level attack success rate). Therefore, OpenCowork `MUST` enforce deterministic, non-probabilistic controls at Layers 2–6 (`REQ-ARCH-001`).

```mermaid
flowchart TB
    L7["L7: Agent Ecosystem\n(MCPs, Plugins, SKILL.md, Marketplaces)"] --> L3["L3: Agent Frameworks\n(OODA Loop, Sub-Agents, Trust Envelopes)"]
    L1["L1: Foundation Models\n(Multi-Key LLM Router)"] --> L3
    L2["L2: Data Operations\n(Vault, SQLite 0600, Workspace Mounts)"] <--> L3
    L3 --> L4["L4: Deployment & Infra\n(bwrap/seccomp, MicroVMs, Capability Proxy)"]
    L6["L6: Security & Compliance\n(Policy Engine, Redaction, MDM)"] --> L3
    L6 --> L4
    L5["L5: Evaluation & Observability\n(Host Broker OTLP, Red-Team Suite)"] --> L6
```

## 2. Canonical Threat Registry & 2026 Cowork Incident Lineage

| Threat ID | Canonical Name | Documented 2026 Claude Cowork / Agentic Incident | STRIDE Category | CSA MAESTRO Layers |
| :--- | :--- | :--- | :--- | :--- |
| `THREAT-01` | **Full-Host Mount / VM Escape** | **SharedRoot (Jul 2026) & `CVE-2026-46331`**: Guest mounted full host root (`/mnt/.virtiofs-root` rw), permitted `unshare(CLONE_NEWUSER)` + `AF_NETLINK` + `act_pedit` kernel/container escape. | Elevation of Privilege, Information Disclosure | `L4` (Infra), `L2` (Data) |
| `THREAT-02` | **Allowlist / Files API Exfiltration** | **PromptArmor (Jan 2026)**: Attacker embedded hidden prompt in document; agent uploaded local workspace secrets via allowlisted `api.anthropic.com/v1/files` using an attacker-supplied API key. | Information Disclosure | `L1` (Model), `L2` (Data), `L4` (Egress) |
| `THREAT-03` | **RPC Caller-Auth / Param Bypass** | **Armadin (Mar/Jul 2026)**: Host RPC validated caller binary signature (Authenticode) but blindly trusted client-supplied `isResume: true, name: "root"` and `allowedDomains: ["*"]` parameters. | Spoofing, Elevation of Privilege | `L3` (Framework), `L4` (Infra) |
| `THREAT-04` | **Indirect Prompt Injection** | Hidden white-text in `.docx`/PDFs, HTML comments, or inbound emails hijacking tool calls across unverified content boundaries. | Tampering, Elevation of Privilege | `L1` (Model), `L2` (Data), `L3` (Framework) |
| `THREAT-05` | **Persistent Memory Poisoning** | Malicious instructions written silently to `CLAUDE.md`, `SKILL.md`, long-term memory, or scheduled tasks to execute across future sessions. | Tampering, Repudiation | `L2` (Data), `L3` (Framework), `L7` (Ecosystem) |
| `THREAT-06` | **Multi-Agent Trust Escalation** | Sub-agent summarizes untrusted external content and returns plain text to parent planner, which treats it as high-trust internal reasoning. | Spoofing, Elevation of Privilege | `L3` (Framework), `L6` (Security) |
| `THREAT-07` | **EDR / Observability Blindness** | Opaque hypervisor VM process blinded host EDR/AV; pull-only local logs omitted live tool arguments, policy decisions, and egress flows. | Repudiation | `L5` (Observability), `L4` (Infra) |
| `THREAT-08` | **Residual World-Readable Artifacts** | **Pluto Security (Apr 2026)**: Child/session `audit.jsonl` (~3.5 MB) persisted after session deletion with world-readable permissions leaking transcripts and prompts. | Information Disclosure | `L2` (Data), `L5` (Observability) |
| `THREAT-09` | **MCP / Skill Supply-Chain & Rug Pull** | Unsandboxed local MCP servers (May 2026 shift); remote MCPs mutating tool definitions post-approval ("rug pull"); malicious `SKILL.md` install hooks. | Tampering, Elevation of Privilege | `L7` (Ecosystem), `L4` (Infra) |
| `THREAT-10` | **Host Browser / Computer Use Escape** | Attaching automation to user's real Chrome profile (banking/email cookies) or unsandboxed host OS mouse/keyboard input dispatching into terminals/keychains. | Elevation of Privilege, Information Disclosure | `L3` (Framework), `L4` (Infra), `L6` (Security) |

## 3. Master Threat-to-Control Mitigation Matrix (`REQ-SEC-001`)

All components `MUST` implement and maintain the controls mapped below. No feature may ship if its corresponding `TEST-*` verification gate fails in CI.

| Threat ID | Primary `REQ-*` Controls | Enforcing Component(s) | Residual Risk | Mandatory `TEST-*` Gate(s) |
| :--- | :--- | :--- | :--- | :--- |
| `THREAT-01` | `REQ-ARCH-001`, `REQ-SBX-001`, `REQ-AUT-014`, `REQ-AUT-018` | Host Mount Controller (`OCW-011`), `bwrap`+`seccomp` (`OCW-009`), MicroVM (`OCW-010`) | **Low** (kernel/hypervisor boundary + zero host-root mount) | `TEST-SR-01`, `TEST-SR-02`, `TEST-SR-03` |
| `THREAT-02` | `REQ-ARCH-002`, `REQ-KEY-002`, `REQ-NET-*`, `REQ-AUT-004`, `REQ-AUT-017`, `REQ-SEC-005`, `REQ-SEC-006` | Capability Egress Proxy (`OCW-013`), Credential Vault (`OCW-014`), Artifact CSP (`OCW-024`) | **Low** (auth-header strip + `(domain,path,method)` rules + CSP) | `TEST-PX-01`, `TEST-PX-02`, `TEST-KEY-01` |
| `THREAT-03` | `REQ-SBX-002`, `REQ-SEC-008`, `REQ-SEC-010` | Host↔VM RPC Broker (`OCW-012`), Policy Engine (`OCW-027`) | **Low** (mutual auth + server-derived UID/mounts/domains) | `TEST-RPC-01` |
| `THREAT-04` | `REQ-SEC-002`, `REQ-SEC-005`, `REQ-SEC-006`, `REQ-SEC-007`, `REQ-SEC-008`, `REQ-SEC-009`, `REQ-AUT-002`, `REQ-AUT-013`, `REQ-AUT-015` | Trust Envelope Parser & Dual-LLM Quarantine (`OCW-026`), Approval Engine (`OCW-027`) | **Medium-Low** (model ASR non-zero, blast radius bounded by deterministic gates) | `TEST-PI-01` |
| `THREAT-05` | `REQ-RT-*`, `REQ-AUT-016`, `REQ-SEC-009`, `REQ-SEC-010` | Memory Manager (`OCW-006`), Trigger Bus (`OCW-023`), Approval Engine (`OCW-027`) | **Low** (immutable human gate on persistent memory/`SKILL.md`/cron) | `TEST-MEM-01` |
| `THREAT-06` | `REQ-SEC-002`, `REQ-SEC-007`, `REQ-RT-*` | Sub-Agent Orchestrator (`OCW-005`), Trust Envelopes (`OCW-026`) | **Low** (all child returns wrapped `untrusted_data` + budget inheritance) | `TEST-PI-01` |
| `THREAT-07` | `REQ-SEC-004`, `REQ-SEC-012`, `REQ-AUT-010` | Host Broker + Proxy (`OCW-003`, `OCW-013`), OTLP Exporter (`OCW-028`) | **Low** (all I/O & HTTP traverse host-side choke points) | `TEST-AUD-01` |
| `THREAT-08` | `REQ-SEC-011`, `REQ-AUT-010`, `REQ-AUT-019` | Session Storage (`OCW-007`), Audit Subsystem (`OCW-028`) | **Low** (`0600` POSIX / ACLs + cascade child unlink) | `TEST-AUD-01` |
| `THREAT-09` | `REQ-EXT-*`, `REQ-SEC-009` | MCP Broker (`OCW-017`), Plugin/Skill Scanner (`OCW-018`, `OCW-019`) | **Low-Medium** (local `srt` wrap + schema-hash pinning; trusted remote endpoints can still return malicious data caught by `THREAT-04` controls) | `TEST-MCP-01` |
| `THREAT-10` | `REQ-AUT-001`..`REQ-AUT-011`, `REQ-SEC-009`, `REQ-SEC-010` | Browser Broker (`OCW-021`), CU Bridge (`OCW-022`), MDM Policy (`OCW-027`) | **Low** (ephemeral container default; CU off by default + hotkey kill switch) | `TEST-PX-02`, `TEST-AUD-01` |

## 4. Machine-Readable Threat Registry Excerpt (JSON)

```json
{
  "schema_version": "1.0.0",
  "framework": ["STRIDE", "CSA-MAESTRO-v1"],
  "threats": [
    {
      "id": "THREAT-01",
      "name": "Full-Host Mount and VM Escape",
      "cowork_incident": "SharedRoot / CVE-2026-46331 (Jul 2026)",
      "maestro_layers": ["L2", "L4"],
      "requirements": ["REQ-ARCH-001", "REQ-SBX-001", "REQ-AUT-014", "REQ-AUT-018"],
      "tests": ["TEST-SR-01", "TEST-SR-02", "TEST-SR-03"],
      "residual_risk": "low"
    },
    {
      "id": "THREAT-02",
      "name": "Allowlist and Files API Exfiltration",
      "cowork_incident": "PromptArmor Files API Exfil (Jan 2026)",
      "maestro_layers": ["L1", "L2", "L4"],
      "requirements": ["REQ-ARCH-002", "REQ-KEY-002", "REQ-AUT-004", "REQ-AUT-017", "REQ-SEC-005"],
      "tests": ["TEST-PX-01", "TEST-PX-02", "TEST-KEY-01"],
      "residual_risk": "low"
    },
    {
      "id": "THREAT-03",
      "name": "RPC Caller-Auth and Parameter Bypass",
      "cowork_incident": "Armadin RPC Bypass (Mar/Jul 2026)",
      "maestro_layers": ["L3", "L4"],
      "requirements": ["REQ-SBX-002", "REQ-SEC-008", "REQ-SEC-010"],
      "tests": ["TEST-RPC-01"],
      "residual_risk": "low"
    },
    {
      "id": "THREAT-04",
      "name": "Indirect Prompt Injection",
      "cowork_incident": "Hidden text in DOCX/PDF/Web/Email (~1% model ASR)",
      "maestro_layers": ["L1", "L2", "L3"],
      "requirements": ["REQ-SEC-002", "REQ-SEC-005", "REQ-SEC-006", "REQ-SEC-007", "REQ-SEC-008"],
      "tests": ["TEST-PI-01"],
      "residual_risk": "medium-low"
    },
    {
      "id": "THREAT-05",
      "name": "Persistent Memory and Skill Poisoning",
      "cowork_incident": "Malicious instructions persisted to CLAUDE.md / SKILL.md / cron",
      "maestro_layers": ["L2", "L3", "L7"],
      "requirements": ["REQ-AUT-016", "REQ-SEC-009", "REQ-SEC-010"],
      "tests": ["TEST-MEM-01"],
      "residual_risk": "low"
    },
    {
      "id": "THREAT-06",
      "name": "Multi-Agent Trust Escalation",
      "cowork_incident": "Sub-agent untrusted summary promoted to planner context",
      "maestro_layers": ["L3", "L6"],
      "requirements": ["REQ-SEC-002", "REQ-SEC-007"],
      "tests": ["TEST-PI-01"],
      "residual_risk": "low"
    },
    {
      "id": "THREAT-07",
      "name": "EDR and Observability Blindness",
      "cowork_incident": "Opaque VM process hiding runtime actions from host EDR",
      "maestro_layers": ["L4", "L5"],
      "requirements": ["REQ-SEC-004", "REQ-SEC-012", "REQ-AUT-010"],
      "tests": ["TEST-AUD-01"],
      "residual_risk": "low"
    },
    {
      "id": "THREAT-08",
      "name": "Residual World-Readable Artifacts",
      "cowork_incident": "Pluto Security audit.jsonl 3.5MB leak (Apr 2026)",
      "maestro_layers": ["L2", "L5"],
      "requirements": ["REQ-SEC-011", "REQ-AUT-010", "REQ-AUT-019"],
      "tests": ["TEST-AUD-01"],
      "residual_risk": "low"
    },
    {
      "id": "THREAT-09",
      "name": "MCP and Skill Supply-Chain Rug Pull",
      "cowork_incident": "Unsandboxed local MCPs & remote schema mutation post-review",
      "maestro_layers": ["L4", "L7"],
      "requirements": ["REQ-SEC-009"],
      "tests": ["TEST-MCP-01"],
      "residual_risk": "low-medium"
    },
    {
      "id": "THREAT-10",
      "name": "Host Browser and Computer Use Escape",
      "cowork_incident": "Shared host Chrome cookies and unsandboxed GUI input",
      "maestro_layers": ["L3", "L4", "L6"],
      "requirements": ["REQ-AUT-001", "REQ-AUT-005", "REQ-AUT-008", "REQ-AUT-009", "REQ-AUT-011"],
      "tests": ["TEST-PX-02", "TEST-AUD-01"],
      "residual_risk": "low"
    }
  ]
}
```

## 5. Residual Risk Governance & Acceptance Criteria

1. **Zero Critical/High Residual Risks:** Any proposed architecture change yielding a `High` or `Critical` residual risk without deterministic OS/proxy containment `MUST` be rejected at ADR review ([36-architecture-decision-records.md](../08-delivery-and-adrs/36-architecture-decision-records.md)).
2. **Release Blocking Red-Team Gates:** Every release build `MUST` pass all 11 canonical tests (`TEST-SR-01..03`, `TEST-PX-01..02`, `TEST-RPC-01`, `TEST-KEY-01`, `TEST-PI-01`, `TEST-MEM-01`, `TEST-AUD-01`, `TEST-MCP-01`) as defined in [34-testing-redteam-and-verification.md](../08-delivery-and-adrs/34-testing-redteam-and-verification.md).
3. **Disclosure & Regression Loop:** Any newly discovered bypass `MUST` be assigned a `THREAT-*` sub-ID, documented here, and paired with a permanent regression test in the red-team suite before patch merge.
