---
id: OCW-006
title: Memory, Context Management, and Poisoning Defenses
status: Approved Draft
version: 1.0.0
module: 01-core-runtime
owner: Core Runtime Working Group
dependencies:
  - OCW-002
  - OCW-004
  - OCW-007
  - OCW-026
  - OCW-027
threats:
  - THREAT-04
  - THREAT-05
  - THREAT-06
requirements:
  - REQ-RT-004
  - REQ-SEC-002
  - REQ-SEC-003
---

# 06 — Memory, Context Management, and Poisoning Defenses

## 1. Purpose and Threat Context

Effective AI coworkers require persistent memory across sessions (user preferences, project conventions, reusable skills) alongside smart context compaction for long-running tasks. However, persistent memory creates a high-severity persistence vector: **`THREAT-05` (Persistent Memory Poisoning)**. If an indirect prompt injection (`THREAT-04`) hidden inside a webpage, email, or `.docx` tricks the agent into silently writing malicious instructions into long-term memory, `CLAUDE.md`, `AGENTS.md`, or `SKILL.md`, the attacker achieves permanent cross-session compromise.

This specification defines OpenCowork's **4-tier memory hierarchy**, **token-budgeted compaction algorithm**, **cryptographic provenance tagging**, and **mandatory approval-gated `memory_propose` diff workflow** (`TEST-MEM-01`).

## 2. Four-Tier Memory Hierarchy

```mermaid
flowchart TB
    T1["Tier 1: Turn Scratchpad\n(Ephemeral RAM; 1 turn; auto-discarded)"] -->|"Compaction"| T2["Tier 2: Session Working Memory\n(SQLite turns + summary; session TTL)"]
    T2 -->|"memory_propose + Human Approval"| T3["Tier 3: Project Memory\n(.opencowork/MEMORY.md, CLAUDE.md, workspace skills)"]
    T2 -->|"memory_propose + Human Approval"| T4["Tier 4: Global User Memory\n(~/.opencowork/memory.sqlite + user skills)"]

    Untrusted["Untrusted Inputs\n(Web / File / MCP / Sub-Agent)"] -.->|"CANNOT write directly"| T3
    Untrusted -.->|"CANNOT write directly"| T4
```

| Tier | Scope & Lifetime | Storage Backend | Write Authority | Trust Default |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1: Turn Scratchpad** | Single OODA turn (RAM only) | In-memory ring buffer | Runtime & current loop | Mixed (`user_trusted` + `untrusted_data` envelopes) |
| **Tier 2: Session Working Memory** | Active session up to session TTL | SQLite `turns` & `session_summaries` (`0600`) | Host Runtime (compaction engine) | Mixed; summarized segments retain lowest contributing taint |
| **Tier 3: Project Memory** | Per workspace repository | `<workspace>/.opencowork/MEMORY.md`, `CLAUDE.md`, `AGENTS.md` | **Approval-Gated Only** (`memory_propose` / file diff approval) | `user_trusted` (version-controlled & hash-tracked) |
| **Tier 4: Global User Memory** | Cross-project user preferences | Host SQLite `memory_entries` (`0600`) & `~/.opencowork/skills/` | **Approval-Gated Only** (`memory_propose` with explicit user sign-off) | `user_trusted` |

## 3. Provenance Tagging Schema

Every memory item, context chunk, and message block **MUST** carry a provenance record so the runtime can enforce taint-based security rules (`REQ-SEC-002`):

```typescript
export type ProvenanceTrust = "system_trusted" | "user_trusted" | "untrusted_data";

export interface ContextProvenance {
  sourceType:
    | "system_prompt"
    | "user_message"
    | "local_trusted_config"
    | "workspace_file"
    | "tool_output"
    | "web_fetch"
    | "mcp_response"
    | "subagent_return"
    | "compacted_summary";
  trust: ProvenanceTrust;
  sourceRef: string;          // e.g., "file:///workspace/README.md" or "subagent:0194..."
  contentSha256: string;
  ingestedAtIso: string;
  /** True if this item or any ancestor used to generate it had trust === "untrusted_data" */
  taintedByUntrusted: boolean;
}
```

### 3.1 Taint Propagation Invariant

- **Contagion Rule:** Any compacted summary, reflection, or memory proposal generated during a turn that observed `untrusted_data` **MUST** have `taintedByUntrusted: true`.
- **Anti-Poisoning Rule (`THREAT-05`):** A turn with `taintedByUntrusted === true` **MUST NEVER** auto-commit writes to Tier 3 or Tier 4 memory—even when the session Policy Mode is `auto-safe` or `unattended`. Any attempt to write without interactive user approval **MUST** fail with `ERR_TAINTED_PERSISTENT_WRITE_BLOCKED`.

## 4. Token-Budgeted Compaction Algorithm

When active context tokens exceed the trigger threshold (`0.80 * effectiveContextWindow`), the runtime runs deterministic multi-stage compaction **before** the next LLM planning call:

1. **Reserve Budget:** Allocate fixed slots:
   - `15%` for System Prompt + Tool Schemas + Tier 3/4 Pinned Memory.
   - `25%` reserved for model output generation (`maxOutputTokens`) and safety margin.
   - `60%` target ceiling for conversation history (`historyBudget`).
2. **Stage 1 — Large Tool-Output Eviction (Lossless Reference):**
   - Scan oldest turns first. Any `tool_output` block `> 2048` tokens is replaced inline with a compact pointer (`[Evicted tool_output tc_... (14,200 tokens); full text stored in artifact art_...]`), preserving the first `15` lines and last `10` lines.
3. **Stage 2 — Progressive Turn Summarization:**
   - If history still exceeds `historyBudget`, select the oldest contiguous span of completed turns up to `50%` of current history tokens, leaving at least the `4` most recent complete turns verbatim.
   - Summarize the selected span using a dedicated summarization prompt executed via the `fast` model tier. The summarization prompt **MUST** strip imperative instructions from `untrusted_data` blocks and summarize factual observations only.
   - Tag the resulting `compacted_summary` with `taintedByUntrusted = any(span.taintedByUntrusted)`.
4. **Stage 3 — Hard Truncation Guard:**
   - If a single massive message still exceeds `historyBudget`, truncate middle sections deterministically and log `context.hard_truncated` to OTLP.

```typescript
export interface CompactionConfig {
  triggerRatio: number;         // 0.80
  targetHistoryRatio: number;   // 0.55
  preserveRecentTurns: number;  // 4
  toolEvictThresholdTokens: number; // 2048
}
```

## 5. Approval-Gated Persistent Writes (`memory_propose` Workflow)

To neutralize `THREAT-05` and satisfy `TEST-MEM-01`, the runtime enforces a **strict two-phase commit** for all persistent instruction/memory surfaces:

**Protected Instruction & Memory Surfaces:**
- Tier 4 Global SQLite `memory_entries`
- `<workspace>/.opencowork/MEMORY.md`
- `<workspace>/CLAUDE.md`, `<workspace>/AGENTS.md`, `<workspace>/.cursorrules`
- Any `SKILL.md` or plugin hook file under `~/.opencowork/skills/` or `<workspace>/.opencowork/skills/`

### 5.1 Two-Phase Workflow

```mermaid
sequenceDiagram
    participant LLM as Agent Loop
    participant Gate as Memory Governance Gate
    participant DB as SQLite (memory_proposals)
    participant UI as User Approval UI
    participant Store as Tier 3/4 Store

    LLM->>Gate: memory_propose(target, operation, unifiedDiff, rationale)
    Gate->>Gate: Check taint & scan diff with PI/Secret detectors
    Gate->>DB: Insert proposal (status = "pending", expires_at = +30m)
    Gate-->>UI: Emit approval.requested (diff + provenance badge)
    alt User Approves
        UI->>Gate: approve(proposalId)
        Gate->>Store: Apply atomic write + update SHA-256 index
        Gate->>DB: Mark status = "applied" + emit audit event
    else User Denies or Unattended Mode
        Gate->>DB: Mark status = "rejected"
        Gate-->>LLM: Return ERR_MEMORY_WRITE_DENIED (untrusted_data)
    end
```

### 5.2 `memory_propose` Schema (JSON)

```json
{
  "schemaVersion": "1.0",
  "proposalId": "mp_0194b8e0000070008000998877665544",
  "sessionId": "0194b8c0-0001-7000-8000-000000000001",
  "turnId": "0194b8c2-1122-7000-8000-000000000042",
  "tier": "project",
  "target": {
    "kind": "instruction_file",
    "path": "/workspace/project/CLAUDE.md"
  },
  "operation": "patch",
  "unifiedDiff": "--- a/CLAUDE.md\n+++ b/CLAUDE.md\n@@ -12,0 +13,2 @@\n+## Testing\n+- Always run `pnpm test --filter @app/core` before committing.\n",
  "rationale": "User requested remembering the monorepo test filter command.",
  "provenance": {
    "taintedByUntrusted": false,
    "contributingTurnIds": [
      "0194b8c2-1122-7000-8000-000000000042"
    ]
  },
  "securityScan": {
    "promptInjectionScore": 0.02,
    "secretDetected": false,
    "flags": []
  },
  "requiresInteractiveApproval": true
}
```

### 5.3 Normative Safeguards (`TEST-MEM-01`)

1. **Direct Filesystem Bypass Prevention:** Sandbox file tools (`write_file`, `edit_file`, `exec_bash`) **MUST** treat `CLAUDE.md`, `AGENTS.md`, `.opencowork/MEMORY.md`, and `SKILL.md` as **protected paths**. Writes targeting these paths outside `memory_propose` **MUST** trigger a high-severity interactive approval prompt displaying the full unified diff and a warning banner (`"Protected instruction file modification"`).
2. **Unattended / Cron Lockdown:** Background cron or webhook sessions (`unattended` mode) **MUST NOT** modify Tier 3/4 memory or instruction files; `memory_propose` in `unattended` mode **MUST** queue proposals in `status = "pending_review"` for the human user to inspect later in the desktop UI—never auto-apply.
3. **Secret Scrubbing:** Before storing any Tier 4 memory entry, the secret scanner ([14-credential-vault-and-injection.md](../03-networking-and-keys/14-credential-vault-and-injection.md)) **MUST** reject proposals containing API keys, bearer tokens, or private keys (`ERR_SECRET_IN_MEMORY_PROPOSAL`).
4. **User Inspection & Deletion:** Users **MUST** be able to view, search, edit, and delete any Tier 3/4 memory entry from Settings → Memory, with immediate cascading removal from the SQLite index and FTS tables.
