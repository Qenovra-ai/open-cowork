---
id: OCW-004
title: Agent Loop and Formal State Machine
status: Approved Draft
version: 1.0.0
module: 01-core-runtime
owner: Core Runtime Working Group
dependencies:
  - OCW-002
  - OCW-003
threats:
  - THREAT-03
  - THREAT-04
  - THREAT-06
  - THREAT-07
requirements:
  - REQ-ARCH-001
  - REQ-RT-001
  - REQ-RT-002
  - REQ-SEC-004
---

# 04 — Agent Loop and Formal State Machine

## 1. Purpose and Scope

This specification defines the normative execution loop, formal finite-state machine, streaming Server-Sent Events (SSE) protocol, durable checkpoint/resume semantics, cancellation propagation, step/wall-clock limits, and provider retry/backoff policies for the OpenCowork Host Control Plane (`Node.js 22 / TypeScript`).

Per `ADR-001`, the agent loop runs strictly on the trusted host (`Trust Zone 1`). It **MUST NOT** execute user-supplied or model-generated shell commands on the host OS directly; every side-effecting OS action **MUST** traverse the Policy & Approval Engine ([27-permissions-and-approval-engine.md](../06-security-and-ops/27-permissions-and-approval-engine.md)) and execute inside an isolated `SandboxDriver` ([08-sandbox-driver-interface.md](../02-sandboxing/08-sandbox-driver-interface.md)).

## 2. OODA Execution Loop Architecture

Each user turn executes an **Observe–Orient–Decide–Act (OODA)** loop bounded by deterministic safety invariants:

1. **Observe:** Assemble the active prompt context from the 4-tier memory system ([06-memory-and-context-management.md](06-memory-and-context-management.md)), wrapping all external inputs (tool outputs, file contents, web scrapes, sub-agent summaries) in `untrusted_data` Trust Envelopes ([26-prompt-injection-defense-architecture.md](../06-security-and-ops/26-prompt-injection-defense-architecture.md)).
2. **Orient:** Query the Multi-Key LLM Router ([15-multi-key-llm-router.md](../03-networking-and-keys/15-multi-key-llm-router.md)) using the session's scoped Virtual Session Key ([16-virtual-session-keys-and-quotas.md](../03-networking-and-keys/16-virtual-session-keys-and-quotas.md)) to stream reasoning tokens and candidate tool invocations.
3. **Decide:** Validate each proposed tool call against JSON Schema, run prompt-injection heuristics, and evaluate the Policy & Approval Engine (`allow | ask_user | deny`). If `ask_user`, pause execution in `awaiting_approval` until a signed decision arrives or the approval TTL expires.
4. **Act & Reflect:** Dispatch approved tool calls via the Sandbox RPC Bridge ([12-host-vm-rpc-protocol.md](../02-sandboxing/12-host-vm-rpc-protocol.md)) or MCP Broker ([17-mcp-broker-and-isolation.md](../04-extensibility/17-mcp-broker-and-isolation.md)), record durable checkpoints in SQLite ([07-session-lifecycle-and-storage.md](07-session-lifecycle-and-storage.md)), emit live OTLP telemetry ([28-audit-logging-and-opentelemetry.md](../06-security-and-ops/28-audit-logging-and-opentelemetry.md)), and transition to `reflecting` to determine whether to iterate or finalize.

## 3. Formal State Machine (`stateDiagram-v2`)

Every session turn **MUST** adhere to the following canonical state machine. Transitions not explicitly depicted **MUST** be rejected with `ERR_INVALID_STATE_TRANSITION` and logged as a runtime invariant violation.

```mermaid
stateDiagram-v2
    [*] --> idle

    idle --> planning : "turn.submitted (valid virtual key & budget)"
    idle --> failed : "preflight.rejected (quota/policy/sandbox unavailable)"

    planning --> awaiting_approval : "tool.proposed (policy == ask_user)"
    planning --> executing : "tool.proposed (policy == allow)"
    planning --> reflecting : "llm.final_response (no tool calls)"
    planning --> failed : "llm.fatal_error | budget.exhausted | step_limit.exceeded"
    planning --> cancelled : "signal.abort_received"

    awaiting_approval --> executing : "approval.granted (once | session)"
    awaiting_approval --> planning : "approval.denied (inject denial observation)"
    awaiting_approval --> cancelled : "signal.abort_received | approval.timeout_cancel"
    awaiting_approval --> failed : "approval.timeout_fail"

    executing --> reflecting : "tools.settled (all results enveloped)"
    executing --> failed : "sandbox.fatal_crash | wall_clock.exceeded"
    executing --> cancelled : "signal.abort_received"

    reflecting --> planning : "loop.continue (step < max_steps)"
    reflecting --> completed : "loop.done (final answer emitted)"
    reflecting --> failed : "step_limit.exceeded | compaction.fatal_error"
    reflecting --> cancelled : "signal.abort_received"

    completed --> idle : "session.ready_for_next_turn"
    failed --> idle : "session.recovered_or_reset"
    cancelled --> idle : "session.ready_for_next_turn"
```

### 3.1 Normative State Invariants

- **`idle`:** No LLM stream or sandbox process is active for the turn. Pending checkpoints from a prior crash **MUST** be reconciled before leaving `idle`.
- **`planning`:** An `AbortController` scoped to the current turn **MUST** be armed. The runtime **MUST NOT** mutate workspace files or invoke side-effecting tools while in `planning`.
- **`awaiting_approval`:** Wall-clock timer for step execution pauses while waiting on human confirmation, subject to an absolute approval TTL (default `1800s` interactive, `0s` / auto-deny in `unattended` cron mode). The runtime **MUST** persist the pending tool call payload to SQLite before emitting the approval request.
- **`executing`:** Every tool call in a batch executes with a unique `tool_call_id` (`UUIDv7`). Parallel tool calls within a single turn **MUST** respect declared concurrency barriers (e.g., writes to overlapping workspace paths serialize deterministically).
- **`reflecting`:** Results are wrapped in `TrustEnvelope` objects (`trust: "untrusted_data"`), token accounting is reconciled against the `VirtualSessionKey`, and memory compaction triggers if context utilization exceeds `80%` of the model window.
- **`completed | failed | cancelled`:** Terminal turn states. All ephemeral child processes spawned solely for the turn **MUST** receive `SIGTERM` followed by `SIGKILL` prior to entering a terminal state.

## 4. TypeScript Runtime Contracts

```typescript
export type TurnState =
  | "idle"
  | "planning"
  | "awaiting_approval"
  | "executing"
  | "reflecting"
  | "completed"
  | "failed"
  | "cancelled";

export interface TurnLimits {
  /** Maximum OODA planning->executing iterations per user turn (default: 40, hard max: 120) */
  maxSteps: number;
  /** Maximum active execution wall-clock milliseconds excluding awaiting_approval (default: 900_000) */
  maxWallClockMs: number;
  /** Per-tool-call timeout in milliseconds (default: 120_000) */
  perToolTimeoutMs: number;
  /** Maximum waiting time for user approval before auto-cancel (default: 1_800_000) */
  approvalTimeoutMs: number;
  /** Maximum consecutive identical tool-error retries before circuit-breaking the turn (default: 3) */
  maxConsecutiveToolFailures: number;
}

export interface TurnCheckpoint {
  checkpointId: string;       // UUIDv7
  sessionId: string;
  turnId: string;
  stepIndex: number;
  state: TurnState;
  activeToolCallIds: string[];
  pendingApprovalId: string | null;
  contextSnapshotHash: string; // SHA-256 of serialized message history at this step
  consumedInputTokens: number;
  consumedOutputTokens: number;
  consumedCostUsd: number;
  createdAtIso: string;
}

export interface LoopTransitionEvent {
  turnId: string;
  from: TurnState;
  to: TurnState;
  reason: string;
  stepIndex: number;
  timestampIso: string;
}
```

## 5. Streaming SSE Event Schema

Desktop UI (Tauri IPC bridge), CLI (`opencowork`), and headless HTTP clients consume turn progress via a unified SSE stream (`Content-Type: text/event-stream; charset=utf-8`). Every event **MUST** include an incremental `id` cursor (`<turn_id>:<seq>`) to support `Last-Event-ID` lossless reconnection.

### 5.1 TypeScript Event Union

```typescript
export type SseEventType =
  | "turn.state_changed"
  | "llm.delta"
  | "llm.reasoning_delta"
  | "tool.proposed"
  | "approval.requested"
  | "approval.resolved"
  | "tool.started"
  | "tool.output_chunk"
  | "tool.completed"
  | "checkpoint.saved"
  | "quota.updated"
  | "turn.completed"
  | "turn.failed"
  | "turn.cancelled"
  | "heartbeat";

export interface SseEnvelope<T extends SseEventType = SseEventType, P = unknown> {
  schemaVersion: "1.0";
  eventId: string;
  sessionId: string;
  turnId: string;
  seq: number;
  type: T;
  timestampIso: string;
  payload: P;
}
```

### 5.2 Wire JSON Example (`tool.proposed` & `approval.requested`)

```json
{
  "schemaVersion": "1.0",
  "eventId": "0194b8c2-1122-7000-8000-000000000042:14",
  "sessionId": "0194b8c0-0001-7000-8000-000000000001",
  "turnId": "0194b8c2-1122-7000-8000-000000000042",
  "seq": 14,
  "type": "approval.requested",
  "timestampIso": "2026-12-22T16:30:00.125Z",
  "payload": {
    "approvalId": "apr_0194b8c2999970008000112233445566",
    "toolCallId": "tc_0194b8c2888870008000aabbccddeeff",
    "toolName": "exec_bash",
    "riskTier": "destructive",
    "summary": "Delete 14 files matching dist/*.tmp inside workspace /Users/alex/project",
    "commandPreview": "rm -f dist/*.tmp",
    "affectedPaths": [
      "/workspace/project/dist"
    ],
    "expiresAtIso": "2026-12-22T17:00:00.125Z",
    "allowedDecisions": [
      "approve_once",
      "deny"
    ]
  }
}
```

SSE streams **MUST** emit a `heartbeat` event every `15s` when idle (e.g., while waiting on a long-running sandbox command or approval prompt) to prevent proxy/webview socket timeouts.

## 6. Checkpoint and Resume Semantics

OpenCowork **MUST** persist a `TurnCheckpoint` atomically inside SQLite ([07-session-lifecycle-and-storage.md](07-session-lifecycle-and-storage.md)) at every state boundary (`planning -> awaiting_approval`, `planning -> executing`, `executing -> reflecting`, `reflecting -> completed|failed|cancelled`).

### 6.1 Crash Recovery Procedure

Upon host process restart (`REQ-RT-002`):
1. Query `turns` where `state IN ('planning', 'awaiting_approval', 'executing', 'reflecting')`.
2. For turns in **`awaiting_approval`**: re-emit `approval.requested` if `expires_at > now()`; otherwise transition cleanly to `cancelled` with reason `approval_expired_during_downtime`.
3. For turns in **`planning`** or **`reflecting`**: resume from the latest verified `TurnCheckpoint` without duplicating side effects.
4. For turns in **`executing`**:
   - If the tool is marked **idempotent** (e.g., `read_file`, `grep_search`, `list_dir`), the runtime **MAY** re-dispatch it automatically.
   - If the tool is **non-idempotent** (e.g., `exec_bash`, `write_file`, `http_post`, MCP mutation), the runtime **MUST NOT** blindly re-execute it; instead, it injects a synthetic `untrusted_data` observation (`"Execution interrupted by host restart; state of <toolCallId> is unknown"`) and transitions to `reflecting` so the model or user can inspect workspace state before retrying.
5. **Security Invariant (`THREAT-03`):** Resuming a checkpoint **MUST** recompute sandbox UID, mount table, and egress rules from the authoritative SQLite `sessions` record; the resume caller **MUST NOT** supply privileged overrides ([12-host-vm-rpc-protocol.md](../02-sandboxing/12-host-vm-rpc-protocol.md)).

## 7. Cancellation Propagation

Cancellation uses a hierarchical `AbortController` tree rooted at the Host Control Plane:

```mermaid
flowchart TD
    UI["User Stop / API Cancel / Timeout"] -->|"abort(reason)"| TurnAC["Turn AbortController"]
    TurnAC -->|"abort"| LLM["Active LLM HTTP Stream\n(close TCP/TLS stream)"]
    TurnAC -->|"abort"| SubTree["Child Sub-Agent AbortControllers\n(recursive cascade)"]
    TurnAC -->|"RPC process.kill(SIGKILL)"| SBX["Sandbox Process Group\n(-pgid kill)"]
    TurnAC -->|"JSON-RPC notifications/cancelled"| MCP["Isolated MCP Runner"]
    TurnAC -->|"cancel pending"| APR["Pending Approval Card\n(mark cancelled in SQLite)"]
```

- When a cancellation signal arrives, the runtime **MUST** immediately mark `cancel_requested_at` in SQLite, close any streaming LLM HTTP connections, send `process.kill` (`SIGTERM`, escalating to `SIGKILL` after `2000ms`) to active sandbox process groups, and recursively cancel every active child sub-agent ([05-subagents-and-multi-agent-orchestration.md](05-subagents-and-multi-agent-orchestration.md)).
- The turn **MUST** transition to `cancelled` within `3000ms` of signal receipt, even if a guest process is uninterruptible (`D` state); in that case, the runtime destroys the sandbox instance (`SandboxDriver.destroy`) and logs `sandbox.force_destroyed_on_cancel`.

## 8. Step, Wall-Clock, and Retry/Backoff Rules

### 8.1 Execution Bounds

| Parameter | Interactive Default | Cron / Unattended Default | Hard Ceiling | Behavior on Exceed |
| :--- | :--- | :--- | :--- | :--- |
| `maxSteps` | `40` | `20` | `120` | Transition to `failed` (`ERR_STEP_LIMIT_EXCEEDED`); emit partial summary |
| `maxWallClockMs` | `900000` (15 min) | `300000` (5 min) | `3600000` (60 min) | Abort active tools; transition to `failed` (`ERR_WALL_CLOCK_EXCEEDED`) |
| `perToolTimeoutMs` | `120000` (2 min) | `60000` (1 min) | `600000` (10 min) | Kill tool PGID; return `ERR_TOOL_TIMEOUT` to `reflecting` |
| `maxOutputBytesPerTool` | `262144` (256 KiB) | `131072` (128 KiB) | `1048576` (1 MiB) | Truncate head+tail (`60%`/`40%`), save full output to session artifact |

### 8.2 Retry and Exponential Backoff Policy

Retries apply **only** to transient infrastructure failures and **MUST NOT** mask deterministic policy denials (`403 EGRESS_BLOCKED`, `ERR_APPROVAL_DENIED`) or malformed tool arguments (`400`):

- **LLM Provider Errors (`429`, `500`, `502`, `503`, `529`, network reset):**
  - First attempt **SHOULD** immediately fail over to the next healthy key/provider in the Key Pool via the Multi-Key LLM Router ([15-multi-key-llm-router.md](../03-networking-and-keys/15-multi-key-llm-router.md)).
  - If all keys in the pool are in cooldown, retry up to `3` rounds using full-jitter exponential backoff: `delay_ms = random(0, min(30000, 1000 * 2^attempt))`, honoring upstream `Retry-After` headers when `<= 60s`.
- **Sandbox Transient Boot Errors (`ERR_SANDBOX_START_TIMEOUT`):** Retry at most `1` time on a fresh sandbox instance; if the second boot fails, fail closed (`ERR_SANDBOX_UNAVAILABLE`) without falling back to the host.
- **Tool Logic Errors (non-zero exit code, file not found):** Do **not** auto-retry at the runtime layer; wrap `stderr`/`exitCode` in an `untrusted_data` envelope and return to `reflecting` so the agent can self-correct. Trigger circuit-breaker failure (`ERR_CONSECUTIVE_TOOL_FAILURES`) if the exact same `(toolName, normalizedError)` occurs `3` consecutive times.

## 9. Traceability Matrix

| Requirement / Threat | Control in This Spec | Verification Test |
| :--- | :--- | :--- |
| `REQ-ARCH-001` / `ADR-001` | Host-loop OODA execution with sandboxed tool dispatch | [34-testing-redteam-and-verification.md](../08-delivery-and-adrs/34-testing-redteam-and-verification.md) |
| `THREAT-03` | Checkpoint resume recomputes mounts/UID/egress server-side | `TEST-RPC-01` |
| `THREAT-04` / `THREAT-06` | `untrusted_data` enveloping in Observe/Reflect & approval gating in Decide | `TEST-PI-01` |
| `THREAT-07` | Live SSE + OTLP state-transition emission from Host Control Plane | [28-audit-logging-and-opentelemetry.md](../06-security-and-ops/28-audit-logging-and-opentelemetry.md) |
