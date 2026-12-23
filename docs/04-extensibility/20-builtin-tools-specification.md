---
id: OCW-020
title: Built-In Tools Specification
status: Approved Draft
version: 1.0.0
module: 04-extensibility
owner: Runtime & Extensibility Working Group
dependencies:
  - OCW-002
  - OCW-004
  - OCW-005
  - OCW-006
  - OCW-011
  - OCW-012
  - OCW-013
  - OCW-023
  - OCW-026
  - OCW-027
threats:
  - THREAT-01
  - THREAT-02
  - THREAT-03
  - THREAT-04
  - THREAT-05
  - THREAT-06
requirements:
  - REQ-EXT-012
  - REQ-EXT-013
  - REQ-EXT-014
  - REQ-EXT-015
---

# 20 — Built-In Tools Specification

## 1. Purpose and Tool Execution Pipeline

This specification defines the authoritative JSON Schemas (Draft 2020-12), permission classes, Trust Envelope labels, rate limits, error codes, and idempotency semantics for all **13 built-in tools** exposed by OpenCowork's Agent Runtime. Every tool call traverses a unified host-side gate before touching the filesystem, sandbox, network, or persistent state.

```mermaid
flowchart LR
    Model["LLM Tool Call\n(name + JSON args)"] --> Schema["1. JSON Schema Validator\n(Draft 2020-12 strict)"]
    Schema --> Rate["2. Rate & Quota Check\n(per-tool RPM + Virtual Key)"]
    Rate --> Perm["3. Policy & Approval Gate\n(PolicyMode + MountMode + Protected Paths)"]
    Perm -->|"allow"| Exec["4. Executor\n(Host Broker / Sandbox RPC / Proxy)"]
    Perm -->|"ask_user"| UI["Interactive Approval Card"]
    UI -->|"Approved"| Exec
    UI -->|"Denied"| Err["TOOL_PERMISSION_DENIED"]
    Exec --> Scrub["5. SecretScrubber + Size Cap"]
    Scrub --> Env["6. Trust Envelope Wrapper\n(untrusted_data / user_trusted)"]
    Env --> Audit["7. SQLite + OTLP Audit"]
```

---

## 2. Common Tool Contracts (`REQ-EXT-012`, `REQ-EXT-013`)

### 2.1 Permission Classes & Policy Mode Matrix

| Permission Class | `read-only` Mode | `ask` Mode | `auto-safe` Mode | `unattended` Mode |
| :--- | :--- | :--- | :--- | :--- |
| `read_only` | Allow | Allow | Allow | Allow |
| `workspace_write` | **Deny** | Ask User | Allow (inside `rw`/`rw-no-delete` mount; Ask on protected paths) | Allow (inside `rw`/`rw-no-delete`; **Deny** on protected paths) |
| `destructive_write` | **Deny** | Ask User | Ask User (and **Deny** on `rw-no-delete` mounts) | **Deny** (unless explicit rule override) |
| `exec_sandbox` | **Deny** | Ask User | Allow (sandboxed; Ask if flagged risky/networked) | Allow (within pre-approved policy) |
| `network_read` | Allow (allowlisted domains) | Ask User (first domain hit) | Allow (allowlisted domains) | Allow (allowlisted domains) |
| `user_interaction` | Allow | Allow | Allow | **Deny** (`USER_INTERACTION_UNAVAILABLE`) |
| `agent_orchestration` | Allow (`read-only` children only) | Ask User | Allow (within fan-out & budget caps) | Allow (within fan-out & budget caps) |
| `persistent_state` | **Deny** | Ask User | Ask User (`memory_propose` / `schedule_task`) | Pre-approved policy only |

### 2.2 Canonical Error Codes

All 13 built-in tools return structured errors using these canonical codes:
- `INVALID_ARGUMENTS` — Input failed JSON Schema Draft 2020-12 validation.
- `PATH_OUTSIDE_WORKSPACE` — Path resolved outside authorized mounts or hit symlink/`openat2` traversal block (`THREAT-01`).
- `MOUNT_READ_ONLY` / `DELETE_FORBIDDEN_ON_MOUNT` — Attempted write on `ro` mount or unlink on `rw-no-delete` mount.
- `TOOL_PERMISSION_DENIED` — Denied by active Policy Mode or user rejected approval card.
- `RATE_LIMIT_EXCEEDED` — Exceeded per-session or per-minute tool throttle.
- `FILE_NOT_FOUND` / `EDIT_CONFLICT` — Target absent, or `edit_file` precondition (`expected_sha256` / unique `old_string`) failed.
- `EXEC_TIMEOUT` / `SANDBOX_FAILURE` — Command exceeded `timeout_ms` or sandbox exited abnormally.
- `EGRESS_BLOCKED` — Denied by Capability Egress Proxy ([13-capability-egress-proxy.md](../03-networking-and-keys/13-capability-egress-proxy.md)).
- `QUOTA_EXCEEDED` — Virtual Session Key budget or step limit exhausted.
- `USER_INTERACTION_UNAVAILABLE` — `ask_user` called in headless/cron `unattended` session without interactive channel.

### 2.3 Summary Matrix of All 13 Built-In Tools

| # | Tool Name | Permission Class | Output Trust Label | Rate Limit (Default) | Idempotent? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `read_file` | `read_only` | `untrusted_data` | 120 / min | Yes |
| 2 | `write_file` | `workspace_write` | `system_trusted` (status only) | 60 / min | Conditional (`expected_sha256` / overwrite) |
| 3 | `edit_file` | `workspace_write` | `system_trusted` (diff status) | 60 / min | Conditional (`expected_sha256`) |
| 4 | `delete_file` | `destructive_write` | `system_trusted` (status only) | 20 / min | Yes (with `ignore_missing`) |
| 5 | `glob` | `read_only` | `untrusted_data` (filenames) | 60 / min | Yes |
| 6 | `grep` | `read_only` | `untrusted_data` | 60 / min | Yes |
| 7 | `exec_bash` | `exec_sandbox` | `untrusted_data` | 30 / min | No |
| 8 | `web_fetch` | `network_read` | `untrusted_data` | 30 / min | Yes (read-only) |
| 9 | `web_search` | `network_read` | `untrusted_data` | 20 / min | Yes |
| 10 | `ask_user` | `user_interaction` | `user_trusted` | 10 / min | No |
| 11 | `spawn_subagent` | `agent_orchestration` | `untrusted_data` | 10 / min (max depth 3) | Conditional (`idempotency_key`) |
| 12 | `schedule_task` | `persistent_state` | `system_trusted` (trigger ID) | 10 / min | Yes (with `idempotency_key`) |
| 13 | `memory_propose` | `persistent_state` | `system_trusted` (proposal ID) | 15 / min | Yes (with `idempotency_key`) |

---

## 3. Tool Specifications (1–13)

### 3.1 `read_file`

- **Permission Class:** `read_only` | **Trust Label:** `untrusted_data` | **Rate Limit:** `120/min`, max `1 MiB` per read.
- **Idempotency:** Fully idempotent read.
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "minLength": 1 },
    "start_line": { "type": "integer", "minimum": 1 },
    "end_line": { "type": "integer", "minimum": 1 },
    "encoding": { "type": "string", "enum": ["utf-8", "base64"], "default": "utf-8" }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["path", "content", "sha256", "total_lines", "truncated", "trust_label"],
  "properties": {
    "path": { "type": "string" },
    "content": { "type": "string" },
    "sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "total_lines": { "type": "integer", "minimum": 0 },
    "truncated": { "type": "boolean" },
    "trust_label": { "type": "string", "const": "untrusted_data" }
  }
}
```

---

### 3.2 `write_file`

- **Permission Class:** `workspace_write` (escalates to `ask_user` on protected paths `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.opencowork/`) | **Trust Label:** `system_trusted` | **Rate Limit:** `60/min`, max `5 MiB` payload.
- **Idempotency:** Safe retries when `expected_sha256` (or `create_only: true`) is supplied; writes atomically via temp file + `fsync` + `renameat2`.
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["path", "content"],
  "properties": {
    "path": { "type": "string", "minLength": 1 },
    "content": { "type": "string" },
    "create_only": { "type": "boolean", "default": false },
    "expected_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["path", "bytes_written", "sha256", "created", "trust_label"],
  "properties": {
    "path": { "type": "string" },
    "bytes_written": { "type": "integer", "minimum": 0 },
    "sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "created": { "type": "boolean" },
    "trust_label": { "type": "string", "const": "system_trusted" }
  }
}
```

---

### 3.3 `edit_file`

- **Permission Class:** `workspace_write` | **Trust Label:** `system_trusted` | **Rate Limit:** `60/min`.
- **Idempotency:** Idempotent when `expected_sha256` is provided; rejects with `EDIT_CONFLICT` if `old_string` occurs `0` times or `> 1` times (unless `replace_all: true`) or if file hash changed.
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["path", "old_string", "new_string"],
  "properties": {
    "path": { "type": "string", "minLength": 1 },
    "old_string": { "type": "string", "minLength": 1 },
    "new_string": { "type": "string" },
    "replace_all": { "type": "boolean", "default": false },
    "expected_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["path", "replacements", "new_sha256", "unified_diff", "trust_label"],
  "properties": {
    "path": { "type": "string" },
    "replacements": { "type": "integer", "minimum": 1 },
    "new_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "unified_diff": { "type": "string" },
    "trust_label": { "type": "string", "const": "system_trusted" }
  }
}
```

---

### 3.4 `delete_file`

- **Permission Class:** `destructive_write` (always blocked on `ro` and `rw-no-delete` mounts per [11-filesystem-mounts-and-path-security.md](../02-sandboxing/11-filesystem-mounts-and-path-security.md)) | **Trust Label:** `system_trusted` | **Rate Limit:** `20/min`.
- **Idempotency:** Idempotent when `ignore_missing: true`; never removes workspace root mount directories.
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "minLength": 1 },
    "recursive": { "type": "boolean", "default": false },
    "ignore_missing": { "type": "boolean", "default": false }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["path", "deleted", "trust_label"],
  "properties": {
    "path": { "type": "string" },
    "deleted": { "type": "boolean" },
    "trust_label": { "type": "string", "const": "system_trusted" }
  }
}
```

---

### 3.5 `glob`

- **Permission Class:** `read_only` | **Trust Label:** `untrusted_data` (filenames from untrusted repos can contain injection strings) | **Rate Limit:** `60/min`, max `2,000` results.
- **Idempotency:** Fully idempotent; respects `.gitignore` unless `include_ignored: true`; never follows symlinks outside workspace.
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["pattern"],
  "properties": {
    "pattern": { "type": "string", "minLength": 1 },
    "root_path": { "type": "string" },
    "include_ignored": { "type": "boolean", "default": false },
    "max_results": { "type": "integer", "minimum": 1, "maximum": 2000, "default": 500 }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["matches", "truncated", "trust_label"],
  "properties": {
    "matches": { "type": "array", "items": { "type": "string" } },
    "truncated": { "type": "boolean" },
    "trust_label": { "type": "string", "const": "untrusted_data" }
  }
}
```

---

### 3.6 `grep`

- **Permission Class:** `read_only` | **Trust Label:** `untrusted_data` | **Rate Limit:** `60/min`, max `1,000` matches.
- **Idempotency:** Fully idempotent; executed via host-confined `ripgrep` with `SecretScrubber` applied to matched lines.
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["pattern"],
  "properties": {
    "pattern": { "type": "string", "minLength": 1 },
    "path": { "type": "string" },
    "glob": { "type": "string" },
    "case_insensitive": { "type": "boolean", "default": false },
    "literal": { "type": "boolean", "default": false },
    "max_matches": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 200 }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["matches", "truncated", "trust_label"],
  "properties": {
    "matches": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["path", "line", "text"],
        "properties": {
          "path": { "type": "string" },
          "line": { "type": "integer", "minimum": 1 },
          "text": { "type": "string" }
        }
      }
    },
    "truncated": { "type": "boolean" },
    "trust_label": { "type": "string", "const": "untrusted_data" }
  }
}
```

---

### 3.7 `exec_bash`

- **Permission Class:** `exec_sandbox` | **Trust Label:** `untrusted_data` | **Rate Limit:** `30/min`, max `timeout_ms: 600000` (`10 min`, default `120000`), stdout+stderr capped at `256 KiB` returned to context.
- **Idempotency:** Non-idempotent. Executed solely inside Tier 1 (`bwrap` + `seccomp`) or Tier 2 MicroVM via server-authorized RPC ([12-host-vm-rpc-protocol.md](../02-sandboxing/12-host-vm-rpc-protocol.md)). Callers `MUST NOT` pass UID/mount/domain overrides.
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["command"],
  "properties": {
    "command": { "type": "string", "minLength": 1, "maxLength": 32768 },
    "cwd": { "type": "string" },
    "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 600000, "default": 120000 },
    "env": {
      "type": "object",
      "additionalProperties": { "type": "string" }
    }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["exit_code", "stdout", "stderr", "timed_out", "duration_ms", "truncated", "trust_label"],
  "properties": {
    "exit_code": { "type": "integer" },
    "stdout": { "type": "string" },
    "stderr": { "type": "string" },
    "timed_out": { "type": "boolean" },
    "duration_ms": { "type": "integer", "minimum": 0 },
    "truncated": { "type": "boolean" },
    "trust_label": { "type": "string", "const": "untrusted_data" }
  }
}
```

---

### 3.8 `web_fetch`

- **Permission Class:** `network_read` | **Trust Label:** `untrusted_data` | **Rate Limit:** `30/min`, max `2 MiB` body.
- **Idempotency:** Idempotent HTTP `GET` routed strictly through the Capability Egress Proxy (`13-capability-egress-proxy.md`) with SSRF protection and prompt-injection sanitization.
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["url"],
  "properties": {
    "url": { "type": "string", "format": "uri", "pattern": "^https?://" },
    "extract_mode": { "type": "string", "enum": ["markdown", "text", "raw_html"], "default": "markdown" },
    "max_chars": { "type": "integer", "minimum": 256, "maximum": 200000, "default": 40000 }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["url", "final_url", "status_code", "content_type", "content", "truncated", "trust_label"],
  "properties": {
    "url": { "type": "string" },
    "final_url": { "type": "string" },
    "status_code": { "type": "integer" },
    "content_type": { "type": "string" },
    "content": { "type": "string" },
    "truncated": { "type": "boolean" },
    "trust_label": { "type": "string", "const": "untrusted_data" }
  }
}
```

---

### 3.9 `web_search`

- **Permission Class:** `network_read` | **Trust Label:** `untrusted_data` | **Rate Limit:** `20/min`.
- **Idempotency:** Idempotent read; executes via host-configured search provider (Brave / Tavily / SearXNG / Bing) using Vault credentials injected on host.
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["query"],
  "properties": {
    "query": { "type": "string", "minLength": 1, "maxLength": 500 },
    "max_results": { "type": "integer", "minimum": 1, "maximum": 20, "default": 8 },
    "allowed_domains": { "type": "array", "items": { "type": "string" } },
    "recency_days": { "type": "integer", "minimum": 1, "maximum": 3650 }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["query", "results", "trust_label"],
  "properties": {
    "query": { "type": "string" },
    "results": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["title", "url", "snippet"],
        "properties": {
          "title": { "type": "string" },
          "url": { "type": "string" },
          "snippet": { "type": "string" },
          "published_at": { "type": ["string", "null"] }
        }
      }
    },
    "trust_label": { "type": "string", "const": "untrusted_data" }
  }
}
```

---

### 3.10 `ask_user`

- **Permission Class:** `user_interaction` | **Trust Label:** `user_trusted` | **Rate Limit:** `10/min`.
- **Idempotency:** Non-idempotent; suspends the OODA loop in `WAITING_FOR_USER` until the user responds or `timeout_ms` expires.
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["question"],
  "properties": {
    "question": { "type": "string", "minLength": 1, "maxLength": 2000 },
    "options": {
      "type": "array",
      "minItems": 2,
      "maxItems": 6,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "label"],
        "properties": {
          "id": { "type": "string", "minLength": 1 },
          "label": { "type": "string", "minLength": 1 },
          "description": { "type": "string" }
        }
      }
    },
    "allow_free_text": { "type": "boolean", "default": true },
    "multi_select": { "type": "boolean", "default": false }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["selected_option_ids", "free_text", "cancelled", "trust_label"],
  "properties": {
    "selected_option_ids": { "type": "array", "items": { "type": "string" } },
    "free_text": { "type": ["string", "null"] },
    "cancelled": { "type": "boolean" },
    "trust_label": { "type": "string", "const": "user_trusted" }
  }
}
```

---

### 3.11 `spawn_subagent`

- **Permission Class:** `agent_orchestration` | **Trust Label:** `untrusted_data` (critical defense against `THREAT-06` multi-agent trust escalation per [05-subagents-and-multi-agent-orchestration.md](../01-core-runtime/05-subagents-and-multi-agent-orchestration.md)) | **Rate Limit:** `10/min`, max recursion depth `3`, max concurrent children `5`.
- **Idempotency:** Deduplicated per session when `idempotency_key` is provided. Child receives a derived `sub` Virtual Session Key strictly bounded by parent remaining budget ([16-virtual-session-keys-and-quotas.md](../03-networking-and-keys/16-virtual-session-keys-and-quotas.md)).
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["role", "task_prompt", "policy_mode"],
  "properties": {
    "role": { "type": "string", "minLength": 2, "maxLength": 64 },
    "task_prompt": { "type": "string", "minLength": 1, "maxLength": 16000 },
    "task_class": { "type": "string", "enum": ["fast", "reasoning", "vision", "local"], "default": "reasoning" },
    "policy_mode": { "type": "string", "enum": ["read-only", "auto-safe"] },
    "allowed_tools": { "type": "array", "items": { "type": "string" } },
    "max_usd_micros": { "type": "integer", "minimum": 1000, "maximum": 10000000 },
    "max_steps": { "type": "integer", "minimum": 1, "maximum": 50, "default": 20 },
    "idempotency_key": { "type": "string", "minLength": 8, "maxLength": 128 }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["child_session_id", "status", "summary", "artifacts", "cost_usd_micros", "trust_label"],
  "properties": {
    "child_session_id": { "type": "string" },
    "status": { "type": "string", "enum": ["completed", "failed", "quota_halted", "cancelled"] },
    "summary": { "type": "string" },
    "artifacts": { "type": "array", "items": { "type": "string" } },
    "cost_usd_micros": { "type": "integer", "minimum": 0 },
    "trust_label": { "type": "string", "const": "untrusted_data" }
  }
}
```

---

### 3.12 `schedule_task`

- **Permission Class:** `persistent_state` | **Trust Label:** `system_trusted` | **Rate Limit:** `10/min`.
- **Idempotency:** Idempotent via `idempotency_key` (duplicate key returns existing `trigger_id` per [23-event-triggers-and-scheduler.md](../05-automation-and-ui-control/23-event-triggers-and-scheduler.md)). Cron schedules enforce minimum 15-minute intervals and require a bounded `max_usd_micros_per_run`.
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["name", "schedule_type", "prompt", "max_usd_micros_per_run", "idempotency_key"],
  "properties": {
    "name": { "type": "string", "minLength": 2, "maxLength": 100 },
    "schedule_type": { "type": "string", "enum": ["one_off", "cron"] },
    "fire_at": { "type": "string", "format": "date-time" },
    "cron_expression": { "type": "string" },
    "time_zone": { "type": "string", "default": "UTC" },
    "prompt": { "type": "string", "minLength": 1, "maxLength": 8000 },
    "max_usd_micros_per_run": { "type": "integer", "minimum": 1000, "maximum": 5000000 },
    "idempotency_key": { "type": "string", "minLength": 8, "maxLength": 128 }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["trigger_id", "state", "next_run_at", "trust_label"],
  "properties": {
    "trigger_id": { "type": "string" },
    "state": { "type": "string", "enum": ["active", "pending_approval"] },
    "next_run_at": { "type": ["string", "null"], "format": "date-time" },
    "trust_label": { "type": "string", "const": "system_trusted" }
  }
}
```

---

### 3.13 `memory_propose`

- **Permission Class:** `persistent_state` (always approval-gated for cross-session persistence to prevent `THREAT-05` / `TEST-MEM-01` per [06-memory-and-context-management.md](../01-core-runtime/06-memory-and-context-management.md)) | **Trust Label:** `system_trusted` | **Rate Limit:** `15/min`.
- **Idempotency:** Idempotent via `idempotency_key`; writes a pending proposal record that enters active long-term memory **only** after user approval.
- **Input Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["scope", "key", "content", "rationale", "provenance_source", "idempotency_key"],
  "properties": {
    "scope": { "type": "string", "enum": ["project", "user_profile"] },
    "key": { "type": "string", "pattern": "^[a-z0-9_.-]{2,64}$" },
    "content": { "type": "string", "minLength": 1, "maxLength": 2000 },
    "rationale": { "type": "string", "minLength": 1, "maxLength": 500 },
    "provenance_source": { "type": "string", "enum": ["user_explicit", "workspace_file", "tool_output"] },
    "idempotency_key": { "type": "string", "minLength": 8, "maxLength": 128 }
  }
}
```

- **Output Schema:**

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["proposal_id", "status", "requires_user_approval", "trust_label"],
  "properties": {
    "proposal_id": { "type": "string" },
    "status": { "type": "string", "enum": ["pending_approval", "committed", "rejected"] },
    "requires_user_approval": { "type": "boolean" },
    "trust_label": { "type": "string", "const": "system_trusted" }
  }
}
```

---

## 4. Related Specifications

- Agent Loop & Tool Dispatch: [04-agent-loop-and-state-machine.md](../01-core-runtime/04-agent-loop-and-state-machine.md)
- Filesystem Mounts & Path Security: [11-filesystem-mounts-and-path-security.md](../02-sandboxing/11-filesystem-mounts-and-path-security.md)
- Trust Envelopes & Prompt Injection: [26-prompt-injection-defense-architecture.md](../06-security-and-ops/26-prompt-injection-defense-architecture.md)
- Permissions & Approval Engine: [27-permissions-and-approval-engine.md](../06-security-and-ops/27-permissions-and-approval-engine.md)
