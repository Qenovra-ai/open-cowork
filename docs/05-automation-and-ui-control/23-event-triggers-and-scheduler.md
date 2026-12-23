---
id: OCW-023
title: Event Triggers and Scheduler Specification
status: Approved Draft
version: 1.0.0
module: 05-automation-and-ui-control
owner: Automation & Containment Working Group
dependencies:
  - OCW-002
  - OCW-004
  - OCW-007
  - OCW-011
  - OCW-016
  - OCW-027
threats:
  - THREAT-01
  - THREAT-04
  - THREAT-05
  - THREAT-07
requirements:
  - REQ-AUT-012
  - REQ-AUT-013
  - REQ-AUT-014
  - REQ-AUT-015
  - REQ-AUT-016
---

# 23 — Event Triggers and Scheduler Specification

## 1. Purpose: Solving Prompt-Only Limitations Safely

Claude Cowork historically restricted automation to interactive prompts and local scheduled tasks, requiring manual intervention or brittle workarounds for event-driven workflows. OpenCowork introduces a **Unified Event Trigger Bus** enabling autonomous runs from **cron schedules, HMAC-signed webhooks, debounced `fs.watch` folder events, and opt-in inbound email/chat bridges** across both Desktop and Headless Server (`OCW-030`) deployments.

Because unattended triggers execute without a human watching each step, every trigger source `MUST` enforce strict authentication, replay/deduplication protection, Trust Envelope labeling (`untrusted_data` for external payloads), Virtual Session Key budget caps (`OCW-016`), and an **unattended permission ceiling** (`THREAT-05`).

```mermaid
flowchart TB
    Cron["5-Field Cron Scheduler"] --> Bus["Event Trigger Bus\n(Host Control Plane)"]
    Hook["HMAC-SHA256 Webhook Listener"] -->|"Verify Sig + Timestamp"| Bus
    FS["Debounced fs.watch\n(Scoped Workspace Only)"] -->|"Coalesce + Path Filter"| Bus
    Bridge["IMAP/SMTP & Chat Bridges\n(Slack / Telegram / Discord / Matrix)"] -->|"Sender Allowlist + Pairing"| Bus

    Bus --> Dedupe["Idempotency & Dedupe Store\n(SQLite WAL)"]
    Dedupe -->|"New Event"| Ceiling["Unattended Policy Ceiling\n+ Virtual Session Key Budget"]
    Ceiling -->|"Spawn Isolated Run"| Loop["Agent Runtime\n(Payload = untrusted_data)"]
    Loop -->|"Permanent Failure / Budget Hit"| DLQ["Dead-Letter Queue (DLQ)\n+ Alert Notification"]
```

## 2. Unified Trigger Architecture & 5-Field Cron (`REQ-AUT-012`)

### 2.1 Trigger Definition Schema

All triggers are stored in SQLite (`0600`, WAL, `OCW-007`) and synchronized between the Desktop app (while running) and the `opencoworkd` headless daemon (`OCW-030`).

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/trigger-definition.v1.json",
  "title": "TriggerDefinition",
  "type": "object",
  "required": [
    "trigger_id",
    "name",
    "enabled",
    "source_type",
    "source_config",
    "prompt_template",
    "workspace_id",
    "policy_ceiling",
    "virtual_key_budget",
    "retry_policy"
  ],
  "additionalProperties": false,
  "properties": {
    "trigger_id": { "type": "string", "pattern": "^trg_[a-zA-Z0-9_-]{8,48}$" },
    "name": { "type": "string", "minLength": 1, "maxLength": 120 },
    "enabled": { "type": "boolean" },
    "source_type": { "type": "string", "enum": ["cron", "webhook", "fs_watch", "imap_email", "chat_bridge"] },
    "source_config": { "type": "object" },
    "prompt_template": { "type": "string", "minLength": 1, "maxLength": 8000 },
    "workspace_id": { "type": "string", "minLength": 4 },
    "policy_ceiling": {
      "type": "string",
      "enum": ["read-only", "auto-safe", "unattended"]
    },
    "virtual_key_budget": {
      "type": "object",
      "required": ["max_usd_per_run", "max_tokens_per_run", "max_runs_per_hour"],
      "additionalProperties": false,
      "properties": {
        "max_usd_per_run": { "type": "number", "minimum": 0.01, "maximum": 50.0 },
        "max_tokens_per_run": { "type": "integer", "minimum": 1000, "maximum": 2000000 },
        "max_runs_per_hour": { "type": "integer", "minimum": 1, "maximum": 120 }
      }
    },
    "retry_policy": {
      "type": "object",
      "required": ["max_attempts", "initial_backoff_ms", "max_backoff_ms"],
      "additionalProperties": false,
      "properties": {
        "max_attempts": { "type": "integer", "minimum": 0, "maximum": 5 },
        "initial_backoff_ms": { "type": "integer", "minimum": 1000, "maximum": 60000 },
        "max_backoff_ms": { "type": "integer", "minimum": 5000, "maximum": 3600000 }
      }
    }
  }
}
```

### 2.2 5-Field Cron Scheduler

1. **Standard Syntax:** Supports standard 5-field cron (`minute hour day-of-month month day-of-week`, e.g., `"0 9 * * 1-5"`) evaluated against an explicit IANA timezone (`time_zone`, defaulting to host local timezone). Non-standard `?` characters `MUST` be rejected at validation time.
2. **Minimum Interval & Jitter:** Scheduled cron expressions `MUST NOT` fire more frequently than once every `5` minutes locally (or `1` minute on self-hosted servers) to prevent accidental token runaway. An optional `jitter_seconds` (`0..60`) prevents thundering herds.
3. **Overlap Policy:** Each cron trigger declares `overlap_policy`: `"skip"` (default — skip if prior run still active), `"queue_one"` (queue at most 1 pending run), or `"concurrent"` (capped at `max_concurrency: 3`).
4. **Sleep/Missed-Run Catch-up:** On desktop wake from sleep, missed cron occurrences `MUST NOT` burst-fire sequentially; at most `1` catch-up run fires if `catch_up_missed: true` and within `grace_window_minutes`.

## 3. HMAC-SHA256 Verified Webhooks (`REQ-AUT-013`)

1. **Endpoint Binding:** Headless servers (`OCW-030`) and opt-in local tunnels expose `POST /v1/triggers/webhooks/{trigger_id}`.
2. **Mandatory Signature Verification:** Every webhook `MUST` include:
   - `X-OpenCowork-Timestamp`: Unix epoch seconds; requests skewed by more than `±300` seconds `MUST` be rejected (`HTTP 401`).
   - `X-OpenCowork-Delivery-Id`: Unique delivery UUID for deduplication.
   - `X-OpenCowork-Signature`: `v1=<hex_hmac_sha256>` computed over `${timestamp}.${raw_body_bytes}` using a per-trigger secret stored in the **Credential Vault** (`secret_ref://triggers/<trigger_id>/hmac`, [14-credential-vault-and-injection.md](../03-networking-and-keys/14-credential-vault-and-injection.md)). Verification `MUST` use constant-time comparison (`crypto.timingSafeEqual`).
3. **Provider Adapters:** Built-in signature verifiers map GitHub (`X-Hub-Signature-256`), Stripe (`Stripe-Signature`), and Slack (`X-Slack-Signature`) headers into the unified verification pipeline.
4. **Payload Framing:** Webhook bodies (`<= 1 MiB` max) are **never** interpolated directly into system instructions. They are passed exclusively inside an `<untrusted_data source="webhook:{trigger_id}">` envelope ([26-prompt-injection-defense-architecture.md](../06-security-and-ops/26-prompt-injection-defense-architecture.md)).

## 4. Debounced `fs.watch` Folder Triggers (`REQ-AUT-014`)

1. **Workspace Scoping (`THREAT-01`):** `fs.watch` triggers `MUST` only attach to explicitly authorized workspace subdirectories (`realpath()`-verified, zero symlinks escaping workspace root, [11-filesystem-mounts-and-path-security.md](../02-sandboxing/11-filesystem-mounts-and-path-security.md)).
2. **Debouncing & Coalescing:** Rapid file saves (e.g., browser downloads, editor atomic swaps, `*.tmp` -> rename) `MUST` be coalesced over a configurable `debounce_ms` window (default `2000 ms`, min `500 ms`) and deduplicated by `(canonical_path, event_type, content_sha256)`.
3. **Self-Trigger Loop Prevention:** Mutations written by an OpenCowork session itself are tagged with the originating `session_id` in an in-memory suppress set (`10 s` TTL) so an agent writing an output file does not infinitely re-trigger its own `fs.watch` rule.
4. **Glob & Ignore Filters:** Triggers support `include_globs` (e.g., `["invoices/*.pdf"]`) and default ignore filters (`.git/**`, `node_modules/**`, `*.swp`, `*.crdownload`, `.DS_Store`).

## 5. Inbound Email (IMAP/SMTP) & Chat-Bot Bridges (`REQ-AUT-015`)

OpenCowork supports opt-in external communication channels for remote tasking:

| Bridge | Transport / Protocol | Authentication & Anti-Abuse Gate |
| :--- | :--- | :--- |
| **IMAP / SMTP** | TLS IMAP IDLE + SMTP `STARTTLS`/465 (OAuth2 XOAUTH2 or Vault app password) | Mandatory `allowed_senders` email allowlist + DKIM/SPF `PASS` check |
| **Slack** | Socket Mode (no public inbound port) or signed Events API | Workspace ID + `allowed_user_ids` allowlist + channel scoping |
| **Telegram** | Bot API long-polling or webhook secret token | Pairing code + `allowed_chat_ids` allowlist |
| **Discord** | Gateway WebSocket intents | Guild ID + `allowed_user_ids` / role allowlist |
| **Matrix** | Client-Server sync API (E2EE optional via Rust crypto) | `allowed_mxids` allowlist + room ID scoping |

1. **Default-Deny Unknown Senders:** Messages from any sender not explicitly listed in `allowed_senders` `MUST` be silently dropped (with a rate-limited audit log entry `trigger.sender_rejected`) and `MUST NOT` invoke any LLM call.
2. **Untrusted Content Framing:** Even from an allowlisted sender, inbound email bodies, attachments, and chat messages `MUST` be tagged `untrusted_data` when forwarded to third-party web tools or file parsers (`THREAT-04`).
3. **Outbound Reply Safety:** Chat/email bridges bind outbound replies strictly to the originating thread/sender and cannot email arbitrary new recipients without an explicit `ask` approval ([27-permissions-and-approval-engine.md](../06-security-and-ops/27-permissions-and-approval-engine.md)).

## 6. Idempotency, Unattended Permission Ceiling & DLQ (`REQ-AUT-016`)

### 6.1 Idempotency & Deduplication Window

Every incoming trigger event computes or extracts an `idempotency_key`:
- **Webhooks:** `sha256(trigger_id + ":" + delivery_id)` (or `sha256(trigger_id + ":" + raw_body)` when delivery ID is absent).
- **Cron:** `${trigger_id}:${scheduled_epoch_minute}`.
- **`fs.watch`:** `sha256(trigger_id + ":" + canonical_path + ":" + file_sha256)`.
- **Email/Chat:** `${trigger_id}:${provider_message_id}`.

Duplicate keys arriving within `dedup_window_seconds` (default `86400` s / 24h) `MUST` return `HTTP 200` / ack without spawning a duplicate agent session.

### 6.2 Unattended Permission Ceiling (`THREAT-05`)

To prevent an indirect prompt injection inside a scheduled task, watched file, or email from escalating privileges or planting persistent backdoors (`THREAT-05`):

1. **Hard Cap at `unattended` Ceiling:** Triggered runs `MUST NEVER` use Host Computer Use (`OCW-022`), `MUST NEVER` modify `SKILL.md`, `CLAUDE.md`, persistent memory, `.mcp.json`, or trigger definitions (`TEST-MEM-01`), and `MUST NEVER` perform recursive host-folder deletes or unapproved external sends to new recipients.
2. **Per-Run Virtual Key:** Each trigger invocation receives a fresh **Virtual Session Key** (`OCW-016`) bound strictly to `virtual_key_budget` (`max_usd_per_run`, `max_tokens_per_run`, TTL `<= 30 min`).

### 6.3 SQLite Trigger State, Dedupe & Dead-Letter Queue (SQL)

```sql
CREATE TABLE IF NOT EXISTS trigger_events (
    event_id        TEXT PRIMARY KEY,
    trigger_id      TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    source_type     TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'retrying', 'dlq')),
    attempt_count   INTEGER NOT NULL DEFAULT 0,
    next_retry_at   INTEGER,
    session_id      TEXT,
    payload_sha256  TEXT NOT NULL,
    error_code      TEXT,
    error_message   TEXT,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE (trigger_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_trigger_events_retry
    ON trigger_events (status, next_retry_at)
    WHERE status IN ('queued', 'retrying');

CREATE INDEX IF NOT EXISTS idx_trigger_events_dlq
    ON trigger_events (trigger_id, created_at)
    WHERE status = 'dlq';
```

### 6.4 Retry Policy & Dead-Letter Queue (DLQ)

1. **Transient vs. Permanent Errors:** Provider `429`/`5xx` and temporary sandbox startup failures retry with exponential backoff + full jitter (`min(max_backoff_ms, initial_backoff_ms * 2^attempt)`). Policy denials (`ERR_POLICY_DENIED`), invalid signatures, and budget exhaustion (`ERR_BUDGET_EXCEEDED`) `MUST NOT` retry and move straight to `dlq`.
2. **DLQ Inspection & Replay:** Failed events exceeding `max_attempts` transition to `status = 'dlq'` and emit an `alert.trigger_dlq` OTLP event (`OCW-028`). Operators can inspect and replay DLQ items via `opencowork triggers dlq replay <event_id>`.

## 7. Traceability & Verification

| Requirement | Threat Mitigated | Verification Test |
| :--- | :--- | :--- |
| `REQ-AUT-012` | `THREAT-05` | Verify 5-field cron rejects `?`, enforces min interval, and skips burst catch-up |
| `REQ-AUT-013` | `THREAT-04` | Verify invalid HMAC or timestamp skew `> 300 s` returns `401` |
| `REQ-AUT-014` | `THREAT-01` | Verify `fs.watch` blocks symlink traversal outside workspace and suppresses self-writes (`TEST-SR-02`) |
| `REQ-AUT-015` | `THREAT-04` | Verify non-allowlisted email/chat senders are dropped prior to LLM invocation |
| `REQ-AUT-016` | `THREAT-05` | Verify unattended trigger runs cannot write `SKILL.md` or persistent memory (`TEST-MEM-01`) |
