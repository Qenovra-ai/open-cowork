---
id: OCW-016
title: Virtual Session Keys, Quotas, and Cost Accounting
status: Approved Draft
version: 1.0.0
module: 03-networking-and-keys
owner: Runtime & Key Management Working Group
dependencies:
  - OCW-002
  - OCW-005
  - OCW-007
  - OCW-014
  - OCW-015
  - OCW-023
threats:
  - THREAT-02
  - THREAT-06
  - THREAT-07
  - THREAT-08
requirements:
  - REQ-KEY-009
  - REQ-KEY-010
  - REQ-KEY-011
  - REQ-KEY-012
---

# 16 — Virtual Session Keys, Quotas, and Cost Accounting

## 1. Purpose and Scope

Physical LLM API keys live exclusively inside the Host Credential Vault ([14-credential-vault-and-injection.md](./14-credential-vault-and-injection.md)). Every interactive session, spawned sub-agent ([05-subagents-and-multi-agent-orchestration.md](../01-core-runtime/05-subagents-and-multi-agent-orchestration.md)), scheduled trigger/cron run ([23-event-triggers-and-scheduler.md](../05-automation-and-ui-control/23-event-triggers-and-scheduler.md)), or team tenant ([31-self-hosted-cloud-and-enterprise.md](../07-client-and-deployment/31-self-hosted-cloud-and-enterprise.md)) `MUST` authenticate to the Multi-Key LLM Router ([15-multi-key-llm-router.md](./15-multi-key-llm-router.md)) using an opaque, short-lived **Virtual Session Key** (`ocw_vk_*`).

This design enforces per-workload budget containment, prevents runaway cron/sub-agent loops from draining organization billing, and provides exact multi-dimensional cost attribution.

```mermaid
sequenceDiagram
    participant Caller as Session / Sub-Agent / Cron
    participant VK as Virtual Key Manager
    participant DB as SQLite Ledger (0600, WAL)
    participant Router as Multi-Key LLM Router
    participant OTLP as Audit / OTLP Exporter

    Caller->>VK: Authenticate with ocw_vk_live_...
    VK->>VK: Compute HMAC-SHA256(pepper, raw_key)
    VK->>DB: Lookup key_hash, check revoked/expires_at & quotas
    alt Quota >= 100% or Expired or Revoked
        VK-->>Caller: 429/403 QUOTA_EXCEEDED (Hard Halt)
    else Soft Warn Threshold (e.g., >= 80%)
        VK->>OTLP: Emit quota.soft_warning + UI Toast
    end
    VK->>DB: Atomic pre-flight reserve (estimated_usd_micros, step+1)
    VK->>Router: Dispatch using physical key_alias
    Router-->>VK: Stream usage (input, output, cache_read, cache_write)
    VK->>DB: Reconcile actual cost_usd_micros & write usage_ledger row
    VK->>OTLP: Emit llm.usage (key_alias, project_id, user_id, trigger_id)
```

---

## 2. Virtual Key Format and Cryptographic Storage (`REQ-KEY-009`)

### 2.1 Token Format

Virtual keys use a structured, prefix-identifiable opaque format:

```text
ocw_vk_<scope>_<id12>_<secret43>
```

- **`scope`:** `live` (interactive session), `sub` (delegated sub-agent), `cron` (scheduled/webhook trigger), or `tenant` (enterprise API/team key).
- **`id12`:** 12-character URL-safe base62 public identifier (`vk_id`) used for fast indexed lookup and log correlation.
- **`secret43`:** 256 bits (`32 bytes`) from CSPRNG (`crypto.randomBytes(32)`) encoded in base64url (no padding).

### 2.2 Hash-Only Persistence

- The Host Control Plane `MUST NEVER` store raw virtual keys in SQLite, memory snapshots, or logs.
- At issuance, the raw key is returned once to the ephemeral caller context (in-memory only for host-loop sessions; never persisted to disk).
- The database stores only `vk_id`, `key_prefix` (first 16 characters, e.g., `ocw_vk_live_aB3d`), and `key_hash = HMAC-SHA256(host_vault_pepper, raw_virtual_key)`.
- Verification `MUST` compute the HMAC-SHA256 and compare using `crypto.timingSafeEqual`.

### 2.3 Hierarchical Sub-Agent & Trigger Scoping

When a parent session spawns a sub-agent (`spawn_subagent`) or registers a trigger (`schedule_task`):
1. Child `max_usd_micros` `MUST` satisfy `child_cap <= parent_remaining_usd_micros`.
2. Child `expires_at` `MUST` satisfy `child_expires_at <= parent_expires_at`.
3. Child `allowed_task_classes` `MUST` be a subset of parent `allowed_task_classes`.
4. Revoking or halting a parent virtual key `MUST` atomically cascade `revoked = 1` to all descendant virtual keys via `parent_vk_id`.

---

## 3. Multi-Dimensional Quotas & Soft Warn vs. Hard Halt (`REQ-KEY-010`)

Every Virtual Key enforces six independent quota axes, all stored as 64-bit integers (`*_micros` for USD where `$1.00 = 1,000,000` micro-dollars to eliminate IEEE-754 floating-point drift):

| Quota Dimension | Unit | Enforcement Point |
| :--- | :--- | :--- |
| `max_usd_micros` | Micro-USD (`int64`) | Pre-call reservation + post-stream reconciliation |
| `max_input_tokens` | Tokens (`int64`) | Pre-call prompt estimate + post-stream reconciliation |
| `max_output_tokens` | Tokens (`int64`) | Clamped onto `maxOutputTokens` sent to provider + cumulative check |
| `max_steps` | OODA turns / tool calls (`int64`) | Incremented per agent step & per LLM inference call |
| `max_wall_clock_ms` | Milliseconds (`int64`) | Evaluated against `now() - issued_at` (and `expires_at`) |
| `rpm_limit` / `tpm_limit` | Sliding 60s window | Checked in memory before acquiring provider key |

### 3.1 Soft Warn vs. Hard Halt Policy

- **Soft Warn (`soft_warn_pct`, default `80`):** When cumulative spend, tokens, or steps crosses `soft_warn_pct%` of any cap, the system emits a `quota.soft_warning` event **once per threshold crossing** (deduplicated via `soft_warned_mask`), displays a non-blocking banner in the Desktop/CLI UI, and allows execution to continue.
- **Hard Halt (`100%`):** When any cap reaches `100%`, the Virtual Key Manager `MUST`:
  1. Reject the next LLM call or tool step atomically with `429 QUOTA_EXCEEDED` (including exact dimension breached, used vs. limit, and reset/top-up instructions).
  2. Transition the active session/sub-agent/cron run to `PAUSED_QUOTA` ([04-agent-loop-and-state-machine.md](../01-core-runtime/04-agent-loop-and-state-machine.md)).
  3. Never silently borrow budget from another project, key, or parent tenant.

---

## 4. Real-Time Cost Accounting & SQLite Ledger (`REQ-KEY-011`, `REQ-KEY-012`)

### 4.1 Pricing Table JSON Schema & Default Table

OpenCowork ships a signed, updatable `model-pricing.json` table (overridable by enterprise admins for custom negotiated rates or zero-cost local models):

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/v1/model-pricing.json",
  "title": "ModelPricingTable",
  "type": "object",
  "additionalProperties": false,
  "required": ["version", "effective_from", "models"],
  "properties": {
    "version": { "type": "string" },
    "effective_from": { "type": "string", "format": "date-time" },
    "models": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": [
          "provider",
          "model",
          "input_per_1m_micros",
          "output_per_1m_micros",
          "cache_read_per_1m_micros",
          "cache_write_per_1m_micros"
        ],
        "properties": {
          "provider": { "type": "string" },
          "model": { "type": "string" },
          "input_per_1m_micros": { "type": "integer", "minimum": 0 },
          "output_per_1m_micros": { "type": "integer", "minimum": 0 },
          "cache_read_per_1m_micros": { "type": "integer", "minimum": 0 },
          "cache_write_per_1m_micros": { "type": "integer", "minimum": 0 },
          "reasoning_per_1m_micros": { "type": "integer", "minimum": 0 }
        }
      }
    }
  }
}
```

### 4.2 SQLite Ledger DDL (`0600`, WAL)

```sql
CREATE TABLE IF NOT EXISTS virtual_keys (
  vk_id TEXT PRIMARY KEY,
  parent_vk_id TEXT REFERENCES virtual_keys(vk_id) ON DELETE CASCADE,
  scope TEXT NOT NULL CHECK (scope IN ('live', 'sub', 'cron', 'tenant')),
  key_prefix TEXT NOT NULL,
  key_hash BLOB NOT NULL UNIQUE,
  session_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  trigger_id TEXT,
  allowed_task_classes_json TEXT NOT NULL,
  max_usd_micros INTEGER NOT NULL,
  used_usd_micros INTEGER NOT NULL DEFAULT 0,
  reserved_usd_micros INTEGER NOT NULL DEFAULT 0,
  max_input_tokens INTEGER NOT NULL,
  used_input_tokens INTEGER NOT NULL DEFAULT 0,
  max_output_tokens INTEGER NOT NULL,
  used_output_tokens INTEGER NOT NULL DEFAULT 0,
  max_steps INTEGER NOT NULL,
  used_steps INTEGER NOT NULL DEFAULT 0,
  soft_warn_pct INTEGER NOT NULL DEFAULT 80,
  soft_warned_mask INTEGER NOT NULL DEFAULT 0,
  issued_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  revoke_reason TEXT
) STRICT;

CREATE INDEX IF NOT EXISTS idx_virtual_keys_session ON virtual_keys(session_id);
CREATE INDEX IF NOT EXISTS idx_virtual_keys_parent ON virtual_keys(parent_vk_id);

CREATE TABLE IF NOT EXISTS usage_ledger (
  entry_id TEXT PRIMARY KEY,
  ts_ms INTEGER NOT NULL,
  vk_id TEXT NOT NULL REFERENCES virtual_keys(vk_id),
  key_alias TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  task_class TEXT NOT NULL,
  session_id TEXT NOT NULL,
  parent_session_id TEXT,
  project_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  trigger_id TEXT,
  input_tokens INTEGER NOT NULL,
  output_tokens INTEGER NOT NULL,
  cache_read_tokens INTEGER NOT NULL DEFAULT 0,
  cache_write_tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd_micros INTEGER NOT NULL,
  latency_ms INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ok', 'interrupted', 'error'))
) STRICT;

CREATE INDEX IF NOT EXISTS idx_usage_ledger_attr
  ON usage_ledger(project_id, user_id, trigger_id, key_alias, ts_ms);
```

### 4.3 TypeScript Quota & Cost Calculator

```typescript
export interface ModelPricing {
  provider: string;
  model: string;
  inputPer1mMicros: number;
  outputPer1mMicros: number;
  cacheReadPer1mMicros: number;
  cacheWritePer1mMicros: number;
}

export interface TokenUsage {
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
}

export function computeCostUsdMicros(usage: TokenUsage, pricing: ModelPricing): number {
  const inputCost = (usage.inputTokens * pricing.inputPer1mMicros) / 1_000_000;
  const outputCost = (usage.outputTokens * pricing.outputPer1mMicros) / 1_000_000;
  const cacheReadCost = (usage.cacheReadTokens * pricing.cacheReadPer1mMicros) / 1_000_000;
  const cacheWriteCost = (usage.cacheWriteTokens * pricing.cacheWritePer1mMicros) / 1_000_000;
  return Math.ceil(inputCost + outputCost + cacheReadCost + cacheWriteCost);
}

export interface QuotaCheckResult {
  allowed: boolean;
  softWarnings: Array<{ dimension: string; used: number; limit: number }>;
  haltReason?: {
    code: "QUOTA_EXCEEDED" | "VIRTUAL_KEY_EXPIRED" | "VIRTUAL_KEY_REVOKED";
    dimension: string;
    used: number;
    limit: number;
  };
}
```

---

## 5. Attribution & Reporting

Every row in `usage_ledger` and every emitted OTLP `opencowork.llm.usage` metric/span carries mandatory attribution fields:
- `key_alias`: Physical provider key alias (never the secret)
- `project_id`: Workspace / project identifier
- `user_id`: Local user or OIDC subject ID
- `trigger_id`: Cron/webhook/watcher ID (or `null` for interactive sessions)
- `vk_id` & `session_id` / `parent_session_id`

Operators can query real-time rollups via CLI (`opencowork usage --group-by project_id,key_alias`) or the Compliance/Admin API ([28-audit-logging-and-opentelemetry.md](../06-security-and-ops/28-audit-logging-and-opentelemetry.md)).

---

## 6. Verification (`TEST-KEY-01`)

- **`TEST-KEY-01` (Quota Halt & Attribution):** Issue a virtual key with `max_usd_micros = 50000` (`$0.05`) and `soft_warn_pct = 80`. Drive simulated LLM calls consuming `$0.042`, then `$0.015`. Verify:
  1. Raw `ocw_vk_*` string does not appear anywhere in SQLite `virtual_keys` or `usage_ledger`.
  2. At `$0.042`, a `quota.soft_warning` is emitted once.
  3. At the next pre-flight or post-call check exceeding `$0.05`, the key enters `QUOTA_EXCEEDED` hard halt, any child `sub` virtual key is rejected, and `usage_ledger` attributes exact `cost_usd_micros` to `key_alias`, `project_id`, `user_id`, and `trigger_id`.

---

## 7. Related Specifications

- Multi-Key LLM Router: [15-multi-key-llm-router.md](./15-multi-key-llm-router.md)
- Sub-Agents & Fan-Out Budgets: [05-subagents-and-multi-agent-orchestration.md](../01-core-runtime/05-subagents-and-multi-agent-orchestration.md)
- Event Triggers & Cron Budgets: [23-event-triggers-and-scheduler.md](../05-automation-and-ui-control/23-event-triggers-and-scheduler.md)
- Session Storage (`0600`, WAL): [07-session-lifecycle-and-storage.md](../01-core-runtime/07-session-lifecycle-and-storage.md)
