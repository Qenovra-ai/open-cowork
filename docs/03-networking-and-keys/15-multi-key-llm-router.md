---
id: OCW-015
title: Multi-Key, Multi-Provider LLM Router
status: Approved Draft
version: 1.0.0
module: 03-networking-and-keys
owner: Runtime & Key Management Working Group
dependencies:
  - OCW-002
  - OCW-003
  - OCW-004
  - OCW-014
threats:
  - THREAT-02
  - THREAT-04
  - THREAT-07
requirements:
  - REQ-KEY-005
  - REQ-KEY-006
  - REQ-KEY-007
  - REQ-KEY-008
---

# 15 — Multi-Key, Multi-Provider LLM Router

## 1. Purpose and Model-Agnostic Design

Per [`ADR-005`](../08-delivery-and-adrs/36-architecture-decision-records.md), OpenCowork decouples the Agent Loop ([04-agent-loop-and-state-machine.md](../01-core-runtime/04-agent-loop-and-state-machine.md)) from any single AI vendor or single API key. The **Multi-Key LLM Router** runs inside Trust Zone 1 (Host Control Plane), pulls credentials solely from the Credential Vault ([14-credential-vault-and-injection.md](./14-credential-vault-and-injection.md)) via `secret_ref://`, enforces virtual session quotas ([16-virtual-session-keys-and-quotas.md](./16-virtual-session-keys-and-quotas.md)), and normalizes streaming tool-calling across Anthropic, OpenAI, Google Gemini, OpenRouter, Groq, and local Ollama/vLLM endpoints.

---

## 2. Per-Key Circuit Breaker & Exponential Cooldown State Machine

Each physical provider key entry (`KeyEntry`) maintains an independent circuit breaker state machine so a single rate-limited (`429`) or exhausted (`402`) key never stalls an entire team or session.

```mermaid
stateDiagram-v2
    [*] --> CLOSED
    CLOSED --> OPEN : "429 Rate Limit / 5xx >= threshold / Timeout"
    CLOSED --> DISABLED_AUTH : "401 Unauthorized or 403 Forbidden"
    CLOSED --> QUOTA_EXHAUSTED : "402 Insufficient Credits"
    OPEN --> HALF_OPEN : "Cooldown timer expires (Retry-After or exp backoff + jitter)"
    HALF_OPEN --> CLOSED : "Probe request succeeds (2xx)"
    HALF_OPEN --> OPEN : "Probe fails (429 / 5xx); attempt++"
    HALF_OPEN --> DISABLED_AUTH : "Probe returns 401 / 403"
    QUOTA_EXHAUSTED --> CLOSED : "Operator resets or billing window expires"
    DISABLED_AUTH --> CLOSED : "Key rotated in Vault & operator re-enables"
```

### 2.1 HTTP Status Handling Matrix (`REQ-KEY-006`)

| Provider Response | Immediate Action | Cooldown Calculation | Failover Eligible? |
| :--- | :--- | :--- | :--- |
| `429 Too Many Requests` | Trip key to `OPEN`; record rate-limit headers | Use `max(Retry-After, x-ratelimit-reset-requests, x-ratelimit-reset-tokens)` if present; otherwise `min(max_cooldown_ms, base_ms * 2^failures) + rand(0, jitter_ms)` (default `base=5000ms`, `max=300000ms`). | **Yes** (next key in pool or fallback pool) |
| `500`, `502`, `503`, `504`, `529` / Network Timeout | Increment `consecutive_5xx`; trip `OPEN` when `>= failure_threshold` (default `3`) | Exponential backoff (`base=2000ms`, `max=120000ms` + jitter). | **Yes** (if pre-first-token) |
| `401 Unauthorized` / `403 Forbidden` | Immediate transition to `DISABLED_AUTH`; emit high-severity UI/OTLP alert | Does not auto-recover until Vault key is rotated or manually re-enabled. | **Yes** |
| `402 Payment Required` / Vendor Billing Exhausted | Immediate transition to `QUOTA_EXHAUSTED` | Held open for `quota_cooldown_ms` (default `3600000ms` = 1h) or until cleared. | **Yes** |
| `400 Bad Request` / `422` (Client Schema Error) | Do **not** trip key breaker | Return structured `PROVIDER_INVALID_REQUEST` to runtime; do not waste other keys on malformed prompts. | **No** (except model-capability fallback if context exceeded) |

---

## 3. Pool Selection Strategies & Task-Class Routing

### 3.1 Pool Strategies (`REQ-KEY-005`)

1. **`round-robin`:** Cycles atomically across all `CLOSED` (and eligible `HALF_OPEN` probe) keys in deterministic order.
2. **`least-used`:** Scores each healthy key using real-time utilization `score = (active_inflight * 10) + (rpm_window / rpm_limit) + (tpm_window / tpm_limit)` and picks the lowest score.
3. **`weighted`:** Smooth Weighted Round-Robin (Nginx SWRR algorithm) proportional to configured `weight` (`1..1000`), smoothing bursts across keys with heterogeneous tier limits.
4. **`priority-failover`:** Always prefers the lowest `priority` integer (`1` before `2`) that is `CLOSED`, spilling to secondary keys only when higher-priority keys are `OPEN`, `QUOTA_EXHAUSTED`, or `DISABLED_AUTH`.

### 3.2 Task-Class Routing (`REQ-KEY-007`)

The Agent Runtime requests inference by **task class** rather than hardcoding a vendor model:

| Task Class | Typical Workload | Required Capabilities | Default Policy |
| :--- | :--- | :--- | :--- |
| `fast` | Summaries, classifications, title generation, compaction | Low latency, tool-use optional | Route to fast tier (e.g., Haiku / GPT-4o-mini / Gemini Flash / Groq) |
| `reasoning` | Complex planning, multi-file coding, security review | Tool calling, long context (>=128k), structured JSON | Route to primary reasoning pool with cross-provider fallback |
| `vision` | Screenshot inspection, UI verification, diagram reading | Multimodal image input | Filter keys/models with `supports_vision: true` |
| `local` | Air-gapped, sensitive PII/HIPAA/ZDR tasks ([31](../07-client-and-deployment/31-self-hosted-cloud-and-enterprise.md)) | Local execution only | **Hard constraint:** route strictly to `ollama` or `vllm` loopback/LAN endpoints; `MUST NEVER` fall back to cloud providers |

---

## 4. Mid-Stream Failover Rules (`REQ-KEY-008`)

Streaming LLM responses require strict correctness guarantees so partial tokens from Model A are never concatenated with Model B:

1. **Pre-First-Token Window (`firstTokenEmitted === false`):**
   - If the upstream connection drops, times out before headers/first chunk, or returns `429`/`5xx` prior to emitting any visible text delta, thinking delta, or tool-call delta to the caller, the Router `MUST` transparently fail over to the next eligible key (or fallback pool) within the request's `retry_budget`.
2. **Post-First-Token Window (`firstTokenEmitted === true`):**
   - Once **at least one** token or tool-call delta has been forwarded to the Agent Loop, the Router `MUST NOT` transparently switch keys or append another provider's completion onto the stream.
   - Instead, the Router `MUST` terminate the stream with a typed `STREAM_INTERRUPTED` event containing `{ provider, key_alias, tokens_emitted, partial_text, retryable: true }`.
   - The Agent Loop ([04-agent-loop-and-state-machine.md](../01-core-runtime/04-agent-loop-and-state-machine.md)) then decides whether to discard the incomplete turn and invoke **checkpoint replay** on a healthy key or surface an explicit resume prompt to the user.

---

## 5. Router Configuration Schema (JSON Schema & YAML Example)

### 5.1 Strict JSON Schema (Draft 2020-12)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/v1/llm-router-config.json",
  "title": "OpenCoworkLLMRouterConfig",
  "type": "object",
  "additionalProperties": false,
  "required": ["version", "pools", "task_routes"],
  "properties": {
    "version": { "type": "string", "const": "1.0.0" },
    "circuit_breaker": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "failure_threshold_5xx": { "type": "integer", "minimum": 1, "default": 3 },
        "base_cooldown_ms": { "type": "integer", "minimum": 500, "default": 5000 },
        "max_cooldown_ms": { "type": "integer", "minimum": 1000, "default": 300000 },
        "jitter_ms": { "type": "integer", "minimum": 0, "default": 1000 },
        "quota_cooldown_ms": { "type": "integer", "minimum": 60000, "default": 3600000 }
      }
    },
    "pools": {
      "type": "object",
      "minProperties": 1,
      "additionalProperties": {
        "type": "object",
        "additionalProperties": false,
        "required": ["strategy", "keys"],
        "properties": {
          "strategy": {
            "type": "string",
            "enum": ["round-robin", "least-used", "weighted", "priority-failover"]
          },
          "max_attempts": { "type": "integer", "minimum": 1, "maximum": 10, "default": 4 },
          "keys": {
            "type": "array",
            "minItems": 1,
            "items": {
              "type": "object",
              "additionalProperties": false,
              "required": ["key_alias", "provider", "model", "secret_ref"],
              "properties": {
                "key_alias": { "type": "string", "pattern": "^[a-zA-Z0-9_.-]{2,64}$" },
                "provider": {
                  "type": "string",
                  "enum": ["anthropic", "openai", "gemini", "openrouter", "groq", "ollama", "vllm"]
                },
                "model": { "type": "string", "minLength": 1 },
                "base_url": { "type": "string", "format": "uri" },
                "secret_ref": {
                  "type": ["string", "null"],
                  "pattern": "^secret_ref://"
                },
                "weight": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 },
                "priority": { "type": "integer", "minimum": 1, "maximum": 100, "default": 1 },
                "rpm_limit": { "type": "integer", "minimum": 1 },
                "tpm_limit": { "type": "integer", "minimum": 1 },
                "capabilities": {
                  "type": "object",
                  "additionalProperties": false,
                  "properties": {
                    "supports_tools": { "type": "boolean", "default": true },
                    "supports_vision": { "type": "boolean", "default": false },
                    "max_context_tokens": { "type": "integer", "minimum": 1024 },
                    "local_only": { "type": "boolean", "default": false }
                  }
                }
              }
            }
          }
        }
      }
    },
    "task_routes": {
      "type": "object",
      "additionalProperties": false,
      "required": ["fast", "reasoning", "vision", "local"],
      "properties": {
        "fast": { "$ref": "#/$defs/routeTarget" },
        "reasoning": { "$ref": "#/$defs/routeTarget" },
        "vision": { "$ref": "#/$defs/routeTarget" },
        "local": { "$ref": "#/$defs/routeTarget" }
      }
    }
  },
  "$defs": {
    "routeTarget": {
      "type": "object",
      "additionalProperties": false,
      "required": ["primary_pool"],
      "properties": {
        "primary_pool": { "type": "string", "minLength": 1 },
        "fallback_pools": {
          "type": "array",
          "items": { "type": "string" }
        },
        "require_local_only": { "type": "boolean", "default": false },
        "require_vision": { "type": "boolean", "default": false },
        "require_tools": { "type": "boolean", "default": true }
      }
    }
  }
}
```

### 5.2 Complete Multi-Provider YAML Example

```yaml
version: "1.0.0"
circuit_breaker:
  failure_threshold_5xx: 3
  base_cooldown_ms: 5000
  max_cooldown_ms: 300000
  jitter_ms: 1000
  quota_cooldown_ms: 3600000

pools:
  reasoning-primary:
    strategy: priority-failover
    max_attempts: 4
    keys:
      - key_alias: anth-org-1
        provider: anthropic
        model: claude-sonnet-4-20250514
        secret_ref: secret_ref://keychain/llm/anthropic-org-1
        priority: 1
        rpm_limit: 1000
        tpm_limit: 400000
        capabilities:
          supports_tools: true
          supports_vision: true
          max_context_tokens: 200000
      - key_alias: anth-backup-2
        provider: anthropic
        model: claude-sonnet-4-20250514
        secret_ref: secret_ref://keychain/llm/anthropic-backup-2
        priority: 2
        capabilities:
          supports_tools: true
          supports_vision: true
          max_context_tokens: 200000
      - key_alias: openai-fallback
        provider: openai
        model: gpt-4.1
        secret_ref: secret_ref://keychain/llm/openai-prod
        priority: 3
        capabilities:
          supports_tools: true
          supports_vision: true
          max_context_tokens: 1047576

  fast-pool:
    strategy: weighted
    keys:
      - key_alias: gemini-flash-1
        provider: gemini
        model: gemini-2.5-flash
        secret_ref: secret_ref://keychain/llm/gemini-1
        weight: 60
        capabilities: { supports_tools: true, supports_vision: true, max_context_tokens: 1048576 }
      - key_alias: groq-llama-1
        provider: groq
        model: llama-3.3-70b-versatile
        secret_ref: secret_ref://keychain/llm/groq-1
        weight: 40
        capabilities: { supports_tools: true, supports_vision: false, max_context_tokens: 131072 }

  openrouter-pool:
    strategy: round-robin
    keys:
      - key_alias: or-key-a
        provider: openrouter
        model: anthropic/claude-3.7-sonnet
        secret_ref: secret_ref://keychain/llm/openrouter-a
        capabilities: { supports_tools: true, supports_vision: true, max_context_tokens: 200000 }

  local-airgap:
    strategy: least-used
    keys:
      - key_alias: ollama-workstation
        provider: ollama
        model: qwen2.5-coder:32b
        base_url: http://127.0.0.1:11434/v1
        secret_ref: null
        capabilities: { supports_tools: true, supports_vision: false, max_context_tokens: 32768, local_only: true }
      - key_alias: vllm-gpu-rack
        provider: vllm
        model: meta-llama/Llama-3.3-70B-Instruct
        base_url: http://10.20.0.15:8000/v1
        secret_ref: secret_ref://sodium/vllm/internal-token
        capabilities: { supports_tools: true, supports_vision: false, max_context_tokens: 65536, local_only: true }

task_routes:
  reasoning:
    primary_pool: reasoning-primary
    fallback_pools: [openrouter-pool]
    require_tools: true
  fast:
    primary_pool: fast-pool
    fallback_pools: [reasoning-primary]
    require_tools: true
  vision:
    primary_pool: reasoning-primary
    fallback_pools: [fast-pool]
    require_vision: true
    require_tools: true
  local:
    primary_pool: local-airgap
    fallback_pools: []
    require_local_only: true
    require_tools: true
```

---

## 6. Normalized Provider Adapter Contracts (TypeScript)

```typescript
export type TaskClass = "fast" | "reasoning" | "vision" | "local";
export type ProviderId = "anthropic" | "openai" | "gemini" | "openrouter" | "groq" | "ollama" | "vllm";

export interface NormalizedToolDef {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface NormalizedMessage {
  role: "system" | "user" | "assistant" | "tool";
  trustLabel: "system_trusted" | "user_trusted" | "untrusted_data";
  content: Array<
    | { type: "text"; text: string }
    | { type: "image"; mimeType: string; base64Data: string }
    | { type: "tool_use"; id: string; name: string; input: Record<string, unknown> }
    | { type: "tool_result"; toolUseId: string; content: string; isError: boolean }
  >;
}

export interface NormalizedInferenceRequest {
  requestId: string;
  sessionId: string;
  virtualKey: string;
  taskClass: TaskClass;
  messages: NormalizedMessage[];
  tools: NormalizedToolDef[];
  maxOutputTokens: number;
  temperature?: number;
  stopSequences?: string[];
}

export type StreamChunk =
  | { type: "text_delta"; text: string }
  | { type: "thinking_delta"; text: string }
  | { type: "tool_call_start"; id: string; name: string }
  | { type: "tool_call_delta"; id: string; partialJson: string }
  | { type: "usage"; inputTokens: number; outputTokens: number; cacheReadTokens: number; cacheWriteTokens: number }
  | { type: "done"; stopReason: "end_turn" | "tool_use" | "max_tokens" | "stop_sequence" }
  | {
      type: "stream_interrupted";
      provider: ProviderId;
      keyAlias: string;
      firstTokenEmitted: boolean;
      retryable: boolean;
      errorCode: string;
    };

export interface LLMProviderAdapter {
  readonly providerId: ProviderId;
  streamChat(
    req: NormalizedInferenceRequest,
    resolvedKey: Uint8Array | null,
    model: string,
    baseUrl: string | undefined,
    signal: AbortSignal
  ): AsyncIterable<StreamChunk>;
}
```

### 6.1 Provider Mapping Specifics

| Provider | Endpoint & Auth Injection | Normalized Mapping Notes |
| :--- | :--- | :--- |
| `anthropic` | `POST /v1/messages` (`x-api-key`, `anthropic-version: 2023-06-01`) | Maps `system` messages to top-level `system` array with `cache_control`; `tool_use`/`tool_result` native blocks. |
| `openai` | `POST /v1/responses` or `/v1/chat/completions` (`Authorization: Bearer`) | Translates `NormalizedToolDef` to strict function schema; normalizes `tool_calls` index deltas and `usage.prompt_tokens_details.cached_tokens`. |
| `gemini` | `POST /v1beta/models/{model}:streamGenerateContent?alt=sse` (`x-goog-api-key`) | Maps `system` to `systemInstruction`; translates `tool_use` / `tool_result` to `functionCall` / `functionResponse`; respects `thought` parts as `thinking_delta`. |
| `openrouter` | `POST https://openrouter.ai/api/v1/chat/completions` (`Authorization: Bearer`) | Sends `HTTP-Referer` and `X-Title: OpenCowork`; handles OpenRouter provider-routing metadata and unified `usage` object. |
| `groq` | `POST https://api.groq.com/openai/v1/chat/completions` (`Authorization: Bearer`) | Enforces Groq context bounds; retries `429` using `retry-after` header. |
| `ollama` / `vllm` | `POST <base_url>/chat/completions` (optional `Authorization: Bearer`) | Local-only capable (`local_only: true`); never routed through external cloud gateways. |

---

## 7. Verification (`TEST-KEY-01`)

- **`TEST-KEY-01` (Failover & Cooldown):** Configure a `priority-failover` pool with `key-1` (mocked `429 Retry-After: 5`), `key-2` (mocked `503` x3), and `key-3` (healthy `200`). Send 5 sequential requests. Verify:
  1. Request 1 seamlessly fails over pre-first-token from `key-1` (`OPEN`) -> `key-2` (`503`) -> `key-3` (`200`).
  2. Subsequent requests skip `key-1` until `5s` expires, then probe `key-1` in `HALF_OPEN` and return it to `CLOSED` upon `200`.
  3. Inject a connection drop *after* 10 tokens are emitted on `key-3`: verify the Router emits `stream_interrupted` (`firstTokenEmitted: true`) and **does not** concatenate a different key's response onto the stream.

---

## 8. Related Specifications

- Credential Vault: [14-credential-vault-and-injection.md](./14-credential-vault-and-injection.md)
- Virtual Keys & Cost Quotas: [16-virtual-session-keys-and-quotas.md](./16-virtual-session-keys-and-quotas.md)
- Agent Loop & Checkpoint Replay: [04-agent-loop-and-state-machine.md](../01-core-runtime/04-agent-loop-and-state-machine.md)
