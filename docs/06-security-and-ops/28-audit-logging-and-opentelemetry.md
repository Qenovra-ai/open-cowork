---
id: OCW-028
title: Audit Logging and OpenTelemetry Specification
status: Approved Draft
version: 1.0.0
module: 06-security-and-ops
owner: Security & Observability Working Group
dependencies:
  - OCW-002
  - OCW-003
  - OCW-007
  - OCW-013
  - OCW-016
  - OCW-025
  - OCW-027
threats:
  - THREAT-02
  - THREAT-07
  - THREAT-08
requirements:
  - REQ-SEC-004
  - REQ-SEC-011
  - REQ-SEC-012
---

# 28 — Audit Logging and OpenTelemetry Specification

## 1. Purpose: Closing Hypervisor EDR Blindness & Transcript Leaks

Two major observability failures affected 2026 desktop AI agents:
1. **VM / EDR Blindness (`THREAT-07`):** Running the agent loop and network clients inside an opaque hypervisor VM hid file mutations, tool calls, and outbound requests from host EDR/SIEM tools, leaving enterprises with pull-only local logs lacking real-time attribution.
2. **Residual World-Readable Artifacts (`THREAT-08`):** Pluto Security (Apr 2026) demonstrated that child/sub-agent `audit.jsonl` logs (~3.5 MB) survived user session deletion with world-readable permissions, exposing sensitive prompts and workspace data.

OpenCowork eliminates both flaws by emitting **live, redacted telemetry from the Host Broker & Capability Proxy** (`REQ-SEC-004`), storing local audit logs strictly in `0600` SQLite/JSONL with guaranteed cascade purge (`TEST-AUD-01`), and pushing **OpenTelemetry (OTLP)** streams directly to enterprise collectors.

```mermaid
flowchart LR
    Broker["Host Broker (Rust)\nMounts, RPC, CU"] --> Pipe["Host Redaction & Audit Pipeline"]
    Core["Agent Runtime (TS)\nOODA, Policy, Sub-Agents"] --> Pipe
    Proxy["Capability Egress Proxy (Go)\nHTTP/TLS Decisions"] --> Pipe
    Router["Multi-Key LLM Router\nToken/Cost/Failover"] --> Pipe

    Pipe -->|"0600 + WAL\n(Cascade Delete)"| LocalDB["Local Audit Store\n(SQLite + Optional Encrypted JSONL)"]
    Pipe -->|"OTLP HTTP/JSON or\nHTTP/Protobuf (TLS + Auth)"| Collector["Enterprise OTLP Collector / SIEM"]
    LocalDB --> CompAPI["Compliance API\n(/v1/compliance/*)"]
```

## 2. Canonical Audit Event JSON Schema (`REQ-SEC-004`)

Every security-relevant action (session start/end, tool call, policy decision, egress allow/deny, credential ref bind, sub-agent spawn, trigger fire, MDM change, kill switch) `MUST` emit an immutable event conforming to this JSON Schema.

Mandatory top-level fields include `event_id`, `timestamp`, `client_type`, `device_id`, `session_id`, `parent_session_id`, `key_alias`, `virtual_key_id`, `tool_name`, `policy_decision`, and `redacted_args`.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/audit-event.v1.json",
  "title": "OpenCoworkAuditEvent",
  "type": "object",
  "required": [
    "event_id",
    "timestamp",
    "event_type",
    "client_type",
    "device_id",
    "session_id",
    "parent_session_id",
    "key_alias",
    "virtual_key_id",
    "tool_name",
    "policy_decision",
    "redacted_args"
  ],
  "additionalProperties": false,
  "properties": {
    "event_id": { "type": "string", "format": "uuid" },
    "timestamp": { "type": "string", "format": "date-time" },
    "event_type": {
      "type": "string",
      "enum": [
        "session.started",
        "session.ended",
        "session.deleted",
        "tool.evaluated",
        "tool.completed",
        "egress.decision",
        "llm.request",
        "memory.write_gate",
        "security.canary_leak_prevented",
        "security.dlp_blocked",
        "cu.action_executed",
        "cu.kill_switch.triggered"
      ]
    },
    "client_type": {
      "type": "string",
      "enum": ["desktop_tauri", "cli", "headless_daemon", "web_client", "mobile_paired"]
    },
    "device_id": { "type": "string", "minLength": 8, "maxLength": 128 },
    "actor_user_id": { "type": ["string", "null"] },
    "session_id": { "type": "string", "minLength": 8 },
    "parent_session_id": { "type": ["string", "null"] },
    "key_alias": { "type": "string", "minLength": 1 },
    "virtual_key_id": { "type": "string", "minLength": 4 },
    "tool_name": { "type": "string", "minLength": 1 },
    "policy_decision": {
      "type": "string",
      "enum": ["allow", "ask_approved", "ask_denied", "deny", "not_applicable"]
    },
    "policy_layer": {
      "type": "string",
      "enum": ["org-deny", "user-deny", "tool-safety-gate", "session-grant", "mode-default", "proxy-egress"]
    },
    "risk_score": { "type": "integer", "minimum": 0, "maximum": 100 },
    "redacted_args": { "type": "object" },
    "outcome": {
      "type": "string",
      "enum": ["success", "blocked", "error", "timeout", "pending"]
    },
    "duration_ms": { "type": "integer", "minimum": 0 },
    "egress_target": {
      "type": ["object", "null"],
      "required": ["domain", "port", "method", "path_prefix", "http_status"],
      "additionalProperties": false,
      "properties": {
        "domain": { "type": "string" },
        "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
        "method": { "type": "string" },
        "path_prefix": { "type": "string" },
        "http_status": { "type": "integer", "minimum": 0, "maximum": 599 }
      }
    }
  }
}
```

## 3. Deterministic Secret & PII Redaction Rules (`REQ-SEC-011`)

Audit events `MUST` be scrubbed by the Host Redaction Engine **before** writing to disk or serializing for OTLP export (`REQ-ARCH-002`):

1. **Key/Value Field Masking:** Any JSON key matching `(?i)(password|passwd|secret|token|api[-_]?key|authorization|cookie|set-cookie|x-api-key|private[-_]?key|client_secret|bearer)` `MUST` have its value replaced with `"[REDACTED_KEY]"`.
2. **Regex Value Scrubbing:** All string fields in `redacted_args` and error messages are scanned against high-confidence secret detectors:
   - Anthropic (`sk-ant-...`), OpenAI (`sk-...`), Google API (`AIza...`), GitHub (`gh[pousr]_...`), AWS (`AKIA...`), Slack (`xox[baprs]-...`), Stripe (`[rs]k_(live|test)_...`), PEM private keys (`-----BEGIN .* PRIVATE KEY-----`), and JWTs (`eyJ[A-Za-z0-9_-]+\.eyJ...`).
   - Matches `MUST` be replaced with `"[REDACTED_SECRET:<pattern_id>]"`.
3. **Optional PII Redaction Profile (Enterprise / HIPAA):** When `audit.redact_pii: true`, emails, SSNs, credit card PANs (Luhn-validated), and phone numbers are masked as `"[REDACTED_PII:<type>]"`, while retaining deterministic salted SHA-256 pseudonyms when correlation is required.
4. **Argument Truncation:** Individual string arguments in `redacted_args` `MUST` be truncated at `2048` bytes with `"...[truncated]"` so huge file writes do not bloat telemetry or leak full proprietary documents into SIEM indexes unless `audit.include_content_bodies: true` is explicitly configured.

## 4. OTLP Exporter Configuration (`REQ-SEC-012`)

OpenCowork embeds a native **OpenTelemetry (`OTLP`) push exporter** supporting both `http/protobuf` (default) and `http/json` over TLS 1.2+, buffering unsent batches in an encrypted/0600 local SQLite retry queue during offline intervals (up to configurable disk cap, default `100 MiB`).

```yaml
telemetry:
  service_name: opencowork-host-broker
  service_version: "1.0.0"
  otlp:
    enabled: true
    protocol: http/protobuf # or "http/json"
    endpoint: "https://otel.corp.example.com:4318"
    signals:
      logs: "/v1/logs"
      traces: "/v1/traces"
      metrics: "/v1/metrics"
    tls:
      min_version: "1.3"
      ca_file: "/etc/opencowork/corp-ca.pem"
    headers:
      Authorization: "secret_ref://telemetry/otlp_bearer_token"
      X-OpenCowork-Tenant: "acme-prod"
    batch:
      max_export_batch_size: 256
      scheduled_delay_millis: 2000
      export_timeout_millis: 10000
    retry:
      initial_backoff_ms: 1000
      max_backoff_ms: 60000
      offline_queue_max_mb: 100
```

> **Note:** Notice `Authorization` uses `secret_ref://telemetry/otlp_bearer_token` resolved exclusively in host memory from the Credential Vault (`OCW-014`). OTLP credentials are never exposed to the sandbox or logged.

## 5. Local File Permissions, Retention & Cascade Purge (`REQ-SEC-011`)

Mitigating Pluto Security's `audit.jsonl` leak (`THREAT-08`):

1. **Strict `0600` Permissions:** Local SQLite databases (`$OCW_DATA_DIR/opencowork.db`) and optional rotated JSONL sinks (`$OCW_DATA_DIR/audit/*.jsonl`) `MUST` be created atomically with `0600` permissions (owner read/write only; `0700` parent directory; Windows DACL restricted to current user SID + `SYSTEM`).
2. **Configurable Retention:** Default local retention is `30` days (`audit.local_retention_days`), after which expired rows/files are purged and SQLite `VACUUM` / `secure_delete = ON` overwrites freed pages.
3. **Guaranteed Cascade Session Delete (`TEST-AUD-01`):** When a user deletes a session (`DELETE /v1/sessions/{session_id}` or UI delete), the Host Control Plane `MUST` execute a single atomic transaction deleting:
   - Parent session messages and `audit_events` rows (`WHERE session_id = ? OR parent_session_id = ?`).
   - All child sub-agent transcripts and temporary JSONL buffers (`OCW-007`).
   - Associated browser `tmpfs` profiles, artifacts, and Computer Use recordings (`OCW-021`, `OCW-022`, `OCW-024`).
   - **Exception:** If an enterprise **Legal Hold** (`legal_hold_id`) is active on the session in self-hosted enterprise mode (`OCW-031`), local user deletion hides the session from user history while preserving immutable compliance records in the enterprise vault/SIEM until the legal hold is released.

## 6. Compliance API Endpoints (`REQ-SEC-012`)

Self-hosted and enterprise deployments (`OCW-030`, `OCW-031`) expose Compliance REST endpoints authenticated via OIDC/RBAC (`role: compliance_auditor` or `org_admin`):

| Method & Path | Purpose | Query / Body Parameters | Response |
| :--- | :--- | :--- | :--- |
| `GET /v1/compliance/events` | Paginated search over immutable audit events | `from`, `to`, `session_id`, `parent_session_id`, `device_id`, `key_alias`, `event_type`, `policy_decision`, `cursor`, `limit` (`<= 500`) | `200 OK` JSON `{ events, next_cursor, total_matched }` |
| `POST /v1/compliance/exports` | Asynchronous signed bundle export (`JSONL` or `Parquet`) | `{ from, to, filter, format, include_sha256_manifest: true }` | `202 Accepted` `{ export_id, status_url }` |
| `GET /v1/compliance/exports/{export_id}` | Download verified compliance archive + Ed25519 manifest | — | `200 OK` (`application/gzip` or signed download URL) |
| `POST /v1/compliance/legal-holds` | Place immutable legal hold on user/device/session | `{ scope_type, scope_id, reason, ticket_ref, expires_at }` | `201 Created` `{ hold_id, active: true }` |
| `DELETE /v1/compliance/legal-holds/{hold_id}` | Release legal hold (dual-admin approval optional) | `{ release_reason }` | `200 OK` `{ hold_id, active: false, released_at }` |

## 7. Traceability & Verification

| Requirement | Threat Mitigated | Verification Test |
| :--- | :--- | :--- |
| `REQ-SEC-004` | `THREAT-07` | Verify host broker/proxy emit all 12 mandatory fields live during sandboxed tool execution (`TEST-AUD-01`) |
| `REQ-SEC-011` | `THREAT-08`, `THREAT-02` | Verify `0600` file mode, secret scrubbing in `redacted_args`, and zero residual child files post-delete (`TEST-AUD-01`) |
| `REQ-SEC-012` | `THREAT-07`, `THREAT-08` | Verify OTLP `http/protobuf` & `http/json` delivery, offline buffering, and Compliance API RBAC |
