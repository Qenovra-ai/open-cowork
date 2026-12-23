---
id: OCW-007
title: Session Lifecycle and Persistent Storage
status: Approved Draft
version: 1.0.0
module: 01-core-runtime
owner: Core Runtime Working Group
dependencies:
  - OCW-002
  - OCW-004
  - OCW-005
  - OCW-006
  - OCW-028
threats:
  - THREAT-03
  - THREAT-07
  - THREAT-08
requirements:
  - REQ-RT-005
  - REQ-SEC-004
  - ADR-007
---

# 07 — Session Lifecycle and Persistent Storage

## 1. Purpose and Threat Context

In April 2026, Pluto Security demonstrated (**`THREAT-08` — Residual World-Readable Artifacts**) that deleting a Cowork session removed the main session record while leaving child sub-agent `audit.jsonl` transcripts (~3.5 MB) intact and world-readable on disk.

Per `ADR-007`, OpenCowork stores all session state, sub-agent trees, tool calls, approvals, memory proposals, virtual key leases, and local audit trails in a **single transactional SQLite database** managed exclusively by the Host Control Plane (`0600` file permissions, WAL mode, `PRAGMA foreign_keys = ON`, `PRAGMA secure_delete = ON`). No sandbox process ever mounts or accesses this database.

## 2. Database Engine Configuration and File Permissions

On initialization, the Host Control Plane **MUST** enforce the following filesystem and SQLite configuration before executing any query:

1. **Directory & File Permissions:**
   - Data directory (`~/.opencowork/data/` or `$XDG_DATA_HOME/opencowork/`): created with POSIX mode `0700` (on Windows, restricted ACL granting access solely to the current user SID and `SYSTEM`).
   - Database files (`opencowork.db`, `opencowork.db-wal`, `opencowork.db-shm`): created with `umask(0077)` and explicitly `chmod(0600)` verified at startup (`TEST-AUD-01`). If permissions are looser than `0600`, startup **MUST** tighten them and emit a `security.file_perms_repaired` warning.
2. **Mandatory Connection Pragmas:**

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;
PRAGMA busy_timeout = 5000;
PRAGMA temp_store = MEMORY;
```

## 3. Entity-Relationship Overview

```mermaid
erDiagram
    SESSIONS ||--o{ TURNS : "contains (CASCADE)"
    SESSIONS ||--o{ SUBAGENTS : "spawns (CASCADE)"
    SESSIONS ||--o{ ARTIFACTS : "produces (CASCADE)"
    SESSIONS ||--o{ MEMORY_PROPOSALS : "proposes (CASCADE)"
    SESSIONS ||--o{ APPROVALS : "requests (CASCADE)"
    SESSIONS ||--o{ VIRTUAL_KEYS : "leases (CASCADE)"
    SESSIONS ||--o{ AUDIT_EVENTS : "emits (CASCADE)"
    TURNS ||--o{ TOOL_CALLS : "invokes (CASCADE)"
    SUBAGENTS ||--o{ TURNS : "executes (CASCADE)"
```

## 4. Complete SQLite DDL (`schema_version = 1`)

```sql
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    parent_session_id TEXT REFERENCES sessions(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'paused', 'archived', 'purging')),
    policy_mode TEXT NOT NULL CHECK (policy_mode IN ('read-only', 'ask', 'auto-safe', 'unattended')),
    isolation_tier TEXT NOT NULL CHECK (isolation_tier IN ('tier1_os_sandbox', 'tier2_microvm')),
    workspace_mounts_json TEXT NOT NULL,
    egress_profile_json TEXT NOT NULL,
    default_model_pool TEXT NOT NULL,
    ttl_expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS virtual_keys (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    parent_key_id TEXT REFERENCES virtual_keys(id) ON DELETE CASCADE,
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL,
    allowed_pools_json TEXT NOT NULL,
    max_cost_usd REAL NOT NULL,
    spent_cost_usd REAL NOT NULL DEFAULT 0.0,
    max_tokens INTEGER NOT NULL,
    spent_tokens INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS subagents (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    parent_turn_id TEXT NOT NULL,
    parent_subagent_id TEXT REFERENCES subagents(id) ON DELETE CASCADE,
    virtual_key_id TEXT NOT NULL REFERENCES virtual_keys(id) ON DELETE CASCADE,
    depth INTEGER NOT NULL CHECK (depth BETWEEN 1 AND 3),
    role_preset TEXT NOT NULL,
    objective TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled', 'timed_out')),
    taint_flags_json TEXT NOT NULL DEFAULT '[]',
    result_envelope_json TEXT,
    created_at TEXT NOT NULL,
    settled_at TEXT
);

CREATE TABLE IF NOT EXISTS turns (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    subagent_id TEXT REFERENCES subagents(id) ON DELETE CASCADE,
    turn_index INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN (
        'idle', 'planning', 'awaiting_approval', 'executing',
        'reflecting', 'completed', 'failed', 'cancelled'
    )),
    user_input_json TEXT NOT NULL,
    assistant_output_json TEXT,
    checkpoint_json TEXT,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    UNIQUE(session_id, subagent_id, turn_index)
);

CREATE TABLE IF NOT EXISTS tool_calls (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    turn_id TEXT NOT NULL REFERENCES turns(id) ON DELETE CASCADE,
    subagent_id TEXT REFERENCES subagents(id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    policy_decision TEXT NOT NULL CHECK (policy_decision IN ('allow', 'ask_user', 'deny')),
    status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'denied', 'cancelled')),
    output_envelope_json TEXT,
    idempotent INTEGER NOT NULL DEFAULT 0 CHECK (idempotent IN (0, 1)),
    duration_ms INTEGER,
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    turn_id TEXT NOT NULL REFERENCES turns(id) ON DELETE CASCADE,
    tool_call_id TEXT REFERENCES tool_calls(id) ON DELETE CASCADE,
    risk_tier TEXT NOT NULL CHECK (risk_tier IN ('standard', 'network', 'destructive', 'protected_memory', 'host_bridge')),
    summary TEXT NOT NULL,
    request_payload_json TEXT NOT NULL,
    decision TEXT CHECK (decision IN ('approve_once', 'approve_session', 'deny', 'expired', 'cancelled')),
    decided_by TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    decided_at TEXT
);

CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    turn_id TEXT REFERENCES turns(id) ON DELETE SET NULL,
    subagent_id TEXT REFERENCES subagents(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('html', 'markdown', 'docx', 'xlsx', 'pptx', 'pdf', 'tool_spill', 'other')),
    display_name TEXT NOT NULL,
    storage_relpath TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_proposals (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    turn_id TEXT NOT NULL REFERENCES turns(id) ON DELETE CASCADE,
    tier TEXT NOT NULL CHECK (tier IN ('project', 'global')),
    target_path TEXT NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('create', 'patch', 'delete')),
    unified_diff TEXT NOT NULL,
    rationale TEXT NOT NULL,
    tainted_by_untrusted INTEGER NOT NULL CHECK (tainted_by_untrusted IN (0, 1)),
    status TEXT NOT NULL CHECK (status IN ('pending', 'pending_review', 'applied', 'rejected')),
    created_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    session_id TEXT REFERENCES sessions(id) ON DELETE CASCADE,
    subagent_id TEXT REFERENCES subagents(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('debug', 'info', 'warn', 'error', 'critical')),
    actor TEXT NOT NULL,
    payload_redacted_json TEXT NOT NULL,
    otlp_exported INTEGER NOT NULL DEFAULT 0 CHECK (otlp_exported IN (0, 1)),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_turns_session ON turns(session_id, turn_index);
CREATE INDEX IF NOT EXISTS idx_tool_calls_turn ON tool_calls(turn_id);
CREATE INDEX IF NOT EXISTS idx_subagents_session ON subagents(session_id, status);
CREATE INDEX IF NOT EXISTS idx_approvals_pending ON approvals(session_id, decision);
CREATE INDEX IF NOT EXISTS idx_audit_session_time ON audit_events(session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_sessions_ttl ON sessions(ttl_expires_at);
```

## 5. Encryption-at-Rest Option

For security-sensitive or enterprise deployments (`HIPAA/ZDR` profile in [31-self-hosted-cloud-and-enterprise.md](../07-client-and-deployment/31-self-hosted-cloud-and-enterprise.md)):
- **SQLCipher Mode:** OpenCowork **MAY** compile/bind `better-sqlite3` with SQLCipher 4 (`PRAGMA cipher_page_size = 4096; PRAGMA kdf_iter = 256000; PRAGMA cipher_hmac_algorithm = HMAC_SHA512;`) using a 256-bit Data Encryption Key (DEK) stored exclusively in the OS Keychain / host Credential Vault ([14-credential-vault-and-injection.md](../03-networking-and-keys/14-credential-vault-and-injection.md)).
- **Artifact Blob Encryption:** When encryption-at-rest is enabled, artifact files under `~/.opencowork/data/artifacts/<session_id>/` **MUST** be encrypted using `AES-256-GCM` with per-session HKDF-derived keys (`HKDF-SHA256(DEK, session_id)`), storing `[12-byte nonce][ciphertext][16-byte auth tag]`.

## 6. TTL Retention and Guaranteed Recursive Purge (`THREAT-08`)

To guarantee zero residual parent or child transcripts (`TEST-AUD-01`):

### 6.1 Deletion Algorithm (`deleteSessionRecursive(sessionId)`)

1. **Mark & Quiesce:** Set `sessions.status = 'purging'`, cancel all active turns/sub-agents (`process.kill` + `SandboxDriver.destroy`), and revoke all associated `VirtualSessionKey` rows.
2. **Collect Artifact Paths:** Query `artifacts.storage_relpath` for `session_id` (covering parent + all sub-agent artifacts) prior to DB delete.
3. **Atomic SQLite Cascade:** Execute `DELETE FROM sessions WHERE id = ?` inside an immediate transaction. Because `PRAGMA foreign_keys = ON` and `PRAGMA secure_delete = ON` are active, SQLite cascades deletion across `turns`, `tool_calls`, `subagents`, `approvals`, `artifacts`, `memory_proposals`, `virtual_keys`, and `audit_events`, overwriting freed B-tree pages with zeroes.
4. **Filesystem Artifact Purge:** Recursively unlink `~/.opencowork/data/artifacts/<session_id>/` (and overwrite files with zeroes before `unlink` when `secure_wipe` is enabled).
5. **WAL Checkpoint Truncation:** Run `PRAGMA wal_checkpoint(TRUNCATE);` so purged pages do not linger in `opencowork.db-wal`.
6. **External OTLP Preservation Note:** If an enterprise SIEM/OTLP exporter already streamed events externally ([28-audit-logging-and-opentelemetry.md](../06-security-and-ops/28-audit-logging-and-opentelemetry.md)), emit a final `session.purged` audit marker to the external collector; local disk retains **zero** session or child transcript bytes.

### 6.2 TTL Retention Defaults

| Session Type | Default TTL | Sweep Interval |
| :--- | :--- | :--- |
| Interactive Desktop / CLI | `90 days` (configurable `1d..365d` or `manual`) | Hourly background sweep |
| Ephemeral / Incognito | `0` (purged immediately on session close) | Immediate |
| Scheduled Cron Run | `30 days` | Hourly background sweep |

## 7. Portable Export Format (JSON / Tar Archive)

Users and compliance tools can export a session via `opencowork session export <session_id> --format tar.zst|json`:

```json
{
  "exportVersion": "1.0.0",
  "exportedAtIso": "2026-12-22T16:40:00Z",
  "session": {
    "id": "0194b8c0-0001-7000-8000-000000000001",
    "title": "Q4 Security Audit",
    "policyMode": "ask",
    "isolationTier": "tier2_microvm"
  },
  "redactionApplied": true,
  "turnsCount": 12,
  "subagentsCount": 3,
  "artifactsManifest": [
    {
      "artifactId": "art_0194b8c5000070008000abcdef012345",
      "relpath": "artifacts/audit-report.md",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }
  ]
}
```

- **Export Safety Rule:** Exports **MUST** exclude `virtual_keys.key_hash` and run the outbound secret redactor over `turns` and `tool_calls` unless `--include-unredacted` is explicitly passed by an authenticated local owner.
- Tar exports (`tar.zst`) pack `manifest.json`, `session.json`, `subagents/*.json`, and `artifacts/*` with normalized `0600` file permissions inside the archive.
