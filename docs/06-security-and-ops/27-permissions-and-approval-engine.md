---
id: OCW-027
title: Permissions and Approval Engine Specification
status: Approved Draft
version: 1.0.0
module: 06-security-and-ops
owner: Security Architecture Working Group
dependencies:
  - OCW-002
  - OCW-003
  - OCW-012
  - OCW-014
  - OCW-020
  - OCW-022
  - OCW-025
  - OCW-026
threats:
  - THREAT-03
  - THREAT-04
  - THREAT-05
  - THREAT-09
  - THREAT-10
requirements:
  - REQ-SEC-008
  - REQ-SEC-009
  - REQ-SEC-010
---

# 27 — Permissions and Approval Engine Specification

## 1. Purpose and Fail-Closed Design

The **Permissions & Approval Engine** runs exclusively inside the trusted **Host Control Plane** (Rust Host Broker + TypeScript Policy Evaluator) — never inside a sandbox or LLM prompt. Per `THREAT-03` (Armadin RPC bypass), every parameter (`path`, `domain`, `method`, `mount_mode`, `app_id`) is resolved and validated **server-side on the host** before evaluating policy. If policy evaluation errors or times out, the engine `MUST` fail closed (`deny`).

```mermaid
flowchart TD
    Req["Proposed Action\n(Tool + Resolved Host Args + Session Taint)"] --> P1{"1. org-deny\n(Signed MDM Policy)"}
    P1 -->|"Match"| Deny["DENY (Immutable)"]
    P1 -->|"No Match"| P2{"2. user-deny\n(User Blocklist)"}
    P2 -->|"Match"| Deny
    P2 -->|"No Match"| P3{"3. tool-safety-gate\n(Mandatory Human Gates & Risk Score)"}
    P3 -->|"Mandatory Gate"| GateCheck{"Mode == unattended?"}
    GateCheck -->|"Yes"| Deny
    GateCheck -->|"No"| Ask["ASK USER (Plain-English Card + 1s Friction)"]
    P3 -->|"Not Gated"| P4{"4. session-grant\n(Scoped Temporary Grant)"}
    P4 -->|"Match & Untainted"| Allow["ALLOW"]
    P4 -->|"No Match or Tainted"| P5{"5. mode-default\n(read-only / ask / auto-safe / unattended)"}
    P5 -->|"Allow"| Allow
    P5 -->|"Ask"| Ask
    P5 -->|"Deny"| Deny
```

## 2. Policy Modes (`REQ-SEC-008`)

Every OpenCowork session runs under one of four mutually exclusive **Policy Modes**:

| Mode | Intended Use Case | Reads (Workspace) | Writes (Workspace) | Shell / Sandbox Exec | Network Egress | Destructive / External Actions |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`read-only`** | Auditing, Q&A, code/doc review | Allow | **Deny** | Read-only sandbox commands only (`deny` file mutators) | Allowlisted GET-only (or `ask`) | **Deny** |
| **`ask`** | High-assurance interactive work | Allow (mounted dirs) | **Ask** | **Ask** per command class | **Ask** per new domain | **Ask** (always) |
| **`auto-safe`** | Default daily coworker mode | Allow (mounted dirs) | Allow (inside `rw` workspace, no delete) | Allow inside sandbox (`rw-no-delete` default) | Allow pre-approved domains; **Ask** new domains | **Ask** (mandatory human gates) |
| **`unattended`** | Cron, webhooks, `fs.watch`, bridges (`OCW-023`) | Allow (scoped dir) | Allow (scoped dir) | Allow (sandboxed, budget-capped) | Allow pre-approved capability list only | **Deny** (hard ceiling; no human present) |

## 3. Deterministic Precedence Order (`REQ-SEC-008`)

For every tool invocation `I = (session_id, tool_name, resolved_args, taint_state)`, the Policy Engine evaluates rules in **strict deterministic order** (highest priority first; first terminal match wins):

1. **`org-deny` (Priority 1 — Highest):** Signed enterprise MDM policy deny rules (`denied_tools`, `denied_domains`, `enterprise_hard_disable_cu`, `denied_paths`). Cannot be overridden by user settings, session grants, or mode defaults.
2. **`user-deny` (Priority 2):** User-configured persistent denylists (e.g., blocking specific MCP tools, folders, or outbound domains).
3. **`tool-safety-gate` (Priority 3):** Non-bypassable mandatory human-in-the-loop gates for high-blast-radius actions (`Section 4`) and high risk-score escalation (`Section 5`). In `unattended` mode, any triggered safety gate resolves to `deny` rather than `ask`.
4. **`session-grant` (Priority 4):** Scoped, time-bounded approvals granted explicitly by the user during the current session (e.g., `"Allow git push to github.com/acme/docs for this session"`). `session-grant` `MUST` be automatically invalidated for high-impact tools if `taint_state == tainted` (`OCW-026`).
5. **`mode-default` (Priority 5 — Lowest):** Baseline decision derived from the session's active Policy Mode (`read-only`, `ask`, `auto-safe`, `unattended`).

## 4. Mandatory Human Gates (`REQ-SEC-009`)

The following five action classes **ALWAYS** trigger a mandatory human approval gate (`tool-safety-gate`) regardless of whether the session is in `auto-safe` or holds broad session grants (`unattended` sessions `MUST` deny them outright):

| Gate Class | Trigger Condition | Plain-English Approval Card Requirements |
| :--- | :--- | :--- |
| **1. Recursive / Bulk Delete** | `rm -rf`, `unlink` count `> 3` files, or delete on a `rw-no-delete` mount | Exact list/count of target paths, total byte size, and recovery warning |
| **2. External Send / Publish** | Outbound email (`SMTP`), Slack/Discord/Matrix post, Git `push` / PR create, HTTP `POST`/`PUT`/`DELETE` to unpinned third-party API | Recipient(s)/target URL, exact payload preview, and attachment list |
| **3. Persistent Memory & Skill Write** | Any write to long-term user memory, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.claude-plugin/*`, `.mcp.json`, or trigger definitions (`THREAT-05`, `TEST-MEM-01`) | Unified diff of exact lines being persisted and warning: `"Persists across future sessions"` |
| **4. Credential Binding** | Attaching a new `secret_ref://` credential to a session, MCP server, or Proxy domain rule (`OCW-014`) | Secret alias name, target domain/MCP server, and exact allowed HTTP methods/paths |
| **5. Host Computer Use & Host Browser** | Any Host Computer Use action (`OCW-022`) or attaching Host Chrome Extension (`OCW-021`) | Target app bundle/origin, bounding box crosshair preview, and kill-switch reminder |

## 5. Risk Scoring Model (`REQ-SEC-010`)

In addition to categorical rules, the engine computes a deterministic composite risk score `R ∈ [0, 100]` for every action. When `R >= 70` in `auto-safe` mode, the action is automatically promoted from `allow` to `ask` (or `deny` in `unattended`).

```typescript
export type PolicyMode = "read-only" | "ask" | "auto-safe" | "unattended";
export type PolicyDecision = "allow" | "ask" | "deny";
export type PrecedenceLayer =
  | "org-deny"
  | "user-deny"
  | "tool-safety-gate"
  | "session-grant"
  | "mode-default";

export interface RiskFactors {
  base_tool_risk: number;       // 0..40 (read=5, local_write=15, bash=25, net_write=35, host_cu=40)
  external_egress_weight: number; // 0..25 (0=none, 10=allowlisted domain, 25=new domain)
  taint_penalty: number;        // 0..25 (25 if session saw untrusted_data with score >= 0.45)
  blast_radius_weight: number;  // 0..10 (file count > 10 or workspace boundary edge)
}

export interface PolicyEvaluationResult {
  decision: PolicyDecision;
  decided_by: PrecedenceLayer;
  risk_score: number;           // clamped 0..100
  risk_factors: RiskFactors;
  mandatory_gate_triggered?:
    | "recursive_delete"
    | "external_send"
    | "persistent_memory_or_skill"
    | "credential_binding"
    | "host_computer_use";
  approval_prompt?: {
    title: string;
    summary: string;
    impact_bullets: string[];
    min_dwell_ms: number;       // 1000ms for mandatory gates
  };
}

export function computeRiskScore(factors: RiskFactors): number {
  const raw =
    factors.base_tool_risk +
    factors.external_egress_weight +
    factors.taint_penalty +
    factors.blast_radius_weight;
  return Math.max(0, Math.min(100, raw));
}
```

## 6. Signed MDM / Enterprise Policy JSON Schema (`REQ-SEC-010`)

Managed enterprise deployments distribute policy bundles signed with an organization's **Ed25519** root public key pinned in the OpenCowork binary or OS trust store (`/etc/opencowork/org-pubkey.pem`, macOS Managed Preferences, Windows HKLM). If signature verification fails on a managed device, OpenCowork `MUST` lock into `read-only` mode and alert the user/SIEM.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/enterprise-mdm-policy.v1.json",
  "title": "EnterpriseMDMPolicy",
  "type": "object",
  "required": [
    "schema_version",
    "org_id",
    "policy_version",
    "issued_at",
    "expires_at",
    "enforced_max_mode",
    "controls",
    "signature"
  ],
  "additionalProperties": false,
  "properties": {
    "schema_version": { "type": "string", "const": "1.0.0" },
    "org_id": { "type": "string", "minLength": 2, "maxLength": 128 },
    "policy_version": { "type": "integer", "minimum": 1 },
    "issued_at": { "type": "string", "format": "date-time" },
    "expires_at": { "type": "string", "format": "date-time" },
    "enforced_max_mode": {
      "type": "string",
      "enum": ["read-only", "ask", "auto-safe", "unattended"]
    },
    "controls": {
      "type": "object",
      "required": [
        "enterprise_hard_disable_cu",
        "allow_host_browser_adapter",
        "require_microvm_sandbox",
        "denied_tools",
        "denied_domains",
        "allowed_mcp_registries",
        "max_session_usd_cap",
        "otlp_required"
      ],
      "additionalProperties": false,
      "properties": {
        "enterprise_hard_disable_cu": { "type": "boolean" },
        "allow_host_browser_adapter": { "type": "boolean" },
        "require_microvm_sandbox": { "type": "boolean" },
        "denied_tools": {
          "type": "array",
          "items": { "type": "string" }
        },
        "denied_domains": {
          "type": "array",
          "items": { "type": "string" }
        },
        "allowed_mcp_registries": {
          "type": "array",
          "items": { "type": "string", "format": "uri" }
        },
        "max_session_usd_cap": { "type": "number", "minimum": 0.1, "maximum": 1000.0 },
        "otlp_required": { "type": "boolean" }
      }
    },
    "signature": {
      "type": "object",
      "required": ["algorithm", "key_id", "sig_base64"],
      "additionalProperties": false,
      "properties": {
        "algorithm": { "type": "string", "const": "Ed25519" },
        "key_id": { "type": "string", "minLength": 4 },
        "sig_base64": { "type": "string", "minLength": 64 }
      }
    }
  }
}
```

## 7. Traceability & Verification

| Requirement | Threat Mitigated | Verification Test |
| :--- | :--- | :--- |
| `REQ-SEC-008` | `THREAT-03`, `THREAT-04` | Verify `org-deny` overrides `session-grant`, and RPC callers cannot bypass host policy (`TEST-RPC-01`) |
| `REQ-SEC-009` | `THREAT-04`, `THREAT-05`, `THREAT-09`, `THREAT-10` | Verify persistent `SKILL.md` / memory writes trigger mandatory human gate or fail in `unattended` (`TEST-MEM-01`) |
| `REQ-SEC-010` | `THREAT-03`, `THREAT-05`, `THREAT-10` | Verify tampered MDM signature locks runtime to `read-only` and risk `>= 70` escalates to `ask` |
