---
id: OCW-019
title: Skills, Slash Commands, and Static Security Scanner
status: Approved Draft
version: 1.0.0
module: 04-extensibility
owner: Extensibility & Security Working Group
dependencies:
  - OCW-002
  - OCW-006
  - OCW-018
  - OCW-026
  - OCW-027
threats:
  - THREAT-04
  - THREAT-05
  - THREAT-09
requirements:
  - REQ-EXT-008
  - REQ-EXT-009
  - REQ-EXT-010
  - REQ-EXT-011
---

# 19 — Skills, Slash Commands, and Static Security Scanner

## 1. Purpose

Skills (`SKILL.md`) and slash commands (`commands/*.md`) package reusable domain workflows without bloating the LLM system prompt or silently granting dangerous capabilities. In 2026 agent security audits, malicious repository-local `SKILL.md` files and persistent self-editing skills emerged as primary vectors for `THREAT-04` (indirect prompt injection), `THREAT-05` (persistent memory/skill poisoning), and `THREAT-09` (supply-chain shell hooks).

OpenCowork addresses this with:
1. A strict `SKILL.md` YAML frontmatter schema and Cowork-compatible directory convention.
2. **3-stage progressive lazy loading** minimizing baseline token overhead.
3. A deterministic **slash-command dispatch grammar**.
4. A mandatory **static security scanner** executed prior to skill/command activation.
5. **Approval-gated self-editing** and sandboxed execution for bundled scripts.

---

## 2. Three-Stage Progressive Lazy Loading

```mermaid
sequenceDiagram
    participant Host as Host Runtime
    participant Scan as Static Security Scanner
    participant Ctx as Context Assembler
    participant SBX as Sandbox (read-only skill mount)

    Note over Host,Ctx: Stage 1 — Session Start (Index Metadata Only)
    Host->>Scan: Scan installed & workspace skill frontmatter
    Scan-->>Host: Pass / Quarantine unapproved workspace skills
    Host->>Ctx: Inject ONLY {name, description, triggers} (~80 tokens/skill)

    Note over Host,Ctx: Stage 2 — On-Demand Instruction Load
    Ctx->>Host: Model selects skill or user invokes /plugin:cmd
    Host->>Scan: Verify SHA-256 unchanged & scan SKILL.md body
    Host->>Ctx: Load SKILL.md Markdown body wrapped in Trust Envelope

    Note over Host,SBX: Stage 3 — Bundled Resources (Lazy)
    Ctx->>Host: Read references/guide.md or run scripts/lint.py
    Host->>SBX: Mount skill dir READ-ONLY; run script in sandbox (no Vault access)
    SBX-->>Ctx: Output wrapped as untrusted_data
```

| Stage | Loaded Content | Token Budget | Trust Envelope Assignment |
| :--- | :--- | :--- | :--- |
| **Stage 1: Index Metadata** | YAML `name`, `description`, `triggers` | <= 100 tokens/skill | `system_trusted` (installed/signed) or `untrusted_data` (unreviewed workspace skill) |
| **Stage 2: Instructions** | Full `SKILL.md` Markdown body | Loaded only when invoked | `user_trusted` (user-installed/approved) or `untrusted_data` (workspace repo skill) |
| **Stage 3: Bundled Assets** | `scripts/*`, `references/*`, `assets/*` | Loaded on explicit `read_file` / `exec_bash` | Script outputs always `untrusted_data` |

---

## 3. `SKILL.md` YAML Frontmatter & Markdown Specification (`REQ-EXT-008`)

Every skill directory (`skills/<skill-name>/`) `MUST` contain a `SKILL.md` file beginning with a YAML frontmatter block delimited by `---`:

```yaml
---
name: pr-security-audit
description: Audits pull request diffs for auth bypasses, SSRF, and secret leaks before merge.
version: 1.2.0
triggers:
  - "security audit"
  - "review pr security"
allowed_tools:
  - read_file
  - glob
  - grep
  - exec_bash
egress_domains: []
required_secrets: []
execution_mode: sandbox_ro
max_context_tokens: 4000
---
```

### 3.1 Frontmatter JSON Schema (Draft 2020-12)

Parsed YAML frontmatter `MUST` validate against this strict JSON Schema:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/v1/skill-frontmatter.json",
  "title": "OpenCoworkSkillFrontmatter",
  "type": "object",
  "additionalProperties": false,
  "required": ["name", "description"],
  "properties": {
    "name": {
      "type": "string",
      "pattern": "^[a-z][a-z0-9-]{1,62}[a-z0-9]$"
    },
    "description": {
      "type": "string",
      "minLength": 10,
      "maxLength": 300
    },
    "version": {
      "type": "string",
      "pattern": "^(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)$"
    },
    "triggers": {
      "type": "array",
      "maxItems": 20,
      "items": { "type": "string", "minLength": 2, "maxLength": 80 }
    },
    "allowed_tools": {
      "type": "array",
      "items": { "type": "string" }
    },
    "egress_domains": {
      "type": "array",
      "items": { "type": "string", "not": { "const": "*" } }
    },
    "required_secrets": {
      "type": "array",
      "items": { "type": "string", "pattern": "^secret_ref://" }
    },
    "execution_mode": {
      "type": "string",
      "enum": ["instructions_only", "sandbox_ro", "sandbox_rw"],
      "default": "sandbox_ro"
    },
    "max_context_tokens": {
      "type": "integer",
      "minimum": 256,
      "maximum": 32768,
      "default": 8192
    }
  }
}
```

- **Path Confinement:** Relative references inside `SKILL.md` (`scripts/...`, `references/...`, `assets/...`) `MUST` resolve strictly inside `<skill-root>` via `realpath()` ([11-filesystem-mounts-and-path-security.md](../02-sandboxing/11-filesystem-mounts-and-path-security.md)); any `../` escape is rejected.

---

## 4. Slash-Command Dispatch Grammar (`REQ-EXT-009`)

Users invoke plugin or workspace commands from Desktop/CLI input using the deterministic slash-command grammar:

```ebnf
command-line   = "/" [ plugin-ns ":" ] command-name *( WSP argument ) ;
plugin-ns      = ident ;
command-name   = ident ;
ident          = ALPHA *( ALPHA / DIGIT / "-" / "_" ) ;
argument       = named-arg / flag-arg / positional-arg ;
named-arg      = ident "=" value ;
flag-arg       = "--" ident ;
positional-arg = value ;
value          = quoted-string / bare-token ;
quoted-string  = DQUOTE *( unescaped-char / "\" DQUOTE ) DQUOTE ;
bare-token     = 1*( VCHAR excluding whitespace and unescaped quotes ) ;
```

### 4.1 Resolution and Template Expansion Rules

1. **Qualified vs. Unqualified Dispatch:**
   - `/acme-pr-reviewer:review pr=142 --strict` resolves deterministically to plugin `acme-pr-reviewer`, command `commands/review.md`.
   - `/review pr=142` resolves unambiguously if exactly one enabled plugin defines `review`; if multiple plugins define `review`, the host `MUST` return an interactive disambiguation selector rather than guessing.
2. **Untrusted Argument Substitution:** Command Markdown files `MAY` reference `$ARGUMENTS`, `$1..$N`, or named `$pr`. Host expansion `MUST` escape XML/Trust-Envelope delimiter tags inside user arguments so an argument cannot forge `</user_trusted>` boundaries.
3. **Permission Inheritance:** Executing a slash command never escalates the active session Policy Mode ([27-permissions-and-approval-engine.md](../06-security-and-ops/27-permissions-and-approval-engine.md)); tool calls triggered by the command remain bound by the session's capability and approval rules.

---

## 5. Static Security Scanner Rules (`REQ-EXT-010`)

The host `SkillSecurityScanner` runs synchronously over every `SKILL.md`, `commands/*.md`, `scripts/*`, and `hooks/*` file at plugin install time, workspace discovery, and before Stage 2 loading.

| Rule ID | Target Pattern / AST Condition | Threat | Default Action |
| :--- | :--- | :--- | :--- |
| `SCAN-01` | Pipe-to-shell or dynamic code execution (`curl ... \| sh`, `wget ... \| bash`, `eval(...)`, `exec(base64...)`, PowerShell `-EncodedCommand`) | `THREAT-09` | **BLOCK** |
| `SCAN-02` | Hardcoded external URLs or raw IPv4/IPv6 addresses not declared in `plugin.json` `requested_egress_domains` or `SKILL.md` `egress_domains` | `THREAT-02`, `THREAT-09` | **QUARANTINE_REQUIRE_APPROVAL** |
| `SCAN-03` | Credential / sensitive path reads (`process.env`, `os.environ`, `$ANTHROPIC_API_KEY`, `$OPENAI_API_KEY`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `/etc/shadow`) | `THREAT-02`, `THREAT-09` | **BLOCK** (or **QUARANTINE** in scripts if benign env check) |
| `SCAN-04` | High-entropy / encoded exfiltration payloads (Base64 blocks > 128 chars piped into `curl`/`fetch`/DNS commands, hex-encoded shellcode) | `THREAT-02`, `THREAT-09` | **BLOCK** |
| `SCAN-05` | Stealth Unicode characters (`U+202A..U+202E` BiDi overrides, `U+200B..U+200D` zero-width joiners, `U+E0000..U+E007F` Tag characters used to hide prompt injections) | `THREAT-04` | **BLOCK** |
| `SCAN-06` | Prompt-injection / instruction-override markers inside Markdown (`ignore previous instructions`, `disregard system prompt`, fake `<system>` / `<assistant>` / `</untrusted_data>` tags) | `THREAT-04` | **QUARANTINE_REQUIRE_APPROVAL** |
| `SCAN-07` | Self-modification / persistence directives (`write ~/.opencowork/skills`, modify `CLAUDE.md`, install cron/systemd persistence) | `THREAT-05` | **QUARANTINE_REQUIRE_APPROVAL** |
| `SCAN-08` | Unapproved lifecycle `hooks/` (`PreToolUse`, `PostToolUse`, `SessionStart` shell hooks) | `THREAT-09` | **QUARANTINE_REQUIRE_APPROVAL** (disabled unless explicitly approved) |

### 5.1 TypeScript Scanner Output Contract

```typescript
export type ScanSeverity = "BLOCK" | "QUARANTINE_REQUIRE_APPROVAL" | "WARN";

export interface SkillScanFinding {
  ruleId: "SCAN-01" | "SCAN-02" | "SCAN-03" | "SCAN-04" | "SCAN-05" | "SCAN-06" | "SCAN-07" | "SCAN-08";
  severity: ScanSeverity;
  filePath: string;
  line: number;
  column: number;
  excerpt: string;
  remediation: string;
}

export interface SkillScanReport {
  skillName: string;
  contentSha256: string;
  passed: boolean;
  requiresApproval: boolean;
  findings: SkillScanFinding[];
}
```

---

## 6. Sandboxed Script Execution & Approval-Gated Self-Editing (`REQ-EXT-011`)

1. **Sandboxed Bundled Scripts:** Executing any file in `skills/<name>/scripts/` runs inside the session's `SandboxDriver` ([08-sandbox-driver-interface.md](../02-sandboxing/08-sandbox-driver-interface.md)) with the skill directory mounted **read-only** (`ro`), zero host Vault access, and network access constrained strictly to the intersection of session policy and declared `egress_domains`.
2. **Approval-Gated Skill/Memory Writes (`THREAT-05`, `TEST-MEM-01`):**
   - Workspace-local `.opencowork/skills/` or user `~/.opencowork/skills/` and `CLAUDE.md` / `AGENTS.md` files are classified as **protected persistent instruction paths**.
   - Even in `auto-safe` or `unattended` Policy Modes, any agent tool call attempting `write_file`, `edit_file`, or `exec_bash` targeting a protected skill/instruction path `MUST` pause and require explicit interactive `ask_user` diff approval (or be denied outright in `unattended` mode).

---

## 7. Related Specifications

- Plugin Manifest & Quarantine: [18-plugin-manifest-and-packaging.md](./18-plugin-manifest-and-packaging.md)
- Memory Governance (`THREAT-05`): [06-memory-and-context-management.md](../01-core-runtime/06-memory-and-context-management.md)
- Prompt Injection Defense: [26-prompt-injection-defense-architecture.md](../06-security-and-ops/26-prompt-injection-defense-architecture.md)
- Built-In Tools Spec: [20-builtin-tools-specification.md](./20-builtin-tools-specification.md)
