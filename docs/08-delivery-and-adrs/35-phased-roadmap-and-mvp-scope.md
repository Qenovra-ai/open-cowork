---
id: OCW-035
title: Phased Delivery Roadmap, MVP Scope, and Release Governance
status: Approved Draft
version: 1.0.0
module: 08-delivery-and-adrs
owner: Program & Architecture Working Group
dependencies:
  - OCW-001
  - OCW-029
  - OCW-030
  - OCW-031
  - OCW-033
  - OCW-034
threats:
  - THREAT-01
  - THREAT-02
  - THREAT-03
  - THREAT-04
  - THREAT-05
  - THREAT-06
  - THREAT-07
  - THREAT-08
  - THREAT-09
  - THREAT-10
requirements:
  - REQ-REL-001
  - REQ-REL-002
  - REQ-REL-003
---

# 35 — Phased Delivery Roadmap, MVP Scope, and Release Governance

## 1. Five-Phase Delivery Roadmap

OpenCowork is delivered in five strictly gated phases so foundational containment (`THREAT-01`..`THREAT-03`) and multi-key model agnosticism ship in Phase 1 before extensibility, desktop UI, or enterprise cluster scaling are layered on top.

```mermaid
flowchart LR
    P1["Phase 1: Core Loop, Tier 1 Sandbox,\nVault, Multi-Key Router & CLI\n(MVP Foundation)"] --> P2["Phase 2: Cowork-Compatible\nPlugins/Skills & Isolated MCP"]
    P2 --> P3["Phase 3: Approvals, Triggers,\nSQLite & Live OTLP Audit"]
    P3 --> P4["Phase 4: Isolated Playwright\n& Tauri v2 Desktop App"]
    P4 --> P5["Phase 5: Tier 2 MicroVMs\n& Self-Hosted K8s Enterprise"]
```

## 2. Phase Scope & Mandatory Exit Gates (`REQ-REL-001`)

### Phase 1 — Core Loop + Tier 1 Sandbox + Vault/Multi-Key Router + CLI (`v0.1.0-alpha`)

- **Scope:**
  - `packages/agent-core`: OODA loop, state machine, cancellation, `untrusted_data` trust envelopes, and initial 13 built-in tools (`read_file`, `write_file`, `edit_file`, `exec_bash`, etc.).
  - `packages/sandbox-drivers`: Tier 1 Linux `bubblewrap` + default-deny `seccomp-bpf` + `openat2` / `realpath()` workspace-only mounts (`ro`, `rw`, `rw-no-delete`).
  - `packages/egress-proxy` & `packages/credential-vault`: Host Go proxy with `(session, domain, port, path, method)` rules, auth-header stripping, and outbound `secret_ref://` injection.
  - `packages/llm-router`: Anthropic, OpenAI, Gemini, OpenRouter, and Ollama adapters; key pools, `429`/`5xx` circuit breakers, and virtual session keys with USD caps.
  - `apps/cli`: `opencowork run`, `chat`, `keys`, `doctor`, `sandbox`.
- **Mandatory Exit Gate:**
  - `TEST-SR-01`, `TEST-SR-02`, `TEST-SR-03`, `TEST-PX-01`, `TEST-PX-02`, `TEST-RPC-01`, and `TEST-KEY-01` pass 100% in CI.
  - Zero host credentials reachable from inside `bwrap` (`p95` spawn `<= 60 ms`).

### Phase 2 — Cowork-Compatible Plugins/Skills & Isolated MCP Broker (`v0.3.0-alpha`)

- **Scope:**
  - `packages/plugin-sdk`: Full `.claude-plugin/plugin.json`, `.mcp.json`, `commands/`, and lazy-loaded `skills/*/SKILL.md` parser + static supply-chain security scanner.
  - `packages/mcp-broker`: Host broker wrapping every local stdio MCP in `srt`/container; remote HTTP/SSE MCP schema-hash pinning ("rug pull" protection).
  - Sub-agent DAG spawning with untrusted return envelopes (`05-subagents-and-multi-agent-orchestration.md`).
- **Mandatory Exit Gate:**
  - `TEST-MCP-01` passes; sample Cowork community plugins execute unmodified inside isolated MCP sandboxes.

### Phase 3 — Approvals, Triggers/Scheduler & SQLite/OTLP Audit (`v0.5.0-beta`)

- **Scope:**
  - Approval engine (`read-only`, `ask`, `auto-safe`, `unattended`), destructive-action gates, persistent-memory write protection, and MDM `enterprise_policy.json` precedence.
  - `packages/trigger-bus`: Cron scheduler, HMAC-SHA256 webhooks, `fs.watch`, and opt-in inbound email/chat bridges with idempotency keys.
  - `packages/audit-otlp`: `0600` WAL SQLite store, guaranteed parent + child transcript purge on session delete, secret redaction, and live OTLP HTTP/protobuf exporter.
  - `opencowork daemon` (`systemd` / `launchd`), `trigger`, `audit`, `session` commands.
- **Mandatory Exit Gate:**
  - `TEST-PI-01`, `TEST-MEM-01`, and `TEST-AUD-01` pass; live OTLP spans verified against an OpenTelemetry Collector container.

### Phase 4 — Isolated Playwright Browser & Tauri v2 Desktop App (`v0.8.0-rc`)

- **Scope:**
  - Containerized ephemeral Playwright/Chromium engine with a11y-tree DOM extraction, explicit opt-in cookie policy, and CAPTCHA human-handoff state.
  - Explicit opt-in unsandboxed Computer Use bridge with global Kill Switch.
  - `apps/desktop`: Tauri v2 shell (Rust broker + React 19 UI), capability allowlist JSON, isolated artifact preview window, Ed25519 auto-updater, optional Noise-encrypted mobile pairing, and WCAG 2.2 AA UI flows (`32-ux-design-and-accessibility.md`).
- **Mandatory Exit Gate:**
  - `TEST-UX-A11Y-01` (`axe-core` zero AA violations), Tauri IPC boundary audit, and desktop idle memory `<= 180 MB` RSS.

### Phase 5 — Tier 2 MicroVMs & Self-Hosted Enterprise K8s (`v1.0.0` GA)

- **Scope:**
  - Tier 2 hypervisor backends: Linux Firecracker (`KVM`), macOS `Virtualization.framework` (`VZVirtualMachine`), Windows HCS/WSL2, and minimal `< 500 MB` hardened rootfs builder.
  - `apps/web` + Kubernetes Helm charts, `NetworkPolicy` isolation, PostgreSQL/Redis HA, OIDC + SCIM 2.0 + RBAC, and `hipaa-zdr` compliance profile.
- **Mandatory Exit Gate:**
  - Full 11-test red-team suite passes across **both** Tier 1 and Tier 2 backends; external third-party security audit sign-off; signed CycloneDX/SPDX SBOM + SLSA L3 release artifacts published.

## 3. Versioning, Release Process & Security Advisories (`REQ-REL-002`, `REQ-REL-003`)

1. **Semantic Versioning (`SemVer 2.0.0`):**
   - `MAJOR`: Breaking changes to `/schemas/*.json`, CLI flags, or plugin manifest compatibility.
   - `MINOR`: New providers, sandbox drivers, UX workflows, or backwards-compatible schema additions.
   - `PATCH`: Bug fixes and security patches.
2. **Release Cadence & Signing:**
   - Tagged releases (`vX.Y.Z`) `MUST` build reproducibly via GitHub Actions, sign desktop bundles with the offline Ed25519 key, attach SLSA L3 provenance + CycloneDX/SPDX SBOMs, and publish SHA-256 `CHECKSUMS.txt`.
3. **Coordinated Vulnerability Disclosure (CVD):**
   - Security reports arrive via `SECURITY.md` (GitHub Private Vulnerability Reporting / encrypted PGP).
   - **SLA Targets:** Acknowledgement within **24 hours**; severity triage (CVSS 4.0) within **72 hours**; Critical sandbox-escape / credential-leak fixes released within **7 days** accompanied by a **GHSA + CVE advisory** and regression test added to `tests/redteam/`.

## 4. Contributor Onboarding Workflow

1. Run `pnpm install --ignore-scripts` and `./scripts/bootstrap-dev.sh` (verifies Node 22, Rust stable, Go 1.23+, and `bubblewrap` / `seccomp` headers).
2. Run `pnpm turbo lint typecheck test` and `pnpm redteam:smoke` locally before opening a PR.
3. All new features affecting trust boundaries `MUST` link the relevant `OCW-*` spec, `REQ-*` ID, and `TEST-*` verification test in the PR template.

## 5. Traceability Matrix

| Requirement / Threat | Control in This Document | Verification Test |
| :--- | :--- | :--- |
| `THREAT-01`..`THREAT-03` | Phase 1 mandatory exit gate requires all `TEST-SR`/`PX`/`RPC` checks green | `TEST-SR-01..03`, `TEST-PX-01..02`, `TEST-RPC-01` |
| `THREAT-04`..`THREAT-09` | Phases 2–3 gate MCP isolation, memory approval, and OTLP audit purge | `TEST-MCP-01`, `TEST-PI-01`, `TEST-MEM-01`, `TEST-AUD-01` |
| `REQ-REL-002` / `REQ-REL-003` | SemVer 2.0.0, SLSA L3 + SBOM release gate, 7-day Critical CVE SLA | Supply-Chain CI Gate |
