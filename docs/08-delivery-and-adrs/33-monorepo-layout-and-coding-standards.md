---
id: OCW-033
title: Monorepo Layout, Package Boundaries, and Coding Standards
status: Approved Draft
version: 1.0.0
module: 08-delivery-and-adrs
owner: Core Platform & DevEx
dependencies:
  - OCW-003
  - OCW-029
  - OCW-030
  - OCW-031
threats:
  - THREAT-01
  - THREAT-02
  - THREAT-03
  - THREAT-09
requirements:
  - REQ-ARCH-001
  - REQ-ARCH-002
  - REQ-DEV-001
  - REQ-DEV-002
  - REQ-DEV-003
---

# 33 — Monorepo Layout, Package Boundaries, and Coding Standards

## 1. Monorepo Directory Tree

OpenCowork uses a polyglot monorepo managed by **pnpm workspaces** (TypeScript/Node.js 22), **Cargo workspaces** (Rust/Tauri v2), and **Go modules** (`packages/egress-proxy` + optional Tier 2 guest RPC agent), orchestrated at build time via `turbo.json` and `Makefile`.

```text
open-cowork/
├── .github/
│   └── workflows/               # CI gates, red-team suite, CycloneDX SBOM, SLSA release
├── apps/
│   ├── desktop/                 # Tauri v2 desktop app (React 19 UI + src-tauri Rust broker)
│   ├── cli/                     # opencowork CLI & systemd/launchd daemon entrypoint
│   └── web/                     # Self-hosted enterprise web SPA (OIDC/RBAC UI)
├── packages/
│   ├── agent-core/              # OODA loop, sub-agents, memory, trust envelopes, approvals
│   ├── llm-router/              # Model-agnostic multi-key pools, circuit breakers, virtual keys
│   ├── sandbox-drivers/         # SandboxDriver interface, Linux bwrap+seccomp, Firecracker/VZ/HCS
│   ├── egress-proxy/            # Go capability proxy (domain/path/method), selective MITM, key injection
│   ├── credential-vault/        # Host keychain/encrypted vault, secret_ref:// resolver (no sandbox import)
│   ├── mcp-broker/              # Local MCP srt/container isolation & remote schema-hash pinning
│   ├── plugin-sdk/              # Cowork-compatible plugin/SKILL.md parser & static security scanner
│   ├── trigger-bus/             # Cron, HMAC webhooks, fs.watch, inbound email/chat bridges
│   ├── audit-otlp/              # SQLite (0600, WAL) store, redaction engine, OTLP exporter
│   └── ui-components/           # WCAG 2.2 AA shared React components (diff viewer, approval cards)
├── schemas/                     # Authoritative JSON Schemas & OpenAPI/AsyncAPI contracts
├── tests/
│   ├── integration/             # End-to-end daemon, proxy, and multi-key failover suites
│   └── redteam/                 # Automated exploit suite (TEST-SR-01..03, TEST-PX-01..02, etc.)
├── docs/                        # 37-document engineering specification suite (OCW-INDEX..036)
├── Cargo.toml
├── go.work
├── package.json
├── pnpm-workspace.yaml
└── turbo.json
```

## 2. Package Dependency DAG & Isolation Rules

Circular dependencies and security-boundary crossings are enforced automatically by `eslint-plugin-boundaries` and `dependency-cruiser` in CI (`REQ-DEV-001`).

```mermaid
flowchart TD
    Apps["apps/desktop · apps/cli · apps/web"] --> Core["packages/agent-core"]
    Apps --> UI["packages/ui-components"]
    Apps --> Audit["packages/audit-otlp"]
    Core --> Router["packages/llm-router"]
    Core --> Sbx["packages/sandbox-drivers"]
    Core --> Mcp["packages/mcp-broker"]
    Core --> Plugin["packages/plugin-sdk"]
    Core --> Trig["packages/trigger-bus"]
    Core --> Audit
    Router --> Vault["packages/credential-vault"]
    Proxy["packages/egress-proxy (Go)"] --> Vault
    Mcp --> Sbx
    Mcp --> Vault
```

### 2.1 Non-Negotiable Boundary Rules (`REQ-DEV-001`)

1. **Zero Cycles:** The package graph `MUST` remain a strict Directed Acyclic Graph (DAG).
2. **Vault Quarantine:** `packages/credential-vault` `MUST NOT` be imported by `packages/sandbox-drivers`, `apps/web`, `packages/ui-components`, or any guest-side helper binary.
3. **UI Quarantine:** `apps/desktop/src` and `apps/web` `MUST NOT` import Node.js `fs`, `child_process`, or `packages/agent-core` internals directly; all host operations flow through typed Tauri IPC or the REST/SSE API.
4. **Shared Schemas First:** Cross-language contracts (Host↔VM RPC, audit events, plugin manifests, capability rules) `MUST` be defined in `/schemas/*.json` with generated TypeScript, Rust (`typify`), and Go types checked into CI drift detection.

## 3. Language-Specific Coding & Lint Standards

### 3.1 TypeScript / Node.js 22 (`packages/*`, `apps/cli`, `apps/web`)

- **Compiler Strictness (`tsconfig.base.json`):** `strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true`, `noImplicitOverride: true`, `verbatimModuleSyntax: true`.
- **Linting & Formatting:** `Biome` (or `ESLint 9` flat config + `Prettier`) with banned dangerous APIs: `eval()`, `new Function()`, raw `child_process.exec()` without array args, and unvalidated `JSON.parse()` on untrusted envelopes (use `zod` schemas).
- **Runtime Validation:** All external inputs (LLM tool arguments, MCP responses, HTTP payloads, plugin manifests) `MUST` be parsed via strict `zod` schemas before reaching business logic.

### 3.2 Rust (`apps/desktop/src-tauri`, `packages/sandbox-drivers` helpers)

- **Edition & Safety:** Rust 2021/2024 edition; `#![forbid(unsafe_code)]` in IPC routing, policy evaluation, and updater crates (`unsafe` isolated strictly to minimal Linux syscall wrappers like `openat2`/`seccomp` with safety proofs).
- **Linting:** `cargo clippy --all-targets --all-features -- -D warnings`, banning `.unwrap()` and `.expect()` in production request paths (`Result<T, DomainError>` required).

### 3.3 Go (`packages/egress-proxy`, Tier 2 guest RPC daemon)

- **Version & Linters:** Go 1.23+ with `golangci-lint` (`errcheck`, `gosec`, `govet`, `staticcheck`, `bodyclose`, `noctx`).
- **Security Rules:** Mandatory explicit HTTP client/server timeouts (`ReadHeaderTimeout`, `IdleTimeout`, `TLSHandshakeTimeout`), `net/http` redirect suppression inside proxy forwarders (`CheckRedirect` disabled to prevent SSRF redirect bypasses), and zero secret logging.

## 4. Commit, PR, and Review Conventions

1. **Conventional Commits:** Every commit `MUST` follow `<type>(<scope>): <description>` (`feat`, `fix`, `sec`, `docs`, `test`, `chore`, `refactor`), e.g., `sec(egress-proxy): strip inbound x-api-key before capability check`.
2. **Signed Commits:** Maintainer merges `MUST` carry GPG or SSH commit signatures.
3. **CODEOWNERS Security Gate:** Any PR touching `packages/sandbox-drivers`, `packages/egress-proxy`, `packages/credential-vault`, `apps/desktop/src-tauri/capabilities`, or `tests/redteam` `MUST` require two approvals including a Security Maintainer.

## 5. Dependency Pinning, Lockfiles & SBOM Policy (`REQ-DEV-002`, `REQ-DEV-003`)

1. **Exact Version Pinning & Lockfiles:**
   - `pnpm-lock.yaml`, `Cargo.lock`, and `go.sum` `MUST` be committed and enforced in CI (`pnpm install --frozen-lockfile`, `cargo build --locked`, `go mod verify`).
   - Direct dependencies in `package.json` `MUST` avoid floating ranges (`*`, `latest`, git URLs without commit SHA).
2. **Automated Supply-Chain Scanning:**
   - CI `MUST` run `pnpm audit`, `cargo audit` (RustSec), `govulncheck`, and `Socket`/`OpenSSF Scorecard` checks on every PR.
   - NPM lifecycle scripts (`preinstall`, `postinstall`) `MUST` be disabled by default in `.npmrc` (`ignore-scripts=true`) with an explicit minimal allowlist for native bindings.
3. **SBOM & Provenance Attestation (`REQ-DEV-003`):**
   - Every release build `MUST` generate both **CycloneDX 1.5 JSON** (`opencowork-sbom.cdx.json`) and **SPDX 2.3** (`opencowork-sbom.spdx.json`) using `syft` / `cdxgen`, signed alongside SLSA Level 3 provenance attestations (`cosign` / GitHub Artifact Attestations).

### 5.1 Workspace `.npmrc` & `turbo.json` Baseline

```json
{
  "$schema": "https://turbo.build/schema.json",
  "tasks": {
    "build": {
      "dependsOn": ["^build"],
      "outputs": ["dist/**", "target/release/**"]
    },
    "lint": {
      "dependsOn": ["^build"]
    },
    "typecheck": {
      "dependsOn": ["^build"]
    },
    "test": {
      "dependsOn": ["build"]
    },
    "test:redteam": {
      "dependsOn": ["build"],
      "cache": false
    }
  }
}
```

## 6. Traceability Matrix

| Requirement / Threat | Control in This Document | Verification Test |
| :--- | :--- | :--- |
| `THREAT-02` / `REQ-DEV-001` | Static boundary rules forbidding sandbox/UI imports of `credential-vault` | `TEST-PX-01` |
| `THREAT-03` / `REQ-DEV-001` | Shared `/schemas/*.json` single source of truth across TS/Rust/Go | `TEST-RPC-01` |
| `THREAT-09` / `REQ-DEV-002` | `ignore-scripts=true`, pinned lockfiles, `cargo audit`, `govulncheck` | `TEST-MCP-01` |
