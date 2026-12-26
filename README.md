<div align="center">

# OpenCowork

**Open-source, model-agnostic, multi-key hardened AI coworker.**  
Zero-root-mount sandboxing · Host-only credential injection · Ephemeral browser · Sandboxed Office/PDF · Zero external dependencies.

[![Release](https://img.shields.io/badge/release-v5.1.1-238636?style=flat-square)](https://github.com/Qenovra-ai/open-cowork/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-58a6ff?style=flat-square)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20npm%20%7C%200%20go%20%7C%200%20rust-8957e5?style=flat-square)](#architecture)
[![Node](https://img.shields.io/badge/node-%3E%3D22.12-339933?style=flat-square)](package.json)
[![Go](https://img.shields.io/badge/go-1.24-00ADD8?style=flat-square)](packages/egress-proxy)
[![Rust](https://img.shields.io/badge/rust-forbid(unsafe__code)-dea584?style=flat-square)](apps/desktop/src-tauri/src/lib.rs)
[![Tools](https://img.shields.io/badge/built--in%20tools-13%20sandboxed-3fb950?style=flat-square)](#core-capabilities)

[Screenshots](#screenshots) · [Quickstart](#quickstart) · [Architecture](#architecture) · [Why OpenCowork?](#why-opencowork) · [Modules](#module-status) · [CLI Reference](#cli-reference) · [Security](#verification--security-audit) · [Docs](docs/README.md)

</div>

---

## What Is OpenCowork?

**OpenCowork** is an open-source (`Apache-2.0`) alternative to **Claude Cowork**, engineered from first principles to deliver autonomous workspace execution, multi-agent orchestration, browser automation, and Office/PDF deliverable generation **without** host-root filesystem exposure, raw API keys inside sandboxes, or single-vendor lock-in.

The entire monorepo runs with **zero external npm packages, zero external Go modules, and zero external Rust crates** — relying exclusively on Node.js 22 built-ins (`--experimental-strip-types`, `node:sqlite`, `node:crypto` Ed25519, `WebSocket`), Go 1.24 stdlib, Rust stdlib, and Python 3.12 stdlib.

> [!NOTE]
> **Desktop App Status (Honest Snapshot):** `v5.1.1` ships a **Claude Cowork-style 3-pane glassmorphic desktop workspace UI** (`apps/web/index.html`, warm Frosted Alabaster light + Smoked Obsidian Glass dark mode, zero external CDNs, collapsible sidebar + right Inspector, Projects, Scheduled, Customize, Memory, Settings & Security, slash commands, file uploads/downloads, live Office/PDF/HTML deliverables, side-panel browser), **real sandboxed MCP stdio JSON-RPC 2.0 client**, **durable `0600` SQLite hash-chained audit ledger**, **approval-gated memory store**, **TriggerScheduler**, **Ed25519 plugin signing**, **Dual-LLM quarantine & eval harness**, **hardened seccomp/Docker/K8s manifests**, and **Windows NSIS Setup `.exe` (`OpenCowork-Setup-5.1.1-windows-x64.exe`) + portable desktop bundles** via GitHub Release CI. **Code-signed native installers (EV / Azure Artifact Signing), live `/dev/kvm` MicroVM boot tests, OS-level Computer Use, and ML-trained PI classifiers are not included.**

---

## Screenshots

Captured directly from a live local **OpenCowork `v5.1.1`** instance (`1440×900`, `apps/web/index.html`, zero external CDNs). Click any image to view full resolution.

### Workspace (Light & Dark Glassmorphism)
<table>
  <tr>
    <td width="50%" align="center">
      <a href="docs/assets/screenshots/01-workspace-light.png"><img src="docs/assets/screenshots/01-workspace-light.png" alt="OpenCowork Workspace — Frosted Alabaster Light Theme" /></a>
      <br /><sub><b>Workspace — Light Theme (Frosted Alabaster)</b><br/>3-pane layout, slash-command launcher &amp; Files inspector</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/assets/screenshots/02-workspace-dark.png"><img src="docs/assets/screenshots/02-workspace-dark.png" alt="OpenCowork Workspace — Smoked Obsidian Glass Dark Theme" /></a>
      <br /><sub><b>Workspace — Dark Theme (Smoked Obsidian Glass)</b><br/>Completed <code>/brief</code> task, deliverable card &amp; Safety Posture</sub>
    </td>
  </tr>
</table>

### Deliverables &amp; Connect Flow
<table>
  <tr>
    <td width="50%" align="center">
      <a href="docs/assets/screenshots/03-outputs-preview-dark.png"><img src="docs/assets/screenshots/03-outputs-preview-dark.png" alt="OpenCowork Outputs Inspector — Office/PDF, Unified Diff, and Sandboxed HTML Artifact" /></a>
      <br /><sub><b>Outputs Inspector (Dark)</b><br/>Sandboxed DOCX/XLSX/PPTX/PDF generator, diff &amp; CSP <code>connect-src 'none'</code> preview</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/assets/screenshots/10-connect-modal-dark.png"><img src="docs/assets/screenshots/10-connect-modal-dark.png" alt="OpenCowork Connect Modal — Glassmorphic Bearer Auth Dialog" /></a>
      <br /><sub><b>Connect Modal (Dark)</b><br/>Ephemeral loopback Bearer token dialog stored only in <code>sessionStorage</code></sub>
    </td>
  </tr>
</table>

### Projects &amp; Scheduled Automation
<table>
  <tr>
    <td width="50%" align="center">
      <a href="docs/assets/screenshots/04-projects-light.png"><img src="docs/assets/screenshots/04-projects-light.png" alt="OpenCowork Projects View" /></a>
      <br /><sub><b>Projects</b><br/>Scoped folders, custom instructions &amp; default permission modes</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/assets/screenshots/05-scheduled-light.png"><img src="docs/assets/screenshots/05-scheduled-light.png" alt="OpenCowork Scheduled Tasks View" /></a>
      <br /><sub><b>Scheduled Tasks &amp; File Preview</b><br/>5-field UTC cron jobs with unattended ceilings &amp; safe CSV preview</sub>
    </td>
  </tr>
</table>

### Customize, Plugins &amp; Persistent Memory
<table>
  <tr>
    <td width="50%" align="center">
      <a href="docs/assets/screenshots/06-customize-light.png"><img src="docs/assets/screenshots/06-customize-light.png" alt="OpenCowork Customize View — Plugins, 13 Tools, SKILL Scanner, and MCP Pinning" /></a>
      <br /><sub><b>Customize &amp; Context Inspector</b><br/><code>weekly-brief</code> plugin, 13-tool registry, <code>SCAN-01..06</code> &amp; pinned MCP hashes</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/assets/screenshots/07-memory-light.png"><img src="docs/assets/screenshots/07-memory-light.png" alt="OpenCowork Persistent Memory and Ephemeral Browser Inspector" /></a>
      <br /><sub><b>Memory &amp; Ephemeral Browser Inspector</b><br/>Approval-gated memory queue &amp; SSRF-guarded Chrome snapshot panel</sub>
    </td>
  </tr>
</table>

### Settings, Security &amp; Enterprise Governance
<table>
  <tr>
    <td width="50%" align="center">
      <a href="docs/assets/screenshots/08-settings-security-dark.png"><img src="docs/assets/screenshots/08-settings-security-dark.png" alt="OpenCowork Settings and Security View — Health, Evals, and Audit Ledger" /></a>
      <br /><sub><b>Settings &amp; Security (Dark)</b><br/>Live health checks, <code>27/27</code> eval harness &amp; valid hash-chained audit ledger</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/assets/screenshots/09-settings-enterprise-light.png"><img src="docs/assets/screenshots/09-settings-enterprise-light.png" alt="OpenCowork Enterprise RBAC Matrix, Virtual Token Issuer, and Sessions" /></a>
      <br /><sub><b>Enterprise Governance (Light)</b><br/>RBAC matrix, ZDR profiles, HMAC virtual token issuer &amp; SQLite WAL sessions</sub>
    </td>
  </tr>
</table>

---

## Why OpenCowork?

| Dimension | Claude Cowork (Dec 2026) | OpenCowork `v1.0.1` | Status |
| :--- | :--- | :--- | :---: |
| **Filesystem Containment** | `SharedRoot` mounted `/mnt/.virtiofs-root` rw | Zero-root-mount `bubblewrap` + subtree & `$HOME` credential dir blocks + `realpath()` guard | **Ahead** |
| **Secrets & Egress** | In-VM MITM patch for Files API | Host-only `0600` AES-256-GCM vault + Go MITM proxy stripping auth & blocking SSRF CIDRs | **Ahead** |
| **Host ↔ Sandbox RPC** | Caller-trust checks (Armadin pattern) | Server-side case-insensitive override rejection in TS, Go `vmmrpc`, & Rust broker | **Ahead** |
| **LLM Providers & Keys** | Anthropic only | Multi-key / multi-provider pools, `429`/`5xx` circuit breakers, virtual keys, hard USD caps | **Ahead** |
| **Automation Triggers** | Prompt + scheduled tasks | 5-field UTC cron + HMAC-SHA256 webhooks (`±300s`, `1 MiB`, `10k` dedup) + unattended ceiling | **Ahead** |
| **Plugins & MCP Security** | First-party plugins | Cowork-compatible `SKILL.md` + `SCAN-01`..`06` static scanner + MCP SHA-256 rug-pull pinning | **Ahead** |
| **Transcript Privacy** | World-readable child `audit.jsonl` reported | `0600` SQLite WAL + `secure_delete=ON` + `VACUUM` cascade purge | **Ahead** |
| **Browser Isolation** | Side-panel / host Chrome cookies | Ephemeral Chrome CDP profile wiped on exit + cookie denylist + DNS SSRF guard + CAPTCHA handoff | **Ahead** |
| **Sub-Agents & Memory** | Sub-agents + shared memory | Kahn DAG parallel waves, 4-tier compaction, taint contagion, approval-gated `memory_propose` | **Parity** |
| **Policy & Observability** | 3 modes + OTLP | 4-mode precedence engine + plain-English cards + live OTLP HTTP/JSON exporter | **Parity** |
| **Deliverables & Diffs** | HTML + Docs / Slides | Line diffs, strict `connect-src 'none'` HTML artifacts, sandboxed `.docx`/`.xlsx`/`.pptx`/`.pdf` | **Parity** |
| **Native GUI Installer** | Signed desktop apps | Tested Rust Tauri v2 broker + configs; `.dmg`/`.msi`/`.AppImage` bundling pending | **Pending** |

Full scorecard: [37-cowork-parity-scorecard.md](docs/08-delivery-and-adrs/37-cowork-parity-scorecard.md) · Product deep dive: [PRODUCT-OVERVIEW.md](docs/00-overview/PRODUCT-OVERVIEW.md)

---

## Architecture

```mermaid
flowchart TB
    UI["Web UI (apps/web/index.html)<br/>or CLI (apps/cli/src/main.ts)"]
    RUST["Tauri v2 Rust Broker<br/>#![forbid(unsafe_code)] IPC allowlist"]
    SRV["Loopback Control Plane (apps/cli/src/server.ts)<br/>Bearer auth · Host + Origin checks · CSP"]

    subgraph Host["Host-Only Trusted Plane (Secrets Never Leave)"]
        VAULT["Credential Vault<br/>0600 AES-256-GCM · scrypt"]
        ROUTER["Multi-Key LLM Router<br/>Failover · Breakers · USD Caps"]
        AGENT["Agent Core<br/>9 Tools · DAG Sub-Agents · Memory · PI Defense · Policy"]
        EXT["MCP Broker & Plugin SDK<br/>SHA-256 Pinning · SCAN-01..06"]
        TRIG["Trigger Bus<br/>Cron · HMAC Webhooks"]
        AUD["Audit & OTLP<br/>0600 SQLite WAL · Scrubber"]
        BRW["Ephemeral Chrome CDP<br/>Temp Profile · SSRF Guard"]
        PROXY["Go Capability Egress Proxy<br/>In-RAM ECDSA CA · Auth Strip · SSRF Block"]
    end

    subgraph Sbx["Isolated Execution Plane (Zero Host Root Mount)"]
        BWRAP["Tier 1: bubblewrap<br/>--unshare-all · ro/rw/rw-no-delete"]
        DOCKER["Tier 1.5: Hardened DockerDriver"]
        VMM["Tier 2 (Configs + RPC):<br/>Firecracker · VZ · HCS (vmmrpc)"]
    end

    UI --> SRV
    RUST --> SRV
    SRV --> VAULT & ROUTER & AGENT & EXT & TRIG & AUD & BRW
    AGENT --> BWRAP & DOCKER & VMM
    BWRAP -. "0600 UDS ProxyBridge" .-> PROXY
    PROXY --> VAULT
```

---

## Core Capabilities

- **Zero-Root-Mount Sandboxing (`packages/sandbox-drivers`)** — Tier 1 `bubblewrap` fails closed if missing; blocks `/`, `/etc`, `/root`, `/proc`, `/sys`, `/dev`, `/boot`, `/usr`, `/sbin`, `/bin` subtrees plus `$HOME/.ssh`, `.aws`, `.gnupg`, `.kube`, `.config/gcloud`, `.docker`, null bytes, and symlink escapes via `realpath()`.
- **Host-Only Credential Injection (`packages/credential-vault` + `packages/egress-proxy`)** — Sandboxes never see raw API keys. Configs use `secret_ref://env/...` or `secret_ref://vault/...`. The Go MITM proxy strips sandbox-supplied `Authorization` / `Cookie` / `X-Api-Key` headers and injects real host keys only on the outbound leg, while enforcing host/port/method/path rules and SSRF CIDR blocks.
- **Multi-Key LLM Routing (`packages/llm-router`)** — Supports `anthropic` and `openai-compatible` endpoints (OpenRouter, Gemini compat, Ollama, vLLM, etc.) with `round-robin`, `least-used`, `weighted`, and `priority-failover` strategies, `429`/`5xx`/`401`/`402` circuit breakers, virtual session keys (`ocw_vk_*`), and hard USD/step caps.
- **Agent Core & Office Deliverables (`packages/agent-core`)** — OODA loop, Kahn DAG parallel sub-agent orchestration, 4-tier context compaction with taint contagion, heuristic prompt-injection classifier + CSPRNG `CanaryGuard`, 4-mode precedence policy engine, unified diffs, CSP-locked HTML artifacts, and sandboxed `.docx`/`.xlsx`/`.pptx`/`.pdf` generation inside `bubblewrap`.
- **Ephemeral Browser Engine (`packages/browser-engine`)** — Launches Chrome/Chromium with a fresh temporary `--user-data-dir`, blocks banking/email/SSO cookie imports, validates target IPs via DNS (blocking metadata, RFC1918, loopback, and hex IPv4-mapped IPv6), detects CAPTCHA challenges for manual handoff, and kills the full process tree + wipes the profile on exit.
- **Plugin & MCP Supply-Chain Defense (`packages/plugin-sdk`, `packages/mcp-broker`)** — Validates Cowork-compatible plugins (`plugins/weekly-brief`), statically scans `SKILL.md` (`SCAN-01`..`06`), and pins canonical MCP tool-schema SHA-256 hashes to catch rug pulls.
- **Event-Driven Automation (`packages/trigger-bus`)** — 5-field UTC cron schedules and HMAC-SHA256 webhooks (`±300s` replay protection, `1 MiB` payload limit, `10,000`-entry dedup cap) capped by an unattended permission ceiling.
- **Hardened Control Plane & Web UI (`apps/cli/src/server.ts`, `apps/web/index.html`)** — Loopback-only server with constant-time Bearer auth, `Host` (DNS rebinding) & `Origin` validation, strict CSP, HTML-escaped rendering, and live panels for every subsystem.

---

## Module Status

All **8 spec modules** (plus Module 0 foundations) have working, tested code in the repo. Four are complete and four have clear enterprise/native follow-up items:

| Module | Scope | Status |
| :--- | :--- | :---: |
| **M0 — Overview & Foundations** (`01`–`03`) | Vision, glossary, architecture, `PRODUCT-OVERVIEW.md` | **Done** |
| **M1 — Core Runtime & Agent Loop** (`04`–`07`) | OODA loop, DAG sub-agents, 4-tier memory, `0600` SQLite WAL + cascade purge | **Done** |
| **M2 — Sandboxing & Containment** (`08`–`12`) | `bubblewrap`, `DockerDriver`, `path-guard`, UDS bridge, Go `vmmrpc`, MicroVM configs *(seccomp-BPF & live KVM boot pending)* | **Core Done** |
| **M3 — Networking & Multi-Key** (`13`–`16`) | Go MITM proxy, AES-256-GCM vault, multi-key router, virtual keys & USD caps | **Done** |
| **M4 — Extensibility** (`17`–`20`) | MCP pinning, `SKILL.md` scanner, `weekly-brief` plugin, **9/13** built-in tools *(4 tools, signing & `schemas/` pending)* | **Core Done** |
| **M5 — Automation & Outputs** (`21`–`24`) | Ephemeral Chrome CDP, cron/webhooks, Office/PDF, diffs, HTML artifacts *(OS Computer Use & `fs.watch` pending)* | **Core Done** |
| **M6 — Security & Ops** (`25`–`28`, `38`) | Threat matrix, PI defense, 4-mode policy engine, OTLP exporter, audit report | **Done** |
| **M7 — Client & Deployment** (`29`–`32`) | Rust broker crate + Tauri configs, CLI, loopback server, Web UI *(native installers & multi-tenant K8s/OIDC pending)* | **Core Done** |
| **M8 — Delivery & Verification** (`33`–`37`) | Monorepo, CI/release workflows, ADRs, parity scorecard, 41 automated tests | **Done** |

---

## Quickstart

### Prerequisites
- **Node.js** `>= 22.12` (tested on `v22.23.5`) + **pnpm**
- **Go** `>= 1.23` (tested on `1.24.3`)
- **Rust / Cargo** (optional, for `apps/desktop/src-tauri` broker tests)
- **Linux Tier 1 sandbox:** `bubblewrap` and `socat`
- **Optional:** `google-chrome` / `chromium` (ephemeral browser), `python3` (Office/PDF generation)

### Clone, Test & Run

```bash
git clone https://github.com/Qenovra-ai/open-cowork.git
cd open-cowork

# Build Go egress proxy and run ALL Go (-race), Rust, and Node 22 red-team suites
pnpm run test

# Verify local environment and live bubblewrap containment invariants
pnpm run doctor
pnpm run sandbox:verify

# Scaffold 0600 templates in .opencowork/
pnpm run init

# Start the hardened local Control-Plane Web UI (prints ephemeral Bearer token)
pnpm run serve
```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `pnpm run doctor` | Checks Node 22+, `bubblewrap`, Go toolchain, and compiled `egress-proxy` binary. |
| `pnpm run init` | Scaffolds `0600` workspace configuration templates under `.opencowork/`. |
| `pnpm run sandbox:verify` | Runs live `bubblewrap` isolation self-tests (`TEST-SR-01`, `TEST-SR-02`, `TEST-RPC-01`, `TEST-RO-01`). |
| `pnpm run serve` | Starts the loopback-only Control-Plane HTTP/SSE server & Web UI (`http://127.0.0.1:4173`). |
| `pnpm run cli keys status` | Inspects configured multi-key pools without exposing raw secrets. |
| `pnpm run cli eval` | Runs the deterministic adversarial security eval suite (PI, quarantine, policy). |
| `pnpm run cli plugin scan <dir>` | Validates a Cowork-compatible plugin and runs `SCAN-01`..`06` on `SKILL.md`. |
| `pnpm run cli plugin keygen --out <dir>` | Generates an Ed25519 signing keypair and prints its SHA-256 fingerprint. |
| `pnpm run cli plugin sign <dir> --key <priv> --pub <pub>` | Signs all plugin files into `plugin.sig.json` using Ed25519. |
| `pnpm run cli plugin verify <dir> [--trust <fp>]` | Verifies Ed25519 signature, file hashes, and optional trusted signer fingerprint. |
| `pnpm run cli mcp hash <tools.json>` | Computes the canonical SHA-256 hash used to pin MCP tool schemas. |
| `pnpm run cli mcp probe <cmd> [args...] [--pin <hash>] [--bwrap]` | Connects to a live stdio MCP server via JSON-RPC 2.0, prints schema hash, and enforces optional `--pin`. |
| `pnpm run cli ledger verify [--db <path>]` | Verifies the persistent `0600` SQLite SHA-256 hash-chained audit ledger offline. |
| `pnpm run cli memory list\|search <query> [--db <path>]` | Lists or searches approval-gated persistent long-term memory entries. |
| `pnpm run cli run --policy <file>` | Runs an agent task with automatic Go capability proxy launch. |
| `pnpm run cli session ...` | Manages stored `0600` SQLite sessions and cascade deletion. |

### Example `pools.json` (Multi-Key Failover)

```json
[
  {
    "name": "reasoning",
    "strategy": "priority-failover",
    "keys": [
      {
        "id": "anthropic_primary",
        "provider": "anthropic",
        "baseUrl": "https://api.anthropic.com",
        "model": "claude-sonnet-4-6",
        "secretRef": "secret_ref://env/ANTHROPIC_API_KEY",
        "dailyBudgetUsd": 5.0
      },
      {
        "id": "openrouter_backup",
        "provider": "openai-compatible",
        "baseUrl": "https://openrouter.ai/api",
        "model": "anthropic/claude-sonnet-4.6",
        "secretRef": "secret_ref://env/OPENROUTER_API_KEY"
      }
    ]
  }
]
```

---

## Verification & Security Audit

`v1.0.1` remediated **10 findings (`SEC-01`–`SEC-10`: `5 HIGH`, `5 MEDIUM`)**, `v2.0.0` delivered 13/13 tools + SSE streaming + styled Office/PDF, `v3.0.0` added Dual-LLM quarantine, deep PI defense, RBAC/tokens, Ed25519 signing, evals & seccomp/Docker/K8s manifests, and `v4.0.0` adds a real sandboxed MCP stdio JSON-RPC 2.0 client, durable SQLite hash-chained audit ledger, approval-gated persistent memory, runtime TriggerScheduler, and LRU token-bucket rate limiting.

| Check | Result |
| :--- | :--- |
| `go vet ./...` | Clean |
| `cargo clippy --all-targets -- -D warnings` | Clean |
| `pnpm run test:proxy` (`go test -v -race ./...`) | Run `pnpm run test` to verify locally |
| `pnpm run test:rust` (`cargo test`) | Run `pnpm run test` to verify locally |
| `pnpm run test:redteam` (Node 22) | Includes `v100`, `v200-cowork`, `v300-enterprise`, `v400-platform`, `audit-fixes`, `parity`, `windows-stack` |
| CLI gates (`doctor`, `sandbox:verify`, `eval`, `plugin scan`, `mcp probe`, `ledger verify`) | All enforced |

Read the full report: [38-security-audit-report.md](docs/06-security-and-ops/38-security-audit-report.md) · Disclosure policy: [SECURITY.md](SECURITY.md)

---

## Repository Structure

```text
open-cowork/
├── apps/
│   ├── cli/                   # CLI entrypoint & loopback HTTP/SSE Control Plane server
│   ├── desktop/src-tauri/     # #![forbid(unsafe_code)] Rust host broker + Tauri v2 configs
│   └── web/index.html         # Single-file zero-build Control Plane Web UI
├── deploy/                    # Hardened seccomp-BPF, docker-compose.yml & K8s NetworkPolicy
├── packages/
│   ├── agent-core/            # 13 tools, DAG sub-agents, PI v3, Dual-LLM quarantine, checkpoints, evals
│   ├── audit-otlp/            # 0600 SQLite WAL store, cascade purge & live OTLP HTTP/JSON exporter
│   ├── browser-engine/        # Ephemeral Chrome/Chromium CDP engine with SSRF & redirect guards
│   ├── credential-vault/      # Host-only encrypted secret store (secret_ref://) & scrubber
│   ├── egress-proxy/          # Go 1.24 MITM capability proxy (SSE streaming) & framed vmmrpc
│   ├── enterprise/            # RBAC, HMAC-SHA256 virtual tokens, hash-chained AuditLedger & ZDR profiles
│   ├── llm-router/            # Multi-key pools, streaming, caching, vision, breakers & virtual keys
│   ├── mcp-broker/            # Canonical MCP tool-schema SHA-256 rug-pull pinning
│   ├── plugin-sdk/            # Cowork-compatible plugin validator, scanner & Ed25519 signing
│   ├── sandbox-drivers/       # bubblewrap, Windows WSL2/NTFS guard, ProxyBridge, Docker & MicroVM
│   └── trigger-bus/           # 5-field UTC cron, fs.watch & HMAC-SHA256 webhooks
├── plugins/weekly-brief/      # Sample Cowork-compatible plugin
├── schemas/                   # JSON Schema Draft 2020-12 definitions
├── scripts/                   # build-sidecar.mjs, package-desktop.mjs, install-service.sh
├── tests/redteam/             # Node 22 adversarial & regression test suite
└── docs/                      # Engineering spec, parity scorecard, audit & product overview
```

---

## Documentation Hub

- [Master Specification Index (`docs/README.md`)](docs/README.md)
- [Product Overview & Honest Limitations (`PRODUCT-OVERVIEW.md`)](docs/00-overview/PRODUCT-OVERVIEW.md)
- [Cowork Parity Scorecard (`OCW-037`)](docs/08-delivery-and-adrs/37-cowork-parity-scorecard.md)
- [Security Audit Report (`OCW-038`)](docs/06-security-and-ops/38-security-audit-report.md)
- [Changelog (`CHANGELOG.md`)](CHANGELOG.md) · [Contributing (`CONTRIBUTING.md`)](CONTRIBUTING.md) · [Security Policy (`SECURITY.md`)](SECURITY.md)

---

## License

Licensed under the [Apache License 2.0](LICENSE).
