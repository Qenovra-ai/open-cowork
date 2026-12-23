# OpenCowork `v1.0.1` — Product Overview (For External Review & Iteration)

- **Repository:** https://github.com/Qenovra-ai/open-cowork (`Apache-2.0`, public)
- **Current Release:** `v1.0.1` (commit `92f7dd8` on `main`, tags `v1.0.0` and `v1.0.1`)
- **Scale:** `101` tracked files · `39` spec/architecture/audit markdown docs under `docs/` · `8,453` lines of source code (`.ts`, `.go`, `.rs`, `.py`, `.html`, `.sh`)
- **Dependency Footprint:** **0 external npm deps**, **0 external Go deps**, **0 external Rust crates** (Node.js 22 built-ins `--experimental-strip-types` + `node:sqlite` + `WebSocket`, Go 1.24 stdlib, Rust stdlib, Python 3.12 stdlib)
- **Mission:** Open-source, model-agnostic, multi-key hardened alternative to **Claude Cowork** engineered to eliminate its documented security, vendor-lock-in, credential-exposure, and extensibility limitations.

> **How to use this file:** Share it directly with external AI models, security auditors, or prospective contributors to critique architecture, spot edge-case bypasses, and prioritize the `v1.1` / `v2.0` roadmap.

---

## 1. Architecture Overview

```text
Web UI (apps/web/index.html) / CLI (apps/cli/src/main.ts) / Tauri v2 Rust Broker (lib.rs)
                                │ (Bearer auth, Origin+Host checks, CSP, IPC allowlist)
                                ▼
Local Control Plane (apps/cli/src/server.ts — loopback-only, zero host shell exposure)
   ├── Credential Vault (packages/credential-vault — 0600 AES-256-GCM, scrypt N=16384 r=8 p=1)
   ├── Multi-Key LLM Router (packages/llm-router — pools, 429/5xx failover, breakers, USD caps)
   ├── Agent Core (packages/agent-core — 9 tools, DAG sub-agents, memory, PI defense, policy, Office/PDF, diffs)
   ├── Trigger Bus (packages/trigger-bus — 5-field UTC cron, HMAC-SHA256 webhooks, unattended ceiling)
   ├── MCP Broker & Plugin SDK (packages/mcp-broker, packages/plugin-sdk — SCAN-01..06, SHA-256 pinning)
   ├── Audit & OTLP (packages/audit-otlp — 0600 SQLite WAL, secure_delete=ON, secret scrubber, OTLP HTTP/JSON)
   └── Ephemeral Browser Engine (packages/browser-engine — temp-profile Chrome CDP, SSRF guard, CAPTCHA handoff)
                                │
             ┌──────────────────┴──────────────────┐
             ▼                                     ▼
Host Egress Proxy (Go, MITM CA in-RAM)     Sandboxed Execution (packages/sandbox-drivers)
  - Strips attacker Authorization/Cookie     - Tier 1: bubblewrap (--unshare-all, zero root mount)
  - Injects host secret_ref:// keys ONLY     - Tier 1.5: hardened DockerDriver
  - Blocks SSRF CIDRs & path traversal       - Tier 2 (configs + RPC): Firecracker / VZ / HCS
  - 0600 Unix-domain socket relay (ProxyBridge) + Go framed internal/vmmrpc ([4-byte len][JSON])
```

---

## 2. Spec Module Implementation Status (Modules 0–8 — Honest Breakdown)

OpenCowork's spec defines **Module 0 (Foundations)** plus **8 implementation modules (Modules 1–8)**. Every module has working code and tests in `v1.0.1`, though several enterprise/platform sub-specs remain **partial** or **config-only**.

| Module | Spec Docs | Status | Implemented in Code | Not Yet Implemented / Partial |
| :--- | :--- | :---: | :--- | :--- |
| **Module 0:** Overview & Foundations | `README.md`, `01`–`03` | **Done** | Architecture, threat/req taxonomy, docs & `PRODUCT-OVERVIEW.md` | — |
| **Module 1:** Core Runtime & Agent Loop | `04`–`07` | **Done** | Agent OODA loop (`agent-core/src/index.ts`), Kahn DAG parallel sub-agents (`subagents.ts`), 4-tier memory compaction + taint contagion + `memory_propose` (`memory.ts`), `0600` SQLite WAL + `secure_delete=ON` + `VACUUM` cascade purge (`audit-otlp/src/index.ts`) | Streaming token-by-token UI loop & persistent mid-run checkpoint resume across restarts |
| **Module 2:** Sandboxing & Containment | `08`–`12` | **Partial (Core Done)** | `SandboxDriver` contract, Tier 1 fail-closed `bubblewrap` (`bwrap-driver.ts`), Tier 1.5 hardened `DockerDriver`, zero-root-mount + subtree + `realpath()` guard (`path-guard.ts`), `0600` UDS `ProxyBridge`, Go `internal/vmmrpc` framed protocol + override rejection, `microvm-config.ts`, `scripts/build-microvm-rootfs.sh` | Default-deny `seccomp-BPF` profile loading inside `bwrap`; live `/dev/kvm` Firecracker, macOS `VZVirtualMachine`, and Windows HCS VM boot execution |
| **Module 3:** Networking, Egress & Multi-Key | `13`–`16` | **Done** | Go MITM egress proxy with host/port/method/path rules, auth stripping, host key injection, SSRF CIDRs, `16 MiB` bounds, `60s` TLS deadlines (`proxy.go`), AES-256-GCM host vault (`credential-vault`), multi-key/multi-provider pools, `429`/`5xx` failover, circuit breakers, virtual keys & USD caps (`llm-router`) | HTTP/2 MITM & streaming SSE passthrough (currently HTTP/1.1 buffered with `Connection: close`) |
| **Module 4:** Extensibility (MCP, Plugins, Skills, Tools) | `17`–`20` | **Partial (Core Done)** | Host MCP broker with canonical SHA-256 rug-pull pinning (`mcp-broker`), Cowork-compatible plugin validator + `SKILL.md` static scanner `SCAN-01`..`06` (`plugin-sdk`), sample plugin `plugins/weekly-brief`, **9/13** built-in tools (`read_file`, `write_file`, `edit_file`, `delete_file`, `glob`, `grep`, `exec_bash`, `web_fetch`, `memory_propose`) | Remaining 4 built-in tools from `OCW-020`, cryptographic plugin signing & remote registry, standalone JSON Schema files in `schemas/` |
| **Module 5:** Browser, Computer Use, Triggers & Outputs | `21`–`24` | **Partial (Core Done)** | Ephemeral headless Chrome CDP engine with cookie denylist, CAPTCHA handoff, DNS-resolving SSRF guard & process-group wipe (`browser-engine`), 5-field UTC cron + HMAC-SHA256 webhooks (`±300s`, `1 MiB`, `10k` dedup) + unattended ceiling (`trigger-bus`), sandboxed `.docx`/`.xlsx`/`.pptx`/`.pdf` generator (`office.ts` + `office_gen.py`), line diffs + strict CSP HTML artifacts (`artifacts.ts`) | OS-level Computer Use host bridge (`OCW-022`), `fs.watch` & inbound email/chat trigger bridges (`OCW-023`), rich visual Office/PDF layout (charts/themes/formulas) |
| **Module 6:** Security, Governance & Observability | `25`–`28`, `38` | **Done** | Threat matrix, nonce trust envelopes + heuristic PI risk classifier + CSPRNG `CanaryGuard` (`pi-defense.ts`), 4-mode precedence policy engine + plain-English cards (`policy-engine.ts`), live OTLP HTTP/JSON exporter with secret redaction (`otlp.ts`), full `v1.0.1` security audit report (`38-security-audit-report.md`) | Dual-LLM quarantine runtime & OTLP protobuf/gRPC transport; labeled adversarial PI eval corpus |
| **Module 7:** Client, Headless Daemon & Deployment | `29`–`32` | **Partial (Core Done)** | `#![forbid(unsafe_code)]` Rust host broker crate + `tauri.conf.json` (`apps/desktop/src-tauri`), CLI (`init`, `doctor`, `sandbox verify`, `plugin scan`, `mcp hash`, `serve`) + loopback HTTP/SSE Control Plane (`apps/cli`), unified single-file Web UI (`apps/web/index.html`) | Full Tauri webview↔Rust↔sidecar command bindings & signed OS installers; `systemd`/`launchd` unit templates; Docker Compose/K8s, OIDC/SCIM/RBAC multi-tenant enterprise server (`OCW-031`) |
| **Module 8:** Delivery, Testing & ADRs | `33`–`37` | **Done** | Monorepo layout, CI & release workflows (`.github/workflows/ci.yml`, `release.yml`), `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `ADRs`, parity scorecard (`37`), **33 Node + 5 Go + 3 Rust** passing automated tests | Automated agentic task-success/cost benchmarks & compiled `dist/` release artifacts on npm/GitHub Releases |

**Summary:** **4 full modules done** (`M1`, `M3`, `M6`, `M8` + `M0` foundations) and **4 core-implemented / partially-complete modules** (`M2`, `M4`, `M5`, `M7`) — meaning every core runtime, sandbox, proxy, multi-key, plugin, browser, Office/PDF, trigger, policy, OTLP, CLI, Web UI, and Rust broker capability works and passes tests today, while OS-native installers, live KVM MicroVM execution, Computer Use, 4 extra tools, and multi-tenant enterprise deployment remain roadmap items.

---

## 3. Verified Security & Test Baseline (`v1.0.1`)

- **Audit Remediation (`OCW-038` / `SEC-01`–`SEC-10`):**
  - `SEC-01` [HIGH]: DOM XSS escaping + delegated event handling in `apps/web/index.html`.
  - `SEC-02` [HIGH]: DNS-resolving SSRF guard in `packages/browser-engine` (incl. hex IPv4-mapped IPv6 `::ffff:a9fe:a9fe`).
  - `SEC-03` [HIGH]: Go proxy `matchPath()` traversal & encoded-separator rejection (`..`, `%2e%2e`, `%2f`, `\`).
  - `SEC-04` [HIGH]: Subtree + `$HOME` credential dir mount blocking across both TypeScript (`path-guard.ts`) and Rust (`lib.rs`).
  - `SEC-05` [HIGH]: Eliminated format interpolation in Python Office runner (`office.ts`).
  - `SEC-06` [MEDIUM]: DNS-rebinding `Host` header check, safe `decodeURIComponent`, clean `400`/`403`/`413` codes in `server.ts`.
  - `SEC-07` [MEDIUM]: CA cache cap (`256`), `MaxHeaderBytes` (`1 MiB`), `60s` TLS deadlines, `outReq.Host` sync, `16 MiB` bounded binary-safe `bytes.Buffer` writer in `proxy.go`.
  - `SEC-08` [MEDIUM]: Case-insensitive forbidden RPC override checks across TS, Go, and Rust.
  - `SEC-09` [MEDIUM]: Atomic `0600` temp+rename vault save, explicit `scrypt` params (`N=16384, r=8, p=1`), sanitized decrypt errors.
  - `SEC-10` [MEDIUM]: `1 MiB` body cap & `10,000`-entry FIFO dedup cap in `WebhookGate`.
  - Plus reliability fix for parallel Chrome teardown `ENOTEMPTY` race (detached process-group kill + retry wipe).
- **Test Results:** `go vet` clean · `cargo clippy -- -D warnings` clean · Go `-race` **5/5 PASS** · Rust `cargo test` **3/3 PASS** · Node 22 red-team **33/33 PASS** · CLI `doctor` 4/4, `sandbox verify` 4/4, `plugin scan` clean, `mcp hash` verified.

---

## 4. Parity Snapshot vs. Claude Cowork (Dec 2026)

- **Ahead (8):** Zero-root-mount FS containment; host-only vault + auth-stripping Go proxy; server-side RPC override rejection across TS/Go/Rust; multi-key/multi-model routing + USD caps; event-driven cron + HMAC webhooks; `SKILL.md` scanner + MCP SHA-256 pinning; `0600` SQLite WAL cascade-purge transcripts; ephemeral Chrome defaults + cookie denylist + CAPTCHA handoff.
- **Parity (5):** Parallel DAG sub-agents; 4-tier memory compaction + taint contagion; PI classifier + nonce envelopes + CSPRNG canaries; 4-mode policy engine + live OTLP; unified diffs + CSP HTML artifacts + sandboxed `.docx`/`.xlsx`/`.pptx`/`.pdf`.
- **Trailing / Platform Packaging (1):** Signed native macOS/Windows/Linux desktop installers and live `/dev/kvm` MicroVM boot verification.

---

## 5. Honest Known Limitations & Weak Spots

1. **Zero-dep trade-off vs. output richness:** Minimal valid `.docx`/`.xlsx`/`.pptx`/`.pdf` output (no charts, themes, complex formulas, or layout engine).
2. **Real multi-turn LLM UX not yet battle-tested:** No streaming chat UI, interactive mid-task approval cards, multimodal screenshot loops, or prompt caching yet.
3. **Browser redirect/subresource DNS rebinding & `--no-sandbox`:** Pre-launch DNS check does not intercept Chrome redirects/subresources unless routed through the Go egress proxy; containers without userns support still use `--no-sandbox`.
4. **Go proxy streaming:** HTTP/1.1 buffered `Connection: close` with `16 MiB` cap; no HTTP/2 MITM or SSE streaming passthrough yet.
5. **Single-user local server:** No enterprise RBAC, OIDC/SCIM, remote worker pool, or signed plugin marketplace yet.
6. **Desktop GUI wiring:** Rust broker crate is tested, but full Tauri webview↔Rust↔sidecar bindings and native OS builds are still pending.
7. **Node `--experimental-strip-types`:** No compiled `dist/` bundle or published npm package yet.
8. **Heuristic PI defense:** Regex/scoring + nonce envelopes + canaries do not stop sophisticated semantic/indirect prompt injections.
9. **No automated agentic evals:** Missing benchmark suite measuring task success, cost-per-task, and injection resistance across models.
10. **No desktop Computer Use:** Intentionally excluded in unattended mode; no OS accessibility/click loop exists yet.

---

## 6. High-Value Questions for External AI Review

1. **Security:** Where are the biggest remaining bypasses across `bubblewrap` → `0600` UDS relay → Go MITM proxy → Chrome CDP (redirect DNS rebinding, `--no-sandbox`, HTTP smuggling, `Connection: close` truncation)?
2. **Product & DX:** What are the top 5 highest-leverage features needed so non-technical users pick OpenCowork over Claude Cowork?
3. **Zero-Dep Strategy:** Where is zero-dependencies hurting quality/security, and which minimal dependencies are worth adopting?
4. **Tier 2 MicroVMs:** What is the cleanest cross-platform abstraction to ship real Firecracker, `VZVirtualMachine`, and HCS backends behind `internal/vmmrpc`?
5. **Evals & Reliability:** How should we build a cheap, reproducible multi-model task & adversarial prompt-injection eval suite using `llm-router`?
6. **Positioning:** Should OpenCowork target **individual power users**, **BYOK/on-prem enterprises**, or **plugin/MCP authors** first?
