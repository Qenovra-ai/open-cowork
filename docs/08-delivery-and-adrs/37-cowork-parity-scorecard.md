---
id: OCW-037
title: Head-to-Head Parity Scorecard — OpenCowork vs. Claude Cowork
status: Approved Draft
version: 2.0.0
module: 08-delivery-and-adrs
owner: CTO & Product Engineering
dependencies:
  - OCW-001
  - OCW-025
  - OCW-034
  - OCW-035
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
  - REQ-ARCH-001
  - REQ-ARCH-002
  - REQ-KEY-001
---

# 37 — Head-to-Head Parity Scorecard (OpenCowork `v1.0.0-rc.1` vs. Claude Cowork)

This document tracks **brutally honest, test-verified parity** between OpenCowork and Claude Cowork (December 2026) across 14 core dimensions. Claims count only when backed by executable code and passing CI tests.

## 1. Scorecard Progression (`v0.4.0-alpha` → `v0.7.0-alpha` → `v1.0.0-rc.1`)

| Metric | `v0.4.0-alpha` | `v0.7.0-alpha` | `v1.0.0-rc.1` |
| :--- | :---: | :---: | :---: |
| **Dimensions Ahead of Claude Cowork** | 4 | 7 | **8** |
| **Dimensions at Parity** | 0 | 4 | **5** |
| **Dimensions Still Requiring Platform Packaging** | 10 | 3 | **1** |
| **Verified Automated Tests** | 16 Node + 2 Go | 22 Node + 2 Go | **25 Node + 3 Go + 3 Rust** |

## 2. Dimension-by-Dimension Comparison (`v1.0.0-rc.1`)

| # | Dimension | Claude Cowork (Dec 2026) | OpenCowork `v1.0.0-rc.1` | Status | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **Local Filesystem Containment** | `SharedRoot` mounted `/mnt/.virtiofs-root` rw | Zero-root-mount `bwrap` + hardened `DockerDriver` + `realpath()` + `ro`/`rw`/`rw-no-delete` | **AHEAD** | `TEST-SR-01..03`, `TEST-DKR-01` |
| 2 | **Credential & Egress Protection** | In-VM MITM patch for Files API | Host-only `0600` Vault + Go proxy stripping auth + SSRF CIDRs + `0600` UDS relay | **AHEAD** | `TestPX01`, `TestPX02`, `TEST-BRIDGE-01` |
| 3 | **Host↔Sandbox RPC Authz** | Authenticode caller check only (Armadin) | Server-computed params in TS, Go `vmmrpc`, AND `#![forbid(unsafe_code)]` Rust broker | **AHEAD** | `TEST-RPC-01`, `TestRPC01`, `cargo test` |
| 4 | **Multi-Key & Model Agnosticism** | Anthropic only | Pools, `429`/`5xx` circuit breakers, virtual keys, hard USD caps | **AHEAD** | `TEST-KEY-01` |
| 5 | **Event-Driven Triggers** | Prompt + scheduled tasks (Dispatch retired) | 5-field cron + HMAC-SHA256 webhooks (`±300s`, idempotency) + unattended cap | **AHEAD** | `TEST-CRON-01`, `TEST-TRIG-01` |
| 6 | **Plugin / MCP Supply Chain** | First-party plugins; local MCP moved to host | Cowork-compatible format + `SCAN-01..06` + SHA-256 rug-pull pinning + `bwrap` wrap | **AHEAD** | `TEST-MCP-01`, `TEST-SCAN-01`, `TEST-PLUG-01` |
| 7 | **Transcript Privacy & Purge** | World-readable child `audit.jsonl` reported | `0600` SQLite WAL + `secure_delete=ON` + `VACUUM` cascade purge | **AHEAD** | `TEST-AUD-01` |
| 8 | **Browser Security Defaults** | Side-panel browser or host Chrome cookies | Ephemeral CDP Chrome wiped on close + banking/email/SSO cookie denylist + CAPTCHA handoff | **AHEAD** | `TEST-BRW-01` (live Chrome 158) |
| 9 | **Sub-Agent Orchestration** | Specialized sub-agents | Kahn DAG parallel waves, budget attenuation, `untrusted_data` returns | **PARITY** | `TEST-SUB-01` |
| 10 | **Memory & Context Compaction** | Shared Chat↔Cowork memory | 4-tier compaction, taint contagion, approval-gated `memory_propose` | **PARITY** | `TEST-MEM-01`, `TEST-MEM-02` |
| 11 | **Prompt-Injection Defense** | Classifier + RL (~1% residual) | Nonce envelopes + risk classifier + CSPRNG `CanaryGuard` | **PARITY** | `TEST-PI-01` |
| 12 | **Permissions & Live OTLP** | 3 modes + org policy + OTLP export | 4-mode precedence engine + plain-English cards + live OTLP HTTP/JSON exporter | **PARITY** | `TEST-POL-01`, `TEST-OTLP-01` |
| 13 | **Artifacts & Office Deliverables** | Live HTML + Docs/Slides/Design | Line diffs + strict `connect-src 'none'` HTML + sandboxed `.docx`/`.xlsx`/`.pptx`/`.pdf` | **PARITY** | `TEST-ART-01`, `TEST-OFF-01` |
| 14 | **Native GUI Installer & KVM Live Boot** | Signed macOS/Win/Linux app + cloud VMs | Tested Rust Tauri v2 broker + `tauri.conf.json` + Go `vmmrpc` + Firecracker/VZ/HCS configs; requires OS WebKit/WebView2 & `/dev/kvm` runners to ship signed installers & live MicroVM boots | **PLATFORM-PACKAGING** | `cargo test`, `TestRPC01`, `TEST-VMM-01` |

## 3. Loop Execution History

```mermaid
flowchart LR
    L1["Loops 1–3 (v0.7)\nSub-Agents, Memory, PI,\nPolicy, OTLP, Diffs"] --> L4["Loop 4 (v0.8)\nEphemeral Chrome CDP\n+ Sandboxed Office/PDF"]
    L4 --> L5["Loop 5 (v0.9)\nRust Host Broker\n+ Tauri v2 Configs"]
    L5 --> L6["Loop 6 (v1.0-rc.1)\nDockerDriver + Go vmmrpc\n+ Firecracker/VZ/HCS"]
```
