---
id: OCW-037
title: Head-to-Head Parity Scorecard — OpenCowork vs. Claude Cowork
status: Approved Draft
version: 1.0.0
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

# 37 — Head-to-Head Parity Scorecard (OpenCowork `v0.7.0-alpha` vs. Claude Cowork)

This document tracks **brutally honest, test-verified parity** between OpenCowork and Claude Cowork (December 2026) across 14 core dimensions. Claims count only when backed by executable code and passing CI tests.

## 1. Scorecard Summary (`v0.4.0-alpha` → `v0.7.0-alpha`)

| Metric | `v0.4.0-alpha` | `v0.7.0-alpha` |
| :--- | :---: | :---: |
| **Dimensions Ahead of Claude Cowork** | 4 | **7** |
| **Dimensions at Parity** | 0 | **4** |
| **Dimensions Still Trailing** | 10 | **3** |
| **Passing Automated Tests** | 16 Node + 2 Go | **22 Node + 2 Go** |

## 2. Dimension-by-Dimension Comparison

| # | Dimension | Claude Cowork (Dec 2026) | OpenCowork `v0.7.0-alpha` | Status | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **Local Filesystem Containment** | `SharedRoot` mounted `/mnt/.virtiofs-root` rw | Zero-root-mount `bwrap`, `realpath()`, `ro`/`rw`/`rw-no-delete` | **AHEAD** | `TEST-SR-01`, `TEST-SR-02`, `TEST-SR-03` |
| 2 | **Credential & Egress Protection** | In-VM MITM patch for Files API | Host-only `0600` Vault + Go proxy stripping auth + SSRF CIDRs | **AHEAD** | `TestPX01`, `TestPX02`, `TEST-BRIDGE-01` |
| 3 | **Host↔Sandbox RPC Authz** | Authenticode caller check only (Armadin) | Server-computed params; forbids `isResume`/`user`/`allowedDomains`/`mounts` | **AHEAD** | `TEST-RPC-01` |
| 4 | **Multi-Key & Model Agnosticism** | Anthropic only | Pools, `429`/`5xx` circuit breakers, virtual keys, hard USD caps | **AHEAD** | `TEST-KEY-01` |
| 5 | **Event-Driven Triggers** | Prompt + scheduled tasks (Dispatch retired) | 5-field cron + HMAC-SHA256 webhooks (`±300s`, idempotency) + unattended cap | **AHEAD** | `TEST-CRON-01`, `TEST-TRIG-01` |
| 6 | **Plugin / MCP Supply Chain** | First-party plugins; local MCP moved to host | Cowork-compatible format + `SCAN-01..06` + SHA-256 rug-pull pinning + `bwrap` wrap | **AHEAD** | `TEST-MCP-01`, `TEST-SCAN-01`, `TEST-PLUG-01` |
| 7 | **Transcript Privacy & Purge** | World-readable child `audit.jsonl` reported | `0600` SQLite WAL + `secure_delete=ON` + `VACUUM` cascade purge | **AHEAD** | `TEST-AUD-01` |
| 8 | **Sub-Agent Orchestration** | Specialized sub-agents | Kahn DAG parallel waves, budget attenuation, `untrusted_data` returns | **PARITY** | `TEST-SUB-01` |
| 9 | **Memory & Context Compaction** | Shared Chat↔Cowork memory | 4-tier compaction, taint contagion, approval-gated `memory_propose` | **PARITY** | `TEST-MEM-01`, `TEST-MEM-02` |
| 10 | **Prompt-Injection Defense** | Classifier + RL (~1% residual) | Nonce envelopes + risk classifier + CSPRNG `CanaryGuard` | **PARITY** | `TEST-PI-01` |
| 11 | **Permissions & Live OTLP** | 3 modes + org policy + OTLP export | 4-mode precedence engine + plain-English cards + live OTLP HTTP/JSON exporter | **PARITY** | `TEST-POL-01`, `TEST-OTLP-01` |
| 12 | **Artifacts & Diff Preview** | Live HTML + Docs/Slides/Design | Line diffs + strict `connect-src 'none'` sandboxed HTML; missing DOCX/PPTX/XLSX gen | **TRAILING** (partial) | `TEST-ART-01` |
| 13 | **Browser Automation** | Built-in side-panel browser + Chrome MCP | Not yet bundled (needs containerized Playwright runner) | **TRAILING** | Planned Loop 4 |
| 14 | **Desktop Shell & Tier 2 MicroVM** | macOS/Win/Linux app + cloud VMs | Local hardened Web UI (`opencowork serve`); needs Tauri v2 + Firecracker/VZ | **TRAILING** | Planned Loops 5–6 |

## 3. Continuous Rebuild Loop Plan (Closing the Final 3 Gaps)

```mermaid
flowchart LR
    L1["Loop 1 (Done)\nSub-Agents, Memory,\nPI Defense"] --> L2["Loop 2 (Done)\nPolicy Engine, OTLP,\nArtifacts & Diffs"]
    L2 --> L3["Loop 3 (Done)\nServer APIs, Scorecard,\n22 Red-Team Tests"]
    L3 --> L4["Loop 4 (Next)\nContainerized Playwright\n& DOCX/XLSX/PPTX Tools"]
    L4 --> L5["Loop 5\nTauri v2 Native Desktop\n+ Live Chat/Diff UI"]
    L5 --> L6["Loop 6\nTier 2 MicroVM Backends\n(Firecracker / VZ / HCS)"]
```
