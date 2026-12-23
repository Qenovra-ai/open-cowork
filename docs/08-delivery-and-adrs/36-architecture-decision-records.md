---
id: OCW-036
title: Architecture Decision Records (ADR-001 through ADR-008)
status: Approved Draft
version: 1.0.0
module: 08-delivery-and-adrs
owner: Architecture Working Group
dependencies:
  - OCW-001
  - OCW-002
  - OCW-003
  - OCW-008
  - OCW-011
  - OCW-013
  - OCW-015
  - OCW-017
  - OCW-021
  - OCW-028
  - OCW-029
threats:
  - THREAT-01
  - THREAT-02
  - THREAT-03
  - THREAT-04
  - THREAT-06
  - THREAT-07
  - THREAT-08
  - THREAT-09
  - THREAT-10
requirements:
  - REQ-ARCH-001
  - REQ-ARCH-002
  - REQ-ARCH-003
  - REQ-KEY-001
---

# 36 — Architecture Decision Records (`ADR-001` .. `ADR-008`)

This document captures the eight foundational architectural decisions governing OpenCowork. Each ADR is normative across the entire specification suite and changes only through a formal RFC approved by the Architecture Working Group.

```mermaid
flowchart TD
    ADR1["ADR-001: Host-Loop Mode"] --> ADR3["ADR-003: Workspace-Only Mounts"]
    ADR1 --> ADR4["ADR-004: Host Capability Proxy"]
    ADR1 --> ADR7["ADR-007: Local SQLite + Live OTLP"]
    ADR2["ADR-002: Tauri v2 Desktop Shell"] --> ADR1
    ADR4 --> ADR5["ADR-005: Multi-Key LLM Router"]
    ADR1 --> ADR6["ADR-006: Ephemeral Playwright Browser"]
    ADR1 --> ADR8["ADR-008: Cowork Plugins + MCP Isolation"]
```

---

## `ADR-001`: Host-Loop Mode vs. Full-VM Mode

- **Status:** Accepted
- **Date:** 2026-12-22
- **Threats / Requirements:** `THREAT-01`, `THREAT-02`, `THREAT-03`, `THREAT-07`, `REQ-ARCH-001`, `REQ-ARCH-002`

### Context
Early desktop agent architectures placed the entire LLM agent loop, tool runtime, and credential handling inside a single heavyweight VM. In practice (documented in 2026 Cowork incidents), VM startup failures froze the entire UI, local MCP servers had brittle dependencies inside guest images, guest-side credentials required complex internal MITM hacks, and host EDR/telemetry systems were blind to activity inside the opaque hypervisor process.

### Decision
OpenCowork `MUST` run the **agent orchestration loop (`packages/agent-core`) on the host control plane**, while strictly confining all shell execution, untrusted scripts, file processing tools, and local MCP servers inside isolated sandboxes (Tier 1 `bwrap+seccomp` or Tier 2 MicroVMs).

### Alternatives Considered

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Host-Loop Mode (Chosen)** | UI stays responsive if VM fails; secrets never enter guest; live host-broker OTLP telemetry; clean local MCP wrapping | Host runtime parses untrusted tool outputs (mitigated by strict `zod` schemas, `untrusted_data` trust envelopes, and zero unsandboxed `exec`) |
| **Full-VM Mode** | Agent loop state isolated in guest RAM | Hypervisor EDR blindness (`THREAT-07`); brittle guest MCP dependencies; VM boot failure freezes UX |

### Consequences
- **Positive:** Eliminates VM startup UX freezes, guarantees zero-leak credential isolation, and provides real-time host EDR/OTLP visibility.
- **Negative:** A parser vulnerability in host-side JSON/RPC handling could impact the host process.
- **Mitigations:** Memory-safe Rust IPC broker, strict `zod` validation on all RPC returns, `untrusted_data` trust envelopes, and continuous fuzzing (`OCW-034`).

### Revisit Triggers
- Hardware confidential-compute enclaves become universally fast (`< 100 ms` boot) with native host EDR attestation bridges across Linux, macOS, and Windows.

---

## `ADR-002`: Tauri v2 (Rust + Webview) vs. Electron

- **Status:** Accepted
- **Date:** 2026-12-22
- **Threats / Requirements:** `THREAT-03`, `REQ-CLI-001`, `REQ-VER-003`

### Context
OpenCowork targets everyday knowledge workers and developers on Linux, macOS, and Windows who run the coworker alongside productivity suites. Memory footprint, IPC capability enforcement, and native Rust broker safety are critical.

### Decision
OpenCowork `MUST` use **Tauri v2** (`Rust` host broker + OS-native webview running React 19/TypeScript) as the primary desktop application shell, with strict JSON capability allowlists (`OCW-029`). An Electron wrapper `MAY` be maintained only as a community parity fallback implementing the identical zero-secret sidecar boundary.

### Alternatives Considered

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Tauri v2 (Chosen)** | Small installers (`~15 MB`), low idle RSS (`<= 180 MB`), native Rust security broker, declarative per-window IPC capabilities | Minor WebKitGTK vs. WebView2 rendering differences across OSes |
| **Electron** | Consistent Chromium rendering everywhere | Heavyweight (`~150 MB+` installer, `400 MB+` idle RSS), bundled Chromium CVE patching burden, Node/C++ native glue risk |
| **Native Swift/WinUI/GTK** | Maximum OS fidelity | 3x engineering cost across macOS, Windows, and Linux |

### Consequences
- **Positive:** Meets `<= 180 MB` RSS budget; places IPC enforcement and path canonicalization inside memory-safe Rust (`#![forbid(unsafe_code)]` in broker).
- **Negative:** Linux distributions with older WebKitGTK require automated E2E visual testing.
- **Mitigations:** CI matrix across Ubuntu LTS WebKitGTK, macOS WKWebView, and Windows WebView2; documented Electron parity contract in `OCW-029`.

### Revisit Triggers
- Unresolvable WebKitGTK accessibility or compositing regressions blocking WCAG 2.2 AA compliance on Tier-1 Linux distributions.

---

## `ADR-003`: Explicit Workspace-Only Mounts (Zero Host-Root Mount)

- **Status:** Accepted
- **Date:** 2026-12-22
- **Threats / Requirements:** `THREAT-01`, `REQ-ARCH-003`, `REQ-SBX-001`

### Context
Mounting the entire host filesystem (e.g., `SharedRoot` / `/mnt/.virtiofs-root`) inside a sandbox turns any kernel, `unshare`, or symlink bug into instant full-host compromise (`~/.ssh`, cloud credentials, browser profiles, OS binaries).

### Decision
OpenCowork `MUST` prohibit host-root or unnarrowed home-directory mounts. Every sandbox session `MUST` mount **only** user-authorized workspace directories with explicit per-folder modes (`ro`, `rw-no-delete`, `rw`), verified host-side via `realpath()` and `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.

### Alternatives Considered

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Explicit Workspace-Only Mounts (Chosen)** | Neutralizes `THREAT-01` structurally; clear visual mental model (`ro`/`rw-no-delete`/`rw`) | User must pick project folders upfront or approve adding a new folder mid-session |
| **Full Host Root Mount + Denylist** | Zero onboarding friction | Fragile denylists fail against symlinks, case-folding, or newly installed credential stores |

### Consequences
- **Positive:** Even full root (`UID 0`) compromise inside a Tier 1 or Tier 2 sandbox cannot read `~/.ssh`, `~/.aws`, or `/etc` host secrets (`TEST-SR-01`).
- **Negative:** Mid-session requests to access an unmounted folder require an explicit OS file-picker grant.
- **Mitigations:** Smooth guided folder-picker UX (`OCW-032`) with persistent `rw-no-delete` default.

### Revisit Triggers
- Never for the core invariant; zero host-root mount is non-negotiable under `REQ-ARCH-003`.

---

## `ADR-004`: Host-Side Capability Proxy with Outbound Key Injection

- **Status:** Accepted
- **Date:** 2026-12-22
- **Threats / Requirements:** `THREAT-02`, `THREAT-04`, `REQ-ARCH-002`, `REQ-NET-001`

### Context
Simple domain allowlists fail when a trusted domain (e.g., `api.anthropic.com` Files API or `api.github.com`) can be abused using attacker-supplied credentials embedded in a prompt-injected `curl` command (`THREAT-02`).

### Decision
All sandbox, MCP, and browser network egress `MUST` traverse the **host-side Go Capability Proxy** (`packages/egress-proxy`), which strips any sandbox-supplied auth headers (`Authorization`, `x-api-key`, `x-goog-api-key`, `Cookie`), enforces `(session_id, domain, port, path, method)` rules, blocks private/link-local SSRF CIDRs post-DNS, and injects scoped `secret_ref://` credentials solely on the outbound leg.

### Alternatives Considered

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Host Capability Proxy + Outbound Injection (Chosen)** | Real credentials never enter sandbox; defeats attacker-key exfiltration (`TEST-PX-01`) | Selective TLS MITM CA trust required inside sandbox for path/method inspection |
| **Domain-Only Firewall / iptables** | Simple L3/L4 setup | Vulnerable to Files API / attacker-key exfiltration (`THREAT-02`) and open-redirect/path abuse |
| **Inject Env Vars into Sandbox** | Zero proxy complexity | Any prompt injection or bash command can `echo $API_KEY` and exfiltrate it |

### Consequences
- **Positive:** Eliminates secret leakage from sandboxes and blocks `GET`-authorized domains from being abused via `POST` uploads (`TEST-PX-02`).
- **Negative:** Requires injecting an ephemeral session MITM root CA into the sandbox trust store for HTTPS path/header inspection (certificate pinning domains must be explicitly allowlisted as tunnel-only without credential injection).
- **Mitigations:** Per-installation/ephemeral CA key kept exclusively in host memory; pinned endpoints never receive host credentials in `CONNECT` tunnel mode.

### Revisit Triggers
- Native OS kernel eBPF/kTLS capability proxies mature across Linux, macOS, and Windows with equivalent `(path, method)` inspection without proxy CA configuration.

---

## `ADR-005`: Model-Agnostic Multi-Key Router with Circuit Breakers

- **Status:** Accepted
- **Date:** 2026-12-22
- **Threats / Requirements:** `THREAT-02`, `REQ-KEY-001`, `REQ-KEY-003`

### Context
Locking an autonomous coworker to a single vendor or single API key creates severe reliability outages on rate limits (`429`), prevents cost optimization across sub-agents, and blocks local/air-gapped inference.

### Decision
OpenCowork `MUST` implement a **model-agnostic Multi-Key LLM Router** (`packages/llm-router`) supporting Anthropic, OpenAI-compatible, Google Gemini, OpenRouter, and local Ollama/vLLM endpoints via named **Key Pools** (`round-robin`, `least-used`, `weighted`, `priority-failover`), automatic `429`/`5xx` circuit breakers, task-tier model routing, and per-session/cron **Virtual Keys** with hard USD/token/step caps.

### Alternatives Considered

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Native Multi-Key Router + Virtual Keys (Chosen)** | Zero vendor lock-in; resilient to `429` storms; fine-grained cost attribution (`TEST-KEY-01`) | Must normalize tool-calling & streaming deltas across provider SDKs |
| **Single-Provider Adapter** | Minimal adapter code | Total failure on single key quota exhaustion; excludes local/ZDR/open-weight models |
| **Mandatory External LiteLLM Sidecar** | Broad provider catalog | Heavy Python runtime dependency inside desktop installer; weaker tight coupling with host Virtual Key & OTLP attribution |

### Consequences
- **Positive:** Seamless mixing of frontier keys, free-tier keys, and local Ollama models with guaranteed cost caps (`TEST-KEY-01`).
- **Negative:** Provider adapter matrix requires continuous contract testing as upstream APIs evolve.
- **Mitigations:** Normalized OpenAI/Anthropic/Gemini capability adapters + automated provider contract fixtures.

### Revisit Triggers
- Standardization of a single industry-wide wire protocol for tool calling, thinking blocks, and prompt caching across all major LLM providers.

---

## `ADR-006`: Ephemeral Containerized Playwright Browser Default

- **Status:** Accepted
- **Date:** 2026-12-22
- **Threats / Requirements:** `THREAT-04`, `THREAT-10`, `REQ-AUT-001`

### Context
Automating the user's primary desktop browser exposes active banking, corporate SSO, email, and cloud-console sessions directly to indirect prompt injection (`THREAT-10`).

### Decision
Browser automation `MUST` default to an **ephemeral, isolated containerized Playwright/Chromium instance** (`OCW-021`) with a clean temporary profile, a11y-tree DOM extraction, capability-proxy egress, and automatic profile wipe at session end. Importing host browser cookies `MUST` be explicitly opt-in per-domain and forcibly disabled under `hipaa-zdr` compliance profiles.

### Alternatives Considered

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Ephemeral Containerized Playwright (Chosen)** | Zero exposure of personal host sessions; reproducible headless & headed automation | Requires user login or explicit opt-in cookie import for authenticated sites; CAPTCHA handoff needed |
| **Chrome Extension on User's Real Browser** | Instant access to logged-in sites | Catastrophic blast radius if prompt injection hits an authenticated corporate/bank tab (`THREAT-10`) |

### Consequences
- **Positive:** Protects personal/corporate authenticated tabs from untrusted web content.
- **Negative:** First-time authenticated workflows require scoped Playwright state or explicit per-domain cookie grant.
- **Mitigations:** Scoped encrypted Playwright profile vaults (per-workflow, opt-in) and interactive CAPTCHA pause/handoff UX.

### Revisit Triggers
- Browsers introduce native OS-enforced per-tab origin isolation profiles controllable safely over CDP without sharing host cookie jars.

---

## `ADR-007`: Local SQLite (`0600`, WAL) + Live Host-Broker OTLP Push

- **Status:** Accepted
- **Date:** 2026-12-22
- **Threats / Requirements:** `THREAT-07`, `THREAT-08`, `REQ-RT-008`, `REQ-SEC-004`

### Context
2026 security audits exposed two telemetry failures: pull-only audit logs inside VMs created EDR blindness (`THREAT-07`), and child-session `audit.jsonl` files (`~3.5 MB`) persisted world-readable on disk after users deleted sessions (`THREAT-08`).

### Decision
Local state and audit metadata `MUST` reside in a host-side **SQLite database (`0600` file permissions, WAL mode, optional SQLCipher)** paired with an **asynchronous live host-broker OTLP exporter** (`HTTP/JSON` & `protobuf`). Deleting a session `MUST` atomically purge the parent record, all child sub-agent transcripts, and associated temporary artifacts (`TEST-AUD-01`). Enterprise deployments scale out to PostgreSQL 16 (`OCW-031`).

### Alternatives Considered

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Host SQLite (`0600`, WAL) + Live OTLP (Chosen)** | Zero external daemon for desktop; atomic cascade purge; real-time SIEM visibility | Single-writer concurrency ceiling on high-scale multi-node servers |
| **Append-Only JSONL Files per Session** | Simple to write | Orphan child logs survive delete (`THREAT-08`); no transactional cascade; poor queryability |
| **Mandatory Postgres for Desktop** | High concurrency | Unacceptable installation & operational overhead for solo desktop users |

### Consequences
- **Positive:** Completely eliminates `THREAT-07` and `THREAT-08`; single-binary portability on desktop while supporting Postgres on K8s (`OCW-031`).
- **Negative:** Requires strict `VACUUM` / `secure_delete = ON` configuration so deleted transcript pages do not linger in SQLite free lists.
- **Mitigations:** `PRAGMA secure_delete = ON;` enforced on every SQLite connection open (`OCW-007`).

### Revisit Triggers
- Embedded Rust/WASM distributed storage engines achieve zero-config SQLite ergonomics with native multi-node replication.

---

## `ADR-008`: Cowork-Compatible Plugin/Skill Format + Mandatory MCP Isolation

- **Status:** Accepted
- **Date:** 2026-12-22
- **Threats / Requirements:** `THREAT-09`, `REQ-EXT-001`, `REQ-EXT-002`

### Context
Users and organizations have invested heavily in `.claude-plugin/plugin.json`, `.mcp.json`, `commands/`, and `skills/*/SKILL.md` workflows, yet running third-party local MCP servers unsandboxed on the host or trusting unpinned remote MCP schemas introduces severe supply-chain and rug-pull risks (`THREAT-09`).

### Decision
OpenCowork `MUST` maintain **schema and directory-layout compatibility** with Cowork plugins and `SKILL.md` workflows while enforcing two mandatory security layers via the Host MCP Broker (`OCW-017`) and Plugin SDK (`OCW-018`, `OCW-019`):
1. Every local stdio MCP server `MUST` launch inside its own dedicated `srt`/container sandbox with explicit folder mounts and zero host-vault leakage.
2. Every remote MCP server `MUST` undergo static/cryptographic **schema-hash pinning** on `tools/list` (`TEST-MCP-01`), halting execution on unapproved schema drift.

### Alternatives Considered

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Cowork-Compatible + Mandatory Broker Isolation (Chosen)** | Instant ecosystem reuse without sacrificing host containment (`TEST-MCP-01`) | Rare legacy MCPs expecting unrestricted host `/` access fail closed unless explicitly configured |
| **Unsandboxed Host MCP Execution** | Maximum compatibility with poorly written MCPs | Any compromised npm/PyPI MCP package achieves instant full host RCE (`THREAT-09`) |
| **Proprietary Incompatible Plugin Format** | Clean slate | Fragments ecosystem and blocks migration for existing Cowork teams |

### Consequences
- **Positive:** Preserves full developer/plugin portability while neutralizing MCP rug pulls and local MCP host escapes.
- **Negative:** Remote MCP upgrades legitimately changing tool schemas require an explicit re-pin / admin approval step.
- **Mitigations:** Clean `opencowork mcp pin-hashes` CLI flow and diff preview UI showing exact added/changed tool descriptions.

### Revisit Triggers
- Upstream MCP specification standardizes native cryptographic tool-manifest signing and capability sandboxing natively at the protocol layer.
