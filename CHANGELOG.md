# Changelog

All notable changes to OpenCowork follow Semantic Versioning (`SemVer 2.0.0`).

## `5.1.1` (2026-12-25)

- **Windows Setup EXE Installer Distribution (`OpenCowork-Setup-5.1.1-windows-x64.exe`):**
  - Added per-user NSIS MUI2 installer script (`scripts/windows/opencowork.nsi`) — installs to `%LOCALAPPDATA%\OpenCowork` with no admin UAC prompt, bundles Rust `opencowork-broker.exe`, Go `opencowork-egress-proxy.exe`, zero-flag Node 22 `sidecar/` + `v5.1` glassmorphism UI, creates Start Menu & Desktop shortcuts, Add/Remove Programs entry, and `Uninstall.exe`.
  - Upgraded `Start-OpenCowork.ps1` inside `scripts/package-desktop.mjs` to auto-launch Microsoft Edge or Google Chrome in standalone frameless desktop `--app=` window mode (default browser fallback).
  - Upgraded `.github/workflows/release.yml` with a dedicated `windows-installer` (`windows-2022`) job compiling and verifying `OpenCowork-Setup-5.1.1-windows-x64.exe`, plus `publish-release` generating `SHA256SUMS.txt` and publishing all assets to GitHub Releases.

## `5.1.0` (2026-12-25)

- **Premium Glassmorphism & Blurred Desktop Theme Polish (`v5.1.0`, zero external dependencies preserved):**
  - **Frosted Alabaster (Light) & Smoked Obsidian Glass (Dark) (`apps/web/index.html`):** Layered soft ambient radial mesh backdrops (warm terracotta, mineral slate-blue, champagne/bronze), true frosted `backdrop-filter: blur(...) saturate(...)` surfaces across the sidebar, topbar, inspector, cards, hero composer, slash menu, and modal, crisp `inset 0 1px 0` specular top highlights, subtle terracotta gradient buttons, thin custom scrollbars, `accent-color` checkboxes, and `prefers-reduced-motion`-safe `panelIn`/`modalIn` transitions.
  - **Screen Layout Polish:** Stacked the `Memory` proposal form (`textarea` for content) to prevent horizontal truncation, increased Inspector `Outputs` diff textarea heights so all default lines display without clipping, and kept zero external CDNs and zero inline `onclick=`.
  - **Release CI Resilience (`.github/workflows/release.yml`):** Marked the `macos-15` Rust broker job optional (`continue-on-error: true`) and conditionally staged it before `SHA256SUMS.txt` so GitHub Actions macOS arm64 runner capacity outages no longer block Windows/Linux release publishing.

## `5.0.0` (2026-12-25)

- **Claude Cowork-Style 3-Pane Desktop UI & Full Workspace Parity (`v5.0.0`, zero external dependencies preserved):**
  - **3-Pane Warm Editorial Desktop UI (`apps/web/index.html`):** Rebuilt from a diagnostic grid into a Cowork-style desktop workspace (`#faf9f5` light parchment + terracotta accent `#c15f3c`, seamless dark mode toggle, serif greetings, zero external CDNs, zero inline `onclick=`). Includes collapsible **Left Rail** (`+ New task`, `Cowork`/`Chat` mode switcher, `Projects`, `Scheduled`, `Customize`, `Memory`, `Settings & Security`, live `Recents`, Connect modal), **Center Workspace** (quick-task starter cards, OODA progress accordion, plain-English `Allow once` / `Always allow` / `Deny` cards, inline downloadable deliverable cards, rounded sticky composer with slash-command popover & file attach), and collapsible **Right Inspector** (`Progress`, `Files`, `Outputs`, `Browser`, `Context` tabs).
  - **Projects Store & Slash Commands (`packages/agent-core/src/projects.ts`):** `0600` SQLite WAL `ProjectStore` (validates folder mount paths via `validateHostMountPath()`, tenant isolation) plus 10 built-in slash commands (`/brief`, `/docx`, `/xlsx`, `/pptx`, `/pdf`, `/artifact`, `/snapshot`, `/diff`, `/eval`, `/scan`).
  - **Workspace File Browser, Uploads & Real Deliverable Execution (`apps/cli/src/server.ts`):** Added `GET /api/workspace/files`, `GET /api/workspace/file` (preview + authenticated binary download), `POST /api/workspace/upload` (`BLOCKED_BINARY_EXTENSIONS` + `resolveSafeFilePath()` + `1 MiB` limit), `GET /api/commands`, `GET /api/plugins`, `GET /api/mcp/pins`, `GET/POST/DELETE /api/projects`. Upgraded `POST /api/tasks/run` to execute slash deliverables directly inside `bubblewrap` / scoped workspace and `POST /api/tasks/:id/approve` to support `allowAlways: true` session grants.

## `4.0.0` (2026-12-25)

- **Production Platform Runtime (`v4.0.0`, zero external dependencies preserved):**
  - **Real Sandboxed MCP Stdio JSON-RPC 2.0 Client (`packages/mcp-broker/src/stdio-client.ts`):** Spawns local MCP stdio servers (optionally wrapped in `bubblewrap`), negotiates `initialize` / `tools/list` / `tools/call`, enforces timeouts & `4 MiB` stdout buffer caps, pins/verifies live SHA-256 schema hashes on connect (`ERR_MCP_SCHEMA_DRIFT`), and wraps every tool result in a nonce-escaped `untrusted_data` envelope.
  - **Durable `0600` SQLite Hash-Chained Audit Ledger (`packages/enterprise/src/ledger-store.ts`):** `PersistentAuditLedger` persists the sequential SHA-256 chain across restarts (`WAL` + `secure_delete=ON`), supports tenant filtering/CSV/JSONL/compliance bundle exports, and detects external SQL tampering immediately.
  - **Persistent Approval-Gated Long-Term Memory (`packages/agent-core/src/memory-store.ts`):** `0600` SQLite WAL `MemoryStore` screens every proposal via `assessPromptInjection()` (rejecting high-risk poisoning with `ERR_MEMORY_POISONING`), holds untrusted entries in `pending` until explicit `approve()`, and provides keyword-scored tenant search, Markdown export, and `VACUUM` purge.
  - **Runtime Trigger Scheduler (`packages/trigger-bus/src/scheduler.ts`):** `TriggerScheduler` registers cron & HMAC-SHA256 webhook jobs under immutable unattended permission ceilings, prevents overlapping runs (`skipped_overlap`), deduplicates per UTC minute, supports pause/resume, and records bounded run history.
  - **Bounded LRU Token-Bucket Rate Limiter (`packages/enterprise/src/rate-limit.ts`):** Protects Control Plane `/api/*` routes with `429 ERR_RATE_LIMITED` + `Retry-After` and capped bucket cardinality.
  - **Control Plane v4.0.0 APIs, CLI & UI (`apps/cli/src/server.ts`, `apps/cli/src/main.ts`, `apps/web/index.html`):** Added `GET /api/memory`, `POST /api/memory/propose`, `POST /api/memory/:id/approve|reject`, `DELETE /api/memory/:id`, `GET /api/triggers`, `POST /api/triggers/cron`, `DELETE /api/triggers/:id`, `POST /api/triggers/tick`, `POST /api/enterprise/token/issue|verify`, CLI commands `opencowork mcp probe`, `opencowork ledger verify`, `opencowork memory list|search`, persistent `--ledger` & `--memory` flags on `serve`, and XSS-safe UI panels.

## `3.0.0` (2026-12-25)

- **Enterprise Hardening, Dual-LLM Quarantine, Signing & Evaluation Harness (`v3.0.0`, zero external dependencies preserved):**
  - **Deep Prompt-Injection Defense (`packages/agent-core/src/pi-defense.ts`):** Added Cyrillic homoglyph normalization, recursive base64 + URL-encoded payload inspection, Markdown image exfiltration (`PI_MD_EXFIL`), fake tool-call hijacking (`PI_TOOL_HIJACK`), and encoded canary leak detection.
  - **Dual-LLM Quarantine Reader (`packages/agent-core/src/quarantine.ts`):** Enforces strict output schemas, unexpected-key rejection, string/array caps, and recursive PI screening across untrusted extractions before privileged planning sees them.
  - **Auto-Compaction & Durable SQLite Checkpoints (`packages/agent-core/src/checkpoint-store.ts`, `packages/agent-core/src/index.ts`):** Added `0600` SQLite WAL `CheckpointStore` (`save`/`load`/`delete`/`list`) and automatic pre-turn context compaction when `maxContextTokens` is configured.
  - **Enterprise Governance (`packages/enterprise/src/index.ts`):** Added 4-role RBAC (`viewer`, `operator`, `auditor`, `admin`), HMAC-SHA256 virtual tokens (`EnterpriseTokenService` with `timingSafeEqual`, TTL, and revocation), SHA-256 hash-chained `AuditLedger` (tamper detection + JSONL/CSV/compliance bundle export), and `zdr_airgapped` / `enterprise_standard` profiles.
  - **Ed25519 Plugin Signing (`packages/plugin-sdk/src/signing.ts`):** Native `node:crypto` Ed25519 keygen, directory signing (`plugin.sig.json`), SHA-256 public-key fingerprinting, and tamper-rejecting verification (`opencowork plugin keygen|sign|verify`).
  - **Built-In Adversarial Eval Harness (`packages/agent-core/src/evals.ts`):** `runCoworkEvalSuite()` scores 12 PI attack vectors (incl. base64/URL/homoglyph/Markdown exfil), 4 benign controls, 2 Dual-LLM quarantine checks, and 9 policy gates via `opencowork eval` and `POST /api/eval/run`.
  - **Production Hardening Manifests (`deploy/`):** Default-deny Linux `seccomp-BPF` allowlist profile (`deploy/seccomp/opencowork-default.json`), non-root read-only `deploy/docker-compose.yml` (`cap_drop: [ALL]`), and hardened Kubernetes Deployment + default-deny egress `NetworkPolicy` (`deploy/k8s/deployment.yaml`).
  - **Control Plane v3.0.0 APIs & UI (`apps/cli/src/server.ts`, `apps/web/index.html`):** Added `POST /api/eval/run`, `GET /api/audit/verify`, `GET /api/audit/export` (`bundle|jsonl|csv`), `GET /api/enterprise/rbac`, `POST /api/memory/compact`, hash-chained ledger logging on task/session events, and UI panels for Evals, Audit Ledger verification/CSV export, and RBAC/ZDR profiles.

## `2.0.0` (2026-12-24)

- **Claude Cowork-Level Upscale (`v2.0.0`, zero external dependencies preserved):**
  - **13/13 Built-In Tools (`OCW-020`):** Added `create_artifact`, `generate_office`, `browser_snapshot`, and `spawn_subagent` (attenuated read-only child agent returning `untrusted_data` envelope).
  - **Hardened Live Agent Runtime (`packages/agent-core/src/index.ts`):** Automatically wires `CanaryGuard` leak checks, `assessPromptInjection()` quarantine, `evaluatePolicy()` precedence + plain-English approval cards, live `onEvent` OODA telemetry, `AbortSignal` cancellation, and resumable `AgentCheckpoint` state.
  - **Streaming, Prompt Caching & Vision (`packages/llm-router`):** Added `completeStream()` SSE parsing for both Anthropic and OpenAI-compatible adapters, Anthropic `cache_control: { type: "ephemeral" }`, multimodal base64 image/document attachments, and `AbortSignal`.
  - **Go Proxy True SSE Streaming (`packages/egress-proxy`):** Added chunked `Transfer-Encoding: chunked` streaming passthrough for `text/event-stream` over MITM TLS (`TestPX04_SSEStreamingPassthrough`).
  - **Executive Styled Office/PDF (`office_gen.py`):** Upgraded to Cobalt/Slate corporate themes, DOCX tables/headings/bullets, XLSX dark headers/zebra rows/widths/`SUM` formulas, PPTX 16:9 header bars/slide numbers, and paginated multi-page PDF 1.4 reports.
  - **Browser Redirect SSRF Guard (`packages/browser-engine`):** Re-validates final landed `window.location.href` after navigation to block `302` redirect-to-metadata SSRF.
  - **Live Workspace UI & APIs (`apps/cli/src/server.ts`, `apps/web/index.html`):** Added `/api/tools`, `/api/triggers/cron/test`, `/api/tasks`, `/api/tasks/run`, `/api/tasks/:id/approve`, `/api/tasks/:id/cancel` and a live Cowork Task Workspace panel with interactive Approve/Deny cards, Cancel button, 13-tool registry, and cron preview.
  - **Trigger Bus, Schemas & Services:** Added debounced `watchWorkspaceTrigger()` (`fs.watch`), `nextCronRuns()`, JSON Schema Draft 2020-12 files (`schemas/*.schema.json`), `scripts/install-service.sh` (`systemd`/`launchd`), and `tests/redteam/v200-cowork.test.ts`.

## `1.1.1` (2026-12-23)

- **Desktop Distribution Packaging & Cross-OS CI Fixes:**
  - Fixed real macOS symlink canonicalization gap in `apps/desktop/src-tauri/src/lib.rs` and `packages/sandbox-drivers/src/path-guard.ts` by blocking `/private/etc`, `/System`, `/Library`, and `/private/var` root (caught by GitHub Actions `macos-15` runner).
  - Fixed Ubuntu 24.04 GitHub Actions `bubblewrap` AppArmor restriction (`kernel.apparmor_restrict_unprivileged_userns=0`) in `.github/workflows/ci.yml`.
  - Added `assets/opencowork.svg` and zero-dependency desktop packager `scripts/package-desktop.mjs` (`pnpm run package:desktop`) producing Linux `.deb`, Linux/Windows/macOS portable desktop app bundles, static Go proxies (incl. `windows/arm64`), zero-flag Node 22 sidecar archives, Rust broker executables, and `SHA256SUMS.txt`.
  - Upgraded `.github/workflows/release.yml` with `fail-fast: false`, `permissions: contents: write`, cross-OS broker embedding, and automated GitHub Release asset publishing via `softprops/action-gh-release@v2`.

## `1.1.0` (2026-12-23)

- **Windows Desktop Foundation & Zero-Flag Sidecar Packaging:**
  - Added zero-dependency sidecar bundler (`scripts/build-sidecar.mjs`, `pnpm run build:sidecar`) using Node 22 built-in `module.stripTypeScriptTypes` to emit plain `.mjs` modules under `dist/sidecar/` runnable with NO `--experimental-strip-types` flag.
  - Added cross-platform Windows NTFS path security guard (`packages/sandbox-drivers/src/windows-path.ts`) blocking UNC paths, device namespaces (`\\?\`, `\\.\`), NTFS Alternate Data Streams (`:`), DOS reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), trailing dots/spaces, drive roots, Windows system subtrees, and `%USERPROFILE%` credential dirs.
  - Added fail-closed `WindowsWSL2Driver` (`packages/sandbox-drivers/src/windows-driver.ts`) executing Linux `bubblewrap` inside a dedicated private WSL2 distro (`opencowork-sandbox`) without mounting `/mnt/c`.
  - Upgraded `#![forbid(unsafe_code)]` Rust broker (`apps/desktop/src-tauri/src/lib.rs`) with Windows NTFS path guard, strict loopback `validate_sidecar_url()`, cross-platform `set_private_permissions()` (`0600`/`0700` on Unix, owner-only NTFS DACL via `icacls` on Windows), and `authorize_broker_request()`.
  - Added compiled `opencowork-broker` / `opencowork-broker.exe` binary entrypoint (`apps/desktop/src-tauri/src/main.rs`) with `--self-check`, `--authorize`, `--validate-mount`, `--validate-win-mount`, `--serve-stdio`, and `--launch-sidecar`.
  - Updated `tauri.conf.json` with Windows `msi` / `nsis` targets & WebView2 silent bootstrapper, and upgraded `.github/workflows/release.yml` to build Go proxy (`linux`/`darwin`/`windows` incl. `arm64`), zero-flag sidecar archives, and release `opencowork-broker` binaries across all 3 OSes.
  - Added `tests/redteam/windows-stack.test.ts` (`WIN-01`–`WIN-03`) and new Rust unit tests.

## `1.0.1` (2026-12-23)

- **Security Audit Remediation (`OCW-038`, `SEC-01`–`SEC-10`):**
  - `SEC-01` [HIGH]: Escaped all dynamic `innerHTML` interpolations in `apps/web/index.html` and replaced inline `onclick` with delegated `data-purge-id` handler to eliminate DOM XSS.
  - `SEC-02` [HIGH]: Added DNS-resolving SSRF guard `validateBrowserTargetUrl()` in `packages/browser-engine` blocking cloud metadata (`169.254.0.0/16`, `metadata.google.internal`), RFC1918, link-local, CGNAT, and loopback (unless explicitly opted in via `allowLoopbackBrowserUnsafe`).
  - `SEC-03` [HIGH]: Hardened Go `proxy.matchPath()` to reject `..`, `%2e%2e`, `%2f`, and `\` traversal/encoding tricks and canonicalize with `path.Clean`.
  - `SEC-04` [HIGH]: Upgraded zero-root-mount validation in both `packages/sandbox-drivers/src/path-guard.ts` and Rust `apps/desktop/src-tauri/src/lib.rs` to block sensitive system subtrees (`/etc`, `/root`, `/proc`, `/sys`, `/dev`, `/boot`, `/usr`, `/sbin`, `/bin`), `$HOME` credential dirs (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.config/gcloud`, `.docker`), and null bytes.
  - `SEC-05` [HIGH]: Removed raw format string interpolation from Python runner in `packages/agent-core/src/office.ts`; added runtime format allowlist, workspace-relative filename guard, and extension verification.
  - `SEC-06` [MEDIUM]: Added `Host` header validation (DNS rebinding guard), safe `decodeURIComponent`, and clean `400`/`403`/`413` HTTP error mapping in `apps/cli/src/server.ts`.
  - `SEC-07` [MEDIUM]: Added `MaxHeaderBytes` (`1 MiB`), TLS read/write deadlines (`60s`), CA cache cap (`256`), `outReq.Host` sync, `16 MiB` response cap, and binary-safe `bytes.Buffer` writer in Go `egress-proxy`.
  - `SEC-08` [MEDIUM]: Enforced case-insensitive forbidden RPC override rejection across Go (`vmmrpc`), Rust (`lib.rs`), and TypeScript (`bwrap-driver.ts`).
  - `SEC-09` [MEDIUM]: Made `CredentialVault.save()` atomic (`0600` temp file + `renameSync`), pinned explicit `scrypt` params (`N=16384, r=8, p=1`), and sanitized decrypt error messages.
  - `SEC-10` [MEDIUM]: Added `1 MiB` payload limit and `10,000`-entry dedup map cap to `WebhookGate.verify()` in `packages/trigger-bus`.
- Added regression tests across Go, Rust, and Node 22 red-team suites (`tests/redteam/audit-fixes.test.ts`).

## `1.0.0` (2026-12-23)

- Wired live `/api/office/generate`, `/api/browser/snapshot`, and `/api/diff` endpoints in `apps/cli/src/server.ts`.
- Upgraded `apps/web/index.html` to a full unified Control Plane covering Health/Parity, live `bubblewrap` red-team checks, Prompt-Injection classifier, Policy & plain-English approval card tester, sandboxed Office/PDF generation with download, ephemeral Chrome snapshots, diffs, sandboxed HTML artifact preview, `SKILL.md` scanner, MCP rug-pull pinning, and cascade session purging.
- Added `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `.github/workflows/release.yml` (Go cross-compile matrix + SHA-256 checksums + Tauri v2 OS bundle targets).

## `1.0.0-rc.1` (`38025f2`)

- **Loop 4:** Zero-dependency ephemeral Chrome/Chromium CDP browser engine (`packages/browser-engine`) + sandboxed ECMA-376 `.docx`/`.xlsx`/`.pptx` & PDF 1.4 generator (`packages/agent-core/src/office.ts`).
- **Loop 5:** `#![forbid(unsafe_code)]` Rust host broker crate (`apps/desktop/src-tauri`) + Tauri v2 `tauri.conf.json` & declarative capability allowlist.
- **Loop 6:** Hardened Tier 1.5 `DockerDriver`, Go framed `internal/vmmrpc` (`[4-byte len][JSON]` with override rejection), Firecracker / macOS `VZVirtualMachine` / Windows HCS config builders, and `scripts/build-microvm-rootfs.sh`.

## `0.7.0-alpha` (`e733cd3`)

- Completed Loops 1–3: parallel sub-agent DAG orchestrator, 4-tier memory compaction with taint contagion, PI risk classifier + CSPRNG `CanaryGuard`, 4-mode precedence policy engine, live OTLP HTTP/JSON exporter, line diffs + strict CSP HTML artifacts, and `OCW-037` parity scorecard.

## `0.4.0-alpha` (`dcb37d1`)

- Added `.github/workflows/ci.yml`, `LICENSE` (`Apache-2.0`), sample Cowork-compatible plugin `plugins/weekly-brief/`, `opencowork init`, and live `--policy` Go proxy auto-launch.

## `0.3.0-alpha` (`1319a80`)

- Added `packages/trigger-bus` (5-field UTC cron + HMAC-SHA256 webhooks with replay protection & idempotency), hardened loopback Control-Plane server, Web UI, and CLI `plugin scan` / `mcp hash` / `serve`.

## `0.2.0-alpha` (`be93c68`)

- Authored complete 37-document engineering specification suite (`docs/`), `credential-vault`, Go `egress-proxy`, `bubblewrap` driver + `0600` UDS `ProxyBridge`, multi-key `llm-router`, `0600` SQLite `audit-otlp`, `agent-core` (9 tools), `plugin-sdk`, `mcp-broker`, and initial red-team suite.
