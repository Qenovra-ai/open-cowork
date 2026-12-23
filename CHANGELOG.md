# Changelog

All notable changes to OpenCowork follow Semantic Versioning (`SemVer 2.0.0`).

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
