# OpenCowork

Open-source (`Apache-2.0`), model-agnostic, multi-key hardened AI coworker inspired by Claude Cowork—designed to fix its documented 2026 containment, credential, and governance gaps.

## What's Inside (`v1.0.0-rc.1`)

- **`docs/`** — Complete **38-document engineering & parity suite** ([docs/README.md](docs/README.md), [37-cowork-parity-scorecard.md](docs/08-delivery-and-adrs/37-cowork-parity-scorecard.md)).
- **`packages/credential-vault`** — Host-only vault with `secret_ref://` URIs, `AES-256-GCM` `0600` encrypted storage, and `SecretScrubber`.
- **`packages/egress-proxy`** — Zero-dependency Go 1.24 capability egress proxy + framed `internal/vmmrpc` (`[4-byte len][JSON]` over `vsock`/`0600` UDS with server-side param authz).
- **`packages/sandbox-drivers`** — Tier 1 `bubblewrap` + `0600` UDS `ProxyBridge`, hardened Tier 1.5 `DockerDriver`, Tier 2 Firecracker / Apple `VZVirtualMachine` / Windows HCS config builders (`scripts/build-microvm-rootfs.sh`).
- **`packages/llm-router`** — Multi-key, multi-provider router (`round-robin`, `least-used`, `weighted`, `priority-failover`), `429`/`5xx`/`401`/`402` circuit breakers, virtual session keys (`ocw_vk_*`), USD/step caps, and `anthropic` + `openai-compatible` adapters.
- **`packages/audit-otlp`** — Node 22 `node:sqlite` (`0600`, WAL, `secure_delete=ON`) store with cascade purge + live OTLP HTTP/JSON exporter (`otlp.ts`).
- **`packages/agent-core`** — OODA engine, parallel sub-agent DAG orchestrator, 4-tier context compaction with taint contagion, PI risk classifier + `CanaryGuard`, 4-mode precedence policy engine, unified diffs + `connect-src 'none'` HTML artifacts, and sandboxed ECMA-376 `.docx`/`.xlsx`/`.pptx`/`.pdf` generation (`office.ts` + `office_gen.py`).
- **`packages/browser-engine`** — Zero-dependency ephemeral Chrome/Chromium CDP client (Node 22 `WebSocket`), banking/email/SSO cookie denylist, CAPTCHA human-handoff detector, and automatic profile wipe.
- **`packages/plugin-sdk` & `packages/mcp-broker` & `packages/trigger-bus`** — Cowork-compatible plugin validator + `SCAN-01..06`, SHA-256 MCP rug-pull pinning, 5-field cron + HMAC-SHA256 webhooks with replay protection.
- **`apps/desktop/src-tauri`** — `#![forbid(unsafe_code)]` Rust host broker crate (`cargo test` passing) + Tauri v2 `tauri.conf.json` & declarative capability allowlist.
- **`apps/cli` & `apps/web`** — `opencowork` CLI (`doctor`, `init`, `sandbox verify`, `keys status`, `plugin scan`, `mcp hash`, `serve`, `run --policy`, `session`) + hardened local Control-Plane Web UI.
- **`plugins/weekly-brief` & `.github/workflows/ci.yml` & `LICENSE`** — Sample plugin, multi-language CI workflow (`Go` + `Rust` + `Node`), and `Apache-2.0` license.
- **`tests/redteam`** — **31 automated tests passing across 3 languages** (`25` Node + `3` Go `-race` + `3` Rust `cargo test`).

## Quickstart

```bash
# Requires Node.js >= 22.12, Go >= 1.23, bubblewrap & socat (Linux)
pnpm run build:proxy
pnpm run test:proxy
pnpm run test:redteam
pnpm run doctor
pnpm run sandbox:verify
pnpm run init                                           # scaffolds 0600 templates in .opencowork/
pnpm run cli plugin scan plugins/weekly-brief           # scans sample Cowork plugin
pnpm run cli mcp hash plugins/weekly-brief/tools.json   # prints pinned SHA-256 hash
pnpm run serve                                          # starts local Control-Plane UI on http://127.0.0.1:4173
```

## Example `pools.json` (Multi-Key Failover)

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
