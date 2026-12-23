# OpenCowork

Open-source (`Apache-2.0`), model-agnostic, multi-key hardened AI coworker inspired by Claude Cowork—designed to fix its documented 2026 containment, credential, and governance gaps.

## What's Inside (`v0.3.0-alpha`)

- **`docs/`** — Complete **37-document engineering specification suite** (8,642 lines, [docs/README.md](docs/README.md)).
- **`packages/credential-vault`** — Host-only vault with `secret_ref://` URIs, `AES-256-GCM` `0600` encrypted storage, and `SecretScrubber`.
- **`packages/egress-proxy`** — Zero-dependency Go 1.24 capability egress proxy: ephemeral in-memory ECDSA CA, selective TLS MITM, `(session, host, port, path, method)` rules, mandatory stripping of sandbox-supplied auth headers, outbound credential injection, and post-DNS SSRF blocking.
- **`packages/sandbox-drivers`** — Tier 1 `bubblewrap` driver (`--unshare-all`, `--clearenv`, workspace-only bind mounts, fail-closed), live `0600` Unix socket `ProxyBridge` relay (`bwrap` ↔ Go proxy), `realpath()` symlink escape blocking, `ro`/`rw`/`rw-no-delete`, and `assertAuthorizedSpawnRPC`.
- **`packages/llm-router`** — Multi-key, multi-provider router (`round-robin`, `least-used`, `weighted`, `priority-failover`), `429`/`5xx`/`401`/`402` circuit breakers with exponential cooldowns, virtual session keys (`ocw_vk_*`), USD/step caps, and `anthropic` + `openai-compatible` adapters.
- **`packages/audit-otlp`** — Node 22 `node:sqlite` (`0600`, WAL, `secure_delete=ON`) store with secret scrubbing and atomic cascade purge of parent + child transcripts.
- **`packages/agent-core`** — Host-loop OODA engine, nonce-escaped `untrusted_data` envelopes, progressive `SKILL.md` discovery, and 9 safe tools (`read_file`, `write_file`, `edit_file`, `delete_file`, `glob`, `grep`, `exec_bash`, `web_fetch`, `memory_propose`).
- **`packages/plugin-sdk`** — Cowork-compatible `.claude-plugin/plugin.json` validator and static `SKILL.md` security scanner (`SCAN-01`..`SCAN-06`).
- **`packages/mcp-broker`** — Canonical JSON SHA-256 tool-schema hash pinning, automatic rug-pull quarantine (`TEST-MCP-01`), and `bwrap`-wrapped local MCP command launcher.
- **`packages/trigger-bus`** — 5-field UTC cron parser/matcher, HMAC-SHA256 webhook verification with `±300s` replay protection & idempotency deduplication, and unattended permission ceilings.
- **`apps/cli` & `apps/web`** — `opencowork` CLI (`doctor`, `sandbox verify`, `keys status`, `plugin scan`, `mcp hash`, `serve`, `run`, `session`) + hardened loopback-only Control-Plane Web UI (`Bearer` auth, `Origin` check, strict `CSP`, `X-Frame-Options: DENY`).
- **`tests/redteam`** — **14/14** automated red-team & E2E tests (`TEST-SR-01..03`, `TEST-RPC-01`, `TEST-KEY-01`, `TEST-AUD-01`, `TEST-MEM-01`, `TEST-MCP-01`, `TEST-SCAN-01`, `TEST-BRIDGE-01`, `TEST-CRON-01`, `TEST-TRIG-01`, `TEST-WEB-01`, `AgentRuntime` E2E) + Go `-race` tests (`TestPX01`, `TestPX02`).

## Quickstart

```bash
# Requires Node.js >= 22.12, Go >= 1.23, and bubblewrap (Linux)
pnpm run build:proxy
pnpm run test:proxy
pnpm run test:redteam
pnpm run doctor
pnpm run sandbox:verify
pnpm run serve   # starts local Control-Plane UI on http://127.0.0.1:4173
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
