---
id: OCW-030
title: CLI and Headless Daemon Specification
status: Approved Draft
version: 1.0.0
module: 07-client-and-deployment
owner: Runtime & CLI Engineering
dependencies:
  - OCW-003
  - OCW-004
  - OCW-007
  - OCW-014
  - OCW-015
  - OCW-016
  - OCW-023
  - OCW-027
  - OCW-028
threats:
  - THREAT-01
  - THREAT-02
  - THREAT-03
  - THREAT-07
  - THREAT-08
  - THREAT-09
requirements:
  - REQ-ARCH-001
  - REQ-ARCH-002
  - REQ-CLI-004
  - REQ-CLI-005
  - REQ-CLI-006
  - REQ-SEC-004
---

# 30 — CLI and Headless Daemon Specification

## 1. Overview

The `opencowork` CLI (`apps/cli`) provides a scriptable, terminal-first and headless-server interface to the exact same host control plane (`packages/agent-core`), sandbox drivers, capability proxy, and multi-key router used by the Tauri v2 desktop app. It supports interactive terminal chat, one-shot CI/automation runs, and persistent headless daemon execution via `systemd` or `launchd`.

```mermaid
flowchart LR
    CLI["opencowork CLI"] -->|"UDS (0600) or mTLS HTTPS"| Daemon["opencowork daemon (Host Control Plane)"]
    Systemd["systemd / launchd"] -->|"Supervises"| Daemon
    Webhook["External Triggers\n(Webhooks / Cron / fs.watch)"] -->|"HMAC-SHA256"| Daemon
    Daemon -->|"Virtual Key + Pool"| Router["Multi-Key LLM Router"]
    Daemon -->|"Strict Mounts"| Sandbox["Tier 1 / Tier 2 Sandbox"]
    Daemon -->|"Live Events"| SSE["SSE / WebSocket Stream"]
```

## 2. CLI Command Tree & Flags

Every command `MUST` support `--json` for machine-readable NDJSON/JSON output and `--non-interactive` (failing closed rather than hanging on `ask_user` prompts when no approval policy allows auto-approval).

| Command | Subcommands | Key Flags | Purpose |
| :--- | :--- | :--- | :--- |
| `opencowork run` | `<prompt>` | `--mount <path>:<ro\|rw\|rw-no-delete>`, `--pool <name>`, `--mode <read-only\|ask\|auto-safe\|unattended>`, `--budget-usd <float>`, `--max-steps <int>`, `--json` | Execute a single-shot bounded task inside explicit workspace mounts. |
| `opencowork chat` | `[session_id]` | `--mount <path>:<mode>`, `--pool <name>`, `--resume`, `--model <alias>` | Interactive terminal REPL with inline diff preview and approval prompts. |
| `opencowork daemon` | `start`, `stop`, `status`, `reload`, `install-service` | `--socket <path>`, `--listen <addr>`, `--mtls-ca <pem>`, `--config <yaml>` | Run or manage the headless host control plane daemon. |
| `opencowork session` | `list`, `inspect`, `cancel`, `delete`, `export` | `--status <state>`, `--purge-artifacts`, `--format <json\|md>` | Manage sessions; `delete` guarantees parent + child transcript purge (`TEST-AUD-01`). |
| `opencowork keys` | `add`, `list`, `rotate`, `remove`, `pool-create`, `pool-test` | `--provider <id>`, `--strategy <round-robin\|least-used\|weighted\|failover>`, `--from-env` | Manage host Credential Vault LLM keys (`REQ-ARCH-002`; values read from tty/stdin, never CLI args). |
| `opencowork plugin` | `install`, `list`, `verify`, `enable`, `disable`, `remove` | `--registry <url>`, `--signature <sig>`, `--strict-scan` | Install and statically scan Cowork-compatible plugins & `SKILL.md` packs. |
| `opencowork mcp` | `list`, `add`, `inspect`, `pin-hashes`, `restart`, `logs` | `--sandbox <srt\|container>`, `--allow-domain <host>`, `--verify-pins` | Manage host-brokered isolated MCP servers and schema-hash pins (`TEST-MCP-01`). |
| `opencowork trigger` | `list`, `create`, `pause`, `resume`, `delete`, `history` | `--cron <expr>`, `--webhook-secret-ref <uri>`, `--watch <path>`, `--budget-usd <float>` | Manage cron, HMAC webhook, `fs.watch`, and email/chat triggers. |
| `opencowork audit` | `tail`, `query`, `verify-chain`, `export-otlp` | `--session <id>`, `--since <iso8601>`, `--client-type <type>`, `--redact-check` | Query `0600` SQLite audit log, verify hash chains, and inspect OTLP health. |
| `opencowork doctor` | `[--fix]` | `--sandbox-probe`, `--proxy-probe`, `--vault-probe`, `--json` | Run pre-flight diagnostics (`bwrap`, seccomp, Firecracker KVM, keychain, DNS). |
| `opencowork sandbox` | `check`, `ps`, `kill`, `kill-all`, `gc`, `redteam-smoke` | `--tier <1\|2>`, `--session <id>` | Inspect active sandboxes, engage global kill switch, or run `TEST-SR-*` smoke checks. |

### 2.1 CLI Security Invariants

1. **REQ-CLI-004 — No Secrets in Process Arguments:** `opencowork keys add` `MUST NOT` accept raw API keys or tokens via positional arguments or `--key <value>` flags (which leak in `/proc/<pid>/cmdline` and shell history). Secrets `MUST` be read via interactive masked TTY prompt, `--stdin`, or `--from-env <VAR_NAME>`.
2. **REQ-CLI-005 — Explicit Mount Requirement:** `opencowork run` and `opencowork chat` `MUST` reject execution if `--mount` targets `/`, `/etc`, `/usr`, `/var`, `/System`, `C:\`, or the unnarrowed user home root (`~`) unless overridden by explicit sub-directory paths ([11-filesystem-mounts-and-path-security.md](../02-sandboxing/11-filesystem-mounts-and-path-security.md)).

## 3. Headless Daemon Deployment (`systemd` & `launchd`)

### 3.1 Linux `systemd` Unit (`/etc/systemd/system/opencoworkd.service`)

```ini
[Unit]
Description=OpenCowork Headless Host Control Plane Daemon
Documentation=https://opencowork.org/docs/cli-and-headless-daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=opencowork
Group=opencowork
ExecStart=/usr/local/bin/opencowork daemon start --config /etc/opencowork/daemon.yaml
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5s
WatchdogSec=30s

# State and runtime directories with strict 0700/0750 permissions
StateDirectory=opencowork
StateDirectoryMode=0700
RuntimeDirectory=opencowork
RuntimeDirectoryMode=0700
ConfigurationDirectory=opencowork
ConfigurationDirectoryMode=0750

# Host daemon hardening (retains user-ns capability only if Tier 1 bwrap child requires it)
NoNewPrivileges=no
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/var/lib/opencowork /run/opencowork
ProtectControlGroups=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LimitNOFILE=65536
UMask=0077

[Install]
WantedBy=multi-user.target
```

### 3.2 macOS `launchd` Plist (`org.opencowork.daemon.plist`)

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>org.opencowork.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/opencowork</string>
        <string>daemon</string>
        <string>start</string>
        <string>--config</string>
        <string>/Library/Application Support/OpenCowork/daemon.yaml</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>StandardOutPath</key>
    <string>/var/log/opencowork/daemon.stdout.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/opencowork/daemon.stderr.log</string>
    <key>Umask</key>
    <integer>63</integer>
    <key>EnvironmentVariables</key>
    <dict>
        <key>OPENCOWORK_HOME</key>
        <string>/var/lib/opencowork</string>
    </dict>
</dict>
</plist>
```

> Note: `Umask` integer `63` equals octal `0077`, ensuring all created SQLite databases and Unix sockets default to owner-only (`0600` / `0700`).

## 4. Transport Binding Security: Unix Domain Socket vs. Loopback TCP

**REQ-CLI-006 — Default UDS Binding:**
1. By default, `opencowork daemon` `MUST` bind exclusively to a local Unix Domain Socket (`$XDG_RUNTIME_DIR/opencowork/control.sock` or `/run/opencowork/control.sock`) with filesystem permissions `0600` (`owner` read/write only).
2. Loopback TCP (`127.0.0.1:4190`) `MUST NOT` be enabled unless explicitly configured (`--listen 127.0.0.1:4190`) AND protected by either:
   - A 256-bit cryptographically random Bearer token (`0600` token file) + strict `Origin`/`Host` header validation to defeat DNS rebinding (`Host` must equal `127.0.0.1:4190` or `localhost:4190`), **or**
   - Mutual TLS (`--mtls-ca`) with client certificate SAN validation.
3. Binding to `0.0.0.0` without `--mtls-ca` and `--oidc-issuer` `MUST` fail startup immediately (`EXIT_CONFIG_INSECURE = 78`).

## 5. REST + SSE / WebSocket API Contract

All HTTP endpoints are versioned under `/api/v1` and accept/return `application/json`.

### 5.1 Core Endpoint Matrix

| Method | Path | Auth Scope | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public (local) | Returns daemon readiness, sandbox tier availability, and proxy status. |
| `POST` | `/api/v1/sessions` | `sessions:write` | Create a new session with explicit `mounts[]`, `policy_mode`, `key_pool`, and `budget_usd`. |
| `GET` | `/api/v1/sessions/{id}` | `sessions:read` | Fetch session metadata, OODA phase, virtual key usage, and cost totals. |
| `DELETE` | `/api/v1/sessions/{id}` | `sessions:delete` | Cancel active sandboxes, purge parent + child transcripts (`REQ-RT-008`), emit `session.deleted`. |
| `POST` | `/api/v1/sessions/{id}/turns` | `sessions:write` | Submit a user prompt or follow-up turn (`Idempotency-Key` supported). |
| `GET` | `/api/v1/sessions/{id}/events` | `sessions:read` | **SSE** (`text/event-stream`) streaming OODA phases, tool calls, diffs, and approval requests. |
| `GET` | `/api/v1/sessions/{id}/ws` | `sessions:write` | Bidirectional **WebSocket** for interactive chat + low-latency approval/browser frames. |
| `POST` | `/api/v1/sessions/{id}/approvals/{approval_id}` | `approvals:decide` | Submit user decision (`approve_once`, `approve_session`, `deny`) with `client_type` & `device_id`. |
| `POST` | `/api/v1/kill-switch` | `admin:emergency` | Immediately terminate all active sandboxes, MCP runners, and Computer Use bridges. |
| `GET` | `/api/v1/audit/events` | `audit:read` | Paginated compliance query of redacted host-broker events. |

### 5.2 Create Session Request & Response (`JSON`)

```json
{
  "title": "Q4 Vendor Reconciliation",
  "policy_mode": "ask",
  "key_pool": "balanced-default",
  "budget_usd": 2.50,
  "mounts": [
    {
      "host_path": "/home/alice/Documents/q4-invoices",
      "mode": "rw-no-delete"
    },
    {
      "host_path": "/home/alice/Documents/reference-specs",
      "mode": "ro"
    }
  ],
  "enabled_plugins": [
    "finance-reconcile@1.2.0"
  ],
  "allow_computer_use": false
}
```

### 5.3 SSE Event Frame Contract

Every SSE event includes a monotonic `id:` (allowing `Last-Event-ID` resume), `event:`, and a JSON `data:` payload.

```json
{
  "event_id": "evt_01JFX9K2M4P7Q8R9S0T1U2V3W4",
  "session_id": "ses_01JFX9J8A1B2C3D4E5F6G7H8J9",
  "seq": 42,
  "timestamp": "2026-12-22T16:15:02.410Z",
  "type": "approval.requested",
  "client_attribution": {
    "client_type": "cli",
    "device_id": "sha256:9b4e7a1c0f82d3e4"
  },
  "payload": {
    "approval_id": "apr_01JFX9K2M00000000000000001",
    "risk_level": "medium",
    "plain_english_summary": "Upload Q4-Summary.pdf to external host api.notion.com via POST /v1/pages",
    "tool_name": "mcp__notion__create_page",
    "target_domain": "api.notion.com",
    "expires_at": "2026-12-22T16:20:02.410Z"
  }
}
```

### 5.4 Standard Error Format (RFC 9457 Problem Details)

```json
{
  "type": "https://opencowork.org/errors/forbidden-mount-target",
  "title": "Forbidden Host Mount Target",
  "status": 403,
  "code": "FORBIDDEN_MOUNT_TARGET",
  "detail": "Mounting '/' or unnarrowed home root directories is prohibited by REQ-SBX-001.",
  "instance": "/api/v1/sessions",
  "request_id": "req_01JFX9K3Z8Y7X6W5V4U3T2S1R0"
}
```

## 6. Traceability Matrix

| Requirement / Threat | Control in This Document | Verification Test |
| :--- | :--- | :--- |
| `THREAT-01` / `REQ-CLI-005` | CLI & API mount rejection for `/`, system roots, and home root | `TEST-SR-01` |
| `THREAT-02` / `REQ-CLI-004` | Key ingestion banned from CLI flags; masked TTY / `--stdin` / `--from-env` only | `TEST-PX-01` |
| `THREAT-03` / `REQ-CLI-006` | `0600` UDS default; strict `Host`/`Origin` check or mTLS on TCP | `TEST-RPC-01` |
| `THREAT-08` / `REQ-SEC-004` | `opencowork session delete --purge-artifacts` + `Umask 0077` | `TEST-AUD-01` |
