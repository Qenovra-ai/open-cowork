---
id: OCW-012
title: Host-VM RPC Protocol and Server-Side Authorization
status: Approved Draft
version: 1.0.0
module: 02-sandboxing
owner: Sandboxing Working Group
dependencies:
  - OCW-002
  - OCW-008
  - OCW-010
  - OCW-011
threats:
  - THREAT-01
  - THREAT-03
  - THREAT-07
requirements:
  - REQ-SBX-002
  - REQ-SEC-004
  - TEST-RPC-01
---

# 12 — Host-VM RPC Protocol and Server-Side Authorization

## 1. Purpose and Threat Context (`THREAT-03`)

In March and July 2026 (**Armadin / `THREAT-03` — RPC Caller-Auth & Parameter Bypass**), researchers demonstrated that Claude Cowork's privileged host service validated caller Authenticode signatures but blindly trusted caller-supplied execution parameters—allowing arbitrary callers to pass `isResume: true, name: "root"` and `allowedDomains: ["*"]` to escalate privileges and disable egress controls.

OpenCowork eliminates `THREAT-03` (`TEST-RPC-01`) through **two independent controls**:
1. **Mutual Authentication** over an OS-isolated local transport (`vsock`, `0600` Unix domain socket, or ACL-restricted Windows named pipe).
2. **Strict Server-Side Parameter Authorization:** The RPC broker **computes** `uid`, `gid`, `mounts`, `seccompProfile`, and `allowedDomains` solely from its authoritative SQLite session policy—and **explicitly rejects** any RPC frame containing forbidden caller overrides (`isResume`, `user`, `uid`, `gid`, `allowedDomains`, `mounts`, `seccomp`).

## 2. Wire Framing and Transport

Every RPC frame over `vsock` (Tier 2), Unix Domain Socket (`0600`), or Windows Named Pipe (`DACL = current user SID only`) uses deterministic binary length-prefix framing:

```text
+-----------------------------------+-----------------------------------+
| 4-byte unsigned big-endian length | UTF-8 JSON Payload (N bytes)      |
| (uint32, max 4,194,304 bytes)     |                                   |
+-----------------------------------+-----------------------------------+
```

- **Maximum Frame Size:** `4 MiB` (`4194304` bytes). Frames declaring `length == 0` or `length > 4194304` **MUST** immediately close the transport connection with `ERR_RPC_FRAME_TOO_LARGE`.
- **Mutual Authentication Handshake:**
  - At VM/sandbox creation, the Host Broker generates a 256-bit ephemeral per-sandbox HMAC secret (`rpc_session_secret`), passed to `ocw-guestd` via kernel/initramfs boot secret or `0600` pipe FD (never via world-readable CLI args).
  - The initial `session.init` exchange performs a challenge-response `HMAC-SHA256` verification over `(sandbox_id, nonce_host, nonce_guest)`.
  - On Unix domain sockets / Windows named pipes connecting host clients to the broker, the broker additionally verifies `SO_PEERCRED` (`uid == current_euid`) on Linux, `LOCAL_PEERCRED` on macOS, or `GetNamedPipeClientProcessId` + token SID equality on Windows.

## 3. Forbidden Override Rejection (`TEST-RPC-01`)

The RPC schema parser runs with `additionalProperties: false` and an explicit **rejected-override check** prior to dispatch:

```typescript
const FORBIDDEN_CALLER_OVERRIDE_KEYS = new Set([
  "isResume",
  "resumeAs",
  "user",
  "username",
  "uid",
  "gid",
  "privileged",
  "allowedDomains",
  "egressAllowlist",
  "mounts",
  "rootMount",
  "seccompProfile",
  "disableSeccomp"
]);
```

If any incoming RPC request object (`process.spawn`, `session.init`, or any nested `params` field) contains any key in `FORBIDDEN_CALLER_OVERRIDE_KEYS`, the server **MUST**:
1. Reject the request immediately with JSON-RPC error `-32602` (`ERR_FORBIDDEN_CALLER_OVERRIDE`).
2. Emit a `critical` `rpc.override_attempt_blocked` audit event (`THREAT-03`) to SQLite and live OTLP.
3. Increment the session's anomaly counter (3 attempts terminate the sandbox immediately).

## 4. Complete RPC Method Schemas

### 4.1 Envelope Structure

```typescript
export interface RpcRequest<M extends string = string, P = unknown> {
  rpcVersion: "1.0";
  id: string;        // UUIDv7 correlation ID
  method: M;
  sessionId: string;
  sandboxId: string;
  timestampIso: string;
  params: P;
}

export interface RpcResponse<R = unknown> {
  rpcVersion: "1.0";
  id: string;
  ok: boolean;
  result?: R;
  error?: {
    code: number;
    errorKey: string;
    message: string;
    retryable: boolean;
  };
}
```

### 4.2 `session.init` (Host -> Guest `ocw-guestd` & Broker Handshake)

```json
{
  "rpcVersion": "1.0",
  "id": "0194b900-0001-7000-8000-000000000001",
  "method": "session.init",
  "sessionId": "0194b8c0-0001-7000-8000-000000000001",
  "sandboxId": "sbx_0194b900aaab70008000112233445566",
  "timestampIso": "2026-12-22T16:45:00.000Z",
  "params": {
    "nonceHost": "9f8e7d6c5b4a39281706f5e4d3c2b1a0",
    "hmacProof": "3b9c1f0e2a4d5c6b7a890123456789abcdef0123456789abcdef0123456789ab",
    "proxyVsockPort": 5001,
    "mountedAliases": [
      {
        "alias": "reports",
        "guestPath": "/workspace/reports",
        "mode": "rw-no-delete"
      }
    ],
    "defaultCwd": "/workspace/reports"
  }
}
```

### 4.3 `process.spawn`

```json
{
  "rpcVersion": "1.0",
  "id": "0194b900-0002-7000-8000-000000000002",
  "method": "process.spawn",
  "sessionId": "0194b8c0-0001-7000-8000-000000000001",
  "sandboxId": "sbx_0194b900aaab70008000112233445566",
  "timestampIso": "2026-12-22T16:45:01.000Z",
  "params": {
    "processId": "proc_0194b900cccc70008000112233445566",
    "argv": [
      "/usr/bin/python3",
      "-m",
      "pytest",
      "-q"
    ],
    "cwdGuestPath": "/workspace/reports",
    "env": {
      "PYTHONDONTWRITEBYTECODE": "1",
      "CI": "true"
    },
    "pty": {
      "cols": 120,
      "rows": 36
    },
    "timeoutMs": 120000
  }
}
```

### 4.4 `process.stdin`, `process.kill`, `health.ping`, and `session.destroy`

```json
{
  "rpcVersion": "1.0",
  "id": "0194b900-0003-7000-8000-000000000003",
  "method": "process.stdin",
  "sessionId": "0194b8c0-0001-7000-8000-000000000001",
  "sandboxId": "sbx_0194b900aaab70008000112233445566",
  "timestampIso": "2026-12-22T16:45:02.000Z",
  "params": {
    "processId": "proc_0194b900cccc70008000112233445566",
    "dataBase64": "eWVzCg==",
    "eof": false
  }
}
```

```json
{
  "rpcVersion": "1.0",
  "id": "0194b900-0004-7000-8000-000000000004",
  "method": "process.kill",
  "sessionId": "0194b8c0-0001-7000-8000-000000000001",
  "sandboxId": "sbx_0194b900aaab70008000112233445566",
  "timestampIso": "2026-12-22T16:45:05.000Z",
  "params": {
    "processId": "proc_0194b900cccc70008000112233445566",
    "signal": "SIGTERM"
  }
}
```

```json
{
  "rpcVersion": "1.0",
  "id": "0194b900-0005-7000-8000-000000000005",
  "method": "health.ping",
  "sessionId": "0194b8c0-0001-7000-8000-000000000001",
  "sandboxId": "sbx_0194b900aaab70008000112233445566",
  "timestampIso": "2026-12-22T16:45:30.000Z",
  "params": {
    "seq": 1
  }
}
```

```json
{
  "rpcVersion": "1.0",
  "id": "0194b900-0006-7000-8000-000000000006",
  "method": "session.destroy",
  "sessionId": "0194b8c0-0001-7000-8000-000000000001",
  "sandboxId": "sbx_0194b900aaab70008000112233445566",
  "timestampIso": "2026-12-22T16:50:00.000Z",
  "params": {
    "reason": "session_completed",
    "graceMs": 1500
  }
}
```

## 5. Heartbeat (`30s`) and Auto-Recovery State Machine

The Host Broker sends `health.ping` every **`30s`** (with a `5s` per-ping response deadline) to `ocw-guestd`.

```mermaid
stateDiagram-v2
    [*] --> connected : "session.init verified"

    connected --> connected : "health.ping ACK (< 5s) every 30s"
    connected --> suspect : "health.ping timeout (miss 1)"
    suspect --> connected : "retry ping ACK within 3s"
    suspect --> unhealthy : "consecutive miss == 2"

    unhealthy --> recovering : "SandboxDriver.destroy + create fresh sandbox\n(keep host agent loop alive)"
    recovering --> connected : "re-init succeeded (<= 1 recovery per turn)"
    recovering --> failed_closed : "recovery failed or > 1 crash in turn"
```

### 5.1 Recovery Semantics (`ADR-001`)

- Because OpenCowork runs the agent loop on the host (`ADR-001`), a sandbox crash or heartbeat loss **never crashes the UI or loses conversation state**.
- When transitioning `unhealthy -> recovering`, the broker:
  1. Terminates the stalled hypervisor/container PID cleanly (`SandboxDriver.destroy`).
  2. Fails any in-flight `process.spawn` call on that sandbox with `ERR_SANDBOX_CRASHED_RECOVERING`.
  3. Re-provisions a fresh sandbox instance using the **authoritative server-side** `SandboxCreateConfig` (never resuming compromised guest RAM or trusting caller-supplied parameters).
  4. Notifies the host agent loop (`reflecting` state) with an `untrusted_data` system observation that the sandbox restarted cleanly with an empty `/tmp`.
