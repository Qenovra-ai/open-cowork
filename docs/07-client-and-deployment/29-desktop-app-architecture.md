---
id: OCW-029
title: Desktop Application Architecture (Tauri v2)
status: Approved Draft
version: 1.0.0
module: 07-client-and-deployment
owner: Client & Desktop Engineering
dependencies:
  - OCW-003
  - OCW-004
  - OCW-011
  - OCW-021
  - OCW-024
  - OCW-027
  - OCW-028
threats:
  - THREAT-01
  - THREAT-03
  - THREAT-04
  - THREAT-07
  - THREAT-08
  - THREAT-09
  - THREAT-10
requirements:
  - REQ-ARCH-001
  - REQ-ARCH-002
  - REQ-CLI-001
  - REQ-CLI-002
  - REQ-CLI-003
  - REQ-SEC-004
---

# 29 — Desktop Application Architecture (Tauri v2)

## 1. Overview & Shell Selection (`ADR-002`)

Per [36-architecture-decision-records.md](../08-delivery-and-adrs/36-architecture-decision-records.md) (`ADR-002`), the OpenCowork desktop client is built on **Tauri v2** (`Rust` host broker + OS-native webview running a `React 19` / `TypeScript` UI), supervising the Node.js 22 agent runtime (`packages/agent-core`) and Go capability egress proxy (`packages/egress-proxy`) as authenticated local sidecars.

### 1.1 Electron Parity Alternative Note

An Electron parity wrapper (`apps/desktop-electron`) `MAY` be maintained as a community build target for environments where older Linux WebKitGTK builds exhibit GPU compositing defects. Any Electron parity build `MUST` preserve identical security invariants:
- `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `webSecurity: true`, and `allowRunningInsecureContent: false`.
- Strict preload `contextBridge` channel allowlist matching the Tauri IPC contract defined in Section 3.
- Native Rust/N-API or Go sidecar supervision so credentials and filesystem mount brokers never enter the Chromium renderer or Electron preload script.

## 2. Multi-Process & Multi-Window Isolation Architecture

OpenCowork enforces strict process and origin separation across three distinct window classes so untrusted HTML artifacts or browsed web pages cannot invoke privileged desktop IPC commands.

```mermaid
flowchart TB
    subgraph RustBroker["Tauri v2 Rust Host Broker (Privileged)"]
        IPC["Typed IPC Router & Capability Gate"]
        Sidecar["Sidecar Supervisor\n(Node.js Core + Go Proxy)"]
        Updater["Ed25519 Signed Auto-Updater"]
        Pairing["E2EE Mobile Pairing Relay\n(X25519 + Noise_IK)"]
        Audit["Host Audit Emitter (SQLite + OTLP)"]
    end

    subgraph WinMain["Window 1: Main App (tauri://localhost)"]
        ReactUI["React 19 Workspace UI\n(Full IPC Allowlist)"]
    end

    subgraph WinArtifact["Window 2: Artifact Preview (sandbox://artifact)"]
        ArtWeb["Sandboxed HTML/Doc Preview\n(Zero Tauri IPC; strict CSP)"]
    end

    subgraph WinBrowser["Window 3: Isolated Browser View"]
        Playwright["Containerized Playwright Stream / CDP\n(Zero Host FS or Tauri IPC)"]
    end

    ReactUI <-->|"Capabilities JSON Allowlist"| IPC
    IPC <-->|"Framed UDS / Stdio JSON-RPC"| Sidecar
    IPC --> Audit
    Pairing -->|"device_id + client_type"| IPC
    Updater -->|"Verified Binary Replace"| RustBroker
    ArtWeb -.->|"Blocked from __TAURI_INTERNALS__"| IPC
    Playwright -.->|"Blocked from __TAURI_INTERNALS__"| IPC
```

### 2.1 Window Isolation Requirements

1. **REQ-CLI-001 — Zero-IPC Artifact & Browser Windows:**
   - The Main App window (`label: "main"`) `MUST` be the sole window bound to privileged Tauri IPC capabilities.
   - Artifact Preview windows (`label: "artifact-*"`) `MUST` load from a custom isolated protocol (`sandbox://artifact/<session_id>/<artifact_id>`) with `withGlobalTauri: false`, `incognito: true`, and zero registered Tauri capabilities.
   - Embedded browser inspection views (`label: "browser-*"`) `MUST` render frames from the containerized Playwright engine ([21-isolated-browser-engine.md](../05-automation-and-ui-control/21-isolated-browser-engine.md)) and `MUST NOT` share cookies, `localStorage`, IndexedDB, or IPC bridges with the Main App window.
2. **REQ-CLI-002 — Fail-Closed Sidecar Lifecycle:**
   - On startup, the Rust host broker `MUST` verify SHA-256 checksums of bundled sidecar binaries (`opencowork-core`, `opencowork-proxy`) before spawning them.
   - If the sandbox backend check fails during sidecar initialization, the desktop shell `MUST` display a blocking recovery banner and `MUST NOT` downgrade to unsandboxed execution ([08-sandbox-driver-interface.md](../02-sandboxing/08-sandbox-driver-interface.md)).

## 3. Tauri v2 Capability & IPC Command Allowlist

OpenCowork replaces broad Tauri plugin permissions with a minimal, explicitly typed capability manifest (`apps/desktop/src-tauri/capabilities/main-window.json`). Shell execution (`tauri-plugin-shell:allow-execute` for arbitrary commands), arbitrary filesystem read/write (`fs:allow-read-all`), and HTTP fetch from the webview are **disabled**.

### 3.1 Capability Manifest (`main-window.json`)

```json
{
  "$schema": "https://schema.tauri.app/config/2",
  "identifier": "main-window-capability",
  "description": "Least-privilege capability allowlist restricted strictly to the main OpenCowork workspace window.",
  "windows": [
    "main"
  ],
  "remote": {
    "urls": []
  },
  "permissions": [
    "core:window:allow-set-title",
    "core:window:allow-minimize",
    "core:window:allow-maximize",
    "core:window:allow-close",
    "core:event:default",
    "dialog:allow-open",
    "dialog:allow-save",
    "notification:default",
    "updater:allow-check",
    "updater:allow-download-and-install",
    "opencowork:allow-session-create",
    "opencowork:allow-session-cancel",
    "opencowork:allow-session-delete",
    "opencowork:allow-workspace-authorize-folder",
    "opencowork:allow-approval-respond",
    "opencowork:allow-keypool-upsert-ref",
    "opencowork:allow-artifact-open-preview",
    "opencowork:allow-computer-use-toggle",
    "opencowork:allow-pairing-qr-issue",
    "opencowork:allow-kill-switch-engage"
  ]
}
```

### 3.2 Rust IPC Broker Implementation

Every custom Tauri command `MUST` validate caller window label, verify argument schemas, enforce host-side path canonicalization (`realpath`), and emit an audit event before forwarding to the Node.js control plane.

```rust
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tauri::{AppHandle, State, WebviewWindow};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountMode {
    Ro,
    Rw,
    RwNoDelete,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeFolderRequest {
    pub session_id: String,
    pub raw_path: String,
    pub mode: MountMode,
}

#[derive(Debug, Serialize)]
pub struct AuthorizeFolderResponse {
    pub mount_id: String,
    pub canonical_path: String,
    pub mode: String,
}

#[tauri::command]
pub async fn workspace_authorize_folder(
    window: WebviewWindow,
    app: AppHandle,
    broker: State<'_, crate::BrokerState>,
    req: AuthorizeFolderRequest,
) -> Result<AuthorizeFolderResponse, String> {
    if window.label() != "main" {
        return Err("IPC_FORBIDDEN_WINDOW".to_string());
    }

    let canonical: PathBuf = std::fs::canonicalize(&req.raw_path)
        .map_err(|_| "PATH_CANONICALIZATION_FAILED".to_string())?;

    // REQ-SBX-001 / THREAT-01: Reject host root, system roots, and home-root mounts.
    if crate::policy::is_forbidden_host_root(&canonical) {
        broker.audit_denied_mount(&req.session_id, &canonical, "FORBIDDEN_ROOT").await;
        return Err("FORBIDDEN_MOUNT_TARGET".to_string());
    }

    // Verify user explicitly picked this path (or descendant) via OS native dialog grant.
    if !broker.dialog_grants().is_authorized(&canonical) {
        return Err("MISSING_NATIVE_DIALOG_GRANT".to_string());
    }

    let res = broker
        .register_workspace_mount(&app, &req.session_id, canonical, req.mode)
        .await
        .map_err(|e| e.code().to_string())?;

    Ok(res)
}
```

## 4. Webview CSP & Binary Hardening

The `tauri.conf.json` configuration `MUST` enforce strict Content Security Policy headers on both the main UI and artifact preview windows, disable remote URL loading in the main webview, and configure the Ed25519 auto-updater.

```json
{
  "$schema": "https://schema.tauri.app/config/2",
  "productName": "OpenCowork",
  "version": "1.0.0",
  "identifier": "org.opencowork.desktop",
  "build": {
    "frontendDist": "../dist"
  },
  "app": {
    "withGlobalTauri": false,
    "security": {
      "csp": {
        "default-src": "'self'",
        "script-src": "'self'",
        "style-src": "'self' 'unsafe-inline'",
        "img-src": "'self' asset: https://asset.localhost data: blob:",
        "font-src": "'self' data:",
        "connect-src": "'self' ipc: http://ipc.localhost ws://127.0.0.1:*",
        "object-src": "'none'",
        "base-uri": "'none'",
        "frame-ancestors": "'none'",
        "form-action": "'none'"
      },
      "freezePrototype": true,
      "headers": {
        "X-Content-Type-Options": "nosniff",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp"
      }
    },
    "windows": [
      {
        "label": "main",
        "title": "OpenCowork",
        "width": 1280,
        "height": 840,
        "minWidth": 960,
        "minHeight": 640,
        "devtools": false
      }
    ]
  },
  "plugins": {
    "updater": {
      "active": true,
      "endpoints": [
        "https://releases.opencowork.org/{{target}}/{{arch}}/{{current_version}}"
      ],
      "dialog": true,
      "pubkey": "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDhFNEI5QzJBMUUzRjQwNTYKUlVTN0tMWTlNUDJRU1RXVlhZMTIzNDU2Nzg5MEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaCg=="
    }
  }
}
```

### 4.1 Ed25519 Signed Auto-Updater Rules

1. Every release artifact (`AppImage`, `.deb`, `.dmg`, `.msi`) and update manifest `MUST` be signed offline using the project's Ed25519 release key via `tauri-signer` and attested with SLSA Level 3 provenance ([33-monorepo-layout-and-coding-standards.md](../08-delivery-and-adrs/33-monorepo-layout-and-coding-standards.md)).
2. The desktop updater `MUST` reject downgrade versions unless explicitly authorized via local CLI flag `--allow-downgrade-signed`.
3. Enterprise MDM deployments (`enterprise_policy.json`, [27-permissions-and-approval-engine.md](../06-security-and-ops/27-permissions-and-approval-engine.md)) `MAY` override `endpoints` to point to an internal mirror or disable auto-updates completely (`"auto_update": "disabled"`).

## 5. Optional E2EE Mobile-to-Desktop Remote Pairing

Unlike legacy dispatch mechanisms that exposed unattributed remote sessions, OpenCowork provides an **opt-in, disabled-by-default** mobile-to-desktop remote pairing channel over an end-to-end encrypted relay (or direct Tailscale/WireGuard peer).

```mermaid
sequenceDiagram
    participant M as Mobile Client
    participant Relay as Untrusted Blind Relay (WSS)
    participant Broker as Desktop Rust Broker
    participant Audit as Audit Store / OTLP

    Note over Broker: Pairing disabled until user enables it
    Broker->>Broker: Generate ephemeral X25519 keypair + 6-digit SAS
    Broker-->>M: Display QR (relay_url, desktop_pubkey, pairing_nonce)
    M->>Relay: Noise_IK Handshake Init (mobile_pubkey, device_id)
    Relay->>Broker: Forward encrypted handshake
    Broker->>Broker: Verify SAS confirmation on desktop UI
    Broker->>Audit: Emit pairing.device_linked (device_id, client_type: "mobile_ios")
    M->>Relay: E2EE Prompt / Approval Response (signed with device key)
    Relay->>Broker: Forward ciphertext (relay cannot decrypt)
    Broker->>Audit: Emit session.prompted (client_type: "mobile_ios", device_id)
```

### 5.1 Pairing & Attribution Invariants (`REQ-CLI-003`)

1. **Zero Relay Visibility:** All payloads between the mobile companion and desktop broker `MUST` be encrypted using the Noise Protocol (`Noise_IK_25519_ChaChaPoly_BLAKE2s`). The relay server only observes opaque ciphertext and routing tokens.
2. **Mandatory Audit Attribution (`REQ-SEC-004` / `THREAT-07`):** Every prompt, approval decision, file grant, or kill-switch command arriving via mobile pairing `MUST` carry non-spoofable host-verified attribution fields in both SQLite audit logs and live OTLP spans ([28-audit-logging-and-opentelemetry.md](../06-security-and-ops/28-audit-logging-and-opentelemetry.md)):
   - `client_type`: `"desktop_tauri"` | `"mobile_ios"` | `"mobile_android"` | `"cli"` | `"web_sso"`
   - `device_id`: SHA-256 fingerprint of the paired Ed25519 device public key (or local host hardware UUID hash).
3. **Destructive Action Guard:** Mobile clients `MUST NOT` bypass `ask_user` approval gates, and `MUST NOT` authorize new host folders (`workspace_authorize_folder`) remotely; folder authorization requires physical interaction with the desktop OS native file picker.
4. **Enterprise Disablement:** Organizations `MAY` disable mobile pairing globally via MDM policy (`"allow_remote_pairing": false`).

## 6. Traceability Matrix

| Requirement / Threat | Control in This Document | Verification Test |
| :--- | :--- | :--- |
| `THREAT-01` / `REQ-ARCH-001` | Rust IPC `workspace_authorize_folder` canonicalization & root denial | `TEST-SR-01`, `TEST-SR-02` |
| `THREAT-03` / `REQ-CLI-001` | Main-window-only capability JSON; zero IPC in artifact/browser windows | `TEST-RPC-01` |
| `THREAT-07` / `REQ-CLI-003` | Mandatory `client_type` & `device_id` attribution on every paired action | `TEST-AUD-01` |
| `THREAT-10` / `REQ-CLI-001` | Isolated browser window stream without host cookie/IPC sharing | `TEST-PI-01` |
