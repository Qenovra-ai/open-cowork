---
id: OCW-021
title: Isolated Browser Engine Specification
status: Approved Draft
version: 1.0.0
module: 05-automation-and-ui-control
owner: Automation & Containment Working Group
dependencies:
  - OCW-002
  - OCW-003
  - OCW-008
  - OCW-013
  - OCW-020
  - OCW-027
threats:
  - THREAT-01
  - THREAT-02
  - THREAT-04
  - THREAT-10
requirements:
  - REQ-AUT-001
  - REQ-AUT-002
  - REQ-AUT-003
  - REQ-AUT-004
  - REQ-AUT-005
  - REQ-AUT-006
  - REQ-AUT-007
---

# 21 — Isolated Browser Engine Specification

## 1. Purpose and Architectural Context

Browser automation is one of the highest-risk surfaces in desktop AI coworkers. Attaching directly to a user's daily browser profile exposes every authenticated session (banking, corporate SSO, primary email, cloud consoles), saved passwords, and active tabs to indirect prompt injection (`THREAT-04`, `THREAT-10`). Per `ADR-006` ([36-architecture-decision-records.md](../08-delivery-and-adrs/36-architecture-decision-records.md)), OpenCowork `MUST` execute web automation inside an **ephemeral containerized Chromium/Playwright runtime** by default rather than controlling the user's host browser.

```mermaid
flowchart LR
    Core["Agent Runtime\n(Host Control Plane)"] -->|"Tool Call: browser_*"| AE["Approval & Policy Engine\n(Per-Domain Gate)"]
    AE -->|"Allowed + Scoped"| Broker["Browser Broker\n(Host Rust/TS)"]
    Broker -->|"CDP over UDS\n(/run/ocw/cdp-sid.sock)"| Cont["Isolated Playwright Container\n(Ephemeral tmpfs Profile, Non-Root)"]
    Cont -->|"HTTP/HTTPS Proxy Only\n(No Direct NIC)"| Proxy["Capability Egress Proxy\n(Domain/Path/Method Rules)"]
    Proxy -->|"Allowed Origin"| Web["Public Web / Target Site"]
    Cont -.->|"CAPTCHA / Auth Wall"| Handoff["Human Handoff Modal\n(Live Stream, No Bypass)"]
```

## 2. Ephemeral Containerized Chromium Runtime (`REQ-AUT-001`, `REQ-AUT-003`)

### 2.1 Container & Profile Isolation

1. **Ephemeral Session Profile (`REQ-AUT-001`):** Every browser session `MUST` launch a fresh Chromium user-data directory (`--user-data-dir=/tmp/ocw-profile-<session_id>`) backed by memory-capped `tmpfs` (default `512 MiB`). On session termination or crash, the host broker `MUST` unmount and destroy the `tmpfs` profile (`TEST-AUD-01`).
2. **Non-Privileged Container Spec (`REQ-AUT-003`):** The Playwright/Chromium container `MUST` run as an unprivileged UID (`10001`), with `--cap-drop=ALL`, `NoNewPrivileges=1`, a strict seccomp profile permitting Chromium's user-namespace/renderer sandbox or `--no-sandbox` only inside a dedicated rootless user namespace/MicroVM, and `read_only: true` rootfs with writable mounts restricted to `/tmp` and `/dev/shm` (`1 GiB` cap).
3. **Zero Host-Filesystem Visibility:** The browser container `MUST NOT` mount `$HOME`, `~/.config/google-chrome`, `~/.mozilla`, or host workspace directories except an explicitly staged `/uploads` read-only staging directory populated per `browser_upload` tool approval ([11-filesystem-mounts-and-path-security.md](../02-sandboxing/11-filesystem-mounts-and-path-security.md)). Downloads `MUST` land in `/downloads` and undergo MIME/extension inspection before surfacing to the workspace.
4. **CDP over Unix Domain Socket (`REQ-AUT-003`):** Chromium's Chrome DevTools Protocol (CDP) `MUST NOT` bind to `0.0.0.0` or host TCP loopback (`127.0.0.1:9222`) where local processes or SSRF payloads could hijack it. Instead, Chromium listens on a named pipe or UDS (`--remote-debugging-pipe` bridged to `/run/ocw/sessions/<session_id>/cdp.sock` with `0600` permissions owned by the broker UID).

### 2.2 Container Launch Configuration (YAML)

```yaml
browser_runtime:
  engine: chromium-playwright
  image: ghcr.io/opencowork/browser-sandbox:1.0.0@sha256:4a8f3b7c9e2d1a0f5b6c8d7e9a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b
  uid: 10001
  gid: 10001
  read_only_rootfs: true
  tmpfs:
    - path: /tmp/ocw-profile
      size_mb: 512
      mode: "0700"
    - path: /dev/shm
      size_mb: 1024
  resources:
    cpus: 2.0
    memory_mb: 2048
    pids_limit: 256
  cdp_transport:
    type: unix_socket
    socket_mode: "0600"
    max_frame_bytes: 16777216
  network:
    mode: proxy_only
    http_proxy_env: http://127.0.0.1:18080
    block_direct_egress: true
    block_webrtc_host_ips: true
    disable_service_workers_on_untrusted: false
```

## 3. Accessibility-Tree (a11y) DOM Serialization (`REQ-AUT-002`)

Passing raw `1920x1080` PNG screenshots on every browser step inflates multimodal token usage by 10x–30x and exposes the planner to visual prompt injection rendered in images. OpenCowork `MUST` use **Accessibility-Tree (a11y) DOM serialization** as the primary page representation, falling back to cropped viewport screenshots only when spatial layout or canvas verification is explicitly requested.

### 3.1 Serialization Pipeline

1. **Snapshot Extraction:** Using CDP `Accessibility.getFullAXTree` paired with bounding-box geometry (`DOM.getBoxModel`), the browser worker assigns deterministic ephemeral element IDs (`ref: "e1"`, `"e2"`, ...) scoped to the current navigation sequence (`nav_seq`).
2. **Pruning & Token Budget:** Non-interactive decorative nodes (`generic` containers without text, `none`, hidden `aria-hidden="true"` nodes, `display:none`) `MUST` be pruned. Serialized output `MUST` be capped at `12,000` characters (`~3,000` tokens) per observation with cursor pagination (`offset_ref`) for long tables/feeds.
3. **Trust Envelope Wrapping:** All serialized a11y nodes, visible text, and URLs `MUST` be wrapped inside an `untrusted_data` Trust Envelope with origin metadata before entering the LLM context ([26-prompt-injection-defense-architecture.md](../06-security-and-ops/26-prompt-injection-defense-architecture.md)).

### 3.2 Canonical TypeScript Snapshot Contract

```typescript
export interface A11yNodeRef {
  ref: string; // e.g., "e42" (invalidated on navigation)
  role: string; // button | link | textbox | checkbox | heading | row | ...
  name: string; // truncated to 240 chars, control chars stripped
  value?: string; // redacted as "[REDACTED_SENSITIVE]" if password/CC/token input
  checked?: boolean | "mixed";
  disabled?: boolean;
  expanded?: boolean;
  bbox: { x: number; y: number; width: number; height: number };
}

export interface BrowserObservation {
  session_id: string;
  nav_seq: number;
  url: string;
  origin: string;
  title: string;
  trust_level: "untrusted_data";
  truncated: boolean;
  total_nodes: number;
  elements: A11yNodeRef[];
  text_excerpt: string; // main landmark Markdown/text digest, <= 8192 bytes
  screenshot_artifact_id?: string; // only present when explicitly requested
}
```

## 4. Per-Domain Permission Gate & Egress Routing (`REQ-AUT-004`)

All network traffic from the browser container `MUST` traverse the host **Capability Egress Proxy** ([13-capability-egress-proxy.md](../03-networking-and-keys/13-capability-egress-proxy.md)). Direct `socket()` / DNS outside the proxy namespace is blocked at the container network namespace level (`TEST-PX-02`).

1. **Navigation Pre-Flight:** Before `page.goto(url)` or cross-origin form submission, the Browser Broker checks the target origin against the session's **Domain Capability Policy**.
2. **State-Changing vs. Read-Only Web Actions:**
   - In `read-only` mode, `browser_click` on submit buttons, `browser_type` into forms (other than search boxes tagged read-only), `browser_upload`, and HTTP `POST`/`PUT`/`DELETE` navigation transitions `MUST` be blocked or escalated.
   - In `ask` / `auto-safe` modes, navigating to a **new domain** not in the session allowlist `MUST` trigger an approval card showing `(domain, purpose, cookie_state)` ([27-permissions-and-approval-engine.md](../06-security-and-ops/27-permissions-and-approval-engine.md)).
3. **SSRF & Localhost Protection:** Requests to `127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`, and `.local`/`.internal` DNS names `MUST` be denied unless an explicit `localhost_dev_preview` capability is bound to a single port.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/browser-domain-policy.v1.json",
  "title": "BrowserDomainPolicy",
  "type": "object",
  "required": ["session_id", "default_action", "allow_domains", "deny_domains", "max_navigations_per_min"],
  "additionalProperties": false,
  "properties": {
    "session_id": { "type": "string", "minLength": 8 },
    "default_action": { "type": "string", "enum": ["ask", "deny"] },
    "allow_domains": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["origin", "permissions"],
        "additionalProperties": false,
        "properties": {
          "origin": { "type": "string", "pattern": "^https?://[a-zA-Z0-9.-]+(:[0-9]+)?$" },
          "permissions": {
            "type": "array",
            "items": { "type": "string", "enum": ["read", "interact", "form_submit", "download", "upload"] }
          },
          "cookie_import_allowed": { "type": "boolean" }
        }
      }
    },
    "deny_domains": {
      "type": "array",
      "items": { "type": "string" }
    },
    "max_navigations_per_min": { "type": "integer", "minimum": 1, "maximum": 120 }
  }
}
```

## 5. Selective Per-Site Cookie Import & Denylist (`REQ-AUT-005`)

Users frequently ask OpenCowork to operate on an authenticated internal portal or SaaS dashboard without re-entering credentials on every ephemeral run. OpenCowork supports **optional selective per-site cookie import** rather than bulk profile cloning:

1. **Opt-In Per-Origin Export:** When explicitly triggered by the user in UI/CLI (`opencowork browser import-cookies --domain docs.internal.example`), the Host Broker reads cookies **solely** for the exact `(domain, path)` tuple from the user's selected host browser store (via OS keychain decryption on host only) and injects them via CDP `Network.setCookies` into the ephemeral container.
2. **Hard-Blocked High-Risk Categories (`MUST NOT` Override by Default):** The Host Broker maintains an immutable built-in denylist of high-risk domains that `MUST` refuse automated cookie import unless a signed Enterprise MDM override (`allow_high_risk_cookie_import`) is present and re-authenticated via OS biometrics/passphrase:
   - **Banking & Payments:** `*.chase.com`, `*.bankofamerica.com`, `*.paypal.com`, `*.stripe.com`, `*.wise.com`, etc.
   - **Primary Email & Workspace Roots:** `mail.google.com`, `outlook.live.com`, `outlook.office.com`, `mail.proton.me`.
   - **Identity Providers / SSO Roots:** `accounts.google.com`, `login.microsoftonline.com`, `*.okta.com`, `*.auth0.com`, `github.com/login`.
3. **Ephemeral Lifetime:** Imported cookies live solely inside the container's `tmpfs` memory and are destroyed when the session closes. OpenCowork `MUST NOT` write imported cookies back to disk or into SQLite session history.

## 6. Sensitive-Field Redaction & Human CAPTCHA Handoff (`REQ-AUT-006`)

### 6.1 Sensitive-Field Redaction Caveats

1. **Input Masking:** When extracting the a11y tree or DOM attributes, fields matching `input[type="password"]`, `autocomplete="cc-*"`, `autocomplete="one-time-code"`, or ARIA labels containing `password|cvv|ssn|api[-_ ]?key|secret|token` `MUST` have their `value` replaced with `"[REDACTED_SENSITIVE]"` before leaving the Browser Broker.
2. **Caveat — Visual & Custom Canvas Fields:** Single-page apps frequently render custom non-`<input>` divs, `<canvas>` payment widgets, or 2FA QR codes that evade HTML attribute heuristics. Therefore:
   - Screenshots captured for debugging `MUST` apply a blur/mask over bounding boxes of known sensitive selectors and `MUST NOT` be retained past the session TTL (`0600` local file mode).
   - Users `MUST` be warned in the UI whenever an authenticated session grants screenshot capture.

### 6.2 Human CAPTCHA & Anti-Bot Handoff Protocol

OpenCowork `MUST NEVER` attempt to solve, bypass, click through, or automate CAPTCHAs, WebAuthn prompts, or anti-bot gates (reCAPTCHA, hCaptcha, Cloudflare Turnstile, Altcha, SMS/TOTP challenges).

```mermaid
sequenceDiagram
    participant Agent as Agent Runtime
    participant Brk as Browser Broker
    participant Cont as Chromium Container
    participant UI as Desktop / Web UI
    participant User as Human Operator

    Cont-->>Brk: Detect challenge selector / HTTP 403 bot gate
    Brk->>Agent: Return status: NEEDS_HUMAN_HANDOFF (reason: CAPTCHA_OR_AUTH)
    Agent->>UI: Render interactive viewport stream + "Your Action Needed" banner
    User->>UI: Solves CAPTCHA / completes login directly in streamed viewport
    UI->>Brk: User clicks "Resume Agent" (interactive lock released)
    Brk->>Agent: Resume with refreshed A11y observation (untrusted_data)
```

1. **Detection & Pause:** Upon detecting known challenge frames (`challenges.cloudflare.com`, `google.com/recaptcha`, `hcaptcha.com`, `arkoselabs.com`) or `HTTP 403`/`429` anti-bot interstitials, the container worker `MUST` halt tool execution immediately and return `error_code: "ERR_BOT_GATE_HANDOFF"` to the Agent Runtime.
2. **Interactive Takeover:** In Desktop mode, the UI opens a live noVNC/WebRTC-local viewport stream bound exclusively to the UDS/loopback authenticated UI session so the user can complete the challenge directly. In headless/CLI mode (`OCW-030`), the session pauses in `waiting_for_human` state and emits a signed handoff link or terminal notice.
3. **No Automated Retries:** The Agent Runtime `MUST NOT` issue automated reload/click loops against a `ERR_BOT_GATE_HANDOFF` page.

## 7. Optional Opt-In Host Chrome Extension Adapter (`REQ-AUT-007`)

For enterprise workflows that genuinely require hardware smart-card/mTLS certificates or pre-authenticated corporate browser extensions unavailable in containers, OpenCowork provides an **optional, disabled-by-default Host Chrome Extension Adapter**.

1. **Explicit Opt-In & Risk Banner:** Enabling the adapter requires toggling `browser.host_extension_adapter.enabled = true` in Settings and acknowledging a permanent warning modal (`"HIGHER RISK: Agent is attached to your real host browser profile and active cookies"`).
2. **Permanent UI Indicator:** While connected, both the OpenCowork header and the Chrome Extension badge `MUST` display a high-contrast amber/red indicator (`"HOST BROWSER ATTACHED — UNISOLATED PROFILE"`).
3. **Per-Tab Explicit Grant:** The extension uses Chrome's `activeTab` / explicit tab-group binding rather than `<all_urls>` background access. The agent `MUST NOT` read, list, or switch to ungranted tabs.
4. **MDM Enforcement:** Enterprise MDM policies ([27-permissions-and-approval-engine.md](../06-security-and-ops/27-permissions-and-approval-engine.md)) `MAY` permanently lock `allow_host_browser_adapter: false`.

## 8. Traceability & Verification

| Requirement | Threat Mitigated | Verification Test |
| :--- | :--- | :--- |
| `REQ-AUT-001` | `THREAT-10` | Verify container profile is `tmpfs`-backed and destroyed on exit (`TEST-AUD-01`) |
| `REQ-AUT-002` | `THREAT-04` | Verify a11y serialization strips hidden nodes and wraps output in `untrusted_data` (`TEST-PI-01`) |
| `REQ-AUT-003` | `THREAT-01`, `THREAT-10` | Verify CDP listens only on `0600` UDS/pipe; TCP `9222` closed |
| `REQ-AUT-004` | `THREAT-02`, `THREAT-10` | Verify direct container egress blocked; proxy enforces domain/method rules (`TEST-PX-02`) |
| `REQ-AUT-005` | `THREAT-10` | Verify banking/email/SSO cookie import denied by default |
| `REQ-AUT-006` | `THREAT-02`, `THREAT-10` | Verify password inputs redact to `[REDACTED_SENSITIVE]` and CAPTCHA pauses execution |
| `REQ-AUT-007` | `THREAT-10` | Verify host extension adapter is OFF by default and honors MDM disable flag |
