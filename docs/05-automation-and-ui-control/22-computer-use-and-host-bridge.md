---
id: OCW-022
title: Computer Use and Host Bridge Specification
status: Approved Draft
version: 1.0.0
module: 05-automation-and-ui-control
owner: Automation & Containment Working Group
dependencies:
  - OCW-002
  - OCW-003
  - OCW-020
  - OCW-027
  - OCW-028
threats:
  - THREAT-04
  - THREAT-07
  - THREAT-08
  - THREAT-10
requirements:
  - REQ-AUT-008
  - REQ-AUT-009
  - REQ-AUT-010
  - REQ-AUT-011
---

# 22 — Computer Use and Host Bridge Specification

## 1. Purpose and Risk Posture

When an application lacks a CLI, API, MCP server, or web interface (e.g., legacy desktop ERP software, native CAD tools, OS accessibility workflows), users may require GUI mouse and keyboard automation ("Computer Use"). Unlike shell commands or browser sessions, host OS GUI control operates **outside** the filesystem and network sandbox (`Trust Zone 3` in [03-system-architecture.md](../00-overview/03-system-architecture.md)). Any rogue click or keystroke could open a terminal, alter system settings, or read private host files (`THREAT-10`).

Accordingly, OpenCowork treats Host Computer Use as an **explicit opt-in, high-risk subsystem** governed by hardware kill switches, strict allowlists, bounding-box guards, and mandatory visual audit trails.

```mermaid
stateDiagram-v2
    [*] --> Disabled: "Default State (OFF)"
    Disabled --> Armed: "User Opt-In + Pre-Flight Check\n(MDM Flag != hard_disable)"
    Disabled --> LockedDisabled: "MDM enterprise_disable_cu == true"
    Armed --> Executing: "Action Passes App Allowlist,\nBBox Guard & Approval Gate"
    Executing --> Armed: "Action Complete +\nAfter-Screenshot Recorded"
    Armed --> Halted: "Global Hotkey Kill Switch\n(Ctrl+Shift+Esc / Cmd+Shift+.)"
    Executing --> Halted: "Global Hotkey Kill Switch\nor Focus Drift Detected"
    Halted --> Armed: "Explicit Human Reset"
```

## 2. Explicit Opt-In & Permanent Unsandboxed UI Badge (`REQ-AUT-008`)

1. **Off by Default:** The Host Computer Use Bridge (`ocw-cu-bridge`) `MUST` ship disabled (`computer_use.enabled = false`). The native OS accessibility/input driver (`CGEvent` on macOS, `XTest`/`libei` on Linux Wayland/X11, `SendInput`/`UIAutomation` on Windows) `MUST NOT` even be initialized or request OS accessibility permissions until the user explicitly enables Computer Use.
2. **Scoped Session Activation:** Enabling Computer Use in global settings only unlocks the capability; each individual session `MUST` additionally opt in via an explicit toggle (`enable_host_computer_use: true`) accompanied by a clear risk acknowledgment stating that actions run **unsandboxed on the host desktop**.
3. **Permanent UI Unsandboxed Badge:** Whenever Computer Use is armed or active in a session, the Desktop UI (`OCW-029`) `MUST` render:
   - A persistent, non-dismissible red banner in the session header: **`"UNSANDBOXED HOST CONTROL ACTIVE — Press Ctrl+Shift+Esc (or Cmd+Shift+.) to Kill"`**.
   - An always-on-top translucent screen border or floating mini-HUD showing `PAUSE / KILL` while an input sequence is executing.
4. **Unattended Prohibition:** Host Computer Use `MUST` be forbidden in `unattended` policy mode and cron/webhook-triggered sessions ([23-event-triggers-and-scheduler.md](23-event-triggers-and-scheduler.md)).

## 3. Pre-Flight Confirmation, Allowlists & Coordinate Validation (`REQ-AUT-009`)

Every Computer Use tool call (`cu_click`, `cu_type`, `cu_hotkey`, `cu_drag`, `cu_launch_app`) traverses the Host Broker's pre-flight validator before touching OS input APIs.

### 3.1 Application & Window Allowlists

1. **Explicit App Allowlist:** Each Computer Use session `MUST` bind an explicit `allowed_apps` list (by code-signed bundle ID on macOS, executable path + SHA-256 on Linux, or AppUserModelID/signed publisher on Windows). Default `allowed_apps` is empty (`[]`), meaning every app requires an initial user grant.
2. **Protected System Apps (Hard-Denied):** Unless explicitly overridden in `ask`-mode single-step confirmation with elevated OS auth, the Computer Use Bridge `MUST` reject focus or input into:
   - System terminals and shells (`Terminal.app`, `iTerm2`, `gnome-terminal`, `konsole`, `cmd.exe`, `powershell.exe`, `WindowsTerminal`).
   - System settings, keychain/credential managers (`Keychain Access`, `1Password`, `Bitwarden`, `KeePassXC`, `System Settings`).
   - OpenCowork's own approval dialogs (preventing self-click approval spoofing!).
3. **Focus-Drift Guard:** Immediately (`< 5 ms`) prior to dispatching a click or keystroke, the bridge `MUST` query the active foreground window owner. If the foreground window is not in `allowed_apps` (for example, a notification popup stole focus), the bridge `MUST` abort with `ERR_CU_FOCUS_DRIFT` and refuse input.

### 3.2 Bounding-Box & Coordinate Validation

1. **Normalized Screen Bounds:** Coordinates `MUST` be validated against the target display's logical DPI-scaled bounds (`[0, display.width) x [0, display.height)`) and further constrained to the **bounding box of the authorized foreground application window** (`window.bbox`).
2. **Self-Click Exclusion Zone:** The Host Broker computes the bounding box of all OpenCowork Desktop UI windows and approval cards and registers them as a mandatory **exclusion mask**. Any `cu_click` or `cu_drag` targeting coordinates inside an OpenCowork UI window `MUST` be rejected (`ERR_CU_SELF_TARGET_DENIED`).
3. **Rate & Velocity Limits:** Input dispatch `MUST` be rate-limited (default: max `10` pointer actions and `60` keystrokes per 5-second window) so the human operator can always perceive activity and engage the kill switch.

### 3.3 Action Pre-Flight Rules & Schema

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/computer-use-policy.v1.json",
  "title": "ComputerUsePolicy",
  "type": "object",
  "required": [
    "enabled",
    "enterprise_hard_disable",
    "allowed_apps",
    "blocked_apps",
    "confirm_every_action",
    "require_app_launch_approval",
    "recording"
  ],
  "additionalProperties": false,
  "properties": {
    "enabled": { "type": "boolean" },
    "enterprise_hard_disable": { "type": "boolean" },
    "allowed_apps": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["identifier", "platform", "allow_typing", "allow_hotkeys"],
        "additionalProperties": false,
        "properties": {
          "identifier": { "type": "string", "minLength": 1 },
          "platform": { "type": "string", "enum": ["macos", "linux", "windows"] },
          "allow_typing": { "type": "boolean" },
          "allow_hotkeys": { "type": "boolean" }
        }
      }
    },
    "blocked_apps": {
      "type": "array",
      "items": { "type": "string" }
    },
    "confirm_every_action": { "type": "boolean" },
    "require_app_launch_approval": { "type": "boolean" },
    "max_actions_per_minute": { "type": "integer", "minimum": 1, "maximum": 120 },
    "recording": {
      "type": "object",
      "required": ["capture_before_after", "file_mode", "ttl_hours", "redact_password_windows"],
      "additionalProperties": false,
      "properties": {
        "capture_before_after": { "type": "boolean" },
        "file_mode": { "type": "string", "const": "0600" },
        "ttl_hours": { "type": "integer", "minimum": 1, "maximum": 168 },
        "redact_password_windows": { "type": "boolean" }
      }
    }
  }
}
```

```typescript
export interface PreFlightCheckResult {
  allowed: boolean;
  requires_human_approval: boolean;
  reason_code:
    | "OK"
    | "ERR_CU_DISABLED"
    | "ERR_CU_MDM_LOCKED"
    | "ERR_CU_UNATTENDED_FORBIDDEN"
    | "ERR_CU_APP_NOT_ALLOWED"
    | "ERR_CU_PROTECTED_SYSTEM_APP"
    | "ERR_CU_FOCUS_DRIFT"
    | "ERR_CU_OUT_OF_WINDOW_BBOX"
    | "ERR_CU_SELF_TARGET_DENIED"
    | "ERR_CU_KILL_SWITCH_ENGAGED";
  foreground_app: string;
  target_bbox: { x: number; y: number; width: number; height: number };
}
```

## 4. Visual Before/After Audit Recording (`REQ-AUT-010`)

To close the observability gap (`THREAT-07`) while preventing credential leakage (`THREAT-08`):

1. **Mandatory Before/After Frame Capture:** For every executed Computer Use action, the Host Broker `MUST` capture a compressed PNG/WebP screenshot immediately before dispatch (`t_before`) with an overlaid red crosshair showing the exact target coordinate/bounding box, and `300 ms` after dispatch (`t_after`).
2. **Strict Local Storage (`0600` + TTL):** Recordings `MUST` be stored in `$OCW_DATA_DIR/cu-recordings/<session_id>/` with directory permissions `0700` and file permissions `0600` (`TEST-AUD-01`). Files `MUST` be encrypted at rest when disk encryption / SQLCipher vaulting is enabled.
3. **Automatic TTL Purge:** Recordings `MUST` expire automatically after the configured `ttl_hours` (default `24` hours; maximum `168` hours), and `MUST` be securely unlinked immediately when the user deletes the parent session.
4. **Live OTLP Metadata (No Raw Pixels by Default):** Each Computer Use action emits a live OTLP audit event ([28-audit-logging-and-opentelemetry.md](../06-security-and-ops/28-audit-logging-and-opentelemetry.md)) containing `(action_type, foreground_app, target_bbox, sha256_before, sha256_after, policy_decision)`. Typed text is redacted when entering input fields or password prompts.

## 5. Hardware/Global Hotkey Kill Switch & Enterprise MDM Hard-Disable (`REQ-AUT-011`)

### 5.1 Global OS-Level Kill Switch

1. **Registered Hotkeys:** On arming Computer Use, the Rust Host Broker `MUST` register an OS-level global hotkey listener directly with the host windowing/input subsystem (independent of the WebView UI thread so UI hangs cannot block cancellation):
   - **Linux / Windows:** `Ctrl+Shift+Esc` (or configurable secondary `Ctrl+Alt+Backspace`).
   - **macOS:** `Cmd+Shift+.` (Period) or `Ctrl+Option+Esc`.
2. **Fail-Safe Behavior:** Triggering the kill switch `MUST` synchronously within `< 25 ms`:
   - Drop all queued mouse/keyboard events in the native driver.
   - Release any held modifier keys (`Shift`, `Ctrl`, `Alt`, `Meta`) to prevent stuck modifiers.
   - Transition the session state to `CU_HALTED` and abort the active agent step.
   - Emit a high-priority `cu.kill_switch.triggered` OTLP audit event.

### 5.2 Enterprise MDM Hard-Disable Flag

Enterprise security teams frequently prohibit unsandboxed host GUI automation entirely across managed endpoints.

1. **Immutable MDM Flag:** OpenCowork reads signed OS MDM profiles (`/etc/opencowork/policy.signed.json` on Linux, `com.opencowork.desktop` Managed Preferences plist on macOS, `HKLM\SOFTWARE\Policies\OpenCowork` on Windows) ([27-permissions-and-approval-engine.md](../06-security-and-ops/27-permissions-and-approval-engine.md)).
2. **Hard-Disable Precedence:** When `enterprise_hard_disable: true` (or `org-deny` on `computer_use:*`), the Computer Use toggle in Settings `MUST` be grayed out with `"Disabled by your organization's security policy"`, the native OS input driver `MUST NOT` load into memory, and any RPC or tool call attempting to invoke Computer Use `MUST` fail immediately with `ERR_CU_MDM_LOCKED`.

## 6. Traceability & Verification

| Requirement | Threat Mitigated | Verification Test |
| :--- | :--- | :--- |
| `REQ-AUT-008` | `THREAT-10` | Verify CU defaults OFF, refuses `unattended`/cron sessions, and displays permanent UI badge |
| `REQ-AUT-009` | `THREAT-04`, `THREAT-10` | Verify clicks targeting OpenCowork approval cards or shells return `ERR_CU_SELF_TARGET_DENIED` / `ERR_CU_PROTECTED_SYSTEM_APP` |
| `REQ-AUT-010` | `THREAT-07`, `THREAT-08`, `THREAT-10` | Verify before/after frames write with `0600` mode and purge on session delete (`TEST-AUD-01`) |
| `REQ-AUT-011` | `THREAT-10` | Verify `Ctrl+Shift+Esc` / `Cmd+Shift+.` halts dispatch in `< 25 ms` and MDM flag locks driver |
