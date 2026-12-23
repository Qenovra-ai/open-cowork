---
id: OCW-032
title: UX Design, Non-Technical Workflows, and Accessibility (WCAG 2.2 AA)
status: Approved Draft
version: 1.0.0
module: 07-client-and-deployment
owner: Product Design & Frontend Engineering
dependencies:
  - OCW-004
  - OCW-005
  - OCW-011
  - OCW-015
  - OCW-022
  - OCW-024
  - OCW-027
  - OCW-029
threats:
  - THREAT-01
  - THREAT-04
  - THREAT-05
  - THREAT-09
  - THREAT-10
requirements:
  - REQ-UX-001
  - REQ-UX-002
  - REQ-UX-003
  - REQ-UX-004
  - REQ-UX-005
---

# 32 — UX Design, Non-Technical Workflows, and Accessibility (WCAG 2.2 AA)

## 1. Design Philosophy

OpenCowork serves **non-technical knowledge workers** alongside engineers and security teams. Every safety boundary (`ro`/`rw`/`rw-no-delete` mounts, approval gates, multi-key budget limits, Computer Use opt-in) `MUST` be communicated in clear, plain English without requiring users to parse bash syntax, seccomp profiles, or HTTP status codes.

```mermaid
stateDiagram-v2
    [*] --> FolderOnboarding: New Session
    FolderOnboarding --> ReadyToPrompt: Folders Mounted with Visual Badges
    ReadyToPrompt --> OODARunning: User Submits Goal
    OODARunning --> ApprovalCard: Medium/High-Risk Action Triggered
    ApprovalCard --> OODARunning: User Clicks Approve / Deny
    OODARunning --> DiffReview: Files Created or Modified
    DiffReview --> ReadyToPrompt: User Accepts or Reverts Changes
    OODARunning --> KillSwitchHalted: User Presses Emergency Stop
```

## 2. Core Non-Technical User Experience Blueprints

### 2.1 Guided Workspace Folder Picker & Mount-Mode Badges (`REQ-UX-001`)

Before starting a task that touches local files, the workspace drawer presents a guided folder picker backed by the OS native dialog ([29-desktop-app-architecture.md](29-desktop-app-architecture.md)):
- **Forbidden Root Explanations:** If a user attempts to pick `/` or their entire home directory, the UI explains in plain language: *"To protect your personal files and passwords, please pick a specific project folder (like `Documents/Taxes-2026`) rather than your entire computer or home folder."*
- **Visual Mount-Mode Badges:** Each mounted folder displays a persistent pill badge with icon, text label (never color alone), and one-click mode selector:
  - `Read Only` (Lock icon): *"Can read files, cannot change or delete anything."* (`ro`)
  - `No Delete` (Shield-Plus icon, **default for writable folders**): *"Can create and edit files, cannot delete existing files."* (`rw-no-delete`)
  - `Read & Write` (Pencil icon): *"Can create, edit, and delete files inside this folder."* (`rw`)

### 2.2 Live OODA Execution Timeline & Sub-Agent Tree (`REQ-UX-002`)

Rather than a black-box spinner or scrolling terminal dump, the center pane renders a structured, collapsible **OODA Activity Timeline** driven by SSE events (`04-agent-loop-and-state-machine.md`):
- **Phase Pills:** `Observe` (reading files/context) → `Orient` (planning steps) → `Decide` (waiting for policy/approval) → `Act` (running sandboxed step or MCP call).
- **Sub-Agent Hierarchy Tree:** Spawned sub-agents appear as nested child nodes showing their scoped purpose, active model tier, virtual-key spend (`$0.04 / $0.50 cap`), and `Untrusted Return` badge whenever data flows back from web pages or documents (`THREAT-06`).
- **Progressive Technical Disclosure:** Non-technical labels appear by default (e.g., *"Sorting 42 PDF invoices by date"*); clicking **View Technical Details** expands the exact sandbox command, mount path, and exit code.

### 2.3 Side-by-Side File Diff & Artifact Preview Viewer (`REQ-UX-003`)

Whenever the coworker creates or modifies workspace files or deliverables ([24-artifacts-docs-and-output-pipeline.md](../05-automation-and-ui-control/24-artifacts-docs-and-output-pipeline.md)):
- Text, Markdown, CSV, and code changes open in a **side-by-side (or unified narrow-viewport) diff viewer** highlighting additions, deletions, and line counts, with a single-click **Revert File** button backed by pre-mutation snapshots.
- Rich deliverables (`.docx`, `.xlsx`, `.pptx`, `.pdf`, sandboxed `.html`) render inside the isolated zero-IPC preview pane (`29-desktop-app-architecture.md`) alongside a **Download / Open in Workspace** action.

### 2.4 Plain-English Approval Cards & Fatigue Prevention (`REQ-UX-004`)

To eliminate **approval fatigue** (users blindly clicking "Allow" on raw `curl` or `bash` dialogs, enabling `THREAT-04` and `THREAT-05`), every `ask_user` gate renders a structured **Plain-English Approval Card** translated deterministically by the host broker:

| Field | Example Non-Technical Rendering | Security Purpose |
| :--- | :--- | :--- |
| **What it wants to do** | *"Save an updated team rule to your persistent memory (`AGENTS.md`)."* | Surfaces `THREAT-05` persistent poisoning clearly. |
| **Why / Source Trigger** | *"Triggered while reading untrusted email attachment `invoice_884.pdf`."* | Highlights untrusted provenance (`THREAT-04`). |
| **Exact Scope & Destination** | *"Writes 14 lines to `Documents/Work/AGENTS.md` (no internet upload)."* | Shows concrete blast radius without jargon. |
| **Risk Tier Badge** | `Medium Risk — Persistent Instruction Change` | Distinct semantic icon + high-contrast badge. |
| **Action Buttons** | `Allow Once` \| `Allow for This Session` \| `Deny & Stop` | `Deny` is safely styled; `Allow for Session` disabled for high-risk mutations. |

1. **Batch Grouping:** Repetitive low-risk actions of the identical capability (e.g., reading 12 files in an already-mounted `ro` folder) `MUST` be auto-allowed by `auto-safe` policy rather than prompting 12 times.
2. **Collapsible Raw Inspection:** An accessible `<details>` toggle titled *"Inspect raw command & network details"* reveals the exact command, parameters, and proxy rule for power users.

### 2.5 Live Key-Pool, Virtual Budget & Cost-Meter Bar

The persistent top status bar displays:
- **Active Key Pool & Model:** e.g., `Balanced Pool (Gemini 2.5 Pro · Key #2 active)` with instant health indicator (`Healthy`, `Failover Active`, `Rate Limited`).
- **Session Budget Meter:** Progress bar showing real-time token/USD spend against the virtual session key cap (e.g., `$0.18 / $2.00`), turning into an actionable warning at 80% and halting gracefully at 100%.

### 2.6 Unsandboxed Computer Use Warning Banner & Global Kill Switch (`REQ-UX-005`)

When Computer Use host control is explicitly enabled ([22-computer-use-and-host-bridge.md](../05-automation-and-ui-control/22-computer-use-and-host-bridge.md)):
1. A persistent, non-dismissible **high-contrast amber/red warning banner** `MUST` remain pinned above the workspace: *"Unsandboxed Host Control Active — OpenCowork can move your mouse and keyboard outside the sandbox."*
2. A single-click **Emergency Stop (Kill Switch)** button (`Ctrl+Shift+Esc` / `Cmd+Shift+Esc`) `MUST` remain keyboard-accessible at all times, immediately halting all sandboxes, Computer Use bridges, and active LLM streams.

## 3. UI Component Contract (TypeScript)

```typescript
export type MountBadgeMode = 'ro' | 'rw-no-delete' | 'rw';

export interface PlainEnglishApprovalView {
  approvalId: string;
  riskTier: 'low' | 'medium' | 'high' | 'critical';
  headline: string;
  provenanceWarning: string | null;
  affectedTargets: Array<{
    kind: 'file' | 'network_domain' | 'memory' | 'mcp_tool' | 'host_gui';
    label: string;
    detail: string;
  }>;
  allowSessionGrant: boolean;
  rawTechnicalPayload: {
    toolName: string;
    commandOrEndpoint: string;
    argsRedacted: Record<string, unknown>;
  };
  expiresAtIso: string;
}
```

## 4. Accessibility Requirements (WCAG 2.2 Level AA)

Every screen in `apps/desktop` and `apps/web` `MUST` satisfy **WCAG 2.2 Level AA** conformance, verified via automated `axe-core` CI checks and manual keyboard/screen-reader testing ([34-testing-redteam-and-verification.md](../08-delivery-and-adrs/34-testing-redteam-and-verification.md)):

| WCAG 2.2 Criterion | OpenCowork Implementation Requirement |
| :--- | :--- |
| **1.4.3 / 1.4.11 Contrast** | Text contrast `>= 4.5:1` (`>= 3:1` for large text, UI borders, and mount/risk badges) in both Light and Dark themes. |
| **1.4.1 Use of Color** | Mount modes (`ro`, `rw-no-delete`, `rw`), approval risk tiers, and key-pool states `MUST` pair color with distinct icons and visible text labels. |
| **2.1.1 / 2.1.2 Keyboard & No Trap** | 100% of folder pickers, OODA nodes, diff viewers, and approval cards `MUST` be operable via `Tab`, `Shift+Tab`, `Enter`, `Space`, and `Escape` with zero keyboard traps. |
| **2.4.7 / 2.4.11 Focus Visible & Not Obscured** | Minimum `2px` high-contrast focus ring (`outline-offset: 2px`); sticky approval banners and status bars `MUST NOT` obscure focused elements. |
| **2.5.8 Target Size (Minimum)** | All interactive buttons (including `Approve`, `Deny`, `Revert`, and `Kill Switch`) `MUST` maintain at least `24x24 CSS px` (`44x44 px` recommended for mobile/touch). |
| **4.1.2 / 4.1.3 Name, Role, Value & Live Regions** | OODA phase transitions and incoming `approval.requested` cards `MUST` announce via `aria-live="polite"` (or `assertive` for Kill Switch / high-risk prompts); modal approval dialogs `MUST` trap focus (`role="alertdialog"`) and restore focus on close. |
| **2.3.3 / `prefers-reduced-motion`** | Timeline animations, spinner pulses, and drawer transitions `MUST` disable or cross-fade instantaneously when `@media (prefers-reduced-motion: reduce)` is active. |

## 5. Traceability Matrix

| Requirement / Threat | Control in This Document | Verification Test |
| :--- | :--- | :--- |
| `THREAT-01` / `REQ-UX-001` | Guided workspace picker forbidding host/home root + visual mount badges | `TEST-SR-01` |
| `THREAT-04` / `REQ-UX-004` | Plain-English approval cards exposing untrusted provenance & hiding raw bash trap | `TEST-PI-01` |
| `THREAT-05` / `REQ-UX-004` | Dedicated `memory` target highlighting on persistent rule/skill edits | `TEST-MEM-01` |
| `THREAT-10` / `REQ-UX-005` | Non-dismissible Computer Use banner + global keyboard Kill Switch | `TEST-UX-A11Y-01` |
