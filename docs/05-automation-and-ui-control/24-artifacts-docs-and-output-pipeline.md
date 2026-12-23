---
id: OCW-024
title: Artifacts, Documents, and Output Pipeline Specification
status: Approved Draft
version: 1.0.0
module: 05-automation-and-ui-control
owner: Automation & UI Working Group
dependencies:
  - OCW-002
  - OCW-007
  - OCW-011
  - OCW-020
  - OCW-026
  - OCW-029
threats:
  - THREAT-01
  - THREAT-02
  - THREAT-04
  - THREAT-08
requirements:
  - REQ-AUT-017
  - REQ-AUT-018
  - REQ-AUT-019
---

# 24 — Artifacts, Documents, and Output Pipeline Specification

## 1. Purpose and Scope

OpenCowork transforms raw files, research, and code into polished human-ready deliverables: **Markdown reports, live interactive HTML/SVG/Mermaid artifacts, and binary Office/PDF documents (`DOCX`, `XLSX`, `PPTX`, `PDF`)**. Rendering untrusted or LLM-generated HTML/JS or running Office converters on the host creates XSS, data exfiltration (`THREAT-02`), and parser-exploit (`THREAT-01`) risks. This specification defines a containment-first generation, preview, diffing, and sharing pipeline.

```mermaid
flowchart LR
    Agent["Agent Runtime"] -->|"Code / Script in Sandbox"| SBX["Sandbox Executor\n(python-docx / openpyxl / python-pptx / LibreOffice)"]
    SBX -->|"Generated File\n(Workspace / Artifacts Dir)"| Validator["Host Artifact Validator\n(MIME + Size + Sanitizer)"]
    Validator -->|"Versioned Snapshot\n(SQLite + 0600 Store)"| Preview["Preview Engine"]
    Preview -->|"HTML / Interactive"| Iframe["Sandboxed iframe\n(Null Origin + Strict CSP)"]
    Preview -->|"DOCX / XLSX / PPTX / PDF"| Viewer["Local PDF.js / Sheet / Slide Preview"]
    Preview -->|"Export / Share"| Export["Safe Local Save or\nOptional Signed Share Link"]
```

## 2. Live Interactive HTML Artifacts (`REQ-AUT-017`)

Interactive HTML/React/SVG dashboards, calculators, and visualizations are rendered in the Desktop WebView (`OCW-029`) or Web Client inside a **double-isolated sandboxed `<iframe>`** so no artifact script can ever invoke Tauri IPC commands, read cookies, or exfiltrate session context over the network (`THREAT-02`, `THREAT-04`).

### 2.1 Mandatory `iframe` & CSP Lockdown

1. **Null-Origin Sandboxing:** Every HTML artifact `MUST` render inside `<iframe sandbox="allow-scripts" referrerpolicy="no-referrer">`. The following flags `MUST NEVER` be granted:
   - `allow-same-origin` (combining `allow-scripts` + `allow-same-origin` breaks iframe isolation!)
   - `allow-top-navigation`
   - `allow-popups`
   - `allow-forms` (unless explicitly enabled for local-only interactive calculators with `form-action 'none'`)
   - `allow-modals`
2. **Strict Content Security Policy (CSP):** Both HTTP response headers (when served over the local artifact asset server) and an injected `<meta http-equiv="Content-Security-Policy">` `MUST` enforce:
   - `default-src 'none'`
   - `script-src 'unsafe-inline' 'sha256-...'` (or bundled offline vendor runtime via `ocw-asset://` with no external CDNs)
   - `style-src 'unsafe-inline'`
   - `img-src data: blob:`
   - `connect-src 'none'` (blocks `fetch()`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `navigator.sendBeacon`)
   - `navigate-to 'none'`
   - `base-uri 'none'`
   - `object-src 'none'`
3. **Zero Tauri / Host Bridge Exposure:** The artifact iframe communicates with the host preview wrapper strictly via `window.postMessage` with an explicit typed allowlist (`artifact:resize`, `artifact:copy_text`, `artifact:export_svg`) validated against a per-artifact nonce.
4. **Offline Bundled Libraries:** Common chart/diagram libraries (Mermaid, Chart.js, KaTeX, Tailwind runtime CSS) `MUST` be bundled locally inside the OpenCowork binary/container so artifacts work 100% offline with zero third-party CDN calls (`connect-src 'none'`).

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'; object-src 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
```

## 3. Sandbox-Only Office & PDF Generation (`REQ-AUT-018`)

All binary document generation, conversion, and visual inspection `MUST` execute **inside the Tier 1/Tier 2 sandbox** (`OCW-009`, `OCW-010`) — never directly on the host OS where LibreOffice or Python C-extension vulnerabilities could compromise the host (`THREAT-01`).

### 3.1 Supported Toolchain & Container Profile

| Deliverable Format | Primary Sandbox Generator | Visual QA / Conversion |
| :--- | :--- | :--- |
| **Markdown (`.md`)** | Direct UTF-8 write via `write_file` / `edit_file` | Native WebView GFM + KaTeX + Mermaid renderer |
| **Word (`.docx`)** | Python `python-docx` or Node `docx` | `soffice --headless --convert-to pdf` -> `pdftoppm` page-check PNGs |
| **Excel (`.xlsx`)** | Python `openpyxl` / `xlsxwriter` (live Excel formulas, never hardcoded totals) | LibreOffice headless formula recalculation + zero `#REF!`/`#NAME?` lint check |
| **PowerPoint (`.pptx`)** | Python `python-pptx` | `soffice --headless --convert-to pdf` -> `pdftoppm` slide-overflow check |
| **PDF (`.pdf`)** | `weasyprint` / `reportlab` / Typst / LibreOffice export | `pdfinfo` + `pdftoppm` render inside sandbox; `PDF.js` preview on host |

### 3.2 Output Integrity & Macro Prevention

1. **Zero Executable Macros:** OpenCowork `MUST NOT` generate `.docm`, `.xlsm`, or `.pptm` macro-enabled Office files.
2. **Formula Verification (`XLSX`):** Before finalizing an `.xlsx` artifact, the sandbox verification step runs LibreOffice headless recalculation and inspects all evaluated cells for Excel error tokens (`#REF!`, `#DIV/0!`, `#VALUE!`, `#NAME?`, `#N/A`, `#NUM!`).
3. **Output Size & Page Limits:** Single artifact output size is capped at `100 MiB` (`50 MiB` default) to prevent sandbox disk exhaustion.

## 4. Versioned Artifact Diffs & Storage (`REQ-AUT-019`)

Every revision of an artifact generated or edited within a session is tracked in SQLite (`0600`, WAL, `OCW-007`) and stored as content-addressed blobs under `$OCW_DATA_DIR/artifacts/<session_id>/` (`0700` dir, `0600` files, purged on session delete per `TEST-AUD-01`).

### 4.1 Artifact Metadata & Version Schema

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/artifact-record.v1.json",
  "title": "ArtifactRecord",
  "type": "object",
  "required": [
    "artifact_id",
    "session_id",
    "version",
    "title",
    "filename",
    "mime_type",
    "sha256",
    "size_bytes",
    "created_at",
    "storage_mode"
  ],
  "additionalProperties": false,
  "properties": {
    "artifact_id": { "type": "string", "pattern": "^art_[a-zA-Z0-9_-]{8,48}$" },
    "session_id": { "type": "string", "minLength": 8 },
    "version": { "type": "integer", "minimum": 1 },
    "parent_version": { "type": ["integer", "null"], "minimum": 1 },
    "title": { "type": "string", "minLength": 1, "maxLength": 200 },
    "filename": { "type": "string", "pattern": "^[a-zA-Z0-9._-]+$" },
    "mime_type": {
      "type": "string",
      "enum": [
        "text/markdown",
        "text/html",
        "image/svg+xml",
        "application/pdf",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation"
      ]
    },
    "sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "size_bytes": { "type": "integer", "minimum": 0, "maximum": 104857600 },
    "diff_summary": { "type": "string", "maxLength": 4096 },
    "created_at": { "type": "string", "format": "date-time" },
    "storage_mode": { "type": "string", "const": "0600" }
  }
}
```

### 4.2 Diff Views by Format

| Format | Diff Representation in UI (`OCW-032`) |
| :--- | :--- |
| **Markdown / HTML / SVG** | Unified line-level text diff + side-by-side visual render toggle |
| **XLSX** | Sheet/cell-level structural diff (`A12: 1400 -> 1520`, formula changes highlighted) |
| **DOCX / PPTX / PDF** | Extracted paragraph diff + side-by-side rendered page PNG diff (`v_n-1` vs `v_n`) |

## 5. Safe Local Export & Optional Signed Share Links (`REQ-AUT-019`)

1. **Path-Safe Local Download/Export:** Exporting an artifact to the user's host filesystem `MUST` use the OS native file-save dialog (Desktop) or an explicit user-supplied path outside restricted system directories. Filenames `MUST` be sanitized to single-segment `[a-zA-Z0-9._-]+` strings (rejecting `..`, `/`, `\`, NUL bytes, and Windows reserved device names `CON`/`PRN`/`AUX`/`NUL`).
2. **No Auto-Execution on Open:** Clicking "Export & Reveal" opens the containing folder (`revealInFolder`) rather than auto-launching downloaded binaries or scripts.
3. **Optional Signed Share Links (Self-Hosted / Team Mode):**
   - Disabled in local-only mode (`share_links.enabled = false`).
   - In self-hosted enterprise mode (`OCW-031`), an authenticated user may explicitly publish a specific artifact version (`v_n`) with an **HMAC-SHA256 or Ed25519 signed capability token**, mandatory expiration (`max_ttl_hours: 168`), optional OIDC tenant lock, and immediate revocation (`DELETE /v1/artifacts/{artifact_id}/shares/{share_id}`).
   - Shared HTML artifacts continue to serve with the exact same `connect-src 'none'` CSP and `sandbox="allow-scripts"` iframe headers.

## 6. Traceability & Verification

| Requirement | Threat Mitigated | Verification Test |
| :--- | :--- | :--- |
| `REQ-AUT-017` | `THREAT-02`, `THREAT-04` | Verify HTML artifact `fetch()` / `<img>` external exfil is blocked by `connect-src 'none'` and `img-src data: blob:` |
| `REQ-AUT-018` | `THREAT-01` | Verify LibreOffice/Python generators execute only inside sandbox with zero host-root access (`TEST-SR-01`) |
| `REQ-AUT-019` | `THREAT-08` | Verify artifact store files use `0600`, purge on session delete (`TEST-AUD-01`), and reject `../` export names |
