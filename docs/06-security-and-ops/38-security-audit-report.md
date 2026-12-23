# OCW-038: Security Audit & Code Review Report (`v1.0.1`)

- **Audit Date:** 2026-12-23
- **Audited Baseline:** `9f06b4d` (`v1.0.0`)
- **Remediated Release:** `v1.0.1`
- **Scope:** Full TypeScript control plane (`packages/*`, `apps/cli`), Web UI (`apps/web/index.html`), Go egress proxy & framed VMM RPC (`packages/egress-proxy`), Rust Tauri v2 host broker (`apps/desktop/src-tauri`).
- **Static Analyzers Run:** `go vet ./...` (clean), `cargo clippy --all-targets -- -D warnings` (clean), manual AppSec & code review.

## Executive Summary

Ten genuine security and robustness findings were identified (`5 HIGH`, `5 MEDIUM`). All ten findings have been remediated in `v1.0.1` with zero external dependencies added and verified via new regression tests across Go, Rust, and Node 22 red-team suites.

| ID | Severity | Component | Issue | Status |
| :--- | :--- | :--- | :--- | :--- |
| `SEC-01` | HIGH | `apps/web/index.html` | DOM XSS via unescaped `innerHTML` & inline `onclick` | Fixed |
| `SEC-02` | HIGH | `packages/browser-engine`, `apps/cli/src/server.ts` | SSRF via `/api/browser/snapshot` (metadata, RFC1918, loopback) | Fixed |
| `SEC-03` | HIGH | `packages/egress-proxy/internal/proxy/proxy.go` | Path-prefix traversal bypass (`..`, `%2e%2e`, `%2f`, `\`) | Fixed |
| `SEC-04` | HIGH | `path-guard.ts`, `apps/desktop/src-tauri/src/lib.rs` | Exact-match mount guard allowed sensitive system/home subtrees | Fixed |
| `SEC-05` | HIGH | `packages/agent-core/src/office.ts` | Unvalidated `spec.format` interpolated into Python runner | Fixed |
| `SEC-06` | MEDIUM | `apps/cli/src/server.ts` | Missing `Host` check (DNS rebinding), unsafe `decodeURIComponent`, 500 on client errors | Fixed |
| `SEC-07` | MEDIUM | `packages/egress-proxy/internal/proxy/proxy.go` | Unbounded CA cache, missing deadlines/`MaxHeaderBytes`, `outReq.Host` sync, binary-unsafe/unbounded writer | Fixed |
| `SEC-08` | MEDIUM | `vmmrpc/rpc.go`, `lib.rs`, `bwrap-driver.ts` | Case-sensitive forbidden RPC override check | Fixed |
| `SEC-09` | MEDIUM | `packages/credential-vault/src/index.ts` | Non-atomic vault save & implicit `scrypt` params | Fixed |
| `SEC-10` | MEDIUM | `packages/trigger-bus/src/index.ts` | Unbounded `WebhookGate` dedup map & missing `rawBody` size cap | Fixed |

## Finding Details & Remediations

### `SEC-01` [HIGH] — DOM XSS in Control Plane UI
- **Root Cause:** `apps/web/index.html` interpolated dynamic API fields (`c.name`, `c.detail`, `r.desc`, `f.file`, `f.message`, `s.id`, `data.filename`, `data.sha256`) directly into `innerHTML` and built inline `onclick="purgeSession('${s.id}')"`.
- **Fix:** Added `esc()` HTML entity encoder covering `& < > " '`, escaped every dynamic value inserted into `innerHTML`, and replaced inline `onclick` with `data-purge-id` plus a delegated click listener.

### `SEC-02` [HIGH] — SSRF in Ephemeral Browser Snapshot API
- **Root Cause:** `POST /api/browser/snapshot` accepted any `http://` or `https://` URL, letting callers probe `169.254.169.254`, `metadata.google.internal`, RFC1918 networks, or loopback services.
- **Fix:** Implemented `validateBrowserTargetUrl()` in `packages/browser-engine/src/index.ts` using DNS resolution (`dns.promises.lookup`) and IPv4/IPv6 range checks (blocking `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, `224+/4`, `::`, `::1`, `fc00::/7`, `fe80::/10`, and IPv4-mapped IPv6 equivalents). Loopback requires explicit opt-in via `allowLoopbackBrowserUnsafe: true` (default `false`).

### `SEC-03` [HIGH] — Path-Prefix Traversal Bypass in Go Egress Proxy
- **Root Cause:** `matchPath()` checked raw prefix strings without rejecting `..`, `%2e%2e`, `%2f`, `\`, or normalizing redundant slashes (`//`).
- **Fix:** Updated `matchPath(rule, rawPath, escapedPath)` to reject traversal and encoded-separator sequences up front and normalize both request and rule paths with `path.Clean("/" + p)`. Updated `forwardHTTP()` to pass `r.URL.EscapedPath()`.

### `SEC-04` [HIGH] — Sensitive Subtree Mount Bypass
- **Root Cause:** Both TypeScript (`path-guard.ts`) and Rust (`lib.rs`) checked exact equality against forbidden roots (`/etc`, `/root`, etc.), allowing mounts of `/etc/ssh`, `/root/.ssh`, or `$HOME/.ssh`.
- **Fix:** Converted both guards to subtree matching (`canonical === fp || canonical.startsWith(fp + "/")`) covering `/etc`, `/root`, `/proc`, `/sys`, `/dev`, `/boot`, `/usr`, `/sbin`, `/bin`, plus `$HOME` credential directories (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.config/gcloud`, `.docker`). Added null-byte rejection in TypeScript.

### `SEC-05` [HIGH] — Format String Interpolation in Office Generator
- **Root Cause:** `packages/agent-core/src/office.ts` interpolated `${spec.format}` directly into the generated Python command string without runtime allowlist validation.
- **Fix:** Added runtime `VALID_OFFICE_FORMATS` validation, rejected leading `/` and null bytes, enforced output extension matching `.${spec.format}`, and sourced `spec["format"]` inside Python strictly from the decoded JSON payload.

### `SEC-06` [MEDIUM] — DNS Rebinding & Error Handling in Control Plane Server
- **Root Cause:** `apps/cli/src/server.ts` validated `Origin` but not `Host`, called `decodeURIComponent()` without `try/catch`, and returned HTTP `500` for malformed JSON, oversized bodies, and SSRF rejections.
- **Fix:** Added `isAllowedHost()` (returning `403 ERR_HOST_FORBIDDEN`), wrapped `decodeURIComponent()` in `try/catch`, and mapped `SyntaxError` (`400`), `ERR_BODY_TOO_LARGE` (`413`), `ERR_BROWSER_SSRF_BLOCKED` (`403`), and URL/format validation errors (`400`).

### `SEC-07` [MEDIUM] — Resource Bounds & Binary Safety in Go Egress Proxy
- **Root Cause:** `ca.cache` grew unbounded, `http.Server` lacked `MaxHeaderBytes`, `handleMITM` lacked connection deadlines, `outReq.Host` was not synced to `outURL.Host`, and `bufferedResponseWriter` used an unbounded `strings.Builder`.
- **Fix:** Capped `ca.cache` at `256` entries, set `MaxHeaderBytes: 1 << 20`, enforced `60s` TLS read/write deadlines, synced `outReq.Host = outURL.Host`, wrapped `resp.Body` with `io.LimitReader(..., 16<<20)`, and rewrote `bufferedResponseWriter` using a bounded `16 MiB` `bytes.Buffer`.

### `SEC-08` [MEDIUM] — Case-Sensitive Forbidden RPC Override Check
- **Root Cause:** Go `vmmrpc`, Rust `lib.rs`, and TypeScript `bwrap-driver.ts` performed exact-case comparisons against forbidden keys (`isResume`, `allowedDomains`, `uid`, etc.), allowing mixed-case variants.
- **Fix:** Normalized keys via `trim().toLowerCase()` across all three runtimes before matching against lowercased forbidden sets.

### `SEC-09` [MEDIUM] — Non-Atomic Vault Persistence & Implicit `scrypt` Parameters
- **Root Cause:** `CredentialVault.save()` overwrote the vault file in place and relied on implicit Node `scryptSync` defaults.
- **Fix:** Implemented temp-file (`0600`) + `renameSync` atomic replacement with cleanup on error, pinned explicit `{ N: 16384, r: 8, p: 1 }`, and sanitized decryption failures to `ERR_VAULT_DECRYPT`.

### `SEC-10` [MEDIUM] — Unbounded Webhook Deduplication Map & Payload Size
- **Root Cause:** `WebhookGate.verify()` accepted arbitrarily large `rawBody` payloads and retained unlimited `seenKeys` entries until TTL expiry.
- **Fix:** Enforced default `maxBodyBytes = 1 MiB` and FIFO-evicting `maxDedupEntries = 10,000` cap in `WebhookGate`.

## Residual Platform Boundaries (Out of Scope for `v1.0.1`)

- Headless Chrome runs with `--no-sandbox` inside restricted Linux containers lacking user-namespace sandbox support for Chrome; in production hosts with unprivileged userns enabled, remove `--no-sandbox` or wrap Chrome inside `bubblewrap` / microVM.
- Linux Tier 2 KVM microVM boot requires `/dev/kvm` on the target host (validated statically here via `go test` and config generation).
- Tauri v2 desktop installers require native OS CI runners (`macos-latest`, `windows-latest`, `ubuntu-latest`) configured in `.github/workflows/release.yml`.
