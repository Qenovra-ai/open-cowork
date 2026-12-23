# Contributing to OpenCowork

Thank you for helping build a hardened, model-agnostic, open-source AI coworker!

## Local Requirements

- **Node.js** `>= 22.12.0` (native TypeScript type stripping & `node:sqlite`)
- **Go** `>= 1.24` (`packages/egress-proxy` & `internal/vmmrpc`)
- **Rust** `stable` (`apps/desktop/src-tauri` host broker)
- **Linux sandbox:** `bubblewrap`, `socat`, `curl`, `python3` (optional: `google-chrome` / `chromium` for live `TEST-BRW-01`)

## Quick Verification

```bash
pnpm run test
pnpm run doctor
pnpm run sandbox:verify
pnpm run cli plugin scan plugins/weekly-brief
pnpm run cli mcp hash plugins/weekly-brief/tools.json
```

## Contribution Rules

1. Follow **Conventional Commits** (`feat`, `fix`, `sec`, `docs`, `test`, `chore`, `refactor`).
2. Keep the repository **zero external npm / Rust crate** unless formally approved via an ADR (`docs/08-delivery-and-adrs/36-architecture-decision-records.md`).
3. Every change touching `packages/sandbox-drivers`, `packages/egress-proxy`, `packages/credential-vault`, or `apps/desktop/src-tauri` **must** include or update a matching red-team test in `tests/redteam/` and cite the relevant `OCW-*` spec / `THREAT-*` ID.
