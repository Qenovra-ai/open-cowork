---
id: OCW-018
title: Plugin Manifest, Packaging, and Supply-Chain Trust
status: Approved Draft
version: 1.0.0
module: 04-extensibility
owner: Extensibility & Security Working Group
dependencies:
  - OCW-002
  - OCW-017
  - OCW-019
  - OCW-027
threats:
  - THREAT-04
  - THREAT-05
  - THREAT-09
requirements:
  - REQ-EXT-005
  - REQ-EXT-006
  - REQ-EXT-007
---

# 18 — Plugin Manifest, Packaging, and Supply-Chain Trust

## 1. Purpose and Cowork Compatibility

Per [`ADR-008`](../08-delivery-and-adrs/36-architecture-decision-records.md), OpenCowork maintains directory and manifest compatibility with Claude Cowork plugins (`.claude-plugin/plugin.json`, `.mcp.json`, `commands/`, `skills/`) while hardening supply-chain verification through Ed25519 cryptographic signatures, SHA-256 lockfiles, private organization registries, static scanning, and installation quarantine (`THREAT-09`).

```mermaid
flowchart TB
    Src["Plugin Source\n(Registry / Archive / Git / Local)"] --> Fetch["Download / Unpack Archive\n(Path-traversal & symlink guard;\n<= 100 MiB)"]
    Fetch --> Sig["Verify Ed25519 Signature\n& SHA-256 Archive Digest"]
    Sig -->|"Official / Org Keyring Valid"| Scan["Static Security Scanner\n(SCAN-01..08 on skills, commands, hooks)"]
    Sig -->|"Unsigned / Untrusted Key"| Quar["Installation Quarantine\n(Warning Banner + Strict Review)"]
    Quar --> Scan
    Scan -->|"Critical Violation (BLOCK)"| Reject["Reject Install\n(Emit audit.plugin_blocked)"]
    Scan -->|"Clean or Reviewable Warnings"| Prompt["User Trust Prompt\n(Display requested MCPs, egress domains,\nsecrets, mounts, and scan summary)"]
    Prompt -->|"User Approves"| Lock["Write plugins-lock.json\n& Activate Plugin"]
    Prompt -->|"User Declines"| Clean["Purge Staging Directory"]
```

---

## 2. Cowork-Compatible Plugin Directory Layout (`REQ-EXT-005`)

A valid OpenCowork plugin directory `MUST` follow this canonical layout:

```text
<plugin-root>/
├── .claude-plugin/
│   ├── plugin.json            # Required: Primary manifest (Cowork-compatible + opencowork extensions)
│   └── marketplace.json       # Optional: Catalog metadata for multi-plugin repositories
├── .mcp.json                  # Optional: Declarative MCP server definitions (sandboxed by Broker)
├── commands/                  # Optional: Slash-command Markdown specs
│   ├── review.md
│   └── triage.md
├── skills/                    # Optional: Progressive-disclosure skills (OCW-019)
│   └── <skill-name>/
│       ├── SKILL.md
│       ├── scripts/
│       ├── references/
│       └── assets/
├── hooks/                     # Optional: Lifecycle hooks (disabled unless explicitly approved)
│   └── hooks.json
└── README.md
```

- **Manifest Discovery Order:** The loader checks `.claude-plugin/plugin.json` first, falling back to `opencowork.plugin.json` if absent. If both exist, `.claude-plugin/plugin.json` is authoritative and conflicting declarations are rejected.
- **No Arbitrary Install Scripts:** OpenCowork `MUST NEVER` execute `postinstall` shell scripts, `Makefile`s, or npm lifecycle hooks during plugin installation.

---

## 3. Strict JSON Schemas (`REQ-EXT-006`)

### 3.1 `plugin.json` Schema (Draft 2020-12)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/v1/plugin-manifest.json",
  "title": "OpenCoworkPluginManifest",
  "type": "object",
  "additionalProperties": false,
  "required": ["name", "version", "description", "author"],
  "properties": {
    "name": {
      "type": "string",
      "pattern": "^[a-z][a-z0-9-]{1,62}[a-z0-9]$"
    },
    "version": {
      "type": "string",
      "pattern": "^(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?$"
    },
    "description": {
      "type": "string",
      "minLength": 1,
      "maxLength": 500
    },
    "author": {
      "type": "object",
      "additionalProperties": false,
      "required": ["name"],
      "properties": {
        "name": { "type": "string", "minLength": 1 },
        "email": { "type": "string", "format": "email" },
        "url": { "type": "string", "format": "uri" }
      }
    },
    "license": { "type": "string" },
    "homepage": { "type": "string", "format": "uri" },
    "repository": { "type": "string", "format": "uri" },
    "keywords": {
      "type": "array",
      "items": { "type": "string" }
    },
    "commands": {
      "type": "array",
      "items": { "type": "string", "pattern": "^\\./commands/[a-zA-Z0-9._/-]+\\.md$" }
    },
    "skills": {
      "type": "array",
      "items": { "type": "string", "pattern": "^\\./skills/[a-z0-9-]+/?$" }
    },
    "mcpServers": {
      "type": "string",
      "const": "./.mcp.json"
    },
    "opencowork": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "min_runtime_version": { "type": "string" },
        "requested_egress_domains": {
          "type": "array",
          "items": { "type": "string", "not": { "const": "*" } }
        },
        "requested_secrets": {
          "type": "array",
          "items": {
            "type": "object",
            "additionalProperties": false,
            "required": ["alias", "description", "domains"],
            "properties": {
              "alias": { "type": "string" },
              "description": { "type": "string" },
              "domains": { "type": "array", "items": { "type": "string" } },
              "required": { "type": "boolean", "default": true }
            }
          }
        },
        "requested_mount_scopes": {
          "type": "array",
          "items": { "type": "string", "enum": ["workspace_ro", "workspace_rw", "none"] }
        },
        "allow_hooks": { "type": "boolean", "default": false }
      }
    }
  }
}
```

### 3.2 `marketplace.json` Schema (Draft 2020-12)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/v1/marketplace-manifest.json",
  "title": "OpenCoworkMarketplaceCatalog",
  "type": "object",
  "additionalProperties": false,
  "required": ["name", "owner", "plugins"],
  "properties": {
    "name": { "type": "string", "pattern": "^[a-z0-9-]{2,64}$" },
    "owner": {
      "type": "object",
      "additionalProperties": false,
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "email": { "type": "string", "format": "email" },
        "ed25519_key_id": { "type": "string", "pattern": "^[a-f0-9]{16,64}$" }
      }
    },
    "plugins": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["name", "source", "version", "description"],
        "properties": {
          "name": { "type": "string", "pattern": "^[a-z][a-z0-9-]{1,62}[a-z0-9]$" },
          "version": { "type": "string" },
          "description": { "type": "string" },
          "category": { "type": "string" },
          "source": {
            "type": "object",
            "additionalProperties": false,
            "required": ["type", "uri"],
            "properties": {
              "type": { "type": "string", "enum": ["relative", "archive_url", "oci", "git_commit"] },
              "uri": { "type": "string" },
              "sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
              "signature_uri": { "type": "string" }
            }
          },
          "verified_publisher": { "type": "boolean", "default": false }
        }
      }
    }
  }
}
```

### 3.3 Example `.claude-plugin/plugin.json`

```json
{
  "name": "acme-pr-reviewer",
  "version": "1.2.0",
  "description": "Automated PR review workflows, security checklist skills, and GitHub MCP integration.",
  "author": {
    "name": "Acme Platform Engineering",
    "email": "platform-sec@acme.example",
    "url": "https://acme.example/opencowork-plugins"
  },
  "license": "Apache-2.0",
  "commands": ["./commands/review.md"],
  "skills": ["./skills/pr-security-audit/"],
  "mcpServers": "./.mcp.json",
  "opencowork": {
    "min_runtime_version": "1.0.0",
    "requested_egress_domains": ["api.github.com"],
    "requested_secrets": [
      {
        "alias": "github_pr_token",
        "description": "Read PR diffs and post review comments",
        "domains": ["api.github.com"],
        "required": true
      }
    ],
    "requested_mount_scopes": ["workspace_ro"],
    "allow_hooks": false
  }
}
```

---

## 4. Packaging, Signatures, and Lockfiles (`REQ-EXT-007`)

### 4.1 Archive Packaging Rules (`.ocwplugin` / `.tar.gz` / `.zip`)

1. **Deterministic Packaging:** Archives `MUST` normalize POSIX permissions (`0644` files, `0755` executables under `skills/*/scripts/`), sort file entries lexicographically, and clamp mtimes to `SOURCE_DATE_EPOCH` (`0` if unset) so identical directories produce identical SHA-256 digests.
2. **Extraction Safety Limits:**
   - Maximum compressed archive size: `25 MiB`; maximum uncompressed size: `100 MiB`; maximum entry count: `2,000`.
   - Any archive entry containing `..`, leading `/`, Windows drive letters, hardlinks, or symlinks pointing outside `<plugin-root>` `MUST` fail extraction immediately (`PLUGIN_ARCHIVE_TRAVERSAL`).

### 4.2 Ed25519 Signature Verification & Lockfile (`plugins-lock.json`)

1. **Signature Format:** Releases carry a detached Ed25519 signature (`<artifact>.sig.json`) signing the canonical string `"opencowork-plugin-v1:" + name + "@" + version + ":" + sha256_hex`.
2. **Keyring Trust Tiers:**
   - **Official Ring:** Embedded Ed25519 public keys maintained by OpenCowork maintainers.
   - **Organization Ring:** MDM/Enterprise-provisioned Ed25519 public keys ([27-permissions-and-approval-engine.md](../06-security-and-ops/27-permissions-and-approval-engine.md)).
   - **Community / Local:** Unsigned or self-signed keys. Enterprise MDM policy `require_signed_plugins: true` `MUST` reject Tier 2 community/unsigned plugins outright.
3. **Lockfile Schema (`plugins-lock.json`):** Every installed plugin records `{ name, version, source_uri, sha256, signature_key_id, trust_tier, approved_capabilities, mcp_server_pins, installed_at }` in `~/.opencowork/plugins-lock.json` (`0600`). On runtime startup, the host verifies that installed plugin files match their locked SHA-256 hashes before loading.

---

## 5. Private Organization Registries

Organizations `MAY` host private plugin marketplaces over HTTPS (`registry.internal.corp/opencowork/marketplace.json`):
- Authenticated via Vault-stored bearer token or OIDC client credentials (`secret_ref://`), never passed into sandboxes.
- All downloads from private registries `MUST` traverse TLS >= 1.2 (optional org custom CA pinned in host trust config) and verify the registry's `ed25519_key_id` against the enterprise keyring.

---

## 6. Installation Quarantine & Interactive Trust Prompt

Before any unverified or newly installed plugin becomes active, it enters **`QUARANTINED_PENDING_TRUST`**:

1. **Static Scanner Execution:** Run all scanner rules (`SCAN-01..08`, [19-skills-and-commands-spec.md](./19-skills-and-commands-spec.md)) across every `SKILL.md`, `commands/*.md`, `scripts/*`, and `hooks/*` file.
2. **Interactive Trust Prompt:** The UI (`Desktop` or `CLI`) `MUST` present a single consolidated capability review card displaying:
   - Publisher identity & signature status (`Verified: Acme Corp [Ed25519]` vs. `UNVERIFIED / UNSIGNED`).
   - Declared MCP servers (local sandboxed commands or remote URLs) & requested egress domains.
   - Requested `secret_ref://` aliases (mapped by the user via Vault picker, e.g., selecting `github_work`).
   - Requested filesystem mount scopes and whether `hooks/` exist (hooks disabled by default).
   - Static security scanner findings (severity + file/line excerpts).
3. Only after explicit user confirmation (`Approve & Pin`) does the host transition the plugin to `ACTIVE` and write `plugins-lock.json`.

---

## 7. Related Specifications

- MCP Broker & Schema Pinning: [17-mcp-broker-and-isolation.md](./17-mcp-broker-and-isolation.md)
- Skills, Slash Commands, & Scanner: [19-skills-and-commands-spec.md](./19-skills-and-commands-spec.md)
- Permissions & MDM Policy: [27-permissions-and-approval-engine.md](../06-security-and-ops/27-permissions-and-approval-engine.md)
