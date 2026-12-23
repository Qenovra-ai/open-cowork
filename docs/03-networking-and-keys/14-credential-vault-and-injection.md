---
id: OCW-014
title: Host Credential Vault and Outbound Secret Injection
status: Approved Draft
version: 1.0.0
module: 03-networking-and-keys
owner: Networking & Security Working Group
dependencies:
  - OCW-002
  - OCW-003
  - OCW-013
threats:
  - THREAT-02
  - THREAT-04
  - THREAT-08
  - THREAT-09
requirements:
  - REQ-KEY-001
  - REQ-KEY-002
  - REQ-KEY-003
  - REQ-KEY-004
---

# 14 — Host Credential Vault and Outbound Secret Injection

## 1. Security Invariant: One-Way Secret Flow

Per [`ADR-004`](../08-delivery-and-adrs/36-architecture-decision-records.md) and `REQ-KEY-002`, **plaintext credentials `MUST NEVER` enter any sandbox, MicroVM, browser container, prompt context, or audit log**. All secrets reside exclusively in the **Host Credential Vault** and are referenced everywhere in configuration, policies, MCP manifests, and routing tables via opaque `secret_ref://` URIs.

When a sandboxed workload, local MCP server, or LLM call requires authentication:
1. The host Capability Egress Proxy ([13-capability-egress-proxy.md](./13-capability-egress-proxy.md)), Multi-Key LLM Router ([15-multi-key-llm-router.md](./15-multi-key-llm-router.md)), or MCP Broker ([17-mcp-broker-and-isolation.md](../04-extensibility/17-mcp-broker-and-isolation.md)) resolves the `secret_ref://` strictly inside Trust Zone 1.
2. Any sandbox-supplied authentication headers (`Authorization`, `x-api-key`, `Cookie`, `Proxy-Authorization`) are **unconditionally stripped** prior to injection, neutralizing `THREAT-02` (attacker-key Files API exfiltration).

```mermaid
flowchart LR
    subgraph VaultZone["Trust Zone 1: Host Credential Vault"]
        KC["OS Keychain\n(macOS / Win / libsecret)"]
        HS["Headless Encrypted SQLite\n(Argon2id + XChaCha20-Poly1305)"]
        KMS["Enterprise KMS / Vault\n(HashiCorp Vault / AWS / GCP)"]
        Resolver["Vault Resolver\n(secret_ref:// parser + ACL)"]
    end

    subgraph Consumers["Trust Zone 1: Authorized Consumers"]
        Router["Multi-Key LLM Router"]
        Proxy["Capability Egress Proxy"]
        MCPB["MCP Broker (Remote HTTP)"]
    end

    subgraph Untrusted["Trust Zone 2: Sandbox"]
        SBX["Sandboxed Process\n(sees ONLY secret_ref:// IDs)"]
    end

    KC --> Resolver
    HS --> Resolver
    KMS --> Resolver

    SBX -->|"Request + spoofed auth headers"| Proxy
    Proxy -->|"1. Strip Authorization/x-api-key/Cookie/Proxy-Auth\n2. Check (session, domain, path, method)"| Proxy
    Resolver -->|"3. Short-lived plaintext buffer"| Proxy
    Resolver --> Router
    Resolver --> MCPB
    Proxy -->|"4. Inject scoped credential + Scrub logs"| Ext["External API"]
```

---

## 2. Host-Only Vault Backends (`REQ-KEY-001`)

OpenCowork supports three pluggable `VaultBackend` implementations selected by platform and deployment profile:

| Backend ID | Target Environment | Cryptography & Storage Mechanism |
| :--- | :--- | :--- |
| `keychain` | Desktop (macOS, Windows, Linux GUI) | **macOS:** `Security.framework` (`SecItemAdd` / `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`). **Windows:** `CredWriteW` / DPAPI (`CryptProtectData`). **Linux:** Secret Service D-Bus (`libsecret`) with fallback prompt if keyring is locked. |
| `sodium_sqlite` | Headless Daemon, CLI, Docker/Linux without D-Bus | Encrypted SQLite database (`0600` file mode, WAL disabled or encrypted pages, `PRAGMA secure_delete = ON`). Master key derived from `OCW_VAULT_PASSPHRASE` or host keyfile (`0400`) via **Argon2id** (`opslimit=3`, `memlimit=67108864` [64 MiB], `parallelism=1`). Every secret value is individually encrypted with **libsodium `crypto_aead_xchacha20poly1305_ietf`** (24-byte random nonce) with Additional Authenticated Data (`AAD = secret_id || ":" || version || ":" || namespace`). |
| `hashicorp_vault` / `kms` | Self-Hosted Cloud & Enterprise ([31-self-hosted-cloud-and-enterprise.md](../07-client-and-deployment/31-self-hosted-cloud-and-enterprise.md)) | HashiCorp Vault KV v2 via AppRole/OIDC/Kubernetes auth, or envelope encryption using AWS KMS / GCP Cloud KMS / Azure Key Vault wrapping local data-encryption keys (DEKs). |

### 2.1 Memory Hygiene Rules

- Plaintext secret buffers inside the host broker `MUST` be zeroized (`sodium_memzero` / Rust `zeroize::Zeroize`) immediately after header serialization or TLS socket write.
- Secret values `MUST NOT` be serialized into `JSON.stringify` error objects, React/Tauri IPC payloads, SQLite session transcripts, or OpenTelemetry attributes.

---

## 3. `secret_ref://` URI Grammar (`REQ-KEY-002`)

Every credential reference across OpenCowork `MUST` conform to the following formal ABNF grammar:

```abnf
secret-ref   = "secret_ref://" backend "/" namespace "/" alias [ "@" version ] [ "#" field ]
backend      = "keychain" / "sodium" / "vault" / "kms" / "env"
namespace    = 1*( ALPHA / DIGIT / "-" / "_" )
alias        = 1*( ALPHA / DIGIT / "-" / "_" / "." )
version      = "latest" / 1*DIGIT
field        = 1*( ALPHA / DIGIT / "-" / "_" )
```

- **Strict Validation Regex:** `^secret_ref://(keychain|sodium|vault|kms|env)/([a-zA-Z0-9_-]+)/([a-zA-Z0-9_.-]+)(?:@(latest|[0-9]+))?(?:#([a-zA-Z0-9_-]+))?$`
- **`env` Backend Restriction:** `secret_ref://env/<ns>/<VAR_NAME>` is permitted **only** in headless CI/enterprise containers where an operator explicitly configures `allow_env_vault: true`; the host broker `MUST` read and unset (`delete process.env[VAR_NAME]`) or isolate the variable from child sandbox environments so child processes cannot read `process.env`.
- **Examples:**
  - `secret_ref://keychain/llm/anthropic-prod-1`
  - `secret_ref://sodium/github/work-pat@2#token`
  - `secret_ref://vault/openai/team-pool#api_key`

---

## 4. Mandatory Auth-Header Stripping & Outbound Injection Rules (`REQ-KEY-003`)

### 4.1 Neutralizing `THREAT-02` (Header Stripping)

Before evaluating or forwarding **any** outbound HTTP/HTTPS request originating from a sandbox, local MCP server, or browser container, the Capability Egress Proxy `MUST` unconditionally strip sandbox-supplied credential headers:

1. `Authorization`
2. `Proxy-Authorization`
3. `x-api-key`, `api-key`, `x-goog-api-key`, `anthropic-api-key`
4. `Cookie`
5. `X-Auth-Token`, `X-Access-Token`, `X-Session-Token`
6. Any custom header declared in `injection_rules[].header_name` for the session.

This guarantees a prompt-injected agent **cannot** smuggle an attacker's API key inside an HTTP header to exfiltrate data through an allowlisted vendor endpoint (such as `api.anthropic.com/v1/files`).

### 4.2 Scoped Outbound Injection Binding

Secrets are injected **only** when a Layer 3 capability rule matches `(session_id, domain, port, path_prefix, method)` AND the `secret_ref://` entry's own `allowed_scopes` permits that exact target domain and method:

| Injection Mode | Target Location | Formatting Rule |
| :--- | :--- | :--- |
| `bearer_header` | HTTP Header (`Authorization`) | `Bearer <secret>` |
| `raw_header` | Named HTTP Header (`x-api-key`, `PRIVATE-TOKEN`, etc.) | `<secret>` |
| `basic_auth` | HTTP Header (`Authorization`) | `Basic base64(<username>:<secret>)` (`#username` & `#password` fields) |
| `query_param` | URL Query Parameter (discouraged; only if API lacks header auth) | Append/overwrite `?param=<url_encoded_secret>`; proxy `MUST` scrub param from all logs before dispatch |

### 4.3 Injection Rule JSON Schema

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/v1/vault-injection-binding.json",
  "title": "VaultInjectionBinding",
  "type": "object",
  "additionalProperties": false,
  "required": ["binding_id", "secret_ref", "allowed_domains", "allowed_methods", "allowed_path_prefixes", "mode"],
  "properties": {
    "binding_id": { "type": "string", "minLength": 1 },
    "secret_ref": {
      "type": "string",
      "pattern": "^secret_ref://(keychain|sodium|vault|kms|env)/([a-zA-Z0-9_-]+)/([a-zA-Z0-9_.-]+)(?:@(latest|[0-9]+))?(?:#([a-zA-Z0-9_-]+))?$"
    },
    "allowed_domains": {
      "type": "array",
      "minItems": 1,
      "items": { "type": "string", "not": { "const": "*" } }
    },
    "allowed_methods": {
      "type": "array",
      "minItems": 1,
      "items": { "type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"] }
    },
    "allowed_path_prefixes": {
      "type": "array",
      "minItems": 1,
      "items": { "type": "string", "pattern": "^/" }
    },
    "mode": {
      "type": "string",
      "enum": ["bearer_header", "raw_header", "basic_auth", "query_param"]
    },
    "header_name": { "type": "string" },
    "query_param_name": { "type": "string" },
    "strip_incoming_headers": {
      "type": "array",
      "items": { "type": "string" }
    }
  }
}
```

---

## 5. TypeScript Vault & Secret-Scrubbing Log Filter Contracts

```typescript
export type VaultBackendType = "keychain" | "sodium" | "vault" | "kms" | "env";

export interface ParsedSecretRef {
  raw: string;
  backend: VaultBackendType;
  namespace: string;
  alias: string;
  version: string; // "latest" or numeric string
  field: string;   // default "value"
}

export interface SecretMetadata {
  secretRef: string;
  createdAt: string;
  updatedAt: string;
  rotatedAt: string | null;
  expiresAt: string | null;
  version: number;
  revoked: boolean;
  allowedDomains: string[];
}

export interface CredentialVault {
  getSecret(ref: string, callerContext: VaultCallerContext): Promise<Uint8Array>;
  putSecret(ref: string, plaintext: Uint8Array, meta: Partial<SecretMetadata>): Promise<SecretMetadata>;
  rotateSecret(ref: string, newPlaintext: Uint8Array, gracePeriodSec: number): Promise<SecretMetadata>;
  revokeSecret(ref: string, reason: string): Promise<void>;
  listMetadata(namespace?: string): Promise<SecretMetadata[]>;
}

export interface VaultCallerContext {
  component: "llm_router" | "egress_proxy" | "mcp_broker";
  sessionId: string;
  targetDomain: string;
  targetMethod: string;
  targetPath: string;
}

const SECRET_REF_REGEX =
  /^secret_ref:\/\/(keychain|sodium|vault|kms|env)\/([a-zA-Z0-9_-]+)\/([a-zA-Z0-9_.-]+)(?:@(latest|[0-9]+))?(?:#([a-zA-Z0-9_-]+))?$/;

export function parseSecretRef(uri: string): ParsedSecretRef {
  const match = SECRET_REF_REGEX.exec(uri);
  if (!match) {
    throw new Error(`INVALID_SECRET_REF: ${uri}`);
  }
  return {
    raw: uri,
    backend: match[1] as VaultBackendType,
    namespace: match[2],
    alias: match[3],
    version: match[4] ?? "latest",
    field: match[5] ?? "value",
  };
}
```

### 5.1 Secret-Scrubbing Log Filter (`REQ-KEY-004`)

Every log line, OTLP event, tool output envelope, and HTTP error message `MUST` pass through the host `SecretScrubber` prior to persistence or UI rendering:

1. **Exact Registered Secret Matching:** Maintain an in-memory Aho-Corasick / SHA-256-indexed prefix trie of all active and recently rotated secret values (length >= 8 bytes) plus their URL-encoded and Base64-encoded forms; replace any match with `[REDACTED:VAULT_SECRET]`.
2. **Pattern-Based Redaction:** Apply deterministic regex scrubbers for high-risk token prefixes and headers:
   - `sk-ant-[a-zA-Z0-9_-]{20,}` -> `[REDACTED:ANTHROPIC_KEY]`
   - `sk-(proj-|svcacct-)?[a-zA-Z0-9_-]{20,}` -> `[REDACTED:OPENAI_KEY]`
   - `AIza[0-9A-Za-z_-]{35}` -> `[REDACTED:GEMINI_KEY]`
   - `(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}` -> `[REDACTED:GITHUB_TOKEN]`
   - `ocw_vk_(live|cron|sub)_[A-Za-z0-9_-]{16,}` -> `[REDACTED:OCW_VIRTUAL_KEY]`
   - `(Authorization|Proxy-Authorization|x-api-key|Cookie)\s*[:=]\s*[^\r\n]+` -> `$1: [REDACTED:HEADER]`
   - `([?&](?:token|key|api_key|access_token|secret)=)[^&\s]+` -> `$1[REDACTED:QUERY]`

---

## 6. Key Rotation and Instant Revocation

1. **Zero-Downtime Rotation (`rotateSecret`):**
   - Creating version `N+1` marks `N+1` as `@latest` while optionally retaining version `N` for `gracePeriodSec` (default `0` for compromised keys, `300` for routine rotation) so in-flight HTTP streams complete cleanly.
   - All LLM Router pools and Proxy bindings referencing `@latest` pick up `N+1` on the next request without restarting the daemon.
2. **Instant Revocation (`revokeSecret`):**
   - Setting `revoked = true` in the Vault immediately invalidates in-memory resolver caches via an internal event bus, trips the corresponding Router key breaker to `DISABLED_AUTH` ([15-multi-key-llm-router.md](./15-multi-key-llm-router.md)), terminates proxy bindings using that `secret_ref://`, and emits a high-severity `vault.secret_revoked` OTLP audit record.
3. **Host-Only Auditability (`THREAT-08`):** Vault metadata DB files `MUST` enforce POSIX `0600` permissions (or Windows ACL restricted to the owning user SID) and `MUST` securely purge deleted key material (`VACUUM` / `PRAGMA secure_delete = ON`).

---

## 7. Verification

- **`TEST-PX-01` (`THREAT-02`):** Verify proxy strips sandbox-injected `Authorization`, `x-api-key`, `Cookie`, and `Proxy-Authorization` before Vault injection and denies unpermitted `POST` exfiltration.
- **`TEST-AUD-01` (`THREAT-08`):** Verify `sodium_sqlite` DB permissions are `0600`, no plaintext secret exists in SQLite/OTLP logs, and scrubbed logs replace raw/base64/URL-encoded secrets with `[REDACTED:*]`.

---

## 8. Related Specifications

- Capability Egress Proxy: [13-capability-egress-proxy.md](./13-capability-egress-proxy.md)
- Multi-Key LLM Router: [15-multi-key-llm-router.md](./15-multi-key-llm-router.md)
- MCP Broker & Scoped Connectors: [17-mcp-broker-and-isolation.md](../04-extensibility/17-mcp-broker-and-isolation.md)
- Audit & OTLP Redaction: [28-audit-logging-and-opentelemetry.md](../06-security-and-ops/28-audit-logging-and-opentelemetry.md)
