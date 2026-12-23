---
id: OCW-031
title: Self-Hosted Cloud and Enterprise Deployment Architecture
status: Approved Draft
version: 1.0.0
module: 07-client-and-deployment
owner: Platform & Enterprise Infrastructure
dependencies:
  - OCW-003
  - OCW-010
  - OCW-013
  - OCW-014
  - OCW-015
  - OCW-016
  - OCW-027
  - OCW-028
  - OCW-030
threats:
  - THREAT-01
  - THREAT-02
  - THREAT-03
  - THREAT-06
  - THREAT-07
  - THREAT-08
  - THREAT-09
  - THREAT-10
requirements:
  - REQ-ARCH-002
  - REQ-DEP-001
  - REQ-DEP-002
  - REQ-DEP-003
  - REQ-DEP-004
  - REQ-SEC-004
---

# 31 — Self-Hosted Cloud and Enterprise Deployment Architecture

## 1. Overview

OpenCowork supports two self-hosted deployment topologies beyond the single-user desktop app:
1. **Docker Compose Team Stack:** Single-VM or on-prem server deployment for teams of 5–50 users.
2. **Kubernetes Enterprise Reference Architecture:** Multi-tenant, horizontally scalable deployment with strict `NetworkPolicy` isolation, OIDC/SCIM identity federation, external KMS/Vault integration, and optional HIPAA / Zero-Data-Retention (ZDR) compliance profiles.

```mermaid
flowchart TB
    Ingress["TLS Ingress / WAF\n(mTLS + OIDC Gate)"] --> WebUI["apps/web\n(Static React SPA)"]
    Ingress --> ControlPlane["Control Plane Deployment\n(Agent Core + Router + Approval API)"]

    subgraph DataTier["Trusted Data & Secrets Tier"]
        PG["PostgreSQL 16 (TLS + KMS TDE)\nSessions, RBAC, Triggers"]
        Redis["Redis 7 (TLS)\nSSE PubSub & Rate-Limit Counters"]
        Vault["HashiCorp Vault / Cloud KMS\n(Customer-Managed Keys)"]
        OTLP["SIEM / OTLP Collector\n(Splunk / Datadog / Elastic)"]
    end

    subgraph WorkerNS["Isolated Worker Namespace (Restricted PodSecurity)"]
        Worker["Sandbox Worker Pods\n(gVisor / Kata / Firecracker)\nZero Vault Access"]
        BrowserPod["Ephemeral Playwright Pods\n(No Host Cookies)"]
        MCPPod["Isolated MCP Pods\n(1 Pod per MCP Server)"]
    end

    Proxy["Capability Egress Proxy Pool\n(Go — Key Injection & Selective MITM)"]

    ControlPlane <--> PG
    ControlPlane <--> Redis
    ControlPlane <--> Vault
    ControlPlane --> OTLP
    ControlPlane <-->|"Signed gRPC/mTLS"| Worker
    ControlPlane <-->|"Pinned Schema MCP"| MCPPod
    ControlPlane <-->|"CDP"| BrowserPod
    Worker -->|"All Egress Forced"| Proxy
    MCPPod -->|"All Egress Forced"| Proxy
    BrowserPod -->|"All Egress Forced"| Proxy
    Proxy <--> Vault
    Proxy --> OTLP
```

## 2. Docker Compose Reference Stack (Team Deployment)

For small teams and air-gapped labs, the reference `docker-compose.yml` isolates control plane, proxy, and sandbox workers onto separate internal bridge networks (`internal_net` has `internal: true`, preventing direct internet egress from workers).

```yaml
services:
  control-plane:
    image: ghcr.io/opencowork/control-plane:1.0.0
    restart: unless-stopped
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    environment:
      OPENCOWORK_STORAGE_DRIVER: sqlite
      OPENCOWORK_SQLITE_PATH: /var/lib/opencowork/state.db
      OPENCOWORK_PROXY_URL: http://egress-proxy:8080
      OPENCOWORK_OIDC_ISSUER: https://idp.example.com/application/o/opencowork/
      OPENCOWORK_OTLP_ENDPOINT: http://otel-collector:4318
    volumes:
      - ocw_state:/var/lib/opencowork:rw
      - ocw_workspaces:/workspaces:rw
    networks:
      - frontend_net
      - worker_net

  egress-proxy:
    image: ghcr.io/opencowork/egress-proxy:1.0.0
    restart: unless-stopped
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    environment:
      PROXY_LISTEN_ADDR: ":8080"
      VAULT_ADDR: https://vault.internal:8200
    networks:
      - worker_net
      - egress_net

  sandbox-worker:
    image: ghcr.io/opencowork/sandbox-worker:1.0.0
    restart: unless-stopped
    read_only: true
    security_opt:
      - no-new-privileges:true
      - seccomp:/etc/opencowork/seccomp-tier1.json
    cap_drop:
      - ALL
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=512m
    environment:
      HTTP_PROXY: http://egress-proxy:8080
      HTTPS_PROXY: http://egress-proxy:8080
      NO_PROXY: ""
    volumes:
      - ocw_workspaces:/workspaces:rw
    networks:
      - worker_net

networks:
  frontend_net:
    driver: bridge
  worker_net:
    driver: bridge
    internal: true
  egress_net:
    driver: bridge

volumes:
  ocw_state:
  ocw_workspaces:
```

## 3. Kubernetes Enterprise Architecture & NetworkPolicy

In Kubernetes deployments (`REQ-DEP-001`), the control plane and worker pools `MUST` run in separate namespaces (`opencowork-system` vs. `opencowork-workers`), with the worker namespace enforced at `pod-security.kubernetes.io/enforce: restricted` and utilizing `runtimeClassName: kata-fc` (Firecracker) or `gvisor` wherever hardware virtualization is available.

### 3.1 Mandatory Worker `NetworkPolicy` (Default-Deny Egress)

Workers `MUST NOT` resolve arbitrary external DNS or initiate direct connections to cloud metadata endpoints (`169.254.169.254`), internal cluster services, or Vault. All worker egress is forced exclusively to `egress-proxy` in `opencowork-proxy`.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-all-except-capability-proxy
  namespace: opencowork-workers
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/component: sandbox-worker
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: opencowork-system
          podSelector:
            matchLabels:
              app.kubernetes.io/component: control-plane
      ports:
        - protocol: TCP
          port: 9090
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: opencowork-proxy
          podSelector:
            matchLabels:
              app.kubernetes.io/component: egress-proxy
      ports:
        - protocol: TCP
          port: 8080
```

## 4. Identity, SSO/OIDC, SCIM 2.0 & RBAC Matrix

Enterprise instances `MUST` authenticate human users via **OIDC + PKCE** (`REQ-DEP-002`) and support **SCIM 2.0** (`/scim/v2/Users`, `/scim/v2/Groups`) for automated onboarding, group-to-role mapping, and immediate session/virtual-key revocation upon deprovisioning.

### 4.1 Role-Based Access Control (RBAC) Matrix

| Capability / Action | `owner` | `admin` | `member` | `auditor` | `service_account` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Manage Org Billing / License / Delete Org | Yes | No | No | No | No |
| Configure SSO / SCIM / KMS / ZDR Profile | Yes | Yes | No | No | No |
| Manage LLM Key Pools & Vault Secrets | Yes | Yes | No | No | No |
| Approve / Pin Org Plugins & MCP Servers | Yes | Yes | No | No | No |
| Create & Run Interactive Sessions | Yes | Yes | Yes | No | Yes (scoped) |
| Authorize Workspace / Shared Team Mounts | Yes | Yes | Yes (own/team) | No | Pre-bound only |
| Manage Triggers (Cron / Webhooks) | Yes | Yes | Yes (own) | No | Yes (scoped) |
| Read Redacted Audit Logs & OTLP Status | Yes | Yes | Own sessions | Yes (all) | No |
| Engage Global Emergency Kill Switch | Yes | Yes | Own sessions | No | No |
| Enable Unsandboxed Computer Use | Yes (if org allows) | Yes (if org allows) | No (disabled) | No | No |

## 5. High Availability, Backup/Restore & Disaster Recovery

1. **Stateless Workers:** Sandbox worker pods and Playwright pods are ephemeral; losing a worker pod triggers clean session step failure and checkpoint recovery from PostgreSQL (`04-agent-loop-and-state-machine.md`).
2. **PostgreSQL & Vault Backups:** Automated encrypted WAL archiving (`pgBackRest` / Cloud snapshots) `MUST` run every 15 minutes with target **RPO <= 15 minutes** and **RTO <= 30 minutes**.
3. **Workspace Snapshots:** Persistent workspace PVCs `SHOULD` use CSI snapshots prior to `rw` multi-step batch runs when configured by enterprise policy.
4. **Restore Verification:** Monthly automated DR drills `MUST` verify encrypted backup restoration, KMS unwrap functionality, and OTLP pipeline continuity in an isolated staging namespace.

## 6. Strict HIPAA & Zero-Data-Retention (ZDR) Compliance Profile

**REQ-DEP-003 — Regulated Compliance Mode:** When `compliance.profile: "hipaa-zdr"` is activated in enterprise configuration (or MDM policy), the control plane `MUST` enforce the following non-overridable guardrails at startup (failing closed if any prerequisite is missing):

```json
{
  "compliance_profile": "hipaa-zdr",
  "enforce_customer_kms": true,
  "kms_key_provider": "aws-kms",
  "disable_cloud_retention_logs": true,
  "zdr_llm_headers": {
    "X-OpenCowork-ZDR": "true",
    "Anthropic-Beta": "zero-data-retention-2026-01",
    "X-OpenAI-Data-Residency": "zero-retention"
  },
  "allowed_llm_endpoints_require_baa": true,
  "disable_host_cookie_import": true,
  "disable_computer_use": true,
  "disable_mobile_pairing": true,
  "ephemeral_session_ttl_hours": 4,
  "transcript_payload_logging": "metadata-only",
  "enforce_tier2_microvm": true
}
```

### 6.1 HIPAA / ZDR Enforcement Rules

1. **Zero LLM Provider Retention:** The Multi-Key LLM Router (`packages/llm-router`) `MUST` route exclusively to endpoints flagged `"baa_signed": true` and `"zdr_supported": true` in the pool registry; fallback to non-ZDR public keys is strictly blocked.
2. **Metadata-Only Telemetry (`REQ-DEP-004`):** Live OTLP spans and local audit logs `MUST` emit metadata (`session_id`, `user_id`, `tool_name`, `domain`, `decision`, `token_count`) and `MUST NOT` export raw prompt text, file contents, or tool stdout/stderr payloads (preventing PHI leakage into SIEM indices).
3. **Customer-Managed Encryption Keys (CMEK):** All local/PostgreSQL session checkpoints and workspace caches `MUST` be envelope-encrypted using the organization's HSM/KMS key; revoking KMS permissions immediately renders dormant data unreadable.
4. **Surface Reduction:** Host browser cookie import ([21-isolated-browser-engine.md](../05-automation-and-ui-control/21-isolated-browser-engine.md)), unsandboxed Computer Use ([22-computer-use-and-host-bridge.md](../05-automation-and-ui-control/22-computer-use-and-host-bridge.md)), and mobile pairing are forcibly disabled (`locked: true` in MDM policy).

## 7. Traceability Matrix

| Requirement / Threat | Control in This Document | Verification Test |
| :--- | :--- | :--- |
| `THREAT-01` / `REQ-DEP-001` | Worker namespace `restricted` PodSecurity + Tier 2 Kata/Firecracker runtime | `TEST-SR-01`, `TEST-SR-03` |
| `THREAT-02` / `REQ-ARCH-002` | `NetworkPolicy` blocking direct egress; Vault isolated from worker pods | `TEST-PX-01`, `TEST-PX-02` |
| `THREAT-07` / `REQ-DEP-004` | Live SIEM OTLP collector + metadata-only ZDR redaction mode | `TEST-AUD-01` |
| `THREAT-10` / `REQ-DEP-003` | Mandatory disablement of cookie import & Computer Use under `hipaa-zdr` | `TEST-PI-01` |
