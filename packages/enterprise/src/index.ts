import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * Enterprise Governance, RBAC, Signed Virtual Tokens & Tamper-Evident Audit Ledger
 * (OCW-031 / v3.0.0 — zero external dependencies).
 */
export type EnterpriseRole = "viewer" | "operator" | "auditor" | "admin";

export type EnterprisePermission =
  | "task:run"
  | "task:approve"
  | "task:cancel"
  | "session:read"
  | "session:delete"
  | "audit:read"
  | "audit:export"
  | "audit:verify"
  | "policy:manage"
  | "plugin:sign"
  | "keys:manage"
  | "eval:run";

const ROLE_PERMISSIONS: Readonly<Record<EnterpriseRole, ReadonlySet<EnterprisePermission>>> = {
  viewer: new Set<EnterprisePermission>(["session:read", "eval:run"]),
  operator: new Set<EnterprisePermission>([
    "task:run",
    "task:approve",
    "task:cancel",
    "session:read",
    "eval:run",
  ]),
  auditor: new Set<EnterprisePermission>([
    "session:read",
    "audit:read",
    "audit:export",
    "audit:verify",
    "eval:run",
  ]),
  admin: new Set<EnterprisePermission>([
    "task:run",
    "task:approve",
    "task:cancel",
    "session:read",
    "session:delete",
    "audit:read",
    "audit:export",
    "audit:verify",
    "policy:manage",
    "plugin:sign",
    "keys:manage",
    "eval:run",
  ]),
};

export function hasPermission(role: EnterpriseRole, perm: EnterprisePermission): boolean {
  return ROLE_PERMISSIONS[role]?.has(perm) ?? false;
}

export function assertPermission(role: EnterpriseRole, perm: EnterprisePermission): void {
  if (!hasPermission(role, perm)) {
    throw new Error(`ERR_RBAC_DENIED: role "${role}" lacks required permission "${perm}".`);
  }
}

export interface SignedTokenClaims {
  readonly jti: string;
  readonly sub: string; // userId
  readonly tenantId: string;
  readonly role: EnterpriseRole;
  readonly exp: number; // unix ms
  readonly maxUsd?: number;
}

export class EnterpriseTokenService {
  private readonly signingSecret: string;
  private readonly revoked = new Set<string>();

  constructor(signingSecret?: string) {
    this.signingSecret = signingSecret ?? randomBytes(32).toString("base64url");
    if (this.signingSecret.length < 16) {
      throw new Error("ERR_TOKEN_SECRET_WEAK: signing secret must be at least 16 characters.");
    }
  }

  private signPayload(payloadB64: string): string {
    return createHmac("sha256", this.signingSecret).update(payloadB64, "utf8").digest("base64url");
  }

  issue(params: {
    userId: string;
    tenantId: string;
    role: EnterpriseRole;
    ttlMs?: number;
    maxUsd?: number;
  }): { token: string; claims: SignedTokenClaims } {
    const claims: SignedTokenClaims = {
      jti: randomBytes(12).toString("hex"),
      sub: params.userId,
      tenantId: params.tenantId,
      role: params.role,
      exp: Date.now() + (params.ttlMs ?? 3_600_000),
      ...(params.maxUsd !== undefined ? { maxUsd: params.maxUsd } : {}),
    };
    const payloadB64 = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
    const sig = this.signPayload(payloadB64);
    return { token: `ocw1.${payloadB64}.${sig}`, claims };
  }

  revoke(jti: string): void {
    this.revoked.add(jti);
  }

  verify(token: string, nowMs = Date.now()): SignedTokenClaims {
    const parts = token.split(".");
    if (parts.length !== 3 || parts[0] !== "ocw1" || !parts[1] || !parts[2]) {
      throw new Error("ERR_TOKEN_INVALID: malformed enterprise token.");
    }
    const expected = Buffer.from(this.signPayload(parts[1]), "utf8");
    const provided = Buffer.from(parts[2], "utf8");
    if (expected.length !== provided.length || !timingSafeEqual(expected, provided)) {
      throw new Error("ERR_TOKEN_INVALID: token signature mismatch.");
    }
    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as SignedTokenClaims;
    if (this.revoked.has(claims.jti)) {
      throw new Error("ERR_TOKEN_REVOKED: token has been revoked.");
    }
    if (nowMs > claims.exp) {
      throw new Error("ERR_TOKEN_EXPIRED: token has expired.");
    }
    return claims;
  }
}

export interface LedgerEntry {
  readonly index: number;
  readonly timestamp: string;
  readonly tenantId: string;
  readonly actor: string;
  readonly action: string;
  readonly detail: string;
  readonly prevHash: string;
  readonly entryHash: string;
}

function hashLedgerEntry(e: Omit<LedgerEntry, "entryHash">): string {
  const canonical = JSON.stringify([
    e.index,
    e.timestamp,
    e.tenantId,
    e.actor,
    e.action,
    e.detail,
    e.prevHash,
  ]);
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

/**
 * Append-only SHA-256 hash-chained audit ledger.
 * Any retroactive edit or deletion breaks verification immediately.
 */
export class AuditLedger {
  readonly entries: LedgerEntry[] = [];

  append(params: { tenantId: string; actor: string; action: string; detail: string }): LedgerEntry {
    const prevHash =
      this.entries.length > 0 ? this.entries[this.entries.length - 1]!.entryHash : "0".repeat(64);
    const base: Omit<LedgerEntry, "entryHash"> = {
      index: this.entries.length,
      timestamp: new Date().toISOString(),
      tenantId: params.tenantId,
      actor: params.actor,
      action: params.action,
      detail: params.detail,
      prevHash,
    };
    const entry: LedgerEntry = { ...base, entryHash: hashLedgerEntry(base) };
    this.entries.push(entry);
    return entry;
  }

  verifyChain(): { valid: boolean; count: number; brokenAt?: number; reason?: string } {
    let expectedPrev = "0".repeat(64);
    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i]!;
      if (e.index !== i) {
        return { valid: false, count: this.entries.length, brokenAt: i, reason: "index_mismatch" };
      }
      if (e.prevHash !== expectedPrev) {
        return { valid: false, count: this.entries.length, brokenAt: i, reason: "prev_hash_mismatch" };
      }
      const { entryHash, ...base } = e;
      if (hashLedgerEntry(base) !== entryHash) {
        return { valid: false, count: this.entries.length, brokenAt: i, reason: "entry_hash_mismatch" };
      }
      expectedPrev = entryHash;
    }
    return { valid: true, count: this.entries.length };
  }

  exportJsonl(tenantFilter?: string): string {
    return this.entries
      .filter((e) => !tenantFilter || e.tenantId === tenantFilter)
      .map((e) => JSON.stringify(e))
      .join("\n");
  }

  exportCsv(tenantFilter?: string): string {
    const esc = (v: unknown) => `"${String(v).replaceAll('"', '""')}"`;
    const head = "index,timestamp,tenantId,actor,action,detail,prevHash,entryHash";
    const rows = this.entries
      .filter((e) => !tenantFilter || e.tenantId === tenantFilter)
      .map((e) =>
        [e.index, e.timestamp, e.tenantId, e.actor, e.action, e.detail, e.prevHash, e.entryHash]
          .map(esc)
          .join(","),
      );
    return [head, ...rows].join("\n");
  }

  exportComplianceBundle(tenantFilter?: string): {
    generatedAt: string;
    chainVerification: ReturnType<AuditLedger["verifyChain"]>;
    jsonl: string;
    manifestSha256: string;
    entryCount: number;
  } {
    const jsonl = this.exportJsonl(tenantFilter);
    const filteredCount = jsonl ? jsonl.split("\n").length : 0;
    const manifestSha256 = createHash("sha256").update(jsonl, "utf8").digest("hex");
    return {
      generatedAt: new Date().toISOString(),
      chainVerification: this.verifyChain(),
      jsonl,
      manifestSha256,
      entryCount: filteredCount,
    };
  }
}

export interface ZdrEnterpriseProfile {
  readonly mode: "zdr_airgapped" | "enterprise_standard";
  readonly persistTranscripts: boolean;
  readonly allowExternalTelemetry: boolean;
  readonly allowCloudProviders: boolean;
  readonly requireSignedPlugins: boolean;
  readonly enforceRbac: boolean;
}

export function buildEnterpriseProfile(mode: ZdrEnterpriseProfile["mode"]): ZdrEnterpriseProfile {
  if (mode === "zdr_airgapped") {
    return {
      mode,
      persistTranscripts: false,
      allowExternalTelemetry: false,
      allowCloudProviders: false,
      requireSignedPlugins: true,
      enforceRbac: true,
    };
  }
  return {
    mode,
    persistTranscripts: true,
    allowExternalTelemetry: true,
    allowCloudProviders: true,
    requireSignedPlugins: true,
    enforceRbac: true,
  };
}
