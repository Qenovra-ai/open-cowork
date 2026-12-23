import { createHash } from "node:crypto";

/**
 * Host MCP Broker with Canonical Tool-Schema Hash Pinning (OCW-017 / THREAT-09 / TEST-MCP-01).
 * Detects post-install "rug pull" mutations on remote or local MCP tool definitions
 * and wraps local MCP stdio servers for sandboxed execution.
 */
export interface MCPToolSchema {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
}

export interface MCPPinRecord {
  readonly serverId: string;
  readonly schemaHash: string;
  readonly toolCount: number;
  readonly pinnedAt: string;
  quarantined: boolean;
  quarantineReason?: string;
}

/** Deterministic recursive key sorting (canonical JSON for stable SHA-256). */
function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = canonicalize((value as Record<string, unknown>)[key]);
    }
    return out;
  }
  return value;
}

export function hashToolSchemas(tools: readonly MCPToolSchema[]): string {
  const sorted = [...tools]
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: canonicalize(t.inputSchema),
    }));
  const canonicalJson = JSON.stringify(sorted);
  return createHash("sha256").update(canonicalJson, "utf8").digest("hex");
}

export class MCPBroker {
  private readonly pins = new Map<string, MCPPinRecord>();

  pinServer(serverId: string, tools: readonly MCPToolSchema[]): MCPPinRecord {
    const record: MCPPinRecord = {
      serverId,
      schemaHash: hashToolSchemas(tools),
      toolCount: tools.length,
      pinnedAt: new Date().toISOString(),
      quarantined: false,
    };
    this.pins.set(serverId, record);
    return record;
  }

  /**
   * Verifies live MCP tool definitions against the pinned SHA-256 hash.
   * On any mismatch (rug pull), immediately quarantines the server and throws.
   */
  verifyServer(serverId: string, liveTools: readonly MCPToolSchema[]): MCPPinRecord {
    const existing = this.pins.get(serverId);
    if (!existing) {
      throw new Error(`ERR_MCP_UNPINNED: server "${serverId}" has no pinned schema hash.`);
    }
    const liveHash = hashToolSchemas(liveTools);
    if (liveHash !== existing.schemaHash) {
      existing.quarantined = true;
      existing.quarantineReason = `Schema hash mismatch: pinned=${existing.schemaHash.slice(0, 12)} live=${liveHash.slice(0, 12)}`;
      throw new Error(
        `ERR_MCP_SCHEMA_DRIFT: server "${serverId}" quarantined (${existing.quarantineReason}) (TEST-MCP-01).`,
      );
    }
    if (existing.quarantined) {
      throw new Error(`ERR_MCP_QUARANTINED: server "${serverId}" is quarantined pending re-approval.`);
    }
    return existing;
  }

  getPin(serverId: string): MCPPinRecord | undefined {
    return this.pins.get(serverId);
  }

  /**
   * Wraps a local stdio MCP server invocation with sandboxed `bwrap` isolation
   * instead of launching unsandboxed on the host (THREAT-09 / ADR-008).
   */
  buildSandboxedMCPCommand(
    workspacePath: string,
    command: string,
    args: readonly string[],
  ): { command: string; args: string[] } {
    return {
      command: "bwrap",
      args: [
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/bin",
        "/bin",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--ro-bind",
        workspacePath,
        "/workspace",
        "--chdir",
        "/workspace",
        "--",
        command,
        ...args,
      ],
    };
  }
}
