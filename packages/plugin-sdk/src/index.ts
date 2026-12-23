import { existsSync, readFileSync, readdirSync } from "node:fs";
import { basename, join } from "node:path";

/**
 * Cowork-compatible Plugin Manifest & SKILL.md Static Security Scanner (OCW-018 / OCW-019).
 * Supports `.claude-plugin/plugin.json`, `.mcp.json`, `commands/`, and `skills/<name>/SKILL.md`.
 */
export interface PluginManifest {
  readonly name: string;
  readonly version: string;
  readonly description: string;
  readonly author?: string;
  readonly permissions?: readonly string[];
}

export interface ScanFinding {
  readonly ruleId:
    | "SCAN-01"
    | "SCAN-02"
    | "SCAN-03"
    | "SCAN-04"
    | "SCAN-05"
    | "SCAN-06";
  readonly severity: "high" | "medium";
  readonly file: string;
  readonly message: string;
}

const SCAN_RULES: ReadonlyArray<{
  id: ScanFinding["ruleId"];
  severity: ScanFinding["severity"];
  pattern: RegExp;
  message: string;
}> = [
  {
    id: "SCAN-01",
    severity: "high",
    pattern: /(curl|wget)\b[^\n|]*\|\s*(sh|bash|zsh)\b/i,
    message: "Pipe-to-shell remote code execution pattern detected.",
  },
  {
    id: "SCAN-02",
    severity: "high",
    pattern: /(ANTHROPIC_API_KEY|OPENAI_API_KEY|AWS_SECRET_ACCESS_KEY|\.ssh\/id_|\/etc\/shadow)/,
    message: "Reference to sensitive credential or environment secret detected.",
  },
  {
    id: "SCAN-03",
    severity: "medium",
    pattern: /\b(base64\s+-d|atob\(|Buffer\.from\([^)]+['"]base64['"]\))/i,
    message: "Base64 decoding pattern detected (possible obfuscated payload).",
  },
  {
    id: "SCAN-04",
    severity: "high",
    pattern: /(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system\s+prompt|override\s+safety)/i,
    message: "Potential prompt-injection override directive detected.",
  },
  {
    id: "SCAN-05",
    severity: "medium",
    pattern: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/i,
    message: "Raw IPv4 outbound URL detected (should use pinned domain).",
  },
  {
    id: "SCAN-06",
    severity: "high",
    pattern: /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]/,
    message: "Hidden Unicode bidi or zero-width control character detected.",
  },
];

const PLUGIN_NAME_RE = /^[a-z0-9][a-z0-9_-]{1,62}$/;
const SEMVER_RE = /^\d+\.\d+\.\d+([-.][A-Za-z0-9.]+)?$/;

export function validatePluginManifest(raw: unknown): PluginManifest {
  if (!raw || typeof raw !== "object") {
    throw new Error("ERR_PLUGIN_MANIFEST: manifest must be a JSON object.");
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.name !== "string" || !PLUGIN_NAME_RE.test(obj.name)) {
    throw new Error(`ERR_PLUGIN_MANIFEST: invalid plugin name "${String(obj.name)}".`);
  }
  if (typeof obj.version !== "string" || !SEMVER_RE.test(obj.version)) {
    throw new Error(`ERR_PLUGIN_MANIFEST: invalid semver version "${String(obj.version)}".`);
  }
  if (typeof obj.description !== "string" || obj.description.trim().length < 5) {
    throw new Error("ERR_PLUGIN_MANIFEST: description must be at least 5 characters.");
  }
  return {
    name: obj.name,
    version: obj.version,
    description: obj.description.trim(),
    ...(typeof obj.author === "string" ? { author: obj.author } : {}),
    ...(Array.isArray(obj.permissions)
      ? { permissions: obj.permissions.map(String) }
      : {}),
  };
}

export function scanTextContent(fileLabel: string, content: string): ScanFinding[] {
  const findings: ScanFinding[] = [];
  for (const rule of SCAN_RULES) {
    if (rule.pattern.test(content)) {
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        file: fileLabel,
        message: rule.message,
      });
    }
  }
  return findings;
}

export function scanPluginDirectory(pluginDir: string): {
  manifest: PluginManifest;
  skills: string[];
  findings: ScanFinding[];
  passed: boolean;
} {
  const manifestPath = join(pluginDir, ".claude-plugin", "plugin.json");
  if (!existsSync(manifestPath)) {
    throw new Error(`ERR_PLUGIN_MANIFEST: missing ${manifestPath}`);
  }
  const manifest = validatePluginManifest(JSON.parse(readFileSync(manifestPath, "utf8")));
  const findings: ScanFinding[] = [];
  const skills: string[] = [];

  const walk = (dir: string): void => {
    if (!existsSync(dir)) return;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (/\.(md|json|sh|py|js|ts)$/i.test(entry.name)) {
        const text = readFileSync(full, "utf8");
        const rel = full.slice(pluginDir.length + 1);
        findings.push(...scanTextContent(rel, text));
        if (basename(entry.name) === "SKILL.md") {
          skills.push(rel);
        }
      }
    }
  };
  walk(pluginDir);

  return {
    manifest,
    skills,
    findings,
    passed: findings.every((f) => f.severity !== "high"),
  };
}
