/**
 * Deterministic Permission & Approval Engine (OCW-027 / TEST-POL-01).
 *
 * Precedence order (strict, fail-closed):
 *   1. org-deny        (MDM/enterprise hard block)
 *   2. user-deny       (explicit user deny rule)
 *   3. tool-safety-gate (mandatory human gates: delete, memory_propose, host CU)
 *   4. session-grant   (explicit allow granted during this session)
 *   5. mode-default    (read-only | ask | auto-safe | unattended)
 */
export type PolicyMode = "read-only" | "ask" | "auto-safe" | "unattended";
export type PolicyDecision = "allow" | "ask" | "deny";

export interface PolicyEvaluationInput {
  readonly mode: PolicyMode;
  readonly toolName: string;
  readonly args?: Readonly<Record<string, unknown>>;
  readonly orgDenyTools?: ReadonlySet<string>;
  readonly userDenyTools?: ReadonlySet<string>;
  readonly sessionGrantTools?: ReadonlySet<string>;
}

export interface PolicyEvaluationResult {
  readonly decision: PolicyDecision;
  readonly matchedRule:
    | "org-deny"
    | "user-deny"
    | "tool-safety-gate"
    | "session-grant"
    | "mode-default";
  readonly riskScore: number; // 0..100
  readonly plainEnglishSummary: string;
}

const READ_ONLY_TOOLS = new Set(["read_file", "glob", "grep"]);
const MANDATORY_HUMAN_GATES = new Set(["delete_file", "memory_propose", "computer_use"]);

export function computeToolRiskScore(toolName: string): number {
  if (READ_ONLY_TOOLS.has(toolName)) return 10;
  if (toolName === "create_artifact") return 30;
  if (toolName === "generate_office") return 40;
  if (toolName === "write_file" || toolName === "edit_file") return 45;
  if (toolName === "browser_snapshot") return 50;
  if (toolName === "web_fetch") return 55;
  if (toolName === "spawn_subagent") return 60;
  if (toolName === "exec_bash") return 70;
  if (toolName === "memory_propose") return 80;
  if (toolName === "delete_file") return 85;
  if (toolName === "computer_use") return 95;
  return 60;
}

/** Translates technical tool calls into plain English to prevent approval fatigue (OCW-032). */
export function describeActionPlainEnglish(
  toolName: string,
  args: Readonly<Record<string, unknown>> = {},
): string {
  switch (toolName) {
    case "read_file":
      return `Read the file "${String(args.path ?? "")}" inside your selected folder.`;
    case "write_file":
      return `Create or replace "${String(args.path ?? "")}" in your selected folder.`;
    case "edit_file":
      return `Edit text inside "${String(args.path ?? "")}".`;
    case "delete_file":
      return `Permanently delete "${String(args.path ?? "")}" from your folder.`;
    case "memory_propose":
      return `Update persistent instructions/memory file "${String(args.path ?? "")}" (reason: ${String(args.reason ?? "unspecified")}).`;
    case "web_fetch":
      return `Request the web page "${String(args.url ?? "")}" through the restricted proxy.`;
    case "create_artifact":
      return `Create a sandboxed HTML preview "${String(args.filename ?? "artifact.html")}" (network disabled).`;
    case "generate_office":
      return `Generate a ${String(args.format ?? "docx").toUpperCase()} file "${String(args.filename ?? "")}" inside the isolated sandbox.`;
    case "browser_snapshot":
      return `Open "${String(args.url ?? "")}" in a disposable Chrome profile and read its visible content.`;
    case "spawn_subagent":
      return `Delegate a read-only sub-task: "${String(args.task ?? "").slice(0, 80)}".`;
    case "exec_bash":
      return `Run the sandboxed program "${String(args.command ?? "")}" inside your isolated workspace.`;
    case "computer_use":
      return "Control your real desktop screen and mouse (UNSANDBOXED).";
    default:
      return `Invoke tool "${toolName}".`;
  }
}

export function evaluatePolicy(input: PolicyEvaluationInput): PolicyEvaluationResult {
  const riskScore = computeToolRiskScore(input.toolName);
  const plainEnglishSummary = describeActionPlainEnglish(input.toolName, input.args);

  // 1. org-deny ALWAYS wins
  if (input.orgDenyTools?.has(input.toolName)) {
    return { decision: "deny", matchedRule: "org-deny", riskScore, plainEnglishSummary };
  }
  // 2. user-deny
  if (input.userDenyTools?.has(input.toolName)) {
    return { decision: "deny", matchedRule: "user-deny", riskScore, plainEnglishSummary };
  }
  // 3. mandatory safety gates (cannot be bypassed by session-grant or auto-safe)
  if (MANDATORY_HUMAN_GATES.has(input.toolName)) {
    if (input.mode === "unattended" || input.mode === "read-only") {
      return { decision: "deny", matchedRule: "tool-safety-gate", riskScore, plainEnglishSummary };
    }
    return { decision: "ask", matchedRule: "tool-safety-gate", riskScore, plainEnglishSummary };
  }
  // 4. session-grant (applies only after org-deny, user-deny, and safety gates pass)
  if (input.sessionGrantTools?.has(input.toolName)) {
    return { decision: "allow", matchedRule: "session-grant", riskScore, plainEnglishSummary };
  }
  // 5. mode-default
  if (input.mode === "read-only") {
    return {
      decision: READ_ONLY_TOOLS.has(input.toolName) ? "allow" : "deny",
      matchedRule: "mode-default",
      riskScore,
      plainEnglishSummary,
    };
  }
  if (input.mode === "auto-safe") {
    return {
      decision: riskScore <= 55 ? "allow" : "ask",
      matchedRule: "mode-default",
      riskScore,
      plainEnglishSummary,
    };
  }
  if (input.mode === "unattended") {
    return {
      decision: READ_ONLY_TOOLS.has(input.toolName) || input.toolName === "web_fetch" ? "allow" : "deny",
      matchedRule: "mode-default",
      riskScore,
      plainEnglishSummary,
    };
  }
  // "ask" mode default
  return {
    decision: READ_ONLY_TOOLS.has(input.toolName) ? "allow" : "ask",
    matchedRule: "mode-default",
    riskScore,
    plainEnglishSummary,
  };
}
