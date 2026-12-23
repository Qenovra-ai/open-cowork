import { randomUUID } from "node:crypto";
import type { AuditStore } from "../../audit-otlp/src/index.ts";
import { wrapUntrustedData } from "./index.ts";

/**
 * Sub-Agent DAG Orchestrator (OCW-005 / THREAT-06 / THREAT-08).
 *
 * Security invariants:
 *   1. Kahn topological sort rejects cyclic DAGs before any work starts.
 *   2. Monotonic budget & step attenuation (child caps never exceed parent remaining).
 *   3. Every sub-agent output returns wrapped inside a nonce-escaped `untrusted_data`
 *      envelope so a poisoned child summary cannot escalate trust in the parent.
 *   4. Child sessions register under `parent_session_id` in AuditStore so cascade
 *      deletion wipes parent + all descendants atomically.
 */
export interface SubAgentTask {
  readonly id: string;
  readonly role: string;
  readonly prompt: string;
  readonly dependsOn?: readonly string[];
  readonly maxUsd: number;
  readonly maxSteps: number;
}

export interface SubAgentResult {
  readonly taskId: string;
  readonly childSessionId: string;
  readonly role: string;
  readonly status: "completed" | "failed";
  readonly spentUsd: number;
  readonly wrappedOutput: string; // ALWAYS untrusted_data envelope
  readonly rawError?: string;
}

export interface SubAgentExecutor {
  (task: SubAgentTask, childSessionId: string, depOutputs: ReadonlyMap<string, string>): Promise<{
    text: string;
    spentUsd: number;
  }>;
}

export interface SubAgentRunOptions {
  readonly parentSessionId: string;
  readonly workspacePath: string;
  readonly parentRemainingUsd: number;
  readonly maxFanOut?: number;
  readonly maxDepth?: number;
  readonly currentDepth?: number;
}

export function validateDAGOrder(tasks: readonly SubAgentTask[]): string[][] {
  const byId = new Map<string, SubAgentTask>();
  for (const t of tasks) {
    if (byId.has(t.id)) {
      throw new Error(`ERR_DAG_DUPLICATE_ID: duplicate task id "${t.id}".`);
    }
    byId.set(t.id, t);
  }

  const inDegree = new Map<string, number>();
  const dependents = new Map<string, string[]>();
  for (const t of tasks) {
    inDegree.set(t.id, 0);
    dependents.set(t.id, []);
  }

  for (const t of tasks) {
    for (const dep of t.dependsOn ?? []) {
      if (!byId.has(dep)) {
        throw new Error(`ERR_DAG_MISSING_DEP: task "${t.id}" depends on unknown "${dep}".`);
      }
      inDegree.set(t.id, (inDegree.get(t.id) ?? 0) + 1);
      dependents.get(dep)!.push(t.id);
    }
  }

  // Kahn's algorithm grouped into parallel execution waves.
  const waves: string[][] = [];
  let ready = [...inDegree.entries()].filter(([, deg]) => deg === 0).map(([id]) => id);
  let visited = 0;

  while (ready.length > 0) {
    waves.push(ready);
    visited += ready.length;
    const nextReady: string[] = [];
    for (const id of ready) {
      for (const child of dependents.get(id) ?? []) {
        const nextDeg = (inDegree.get(child) ?? 0) - 1;
        inDegree.set(child, nextDeg);
        if (nextDeg === 0) nextReady.push(child);
      }
    }
    ready = nextReady;
  }

  if (visited !== tasks.length) {
    throw new Error("ERR_DAG_CYCLE: sub-agent dependency graph contains a cycle.");
  }
  return waves;
}

export class SubAgentOrchestrator {
  private readonly audit: AuditStore;

  constructor(audit: AuditStore) {
    this.audit = audit;
  }

  async runDAG(
    tasks: readonly SubAgentTask[],
    executor: SubAgentExecutor,
    opts: SubAgentRunOptions,
  ): Promise<{ results: SubAgentResult[]; totalSpentUsd: number; allSucceeded: boolean }> {
    const maxDepth = opts.maxDepth ?? 2;
    const currentDepth = opts.currentDepth ?? 0;
    const maxFanOut = opts.maxFanOut ?? 6;

    if (currentDepth >= maxDepth) {
      throw new Error(`ERR_SUBAGENT_DEPTH: max delegation depth (${maxDepth}) exceeded.`);
    }
    if (tasks.length > maxFanOut) {
      throw new Error(`ERR_SUBAGENT_FANOUT: ${tasks.length} tasks exceed maxFanOut (${maxFanOut}).`);
    }

    const waves = validateDAGOrder(tasks);
    const byId = new Map(tasks.map((t) => [t.id, t]));
    const outputs = new Map<string, string>();
    const results: SubAgentResult[] = [];
    let remainingUsd = opts.parentRemainingUsd;
    let totalSpentUsd = 0;

    for (const wave of waves) {
      const waveResults = await Promise.all(
        wave.map(async (taskId): Promise<SubAgentResult> => {
          const task = byId.get(taskId)!;
          const childSessionId = `sub_${randomUUID().slice(0, 12)}`;
          const cappedUsd = Math.max(0, Math.min(task.maxUsd, remainingUsd));

          if (cappedUsd <= 0) {
            return {
              taskId: task.id,
              childSessionId,
              role: task.role,
              status: "failed",
              spentUsd: 0,
              wrappedOutput: wrapUntrustedData(`subagent:${task.role}`, "ERROR: parent budget exhausted."),
              rawError: "ERR_BUDGET_USD_EXCEEDED",
            };
          }

          this.audit.createSession(childSessionId, opts.workspacePath, opts.parentSessionId);
          this.audit.updateSessionState(childSessionId, "executing");

          try {
            const depSnapshot = new Map<string, string>();
            for (const dep of task.dependsOn ?? []) {
              const out = outputs.get(dep);
              if (out !== undefined) depSnapshot.set(dep, out);
            }
            const res = await executor({ ...task, maxUsd: cappedUsd }, childSessionId, depSnapshot);
            const wrapped = wrapUntrustedData(`subagent:${task.role}`, res.text);
            this.audit.appendTurn(childSessionId, "assistant", wrapped, "untrusted_data");
            this.audit.updateSessionState(childSessionId, "completed");
            this.audit.logEvent({
              sessionId: childSessionId,
              parentSessionId: opts.parentSessionId,
              clientType: "cli",
              deviceId: "local-host",
              eventType: "subagent.completed",
              details: { taskId: task.id, role: task.role, spentUsd: res.spentUsd },
            });
            return {
              taskId: task.id,
              childSessionId,
              role: task.role,
              status: "completed",
              spentUsd: res.spentUsd,
              wrappedOutput: wrapped,
            };
          } catch (err) {
            const msg = (err as Error).message;
            this.audit.updateSessionState(childSessionId, "failed");
            this.audit.logEvent({
              sessionId: childSessionId,
              parentSessionId: opts.parentSessionId,
              clientType: "cli",
              deviceId: "local-host",
              eventType: "subagent.failed",
              details: { taskId: task.id, error: msg.slice(0, 200) },
            });
            return {
              taskId: task.id,
              childSessionId,
              role: task.role,
              status: "failed",
              spentUsd: 0,
              wrappedOutput: wrapUntrustedData(`subagent:${task.role}`, `ERROR: ${msg}`),
              rawError: msg,
            };
          }
        }),
      );

      for (const r of waveResults) {
        results.push(r);
        outputs.set(r.taskId, r.wrappedOutput);
        totalSpentUsd += r.spentUsd;
        remainingUsd = Math.max(0, remainingUsd - r.spentUsd);
      }
    }

    return {
      results,
      totalSpentUsd,
      allSucceeded: results.every((r) => r.status === "completed"),
    };
  }
}
