/**
 * 4-Tier Memory & Token-Budgeted Context Compaction (OCW-006 / THREAT-05).
 * Tracks provenance taint so untrusted content cannot masquerade as trusted instructions.
 */
export type MemoryTier = "turn" | "session" | "project" | "global";
export type TrustLabel = "system_trusted" | "user_trusted" | "untrusted_data";

export interface ContextEntry {
  readonly id: string;
  readonly tier: MemoryTier;
  readonly role: "system" | "user" | "assistant" | "tool";
  readonly content: string;
  readonly trustLabel: TrustLabel;
  readonly tainted: boolean;
  readonly createdAtMs: number;
}

export function estimateTokens(text: string): number {
  return Math.max(1, Math.ceil(text.length / 4));
}

export interface CompactionResult {
  readonly kept: ContextEntry[];
  readonly droppedCount: number;
  readonly estimatedTokens: number;
  readonly summaryNote?: string;
}

export function compactContext(
  entries: readonly ContextEntry[],
  maxTokenBudget: number,
  options: { preserveRecent?: number } = {},
): CompactionResult {
  const preserveRecent = options.preserveRecent ?? 4;
  const totalTok = (list: readonly ContextEntry[]) =>
    list.reduce((sum, e) => sum + estimateTokens(e.content), 0);

  if (totalTok(entries) <= maxTokenBudget) {
    return {
      kept: [...entries],
      droppedCount: 0,
      estimatedTokens: totalTok(entries),
    };
  }

  // Always preserve system messages and the most recent `preserveRecent` turns.
  const pinnedSystem = entries.filter((e) => e.role === "system");
  const nonSystem = entries.filter((e) => e.role !== "system");
  const recent = nonSystem.slice(-preserveRecent);
  const older = nonSystem.slice(0, Math.max(0, nonSystem.length - preserveRecent));

  const kept: ContextEntry[] = [...pinnedSystem];
  let budgetLeft = maxTokenBudget - totalTok(pinnedSystem) - totalTok(recent);

  let droppedCount = 0;
  let anyTaintedDropped = false;
  const summaryLines: string[] = [];

  for (const item of older) {
    const cost = estimateTokens(item.content);
    if (cost <= budgetLeft) {
      kept.push(item);
      budgetLeft -= cost;
    } else {
      droppedCount += 1;
      if (item.tainted || item.trustLabel === "untrusted_data") {
        anyTaintedDropped = true;
      }
      summaryLines.push(`- [${item.role}/${item.trustLabel}] ${item.content.slice(0, 80).replace(/\s+/g, " ")}`);
    }
  }

  let summaryNote: string | undefined;
  if (droppedCount > 0) {
    summaryNote = `Compacted ${droppedCount} older entry(s):\n${summaryLines.slice(0, 6).join("\n")}`;
    // Taint contagion invariant: summarizing ANY untrusted entry keeps the summary untrusted!
    kept.push({
      id: "compaction_summary",
      tier: "session",
      role: "assistant",
      content: summaryNote,
      trustLabel: anyTaintedDropped ? "untrusted_data" : "user_trusted",
      tainted: anyTaintedDropped,
      createdAtMs: Date.now(),
    });
  }

  kept.push(...recent);
  return {
    kept,
    droppedCount,
    estimatedTokens: totalTok(kept),
    ...(summaryNote ? { summaryNote } : {}),
  };
}
