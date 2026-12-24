import { createHmac, timingSafeEqual } from "node:crypto";
import { watch as fsWatch } from "node:fs";

/**
 * Event-Driven Trigger Bus (OCW-023 / THREAT-05).
 * Solves Claude Cowork's prompt-driven-only limitation with:
 *   - 5-field cron matching (minute hour dom month dow)
 *   - HMAC-SHA256 webhook verification with ±300s replay protection
 *   - Idempotency-key deduplication
 *   - Unattended permission ceiling enforcement
 */
export interface CronSchedule {
  readonly expression: string;
  readonly minutes: ReadonlySet<number>;
  readonly hours: ReadonlySet<number>;
  readonly daysOfMonth: ReadonlySet<number>;
  readonly months: ReadonlySet<number>;
  readonly daysOfWeek: ReadonlySet<number>;
}

function expandField(field: string, min: number, max: number): Set<number> {
  const result = new Set<number>();
  for (const part of field.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) throw new Error(`ERR_CRON_INVALID: empty token in "${field}"`);

    const [rangePart, stepPart] = trimmed.split("/");
    const step = stepPart ? Number(stepPart) : 1;
    if (!Number.isInteger(step) || step <= 0) {
      throw new Error(`ERR_CRON_INVALID: invalid step "${stepPart}"`);
    }

    let start = min;
    let end = max;
    if (rangePart !== "*") {
      if (rangePart!.includes("-")) {
        const [aStr, bStr] = rangePart!.split("-");
        start = Number(aStr);
        end = Number(bStr);
      } else {
        start = Number(rangePart);
        end = stepPart ? max : start;
      }
    }
    if (
      !Number.isInteger(start) ||
      !Number.isInteger(end) ||
      start < min ||
      end > max ||
      start > end
    ) {
      throw new Error(`ERR_CRON_INVALID: range "${trimmed}" out of bounds [${min}, ${max}]`);
    }
    for (let v = start; v <= end; v += step) {
      result.add(v);
    }
  }
  return result;
}

export function parseCron(expression: string): CronSchedule {
  const fields = expression.trim().split(/\s+/);
  if (fields.length !== 5) {
    throw new Error(
      `ERR_CRON_INVALID: expected 5 fields (min hour dom mon dow), got ${fields.length} in "${expression}"`,
    );
  }
  return {
    expression: expression.trim(),
    minutes: expandField(fields[0]!, 0, 59),
    hours: expandField(fields[1]!, 0, 23),
    daysOfMonth: expandField(fields[2]!, 1, 31),
    months: expandField(fields[3]!, 1, 12),
    daysOfWeek: expandField(fields[4]!, 0, 6),
  };
}

export function matchesCron(schedule: CronSchedule, date: Date): boolean {
  return (
    schedule.minutes.has(date.getUTCMinutes()) &&
    schedule.hours.has(date.getUTCHours()) &&
    schedule.daysOfMonth.has(date.getUTCDate()) &&
    schedule.months.has(date.getUTCMonth() + 1) &&
    schedule.daysOfWeek.has(date.getUTCDay())
  );
}

export interface WebhookVerifyInput {
  readonly rawBody: string;
  readonly timestampHeader: string; // Unix seconds
  readonly signatureHeader: string; // hex HMAC-SHA256 or "sha256=<hex>"
  readonly idempotencyKey: string;
  readonly secret: string;
  readonly nowMs?: number;
  readonly maxSkewSec?: number;
}

export class WebhookGate {
  private readonly seenKeys = new Map<string, number>(); // key -> expiresAtMs
  private readonly dedupTtlMs: number;
  private readonly maxDedupEntries: number;
  private readonly maxBodyBytes: number;

  constructor(
    dedupTtlMs = 3_600_000,
    maxDedupEntries = 10_000,
    maxBodyBytes = 1024 * 1024,
  ) {
    this.dedupTtlMs = dedupTtlMs;
    this.maxDedupEntries = Math.max(1, maxDedupEntries);
    this.maxBodyBytes = Math.max(1024, maxBodyBytes);
  }

  private gc(nowMs: number): void {
    for (const [k, exp] of this.seenKeys) {
      if (nowMs >= exp) this.seenKeys.delete(k);
    }
  }

  verify(input: WebhookVerifyInput): { accepted: true; idempotencyKey: string } {
    const nowMs = input.nowMs ?? Date.now();
    const maxSkewSec = input.maxSkewSec ?? 300;
    this.gc(nowMs);

    if (Buffer.byteLength(input.rawBody, "utf8") > this.maxBodyBytes) {
      throw new Error(
        `ERR_WEBHOOK_BODY_TOO_LARGE: payload exceeds max ${this.maxBodyBytes} bytes.`,
      );
    }
    if (!input.idempotencyKey || input.idempotencyKey.length > 128) {
      throw new Error("ERR_WEBHOOK_IDEMPOTENCY: missing or invalid idempotency key.");
    }
    const tsSec = Number(input.timestampHeader);
    if (!Number.isFinite(tsSec) || tsSec <= 0) {
      throw new Error("ERR_WEBHOOK_TIMESTAMP: invalid timestamp header.");
    }
    const skewSec = Math.abs(Math.floor(nowMs / 1000) - tsSec);
    if (skewSec > maxSkewSec) {
      throw new Error(
        `ERR_WEBHOOK_REPLAY: timestamp skew ${skewSec}s exceeds max ${maxSkewSec}s.`,
      );
    }

    const expectedHex = createHmac("sha256", input.secret)
      .update(`${tsSec}.${input.rawBody}`, "utf8")
      .digest("hex");
    const providedHex = input.signatureHeader.replace(/^sha256=/i, "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(providedHex)) {
      throw new Error("ERR_WEBHOOK_SIGNATURE: malformed HMAC-SHA256 signature.");
    }
    const expectedBuf = Buffer.from(expectedHex, "hex");
    const providedBuf = Buffer.from(providedHex, "hex");
    if (!timingSafeEqual(expectedBuf, providedBuf)) {
      throw new Error("ERR_WEBHOOK_SIGNATURE: signature mismatch.");
    }

    if (this.seenKeys.has(input.idempotencyKey)) {
      throw new Error(
        `ERR_WEBHOOK_DUPLICATE: idempotency key "${input.idempotencyKey}" already processed.`,
      );
    }
    if (this.seenKeys.size >= this.maxDedupEntries) {
      const oldestKey = this.seenKeys.keys().next().value;
      if (oldestKey !== undefined) {
        this.seenKeys.delete(oldestKey);
      }
    }
    this.seenKeys.set(input.idempotencyKey, nowMs + this.dedupTtlMs);
    return { accepted: true, idempotencyKey: input.idempotencyKey };
  }
}

export interface UnattendedPolicyCeiling {
  readonly mode: "unattended";
  readonly allowDelete: false;
  readonly allowMemoryWrite: false;
  readonly allowComputerUse: false;
  readonly maxUsdPerRun: number;
  readonly maxStepsPerRun: number;
}

export function buildUnattendedCeiling(maxUsd = 0.5, maxSteps = 10): UnattendedPolicyCeiling {
  return {
    mode: "unattended",
    allowDelete: false,
    allowMemoryWrite: false,
    allowComputerUse: false,
    maxUsdPerRun: Math.max(0.01, Math.min(maxUsd, 5.0)),
    maxStepsPerRun: Math.max(1, Math.min(maxSteps, 30)),
  };
}

/** Computes the next N UTC matching timestamps for a cron schedule (UI preview helper). */
export function nextCronRuns(schedule: CronSchedule, fromDate = new Date(), count = 5): string[] {
  const out: string[] = [];
  const cursor = new Date(fromDate.getTime());
  cursor.setUTCSeconds(0, 0);
  cursor.setUTCMinutes(cursor.getUTCMinutes() + 1);
  // Bound search window to 366 days of minutes
  for (let i = 0; i < 366 * 24 * 60 && out.length < count; i++) {
    if (matchesCron(schedule, cursor)) {
      out.push(cursor.toISOString());
    }
    cursor.setUTCMinutes(cursor.getUTCMinutes() + 1);
  }
  return out;
}

export interface FileTriggerEvent {
  readonly eventType: string;
  readonly filename: string;
  readonly timestamp: string;
}

/**
 * Debounced workspace `fs.watch` trigger (OCW-023).
 * Ignores `.git` and `node_modules` noise and invokes `onEvent` cleanly.
 */
export function watchWorkspaceTrigger(
  dirPath: string,
  onEvent: (ev: FileTriggerEvent) => void,
  options: { debounceMs?: number; recursive?: boolean } = {},
): { close(): void } {
  const debounceMs = options.debounceMs ?? 250;
  const timers = new Map<string, NodeJS.Timeout>();
  const watcher = fsWatch(
    dirPath,
    { recursive: options.recursive ?? false },
    (eventType, filename) => {
      const name = String(filename ?? "");
      if (!name || name.startsWith(".git") || name.includes("node_modules")) return;
      const existing = timers.get(name);
      if (existing) clearTimeout(existing);
      const t = setTimeout(() => {
        timers.delete(name);
        onEvent({ eventType, filename: name, timestamp: new Date().toISOString() });
      }, debounceMs);
      timers.set(name, t);
    },
  );
  return {
    close() {
      for (const t of timers.values()) clearTimeout(t);
      timers.clear();
      watcher.close();
    },
  };
}
