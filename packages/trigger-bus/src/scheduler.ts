import { randomBytes } from "node:crypto";
import {
  buildUnattendedCeiling,
  matchesCron,
  parseCron,
  WebhookGate,
  type CronSchedule,
  type UnattendedPolicyCeiling,
  type WebhookVerifyInput,
} from "./index.ts";

/**
 * Runtime Trigger Scheduler & Unattended Job Queue (OCW-023 / v4.0.0).
 * Executes registered cron & HMAC-verified webhook jobs under an immutable
 * unattended permission ceiling with overlap prevention and bounded run history.
 */
export type TriggerKind = "cron" | "webhook";

export interface TriggerJob {
  readonly id: string;
  readonly name: string;
  readonly kind: TriggerKind;
  readonly prompt: string;
  readonly tenantId: string;
  readonly expression?: string;
  readonly ceiling: UnattendedPolicyCeiling;
  paused: boolean;
  running: boolean;
  lastRunAt: string | null;
  lastMinuteKey: string | null;
  runCount: number;
}

export interface TriggerRunRecord {
  readonly runId: string;
  readonly triggerId: string;
  readonly triggerName: string;
  readonly kind: TriggerKind;
  readonly tenantId: string;
  readonly status: "completed" | "failed" | "skipped_overlap";
  readonly startedAt: string;
  readonly finishedAt: string;
  readonly detail: string;
}

export type TriggerExecutor = (
  job: TriggerJob,
  payload: { source: TriggerKind; body?: string; timestamp: string },
) => Promise<{ ok: boolean; detail: string }>;

export class TriggerScheduler {
  private readonly jobs = new Map<string, TriggerJob>();
  private readonly schedules = new Map<string, CronSchedule>();
  private readonly webhookSecrets = new Map<string, string>();
  private readonly webhookGate = new WebhookGate();
  private readonly history: TriggerRunRecord[] = [];
  private readonly maxHistory: number;
  private readonly executor: TriggerExecutor;

  constructor(executor?: TriggerExecutor, options: { maxHistory?: number } = {}) {
    this.maxHistory = Math.max(10, options.maxHistory ?? 200);
    this.executor =
      executor ??
      (async (job) => ({
        ok: true,
        detail: `Queued unattended job "${job.name}" (maxUsd=${job.ceiling.maxUsdPerRun}, maxSteps=${job.ceiling.maxStepsPerRun})`,
      }));
  }

  registerCron(params: {
    name: string;
    expression: string;
    prompt: string;
    tenantId?: string;
    maxUsd?: number;
    maxSteps?: number;
  }): TriggerJob {
    const schedule = parseCron(params.expression);
    const id = `trg_${randomBytes(5).toString("hex")}`;
    const job: TriggerJob = {
      id,
      name: params.name.trim() || id,
      kind: "cron",
      prompt: params.prompt.trim(),
      tenantId: params.tenantId?.trim() || "default",
      expression: schedule.expression,
      ceiling: buildUnattendedCeiling(params.maxUsd, params.maxSteps),
      paused: false,
      running: false,
      lastRunAt: null,
      lastMinuteKey: null,
      runCount: 0,
    };
    this.jobs.set(id, job);
    this.schedules.set(id, schedule);
    return job;
  }

  registerWebhook(params: {
    name: string;
    secret: string;
    prompt: string;
    tenantId?: string;
    maxUsd?: number;
    maxSteps?: number;
  }): TriggerJob {
    if (!params.secret || params.secret.length < 16) {
      throw new Error("ERR_WEBHOOK_SECRET_WEAK: secret must be at least 16 characters.");
    }
    const id = `whk_${randomBytes(5).toString("hex")}`;
    const job: TriggerJob = {
      id,
      name: params.name.trim() || id,
      kind: "webhook",
      prompt: params.prompt.trim(),
      tenantId: params.tenantId?.trim() || "default",
      ceiling: buildUnattendedCeiling(params.maxUsd, params.maxSteps),
      paused: false,
      running: false,
      lastRunAt: null,
      lastMinuteKey: null,
      runCount: 0,
    };
    this.jobs.set(id, job);
    this.webhookSecrets.set(id, params.secret);
    return job;
  }

  pause(id: string): TriggerJob {
    const job = this.jobs.get(id);
    if (!job) throw new Error(`ERR_TRIGGER_NOT_FOUND: ${id}`);
    job.paused = true;
    return job;
  }

  resume(id: string): TriggerJob {
    const job = this.jobs.get(id);
    if (!job) throw new Error(`ERR_TRIGGER_NOT_FOUND: ${id}`);
    job.paused = false;
    return job;
  }

  remove(id: string): boolean {
    this.schedules.delete(id);
    this.webhookSecrets.delete(id);
    return this.jobs.delete(id);
  }

  list(): TriggerJob[] {
    return [...this.jobs.values()];
  }

  getHistory(limit = 50): TriggerRunRecord[] {
    return this.history.slice(-Math.max(1, limit)).reverse();
  }

  /** Evaluates all active cron jobs at `nowDate` (UTC minute granularity, deduped per minute). */
  async tick(nowDate = new Date()): Promise<TriggerRunRecord[]> {
    const minuteKey = nowDate.toISOString().slice(0, 16);
    const ran: TriggerRunRecord[] = [];
    for (const job of this.jobs.values()) {
      if (job.kind !== "cron" || job.paused) continue;
      const sched = this.schedules.get(job.id);
      if (!sched || !matchesCron(sched, nowDate)) continue;
      if (job.lastMinuteKey === minuteKey) continue;
      job.lastMinuteKey = minuteKey;
      ran.push(await this.executeJob(job, { source: "cron", timestamp: nowDate.toISOString() }));
    }
    return ran;
  }

  async dispatchWebhook(
    id: string,
    input: Omit<WebhookVerifyInput, "secret">,
  ): Promise<TriggerRunRecord> {
    const job = this.jobs.get(id);
    const secret = this.webhookSecrets.get(id);
    if (!job || !secret) throw new Error(`ERR_TRIGGER_NOT_FOUND: ${id}`);
    if (job.paused) throw new Error(`ERR_TRIGGER_PAUSED: ${id}`);
    this.webhookGate.verify({ ...input, secret });
    return this.executeJob(job, {
      source: "webhook",
      body: input.rawBody,
      timestamp: new Date(input.nowMs ?? Date.now()).toISOString(),
    });
  }

  private async executeJob(
    job: TriggerJob,
    payload: { source: TriggerKind; body?: string; timestamp: string },
  ): Promise<TriggerRunRecord> {
    const runId = `run_${randomBytes(5).toString("hex")}`;
    const startedAt = new Date().toISOString();
    if (job.running) {
      const skipped: TriggerRunRecord = {
        runId,
        triggerId: job.id,
        triggerName: job.name,
        kind: job.kind,
        tenantId: job.tenantId,
        status: "skipped_overlap",
        startedAt,
        finishedAt: new Date().toISOString(),
        detail: "Skipped because previous run is still active.",
      };
      this.record(skipped);
      return skipped;
    }

    job.running = true;
    try {
      const res = await this.executor(job, payload);
      job.lastRunAt = payload.timestamp;
      job.runCount += 1;
      const rec: TriggerRunRecord = {
        runId,
        triggerId: job.id,
        triggerName: job.name,
        kind: job.kind,
        tenantId: job.tenantId,
        status: res.ok ? "completed" : "failed",
        startedAt,
        finishedAt: new Date().toISOString(),
        detail: res.detail,
      };
      this.record(rec);
      return rec;
    } catch (err) {
      const rec: TriggerRunRecord = {
        runId,
        triggerId: job.id,
        triggerName: job.name,
        kind: job.kind,
        tenantId: job.tenantId,
        status: "failed",
        startedAt,
        finishedAt: new Date().toISOString(),
        detail: (err as Error).message,
      };
      this.record(rec);
      return rec;
    } finally {
      job.running = false;
    }
  }

  private record(rec: TriggerRunRecord): void {
    this.history.push(rec);
    if (this.history.length > this.maxHistory) {
      this.history.splice(0, this.history.length - this.maxHistory);
    }
  }
}
