import type { SecretScrubber } from "../../credential-vault/src/index.ts";

/**
 * Live OTLP HTTP/JSON Exporter (OCW-028 / THREAT-07 / TEST-OTLP-01).
 * Closes hypervisor EDR blindness by streaming host-broker audit events in real time
 * to any OpenTelemetry Collector (`/v1/logs`).
 */
export interface OTLPExporterOptions {
  readonly endpoint: string; // e.g., http://127.0.0.1:4318/v1/logs
  readonly headers?: Readonly<Record<string, string>>; // resolved host-side from secret_ref://
  readonly serviceName?: string;
  readonly scrubber?: SecretScrubber;
  readonly fetchImpl?: typeof fetch;
}

export interface OTLPLogRecordInput {
  readonly eventId: string;
  readonly timestampIso: string;
  readonly eventType: string;
  readonly sessionId: string;
  readonly clientType: string;
  readonly deviceId: string;
  readonly severity?: "INFO" | "WARN" | "ERROR";
  readonly attributes?: Readonly<Record<string, string | number | boolean>>;
}

function toNanoString(iso: string): string {
  const ms = Date.parse(iso);
  return `${BigInt(Number.isFinite(ms) ? ms : Date.now()) * 1_000_000n}`;
}

function toOtlpAttr(key: string, val: string | number | boolean): Record<string, unknown> {
  if (typeof val === "boolean") return { key, value: { boolValue: val } };
  if (typeof val === "number") return { key, value: { doubleValue: val } };
  return { key, value: { stringValue: val } };
}

export class OTLPHttpExporter {
  private readonly endpoint: string;
  private readonly headers: Readonly<Record<string, string>>;
  private readonly serviceName: string;
  private readonly scrubber: SecretScrubber | undefined;
  private readonly fetchImpl: typeof fetch;
  private readonly queue: OTLPLogRecordInput[] = [];

  constructor(opts: OTLPExporterOptions) {
    this.endpoint = opts.endpoint;
    this.headers = opts.headers ?? {};
    this.serviceName = opts.serviceName ?? "opencowork-host-broker";
    this.scrubber = opts.scrubber;
    this.fetchImpl = opts.fetchImpl ?? fetch;
  }

  enqueue(record: OTLPLogRecordInput): void {
    this.queue.push(record);
  }

  pendingCount(): number {
    return this.queue.length;
  }

  buildPayload(records: readonly OTLPLogRecordInput[]): Record<string, unknown> {
    const scrub = (s: string) => (this.scrubber ? this.scrubber.scrub(s) : s);
    return {
      resourceLogs: [
        {
          resource: {
            attributes: [toOtlpAttr("service.name", this.serviceName)],
          },
          scopeLogs: [
            {
              scope: { name: "opencowork.audit", version: "0.7.0-alpha" },
              logRecords: records.map((r) => {
                const attrs: Record<string, unknown>[] = [
                  toOtlpAttr("opencowork.event_id", r.eventId),
                  toOtlpAttr("opencowork.session_id", r.sessionId),
                  toOtlpAttr("opencowork.client_type", r.clientType),
                  toOtlpAttr("opencowork.device_id", r.deviceId),
                ];
                if (r.attributes) {
                  for (const [k, v] of Object.entries(r.attributes)) {
                    attrs.push(toOtlpAttr(k, typeof v === "string" ? scrub(v) : v));
                  }
                }
                const sevText = r.severity ?? "INFO";
                const sevNum = sevText === "ERROR" ? 17 : sevText === "WARN" ? 13 : 9;
                return {
                  timeUnixNano: toNanoString(r.timestampIso),
                  severityNumber: sevNum,
                  severityText: sevText,
                  body: { stringValue: scrub(r.eventType) },
                  attributes: attrs,
                };
              }),
            },
          ],
        },
      ],
    };
  }

  async flush(): Promise<{ exported: number; status: number }> {
    if (this.queue.length === 0) return { exported: 0, status: 204 };
    const batch = this.queue.splice(0, this.queue.length);
    const payload = this.buildPayload(batch);

    const res = await this.fetchImpl(this.endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...this.headers,
      },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      // Re-queue on failure so transient collector outages never drop audit events.
      this.queue.unshift(...batch);
      throw new Error(`ERR_OTLP_EXPORT: collector returned HTTP ${res.status}`);
    }
    return { exported: batch.length, status: res.status };
  }
}
