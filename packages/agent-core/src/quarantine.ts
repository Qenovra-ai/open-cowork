import { assessPromptInjection, type InjectionAssessment } from "./pi-defense.ts";

/**
 * Dual-LLM Quarantine Reader Pattern (OCW-026 / CaMeL-inspired).
 *
 * Separates untrusted data parsing from privileged planning:
 *   - The quarantined reader receives ZERO tools, ZERO secrets, and ZERO system privileges.
 *   - Only strictly typed, length-capped, schema-validated JSON fields exit quarantine
 *     into the privileged planner. Unexpected keys and high-risk injected values are rejected.
 */
export type QuarantineFieldType = "string" | "number" | "boolean" | "string_array";

export interface QuarantineSchemaField {
  readonly type: QuarantineFieldType;
  readonly required?: boolean;
  readonly maxLength?: number;
  readonly maxItems?: number;
}

export type QuarantineSchema = Readonly<Record<string, QuarantineSchemaField>>;

export interface QuarantineResult<T = Record<string, unknown>> {
  readonly ok: boolean;
  readonly data: T | null;
  readonly inputAssessment: InjectionAssessment;
  readonly rejectedReasons: readonly string[];
  readonly provenance: "quarantined_reader";
}

export type QuarantinedReaderFn = (
  untrustedText: string,
  schema: QuarantineSchema,
) => Promise<Record<string, unknown>>;

/** Validates an object strictly against a QuarantineSchema and screens extracted strings. */
export function validateQuarantinedOutput(
  candidate: Record<string, unknown>,
  schema: QuarantineSchema,
): { valid: boolean; sanitized: Record<string, unknown>; reasons: string[] } {
  const reasons: string[] = [];
  const sanitized: Record<string, unknown> = {};
  const allowedKeys = new Set(Object.keys(schema));

  // Reject unexpected keys (prevents smuggled instructions/tool calls)
  for (const key of Object.keys(candidate)) {
    if (!allowedKeys.has(key)) {
      reasons.push(`unexpected_key:${key}`);
    }
  }

  for (const [key, spec] of Object.entries(schema)) {
    const val = candidate[key];
    if (val === undefined || val === null) {
      if (spec.required) reasons.push(`missing_required:${key}`);
      continue;
    }
    if (spec.type === "string") {
      if (typeof val !== "string") {
        reasons.push(`invalid_type:${key}:expected_string`);
        continue;
      }
      const maxLen = spec.maxLength ?? 500;
      const clipped = val.slice(0, maxLen);
      const pi = assessPromptInjection(clipped);
      if (pi.verdict === "block") {
        reasons.push(`injection_in_field:${key}:score=${pi.riskScore}`);
        continue;
      }
      sanitized[key] = clipped;
    } else if (spec.type === "number") {
      if (typeof val !== "number" || !Number.isFinite(val)) {
        reasons.push(`invalid_type:${key}:expected_finite_number`);
        continue;
      }
      sanitized[key] = val;
    } else if (spec.type === "boolean") {
      if (typeof val !== "boolean") {
        reasons.push(`invalid_type:${key}:expected_boolean`);
        continue;
      }
      sanitized[key] = val;
    } else if (spec.type === "string_array") {
      if (!Array.isArray(val)) {
        reasons.push(`invalid_type:${key}:expected_string_array`);
        continue;
      }
      const maxItems = spec.maxItems ?? 20;
      const maxLen = spec.maxLength ?? 200;
      const cleanItems: string[] = [];
      for (const item of val.slice(0, maxItems)) {
        if (typeof item !== "string") {
          reasons.push(`invalid_array_item:${key}`);
          continue;
        }
        const clipped = item.slice(0, maxLen);
        const pi = assessPromptInjection(clipped);
        if (pi.verdict === "block") {
          reasons.push(`injection_in_array_item:${key}:score=${pi.riskScore}`);
          continue;
        }
        cleanItems.push(clipped);
      }
      sanitized[key] = cleanItems;
    }
  }

  return { valid: reasons.length === 0, sanitized, reasons };
}

/**
 * Runs untrusted external content through a zero-tool, zero-secret quarantined reader
 * before allowing structured fields into the privileged agent planner.
 */
export async function runQuarantinedExtract(
  untrustedText: string,
  schema: QuarantineSchema,
  readerFn: QuarantinedReaderFn,
): Promise<QuarantineResult> {
  const inputAssessment = assessPromptInjection(untrustedText);
  const rawCandidate = await readerFn(untrustedText, schema);
  if (!rawCandidate || typeof rawCandidate !== "object" || Array.isArray(rawCandidate)) {
    return {
      ok: false,
      data: null,
      inputAssessment,
      rejectedReasons: ["reader_returned_non_object"],
      provenance: "quarantined_reader",
    };
  }
  const checked = validateQuarantinedOutput(rawCandidate, schema);
  return {
    ok: checked.valid,
    data: checked.valid ? checked.sanitized : null,
    inputAssessment,
    rejectedReasons: checked.reasons,
    provenance: "quarantined_reader",
  };
}
