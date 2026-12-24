import { createHash, randomBytes } from "node:crypto";
import type { CredentialVault } from "../../credential-vault/src/index.ts";

export type ProviderKind = "anthropic" | "openai-compatible";
export type PoolStrategy = "round-robin" | "least-used" | "weighted" | "priority-failover";
export type CircuitState = "CLOSED" | "OPEN" | "HALF_OPEN";

export interface LLMKeyConfig {
  readonly id: string;
  readonly provider: ProviderKind;
  readonly baseUrl: string;
  readonly model: string;
  readonly secretRef: string;
  readonly weight?: number;
  readonly dailyBudgetUsd?: number;
  readonly inputCostPer1kUsd?: number;
  readonly outputCostPer1kUsd?: number;
}

export interface LLMPoolConfig {
  readonly name: string;
  readonly strategy: PoolStrategy;
  readonly keys: readonly LLMKeyConfig[];
  readonly cooldownBaseMs?: number;
  readonly failureThreshold?: number;
}

export interface MessageAttachment {
  readonly kind: "image" | "document";
  readonly mimeType: "image/png" | "image/jpeg" | "image/webp" | "image/gif" | "application/pdf";
  readonly base64Data: string;
}

export interface ChatMessage {
  readonly role: "system" | "user" | "assistant" | "tool";
  readonly content: string;
  readonly toolCallId?: string;
  readonly attachments?: readonly MessageAttachment[];
}

export interface ToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
}

export interface ToolCallRequest {
  readonly id: string;
  readonly name: string;
  readonly args: Record<string, unknown>;
}

export interface CompletionRequest {
  readonly pool: string;
  readonly virtualKey?: string;
  readonly messages: readonly ChatMessage[];
  readonly tools?: readonly ToolDefinition[];
  readonly maxTokens?: number;
  readonly temperature?: number;
  readonly cacheSystemPrompt?: boolean;
  readonly signal?: AbortSignal;
}

export interface CompletionResponse {
  readonly keyAlias: string;
  readonly provider: ProviderKind;
  readonly model: string;
  readonly text: string;
  readonly toolCalls: readonly ToolCallRequest[];
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly estimatedCostUsd: number;
  readonly attempts: number;
}

export interface VirtualSessionKey {
  readonly token: string; // returned ONCE on issuance
  readonly keyHash: string;
  readonly label: string;
  readonly maxUsd: number;
  readonly maxSteps: number;
  readonly expiresAtMs: number;
}

interface KeyHealth {
  state: CircuitState;
  consecutiveFailures: number;
  openUntilMs: number;
  totalRequests: number;
  spentUsdToday: number;
  lastError?: string;
}

interface VirtualKeyState {
  keyHash: string;
  label: string;
  maxUsd: number;
  spentUsd: number;
  maxSteps: number;
  usedSteps: number;
  expiresAtMs: number;
  revoked: boolean;
}

export type FetchLike = typeof fetch;

function hashVirtualKey(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

function estimateCost(key: LLMKeyConfig, inTok: number, outTok: number): number {
  const inRate = key.inputCostPer1kUsd ?? 0.001;
  const outRate = key.outputCostPer1kUsd ?? 0.003;
  return (inTok / 1000) * inRate + (outTok / 1000) * outRate;
}

/**
 * Model-agnostic Multi-Key LLM Router (OCW-015 / OCW-016 / ADR-005).
 * Supports key pooling, 429/5xx circuit breakers, exponential cooldowns,
 * virtual session keys, and hard USD/step budgets.
 */
export class MultiKeyLLMRouter {
  private readonly pools = new Map<string, LLMPoolConfig>();
  private readonly health = new Map<string, KeyHealth>();
  private readonly rrIndex = new Map<string, number>();
  private readonly virtualKeys = new Map<string, VirtualKeyState>();
  private readonly vault: CredentialVault;
  private readonly fetchImpl: FetchLike;
  private readonly nowFn: () => number;

  constructor(
    vault: CredentialVault,
    pools: readonly LLMPoolConfig[],
    options: { fetchImpl?: FetchLike; nowFn?: () => number } = {},
  ) {
    this.vault = vault;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.nowFn = options.nowFn ?? (() => Date.now());
    for (const pool of pools) {
      this.pools.set(pool.name, pool);
      this.rrIndex.set(pool.name, 0);
      for (const k of pool.keys) {
        this.health.set(k.id, {
          state: "CLOSED",
          consecutiveFailures: 0,
          openUntilMs: 0,
          totalRequests: 0,
          spentUsdToday: 0,
        });
      }
    }
  }

  issueVirtualKey(params: {
    label: string;
    maxUsd: number;
    maxSteps: number;
    ttlMs?: number;
  }): VirtualSessionKey {
    const token = `ocw_vk_${randomBytes(24).toString("base64url")}`;
    const keyHash = hashVirtualKey(token);
    const expiresAtMs = this.nowFn() + (params.ttlMs ?? 3_600_000);
    this.virtualKeys.set(keyHash, {
      keyHash,
      label: params.label,
      maxUsd: params.maxUsd,
      spentUsd: 0,
      maxSteps: params.maxSteps,
      usedSteps: 0,
      expiresAtMs,
      revoked: false,
    });
    return {
      token,
      keyHash,
      label: params.label,
      maxUsd: params.maxUsd,
      maxSteps: params.maxSteps,
      expiresAtMs,
    };
  }

  revokeVirtualKey(keyHash: string): void {
    const vk = this.virtualKeys.get(keyHash);
    if (vk) vk.revoked = true;
  }

  getVirtualKeyUsage(keyHash: string): Readonly<VirtualKeyState> | undefined {
    return this.virtualKeys.get(keyHash);
  }

  getPoolStatus(): Array<{
    pool: string;
    strategy: PoolStrategy;
    keys: Array<{ id: string; provider: ProviderKind; model: string; state: CircuitState; requests: number; spentUsd: number }>;
  }> {
    return [...this.pools.values()].map((p) => ({
      pool: p.name,
      strategy: p.strategy,
      keys: p.keys.map((k) => {
        const h = this.health.get(k.id)!;
        return {
          id: k.id,
          provider: k.provider,
          model: k.model,
          state: h.state,
          requests: h.totalRequests,
          spentUsd: Number(h.spentUsdToday.toFixed(6)),
        };
      }),
    }));
  }

  private checkAndReserveVirtualKey(token?: string): VirtualKeyState | undefined {
    if (!token) return undefined;
    const h = hashVirtualKey(token);
    const vk = this.virtualKeys.get(h);
    if (!vk) {
      throw new Error("ERR_VIRTUAL_KEY_INVALID: unknown virtual session key.");
    }
    if (vk.revoked) {
      throw new Error("ERR_VIRTUAL_KEY_REVOKED: virtual session key has been revoked.");
    }
    if (this.nowFn() > vk.expiresAtMs) {
      throw new Error("ERR_VIRTUAL_KEY_EXPIRED: virtual session key expired.");
    }
    if (vk.usedSteps >= vk.maxSteps) {
      throw new Error(
        `ERR_BUDGET_STEPS_EXCEEDED: virtual key "${vk.label}" exceeded maxSteps (${vk.maxSteps}).`,
      );
    }
    if (vk.spentUsd >= vk.maxUsd) {
      throw new Error(
        `ERR_BUDGET_USD_EXCEEDED: virtual key "${vk.label}" exceeded maxUsd ($${vk.maxUsd.toFixed(4)}).`,
      );
    }
    return vk;
  }

  private orderCandidates(pool: LLMPoolConfig): LLMKeyConfig[] {
    const now = this.nowFn();
    const available = pool.keys.filter((k) => {
      const h = this.health.get(k.id)!;
      if (k.dailyBudgetUsd !== undefined && h.spentUsdToday >= k.dailyBudgetUsd) {
        return false;
      }
      if (h.state === "OPEN") {
        if (now >= h.openUntilMs) {
          h.state = "HALF_OPEN";
          return true;
        }
        return false;
      }
      return true;
    });

    if (available.length === 0) return [];
    if (pool.strategy === "priority-failover") {
      return available;
    }
    if (pool.strategy === "least-used") {
      return [...available].sort(
        (a, b) => this.health.get(a.id)!.totalRequests - this.health.get(b.id)!.totalRequests,
      );
    }
    if (pool.strategy === "weighted") {
      return [...available].sort((a, b) => (b.weight ?? 1) - (a.weight ?? 1));
    }
    // round-robin
    const idx = (this.rrIndex.get(pool.name) ?? 0) % available.length;
    this.rrIndex.set(pool.name, idx + 1);
    return [...available.slice(idx), ...available.slice(0, idx)];
  }

  private recordFailure(pool: LLMPoolConfig, keyId: string, status: number, msg: string): void {
    const h = this.health.get(keyId)!;
    h.consecutiveFailures += 1;
    h.lastError = this.vault.scrubber.scrub(msg);
    const threshold = pool.failureThreshold ?? 1;
    const baseCooldown = pool.cooldownBaseMs ?? 15_000;
    if (status === 401 || status === 402 || status === 429 || h.consecutiveFailures >= threshold) {
      h.state = "OPEN";
      const multiplier = status === 401 || status === 402 ? 10 : Math.pow(2, Math.min(h.consecutiveFailures - 1, 5));
      h.openUntilMs = this.nowFn() + baseCooldown * multiplier;
    }
  }

  private recordSuccess(keyId: string, costUsd: number): void {
    const h = this.health.get(keyId)!;
    h.state = "CLOSED";
    h.consecutiveFailures = 0;
    h.openUntilMs = 0;
    h.totalRequests += 1;
    h.spentUsdToday += costUsd;
  }

  async complete(req: CompletionRequest): Promise<CompletionResponse> {
    const pool = this.pools.get(req.pool);
    if (!pool) {
      throw new Error(`ERR_POOL_NOT_FOUND: LLM pool "${req.pool}" is not configured.`);
    }
    const vk = this.checkAndReserveVirtualKey(req.virtualKey);
    const candidates = this.orderCandidates(pool);
    if (candidates.length === 0) {
      throw new Error(`ERR_POOL_EXHAUSTED: no healthy keys available in pool "${req.pool}".`);
    }

    let attempts = 0;
    const errors: string[] = [];

    for (const key of candidates) {
      attempts += 1;
      let secret: string;
      try {
        secret = this.vault.resolve(key.secretRef);
      } catch (err) {
        this.recordFailure(pool, key.id, 401, (err as Error).message);
        errors.push(`${key.id}: missing secret`);
        continue;
      }

      try {
        const result =
          key.provider === "anthropic"
            ? await this.callAnthropic(key, secret, req)
            : await this.callOpenAICompat(key, secret, req);

        const cost = estimateCost(key, result.inputTokens, result.outputTokens);
        this.recordSuccess(key.id, cost);
        if (vk) {
          vk.usedSteps += 1;
          vk.spentUsd += cost;
        }
        return {
          keyAlias: key.id,
          provider: key.provider,
          model: key.model,
          text: result.text,
          toolCalls: result.toolCalls,
          inputTokens: result.inputTokens,
          outputTokens: result.outputTokens,
          estimatedCostUsd: cost,
          attempts,
        };
      } catch (err) {
        const status = (err as { status?: number }).status ?? 500;
        const msg = this.vault.scrubber.scrub((err as Error).message);
        this.recordFailure(pool, key.id, status, msg);
        errors.push(`${key.id} (HTTP ${status}): ${msg}`);
        // Retryable failover statuses: 429, 401, 402, 5xx
        if (status === 429 || status === 401 || status === 402 || status >= 500) {
          continue;
        }
        throw err;
      }
    }

    throw new Error(
      `ERR_ALL_KEYS_FAILED: pool "${req.pool}" exhausted after ${attempts} attempt(s): ${errors.join(" | ")}`,
    );
  }

  async completeStream(
    req: CompletionRequest,
    onDelta: (delta: string) => void,
  ): Promise<CompletionResponse> {
    const pool = this.pools.get(req.pool);
    if (!pool) {
      throw new Error(`ERR_POOL_NOT_FOUND: LLM pool "${req.pool}" is not configured.`);
    }
    const vk = this.checkAndReserveVirtualKey(req.virtualKey);
    const candidates = this.orderCandidates(pool);
    if (candidates.length === 0) {
      throw new Error(`ERR_POOL_EXHAUSTED: no healthy keys available in pool "${req.pool}".`);
    }

    let attempts = 0;
    const errors: string[] = [];
    for (const key of candidates) {
      if (req.signal?.aborted) {
        throw new Error("ERR_CANCELLED: completion aborted by caller.");
      }
      attempts += 1;
      let secret: string;
      try {
        secret = this.vault.resolve(key.secretRef);
      } catch (err) {
        this.recordFailure(pool, key.id, 401, (err as Error).message);
        errors.push(`${key.id}: missing secret`);
        continue;
      }
      try {
        const result =
          key.provider === "anthropic"
            ? await this.callAnthropic(key, secret, req, onDelta)
            : await this.callOpenAICompat(key, secret, req, onDelta);
        const cost = estimateCost(key, result.inputTokens, result.outputTokens);
        this.recordSuccess(key.id, cost);
        if (vk) {
          vk.usedSteps += 1;
          vk.spentUsd += cost;
        }
        return {
          keyAlias: key.id,
          provider: key.provider,
          model: key.model,
          text: result.text,
          toolCalls: result.toolCalls,
          inputTokens: result.inputTokens,
          outputTokens: result.outputTokens,
          estimatedCostUsd: cost,
          attempts,
        };
      } catch (err) {
        if (req.signal?.aborted || (err as Error).name === "AbortError") {
          throw new Error("ERR_CANCELLED: completion aborted by caller.");
        }
        const status = (err as { status?: number }).status ?? 500;
        const msg = this.vault.scrubber.scrub((err as Error).message);
        this.recordFailure(pool, key.id, status, msg);
        errors.push(`${key.id} (HTTP ${status}): ${msg}`);
        if (status === 429 || status === 401 || status === 402 || status >= 500) {
          continue;
        }
        throw err;
      }
    }
    throw new Error(
      `ERR_ALL_KEYS_FAILED: pool "${req.pool}" exhausted after ${attempts} attempt(s): ${errors.join(" | ")}`,
    );
  }

  private async readSseLines(
    res: Response,
    onEvent: (eventName: string, dataJson: string) => void,
  ): Promise<void> {
    if (!res.body) return;
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let currentEvent = "message";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let nl = buffer.indexOf("\n");
      while (nl !== -1) {
        const line = buffer.slice(0, nl).replace(/\r$/, "");
        buffer = buffer.slice(nl + 1);
        if (line.startsWith("event:")) {
          currentEvent = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          const payload = line.slice(5).trim();
          if (payload && payload !== "[DONE]") {
            onEvent(currentEvent, payload);
          }
        } else if (line === "") {
          currentEvent = "message";
        }
        nl = buffer.indexOf("\n");
      }
    }
  }

  private async callOpenAICompat(
    key: LLMKeyConfig,
    secret: string,
    req: CompletionRequest,
    onDelta?: (delta: string) => void,
  ): Promise<{ text: string; toolCalls: ToolCallRequest[]; inputTokens: number; outputTokens: number }> {
    const url = `${key.baseUrl.replace(/\/$/, "")}/v1/chat/completions`;
    const wantStream = Boolean(onDelta);
    const body: Record<string, unknown> = {
      model: key.model,
      messages: req.messages.map((m) => {
        if (!m.attachments || m.attachments.length === 0) {
          return { role: m.role, content: m.content };
        }
        return {
          role: m.role,
          content: [
            { type: "text", text: m.content },
            ...m.attachments.map((att) => ({
              type: "image_url",
              image_url: { url: `data:${att.mimeType};base64,${att.base64Data}` },
            })),
          ],
        };
      }),
      max_tokens: req.maxTokens ?? 1024,
      ...(req.temperature !== undefined ? { temperature: req.temperature } : {}),
      ...(wantStream ? { stream: true } : {}),
    };
    if (req.tools && req.tools.length > 0) {
      body.tools = req.tools.map((t) => ({
        type: "function",
        function: {
          name: t.name,
          description: t.description,
          parameters: t.inputSchema,
        },
      }));
    }

    const res = await this.fetchImpl(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${secret}`,
      },
      body: JSON.stringify(body),
      ...(req.signal ? { signal: req.signal } : {}),
    });

    if (!res.ok) {
      const text = await res.text();
      const err = new Error(`Upstream error: ${text.slice(0, 200)}`) as Error & { status?: number };
      err.status = res.status;
      throw err;
    }

    const contentType = res.headers.get("content-type") ?? "";
    if (wantStream && contentType.includes("text/event-stream")) {
      let fullText = "";
      const tcMap = new Map<number, { id: string; name: string; args: string }>();
      let inputTokens = 0;
      let outputTokens = 0;
      await this.readSseLines(res, (_ev, data) => {
        try {
          const chunk = JSON.parse(data) as {
            choices?: Array<{
              delta?: {
                content?: string;
                tool_calls?: Array<{ index?: number; id?: string; function?: { name?: string; arguments?: string } }>;
              };
            }>;
            usage?: { prompt_tokens?: number; completion_tokens?: number };
          };
          const delta = chunk.choices?.[0]?.delta;
          if (delta?.content) {
            fullText += delta.content;
            onDelta!(delta.content);
          }
          for (const tc of delta?.tool_calls ?? []) {
            const idx = tc.index ?? 0;
            const entry = tcMap.get(idx) ?? { id: tc.id ?? `call_${idx}`, name: "", args: "" };
            if (tc.id) entry.id = tc.id;
            if (tc.function?.name) entry.name += tc.function.name;
            if (tc.function?.arguments) entry.args += tc.function.arguments;
            tcMap.set(idx, entry);
          }
          if (chunk.usage?.prompt_tokens) inputTokens = chunk.usage.prompt_tokens;
          if (chunk.usage?.completion_tokens) outputTokens = chunk.usage.completion_tokens;
        } catch {
          // Ignore malformed keepalive chunk
        }
      });
      const toolCalls: ToolCallRequest[] = [...tcMap.values()].map((tc) => ({
        id: tc.id,
        name: tc.name,
        args: tc.args ? (JSON.parse(tc.args) as Record<string, unknown>) : {},
      }));
      return {
        text: fullText,
        toolCalls,
        inputTokens: inputTokens || Math.ceil(req.messages.map((m) => m.content).join("").length / 4),
        outputTokens: outputTokens || Math.ceil(fullText.length / 4),
      };
    }

    const json = (await res.json()) as {
      choices?: Array<{
        message?: {
          content?: string | null;
          tool_calls?: Array<{ id?: string; function?: { name?: string; arguments?: string } }>;
        };
      }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number };
    };
    const msg = json.choices?.[0]?.message;
    const text = msg?.content ?? "";
    if (onDelta && text) onDelta(text);
    const toolCalls: ToolCallRequest[] = (msg?.tool_calls ?? []).map((tc, i) => ({
      id: tc.id ?? `call_${i}`,
      name: tc.function?.name ?? "",
      args: tc.function?.arguments ? (JSON.parse(tc.function.arguments) as Record<string, unknown>) : {},
    }));
    return {
      text,
      toolCalls,
      inputTokens: json.usage?.prompt_tokens ?? 0,
      outputTokens: json.usage?.completion_tokens ?? 0,
    };
  }

  private async callAnthropic(
    key: LLMKeyConfig,
    secret: string,
    req: CompletionRequest,
    onDelta?: (delta: string) => void,
  ): Promise<{ text: string; toolCalls: ToolCallRequest[]; inputTokens: number; outputTokens: number }> {
    const url = `${key.baseUrl.replace(/\/$/, "")}/v1/messages`;
    const wantStream = Boolean(onDelta);
    const systemText = req.messages
      .filter((m) => m.role === "system")
      .map((m) => m.content)
      .join("\n\n");
    const nonSystem = req.messages
      .filter((m) => m.role !== "system")
      .map((m) => {
        const role = m.role === "tool" ? "user" : m.role;
        if (!m.attachments || m.attachments.length === 0) {
          return { role, content: m.content };
        }
        return {
          role,
          content: [
            ...m.attachments.map((att) => ({
              type: att.kind === "document" ? "document" : "image",
              source: {
                type: "base64",
                media_type: att.mimeType,
                data: att.base64Data,
              },
            })),
            { type: "text", text: m.content },
          ],
        };
      });
    const systemField = systemText
      ? req.cacheSystemPrompt
        ? [{ type: "text", text: systemText, cache_control: { type: "ephemeral" } }]
        : systemText
      : undefined;
    const body: Record<string, unknown> = {
      model: key.model,
      max_tokens: req.maxTokens ?? 1024,
      ...(systemField ? { system: systemField } : {}),
      messages: nonSystem,
      ...(wantStream ? { stream: true } : {}),
    };
    if (req.tools && req.tools.length > 0) {
      body.tools = req.tools.map((t) => ({
        name: t.name,
        description: t.description,
        input_schema: t.inputSchema,
      }));
    }

    const res = await this.fetchImpl(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": secret,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify(body),
      ...(req.signal ? { signal: req.signal } : {}),
    });

    if (!res.ok) {
      const text = await res.text();
      const err = new Error(`Upstream error: ${text.slice(0, 200)}`) as Error & { status?: number };
      err.status = res.status;
      throw err;
    }

    const contentType = res.headers.get("content-type") ?? "";
    if (wantStream && contentType.includes("text/event-stream")) {
      let fullText = "";
      let inputTokens = 0;
      let outputTokens = 0;
      const toolMap = new Map<number, { id: string; name: string; json: string }>();
      await this.readSseLines(res, (ev, data) => {
        try {
          const obj = JSON.parse(data) as {
            type?: string;
            index?: number;
            message?: { usage?: { input_tokens?: number } };
            usage?: { output_tokens?: number };
            content_block?: { type?: string; id?: string; name?: string };
            delta?: { type?: string; text?: string; partial_json?: string };
          };
          if (ev === "message_start" && obj.message?.usage?.input_tokens) {
            inputTokens = obj.message.usage.input_tokens;
          } else if (ev === "message_delta" && obj.usage?.output_tokens) {
            outputTokens = obj.usage.output_tokens;
          } else if (ev === "content_block_start" && obj.content_block?.type === "tool_use") {
            toolMap.set(obj.index ?? 0, {
              id: obj.content_block.id ?? `tool_${obj.index ?? 0}`,
              name: obj.content_block.name ?? "",
              json: "",
            });
          } else if (ev === "content_block_delta") {
            if (obj.delta?.type === "text_delta" && obj.delta.text) {
              fullText += obj.delta.text;
              onDelta!(obj.delta.text);
            } else if (obj.delta?.type === "input_json_delta" && obj.delta.partial_json) {
              const entry = toolMap.get(obj.index ?? 0);
              if (entry) entry.json += obj.delta.partial_json;
            }
          }
        } catch {
          // Ignore keepalive / malformed chunk
        }
      });
      const toolCalls: ToolCallRequest[] = [...toolMap.values()].map((t) => ({
        id: t.id,
        name: t.name,
        args: t.json ? (JSON.parse(t.json) as Record<string, unknown>) : {},
      }));
      return { text: fullText, toolCalls, inputTokens, outputTokens };
    }

    const json = (await res.json()) as {
      content?: Array<{ type: string; text?: string; id?: string; name?: string; input?: Record<string, unknown> }>;
      usage?: { input_tokens?: number; output_tokens?: number };
    };
    const blocks = json.content ?? [];
    const text = blocks
      .filter((b) => b.type === "text")
      .map((b) => b.text ?? "")
      .join("");
    if (onDelta && text) onDelta(text);
    const toolCalls: ToolCallRequest[] = blocks
      .filter((b) => b.type === "tool_use")
      .map((b, i) => ({
        id: b.id ?? `tool_${i}`,
        name: b.name ?? "",
        args: b.input ?? {},
      }));
    return {
      text,
      toolCalls,
      inputTokens: json.usage?.input_tokens ?? 0,
      outputTokens: json.usage?.output_tokens ?? 0,
    };
  }
}
