/**
 * Bounded In-Memory Token-Bucket Rate Limiter (OCW-031 / v4.0.0).
 * Protects local and multi-tenant control-plane endpoints from burst abuse
 * with bounded bucket cardinality to prevent memory exhaustion DoS.
 */
export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly retryAfterMs: number;
}

interface BucketState {
  tokens: number;
  lastRefillMs: number;
}

export class TokenBucketLimiter {
  private readonly capacity: number;
  private readonly refillPerSec: number;
  private readonly maxBuckets: number;
  private readonly buckets = new Map<string, BucketState>();

  constructor(options: { capacity?: number; refillPerSec?: number; maxBuckets?: number } = {}) {
    this.capacity = Math.max(1, options.capacity ?? 60);
    this.refillPerSec = Math.max(0.1, options.refillPerSec ?? 20);
    this.maxBuckets = Math.max(16, options.maxBuckets ?? 4096);
  }

  consume(key: string, cost = 1, nowMs = Date.now()): RateLimitDecision {
    let state = this.buckets.get(key);
    if (!state) {
      if (this.buckets.size >= this.maxBuckets) {
        const oldest = this.buckets.keys().next().value;
        if (oldest !== undefined) this.buckets.delete(oldest);
      }
      state = { tokens: this.capacity, lastRefillMs: nowMs };
    } else {
      const elapsedSec = Math.max(0, (nowMs - state.lastRefillMs) / 1000);
      state.tokens = Math.min(this.capacity, state.tokens + elapsedSec * this.refillPerSec);
      state.lastRefillMs = nowMs;
      // Refresh insertion order for simple LRU eviction
      this.buckets.delete(key);
    }
    this.buckets.set(key, state);

    if (state.tokens >= cost) {
      state.tokens -= cost;
      return {
        allowed: true,
        remaining: Math.floor(state.tokens),
        retryAfterMs: 0,
      };
    }

    const deficit = cost - state.tokens;
    return {
      allowed: false,
      remaining: 0,
      retryAfterMs: Math.ceil((deficit / this.refillPerSec) * 1000),
    };
  }

  bucketCount(): number {
    return this.buckets.size;
  }
}
