/**
 * Sliding-window in-memory rate limiter + optional Cloudflare Rate Limiting binding support.
 */
export class RateLimiter {
  constructor() {
    this.buckets = new Map();
  }

  /**
   * @param {string} key
   * @param {number} limit
   * @param {number} windowMs
   * @param {number} [nowMs]
   * @returns {{ allowed: boolean, remaining: number, retryAfterSec: number }}
   */
  check(key, limit, windowMs, nowMs = Date.now()) {
    const cutoff = nowMs - windowMs;
    const entries = this.buckets.get(key) || [];
    const active = entries.filter((ts) => ts > cutoff);

    if (active.length >= limit) {
      const oldest = active[0];
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - nowMs) / 1000));
      this.buckets.set(key, active);
      return { allowed: false, remaining: 0, retryAfterSec };
    }

    active.push(nowMs);
    this.buckets.set(key, active);

    // Opportunistic cleanup to keep memory bounded
    if (this.buckets.size > 5000) {
      for (const [k, list] of this.buckets.entries()) {
        const filtered = list.filter((ts) => ts > cutoff);
        if (filtered.length === 0) {
          this.buckets.delete(k);
        } else {
          this.buckets.set(k, filtered);
        }
      }
    }

    return {
      allowed: true,
      remaining: Math.max(0, limit - active.length),
      retryAfterSec: 0,
    };
  }
}

export const defaultRateLimiter = new RateLimiter();
