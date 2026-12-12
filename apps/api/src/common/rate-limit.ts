import { createHash } from 'node:crypto';
import { sql } from 'kysely';
import { withAppRole, type Db } from '../db/database.js';
import { ProblemException } from './problem.filter.js';

/**
 * Fixed-window rate limits (TD-006). The counters live in PostgreSQL, so every
 * API instance shares them: adding replicas does not multiply the limits.
 * Keys are hashed with their scope before storage, so no IP address, email
 * address or token is ever written. Account lockout, the stronger control
 * against password guessing, is separate and also global.
 */
export interface RateLimitStore {
  /** Records one hit for (scope, key) in the current window and returns the window's count. */
  hit(scope: string, key: string, windowSeconds: number): Promise<number>;
}

export const RATE_LIMIT_STORE = Symbol('RATE_LIMIT_STORE');

const bucket = (scope: string, key: string) => createHash('sha256').update(scope).update('\u0000').update(key).digest();

export class PgRateLimitStore implements RateLimitStore {
  constructor(private readonly db: Db) {}

  async hit(scope: string, key: string, windowSeconds: number): Promise<number> {
    const rows = await withAppRole(this.db, (tx) =>
      sql<{ hits: number }>`SELECT wnx_rate_limit_hit(${bucket(scope, key)}, ${windowSeconds}) AS hits`.execute(tx),
    );
    return Number(rows.rows[0]?.hits ?? 0);
  }
}

/** In-process counters, for unit tests only: not shared between instances. */
export class MemoryRateLimitStore implements RateLimitStore {
  private readonly windows = new Map<string, { count: number; resetAt: number }>();

  constructor(private readonly now: () => number = Date.now) {}

  async hit(scope: string, key: string, windowSeconds: number): Promise<number> {
    const id = `${scope}\u0000${key}`;
    const now = this.now();
    const current = this.windows.get(id);
    if (!current || current.resetAt <= now) {
      this.windows.set(id, { count: 1, resetAt: now + windowSeconds * 1000 });
      return 1;
    }
    current.count += 1;
    return current.count;
  }
}

/** One limit on one scope (an endpoint group), checked per key (usually the client IP). */
export class RateLimiter {
  constructor(
    private readonly store: RateLimitStore,
    private readonly scope: string,
    private readonly limit: number,
    private readonly windowSeconds = 60,
    private readonly exceeded: () => ProblemException = tooManyAttempts,
  ) {}

  /** Throws 429 problem details when `key` has exceeded the limit. */
  async consume(key: string): Promise<void> {
    if ((await this.store.hit(this.scope, key, this.windowSeconds)) > this.limit) throw this.exceeded();
  }
}

/** The same response for IP limits and account lockout, so neither reveals the other. */
export function tooManyAttempts(): ProblemException {
  return new ProblemException(
    429,
    'too-many-attempts',
    'Too many attempts',
    'Too many attempts. Wait 15 minutes and try again.',
  );
}
