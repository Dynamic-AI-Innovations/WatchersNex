import { createHash } from 'node:crypto';
import type { Logger } from 'pino';

/**
 * Breached-password screening (NIST SP 800-63B 5.1.1.2; technical debt TD-007).
 *
 * Uses the Have I Been Pwned "range" API with k-anonymity: only the first five
 * hex characters of the password's SHA-1 leave the server, never the password
 * or its full hash, and responses are padded so their size reveals nothing.
 * If the service is unreachable the check is skipped (fail open) and logged:
 * an outage of a third party must not stop people signing up or resetting.
 */
export interface BreachChecker {
  isBreached(password: string): Promise<boolean>;
}

export const BREACH_CHECKER = Symbol('BREACH_CHECKER');

export const NO_BREACH_CHECK: BreachChecker = { isBreached: async () => false };

export class PwnedPasswordsChecker implements BreachChecker {
  constructor(
    private readonly logger: Logger,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}

  async isBreached(password: string): Promise<boolean> {
    const digest = createHash('sha1').update(password, 'utf8').digest('hex').toUpperCase();
    const prefix = digest.slice(0, 5);
    const suffix = digest.slice(5);
    try {
      const res = await this.fetchImpl(`https://api.pwnedpasswords.com/range/${prefix}`, {
        headers: { 'Add-Padding': 'true', 'User-Agent': 'WatchersNex-password-check' },
        signal: AbortSignal.timeout(3_000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await res.text();
      for (const line of body.split('\n')) {
        const [hashSuffix, count] = line.trim().split(':');
        // Padding entries have a count of 0.
        if (hashSuffix === suffix && Number(count) > 0) return true;
      }
      return false;
    } catch (error) {
      this.logger.warn({ err: { message: (error as Error).message } }, 'breached-password check unavailable; skipped');
      return false;
    }
  }
}
