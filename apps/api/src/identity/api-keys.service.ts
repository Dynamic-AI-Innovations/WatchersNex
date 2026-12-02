import { randomBytes, randomUUID } from 'node:crypto';
import { Inject, Injectable, SetMetadata } from '@nestjs/common';
import { sql } from 'kysely';
import { z } from 'zod';
import { ProblemException } from '../common/problem.filter.js';
import { hashToken } from '../common/tokens.js';
import { Db, isUuid, Tx, withAppRole, withTenant } from '../db/database.js';
import { DB } from '../db/database.module.js';
import type { RequestMeta, ResolvedSession } from './auth.service.js';

/**
 * Organisation API keys for the public API (FR-021). A key:
 * - belongs to one organisation and works only on that organisation's routes;
 * - acts as its creator, never with more than its own role nor more than the
 *   creator's current role (if the creator is demoted or leaves, the key is
 *   demoted or stops working with them);
 * - works only on routes marked @ApiKeyAccess(): never on account, sign-in,
 *   member, key or channel management, or organisation deletion;
 * - is shown once at creation and stored only as a SHA-256 hash.
 *
 * Keys are sent as "Authorization: Bearer wnx_…". Bearer requests carry no
 * cookies, so they need no CSRF token.
 */
export const API_KEY_ACCESS = Symbol('API_KEY_ACCESS');
export const ApiKeyAccess = () => SetMetadata(API_KEY_ACCESS, true);

export type KeyRole = 'viewer' | 'operator' | 'admin';
const KEY_FORMAT = /^wnx_[A-Za-z0-9_-]{40}$/;
export const API_KEY_RATE_PER_MINUTE = 600;

export const createApiKeySchema = z.object({
  name: z.string().trim().min(1).max(120),
  role: z.enum(['viewer', 'operator', 'admin']).default('viewer'),
  /** Days until the key stops working; null for no expiry (not recommended). */
  expiresInDays: z.number().int().min(1).max(365).nullable().default(90),
});

const ROLE_RANK = { viewer: 1, operator: 2, admin: 3, owner: 4 } as const;

/** The weaker of two roles. */
export function lowerRole<A extends keyof typeof ROLE_RANK, B extends keyof typeof ROLE_RANK>(a: A, b: B): A | B {
  return ROLE_RANK[a] <= ROLE_RANK[b] ? a : b;
}

function notFound(): ProblemException {
  return new ProblemException(404, 'not-found', 'Not found', 'API key not found.');
}

@Injectable()
export class ApiKeysService {
  private readonly windows = new Map<string, { count: number; resetAt: number }>();

  constructor(@Inject(DB) private readonly db: Db) {}

  async list(orgId: string) {
    return withTenant(this.db, orgId, async (tx) => {
      const rows = await tx
        .selectFrom('api_keys as k')
        .leftJoin('users as u', 'u.id', 'k.created_by')
        .select(['k.id', 'k.name', 'k.prefix', 'k.role', 'k.created_at', 'k.expires_at', 'k.last_used_at', 'k.revoked_at', 'u.name as createdByName'])
        .orderBy('k.created_at', 'desc')
        .execute();
      return rows.map(shape);
    });
  }

  /** The key itself is returned here and never again. */
  async create(orgId: string, creator: { id: string; role: keyof typeof ROLE_RANK }, input: z.infer<typeof createApiKeySchema>, meta: RequestMeta) {
    if (ROLE_RANK[input.role] > ROLE_RANK[creator.role]) {
      throw new ProblemException(403, 'forbidden', 'Not allowed', "You can't create a key with more access than your own role.");
    }
    const key = `wnx_${randomBytes(30).toString('base64url')}`;
    const id = randomUUID();
    return withTenant(this.db, orgId, async (tx) => {
      const count = await tx.selectFrom('api_keys').select((eb) => eb.fn.countAll<number>().as('n')).where('revoked_at', 'is', null).executeTakeFirstOrThrow();
      if (Number(count.n) >= 25) {
        throw new ProblemException(422, 'limit-reached', 'Too many keys', 'An organisation can have at most 25 active API keys. Revoke one you no longer use.');
      }
      const row = await tx
        .insertInto('api_keys')
        .values({
          id, organisation_id: orgId, name: input.name, prefix: key.slice(0, 12), token_hash: hashToken(key), role: input.role, created_by: creator.id,
          expires_at: input.expiresInDays === null ? null : new Date(Date.now() + input.expiresInDays * 86_400_000),
        })
        .returning(['id', 'name', 'prefix', 'role', 'created_at', 'expires_at', 'last_used_at', 'revoked_at'])
        .executeTakeFirstOrThrow();
      await audit(tx, orgId, creator.id, 'api_key.create', id, meta, { name: input.name, role: input.role, prefix: row.prefix });
      return { ...shape({ ...row, createdByName: null }), key };
    });
  }

  async revoke(orgId: string, userId: string, id: string, meta: RequestMeta) {
    if (!isUuid(id)) throw notFound();
    return withTenant(this.db, orgId, async (tx) => {
      const row = await tx
        .updateTable('api_keys')
        .set({ revoked_at: new Date(), revoked_by: userId })
        .where('id', '=', id)
        .where('revoked_at', 'is', null)
        .returning(['id', 'prefix'])
        .executeTakeFirst();
      if (!row) throw notFound();
      await audit(tx, orgId, userId, 'api_key.revoke', id, meta, { prefix: row.prefix });
    });
  }

  /** A session-like identity for a live key, or null. Malformed keys never reach the database. */
  async resolve(key: string, ip: string | null): Promise<ResolvedSession | null> {
    if (!KEY_FORMAT.test(key)) return null;
    const rows = await withAppRole(this.db, (tx) =>
      sql<{ key_id: string; key_organisation_id: string; key_role: KeyRole; user_id: string; user_email: string; user_name: string }>`
        SELECT * FROM wnx_resolve_api_key(${hashToken(key)}, ${ip})`.execute(tx),
    );
    const r = rows.rows[0];
    if (!r) return null;
    return {
      sessionId: `api-key:${r.key_id}`,
      user: { id: r.user_id, email: r.user_email, name: r.user_name, isPlatformAdmin: false, mfaEnabled: false },
      mfaPending: false,
      apiKey: { id: r.key_id, organisationId: r.key_organisation_id, role: r.key_role },
    };
  }

  /** Fixed window per key, per API instance (see TD-006 for the shared limiter). */
  consume(keyId: string, now = Date.now()): void {
    const current = this.windows.get(keyId);
    if (!current || current.resetAt <= now) {
      this.windows.set(keyId, { count: 1, resetAt: now + 60_000 });
      if (this.windows.size > 10_000) for (const [k, w] of this.windows) if (w.resetAt <= now) this.windows.delete(k);
      return;
    }
    current.count += 1;
    if (current.count > API_KEY_RATE_PER_MINUTE) {
      throw new ProblemException(429, 'rate-limited', 'Rate limit reached', `API keys may make ${API_KEY_RATE_PER_MINUTE} requests a minute. Slow down and retry shortly.`);
    }
  }
}

function shape(r: { id: string; name: string; prefix: string; role: string; created_at: Date; expires_at: Date | null; last_used_at: Date | null; revoked_at: Date | null; createdByName: string | null }) {
  const status = r.revoked_at ? 'revoked' : r.expires_at && r.expires_at <= new Date() ? 'expired' : 'active';
  return {
    id: r.id, name: r.name, prefix: r.prefix, role: r.role, status, createdAt: r.created_at, createdByName: r.createdByName,
    expiresAt: r.expires_at, lastUsedAt: r.last_used_at, revokedAt: r.revoked_at,
  };
}

async function audit(tx: Tx, orgId: string, userId: string, action: string, id: string, meta: RequestMeta, metadata: unknown) {
  await tx
    .insertInto('audit_events')
    .values({ id: randomUUID(), organisation_id: orgId, actor_id: userId, actor_type: 'user', action, resource_type: 'api_key', resource_id: id, ip: meta.ip, metadata: JSON.stringify(metadata) })
    .execute();
}
