import { randomBytes, randomUUID } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { Inject, Injectable } from '@nestjs/common';
import { z } from 'zod';
import { ProblemException } from '../common/problem.filter.js';
import { Db, isUuid, Tx, withTenant } from '../db/database.js';
import { DB } from '../db/database.module.js';
import type { RequestMeta } from '../identity/auth.service.js';

/**
 * Domain verification (decision D-09). Before a monitor may send state-changing
 * requests (POST, PUT, PATCH, DELETE) to a host, the organisation must prove it
 * controls that host's domain with a DNS TXT record:
 *
 *   _watchersnex-verify.<domain>  TXT  "watchersnex-site-verification=<token>"
 *
 * A verified domain covers itself and every subdomain.
 */
export const RECORD_PREFIX = '_watchersnex-verify';
export const VALUE_PREFIX = 'watchersnex-site-verification=';

const DOMAIN = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
export const domainSchema = z.object({
  domain: z
    .string()
    .trim()
    .toLowerCase()
    .transform((d) => d.replace(/\.$/, ''))
    .pipe(z.string().regex(DOMAIN, 'enter a domain such as example.com')),
});

export type TxtLookup = (name: string) => Promise<string[][]>;

/** TXT lookup through public resolvers, never the platform's internal DNS. */
export const publicTxtLookup: TxtLookup = async (name) => {
  const resolver = new Resolver({ timeout: 5_000, tries: 2 });
  resolver.setServers(['1.1.1.1', '8.8.8.8']);
  return resolver.resolveTxt(name);
};

/** True when `host` equals a verified domain or is a subdomain of one. */
export function hostCovered(host: string, verifiedDomains: string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, '');
  return verifiedDomains.some((d) => h === d || h.endsWith(`.${d}`));
}

export const DOMAIN_LOOKUP = Symbol('DOMAIN_LOOKUP');

function notFound(): ProblemException {
  return new ProblemException(404, 'not-found', 'Not found', 'Domain not found.');
}

@Injectable()
export class DomainsService {
  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(DOMAIN_LOOKUP) private readonly lookup: TxtLookup,
  ) {}

  async list(orgId: string) {
    return withTenant(this.db, orgId, async (tx) => (await tx.selectFrom('domain_verifications').selectAll().orderBy('domain').execute()).map(shape));
  }

  async add(orgId: string, userId: string, domain: string, meta: RequestMeta) {
    return withTenant(this.db, orgId, async (tx) => {
      const existing = await tx.selectFrom('domain_verifications').selectAll().where('domain', '=', domain).executeTakeFirst();
      if (existing) return shape(existing);
      const row = await tx
        .insertInto('domain_verifications')
        .values({ id: randomUUID(), organisation_id: orgId, domain, token: randomBytes(16).toString('hex'), created_by: userId })
        .returningAll()
        .executeTakeFirstOrThrow();
      await audit(tx, orgId, userId, 'domain.add', row.id, meta, { domain });
      return shape(row);
    });
  }

  async verify(orgId: string, userId: string, id: string, meta: RequestMeta) {
    if (!isUuid(id)) throw notFound();
    const record = await withTenant(this.db, orgId, (tx) => tx.selectFrom('domain_verifications').selectAll().where('id', '=', id).executeTakeFirst());
    if (!record) throw notFound();

    let found = false;
    try {
      const records = await this.lookup(`${RECORD_PREFIX}.${record.domain}`);
      found = records.some((chunks) => chunks.join('').trim() === `${VALUE_PREFIX}${record.token}`);
    } catch {
      found = false;
    }
    const row = await withTenant(this.db, orgId, async (tx) => {
      const updated = await tx
        .updateTable('domain_verifications')
        .set({ last_checked_at: new Date(), ...(found ? { verified_at: record.verified_at ?? new Date() } : {}) })
        .where('id', '=', id)
        .returningAll()
        .executeTakeFirstOrThrow();
      if (found && !record.verified_at) await audit(tx, orgId, userId, 'domain.verify', id, meta, { domain: record.domain });
      return updated;
    });
    // Thrown after the commit: inside the transaction it rolled back last_checked_at.
    if (!found) {
      throw new ProblemException(422, 'not-verified', 'Record not found yet', `We couldn't find the TXT record at ${RECORD_PREFIX}.${record.domain}. DNS changes can take a while to appear; try again in a few minutes.`);
    }
    return shape(row);
  }

  async remove(orgId: string, userId: string, id: string, meta: RequestMeta) {
    if (!isUuid(id)) throw notFound();
    await withTenant(this.db, orgId, async (tx) => {
      const row = await tx.deleteFrom('domain_verifications').where('id', '=', id).returning('domain').executeTakeFirst();
      if (!row) throw notFound();
      await audit(tx, orgId, userId, 'domain.remove', id, meta, { domain: row.domain });
    });
  }

  static async verifiedDomains(tx: Tx): Promise<string[]> {
    const rows = await tx.selectFrom('domain_verifications').select('domain').where('verified_at', 'is not', null).execute();
    return rows.map((r) => r.domain.toLowerCase());
  }
}

function shape(r: { id: string; domain: string; token: string; verified_at: Date | null; last_checked_at: Date | null; created_at: Date }) {
  return {
    id: r.id,
    domain: r.domain,
    verified: r.verified_at !== null,
    verifiedAt: r.verified_at,
    lastCheckedAt: r.last_checked_at,
    record: { type: 'TXT', name: `${RECORD_PREFIX}.${r.domain}`, value: `${VALUE_PREFIX}${r.token}` },
    createdAt: r.created_at,
  };
}

async function audit(tx: Tx, orgId: string, userId: string, action: string, id: string, meta: RequestMeta, metadata: unknown) {
  await tx
    .insertInto('audit_events')
    .values({ id: randomUUID(), organisation_id: orgId, actor_id: userId, actor_type: 'user', action, resource_type: 'domain', resource_id: id, ip: meta.ip, metadata: JSON.stringify(metadata) })
    .execute();
}
