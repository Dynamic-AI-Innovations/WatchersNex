import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { sql } from 'kysely';
import { z } from 'zod';
import { ProblemException } from '../common/problem.filter.js';
import { Db, isUniqueViolation, isUuid, Tx, withAppRole, withTenant } from '../db/database.js';
import { DB } from '../db/database.module.js';
import type { RequestMeta } from '../identity/auth.service.js';

const DAY = 86_400_000;
const SLUG = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

export const statusPageSchema = z.object({
  slug: z.string().trim().toLowerCase().regex(SLUG, 'use 1-63 lowercase letters, digits or hyphens'),
  title: z.string().trim().min(1).max(120),
  description: z.string().trim().max(500).optional().transform((v) => (v ? v : null)),
  monitorIds: z.array(z.string().uuid()).max(50).default([]),
  published: z.boolean().default(false),
});
type StatusPageInput = z.infer<typeof statusPageSchema>;

export type PublicStatus = 'operational' | 'degraded' | 'outage' | 'maintenance' | 'unknown';

function notFound(what = 'Status page'): ProblemException {
  return new ProblemException(404, 'not-found', 'Not found', `${what} not found.`);
}

/** Maps internal monitor state to the five public words, never internal detail. */
export function publicStatus(state: string | null, inMaintenance: boolean): PublicStatus {
  if (inMaintenance) return 'maintenance';
  switch (state) {
    case 'up': return 'operational';
    case 'suspected':
    case 'recovering': return 'degraded';
    case 'down': return 'outage';
    default: return 'unknown';
  }
}

/**
 * Public status pages (FR-020). The public view shows only what the owner
 * chose: each listed service's display name, current status, 30-day daily
 * availability, active incidents, maintenance (in progress and in the next
 * 14 days) that covers a listed service, and the last 14 days of resolved
 * incidents. Never targets, IDs, emails, check messages or incident notes.
 */
@Injectable()
export class StatusPagesService {
  constructor(@Inject(DB) private readonly db: Db) {}

  async list(orgId: string) {
    return withTenant(this.db, orgId, async (tx) => (await tx.selectFrom('status_pages').selectAll().orderBy('title').execute()).map(shape));
  }

  async create(orgId: string, userId: string, input: StatusPageInput, meta: RequestMeta) {
    return this.save(orgId, userId, null, input, meta);
  }

  async update(orgId: string, userId: string, id: string, input: StatusPageInput, meta: RequestMeta) {
    if (!isUuid(id)) throw notFound();
    return this.save(orgId, userId, id, input, meta);
  }

  async remove(orgId: string, userId: string, id: string, meta: RequestMeta) {
    if (!isUuid(id)) throw notFound();
    await withTenant(this.db, orgId, async (tx) => {
      const row = await tx.deleteFrom('status_pages').where('id', '=', id).returning('slug').executeTakeFirst();
      if (!row) throw notFound();
      await audit(tx, orgId, userId, 'status_page.delete', id, meta, { slug: row.slug });
    });
  }

  private async save(orgId: string, userId: string, id: string | null, input: StatusPageInput, meta: RequestMeta) {
    try {
      return await withTenant(this.db, orgId, async (tx) => {
        if (input.monitorIds.length) {
          const found = await tx.selectFrom('monitors').select('id').where('id', 'in', input.monitorIds).where('deleted_at', 'is', null).execute();
          if (found.length !== new Set(input.monitorIds).size) {
            throw new ProblemException(422, 'validation', 'Invalid request', 'One or more services were not found.', [{ field: 'monitorIds', message: 'includes an unknown service' }]);
          }
        }
        const values = { slug: input.slug, title: input.title, description: input.description, monitor_ids: input.monitorIds, published: input.published };
        const row = id
          ? await tx.updateTable('status_pages').set({ ...values, updated_at: new Date() }).where('id', '=', id).returningAll().executeTakeFirst()
          : await tx.insertInto('status_pages').values({ id: randomUUID(), organisation_id: orgId, created_by: userId, ...values }).returningAll().executeTakeFirst();
        if (!row) throw notFound();
        await audit(tx, orgId, userId, id ? 'status_page.update' : 'status_page.create', row.id, meta, { slug: input.slug, published: input.published });
        return shape(row);
      });
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new ProblemException(409, 'slug-taken', 'Address already in use', 'That status page address is taken. Choose another.', [{ field: 'slug', message: 'is already in use' }]);
      }
      throw error;
    }
  }

  /** The public view. Only published pages of active organisations resolve. */
  async publicView(slug: string) {
    if (!SLUG.test(slug)) throw notFound();
    const page = await withAppRole(this.db, async (tx) => {
      const rows = await sql<{ id: string; organisation_id: string; title: string; description: string | null; monitor_ids: string[]; updated_at: Date }>`
        SELECT * FROM wnx_published_status_page(${slug}::citext)`.execute(tx);
      return rows.rows[0];
    });
    if (!page) throw notFound();

    return withTenant(this.db, page.organisation_id, async (tx) => {
      const ids = page.monitor_ids;
      const monitors = ids.length
        ? await tx
            .selectFrom('monitors as m')
            .leftJoin('monitor_states as s', 's.monitor_id', 'm.id')
            .select(['m.id', 'm.name', 'm.created_at', 's.state'])
            .where('m.id', 'in', ids)
            .where('m.deleted_at', 'is', null)
            .execute()
        : [];
      const ordered = ids.map((id) => monitors.find((m) => m.id === id)).filter((m): m is NonNullable<typeof m> => Boolean(m));
      const maintenance = await activeMaintenance(tx);
      const since = new Date(Date.now() - 30 * DAY);
      const incidents = ordered.length
        ? await tx
            .selectFrom('incidents')
            .select(['monitor_id', 'status', 'started_at', 'resolved_at'])
            .where('monitor_id', 'in', ordered.map((m) => m.id))
            .where((eb) => eb.or([eb('resolved_at', 'is', null), eb('resolved_at', '>', since)]))
            .execute()
        : [];

      const services = ordered.map((m) => {
        const status = publicStatus(m.state, maintenance.all || maintenance.ids.has(m.id));
        const days = Array.from({ length: 30 }, (_, i) => {
          const dayStart = startOfUtcDay(Date.now() - (29 - i) * DAY);
          const start = Math.max(dayStart, m.created_at.getTime());
          const end = Math.min(dayStart + DAY, Date.now());
          if (end <= start) return { date: new Date(dayStart).toISOString().slice(0, 10), availability: null as number | null };
          let down = 0;
          for (const inc of incidents.filter((x) => x.monitor_id === m.id)) {
            const overlap = Math.min(end, (inc.resolved_at ?? new Date()).getTime()) - Math.max(start, inc.started_at.getTime());
            if (overlap > 0) down += overlap;
          }
          return { date: new Date(dayStart).toISOString().slice(0, 10), availability: Math.max(0, 1 - down / (end - start)) };
        });
        return { name: m.name, status, days };
      });

      // Maintenance covering a listed service: in progress, or starting within 14 days.
      const listed = new Set(ordered.map((m) => m.id));
      const nameOf = (id: string) => ordered.find((m) => m.id === id)?.name;
      const now = new Date();
      const windows = ordered.length
        ? await tx
            .selectFrom('maintenance_windows')
            .select(['name', 'starts_at', 'ends_at', 'monitor_ids'])
            .where('cancelled_at', 'is', null)
            .where('ends_at', '>', now)
            .where('starts_at', '<', new Date(now.getTime() + 14 * DAY))
            .orderBy('starts_at')
            .limit(20)
            .execute()
        : [];
      const maintenanceView = windows
        .map((w) => {
          const all = w.monitor_ids.length === 0;
          const covered = all ? [] : w.monitor_ids.filter((id) => listed.has(id));
          if (!all && covered.length === 0) return null;
          return {
            name: w.name,
            startsAt: w.starts_at,
            endsAt: w.ends_at,
            inProgress: w.starts_at <= now,
            // "All services" rather than listing every name; otherwise only names on this page.
            services: all ? null : covered.map((id) => nameOf(id)!),
          };
        })
        .filter((w): w is NonNullable<typeof w> => w !== null);

      const historySince = new Date(now.getTime() - 14 * DAY);
      const history = incidents
        .filter((i) => i.status === 'resolved' && i.resolved_at && i.resolved_at > historySince)
        .map((i) => ({
          service: nameOf(i.monitor_id) ?? 'A service',
          startedAt: i.started_at,
          resolvedAt: i.resolved_at!,
          durationSeconds: Math.round((i.resolved_at!.getTime() - i.started_at.getTime()) / 1000),
        }))
        .sort((a, b) => b.startedAt.getTime() - a.startedAt.getTime())
        .slice(0, 50);

      const order: PublicStatus[] = ['outage', 'degraded', 'maintenance', 'unknown', 'operational'];
      const overall = services.length ? order.find((s) => services.some((x) => x.status === s)) ?? 'operational' : 'unknown';
      return {
        title: page.title,
        description: page.description,
        overall,
        services,
        activeIncidents: incidents
          .filter((i) => i.status !== 'resolved')
          .map((i) => ({ service: ordered.find((m) => m.id === i.monitor_id)?.name ?? 'A service', startedAt: i.started_at, acknowledged: i.status === 'acknowledged' }))
          .sort((a, b) => b.startedAt.getTime() - a.startedAt.getTime()),
        maintenance: maintenanceView,
        history,
        generatedAt: new Date(),
      };
    });
  }
}

function startOfUtcDay(ms: number): number {
  const d = new Date(ms);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
}

async function activeMaintenance(tx: Tx): Promise<{ all: boolean; ids: Set<string> }> {
  const now = new Date();
  const rows = await tx.selectFrom('maintenance_windows').select('monitor_ids').where('cancelled_at', 'is', null).where('starts_at', '<=', now).where('ends_at', '>', now).execute();
  return { all: rows.some((r) => r.monitor_ids.length === 0), ids: new Set(rows.flatMap((r) => r.monitor_ids)) };
}

function shape(r: { id: string; slug: string; title: string; description: string | null; monitor_ids: string[]; published: boolean; updated_at: Date }) {
  return { id: r.id, slug: r.slug, title: r.title, description: r.description, monitorIds: r.monitor_ids, published: r.published, updatedAt: r.updated_at };
}

async function audit(tx: Tx, orgId: string, userId: string, action: string, id: string, meta: RequestMeta, metadata: unknown) {
  await tx
    .insertInto('audit_events')
    .values({ id: randomUUID(), organisation_id: orgId, actor_id: userId, actor_type: 'user', action, resource_type: 'status_page', resource_id: id, ip: meta.ip, metadata: JSON.stringify(metadata) })
    .execute();
}
