import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { z } from 'zod';
import { ProblemException } from '../common/problem.filter.js';
import { Db, isUuid, Tx, withTenant } from '../db/database.js';
import { DB } from '../db/database.module.js';
import type { RequestMeta } from '../identity/auth.service.js';

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;

export const maintenanceSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    startsAt: z.coerce.date(),
    endsAt: z.coerce.date(),
    monitorIds: z.array(z.string().uuid()).max(200).default([]),
  })
  .refine((w) => w.endsAt > w.startsAt, { message: 'must be after the start', path: ['endsAt'] })
  .refine((w) => w.endsAt.getTime() - w.startsAt.getTime() <= 7 * DAY, { message: 'a window can last at most 7 days', path: ['endsAt'] })
  .refine((w) => w.startsAt.getTime() >= Date.now() - 5 * MINUTE, { message: 'cannot start in the past', path: ['startsAt'] })
  .refine((w) => w.startsAt.getTime() <= Date.now() + 90 * DAY, { message: 'can be scheduled at most 90 days ahead', path: ['startsAt'] });

function notFound(): ProblemException {
  return new ProblemException(404, 'not-found', 'Not found', 'Maintenance window not found.');
}

type WindowRow = { id: string; name: string; starts_at: Date; ends_at: Date; monitor_ids: string[]; cancelled_at: Date | null; created_at: Date };

function shape(w: WindowRow) {
  const now = Date.now();
  const state = w.cancelled_at && w.cancelled_at <= w.starts_at
    ? 'cancelled'
    : w.starts_at.getTime() > now
      ? 'upcoming'
      : w.ends_at.getTime() > now
        ? 'active'
        : 'ended';
  return { id: w.id, name: w.name, startsAt: w.starts_at, endsAt: w.ends_at, monitorIds: w.monitor_ids, allServices: w.monitor_ids.length === 0, state };
}

/**
 * Planned maintenance (FR-019). During an active window checks still run and
 * are recorded, but a confirmed failure doesn't open an incident or alert.
 */
@Injectable()
export class MaintenanceService {
  constructor(@Inject(DB) private readonly db: Db) {}

  async list(orgId: string) {
    return withTenant(this.db, orgId, async (tx) => {
      const rows = await tx
        .selectFrom('maintenance_windows')
        .select(['id', 'name', 'starts_at', 'ends_at', 'monitor_ids', 'cancelled_at', 'created_at'])
        .where('ends_at', '>', new Date(Date.now() - 30 * DAY))
        .orderBy('starts_at', 'desc')
        .limit(100)
        .execute();
      return rows.map(shape);
    });
  }

  async create(orgId: string, userId: string, input: z.infer<typeof maintenanceSchema>, meta: RequestMeta) {
    return withTenant(this.db, orgId, async (tx) => {
      if (input.monitorIds.length) {
        const found = await tx.selectFrom('monitors').select('id').where('id', 'in', input.monitorIds).where('deleted_at', 'is', null).execute();
        if (found.length !== new Set(input.monitorIds).size) {
          throw new ProblemException(422, 'validation', 'Invalid request', 'One or more services were not found.', [{ field: 'monitorIds', message: 'includes an unknown service' }]);
        }
      }
      const row = await tx
        .insertInto('maintenance_windows')
        .values({ id: randomUUID(), organisation_id: orgId, name: input.name, starts_at: input.startsAt, ends_at: input.endsAt, monitor_ids: input.monitorIds, created_by: userId })
        .returning(['id', 'name', 'starts_at', 'ends_at', 'monitor_ids', 'cancelled_at', 'created_at'])
        .executeTakeFirstOrThrow();
      await audit(tx, orgId, userId, 'maintenance.create', row.id, meta, { name: input.name, startsAt: input.startsAt, endsAt: input.endsAt });
      return shape(row);
    });
  }

  /** Cancels an upcoming window, or ends an active one now. */
  async cancel(orgId: string, userId: string, id: string, meta: RequestMeta) {
    if (!isUuid(id)) throw notFound();
    return withTenant(this.db, orgId, async (tx) => {
      const w = await tx.selectFrom('maintenance_windows').select(['starts_at', 'ends_at', 'cancelled_at']).where('id', '=', id).executeTakeFirst();
      if (!w) throw notFound();
      const now = new Date();
      if (w.cancelled_at || w.ends_at <= now) {
        throw new ProblemException(409, 'conflict', 'Already over', 'This maintenance window has already ended or been cancelled.');
      }
      const ending = w.starts_at > now
        ? { cancelled_at: now }
        : { ends_at: new Date(Math.max(now.getTime(), w.starts_at.getTime() + 1)) };
      const row = await tx
        .updateTable('maintenance_windows')
        .set(ending)
        .where('id', '=', id)
        .returning(['id', 'name', 'starts_at', 'ends_at', 'monitor_ids', 'cancelled_at', 'created_at'])
        .executeTakeFirstOrThrow();
      await audit(tx, orgId, userId, w.starts_at > now ? 'maintenance.cancel' : 'maintenance.end', id, meta, {});
      return shape(row);
    });
  }
}

async function audit(tx: Tx, orgId: string, userId: string, action: string, id: string, meta: RequestMeta, metadata: unknown) {
  await tx
    .insertInto('audit_events')
    .values({ id: randomUUID(), organisation_id: orgId, actor_id: userId, actor_type: 'user', action, resource_type: 'maintenance_window', resource_id: id, ip: meta.ip, metadata: JSON.stringify(metadata) })
    .execute();
}
