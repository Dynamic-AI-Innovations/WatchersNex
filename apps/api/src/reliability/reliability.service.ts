import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { sql } from 'kysely';
import { z } from 'zod';
import { ProblemException } from '../common/problem.filter.js';
import { Db, isUuid, Tx, withTenant } from '../db/database.js';
import { DB } from '../db/database.module.js';
import type { RequestMeta } from '../identity/auth.service.js';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** Google SRE workbook: a 1-hour burn rate of 14.4 spends 2% of a 30-day budget in an hour. */
export const FAST_BURN = 14.4;

export const sloSchema = z.object({
  monitorId: z.string().uuid(),
  name: z.string().trim().min(1).max(120),
  target: z
    .number()
    .min(90, 'must be at least 90')
    .lt(100, 'must be below 100: a 100% target leaves no error budget')
    .refine((t) => Math.abs(t * 1000 - Math.round(t * 1000)) < 1e-6, 'use at most three decimal places'),
  windowDays: z.union([z.literal(7), z.literal(28), z.literal(30), z.literal(90)]).default(30),
});
export const reliabilityQuerySchema = z.object({ days: z.coerce.number().int().min(1).max(90).default(30) });
export const dependencySchema = z.object({ monitorId: z.string().uuid(), dependsOnId: z.string().uuid() });

export const SLO_METHOD =
  'Availability uses the same method as reports (D-08): 1 − (confirmed incident time ÷ monitored time) over the rolling window. ' +
  'The error budget is the downtime the target allows over the whole window. Burn rate is the share of the budget-rate being spent: 1 means on track to use exactly the budget, ' +
  `${FAST_BURN} or more over the last hour is a fast burn. Maintenance windows open no incidents, so they are not counted.`;

interface Span { started_at: Date; resolved_at: Date | null }

/** Milliseconds of incident time inside [from, to). */
export function downtimeWithin(incidents: Span[], from: number, to: number, now = Date.now()): number {
  let total = 0;
  for (const i of incidents) {
    const overlap = Math.min(to, (i.resolved_at?.getTime() ?? now)) - Math.max(from, i.started_at.getTime());
    if (overlap > 0) total += overlap;
  }
  return total;
}

/** Error-budget arithmetic for one SLO; pure, so it is tested directly. */
export function sloStatus(target: number, windowDays: number, createdAt: Date, incidents: Span[], now = Date.now()) {
  const allowed = 1 - target / 100;
  const windowStart = now - windowDays * DAY;
  const start = Math.max(windowStart, createdAt.getTime());
  const period = Math.max(0, now - start);
  const down = downtimeWithin(incidents, start, now, now);
  const budget = allowed * windowDays * DAY;
  const burn = (ms: number) => {
    const from = Math.max(now - ms, createdAt.getTime());
    const span = now - from;
    return span > 0 ? downtimeWithin(incidents, from, now, now) / span / allowed : 0;
  };
  const burnRate1h = burn(HOUR);
  const remaining = budget - down;
  const status = period === 0 ? 'no-data' : remaining <= 0 ? 'exhausted' : remaining < budget * 0.25 || burnRate1h >= FAST_BURN ? 'at-risk' : 'healthy';
  return {
    availability: period > 0 ? Math.max(0, 1 - down / period) : null,
    periodSeconds: Math.round(period / 1000),
    downtimeSeconds: Math.round(down / 1000),
    errorBudgetSeconds: Math.round(budget / 1000),
    errorBudgetRemainingSeconds: Math.round(remaining / 1000),
    errorBudgetRemaining: budget > 0 ? remaining / budget : 0,
    burnRate1h: round(burnRate1h),
    burnRate6h: round(burn(6 * HOUR)),
    status: status as 'no-data' | 'exhausted' | 'at-risk' | 'healthy',
  };
}

const round = (n: number) => Math.round(n * 100) / 100;
const avg = (xs: number[]) => (xs.length ? Math.round(xs.reduce((a, b) => a + b, 0) / xs.length / 1000) : null);

function notFound(what: string): ProblemException {
  return new ProblemException(404, 'not-found', 'Not found', `${what} not found.`);
}

@Injectable()
export class ReliabilityService {
  constructor(@Inject(DB) private readonly db: Db) {}

  // ---- SLOs ----------------------------------------------------------------

  async listSlos(orgId: string) {
    return withTenant(this.db, orgId, async (tx) => {
      const slos = await tx
        .selectFrom('slos as s')
        .innerJoin('monitors as m', 'm.id', 's.monitor_id')
        .select(['s.id', 's.name', 's.target', 's.window_days', 's.monitor_id', 's.updated_at', 'm.name as monitorName', 'm.created_at as monitorCreatedAt'])
        .where('m.deleted_at', 'is', null)
        .orderBy('s.name')
        .execute();
      if (!slos.length) return { method: SLO_METHOD, items: [] };
      const since = new Date(Date.now() - 90 * DAY);
      const incidents = await tx
        .selectFrom('incidents')
        .select(['monitor_id', 'started_at', 'resolved_at'])
        .where('monitor_id', 'in', [...new Set(slos.map((s) => s.monitor_id))])
        .where((eb) => eb.or([eb('resolved_at', 'is', null), eb('resolved_at', '>', since)]))
        .execute();
      const now = Date.now();
      return {
        method: SLO_METHOD,
        items: slos.map((s) => ({
          id: s.id, name: s.name, monitorId: s.monitor_id, monitorName: s.monitorName, target: Number(s.target), windowDays: s.window_days, updatedAt: s.updated_at,
          ...sloStatus(Number(s.target), s.window_days, s.monitorCreatedAt, incidents.filter((i) => i.monitor_id === s.monitor_id), now),
        })),
      };
    });
  }

  async createSlo(orgId: string, userId: string, input: z.infer<typeof sloSchema>, meta: RequestMeta) {
    return withTenant(this.db, orgId, async (tx) => {
      await assertMonitors(tx, [input.monitorId]);
      const count = await tx.selectFrom('slos').select((eb) => eb.fn.countAll<number>().as('n')).executeTakeFirstOrThrow();
      if (Number(count.n) >= 100) throw new ProblemException(422, 'limit-reached', 'Too many SLOs', 'An organisation can have at most 100 SLOs.');
      const id = randomUUID();
      await tx
        .insertInto('slos')
        .values({ id, organisation_id: orgId, monitor_id: input.monitorId, name: input.name, target: input.target, window_days: input.windowDays, created_by: userId })
        .execute();
      await audit(tx, orgId, userId, 'slo.create', 'slo', id, meta, { name: input.name, target: input.target, windowDays: input.windowDays });
      return id;
    }).then(async (id) => (await this.listSlos(orgId)).items.find((s) => s.id === id)!);
  }

  async updateSlo(orgId: string, userId: string, id: string, input: z.infer<typeof sloSchema>, meta: RequestMeta) {
    if (!isUuid(id)) throw notFound('SLO');
    await withTenant(this.db, orgId, async (tx) => {
      await assertMonitors(tx, [input.monitorId]);
      const row = await tx
        .updateTable('slos')
        .set({ monitor_id: input.monitorId, name: input.name, target: input.target, window_days: input.windowDays, updated_at: new Date() })
        .where('id', '=', id)
        .returning('id')
        .executeTakeFirst();
      if (!row) throw notFound('SLO');
      await audit(tx, orgId, userId, 'slo.update', 'slo', id, meta, { name: input.name, target: input.target, windowDays: input.windowDays });
    });
    return (await this.listSlos(orgId)).items.find((s) => s.id === id)!;
  }

  async removeSlo(orgId: string, userId: string, id: string, meta: RequestMeta) {
    if (!isUuid(id)) throw notFound('SLO');
    await withTenant(this.db, orgId, async (tx) => {
      const row = await tx.deleteFrom('slos').where('id', '=', id).returning('name').executeTakeFirst();
      if (!row) throw notFound('SLO');
      await audit(tx, orgId, userId, 'slo.delete', 'slo', id, meta, { name: row.name });
    });
  }

  // ---- Incident response metrics -----------------------------------------------

  /**
   * MTTD: first failing check to confirmed incident. MTTA: confirmed to
   * acknowledged (acknowledged incidents only). MTTR: first failure to
   * resolution (resolved incidents only). Incidents counted by start time.
   */
  async metrics(orgId: string, days: number) {
    const now = new Date();
    const from = new Date(now.getTime() - days * DAY);
    return withTenant(this.db, orgId, async (tx) => {
      const rows = await tx
        .selectFrom('incidents')
        .select(['severity', 'status', 'started_at', 'detected_at', 'acknowledged_at', 'resolved_at'])
        .where('started_at', '>=', from)
        .execute();
      const detect = rows.map((r) => r.detected_at.getTime() - r.started_at.getTime());
      const ack = rows.filter((r) => r.acknowledged_at).map((r) => r.acknowledged_at!.getTime() - r.detected_at.getTime());
      const repair = rows.filter((r) => r.resolved_at).map((r) => r.resolved_at!.getTime() - r.started_at.getTime());
      const bySeverity = { sev1: 0, sev2: 0, sev3: 0, sev4: 0 };
      for (const r of rows) bySeverity[r.severity] += 1;

      // Weekly buckets (UTC, starting from the period start) for trend charts.
      const weeks: { start: Date; incidents: number; mttrSeconds: number | null }[] = [];
      for (let t = from.getTime(); t < now.getTime(); t += 7 * DAY) {
        const inWeek = rows.filter((r) => r.started_at.getTime() >= t && r.started_at.getTime() < t + 7 * DAY);
        weeks.push({
          start: new Date(t),
          incidents: inWeek.length,
          mttrSeconds: avg(inWeek.filter((r) => r.resolved_at).map((r) => r.resolved_at!.getTime() - r.started_at.getTime())),
        });
      }
      return {
        from, to: now, days,
        incidents: rows.length,
        open: rows.filter((r) => r.status !== 'resolved').length,
        bySeverity,
        mttdSeconds: avg(detect),
        mttaSeconds: avg(ack),
        mttrSeconds: avg(repair),
        acknowledgedShare: rows.length ? ack.length / rows.length : null,
        weeks,
        method: 'MTTD: first failing check to confirmed incident. MTTA: confirmed to acknowledged, for acknowledged incidents. MTTR: first failing check to resolution, for resolved incidents.',
      };
    });
  }

  // ---- Dependencies --------------------------------------------------------------

  /**
   * Services, their dependencies, and the impact of current failures: a
   * service is impacted when anything it depends on, directly or through
   * others, is down.
   */
  async graph(orgId: string) {
    return withTenant(this.db, orgId, async (tx) => {
      const monitors = await tx
        .selectFrom('monitors as m')
        .leftJoin('monitor_states as s', 's.monitor_id', 'm.id')
        .select(['m.id', 'm.name', 'm.type', 'm.criticality', 'm.enabled', 's.state'])
        .where('m.deleted_at', 'is', null)
        .orderBy('m.name')
        .execute();
      const alive = new Set(monitors.map((m) => m.id));
      const edges = (await tx.selectFrom('service_dependencies').select(['monitor_id', 'depends_on_id']).execute()).filter(
        (e) => alive.has(e.monitor_id) && alive.has(e.depends_on_id),
      );
      const dependsOn = adjacency(edges.map((e) => [e.monitor_id, e.depends_on_id]));
      const dependents = adjacency(edges.map((e) => [e.depends_on_id, e.monitor_id]));
      const status = new Map(monitors.map((m) => [m.id, m.enabled ? (m.state ?? 'pending') : 'paused']));
      const isDown = (id: string) => status.get(id) === 'down';
      return {
        nodes: monitors.map((m) => ({
          id: m.id, name: m.name, type: m.type, criticality: m.criticality, status: status.get(m.id)!,
          dependsOn: [...(dependsOn.get(m.id) ?? [])],
          impactedBy: [...reachable(dependsOn, m.id)].filter(isDown),
          affects: isDown(m.id) ? [...reachable(dependents, m.id)] : [],
        })),
        edges: edges.map((e) => ({ monitorId: e.monitor_id, dependsOnId: e.depends_on_id })),
      };
    });
  }

  async addDependency(orgId: string, userId: string, input: z.infer<typeof dependencySchema>, meta: RequestMeta) {
    if (input.monitorId === input.dependsOnId) {
      throw new ProblemException(422, 'validation', 'Invalid request', "A service can't depend on itself.", [{ field: 'dependsOnId', message: 'is the same service' }]);
    }
    await withTenant(this.db, orgId, async (tx) => {
      // Serialise edits per organisation so two concurrent additions can't form a cycle.
      await sql`SELECT pg_advisory_xact_lock(hashtext(${`deps:${orgId}`}))`.execute(tx);
      await assertMonitors(tx, [input.monitorId, input.dependsOnId]);
      const edges = await tx.selectFrom('service_dependencies').select(['monitor_id', 'depends_on_id']).execute();
      if (edges.length >= 500) throw new ProblemException(422, 'limit-reached', 'Too many dependencies', 'An organisation can record at most 500 dependencies.');
      // The new edge closes a cycle if the dependency already (transitively) depends on this service.
      if (reachable(adjacency(edges.map((e) => [e.monitor_id, e.depends_on_id])), input.dependsOnId).has(input.monitorId)) {
        throw new ProblemException(422, 'dependency-cycle', 'Circular dependency', 'That would create a loop: the other service already depends on this one.', [
          { field: 'dependsOnId', message: 'already depends on this service' },
        ]);
      }
      const inserted = await tx
        .insertInto('service_dependencies')
        .values({ organisation_id: orgId, monitor_id: input.monitorId, depends_on_id: input.dependsOnId, created_by: userId })
        .onConflict((oc) => oc.columns(['monitor_id', 'depends_on_id']).doNothing())
        .returning('monitor_id')
        .executeTakeFirst();
      if (inserted) await audit(tx, orgId, userId, 'dependency.add', 'monitor', input.monitorId, meta, { dependsOnId: input.dependsOnId });
    });
    return this.graph(orgId);
  }

  async removeDependency(orgId: string, userId: string, monitorId: string, dependsOnId: string, meta: RequestMeta) {
    if (!isUuid(monitorId) || !isUuid(dependsOnId)) throw notFound('Dependency');
    await withTenant(this.db, orgId, async (tx) => {
      const row = await tx.deleteFrom('service_dependencies').where('monitor_id', '=', monitorId).where('depends_on_id', '=', dependsOnId).executeTakeFirst();
      if (!row.numDeletedRows) throw notFound('Dependency');
      await audit(tx, orgId, userId, 'dependency.remove', 'monitor', monitorId, meta, { dependsOnId });
    });
  }
}

function adjacency(pairs: [string, string][]): Map<string, Set<string>> {
  const map = new Map<string, Set<string>>();
  for (const [a, b] of pairs) {
    if (!map.has(a)) map.set(a, new Set());
    map.get(a)!.add(b);
  }
  return map;
}

/** Every node reachable from `start` (excluding start itself). */
export function reachable(graph: Map<string, Set<string>>, start: string): Set<string> {
  const seen = new Set<string>();
  const stack = [...(graph.get(start) ?? [])];
  while (stack.length) {
    const id = stack.pop()!;
    if (seen.has(id) || id === start) continue;
    seen.add(id);
    stack.push(...(graph.get(id) ?? []));
  }
  return seen;
}

/** Monitors must exist in this organisation (RLS scopes the lookup) and not be deleted. */
async function assertMonitors(tx: Tx, ids: string[]) {
  const unique = [...new Set(ids)];
  const found = await tx.selectFrom('monitors').select('id').where('id', 'in', unique).where('deleted_at', 'is', null).execute();
  if (found.length !== unique.length) {
    throw new ProblemException(422, 'validation', 'Invalid request', 'Choose services from this organisation.', [{ field: 'monitorId', message: 'is not a service in this organisation' }]);
  }
}

async function audit(tx: Tx, orgId: string, userId: string, action: string, resourceType: string, id: string, meta: RequestMeta, metadata: unknown) {
  await tx
    .insertInto('audit_events')
    .values({ id: randomUUID(), organisation_id: orgId, actor_id: userId, actor_type: 'user', action, resource_type: resourceType, resource_id: id, ip: meta.ip, metadata: JSON.stringify(metadata) })
    .execute();
}
