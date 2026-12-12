import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { z } from 'zod';
import { ProblemException } from '../common/problem.filter.js';
import { Db, isUuid, Tx, withTenant } from '../db/database.js';
import { DB } from '../db/database.module.js';
import type { RequestMeta } from '../identity/auth.service.js';
import { APP_CONFIG, AppConfig } from '../config/config.js';
import { enqueueNotice, NoticeEvent, Severity } from '../integrations/delivery.js';

export const noteSchema = z.object({ text: z.string().trim().min(1).max(2000) });
export const assignSchema = z.object({ userId: z.string().uuid().nullable() });
export const severitySchema = z.object({ severity: z.enum(['sev1', 'sev2', 'sev3', 'sev4']) });
export const listIncidentsSchema = z.object({ status: z.enum(['open', 'resolved', 'all']).default('all') });

function notFound(): ProblemException {
  return new ProblemException(404, 'not-found', 'Not found', 'Incident not found.');
}

@Injectable()
export class IncidentsService {
  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async list(orgId: string, status: 'open' | 'resolved' | 'all') {
    return withTenant(this.db, orgId, async (tx) => {
      let query = tx
        .selectFrom('incidents as i')
        .innerJoin('monitors as m', 'm.id', 'i.monitor_id')
        .leftJoin('users as u', 'u.id', 'i.acknowledged_by')
        .leftJoin('users as a', 'a.id', 'i.assignee_id')
        .select(['a.name as assigneeName', 
          'i.id', 'i.number', 'i.title', 'i.severity', 'i.status', 'i.started_at', 'i.detected_at',
          'i.acknowledged_at', 'i.resolved_at', 'm.id as monitorId', 'm.name as monitorName', 'u.name as acknowledgedByName',
        ])
        .orderBy('i.started_at', 'desc')
        .limit(200);
      if (status === 'open') query = query.where('i.status', '<>', 'resolved');
      if (status === 'resolved') query = query.where('i.status', '=', 'resolved');
      return query.execute();
    });
  }

  async get(orgId: string, incidentId: string) {
    if (!isUuid(incidentId)) throw notFound();
    return withTenant(this.db, orgId, async (tx) => {
      const incident = await tx
        .selectFrom('incidents as i')
        .innerJoin('monitors as m', 'm.id', 'i.monitor_id')
        .selectAll('i')
        .leftJoin('users as a', 'a.id', 'i.assignee_id')
        .select(['m.name as monitorName', 'm.target as monitorTarget', 'm.type as monitorType', 'a.name as assigneeName'])
        .where('i.id', '=', incidentId)
        .executeTakeFirst();
      if (!incident) throw notFound();
      const timeline = await tx
        .selectFrom('incident_events as e')
        .leftJoin('users as u', 'u.id', 'e.actor_id')
        .select(['e.id', 'e.type', 'e.occurred_at', 'e.details', 'u.name as actorName'])
        .where('e.incident_id', '=', incidentId)
        .orderBy('e.occurred_at', 'asc')
        .execute();
      return { ...incident, durationSeconds: Math.round(((incident.resolved_at ?? new Date()).getTime() - incident.started_at.getTime()) / 1000), timeline };
    });
  }

  async acknowledge(orgId: string, userId: string, incidentId: string, meta: RequestMeta) {
    return this.transition(orgId, incidentId, async (tx) => {
      const updated = await tx
        .updateTable('incidents')
        .set({ status: 'acknowledged', acknowledged_at: new Date(), acknowledged_by: userId })
        .where('id', '=', incidentId)
        .where('status', '=', 'open')
        .executeTakeFirst();
      if (!updated.numUpdatedRows) throw conflict('Only an open incident can be acknowledged.');
      await this.event(tx, orgId, incidentId, 'acknowledged', userId, {});
      await this.audit(tx, orgId, userId, 'incident.acknowledge', incidentId, meta);
      await this.notify(tx, orgId, incidentId, userId, 'incident.acknowledged');
    });
  }

  /**
   * Manual resolve. If the service is in fact still failing, the monitor starts
   * confirmation afresh and a new incident opens; the timeline keeps both.
   */
  async resolve(orgId: string, userId: string, incidentId: string, meta: RequestMeta) {
    return this.transition(orgId, incidentId, async (tx) => {
      const updated = await tx
        .updateTable('incidents')
        .set({ status: 'resolved', resolved_at: new Date(), resolved_by: userId })
        .where('id', '=', incidentId)
        .where('status', '<>', 'resolved')
        .returning('monitor_id')
        .executeTakeFirst();
      if (!updated) throw conflict('This incident is already resolved.');
      await tx
        .updateTable('monitor_states')
        .set({ state: 'pending', consecutive_failures: 0, consecutive_successes: 0, first_failure_at: null, open_incident_id: null })
        .where('monitor_id', '=', updated.monitor_id)
        .where('open_incident_id', '=', incidentId)
        .execute();
      await this.event(tx, orgId, incidentId, 'resolved', userId, { automatic: false });
      await this.audit(tx, orgId, userId, 'incident.resolve', incidentId, meta);
      await this.notify(tx, orgId, incidentId, userId, 'incident.resolved');
    });
  }

  async addNote(orgId: string, userId: string, incidentId: string, text: string, meta: RequestMeta) {
    return this.transition(orgId, incidentId, async (tx) => {
      await this.event(tx, orgId, incidentId, 'note', userId, { text });
      await this.audit(tx, orgId, userId, 'incident.note', incidentId, meta);
    });
  }

  /** Assigns an owner for the response, or clears it. The assignee must be a member (RLS scopes the lookup). */
  async assign(orgId: string, userId: string, incidentId: string, assigneeId: string | null, meta: RequestMeta) {
    return this.transition(orgId, incidentId, async (tx) => {
      let assigneeName: string | null = null;
      if (assigneeId) {
        const member = await tx
          .selectFrom('memberships as m')
          .innerJoin('users as u', 'u.id', 'm.user_id')
          .select('u.name')
          .where('m.user_id', '=', assigneeId)
          .executeTakeFirst();
        if (!member) {
          throw new ProblemException(422, 'validation', 'Invalid request', 'Incidents can only be assigned to members of this organisation.', [{ field: 'userId', message: 'is not a member' }]);
        }
        assigneeName = member.name;
      }
      await tx.updateTable('incidents').set({ assignee_id: assigneeId }).where('id', '=', incidentId).execute();
      await this.event(tx, orgId, incidentId, 'assigned', userId, { assigneeId, assigneeName });
      await this.audit(tx, orgId, userId, 'incident.assign', incidentId, meta);
    });
  }

  async setSeverity(orgId: string, userId: string, incidentId: string, severity: 'sev1' | 'sev2' | 'sev3' | 'sev4', meta: RequestMeta) {
    return this.transition(orgId, incidentId, async (tx) => {
      const current = await tx.selectFrom('incidents').select('severity').where('id', '=', incidentId).executeTakeFirstOrThrow();
      if (current.severity === severity) return;
      await tx.updateTable('incidents').set({ severity }).where('id', '=', incidentId).execute();
      await this.event(tx, orgId, incidentId, 'severity_changed', userId, { from: current.severity, to: severity });
      await this.audit(tx, orgId, userId, 'incident.severity', incidentId, meta);
      await this.notify(tx, orgId, incidentId, userId, 'incident.severity_changed', { from: current.severity, to: severity });
    });
  }

  private async transition(orgId: string, incidentId: string, work: (tx: Tx) => Promise<void>) {
    if (!isUuid(incidentId)) throw notFound();
    await withTenant(this.db, orgId, async (tx) => {
      const exists = await tx.selectFrom('incidents').select('id').where('id', '=', incidentId).executeTakeFirst();
      if (!exists) throw notFound();
      await work(tx);
    });
    return this.get(orgId, incidentId);
  }

  /** Queues Slack, Teams and webhook messages for a manual action, in the same transaction. */
  private async notify(tx: Tx, orgId: string, incidentId: string, userId: string, event: NoticeEvent, change?: { from: Severity; to: Severity }) {
    const i = await tx
      .selectFrom('incidents as i')
      .innerJoin('monitors as m', 'm.id', 'i.monitor_id')
      .select(['i.id', 'i.number', 'i.title', 'i.severity', 'i.status', 'i.started_at', 'i.resolved_at', 'm.id as monitorId', 'm.name as monitorName'])
      .where('i.id', '=', incidentId)
      .executeTakeFirstOrThrow();
    const actor = await tx.selectFrom('users').select('name').where('id', '=', userId).executeTakeFirst();
    await enqueueNotice(tx, {
      event,
      organisationId: orgId,
      occurredAt: new Date().toISOString(),
      incident: {
        id: i.id, number: i.number, title: i.title, severity: i.severity, status: i.status,
        startedAt: i.started_at.toISOString(), resolvedAt: i.resolved_at?.toISOString() ?? null,
        url: `${this.config.APP_BASE_URL}/o/${orgId}/incidents/${i.id}`,
      },
      service: { id: i.monitorId, name: i.monitorName },
      actor: { name: actor?.name ?? 'A team member' },
      ...(change ? { change } : {}),
    });
  }

  private async event(tx: Tx, orgId: string, incidentId: string, type: 'acknowledged' | 'resolved' | 'note' | 'assigned' | 'severity_changed', actorId: string, details: unknown) {
    await tx
      .insertInto('incident_events')
      .values({ id: randomUUID(), organisation_id: orgId, incident_id: incidentId, type, actor_id: actorId, details: JSON.stringify(details) })
      .execute();
  }

  private async audit(tx: Tx, orgId: string, userId: string, action: string, incidentId: string, meta: RequestMeta) {
    await tx
      .insertInto('audit_events')
      .values({ id: randomUUID(), organisation_id: orgId, actor_id: userId, actor_type: 'user', action, resource_type: 'incident', resource_id: incidentId, ip: meta.ip, metadata: '{}' })
      .execute();
  }
}

function conflict(detail: string): ProblemException {
  return new ProblemException(409, 'conflict', 'Not possible right now', detail);
}
