import { randomBytes, randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { sql } from 'kysely';
import { z } from 'zod';
import { ProblemException } from '../common/problem.filter.js';
import { SECRET_BOX, SecretBox } from '../common/secret-box.js';
import { Db, isUuid, Tx, withTenant } from '../db/database.js';
import { DB } from '../db/database.module.js';
import type { RequestMeta } from '../identity/auth.service.js';
import { DomainsService, hostCovered } from './domains.service.js';
import { MONITOR_POLICY } from './policy.js';
import { parseTargetUrl, resolveTarget, TargetPolicy, TargetRejected } from './ssrf.js';

const HOSTNAME = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

const httpConfig = z
  .object({
    method: z.enum(['GET', 'HEAD']).default('GET'),
    timeoutMs: z.number().int().min(1000).max(30000).default(10000),
    followRedirects: z.boolean().default(true),
    expectedStatus: z
      .object({ min: z.number().int().min(100).max(599), max: z.number().int().min(100).max(599) })
      .refine((r) => r.min <= r.max, 'min must not exceed max')
      .default({ min: 200, max: 399 }),
    keyword: z.string().trim().min(1).max(200).optional(),
  })
  .strict();
/* API monitors: method, headers, body and secret headers (FR-005, D-09). */
const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/;
const RESERVED_HEADERS = new Set(['host', 'content-length', 'transfer-encoding', 'connection', 'upgrade', 'te', 'trailer', 'keep-alive', 'expect']);
const headerName = z
  .string()
  .trim()
  .regex(HEADER_NAME, 'is not a valid header name')
  .refine((n) => !RESERVED_HEADERS.has(n.toLowerCase()) && !n.toLowerCase().startsWith('proxy-'), 'is set by WatchersNex and cannot be changed');
const singleLine = (max: number) => z.string().max(max).refine((v) => !/[\r\n]/.test(v), 'must be a single line');
const STATE_CHANGING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

const apiConfig = httpConfig
  .extend({
    method: z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']).default('GET'),
    headers: z.record(headerName, singleLine(1024)).refine((h) => Object.keys(h).length <= 20, 'at most 20 headers').default({}),
    body: z.string().max(16_384).optional(),
    bodyContentType: singleLine(100).default('application/json'),
  })
  .strict()
  .refine((c) => c.body === undefined || ['POST', 'PUT', 'PATCH'].includes(c.method), { message: 'only POST, PUT and PATCH requests can have a body', path: ['body'] });

export const secretHeadersSchema = z
  .array(z.object({ name: headerName, value: singleLine(4096).pipe(z.string().min(1)) }))
  .max(10)
  .refine((list) => new Set(list.map((h) => h.name.toLowerCase())).size === list.length, 'each secret header name can appear once');

const sslConfig = z.object({ warnDays: z.number().int().min(1).max(90).default(14) }).strict();
const dnsConfig = z
  .object({
    recordType: z.enum(['A', 'AAAA', 'CNAME', 'MX', 'TXT']).default('A'),
    expectedValue: z.string().trim().min(1).max(255).optional(),
  })
  .strict();

/*
 * Heartbeat monitors (push): the customer's job calls a secret URL every
 * period. The service is down when a ping is more than period + grace late,
 * or when the job reports a failure. Checked every minute regardless of plan
 * interval, since a check only reads a database row.
 */
const heartbeatConfig = z
  .object({
    periodSeconds: z.number().int().min(60, 'must be at least 1 minute').max(30 * 86400, 'must be at most 30 days').default(3600),
    // At least a minute: checks run once a minute, so a job pinging exactly on its period would otherwise look late at random.
    graceSeconds: z.number().int().min(60, 'must be at least 1 minute').max(86400, 'must be at most 1 day').default(300),
  })
  .strict();
export const HEARTBEAT_TARGET = 'heartbeat';
const newHeartbeatToken = () => randomBytes(32).toString('base64url');

const common = {
  name: z.string().trim().min(1).max(120),
  intervalSeconds: z.union([z.literal(60), z.literal(300), z.literal(600)]),
  criticality: z.enum(['critical', 'standard', 'low']).default('standard'),
};
const attested = z.literal(true, { error: "Confirm you're authorised to monitor this address." });
const hostname = z.string().trim().toLowerCase().regex(HOSTNAME, 'enter a host name such as example.com, without https://');

export const createMonitorSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('http'), target: z.string().trim().max(2048), config: httpConfig.default({} as never), authorisationAttested: attested, ...common }),
  z.object({
    type: z.literal('api'), target: z.string().trim().max(2048), config: apiConfig.default({} as never),
    secretHeaders: secretHeadersSchema.default([]), authorisationAttested: attested, ...common,
  }),
  z.object({ type: z.literal('ssl'), target: hostname, config: sslConfig.default({} as never), authorisationAttested: attested, ...common }),
  z.object({ type: z.literal('dns'), target: hostname, config: dnsConfig.default({} as never), authorisationAttested: attested, ...common }),
  // No target to attest: WatchersNex sends nothing, the customer's job calls in.
  z.object({
    type: z.literal('heartbeat'), config: heartbeatConfig.default({} as never), name: common.name, criticality: common.criticality,
    // Accepted for a uniform client, ignored: heartbeats are evaluated every minute.
    intervalSeconds: common.intervalSeconds.optional(),
  }),
]);

export const updateMonitorSchema = z
  .object({
    name: common.name.optional(),
    intervalSeconds: common.intervalSeconds.optional(),
    criticality: z.enum(['critical', 'standard', 'low']).optional(),
    config: z.record(z.string(), z.unknown()).optional(),
    /** Replaces every secret header when present; omit to keep them, send [] to remove all. */
    secretHeaders: secretHeadersSchema.optional(),
  })
  .strict();

type CreateMonitor = z.infer<typeof createMonitorSchema>;

function notFound(): ProblemException {
  return new ProblemException(404, 'not-found', 'Not found', 'Monitor not found.');
}

@Injectable()
export class MonitorsService {
  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(MONITOR_POLICY) private readonly policy: TargetPolicy,
    @Inject(SECRET_BOX) private readonly box: SecretBox,
  ) {}

  /** State-changing requests only to hosts on a verified domain (D-09). */
  private async assertMethodAllowed(tx: Tx, target: string, method: string | undefined): Promise<void> {
    if (!method || !STATE_CHANGING.has(method)) return;
    const host = parseTargetUrl(target).hostname;
    if (!hostCovered(host, await DomainsService.verifiedDomains(tx))) {
      throw new ProblemException(422, 'domain-not-verified', 'Domain not verified', `${method} checks can only be sent to a domain your organisation has verified. Verify ${host} (or its parent domain) under Settings → Domains first.`, [
        { field: 'config.method', message: 'needs a verified domain' },
      ]);
    }
  }

  /** Stores secret headers encrypted, bound to the monitor and header name. */
  private async replaceSecrets(tx: Tx, orgId: string, monitorId: string, secrets: Array<{ name: string; value: string }>, plainHeaders: Record<string, string>) {
    const plain = new Set(Object.keys(plainHeaders).map((h) => h.toLowerCase()));
    if (secrets.some((s) => plain.has(s.name.toLowerCase()))) {
      throw new ProblemException(422, 'validation', 'Invalid request', 'A header can be plain or secret, not both.', [{ field: 'secretHeaders', message: 'repeats a plain header' }]);
    }
    await tx.deleteFrom('monitor_secrets').where('monitor_id', '=', monitorId).execute();
    for (const s of secrets) {
      await tx
        .insertInto('monitor_secrets')
        .values({ id: randomUUID(), organisation_id: orgId, monitor_id: monitorId, header_name: s.name, ciphertext: this.box.seal(s.value, `monitor-secret:${monitorId}:${s.name.toLowerCase()}`) })
        .execute();
    }
  }

  /** Rejects private or invalid targets at save time, so users get immediate feedback. */
  private async assertTargetAllowed(type: CreateMonitor['type'], target: string): Promise<void> {
    try {
      if (type === 'http' || type === 'api') {
        const url = parseTargetUrl(target);
        await resolveTarget(url.hostname, this.policy);
      } else if (type === 'ssl') {
        await resolveTarget(target, this.policy);
      }
    } catch (error) {
      if (error instanceof TargetRejected) {
        throw new ProblemException(422, 'target-rejected', 'Address not allowed', error.message, [{ field: 'target', message: error.message }]);
      }
      throw error;
    }
  }

  private async planLimits(tx: Tx, orgId: string): Promise<{ monitors: number; min_interval_seconds: number }> {
    const row = await sql<{ limits: { monitors: number; min_interval_seconds: number } }>`
      SELECT p.limits FROM organisations o JOIN plans p ON p.id = o.plan_id WHERE o.id = ${orgId}`.execute(tx);
    return row.rows[0]?.limits ?? { monitors: 0, min_interval_seconds: 600 };
  }

  async create(orgId: string, userId: string, input: CreateMonitor, meta: RequestMeta) {
    const isHeartbeat = input.type === 'heartbeat';
    const target = isHeartbeat ? HEARTBEAT_TARGET : input.target;
    const intervalSeconds = isHeartbeat ? 60 : input.intervalSeconds;
    if (!isHeartbeat) await this.assertTargetAllowed(input.type, input.target);
    const id = randomUUID();
    return withTenant(this.db, orgId, async (tx) => {
      const limits = await this.planLimits(tx, orgId);
      if (!isHeartbeat && intervalSeconds < limits.min_interval_seconds) {
        throw new ProblemException(422, 'plan-limit', 'Not available on your plan', `Your plan's shortest check interval is ${limits.min_interval_seconds / 60} minutes.`, [
          { field: 'intervalSeconds', message: 'is shorter than your plan allows' },
        ]);
      }
      const { count } = await tx
        .selectFrom('monitors')
        .select((eb) => eb.fn.countAll<string>().as('count'))
        .where('deleted_at', 'is', null)
        .executeTakeFirstOrThrow();
      if (Number(count) >= limits.monitors) {
        throw new ProblemException(422, 'plan-limit', 'Monitor limit reached', `Your plan includes ${limits.monitors} monitors. Delete one or upgrade your plan.`);
      }
      await tx
        .insertInto('monitors')
        .values({
          id, organisation_id: orgId, name: input.name, type: input.type, target,
          config: JSON.stringify(input.config), interval_seconds: intervalSeconds, criticality: input.criticality,
          created_by: userId, authorisation_attested_at: new Date(),
        })
        .execute();
      await tx.insertInto('monitor_states').values({ monitor_id: id, organisation_id: orgId }).execute();
      if (isHeartbeat) {
        await tx.insertInto('heartbeats').values({ monitor_id: id, organisation_id: orgId, token: newHeartbeatToken() }).execute();
      }
      if (input.type === 'api') {
        await this.assertMethodAllowed(tx, input.target, input.config.method);
        if (input.secretHeaders.length) await this.replaceSecrets(tx, orgId, id, input.secretHeaders, input.config.headers);
      }
      // Secret values never reach the audit log; only their names do.
      await this.audit(tx, orgId, userId, 'monitor.create', id, meta, {
        name: input.name, type: input.type, target,
        ...(input.type === 'api' ? { secretHeaders: input.secretHeaders.map((h) => h.name) } : {}),
      });
      return this.getOne(tx, id);
    });
  }

  async list(orgId: string) {
    return withTenant(this.db, orgId, async (tx) => {
      const rows = await this.baseQuery(tx).where('m.deleted_at', 'is', null).orderBy('m.name').execute();
      const uptime = await this.uptime24h(tx);
      const extras = await this.extras(tx, rows.map((r) => r.id));
      return rows.map((r) => ({ ...this.shape(r), ...extras(r.id), checksPassed24h: uptime.get(r.id) ?? null }));
    });
  }

  async get(orgId: string, monitorId: string) {
    if (!isUuid(monitorId)) throw notFound();
    return withTenant(this.db, orgId, async (tx) => {
      const monitor = await this.getOne(tx, monitorId);
      const series = await sql<{ checked_at: Date; outcome: 'up' | 'down'; latency_ms: number | null; failure_class: string | null; status_code: number | null; message: string | null }>`
        SELECT DISTINCT ON (scheduled_at) checked_at, outcome, latency_ms, failure_class, status_code, detail->>'message' AS message
        FROM check_results
        WHERE monitor_id = ${monitorId} AND checked_at > now() - interval '24 hours'
        ORDER BY scheduled_at DESC, attempt DESC
        LIMIT 1440`.execute(tx);
      const incidents = await tx
        .selectFrom('incidents')
        .select(['id', 'number', 'title', 'severity', 'status', 'started_at', 'resolved_at'])
        .where('monitor_id', '=', monitorId)
        .orderBy('started_at', 'desc')
        .limit(10)
        .execute();
      const checks = series.rows;
      const latencies = checks.filter((c) => c.outcome === 'up' && c.latency_ms !== null).map((c) => c.latency_ms!).sort((a, b) => a - b);
      const pct = (p: number) => (latencies.length ? latencies[Math.min(latencies.length - 1, Math.floor(p * latencies.length))]! : null);
      return {
        ...monitor,
        stats24h: {
          checks: checks.length,
          checksPassed: checks.length ? checks.filter((c) => c.outcome === 'up').length / checks.length : null,
          latencyP50Ms: pct(0.5),
          latencyP95Ms: pct(0.95),
        },
        recentChecks: checks.slice(0, 50),
        series: [...checks].reverse().map((c) => ({ at: c.checked_at, outcome: c.outcome, latencyMs: c.latency_ms })),
        incidents,
      };
    });
  }

  async update(orgId: string, userId: string, monitorId: string, input: z.infer<typeof updateMonitorSchema>, meta: RequestMeta) {
    if (!isUuid(monitorId)) throw notFound();
    return withTenant(this.db, orgId, async (tx) => {
      const existing = await tx.selectFrom('monitors').select(['type', 'target', 'config']).where('id', '=', monitorId).where('deleted_at', 'is', null).executeTakeFirst();
      if (!existing) throw notFound();
      if (input.secretHeaders && existing.type !== 'api') {
        throw new ProblemException(422, 'validation', 'Invalid request', 'Only API monitors can have secret headers.', [{ field: 'secretHeaders', message: 'is only for API monitors' }]);
      }
      let config: unknown;
      if (input.config) {
        const schema =
          existing.type === 'ssl' ? sslConfig : existing.type === 'dns' ? dnsConfig : existing.type === 'api' ? apiConfig : existing.type === 'heartbeat' ? heartbeatConfig : httpConfig;
        // Merge onto the saved settings; an explicit null removes a setting (e.g. clearing the keyword).
        const merged: Record<string, unknown> = { ...(existing.config as object), ...input.config };
        for (const key of Object.keys(merged)) if (merged[key] === null) delete merged[key];
        const parsed = schema.safeParse(merged);
        if (!parsed.success) {
          throw new ProblemException(422, 'validation', 'Invalid request', 'One or more fields are invalid.', parsed.error.issues.map((i) => ({ field: `config.${i.path.join('.')}`, message: i.message })));
        }
        config = parsed.data;
      }
      if (existing.type === 'api') {
        const effective = (config ?? existing.config) as { method?: string; headers?: Record<string, string> };
        await this.assertMethodAllowed(tx, existing.target, effective.method);
        if (input.secretHeaders) await this.replaceSecrets(tx, orgId, monitorId, input.secretHeaders, effective.headers ?? {});
      }
      // Heartbeats are evaluated every minute; their schedule is the period in config.
      if (existing.type === 'heartbeat') input = { ...input, intervalSeconds: undefined };
      if (input.intervalSeconds) {
        const limits = await this.planLimits(tx, orgId);
        if (input.intervalSeconds < limits.min_interval_seconds) {
          throw new ProblemException(422, 'plan-limit', 'Not available on your plan', `Your plan's shortest check interval is ${limits.min_interval_seconds / 60} minutes.`);
        }
      }
      await tx
        .updateTable('monitors')
        .set({
          ...(input.name ? { name: input.name } : {}),
          ...(input.intervalSeconds ? { interval_seconds: input.intervalSeconds } : {}),
          ...(input.criticality ? { criticality: input.criticality } : {}),
          ...(config ? { config: JSON.stringify(config) } : {}),
          updated_at: new Date(),
        })
        .where('id', '=', monitorId)
        .execute();
      // Never write secret values to the audit log: record which header names changed, nothing more.
      const { secretHeaders, ...rest } = input;
      await this.audit(tx, orgId, userId, 'monitor.update', monitorId, meta, { ...rest, ...(secretHeaders ? { secretHeaders: secretHeaders.map((h) => h.name) } : {}) });
      return this.getOne(tx, monitorId);
    });
  }

  async setEnabled(orgId: string, userId: string, monitorId: string, enabled: boolean, meta: RequestMeta) {
    if (!isUuid(monitorId)) throw notFound();
    return withTenant(this.db, orgId, async (tx) => {
      const updated = await tx
        .updateTable('monitors')
        .set({ enabled, updated_at: new Date(), ...(enabled ? { next_check_at: new Date() } : {}) })
        .where('id', '=', monitorId)
        .where('deleted_at', 'is', null)
        .executeTakeFirst();
      if (!updated.numUpdatedRows) throw notFound();
      await tx
        .updateTable('monitor_states')
        .set(enabled ? { state: 'pending', consecutive_failures: 0, consecutive_successes: 0, first_failure_at: null } : { state: 'paused' })
        .where('monitor_id', '=', monitorId)
        .execute();
      await this.audit(tx, orgId, userId, enabled ? 'monitor.resume' : 'monitor.pause', monitorId, meta, {});
      return this.getOne(tx, monitorId);
    });
  }

  /** Soft delete: the monitor stops and disappears; its history stays for reports. */
  async remove(orgId: string, userId: string, monitorId: string, meta: RequestMeta) {
    if (!isUuid(monitorId)) throw notFound();
    await withTenant(this.db, orgId, async (tx) => {
      const updated = await tx
        .updateTable('monitors')
        .set({ deleted_at: new Date(), enabled: false })
        .where('id', '=', monitorId)
        .where('deleted_at', 'is', null)
        .executeTakeFirst();
      if (!updated.numUpdatedRows) throw notFound();
      // An open incident for a service that no longer exists can never recover
      // on its own; close it, and say why on its timeline.
      const closed = await tx
        .updateTable('incidents')
        .set({ status: 'resolved', resolved_at: new Date(), resolved_by: userId })
        .where('monitor_id', '=', monitorId)
        .where('status', '<>', 'resolved')
        .returning('id')
        .execute();
      for (const incident of closed) {
        await tx
          .insertInto('incident_events')
          .values({
            id: randomUUID(), organisation_id: orgId, incident_id: incident.id, type: 'resolved', actor_id: userId,
            details: JSON.stringify({ automatic: false, reason: 'monitor-deleted' }),
          })
          .execute();
      }
      await tx.updateTable('monitor_states').set({ open_incident_id: null }).where('monitor_id', '=', monitorId).execute();
      await this.audit(tx, orgId, userId, 'monitor.delete', monitorId, meta, { incidentsClosed: closed.length });
    });
  }

  /** The ping token is a credential (anyone with it can report the job's health), so only admins read it. */
  async heartbeat(orgId: string, monitorId: string) {
    if (!isUuid(monitorId)) throw notFound();
    return withTenant(this.db, orgId, async (tx) => {
      const row = await tx
        .selectFrom('heartbeats as h')
        .innerJoin('monitors as m', 'm.id', 'h.monitor_id')
        .select(['h.token', 'h.last_ping_at', 'h.last_fail_at', 'h.ping_count'])
        .where('h.monitor_id', '=', monitorId)
        .where('m.deleted_at', 'is', null)
        .executeTakeFirst();
      if (!row) throw notFound();
      return { token: row.token, pingPath: `/v1/heartbeat/${row.token}`, lastPingAt: row.last_ping_at, lastFailAt: row.last_fail_at, pingCount: Number(row.ping_count) };
    });
  }

  /** Replaces the ping token; the old URL stops working at once. */
  async rotateHeartbeat(orgId: string, userId: string, monitorId: string, meta: RequestMeta) {
    if (!isUuid(monitorId)) throw notFound();
    await withTenant(this.db, orgId, async (tx) => {
      const row = await tx
        .updateTable('heartbeats')
        .set({ token: newHeartbeatToken() })
        .where('monitor_id', '=', monitorId)
        .where((eb) => eb.exists(eb.selectFrom('monitors').select('id').where('id', '=', monitorId).where('deleted_at', 'is', null)))
        .returning('monitor_id')
        .executeTakeFirst();
      if (!row) throw notFound();
      await this.audit(tx, orgId, userId, 'monitor.heartbeat_rotate', monitorId, meta, {});
    });
    return this.heartbeat(orgId, monitorId);
  }

  async overview(orgId: string) {
    return withTenant(this.db, orgId, async (tx) => {
      const states = await tx
        .selectFrom('monitors as m')
        .leftJoin('monitor_states as s', 's.monitor_id', 'm.id')
        .select(['s.state', (eb) => eb.fn.countAll<string>().as('count')])
        .where('m.deleted_at', 'is', null)
        .groupBy('s.state')
        .execute();
      const byState: Record<string, number> = {};
      for (const row of states) byState[row.state ?? 'pending'] = Number(row.count);
      const openIncidents = await tx
        .selectFrom('incidents as i')
        .innerJoin('monitors as m', 'm.id', 'i.monitor_id')
        .select(['i.id', 'i.number', 'i.title', 'i.severity', 'i.status', 'i.started_at', 'm.name as monitorName'])
        .where('i.status', '<>', 'resolved')
        .orderBy('i.started_at', 'desc')
        .limit(10)
        .execute();
      const attention = await this.baseQuery(tx)
        .where('m.deleted_at', 'is', null)
        .where('s.state', 'in', ['down', 'suspected', 'recovering'])
        .orderBy('m.name')
        .limit(10)
        .execute();
      const total = Object.values(byState).reduce((a, b) => a + b, 0);
      return {
        monitors: {
          total,
          up: byState.up ?? 0,
          down: (byState.down ?? 0) + (byState.recovering ?? 0),
          degraded: byState.suspected ?? 0,
          pending: byState.pending ?? 0,
          paused: byState.paused ?? 0,
        },
        openIncidents,
        needsAttention: attention.map((r) => this.shape(r)),
      };
    });
  }

  private baseQuery(tx: Tx) {
    return tx
      .selectFrom('monitors as m')
      .leftJoin('monitor_states as s', 's.monitor_id', 'm.id')
      .select([
        'm.id', 'm.name', 'm.type', 'm.target', 'm.config', 'm.interval_seconds', 'm.criticality', 'm.enabled', 'm.created_at',
        's.state', 's.last_checked_at', 's.last_outcome', 's.last_status_code', 's.last_latency_ms', 's.last_failure_class', 's.last_detail', 's.open_incident_id',
      ]);
  }

  private async getOne(tx: Tx, monitorId: string) {
    const row = await this.baseQuery(tx).where('m.id', '=', monitorId).where('m.deleted_at', 'is', null).executeTakeFirst();
    if (!row) throw notFound();
    return { ...this.shape(row), ...(await this.extras(tx, [monitorId]))(monitorId) };
  }

  /** Secret header names (never values) and whether a maintenance window covers the monitor now. */
  private async extras(tx: Tx, monitorIds: string[]) {
    if (!monitorIds.length) return () => ({ secretHeaderNames: [] as string[], inMaintenance: false, heartbeat: null as null | { lastPingAt: Date | null; lastFailAt: Date | null; pingCount: number } });
    const beats = await tx.selectFrom('heartbeats').select(['monitor_id', 'last_ping_at', 'last_fail_at', 'ping_count']).where('monitor_id', 'in', monitorIds).execute();
    const secrets = await tx.selectFrom('monitor_secrets').select(['monitor_id', 'header_name']).where('monitor_id', 'in', monitorIds).orderBy('header_name').execute();
    const windows = await tx
      .selectFrom('maintenance_windows')
      .select('monitor_ids')
      .where('cancelled_at', 'is', null)
      .where('starts_at', '<=', new Date())
      .where('ends_at', '>', new Date())
      .execute();
    const allCovered = windows.some((w) => w.monitor_ids.length === 0);
    const covered = new Set(windows.flatMap((w) => w.monitor_ids));
    return (id: string) => ({
      secretHeaderNames: secrets.filter((s) => s.monitor_id === id).map((s) => s.header_name),
      inMaintenance: allCovered || covered.has(id),
      heartbeat: ((b) => (b ? { lastPingAt: b.last_ping_at, lastFailAt: b.last_fail_at, pingCount: Number(b.ping_count) } : null))(beats.find((b) => b.monitor_id === id)),
    });
  }

  private shape(r: Awaited<ReturnType<ReturnType<MonitorsService['baseQuery']>['executeTakeFirstOrThrow']>>) {
    return {
      id: r.id,
      name: r.name,
      type: r.type,
      target: r.target,
      config: r.config,
      intervalSeconds: r.interval_seconds,
      criticality: r.criticality,
      enabled: r.enabled,
      createdAt: r.created_at,
      status: r.state ?? 'pending',
      lastCheckedAt: r.last_checked_at,
      lastOutcome: r.last_outcome,
      lastStatusCode: r.last_status_code,
      lastLatencyMs: r.last_latency_ms,
      lastFailureClass: r.last_failure_class,
      lastMessage: r.last_detail,
      openIncidentId: r.open_incident_id,
    };
  }

  private async uptime24h(tx: Tx): Promise<Map<string, number>> {
    const rows = await sql<{ monitor_id: string; ratio: number }>`
      SELECT monitor_id, avg(CASE WHEN outcome = 'up' THEN 1.0 ELSE 0.0 END)::float AS ratio
      FROM (
        SELECT DISTINCT ON (monitor_id, scheduled_at) monitor_id, outcome
        FROM check_results
        WHERE checked_at > now() - interval '24 hours'
        ORDER BY monitor_id, scheduled_at, attempt DESC
      ) finals
      GROUP BY monitor_id`.execute(tx);
    return new Map(rows.rows.map((r) => [r.monitor_id, Number(r.ratio)]));
  }

  private async audit(tx: Tx, orgId: string, userId: string, action: string, monitorId: string, meta: RequestMeta, metadata: unknown) {
    await tx
      .insertInto('audit_events')
      .values({
        id: randomUUID(), organisation_id: orgId, actor_id: userId, actor_type: 'user', action,
        resource_type: 'monitor', resource_id: monitorId, ip: meta.ip, metadata: JSON.stringify(metadata),
      })
      .execute();
  }
}
