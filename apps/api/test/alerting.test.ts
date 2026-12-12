import { randomBytes, randomUUID } from 'node:crypto';
import type { INestApplication } from '@nestjs/common';
import pino from 'pino';
import { Pool } from 'pg';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { createApp } from '../src/app.factory.js';
import { SecretBox } from '../src/common/secret-box.js';
import { loadConfig } from '../src/config/config.js';
import { createDb, Db } from '../src/db/database.js';
import { InMemoryEmailSender } from '../src/email/email.js';
import { buildRequest, MAX_ATTEMPTS, noticeSeverity, Notifier } from '../src/integrations/delivery.js';
import { evaluateHeartbeat, MonitoringEngine } from '../src/monitoring/engine.js';
import { SloAlerter } from '../src/reliability/slo-alerts.js';
import { HOUR, nextAlertState } from '../src/reliability/slo-math.js';
import { as, createUser, TestUser } from './support/accounts.js';
import { Fixture, LOOPBACK_FIXTURE_ONLY, startFixture } from './support/fixture.js';

const KEY = randomBytes(32).toString('base64');
const MIN = 60_000;

describe('alerting rules (pure)', () => {
  it('raises an SLO alert once per worsening, and clears a fast burn only after it settles', () => {
    const now = Date.now();
    const healthy = { burnRate1h: 0, errorBudgetRemainingSeconds: 1000, status: 'healthy' };
    const burning = { burnRate1h: 20, errorBudgetRemainingSeconds: 1000, status: 'at-risk' };
    const spent = { burnRate1h: 20, errorBudgetRemainingSeconds: -5, status: 'exhausted' };
    expect(nextAlertState('ok', null, healthy, now)).toEqual({ state: 'ok', alert: false });
    expect(nextAlertState('ok', null, burning, now)).toEqual({ state: 'fast-burn', alert: true });
    expect(nextAlertState('fast-burn', new Date(now - MIN), burning, now)).toEqual({ state: 'fast-burn', alert: false });
    // Burn rate back to normal, but raised only a minute ago: hold, so one bad hour alerts once.
    expect(nextAlertState('fast-burn', new Date(now - MIN), healthy, now)).toEqual({ state: 'fast-burn', alert: false });
    expect(nextAlertState('fast-burn', new Date(now - HOUR - MIN), healthy, now)).toEqual({ state: 'ok', alert: false });
    expect(nextAlertState('fast-burn', new Date(now - MIN), spent, now)).toEqual({ state: 'exhausted', alert: true });
    expect(nextAlertState('exhausted', new Date(now - MIN), spent, now)).toEqual({ state: 'exhausted', alert: false });
    expect(nextAlertState('exhausted', new Date(now - MIN), healthy, now)).toEqual({ state: 'ok', alert: false });
    expect(nextAlertState('ok', null, { ...burning, status: 'no-data' }, now)).toEqual({ state: 'ok', alert: false });
  });

  it('judges heartbeats by the last ping, period and grace', () => {
    const now = new Date();
    const ago = (ms: number) => new Date(now.getTime() - ms);
    expect(evaluateHeartbeat({ last_ping_at: null, last_fail_at: null, created_at: ago(MIN) }, 3600, 300, now).outcome).toBe('up');
    const never = evaluateHeartbeat({ last_ping_at: null, last_fail_at: null, created_at: ago(66 * MIN) }, 3600, 300, now);
    expect(never).toMatchObject({ outcome: 'down', failureClass: 'missed' });
    expect(never.message).toContain('No ping received yet');
    expect(evaluateHeartbeat({ last_ping_at: ago(64 * MIN), last_fail_at: null, created_at: ago(DAY()) }, 3600, 300, now).outcome).toBe('up');
    const late = evaluateHeartbeat({ last_ping_at: ago(66 * MIN), last_fail_at: null, created_at: ago(DAY()) }, 3600, 300, now);
    expect(late).toMatchObject({ outcome: 'down', failureClass: 'missed' });
    expect(late.message).toContain('Expected every 1 hour, with 5 minutes grace');
    expect(evaluateHeartbeat({ last_ping_at: ago(2 * MIN), last_fail_at: ago(MIN), created_at: ago(DAY()) }, 3600, 300, now)).toMatchObject({ outcome: 'down', failureClass: 'reported' });
    expect(evaluateHeartbeat({ last_ping_at: ago(MIN), last_fail_at: ago(2 * MIN), created_at: ago(DAY()) }, 3600, 300, now).outcome).toBe('up');
  });

  it('counts a severity change as the more severe of the two, and words each event', () => {
    const incident = { id: randomUUID(), number: 3, title: 'API is down', severity: 'sev4' as const, status: 'open' as const, startedAt: new Date().toISOString(), resolvedAt: null, url: 'https://app.test/i/3' };
    const changed = { event: 'incident.severity_changed' as const, organisationId: randomUUID(), incident, change: { from: 'sev1' as const, to: 'sev4' as const }, actor: { name: 'Ada' } };
    expect(noticeSeverity(changed)).toBe('sev1');
    expect(JSON.parse(buildRequest('slack', changed).body).text).toContain('severity changed from SEV1 to SEV4 by Ada');
    const ack = { ...changed, event: 'incident.acknowledged' as const, change: undefined };
    expect(JSON.parse(buildRequest('slack', ack).body).text).toContain('acknowledged by Ada');
    const slo = {
      event: 'slo.fast_burn' as const, organisationId: randomUUID(), service: { id: randomUUID(), name: 'Payments' },
      slo: { id: randomUUID(), name: 'Payments 99.9', target: 99.9, windowDays: 30, availability: 0.9995, errorBudgetRemaining: 0.4, burnRate1h: 166.67, url: 'https://app.test/slos' },
    };
    const teams = JSON.parse(buildRequest('teams', slo).body).attachments[0].content;
    expect(teams.body[0].text).toContain('fast burn, 166.67x');
    expect(teams.actions[0].url).toBe('https://app.test/slos');
    const hook = JSON.parse(buildRequest('webhook', slo, 'whsec_x', new Date(), 'delivery-1').body);
    expect(hook).toMatchObject({ id: 'delivery-1', event: 'slo.fast_burn', slo: { target: 99.9 }, incident: null });
  });
});

function DAY() {
  return 24 * 60 * MIN;
}

describe('notification queue, manual-action messages, SLO alerts and heartbeats', () => {
  const url = inject('databaseUrl');
  const email = new InMemoryEmailSender();
  let app: INestApplication;
  let http: ReturnType<typeof request>;
  let admin: Pool;
  let db: Db;
  let engine: MonitoringEngine;
  let notifier: Notifier;
  let alerter: SloAlerter;
  let fixture: Fixture;
  let hook: Fixture;
  let owner: TestUser;

  const config = () =>
    loadConfig({ DATABASE_URL: url, LOG_LEVEL: 'silent', NODE_ENV: 'test', SESSION_COOKIE_SECURE: 'false', AUTH_RATE_LIMIT_PER_MINUTE: '1000', DATA_ENCRYPTION_KEY: KEY });
  const newOrg = async (name: string) =>
    (await as(http, owner).post('/v1/orgs', { name, slug: `${name.toLowerCase().replace(/\W/g, '')}-${randomUUID().slice(0, 8)}` }).expect(201)).body.id as string;
  const monitor = async (org: string, name: string, criticality = 'standard') =>
    (await as(http, owner).post(`/v1/orgs/${org}/monitors`, { type: 'http', name, target: fixture.url, intervalSeconds: 60, authorisationAttested: true, criticality }).expect(201)).body.id as string;
  async function tick(monitorId: string) {
    await admin.query(`UPDATE monitors SET next_check_at = now() - interval '1 second' WHERE id = $1`, [monitorId]);
    await engine.tick();
  }
  const jobs = async (org: string) =>
    (await admin.query(`SELECT id, channel_id, event, status, attempts, payload FROM notification_jobs WHERE organisation_id = $1 ORDER BY created_at`, [org])).rows as {
      id: string; channel_id: string; event: string; status: string; attempts: number; payload: Record<string, unknown>;
    }[];
  const openIncident = async (org: string, monitorId: string) => {
    fixture.status = 503;
    for (let i = 0; i < 2; i++) await tick(monitorId);
    fixture.status = 200;
    const list = (await as(http, owner).get(`/v1/orgs/${org}/incidents?status=open`).expect(200)).body.items;
    return list.find((i: { monitorId: string }) => i.monitorId === monitorId).id as string;
  };

  beforeAll(async () => {
    fixture = await startFixture();
    hook = await startFixture();
    app = await createApp(config(), { emailSender: email, monitorPolicy: LOOPBACK_FIXTURE_ONLY });
    await app.init();
    http = request(app.getHttpServer());
    admin = new Pool({ connectionString: url, max: 1 });
    db = createDb(url, 4).db;
    const logger = pino({ level: 'silent' });
    engine = new MonitoringEngine({ db, email, logger, region: 'test-region', appBaseUrl: 'https://app.test', policy: LOOPBACK_FIXTURE_ONLY, retryDelayMs: 0, box: new SecretBox(KEY) });
    notifier = new Notifier({ db, box: new SecretBox(KEY), logger, policy: LOOPBACK_FIXTURE_ONLY, backoffSeconds: [0] });
    alerter = new SloAlerter({ db, logger, email, appBaseUrl: 'https://app.test' });
    // Earlier suites may leave jobs for receivers that no longer exist; settle them first.
    for (let i = 0; i < MAX_ATTEMPTS + 1; i++) await notifier.tick();
    owner = await createUser(http, email, 'Alerter');
  });

  afterAll(async () => {
    await app.close();
    await db.destroy();
    await admin.end();
    await fixture.close();
    await hook.close();
  });

  it('queues deliveries, retries failures with the same delivery ID, and records the outcome once', async () => {
    const org = await newOrg('Queue Org');
    const ch = (await as(http, owner).post(`/v1/orgs/${org}/channels`, { name: 'Ops hook', type: 'webhook', url: hook.url }).expect(201)).body;
    const svc = await monitor(org, 'Checkout');
    hook.status = 500;
    const hits = hook.hits;
    const incidentId = await openIncident(org, svc);

    const [job] = await jobs(org);
    expect(job).toMatchObject({ channel_id: ch.id, event: 'incident.opened', status: 'pending', attempts: 0 });
    expect(hook.hits).toBe(hits);

    await notifier.tick();
    expect(hook.hits).toBe(hits + 1);
    expect(hook.last!.headers['x-watchersnex-delivery']).toBe(job!.id);
    expect((await jobs(org))[0]).toMatchObject({ status: 'pending', attempts: 1 });
    let channel = (await as(http, owner).get(`/v1/orgs/${org}/channels`).expect(200)).body.items[0];
    expect(channel.lastDelivery).toMatchObject({ ok: false });
    expect(channel.lastDelivery.detail).toContain(`Retrying (attempt 1 of ${MAX_ATTEMPTS})`);
    let timeline = (await as(http, owner).get(`/v1/orgs/${org}/incidents/${incidentId}`).expect(200)).body.timeline;
    expect(timeline.filter((e: { type: string; details: { channel?: string } }) => e.type === 'notified' && e.details.channel === 'webhook')).toHaveLength(0);

    hook.status = 200;
    await notifier.tick();
    expect(hook.hits).toBe(hits + 2);
    expect(hook.last!.headers['x-watchersnex-delivery']).toBe(job!.id);
    expect((await jobs(org))[0]).toMatchObject({ status: 'delivered', attempts: 2 });
    channel = (await as(http, owner).get(`/v1/orgs/${org}/channels`).expect(200)).body.items[0];
    expect(channel.lastDelivery.ok).toBe(true);
    timeline = (await as(http, owner).get(`/v1/orgs/${org}/incidents/${incidentId}`).expect(200)).body.timeline;
    const notified = timeline.filter((e: { type: string; details: { channel?: string } }) => e.type === 'notified' && e.details.channel === 'webhook');
    expect(notified).toHaveLength(1);
    expect(notified[0].details).toMatchObject({ ok: true, event: 'opened', attempts: 2 });

    // A delivered job is never sent again.
    await notifier.tick();
    expect(hook.hits).toBe(hits + 2);
  });

  it('gives up after the last attempt, and cancels jobs for channels turned off', async () => {
    const org = await newOrg('Failing Org');
    const ch = (await as(http, owner).post(`/v1/orgs/${org}/channels`, { name: 'Broken', type: 'webhook', url: hook.url }).expect(201)).body;
    const svc = await monitor(org, 'Search');
    hook.status = 500;
    const incidentId = await openIncident(org, svc);
    for (let i = 0; i < MAX_ATTEMPTS + 2; i++) await notifier.tick();
    expect((await jobs(org))[0]).toMatchObject({ status: 'failed', attempts: MAX_ATTEMPTS });
    const timeline = (await as(http, owner).get(`/v1/orgs/${org}/incidents/${incidentId}`).expect(200)).body.timeline;
    const notified = timeline.find((e: { type: string; details: { channel?: string } }) => e.type === 'notified' && e.details.channel === 'webhook');
    expect(notified.details).toMatchObject({ ok: false, attempts: MAX_ATTEMPTS });

    hook.status = 200;
    await as(http, owner).post(`/v1/orgs/${org}/incidents/${incidentId}/resolve`).expect(201);
    await admin.query(`UPDATE notification_channels SET enabled = false WHERE id = $1`, [ch.id]);
    const hits = hook.hits;
    await notifier.tick();
    expect(hook.hits).toBe(hits);
    expect((await jobs(org)).at(-1)).toMatchObject({ event: 'incident.resolved', status: 'cancelled' });
  });

  it('tells channels about acknowledgements, severity changes and manual resolves, if they ask', async () => {
    const org = await newOrg('Updates Org');
    const updates = (await as(http, owner).post(`/v1/orgs/${org}/channels`, {
      name: 'Everything', type: 'webhook', url: hook.url, minSeverity: 'sev2', notifyOn: ['opened', 'resolved', 'updated'],
    }).expect(201)).body;
    const basic = (await as(http, owner).post(`/v1/orgs/${org}/channels`, { name: 'Basic', type: 'webhook', url: `${hook.url}basic` }).expect(201)).body;
    expect(updates.notifyOn).toEqual(['opened', 'resolved', 'updated']);
    await as(http, owner).post(`/v1/orgs/${org}/channels`, { name: 'Bad', type: 'webhook', url: hook.url, notifyOn: ['opened', 'paged'] }).expect(422);

    const svc = await monitor(org, 'Payments', 'critical');
    const incidentId = await openIncident(org, svc);
    await as(http, owner).post(`/v1/orgs/${org}/incidents/${incidentId}/acknowledge`).expect(201);
    // Downgraded below the channel's threshold: still told, because it was told about the sev1.
    await as(http, owner).patch(`/v1/orgs/${org}/incidents/${incidentId}`, { severity: 'sev4' }).expect(200);
    await as(http, owner).post(`/v1/orgs/${org}/incidents/${incidentId}/resolve`).expect(201);

    const all = await jobs(org);
    expect(all.filter((j) => j.channel_id === basic.id).map((j) => j.event)).toEqual(['incident.opened', 'incident.resolved']);
    const mine = all.filter((j) => j.channel_id === updates.id);
    expect(mine.map((j) => j.event)).toEqual(['incident.opened', 'incident.acknowledged', 'incident.severity_changed', 'incident.resolved']);
    expect(mine[1]!.payload).toMatchObject({ actor: { name: 'Alerter' }, incident: { status: 'acknowledged' } });
    expect(mine[2]!.payload).toMatchObject({ change: { from: 'sev1', to: 'sev4' } });
    expect(mine[3]!.payload).toMatchObject({ actor: { name: 'Alerter' }, incident: { status: 'resolved' } });

    hook.status = 200;
    for (let i = 0; i < 3; i++) await notifier.tick();
    expect((await jobs(org)).every((j) => j.status === 'delivered')).toBe(true);
    const timeline = (await as(http, owner).get(`/v1/orgs/${org}/incidents/${incidentId}`).expect(200)).body.timeline;
    const events = timeline.filter((e: { type: string; details: { name?: string } }) => e.type === 'notified' && e.details.name === 'Everything').map((e: { details: { event: string } }) => e.details.event);
    expect(events.sort()).toEqual(['acknowledged', 'opened', 'resolved', 'severity_changed']);
  });

  it('alerts on SLO fast burn and exhaustion once each, by email and channel', async () => {
    const org = await newOrg('Burn Org');
    const oncall = `slo-oncall-${randomUUID().slice(0, 8)}@example.test`;
    await as(http, owner).post(`/v1/orgs/${org}/alert-policies`, { name: 'SLO pager', notifyOn: ['slo'], externalEmails: [oncall] }).expect(201);
    const ch = (await as(http, owner).post(`/v1/orgs/${org}/channels`, { name: 'SLO room', type: 'webhook', url: hook.url, notifyOn: ['slo'] }).expect(201)).body;
    const svc = await monitor(org, 'Ledger', 'critical');
    await admin.query(`UPDATE monitors SET created_at = now() - interval '40 days' WHERE id = $1`, [svc]);
    const slo = (await as(http, owner).post(`/v1/orgs/${org}/slos`, { monitorId: svc, name: 'Ledger availability', target: 99.9, windowDays: 30 }).expect(201)).body;

    await alerter.tick();
    expect(email.sent.filter((m) => m.to === oncall)).toHaveLength(0);

    // An outage running for the last 10 minutes: burn rate about 167x.
    const incident = randomUUID();
    await admin.query(
      `INSERT INTO incidents (id, organisation_id, number, monitor_id, title, severity, status, started_at, detected_at)
       VALUES ($1, $2, 1, $3, 'Ledger is down', 'sev1', 'open', now() - interval '10 minutes', now() - interval '9 minutes')`,
      [incident, org, svc],
    );
    await alerter.tick();
    await alerter.tick();
    let mails = email.sent.filter((m) => m.to === oncall);
    expect(mails).toHaveLength(1);
    expect(mails[0]).toMatchObject({ kind: 'slo-alert', subject: '[SLO] Ledger availability: error budget burning fast' });
    expect(mails[0]!.text).toContain(`https://app.test/o/${org}/slos`);
    let queued = await jobs(org);
    expect(queued).toHaveLength(1);
    expect(queued[0]).toMatchObject({ channel_id: ch.id, event: 'slo.fast_burn', payload: { slo: { id: slo.id, target: 99.9 } } });

    // Long enough to use the whole 43-minute budget.
    await admin.query(`UPDATE incidents SET started_at = now() - interval '50 minutes' WHERE id = $1`, [incident]);
    await alerter.tick();
    await alerter.tick();
    mails = email.sent.filter((m) => m.to === oncall);
    expect(mails).toHaveLength(2);
    expect(mails[1]!.subject).toBe('[SLO] Ledger availability: error budget used up');
    queued = await jobs(org);
    expect(queued.map((j) => j.event)).toEqual(['slo.fast_burn', 'slo.exhausted']);
    const state = await admin.query(`SELECT alert_state FROM slos WHERE id = $1`, [slo.id]);
    expect(state.rows[0].alert_state).toBe('exhausted');

    hook.status = 200;
    await notifier.tick();
    expect((await jobs(org)).every((j) => j.status === 'delivered')).toBe(true);
    expect(JSON.parse(hook.last!.body).event).toMatch(/^slo\./);
  });

  it('runs heartbeat monitors from pings, with the ping token kept to admins', async () => {
    const org = await newOrg('Cron Org');
    const created = (await as(http, owner).post(`/v1/orgs/${org}/monitors`, {
      type: 'heartbeat', name: 'Nightly backup', criticality: 'critical', config: { periodSeconds: 3600, graceSeconds: 300 },
    }).expect(201)).body;
    expect(created).toMatchObject({ type: 'heartbeat', target: 'heartbeat', intervalSeconds: 60, heartbeat: { lastPingAt: null, pingCount: 0 } });
    await as(http, owner).post(`/v1/orgs/${org}/monitors`, { type: 'heartbeat', name: 'Bad', config: { periodSeconds: 10 } }).expect(422);
    await as(http, owner).post(`/v1/orgs/${org}/monitors`, { type: 'heartbeat', name: 'Bad', config: { periodSeconds: 60, graceSeconds: 0 } }).expect(422);

    const beat = (await as(http, owner).get(`/v1/orgs/${org}/monitors/${created.id}/heartbeat`).expect(200)).body;
    expect(beat.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(beat.pingPath).toBe(`/v1/heartbeat/${beat.token}`);
    const listed = JSON.stringify((await as(http, owner).get(`/v1/orgs/${org}/monitors`).expect(200)).body);
    expect(listed).not.toContain(beat.token);

    const viewer = await createUser(http, email, 'Viewer');
    await as(http, owner).post(`/v1/orgs/${org}/invitations`, { email: viewer.email, role: 'viewer' }).expect(201);
    const invite = new URL(email.lastTo(viewer.email)!.link!).searchParams.get('token');
    await as(http, viewer).post('/v1/invitations/accept', { token: invite }).expect(200);
    await as(http, viewer).get(`/v1/orgs/${org}/monitors/${created.id}/heartbeat`).expect(403);
    await as(http, viewer).get(`/v1/orgs/${org}/monitors/${created.id}`).expect(200);

    // Unknown and malformed tokens look the same.
    await http.get(`/v1/heartbeat/${'x'.repeat(43)}`).expect(404);
    await http.get('/v1/heartbeat/short').expect(404);

    // No ping within period + grace of creation: confirmed down after two checks.
    await admin.query(`UPDATE heartbeats SET created_at = now() - interval '2 hours' WHERE monitor_id = $1`, [created.id]);
    await tick(created.id);
    await tick(created.id);
    let svc = (await as(http, owner).get(`/v1/orgs/${org}/monitors/${created.id}`).expect(200)).body;
    expect(svc.status).toBe('down');
    expect(svc.lastFailureClass).toBe('missed');
    expect(svc.openIncidentId).toBeTruthy();

    // A ping (no session, no CSRF) brings it back; it also makes the check due at once.
    await http.post(`/v1/heartbeat/${beat.token}`).send('backup finished').expect(200, { ok: true, recorded: 'success' });
    const due = await admin.query(`SELECT next_check_at <= now() AS due FROM monitors WHERE id = $1`, [created.id]);
    expect(due.rows[0].due).toBe(true);
    await engine.tick();
    await tick(created.id);
    svc = (await as(http, owner).get(`/v1/orgs/${org}/monitors/${created.id}`).expect(200)).body;
    expect(svc.status).toBe('up');
    expect(svc.heartbeat.pingCount).toBe(1);

    // The job reports its own failure.
    await http.get(`/v1/heartbeat/${beat.token}/fail`).expect(200, { ok: true, recorded: 'failure' });
    await engine.tick();
    await tick(created.id);
    svc = (await as(http, owner).get(`/v1/orgs/${org}/monitors/${created.id}`).expect(200)).body;
    expect(svc.status).toBe('down');
    expect(svc.lastFailureClass).toBe('reported');

    // Rotation retires the old URL at once; pausing stops pings being accepted.
    const rotated = (await as(http, owner).post(`/v1/orgs/${org}/monitors/${created.id}/heartbeat/rotate`).expect(201)).body;
    expect(rotated.token).not.toBe(beat.token);
    await http.get(`/v1/heartbeat/${beat.token}`).expect(404);
    await http.get(`/v1/heartbeat/${rotated.token}`).expect(200);
    await as(http, owner).post(`/v1/orgs/${org}/monitors/${created.id}/pause`).expect(201);
    await http.get(`/v1/heartbeat/${rotated.token}`).expect(404);

    // Period and grace can be edited; the check interval stays one minute.
    const edited = (await as(http, owner).patch(`/v1/orgs/${org}/monitors/${created.id}`, { config: { periodSeconds: 86400 }, intervalSeconds: 600 }).expect(200)).body;
    expect(edited.config).toEqual({ periodSeconds: 86400, graceSeconds: 300 });
    expect(edited.intervalSeconds).toBe(60);
  });

  it('keeps queued jobs and heartbeats inside their organisation', async () => {
    const other = await newOrg('Other Org');
    const client = await admin.connect();
    try {
      await client.query('BEGIN');
      await client.query('SET LOCAL ROLE wnx_app');
      await client.query(`SELECT set_config('app.current_org', $1, true)`, [other]);
      const seen = await client.query(`SELECT (SELECT count(*) FROM notification_jobs) AS jobs, (SELECT count(*) FROM heartbeats) AS beats`);
      expect(seen.rows[0]).toEqual({ jobs: '0', beats: '0' });
      await expect(client.query(`SELECT wnx_purge_notification_jobs(30)`)).resolves.toBeDefined();
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
    const total = await admin.query(`SELECT count(*)::int AS n FROM notification_jobs`);
    expect(total.rows[0].n).toBeGreaterThan(0);
  });
});
