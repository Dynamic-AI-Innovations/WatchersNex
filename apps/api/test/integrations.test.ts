import { createHmac, randomBytes, randomUUID } from 'node:crypto';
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
import { PwnedPasswordsChecker } from '../src/identity/breach.js';
import { buildRequest, MAX_ATTEMPTS, Notifier, signPayload } from '../src/integrations/delivery.js';
import { MonitoringEngine } from '../src/monitoring/engine.js';
import { reachable, sloStatus } from '../src/reliability/reliability.service.js';
import { as, createUser, PASSWORD, TestUser } from './support/accounts.js';
import { Fixture, LOOPBACK_FIXTURE_ONLY, startFixture } from './support/fixture.js';

const KEY = randomBytes(32).toString('base64');
const BREACHED = 'password1234567';
const MIN = 60_000;
const DAY = 86_400_000;

describe('pure rules', () => {
  it('signs webhook bodies so receivers can verify them', () => {
    const value = signPayload('whsec_test', 1700000000, '{"a":1}');
    const expected = createHmac('sha256', 'whsec_test').update('1700000000.{"a":1}').digest('hex');
    expect(value).toBe(`t=1700000000,v1=${expected}`);
  });

  it('escapes customer text in Slack messages and builds a Teams adaptive card', () => {
    const notice = {
      event: 'incident.opened' as const, organisationId: randomUUID(), message: 'HTTP 503',
      incident: { id: randomUUID(), number: 7, title: '<script>&API is down', severity: 'sev1' as const, status: 'open' as const, startedAt: new Date().toISOString(), resolvedAt: null, url: 'https://app.test/i/7' },
    };
    const slack = JSON.parse(buildRequest('slack', notice).body);
    expect(slack.text).toContain('&lt;script&gt;&amp;API is down');
    expect(slack.text).toContain('<https://app.test/i/7|');
    const teams = JSON.parse(buildRequest('teams', notice).body);
    expect(teams.attachments[0].contentType).toBe('application/vnd.microsoft.card.adaptive');
    expect(teams.attachments[0].content.actions[0].url).toBe('https://app.test/i/7');
  });

  it('computes error budgets and burn rates', () => {
    const now = Date.now();
    const created = new Date(now - 60 * DAY);
    // 99.9% over 30 days allows 43.2 minutes. One 30-minute incident leaves 13.2.
    const past = sloStatus(99.9, 30, created, [{ started_at: new Date(now - 2 * DAY), resolved_at: new Date(now - 2 * DAY + 30 * MIN) }], now);
    expect(past.errorBudgetSeconds).toBe(2592);
    expect(past.downtimeSeconds).toBe(1800);
    expect(past.errorBudgetRemaining).toBeCloseTo(792 / 2592, 5);
    expect(past.status).toBe('healthy');
    expect(past.burnRate1h).toBe(0);
    // An outage running for the last 10 minutes burns fast.
    const burning = sloStatus(99.9, 30, created, [{ started_at: new Date(now - 10 * MIN), resolved_at: null }], now);
    expect(burning.burnRate1h).toBeCloseTo(166.67, 1);
    expect(burning.status).toBe('at-risk');
    const spent = sloStatus(99.9, 30, created, [{ started_at: new Date(now - 3 * DAY), resolved_at: new Date(now - 3 * DAY + 60 * MIN) }], now);
    expect(spent.status).toBe('exhausted');
    expect(sloStatus(99.9, 30, new Date(now), [], now).status).toBe('no-data');
  });

  it('walks dependency graphs without looping', () => {
    const g = new Map([['a', new Set(['b'])], ['b', new Set(['c'])], ['c', new Set(['a'])]]);
    expect([...reachable(g, 'a')].sort()).toEqual(['b', 'c']);
  });

  it('checks breached passwords by hash prefix only, and fails open', async () => {
    const calls: string[] = [];
    const sha1 = (await import('node:crypto')).createHash('sha1').update('hunter2hunter2').digest('hex').toUpperCase();
    const fakeFetch = (async (url: string) => {
      calls.push(url);
      return new Response(`${sha1.slice(5)}:42\r\n0000000000000000000000000000000000A:0\r\n`, { status: 200 });
    }) as unknown as typeof fetch;
    const checker = new PwnedPasswordsChecker(pino({ level: 'silent' }), fakeFetch);
    expect(await checker.isBreached('hunter2hunter2')).toBe(true);
    expect(calls[0]).toBe(`https://api.pwnedpasswords.com/range/${sha1.slice(0, 5)}`);
    expect(calls[0]).not.toContain('hunter2');
    expect(await checker.isBreached('something else entirely')).toBe(false);
    const down = new PwnedPasswordsChecker(pino({ level: 'silent' }), (async () => { throw new Error('offline'); }) as unknown as typeof fetch);
    expect(await down.isBreached('hunter2hunter2')).toBe(false);
  });
});

describe('API keys, alert channels, SLOs, reliability metrics, dependencies', () => {
  const url = inject('databaseUrl');
  const email = new InMemoryEmailSender();
  let app: INestApplication;
  let http: ReturnType<typeof request>;
  let admin: Pool;
  let db: Db;
  let engine: MonitoringEngine;
  let notifier: Notifier;
  let fixture: Fixture;
  let hook: Fixture;
  let owner: TestUser;
  let orgId: string;
  let base: string;

  const config = () =>
    loadConfig({ DATABASE_URL: url, LOG_LEVEL: 'silent', NODE_ENV: 'test', SESSION_COOKIE_SECURE: 'false', AUTH_RATE_LIMIT_PER_MINUTE: '1000', DATA_ENCRYPTION_KEY: KEY });
  const bearer = (key: string) => ({
    get: (path: string) => http.get(path).set('Authorization', `Bearer ${key}`),
    post: (path: string, body?: object) => http.post(path).set('Authorization', `Bearer ${key}`).send(body ?? {}),
  });
  const monitor = async (user: TestUser, org: string, name: string, criticality = 'standard') =>
    (await as(http, user).post(`/v1/orgs/${org}/monitors`, { type: 'http', name, target: fixture.url, intervalSeconds: 60, authorisationAttested: true, criticality }).expect(201)).body.id as string;
  const newOrg = async (user: TestUser, name: string) => (await as(http, user).post('/v1/orgs', { name, slug: `${name.toLowerCase().replace(/\W/g, '')}-${randomUUID().slice(0, 8)}` }).expect(201)).body.id as string;
  async function tick(monitorId: string) {
    await admin.query(`UPDATE monitors SET next_check_at = now() - interval '1 second' WHERE id = $1`, [monitorId]);
    await engine.tick();
  }
  async function member(role: 'admin' | 'operator' | 'viewer', label: string) {
    const user = await createUser(http, email, label);
    await as(http, owner).post(`${base}/invitations`, { email: user.email, role }).expect(201);
    const token = new URL(email.lastTo(user.email)!.link!).searchParams.get('token');
    await as(http, user).post('/v1/invitations/accept', { token }).expect(200);
    return user;
  }

  beforeAll(async () => {
    fixture = await startFixture();
    hook = await startFixture();
    app = await createApp(config(), {
      emailSender: email, monitorPolicy: LOOPBACK_FIXTURE_ONLY,
      breachChecker: { isBreached: async (p) => p === BREACHED },
    });
    await app.init();
    http = request(app.getHttpServer());
    admin = new Pool({ connectionString: url, max: 1 });
    db = createDb(url, 4).db;
    engine = new MonitoringEngine({
      db, email, logger: pino({ level: 'silent' }), region: 'test-region', appBaseUrl: 'https://app.test',
      policy: LOOPBACK_FIXTURE_ONLY, retryDelayMs: 0, box: new SecretBox(KEY),
    });
    notifier = new Notifier({ db, box: new SecretBox(KEY), logger: pino({ level: 'silent' }), policy: LOOPBACK_FIXTURE_ONLY, backoffSeconds: [0] });
    owner = await createUser(http, email, 'Integrator');
    orgId = await newOrg(owner, 'Integrations Co');
    base = `/v1/orgs/${orgId}`;
  });

  afterAll(async () => {
    await app.close();
    await db.destroy();
    await admin.end();
    await fixture.close();
    await hook.close();
  });

  it('refuses breached passwords at sign-up and on change', async () => {
    const res = await http.post('/v1/auth/register').send({ email: `breach-${randomUUID().slice(0, 8)}@example.test`, name: 'B', password: BREACHED }).expect(422);
    expect(res.body.errors[0].field).toBe('password');
    await as(http, owner).post('/v1/me/password', { currentPassword: PASSWORD, newPassword: BREACHED }).expect(422);
  });

  describe('API keys', () => {
    it('shows a key once, stores only its hash, and limits it to its role and organisation', async () => {
      const created = (await as(http, owner).post(`${base}/api-keys`, { name: 'CI read', role: 'viewer' }).expect(201)).body;
      expect(created.key).toMatch(/^wnx_[A-Za-z0-9_-]{40}$/);
      expect(created.prefix).toBe(created.key.slice(0, 12));
      const listed = (await as(http, owner).get(`${base}/api-keys`).expect(200)).body.items;
      expect(JSON.stringify(listed)).not.toContain(created.key);
      const stored = await admin.query(`SELECT token_hash FROM api_keys WHERE id = $1`, [created.id]);
      expect((stored.rows[0].token_hash as Buffer).includes(Buffer.from(created.key))).toBe(false);

      const key = bearer(created.key);
      await key.get(`${base}/monitors`).expect(200);
      await key.get(`${base}/slos`).expect(200);
      // Viewer: no writes, even though the creator is the owner.
      const refused = await key.post(`${base}/monitors`, { type: 'http', name: 'x', target: fixture.url, intervalSeconds: 60, authorisationAttested: true }).expect(403);
      expect(refused.body.detail).toContain("API key's role (viewer)");
      // Never on account, member or key management, whatever the role.
      expect((await key.get(`${base}/members`).expect(403)).body.type).toMatch(/api-key-not-allowed$/);
      await key.post(`${base}/api-keys`, { name: 'escalate', role: 'admin' }).expect(403);
      await key.get('/v1/me').expect(403);
      // Only its own organisation, even one its creator owns.
      const otherOrg = await newOrg(owner, 'Second Org');
      await key.get(`/v1/orgs/${otherOrg}/monitors`).expect(404);

      await as(http, owner).delete(`${base}/api-keys/${created.id}`).expect(204);
      await key.get(`${base}/monitors`).expect(401);
      await bearer('wnx_not-a-real-key').get(`${base}/monitors`).expect(401);
      await http.get(`${base}/monitors`).set('Authorization', 'Basic abc').expect(401);
    });

    it('acts with no CSRF token, and never with more than its creator now has', async () => {
      const lead = await member('admin', 'Lead');
      const created = (await as(http, lead).post(`${base}/api-keys`, { name: 'Deploys', role: 'admin', expiresInDays: 30 }).expect(201)).body;
      const key = bearer(created.key);
      const window = { name: 'Deploy', startsAt: new Date().toISOString(), endsAt: new Date(Date.now() + 600_000).toISOString() };
      await key.post(`${base}/maintenance-windows`, window).expect(201);

      await as(http, owner).patch(`${base}/members/${lead.id}`, { role: 'viewer' }).expect(200);
      await key.post(`${base}/maintenance-windows`, window).expect(403);

      // A viewer can't mint keys at all; an admin can't mint an owner-level key (no such role).
      await as(http, lead).post(`${base}/api-keys`, { name: 'x' }).expect(403);
      await as(http, owner).post(`${base}/api-keys`, { name: 'x', role: 'owner' }).expect(422);
    });

    it('stops working when its organisation is deleted', async () => {
      const org = await newOrg(owner, 'Temp Org');
      const created = (await as(http, owner).post(`/v1/orgs/${org}/api-keys`, { name: 'temp' }).expect(201)).body;
      await bearer(created.key).get(`/v1/orgs/${org}/monitors`).expect(200);
      await as(http, owner).delete(`/v1/orgs/${org}`).send({ confirmName: 'Temp Org' }).expect(204);
      await bearer(created.key).get(`/v1/orgs/${org}/monitors`).expect(401);
    });
  });

  describe('alert channels', () => {
    it('keeps URLs and signing secrets encrypted and out of responses', async () => {
      const created = (await as(http, owner).post(`${base}/channels`, { name: 'Ops webhook', type: 'webhook', url: `${hook.url}hooks/abcdef123` }).expect(201)).body;
      expect(created.signingSecret).toMatch(/^whsec_/);
      expect(created.urlHint).toBe(`127.0.0.1:${hook.port}/…f123`);
      const listed = JSON.stringify((await as(http, owner).get(`${base}/channels`).expect(200)).body);
      expect(listed).not.toContain('abcdef123');
      expect(listed).not.toContain(created.signingSecret);
      const row = await admin.query(`SELECT url_ciphertext, signing_secret_ciphertext FROM notification_channels WHERE id = $1`, [created.id]);
      expect((row.rows[0].url_ciphertext as Buffer).includes(Buffer.from('abcdef123'))).toBe(false);
      const audit = await admin.query(`SELECT metadata::text AS m FROM audit_events WHERE resource_id = $1`, [created.id]);
      expect(audit.rows.map((r) => r.m).join()).not.toContain('abcdef123');

      // A signed test delivery the receiver can verify.
      const test = (await as(http, owner).post(`${base}/channels/${created.id}/test`).expect(200)).body;
      expect(test).toMatchObject({ ok: true, statusCode: 200 });
      const h = hook.last!.headers;
      expect(h['x-watchersnex-event']).toBe('test');
      const [t, v1] = String(h['x-watchersnex-signature']).split(',').map((p) => p.split('=')[1]);
      expect(v1).toBe(createHmac('sha256', created.signingSecret).update(`${t}.${hook.last!.body}`).digest('hex'));

      // Rotation returns a new secret once; the old one no longer verifies.
      const rotated = (await as(http, owner).post(`${base}/channels/${created.id}/rotate-secret`).expect(200)).body;
      expect(rotated.signingSecret).not.toBe(created.signingSecret);
      await as(http, owner).post(`${base}/channels/${created.id}/test`).expect(200);
      const [t2, v2] = String(hook.last!.headers['x-watchersnex-signature']).split(',').map((p) => p.split('=')[1]);
      expect(v2).toBe(createHmac('sha256', rotated.signingSecret).update(`${t2}.${hook.last!.body}`).digest('hex'));
    });

    it('accepts only real Slack and Teams webhook addresses, and only for admins', async () => {
      await as(http, owner).post(`${base}/channels`, { name: 'S', type: 'slack', url: 'https://example.com/services/x' }).expect(422);
      await as(http, owner).post(`${base}/channels`, { name: 'S', type: 'slack', url: 'https://hooks.slack.com.evil.net/services/x' }).expect(422);
      await as(http, owner).post(`${base}/channels`, { name: 'T', type: 'teams', url: 'https://teams.example.com/hook' }).expect(422);
      await as(http, owner).post(`${base}/channels`, { name: 'W', type: 'webhook', url: 'ftp://example.com/x' }).expect(422);
      const slack = (await as(http, owner).post(`${base}/channels`, { name: 'Slack', type: 'slack', url: 'https://hooks.slack.com/services/T000/B000/XXXXXXXX', enabled: false }).expect(201)).body;
      expect(slack).toMatchObject({ type: 'slack', signed: false, urlHint: 'hooks.slack.com/…XXXX' });
      const operator = await member('operator', 'Oncall');
      await as(http, operator).get(`${base}/channels`).expect(403);
      await as(http, operator).post(`${base}/channels`, { name: 'x', type: 'webhook', url: hook.url }).expect(403);
    });

    it('delivers incident events to matching channels and records them on the timeline', async () => {
      const org = await newOrg(owner, 'Alerting Org');
      const ch = (await as(http, owner).post(`/v1/orgs/${org}/channels`, { name: 'Sev1 only', type: 'webhook', url: hook.url, minSeverity: 'sev2' }).expect(201)).body;
      const low = await monitor(owner, org, 'Low service', 'low');
      const important = await monitor(owner, org, 'Checkout', 'standard');

      fixture.status = 503;
      const before = hook.hits;
      for (let i = 0; i < 3; i++) await tick(low);
      await notifier.tick();
      expect(hook.hits).toBe(before); // sev3 is below the channel's threshold

      for (let i = 0; i < 3; i++) await tick(important);
      expect(hook.hits).toBe(before); // queued, not sent inline by the check worker
      await notifier.tick();
      expect(hook.hits).toBe(before + 1);
      const payload = JSON.parse(hook.last!.body);
      expect(payload).toMatchObject({ event: 'incident.opened', service: { id: important, name: 'Checkout' }, incident: { severity: 'sev2', status: 'open' } });
      expect(payload.incident.url).toBe(`https://app.test/o/${org}/incidents/${payload.incident.id}`);
      const incident = (await as(http, owner).get(`/v1/orgs/${org}/incidents/${payload.incident.id}`).expect(200)).body;
      expect(incident.timeline.some((e: { type: string; details: { channel?: string; ok?: boolean } }) => e.type === 'notified' && e.details.channel === 'webhook' && e.details.ok)).toBe(true);

      fixture.status = 200;
      for (let i = 0; i < 3; i++) await tick(important);
      await notifier.tick();
      expect(JSON.parse(hook.last!.body).event).toBe('incident.resolved');
      const channel = (await as(http, owner).get(`/v1/orgs/${org}/channels`).expect(200)).body.items.find((c: { id: string }) => c.id === ch.id);
      expect(channel.lastDelivery.ok).toBe(true);
    });
  });

  describe('SLOs and reliability metrics', () => {
    it('reports error budgets from incident time, and validates targets', async () => {
      const org = await newOrg(owner, 'SLO Org');
      const api = await monitor(owner, org, 'Payments API');
      await admin.query(`UPDATE monitors SET created_at = now() - interval '40 days' WHERE id = $1`, [api]);
      await admin.query(
        `INSERT INTO incidents (id, organisation_id, number, monitor_id, title, severity, status, started_at, detected_at, acknowledged_at, resolved_at)
         VALUES ($1, $2, 1, $3, 'Payments API is down', 'sev2', 'resolved', now() - interval '2 days', now() - interval '2 days' + interval '1 minute',
                 now() - interval '2 days' + interval '3 minutes', now() - interval '2 days' + interval '10 minutes')`,
        [randomUUID(), org, api],
      );
      const slo = (await as(http, owner).post(`/v1/orgs/${org}/slos`, { monitorId: api, name: 'Payments availability', target: 99.9, windowDays: 30 }).expect(201)).body;
      expect(slo).toMatchObject({ target: 99.9, windowDays: 30, downtimeSeconds: 600, errorBudgetSeconds: 2592, errorBudgetRemainingSeconds: 1992, status: 'healthy' });
      expect(slo.availability).toBeCloseTo(1 - 600 / (30 * 86400), 6);

      await as(http, owner).post(`/v1/orgs/${org}/slos`, { monitorId: api, name: 'x', target: 100 }).expect(422);
      await as(http, owner).post(`/v1/orgs/${org}/slos`, { monitorId: api, name: 'x', target: 99.9999 }).expect(422);
      await as(http, owner).post(`/v1/orgs/${org}/slos`, { monitorId: api, name: 'x', target: 99.9, windowDays: 14 }).expect(422);
      const foreign = await monitor(owner, orgId, 'Not in SLO Org');
      await as(http, owner).post(`/v1/orgs/${org}/slos`, { monitorId: foreign, name: 'x', target: 99 }).expect(422);

      const updated = (await as(http, owner).put(`/v1/orgs/${org}/slos/${slo.id}`, { monitorId: api, name: 'Payments', target: 99.99, windowDays: 30 }).expect(200)).body;
      expect(updated.status).toBe('exhausted'); // 99.99% allows 4.3 minutes; 10 were used

      const metrics = (await as(http, owner).get(`/v1/orgs/${org}/reliability?days=30`).expect(200)).body;
      expect(metrics).toMatchObject({ incidents: 1, open: 0, mttdSeconds: 60, mttaSeconds: 120, mttrSeconds: 600, bySeverity: { sev2: 1 } });
      expect(metrics.weeks.length).toBeGreaterThanOrEqual(4);
      await as(http, owner).get(`/v1/orgs/${org}/reliability?days=400`).expect(422);

      await as(http, owner).delete(`/v1/orgs/${org}/slos/${slo.id}`).expect(204);
      expect((await as(http, owner).get(`/v1/orgs/${org}/slos`).expect(200)).body.items).toEqual([]);
    });
  });

  describe('dependencies', () => {
    it('records dependencies, refuses loops, and shows the impact of failures', async () => {
      const org = await newOrg(owner, 'Deps Org');
      const web = await monitor(owner, org, 'Website');
      const api = await monitor(owner, org, 'API');
      const dbm = await monitor(owner, org, 'Database');
      const d = `/v1/orgs/${org}/dependencies`;
      await as(http, owner).post(d, { monitorId: web, dependsOnId: api }).expect(201);
      await as(http, owner).post(d, { monitorId: api, dependsOnId: dbm }).expect(201);
      await as(http, owner).post(d, { monitorId: api, dependsOnId: dbm }).expect(201); // idempotent
      const loop = await as(http, owner).post(d, { monitorId: dbm, dependsOnId: web }).expect(422);
      expect(loop.body.type).toMatch(/dependency-cycle$/);
      await as(http, owner).post(d, { monitorId: web, dependsOnId: web }).expect(422);
      const foreign = await monitor(owner, orgId, 'Elsewhere');
      await as(http, owner).post(d, { monitorId: web, dependsOnId: foreign }).expect(422);

      await admin.query(`INSERT INTO monitor_states (monitor_id, organisation_id, state) VALUES ($1, $2, 'down')
                         ON CONFLICT (monitor_id) DO UPDATE SET state = 'down'`, [dbm, org]);
      const graph = (await as(http, owner).get(d).expect(200)).body;
      expect(graph.edges).toHaveLength(2);
      const node = (id: string) => graph.nodes.find((n: { id: string }) => n.id === id);
      expect(node(web).impactedBy).toEqual([dbm]);
      expect(node(api).impactedBy).toEqual([dbm]);
      expect([...node(dbm).affects].sort()).toEqual([web, api].sort());

      const viewer = await member('viewer', 'Watcher');
      await as(http, viewer).get(`${base}/dependencies`).expect(200);
      await as(http, viewer).post(`${base}/dependencies`, { monitorId: web, dependsOnId: api }).expect(403);

      await as(http, owner).delete(`${d}/${web}/${api}`).expect(204);
      await as(http, owner).delete(`${d}/${web}/${api}`).expect(404);
    });
  });
});
