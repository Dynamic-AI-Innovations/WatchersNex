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
import { runHttpCheck } from '../src/monitoring/checks.js';
import { hostCovered } from '../src/monitoring/domains.service.js';
import { MonitoringEngine } from '../src/monitoring/engine.js';
import { publicStatus } from '../src/monitoring/status-pages.service.js';
import { PUBLIC_ONLY } from '../src/monitoring/ssrf.js';
import { as, createUser, TestUser } from './support/accounts.js';
import { Fixture, LOOPBACK_FIXTURE_ONLY, startFixture } from './support/fixture.js';

const KEY = randomBytes(32).toString('base64');

describe('pure rules', () => {
  it('covers a verified domain and its subdomains only', () => {
    expect(hostCovered('example.com', ['example.com'])).toBe(true);
    expect(hostCovered('api.eu.example.com', ['example.com'])).toBe(true);
    expect(hostCovered('notexample.com', ['example.com'])).toBe(false);
    expect(hostCovered('example.com.evil.net', ['example.com'])).toBe(false);
  });

  it('maps internal states to the five public words', () => {
    expect([publicStatus('up', false), publicStatus('suspected', false), publicStatus('down', false), publicStatus('down', true), publicStatus('pending', false)])
      .toEqual(['operational', 'degraded', 'outage', 'maintenance', 'unknown']);
  });

  it('sends the configured method, headers and body, and never follows a redirect for POST', async () => {
    const fixture = await startFixture();
    try {
      const up = await runHttpCheck(fixture.url, { method: 'POST', headers: { 'X-Trace': 'abc' }, body: '{"ping":true}' }, LOOPBACK_FIXTURE_ONLY);
      expect(up.outcome).toBe('up');
      expect(fixture.last).toMatchObject({ method: 'POST', body: '{"ping":true}' });
      expect(fixture.last!.headers['x-trace']).toBe('abc');
      expect(fixture.last!.headers['content-type']).toBe('application/json');

      fixture.redirectTo = 'http://127.0.0.1:1/elsewhere';
      const redirected = await runHttpCheck(fixture.url, { method: 'POST', body: '{}', expectedStatus: { min: 200, max: 299 } }, LOOPBACK_FIXTURE_ONLY);
      expect(redirected).toMatchObject({ outcome: 'down', statusCode: 302 });
    } finally {
      await fixture.close();
    }
  });
});

describe('domains, secrets, maintenance, status pages, organisation deletion', () => {
  const url = inject('databaseUrl');
  const email = new InMemoryEmailSender();
  const txt = new Map<string, string[][]>();
  let app: INestApplication;
  let publicApp: INestApplication;
  let http: ReturnType<typeof request>;
  let publicHttp: ReturnType<typeof request>;
  let admin: Pool;
  let db: Db;
  let engine: MonitoringEngine;
  let fixture: Fixture;
  let owner: TestUser;
  let orgId: string;
  let base: string;

  const config = () =>
    loadConfig({ DATABASE_URL: url, LOG_LEVEL: 'silent', NODE_ENV: 'test', SESSION_COOKIE_SECURE: 'false', AUTH_RATE_LIMIT_PER_MINUTE: '1000', DATA_ENCRYPTION_KEY: KEY });

  async function tick(monitorId: string) {
    await admin.query(`UPDATE monitors SET next_check_at = now() - interval '1 second' WHERE id = $1`, [monitorId]);
    await engine.tick();
  }

  beforeAll(async () => {
    fixture = await startFixture();
    const domainLookup = async (name: string) => {
      const records = txt.get(name);
      if (!records) throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
      return records;
    };
    app = await createApp(config(), { emailSender: email, monitorPolicy: LOOPBACK_FIXTURE_ONLY, domainLookup });
    await app.init();
    http = request(app.getHttpServer());
    // A second app with the production SSRF policy, for public-internet targets.
    publicApp = await createApp(config(), { emailSender: email, monitorPolicy: PUBLIC_ONLY, domainLookup });
    await publicApp.init();
    publicHttp = request(publicApp.getHttpServer());
    admin = new Pool({ connectionString: url, max: 1 });
    db = createDb(url, 4).db;
    engine = new MonitoringEngine({
      db, email, logger: pino({ level: 'silent' }), region: 'test-region', appBaseUrl: 'https://app.test',
      policy: LOOPBACK_FIXTURE_ONLY, retryDelayMs: 0, box: new SecretBox(KEY),
    });
    owner = await createUser(http, email, 'Ops');
    orgId = (await as(http, owner).post('/v1/orgs', { name: 'Ops Co', slug: `ops-${randomUUID().slice(0, 8)}` }).expect(201)).body.id;
    base = `/v1/orgs/${orgId}`;
  });

  afterAll(async () => {
    await app.close();
    await publicApp.close();
    await db.destroy();
    await admin.end();
    await fixture.close();
  });

  it('verifies a domain only when the TXT record matches', async () => {
    const added = (await as(http, owner).post(`${base}/domains`, { domain: 'Example.com.' }).expect(201)).body;
    expect(added).toMatchObject({ domain: 'example.com', verified: false, record: { type: 'TXT', name: '_watchersnex-verify.example.com' } });
    await as(http, owner).post(`${base}/domains/${added.id}/verify`).expect(422);
    // A failed check is still recorded, so the UI can say when it last looked.
    const afterFailure = (await as(http, owner).get(`${base}/domains`).expect(200)).body.items.find((d: { id: string }) => d.id === added.id);
    expect(afterFailure.lastCheckedAt).not.toBeNull();
    txt.set('_watchersnex-verify.example.com', [['wrong-value']]);
    await as(http, owner).post(`${base}/domains/${added.id}/verify`).expect(422);
    txt.set('_watchersnex-verify.example.com', [[added.record.value]]);
    const verified = (await as(http, owner).post(`${base}/domains/${added.id}/verify`).expect(200)).body;
    expect(verified.verified).toBe(true);
  });

  it('allows POST checks only to verified domains', async () => {
    const other = await createUser(publicHttp, email, 'Other');
    const otherOrg = (await as(publicHttp, other).post('/v1/orgs', { name: 'Other Co', slug: `oth-${randomUUID().slice(0, 8)}` }).expect(201)).body.id;
    const body = { type: 'api', name: 'Create order', target: 'https://example.com/api/orders', intervalSeconds: 60, authorisationAttested: true, config: { method: 'POST', body: '{}' } };
    const refused = await as(publicHttp, other).post(`/v1/orgs/${otherOrg}/monitors`, body).expect(422);
    expect(refused.body.type).toMatch(/domain-not-verified$/);
    // The owner's organisation verified example.com above.
    await as(publicHttp, owner).post(`${base}/monitors`, body).expect(201);
    await as(publicHttp, owner).post(`${base}/monitors`, { ...body, target: 'https://example.org/x' }).expect(422);
  });

  it('stores secret headers encrypted, never returns or logs them, and sends them at check time', async () => {
    const secret = `sk_live_${randomBytes(12).toString('hex')}`;
    const created = await as(http, owner)
      .post(`${base}/monitors`, {
        type: 'api', name: 'Private API', target: fixture.url, intervalSeconds: 60, authorisationAttested: true,
        config: { headers: { 'X-Client': 'watchersnex-test' } }, secretHeaders: [{ name: 'X-Api-Key', value: secret }],
      })
      .expect(201);
    expect(created.body.secretHeaderNames).toEqual(['X-Api-Key']);
    expect(JSON.stringify(created.body)).not.toContain(secret);

    const stored = await admin.query(`SELECT ciphertext FROM monitor_secrets WHERE monitor_id = $1`, [created.body.id]);
    expect(stored.rows).toHaveLength(1);
    expect((stored.rows[0].ciphertext as Buffer).includes(Buffer.from(secret))).toBe(false);
    const audit = await admin.query(`SELECT metadata::text AS m FROM audit_events WHERE resource_id = $1`, [created.body.id]);
    expect(audit.rows.map((r) => r.m).join()).not.toContain(secret);

    fixture.status = 200;
    await tick(created.body.id);
    expect(fixture.last!.headers['x-api-key']).toBe(secret);
    expect(fixture.last!.headers['x-client']).toBe('watchersnex-test');
    const results = await admin.query(`SELECT detail::text AS d FROM check_results WHERE monitor_id = $1`, [created.body.id]);
    expect(results.rows.map((r) => r.d).join()).not.toContain(secret);

    // Replacing secrets on update, audited by name only.
    const rotated = `sk_live_${randomBytes(12).toString('hex')}`;
    await as(http, owner).patch(`${base}/monitors/${created.body.id}`, { secretHeaders: [{ name: 'X-Api-Key', value: rotated }] }).expect(200);
    const audit2 = await admin.query(`SELECT metadata::text AS m FROM audit_events WHERE resource_id = $1`, [created.body.id]);
    expect(audit2.rows.map((r) => r.m).join()).not.toContain(rotated);
    await tick(created.body.id);
    expect(fixture.last!.headers['x-api-key']).toBe(rotated);

    await as(http, owner).post(`${base}/monitors`, { type: 'api', name: 'Bad', target: fixture.url, intervalSeconds: 60, authorisationAttested: true, config: { headers: { Host: 'evil' } } }).expect(422);
  });

  it('opens no incident during maintenance, and opens one once the window ends', async () => {
    const monitorId = (await as(http, owner).post(`${base}/monitors`, { type: 'http', name: 'Maint', target: fixture.url, intervalSeconds: 60, authorisationAttested: true }).expect(201)).body.id;
    const window = (
      await as(http, owner)
        .post(`${base}/maintenance-windows`, { name: 'Upgrade', startsAt: new Date().toISOString(), endsAt: new Date(Date.now() + 3_600_000).toISOString(), monitorIds: [monitorId] })
        .expect(201)
    ).body;
    expect(window.state).toBe('active');
    expect((await as(http, owner).get(`${base}/monitors/${monitorId}`).expect(200)).body.inMaintenance).toBe(true);

    fixture.status = 503;
    await tick(monitorId);
    await tick(monitorId);
    await tick(monitorId);
    let monitor = (await as(http, owner).get(`${base}/monitors/${monitorId}`).expect(200)).body;
    expect(monitor.openIncidentId).toBeNull();
    expect(monitor.status).toBe('suspected');

    await as(http, owner).post(`${base}/maintenance-windows/${window.id}/cancel`).expect(200);
    await tick(monitorId);
    monitor = (await as(http, owner).get(`${base}/monitors/${monitorId}`).expect(200)).body;
    expect(monitor.openIncidentId).toBeTruthy();
    fixture.status = 200;

    await as(http, owner).post(`${base}/maintenance-windows`, { name: 'Past', startsAt: '2020-01-01T00:00:00Z', endsAt: '2020-01-01T01:00:00Z' }).expect(422);
    await as(http, owner).post(`${base}/maintenance-windows`, { name: 'Too long', startsAt: new Date().toISOString(), endsAt: new Date(Date.now() + 8 * 86_400_000).toISOString() }).expect(422);
  });

  it('publishes a status page with names and status only', async () => {
    const monitorId = (await as(http, owner).post(`${base}/monitors`, { type: 'http', name: 'Public website', target: fixture.url, intervalSeconds: 60, authorisationAttested: true }).expect(201)).body.id;
    await tick(monitorId);
    const slug = `ops-status-${randomUUID().slice(0, 6)}`;
    const page = (await as(http, owner).post(`${base}/status-pages`, { slug, title: 'Ops Co status', monitorIds: [monitorId], published: false }).expect(201)).body;
    await http.get(`/v1/public/status/${slug}`).expect(404);

    await as(http, owner).put(`${base}/status-pages/${page.id}`, { slug, title: 'Ops Co status', monitorIds: [monitorId], published: true }).expect(200);
    const view = await http.get(`/v1/public/status/${slug}`).expect(200);
    expect(view.headers['cache-control']).toBe('public, max-age=30');
    expect(view.body).toMatchObject({ title: 'Ops Co status', overall: 'operational', services: [{ name: 'Public website', status: 'operational' }] });
    expect(view.body.services[0].days).toHaveLength(30);
    const text = JSON.stringify(view.body);
    expect(text).not.toContain('127.0.0.1');
    expect(text).not.toContain(monitorId);
    expect(text).not.toContain(orgId);

    await as(http, owner).post(`${base}/status-pages`, { slug, title: 'Duplicate' }).expect(409);
    const other = await createUser(http, email, 'Thief');
    const otherOrg = (await as(http, other).post('/v1/orgs', { name: 'Thief Co', slug: `thf-${randomUUID().slice(0, 8)}` }).expect(201)).body.id;
    await as(http, other).post(`/v1/orgs/${otherOrg}/status-pages`, { slug: `steal-${randomUUID().slice(0, 6)}`, title: 'x', monitorIds: [monitorId] }).expect(422);
  });

  it('deletes an organisation only with its exact name, stopping checks and freeing the address', async () => {
    const victim = await createUser(http, email, 'Leaver');
    const slug = `gone-${randomUUID().slice(0, 8)}`;
    const org = (await as(http, victim).post('/v1/orgs', { name: 'Gone Ltd', slug }).expect(201)).body.id;
    const monitorId = (await as(http, victim).post(`/v1/orgs/${org}/monitors`, { type: 'http', name: 'x', target: fixture.url, intervalSeconds: 60, authorisationAttested: true }).expect(201)).body.id;

    await as(http, victim).delete(`/v1/orgs/${org}`).send({ confirmName: 'Gone' }).expect(422);
    await as(http, victim).delete(`/v1/orgs/${org}`).send({ confirmName: 'Gone Ltd' }).expect(204);
    await as(http, victim).get(`/v1/orgs/${org}`).expect(404);
    expect((await as(http, victim).get('/v1/orgs').expect(200)).body.items).toEqual([]);
    const m = await admin.query(`SELECT enabled, deleted_at FROM monitors WHERE id = $1`, [monitorId]);
    expect(m.rows[0]).toMatchObject({ enabled: false });
    expect(m.rows[0].deleted_at).not.toBeNull();
    await as(http, victim).post('/v1/orgs', { name: 'Gone Ltd again', slug }).expect(201);
  });
});
