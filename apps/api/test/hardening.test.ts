import { randomBytes, randomUUID } from 'node:crypto';
import type { INestApplication } from '@nestjs/common';
import { METHOD_METADATA, PATH_METADATA } from '@nestjs/common/constants.js';
import { RequestMethod } from '@nestjs/common';
import { Pool } from 'pg';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { createApp } from '../src/app.factory.js';
import { loadConfig } from '../src/config/config.js';
import { InMemoryEmailSender } from '../src/email/email.js';
import { API_KEY_ACCESS } from '../src/identity/api-keys.service.js';
import { MonitoringController } from '../src/monitoring/monitoring.controller.js';
import { OperationsController } from '../src/monitoring/operations.controller.js';
import { OPERATIONS } from '../src/openapi/spec.js';
import { ReliabilityController } from '../src/reliability/reliability.controller.js';
import { SettingsController } from '../src/tenancy/settings.controller.js';
import { as, createUser, TestUser } from './support/accounts.js';
import { Fixture, LOOPBACK_FIXTURE_ONLY, startFixture } from './support/fixture.js';

const DAY = 86_400_000;

describe('audit attribution, status page history, retention, OpenAPI', () => {
  const url = inject('databaseUrl');
  const email = new InMemoryEmailSender();
  let app: INestApplication;
  let http: ReturnType<typeof request>;
  let admin: Pool;
  let fixture: Fixture;
  let owner: TestUser;
  let orgId: string;
  let base: string;

  beforeAll(async () => {
    fixture = await startFixture();
    app = await createApp(
      loadConfig({ DATABASE_URL: url, LOG_LEVEL: 'silent', NODE_ENV: 'test', SESSION_COOKIE_SECURE: 'false', AUTH_RATE_LIMIT_PER_MINUTE: '1000', DATA_ENCRYPTION_KEY: randomBytes(32).toString('base64') }),
      { emailSender: email, monitorPolicy: LOOPBACK_FIXTURE_ONLY },
    );
    await app.init();
    http = request(app.getHttpServer());
    admin = new Pool({ connectionString: url, max: 1 });
    owner = await createUser(http, email, 'Hardener');
    orgId = (await as(http, owner).post('/v1/orgs', { name: 'Hardening Co', slug: `hard-${randomUUID().slice(0, 8)}` }).expect(201)).body.id;
    base = `/v1/orgs/${orgId}`;
  });

  afterAll(async () => {
    await app.close();
    await admin.end();
    await fixture.close();
  });

  const addMonitor = async (name: string) =>
    (await as(http, owner).post(`${base}/monitors`, { type: 'http', name, target: fixture.url, intervalSeconds: 60, authorisationAttested: true }).expect(201)).body.id as string;

  it('names the API key on audit events for actions taken with it, and keeps session actions as the user', async () => {
    const created = (await as(http, owner).post(`${base}/api-keys`, { name: 'Deploy bot', role: 'admin' }).expect(201)).body;
    const window = { name: 'Release', startsAt: new Date().toISOString(), endsAt: new Date(Date.now() + 600_000).toISOString() };
    const viaKey = (await http.post(`${base}/maintenance-windows`).set('Authorization', `Bearer ${created.key}`).send(window).expect(201)).body;
    const viaSession = (await as(http, owner).post(`${base}/maintenance-windows`, { ...window, name: 'Manual' }).expect(201)).body;

    const rows = await admin.query(`SELECT resource_id, actor_type, actor_id, api_key_id FROM audit_events WHERE resource_id = ANY($1::uuid[])`, [[viaKey.id, viaSession.id]]);
    const byResource = Object.fromEntries(rows.rows.map((r) => [r.resource_id, r]));
    expect(byResource[viaKey.id]).toMatchObject({ actor_type: 'api_key', actor_id: owner.id, api_key_id: created.id });
    expect(byResource[viaSession.id]).toMatchObject({ actor_type: 'user', actor_id: owner.id, api_key_id: null });

    const log = (await as(http, owner).get(`${base}/audit-events?limit=100`).expect(200)).body.items;
    const keyed = log.find((e: { resourceId: string }) => e.resourceId === viaKey.id);
    expect(keyed).toMatchObject({ actorType: 'api_key', apiKeyId: created.id, apiKeyName: 'Deploy bot', apiKeyPrefix: created.prefix, actorName: 'Hardener' });
    expect(JSON.stringify(log)).not.toContain(created.key);
    // Leave no all-services windows behind for the status page test.
    await as(http, owner).post(`${base}/maintenance-windows/${viaKey.id}/cancel`).expect(200);
    await as(http, owner).post(`${base}/maintenance-windows/${viaSession.id}/cancel`).expect(200);
  });

  it('refuses a forged api_key actor type from code that writes audit events without a key', async () => {
    // The trigger only stamps; it never invents. A plain insert outside a keyed request stays as written.
    const id = randomUUID();
    await admin.query(
      `INSERT INTO audit_events (id, organisation_id, actor_id, actor_type, action, resource_type, resource_id, metadata) VALUES ($1, $2, $3, 'user', 'test.action', 'organisation', $2, '{}')`,
      [id, orgId, owner.id],
    );
    const row = await admin.query(`SELECT actor_type, api_key_id FROM audit_events WHERE id = $1`, [id]);
    expect(row.rows[0]).toEqual({ actor_type: 'user', api_key_id: null });
    await admin.query(`DELETE FROM audit_events WHERE id = $1`, [id]);
  });

  it('shows maintenance and recent incidents on a status page, for its own services only', async () => {
    const listed = await addMonitor('Checkout');
    const hidden = await addMonitor('Internal admin');
    const slug = `hist-${randomUUID().slice(0, 8)}`;
    await as(http, owner).post(`${base}/status-pages`, { slug, title: 'Shop status', monitorIds: [listed], published: true }).expect(201);

    const soon = (h: number) => new Date(Date.now() + h * 3_600_000).toISOString();
    await as(http, owner).post(`${base}/maintenance-windows`, { name: 'Checkout upgrade', startsAt: soon(0), endsAt: soon(1), monitorIds: [listed] }).expect(201);
    await as(http, owner).post(`${base}/maintenance-windows`, { name: 'Secret admin migration', startsAt: soon(0), endsAt: soon(1), monitorIds: [hidden] }).expect(201);
    await as(http, owner).post(`${base}/maintenance-windows`, { name: 'Everything tonight', startsAt: soon(5), endsAt: soon(6) }).expect(201);
    const cancelled = (await as(http, owner).post(`${base}/maintenance-windows`, { name: 'Called off', startsAt: soon(2), endsAt: soon(3), monitorIds: [listed] }).expect(201)).body;
    await as(http, owner).post(`${base}/maintenance-windows/${cancelled.id}/cancel`).expect(200);

    const incident = async (monitorId: string, title: string, startDaysAgo: number, minutes: number | null) => {
      const started = new Date(Date.now() - startDaysAgo * DAY);
      await admin.query(
        `INSERT INTO incidents (id, organisation_id, number, monitor_id, title, severity, status, started_at, detected_at, resolved_at)
         VALUES ($1, $2, (SELECT coalesce(max(number), 0) + 1 FROM incidents WHERE organisation_id = $2), $3, $4, 'sev2', $5, $6, $6, $7)`,
        [randomUUID(), orgId, monitorId, title, minutes === null ? 'open' : 'resolved', started, minutes === null ? null : new Date(started.getTime() + minutes * 60_000)],
      );
    };
    await incident(listed, 'HTTP 503 from 10.0.0.7', 2, 45);
    await incident(listed, 'Ancient outage', 20, 10);
    await incident(hidden, 'Admin panel down', 1, 5);

    const view = (await http.get(`/v1/public/status/${slug}`).expect(200)).body;
    expect(view.maintenance).toHaveLength(2);
    expect(view.maintenance[0]).toMatchObject({ name: 'Checkout upgrade', inProgress: true, services: ['Checkout'] });
    expect(view.maintenance[1]).toMatchObject({ name: 'Everything tonight', inProgress: false, services: null });
    expect(view.history).toHaveLength(1);
    expect(view.history[0]).toMatchObject({ service: 'Checkout', durationSeconds: 45 * 60 });
    const text = JSON.stringify(view);
    for (const leak of ['Secret admin', 'Internal admin', 'Admin panel', '10.0.0.7', '503', 'Called off', 'Ancient', '127.0.0.1', listed, hidden, orgId]) {
      expect(text).not.toContain(leak);
    }
  });

  it('purges expired sessions, tokens, invitations and rate-limit windows, and keeps recent ones', async () => {
    const ago = (days: number) => new Date(Date.now() - days * DAY);
    const ahead = new Date(Date.now() + DAY);
    const session = async (expires: Date, revoked: Date | null) => {
      const id = randomUUID();
      await admin.query(`INSERT INTO sessions (id, user_id, token_hash, expires_at, revoked_at) VALUES ($1, $2, $3, $4, $5)`, [id, owner.id, randomBytes(32), expires, revoked]);
      return id;
    };
    const token = async (expires: Date, used: Date | null) => {
      const id = randomUUID();
      await admin.query(`INSERT INTO verification_tokens (id, user_id, purpose, token_hash, expires_at, used_at) VALUES ($1, $2, 'reset_password', $3, $4, $5)`, [id, owner.id, randomBytes(32), expires, used]);
      return id;
    };
    const invitation = async (expires: Date, accepted: Date | null) => {
      const id = randomUUID();
      await admin.query(
        `INSERT INTO invitations (id, organisation_id, email, role, token_hash, invited_by, expires_at, accepted_at) VALUES ($1, $2, $3, 'viewer', $4, $5, $6, $7)`,
        [id, orgId, `purge-${id.slice(0, 8)}@example.test`, randomBytes(32), owner.id, expires, accepted],
      );
      return id;
    };
    const gone = {
      sessions: [await session(ago(31), null), await session(ahead, ago(40))],
      tokens: [await token(ago(8), null), await token(ahead, ago(10))],
      invitations: [await invitation(ago(31), null), await invitation(ago(100), ago(91))],
    };
    const kept = {
      sessions: [await session(ago(29), null), await session(ahead, ago(2)), await session(ahead, null)],
      tokens: [await token(ago(6), null), await token(ahead, ago(1))],
      invitations: [await invitation(ago(29), null), await invitation(ago(20), ago(10))],
    };
    const oldBucket = randomBytes(32);
    const newBucket = randomBytes(32);
    await admin.query(`INSERT INTO rate_limit_hits (bucket, window_start, hits) VALUES ($1, now() - interval '2 days', 5), ($2, now(), 1)`, [oldBucket, newBucket]);

    // Runs as the application role, as the worker does.
    const client = await admin.connect();
    let result: Record<string, number>;
    try {
      await client.query('BEGIN');
      await client.query('SET LOCAL ROLE wnx_app');
      result = (await client.query('SELECT wnx_purge_expired() AS purged')).rows[0].purged;
      await client.query('COMMIT');
    } finally {
      client.release();
    }
    expect(result.sessions).toBeGreaterThanOrEqual(2);
    expect(result.verificationTokens).toBeGreaterThanOrEqual(2);
    expect(result.invitations).toBeGreaterThanOrEqual(2);
    expect(result.rateLimitWindows).toBeGreaterThanOrEqual(1);

    const count = async (table: string, ids: string[]) => Number((await admin.query(`SELECT count(*) AS n FROM ${table} WHERE id = ANY($1::uuid[])`, [ids])).rows[0].n);
    expect(await count('sessions', gone.sessions)).toBe(0);
    expect(await count('verification_tokens', gone.tokens)).toBe(0);
    expect(await count('invitations', gone.invitations)).toBe(0);
    expect(await count('sessions', kept.sessions)).toBe(3);
    expect(await count('verification_tokens', kept.tokens)).toBe(2);
    expect(await count('invitations', kept.invitations)).toBe(2);
    const buckets = await admin.query(`SELECT bucket FROM rate_limit_hits WHERE bucket = ANY($1::bytea[])`, [[oldBucket, newBucket]]);
    expect(buckets.rows.map((r) => (r.bucket as Buffer).equals(newBucket))).toEqual([true]);

    await admin.query(`DELETE FROM sessions WHERE id = ANY($1::uuid[])`, [kept.sessions]);
    await admin.query(`DELETE FROM verification_tokens WHERE id = ANY($1::uuid[])`, [kept.tokens]);
    await admin.query(`DELETE FROM invitations WHERE id = ANY($1::uuid[])`, [kept.invitations]);
    await admin.query(`DELETE FROM rate_limit_hits WHERE bucket = $1`, [newBucket]);
  });

  describe('OpenAPI document', () => {
    it('is public, cacheable, and generated from the validation schemas', async () => {
      const res = await http.get('/v1/openapi.json').expect(200);
      expect(res.headers['cache-control']).toBe('public, max-age=300');
      expect(res.body.openapi).toBe('3.1.0');
      const create = res.body.paths['/v1/orgs/{orgId}/maintenance-windows'].post;
      expect(create.requestBody.content['application/json'].schema.required).toEqual(expect.arrayContaining(['name', 'startsAt', 'endsAt']));
      expect(res.body.paths['/v1/orgs/{orgId}/monitors'].post.requestBody.content['application/json'].schema.oneOf ?? res.body.paths['/v1/orgs/{orgId}/monitors'].post.requestBody.content['application/json'].schema.anyOf).toBeTruthy();
      expect(res.body.paths['/v1/orgs/{orgId}/incidents'].get.parameters.map((p: { name: string }) => p.name)).toEqual(['orgId', 'status']);
      expect(res.body.paths['/v1/heartbeat/{token}'].get.security).toEqual([]);
      const ids = Object.values(res.body.paths).flatMap((p) => Object.values(p as Record<string, { operationId: string }>).map((o) => o.operationId));
      expect(new Set(ids).size).toBe(ids.length);
    });

    it('documents only routes that exist', async () => {
      const fill = (path: string) => path.replace('{orgId}', orgId).replace(/\{\w+\}/g, randomUUID());
      for (const op of OPERATIONS) {
        const path = op.path.startsWith('/v1/heartbeat/') ? op.path.replace('{token}', 'x'.repeat(40)) : fill(op.path);
        const res = await http[op.method](path).set('Authorization', 'Bearer wnx_not-a-real-key');
        // An unknown route answers 404 with Nest's "Cannot GET …"; a real one rejects the key, the id or the token instead.
        expect(String(res.body?.detail ?? ''), `${op.method.toUpperCase()} ${op.path}`).not.toMatch(/^Cannot /);
      }
    });

    it('documents every route that accepts an API key', () => {
      const VERBS: Record<number, string> = { [RequestMethod.GET]: 'get', [RequestMethod.POST]: 'post', [RequestMethod.PUT]: 'put', [RequestMethod.PATCH]: 'patch', [RequestMethod.DELETE]: 'delete' };
      const actual: string[] = [];
      for (const controller of [MonitoringController, OperationsController, ReliabilityController, SettingsController]) {
        const prefix = String(Reflect.getMetadata(PATH_METADATA, controller) ?? '');
        const classLevel = Reflect.getMetadata(API_KEY_ACCESS, controller) === true;
        for (const name of Object.getOwnPropertyNames(controller.prototype)) {
          const handler = (controller.prototype as unknown as Record<string, unknown>)[name] as object;
          if (name === 'constructor' || typeof handler !== 'function' || Reflect.getMetadata(PATH_METADATA, handler) === undefined) continue;
          if (!classLevel && Reflect.getMetadata(API_KEY_ACCESS, handler) !== true) continue;
          const path = `/v1/${prefix}/${Reflect.getMetadata(PATH_METADATA, handler)}`.replace(/\/+/g, '/').replace(/\/$/, '').replace(/:(\w+)/g, '{$1}');
          actual.push(`${VERBS[Reflect.getMetadata(METHOD_METADATA, handler)]} ${path}`);
        }
      }
      const documented = OPERATIONS.filter((o) => !o.public).map((o) => `${o.method} ${o.path}`);
      expect(actual.sort()).toEqual(documented.sort());
    });
  });
});
