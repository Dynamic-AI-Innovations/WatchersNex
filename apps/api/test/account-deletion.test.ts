import { randomBytes, randomUUID } from 'node:crypto';
import type { INestApplication } from '@nestjs/common';
import { Pool } from 'pg';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { createApp } from '../src/app.factory.js';
import { loadConfig } from '../src/config/config.js';
import { InMemoryEmailSender } from '../src/email/email.js';
import { as, createUser, PASSWORD, TestUser } from './support/accounts.js';

describe('account deletion', () => {
  const url = inject('databaseUrl');
  const email = new InMemoryEmailSender();
  let app: INestApplication;
  let http: ReturnType<typeof request>;
  let admin: Pool;

  beforeAll(async () => {
    app = await createApp(
      loadConfig({ DATABASE_URL: url, LOG_LEVEL: 'silent', NODE_ENV: 'test', SESSION_COOKIE_SECURE: 'false', AUTH_RATE_LIMIT_PER_MINUTE: '1000', DATA_ENCRYPTION_KEY: randomBytes(32).toString('base64') }),
      { emailSender: email },
    );
    await app.init();
    http = request(app.getHttpServer());
    admin = new Pool({ connectionString: url, max: 1 });
  });

  afterAll(async () => {
    await app.close();
    await admin.end();
  });

  const newOrg = async (user: TestUser, name: string) =>
    (await as(http, user).post('/v1/orgs', { name, slug: `${name.toLowerCase().replace(/\W/g, '')}-${randomUUID().slice(0, 8)}` }).expect(201)).body.id as string;
  async function join(owner: TestUser, orgId: string, user: TestUser, role: 'owner' | 'admin' | 'operator' | 'viewer') {
    await as(http, owner).post(`/v1/orgs/${orgId}/invitations`, { email: user.email, role: role === 'owner' ? 'admin' : role }).expect(201);
    const token = new URL(email.lastTo(user.email)!.link!).searchParams.get('token');
    await as(http, user).post('/v1/invitations/accept', { token }).expect(200);
    if (role === 'owner') await as(http, owner).patch(`/v1/orgs/${orgId}/members/${user.id}`, { role: 'owner' }).expect(200);
  }
  const remove = (user: TestUser, password = PASSWORD) => as(http, user).delete('/v1/me').send({ password });

  it('needs the password, and refuses while the user is an organisation\'s only owner', async () => {
    const owner = await createUser(http, email, 'Founder');
    const teammate = await createUser(http, email, 'Teammate');
    const orgId = await newOrg(owner, 'Solo Owned');
    await join(owner, orgId, teammate, 'admin');

    const wrong = await remove(owner, 'not my password').expect(422);
    expect(wrong.body.errors[0].field).toBe('password');
    await as(http, owner).delete('/v1/me').send({}).expect(422);

    const blocked = await remove(owner).expect(409);
    expect(blocked.body.type).toMatch(/sole-owner$/);
    expect(blocked.body.detail).toContain('Solo Owned');
    // Nothing changed.
    await as(http, owner).get('/v1/me').expect(200);
    const row = await admin.query(`SELECT status FROM users WHERE id = $1`, [owner.id]);
    expect(row.rows[0].status).toBe('active');

    // A deleted organisation no longer blocks.
    await as(http, owner).delete(`/v1/orgs/${orgId}`).send({ confirmName: 'Solo Owned' }).expect(204);
    await remove(owner).expect(204);
  });

  it('erases personal data, ends access everywhere, and keeps the history readable', async () => {
    const leaver = await createUser(http, email, 'Leaver');
    const boss = await createUser(http, email, 'Boss');
    const shared = await newOrg(boss, 'Shared Co');
    await join(boss, shared, leaver, 'owner'); // a co-owner: not the only one, so not blocking
    const own = await newOrg(leaver, 'Leaver Ltd');
    await as(http, leaver).delete(`/v1/orgs/${own}`).send({ confirmName: 'Leaver Ltd' }).expect(204);

    // Things that point at the leaver.
    const key = (await as(http, leaver).post(`/v1/orgs/${shared}/api-keys`, { name: 'Leaver CI', role: 'viewer' }).expect(201)).body;
    await http.get(`/v1/orgs/${shared}/monitors`).set('Authorization', `Bearer ${key.key}`).expect(200);
    const policy = (await as(http, boss).post(`/v1/orgs/${shared}/alert-policies`, { name: 'Page both', memberIds: [leaver.id, boss.id] }).expect(201)).body;
    const second = await http.post('/v1/auth/login').send({ email: leaver.email, password: PASSWORD }).expect(200);
    const secondCookie = (second.headers['set-cookie'] as unknown as string[]).map((c) => c.split(';')[0]).join('; ');

    // API keys can't delete accounts.
    await http.delete('/v1/me').set('Authorization', `Bearer ${key.key}`).send({ password: PASSWORD }).expect(403);

    const res = await remove(leaver).expect(204);
    expect(String(res.headers['set-cookie'])).toMatch(/Max-Age=0|Expires=Thu, 01 Jan 1970/);

    // Access ends: this session, the other session, the password and the key.
    await as(http, leaver).get('/v1/me').expect(401);
    await http.get('/v1/me').set('Cookie', secondCookie).expect(401);
    await http.post('/v1/auth/login').send({ email: leaver.email, password: PASSWORD }).expect(401);
    await http.get(`/v1/orgs/${shared}/monitors`).set('Authorization', `Bearer ${key.key}`).expect(401);

    // Personal data is gone; the row stays for history.
    const user = (await admin.query(`SELECT email, name, status, password_hash, email_verified_at FROM users WHERE id = $1`, [leaver.id])).rows[0];
    expect(user).toMatchObject({ email: `deleted-${leaver.id}@deleted.invalid`, name: 'Deleted user', status: 'deleted', password_hash: '!deleted', email_verified_at: null });
    for (const table of ['sessions', 'verification_tokens', 'mfa_factors', 'mfa_recovery_codes', 'memberships']) {
      expect(Number((await admin.query(`SELECT count(*) AS n FROM ${table} WHERE user_id = $1`, [leaver.id])).rows[0].n), table).toBe(0);
    }
    expect((await admin.query(`SELECT revoked_by FROM api_keys WHERE id = $1`, [key.id])).rows[0].revoked_by).toBe(leaver.id);
    expect((await admin.query(`SELECT member_ids FROM alert_policies WHERE id = $1`, [policy.id])).rows[0].member_ids).toEqual([boss.id]);

    // The organisation carries on, its log names the deleted user without personal data.
    const members = (await as(http, boss).get(`/v1/orgs/${shared}/members`).expect(200)).body.members;
    expect(members.map((m: { id: string }) => m.id)).toEqual([boss.id]);
    const log = (await as(http, boss).get(`/v1/orgs/${shared}/audit-events?limit=100`).expect(200)).body.items;
    expect(log[0]).toMatchObject({ action: 'member.account_deleted', resourceId: leaver.id, actorName: 'Deleted user' });
    expect(JSON.stringify(log)).not.toContain(leaver.email);
    expect(log.find((e: { action: string }) => e.action === 'member.invite')?.metadata).toEqual({ role: 'admin', email: '[deleted]' });
    expect(Number((await admin.query(`SELECT count(*) AS n FROM invitations WHERE email = $1`, [leaver.email])).rows[0].n)).toBe(0);

    // The address is free again.
    await http.post('/v1/auth/register').send({ email: leaver.email, name: 'Leaver again', password: PASSWORD }).expect(202);
  });

  it('limits password attempts per account', async () => {
    const user = await createUser(http, email, 'Guesser');
    for (let i = 0; i < 5; i++) await remove(user, `guess number ${i}`).expect(422);
    await remove(user, 'one more guess').expect(429);
    await as(http, user).get('/v1/me').expect(200);
  });
});
