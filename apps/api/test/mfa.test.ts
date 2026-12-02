import { randomBytes } from 'node:crypto';
import type { INestApplication } from '@nestjs/common';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { createApp } from '../src/app.factory.js';
import { SecretBox } from '../src/common/secret-box.js';
import { loadConfig } from '../src/config/config.js';
import { InMemoryEmailSender } from '../src/email/email.js';
import { base32Decode, base32Encode, codeAt, currentStep, verifyCode } from '../src/identity/totp.js';
import { as, createUser, PASSWORD, TestUser } from './support/accounts.js';

describe('TOTP (RFC 6238 test vectors, SHA-1)', () => {
  const secret = Buffer.from('12345678901234567890', 'ascii');
  it.each([
    [59, '94287082'],
    [1111111109, '07081804'],
    [1111111111, '14050471'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
  ])('time %i gives %s', (seconds, expected) => {
    expect(codeAt(secret, Math.floor(seconds / 30), 8)).toBe(expected);
  });

  it('round-trips base32', () => {
    const bytes = randomBytes(20);
    expect(base32Decode(base32Encode(bytes)).equals(bytes)).toBe(true);
    expect(base32Encode(Buffer.from('foobar'))).toBe('MZXW6YTBOI');
  });

  it('accepts one step of drift, rejects replays and junk', () => {
    const now = Date.now();
    const step = currentStep(now);
    expect(verifyCode(secret, codeAt(secret, step), null, now)).toBe(step);
    expect(verifyCode(secret, codeAt(secret, step - 1), null, now)).toBe(step - 1);
    expect(verifyCode(secret, codeAt(secret, step - 2), null, now)).toBeNull();
    expect(verifyCode(secret, codeAt(secret, step), step, now)).toBeNull(); // replay
    expect(verifyCode(secret, 'abcdef', null, now)).toBeNull();
  });
});

describe('SecretBox', () => {
  const box = new SecretBox(randomBytes(32).toString('base64'));
  it('round-trips and binds the ciphertext to its context', () => {
    const sealed = box.seal('top secret', 'totp:user-1');
    expect(box.open(sealed, 'totp:user-1').toString()).toBe('top secret');
    expect(() => box.open(sealed, 'totp:user-2')).toThrow();
    expect(sealed.includes(Buffer.from('top secret'))).toBe(false);
  });
  it('answers 503 problem details when no key is configured', () => {
    expect(() => new SecretBox(undefined).seal('x', 'c')).toThrow(expect.objectContaining({ problemType: 'encryption-unavailable' }));
  });
  it('refuses a key of the wrong length', () => {
    expect(() => new SecretBox(randomBytes(16).toString('base64'))).toThrow(/32 bytes/);
  });
});

describe('two-factor sign-in', () => {
  const email = new InMemoryEmailSender();
  let app: INestApplication;
  let http: ReturnType<typeof request>;
  let user: TestUser;
  let secret: Buffer;
  let recoveryCodes: string[];

  const cookiesOf = (res: request.Response) => {
    const cookies = (res.headers['set-cookie'] as unknown as string[]).map((c) => c.split(';')[0]!);
    const csrf = decodeURIComponent(cookies.find((c) => c.startsWith('wnx_csrf='))!.split('=')[1]!);
    return { cookie: cookies.join('; '), csrf };
  };
  const passwordLogin = async () => {
    const res = await http.post('/v1/auth/login').send({ email: user.email, password: PASSWORD }).expect(200);
    return { body: res.body, ...cookiesOf(res) };
  };

  beforeAll(async () => {
    const config = loadConfig({
      DATABASE_URL: inject('databaseUrl'), LOG_LEVEL: 'silent', NODE_ENV: 'test', SESSION_COOKIE_SECURE: 'false',
      AUTH_RATE_LIMIT_PER_MINUTE: '1000', DATA_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    });
    app = await createApp(config, { emailSender: email });
    await app.init();
    http = request(app.getHttpServer());
    user = await createUser(http, email, 'Mfa');
  });

  afterAll(async () => {
    await app.close();
  });

  it('enrols with a code from the app, issues recovery codes, and signs out other devices', async () => {
    const otherDevice = await passwordLogin();
    const setup = await as(http, user).post('/v1/me/mfa/setup').expect(200);
    // The spec allows a literal or URL-encoded colon between issuer and account.
    expect(setup.body.otpauthUri).toMatch(/^otpauth:\/\/totp\/WatchersNex(:|%3A).*secret=/);
    secret = base32Decode(setup.body.secret);

    await as(http, user).post('/v1/me/mfa/confirm', { code: '000000' }).expect(422);
    const confirmed = await as(http, user).post('/v1/me/mfa/confirm', { code: codeAt(secret, currentStep()) }).expect(200);
    recoveryCodes = confirmed.body.recoveryCodes;
    expect(recoveryCodes).toHaveLength(10);

    await as(http, user).get('/v1/me').expect(200); // this session stays
    await as(http, otherDevice).get('/v1/me').expect(401); // others end
    expect((await as(http, user).get('/v1/me/mfa').expect(200)).body).toMatchObject({ enabled: true, recoveryCodesRemaining: 10 });
    await as(http, user).post('/v1/me/mfa/setup').expect(409);
  });

  it('holds a password-only session at the second step until a valid code', async () => {
    const pending = await passwordLogin();
    expect(pending.body.mfaRequired).toBe(true);
    const blocked = await as(http, pending).get('/v1/me').expect(401);
    expect(blocked.body.type).toMatch(/mfa-required$/);
    await as(http, pending).get('/v1/orgs').expect(401);

    await as(http, pending).post('/v1/auth/mfa/verify', { code: '123456' }).expect(422);

    // Wait out the step used at enrolment so this code isn't a replay.
    const step = currentStep();
    const res = await as(http, pending).post('/v1/auth/mfa/verify', { code: codeAt(secret, step + 1) }).expect(204);
    const fresh = cookiesOf(res);
    await as(http, fresh).get('/v1/me').expect(200);
    // The token from before the second step was rotated away.
    await as(http, pending).get('/v1/me').expect(401);

    // The same code can't sign in a second time.
    const again = await passwordLogin();
    await as(http, again).post('/v1/auth/mfa/verify', { code: codeAt(secret, step + 1) }).expect(422);
  });

  it('accepts each recovery code once', async () => {
    const pending = await passwordLogin();
    await as(http, pending).post('/v1/auth/mfa/verify', { recoveryCode: recoveryCodes[0]!.toUpperCase() }).expect(204);
    const second = await passwordLogin();
    await as(http, second).post('/v1/auth/mfa/verify', { recoveryCode: recoveryCodes[0] }).expect(422);
  });

  it('ends the pending session after five wrong codes', async () => {
    const pending = await passwordLogin();
    for (let i = 0; i < 4; i += 1) await as(http, pending).post('/v1/auth/mfa/verify', { code: '000001' }).expect(422);
    const locked = await as(http, pending).post('/v1/auth/mfa/verify', { code: '000001' }).expect(401);
    expect(locked.body.type).toMatch(/mfa-locked$/);
    await as(http, pending).post('/v1/auth/mfa/verify', { code: codeAt(secret, currentStep() + 1) }).expect(401);
  });

  it('turns off only with the password', async () => {
    const pending = await passwordLogin();
    await as(http, pending).post('/v1/auth/mfa/verify', { recoveryCode: recoveryCodes[1] }).expect(204);
    const signedIn = await passwordLogin().then(async (p) => {
      const r = await as(http, p).post('/v1/auth/mfa/verify', { recoveryCode: recoveryCodes[2] }).expect(204);
      return cookiesOf(r);
    });
    await as(http, signedIn).post('/v1/me/mfa/disable', { password: 'wrong password' }).expect(422);
    await as(http, signedIn).post('/v1/me/mfa/disable', { password: PASSWORD }).expect(204);
    const plain = await passwordLogin();
    expect(plain.body.mfaRequired).toBe(false);
    await as(http, plain).get('/v1/me').expect(200);
    void pending;
  });
});
