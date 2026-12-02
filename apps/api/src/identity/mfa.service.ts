import { randomUUID } from 'node:crypto';
import { Inject, Injectable, SetMetadata } from '@nestjs/common';
import { sql } from 'kysely';
import { z } from 'zod';
import { ProblemException } from '../common/problem.filter.js';
import { SECRET_BOX, SecretBox } from '../common/secret-box.js';
import { hashToken, newToken } from '../common/tokens.js';
import { Db, Tx, withAppRole } from '../db/database.js';
import { DB } from '../db/database.module.js';
import type { RequestMeta, ResolvedSession } from './auth.service.js';
import { SESSION_ABSOLUTE_MS } from './cookies.js';
import { verifyPassword } from './passwords.js';
import { base32Encode, generateRecoveryCodes, generateSecret, normaliseRecoveryCode, otpauthUri, verifyCode } from './totp.js';

export const MAX_MFA_FAILURES = 5;
export const MFA_PENDING_TTL_MS = 10 * 60 * 1000;

/** Marks a route usable by a session that has passed the password but not yet the second factor. */
export const ALLOW_MFA_PENDING = 'wnx:allow-mfa-pending';
export const AllowMfaPending = () => SetMetadata(ALLOW_MFA_PENDING, true);

export const codeSchema = z.object({ code: z.string().trim().min(6).max(12) });
export const verifySchema = z
  .object({ code: z.string().trim().max(12).optional(), recoveryCode: z.string().trim().max(32).optional() })
  .refine((v) => Boolean(v.code) !== Boolean(v.recoveryCode), 'send either a code or a recovery code');
export const passwordSchema = z.object({ password: z.string().min(1).max(128) });

function invalidCode(field: 'code' | 'recoveryCode' = 'code'): ProblemException {
  return new ProblemException(422, 'invalid-code', 'Code not accepted', 'That code is not valid. Check your authenticator app and try again.', [{ field, message: 'is not valid' }]);
}

@Injectable()
export class MfaService {
  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(SECRET_BOX) private readonly box: SecretBox,
  ) {}

  async status(userId: string) {
    return withAppRole(this.db, async (tx) => {
      const factor = await tx.selectFrom('mfa_factors').select('confirmed_at').where('user_id', '=', userId).where('confirmed_at', 'is not', null).executeTakeFirst();
      const remaining = await tx
        .selectFrom('mfa_recovery_codes')
        .select((eb) => eb.fn.countAll<string>().as('n'))
        .where('user_id', '=', userId)
        .where('used_at', 'is', null)
        .executeTakeFirstOrThrow();
      return { enabled: Boolean(factor), enabledAt: factor?.confirmed_at ?? null, recoveryCodesRemaining: factor ? Number(remaining.n) : 0 };
    });
  }

  /** Starts enrolment: a new secret, shown once as a QR code / text key, unconfirmed until a code is entered. */
  async setup(session: ResolvedSession) {
    if (session.user.mfaEnabled) {
      throw new ProblemException(409, 'mfa-already-enabled', 'Already on', 'Two-factor sign-in is already on. Turn it off first to enrol a new device.');
    }
    const secret = generateSecret();
    await withAppRole(this.db, async (tx) => {
      await tx.deleteFrom('mfa_factors').where('user_id', '=', session.user.id).where('confirmed_at', 'is', null).execute();
      await tx
        .insertInto('mfa_factors')
        .values({ id: randomUUID(), user_id: session.user.id, type: 'totp', secret_ciphertext: this.box.seal(secret, `totp:${session.user.id}`) })
        .execute();
    });
    return { secret: base32Encode(secret), otpauthUri: otpauthUri('WatchersNex', session.user.email, secret) };
  }

  /**
   * Finishes enrolment with a code from the app. Issues ten single-use
   * recovery codes (returned once, stored hashed), keeps this session and
   * signs out every other one, which never passed the second factor.
   */
  async confirm(session: ResolvedSession, code: string, meta: RequestMeta) {
    return withAppRole(this.db, async (tx) => {
      const factor = await tx
        .selectFrom('mfa_factors')
        .select(['id', 'secret_ciphertext'])
        .where('user_id', '=', session.user.id)
        .where('confirmed_at', 'is', null)
        .orderBy('created_at', 'desc')
        .executeTakeFirst();
      if (!factor) throw new ProblemException(409, 'mfa-not-started', 'Start again', 'Set up two-factor sign-in again; the setup expired or was replaced.');
      const secret = this.box.open(factor.secret_ciphertext, `totp:${session.user.id}`);
      const step = verifyCode(secret, code, null);
      if (step === null) throw invalidCode();

      await tx.updateTable('mfa_factors').set({ confirmed_at: new Date(), last_used_step: String(step) }).where('id', '=', factor.id).execute();
      const codes = await this.replaceRecoveryCodes(tx, session.user.id);
      await tx.updateTable('sessions').set({ mfa_verified: true }).where('id', '=', session.sessionId).execute();
      await tx.updateTable('sessions').set({ revoked_at: new Date() }).where('user_id', '=', session.user.id).where('id', '<>', session.sessionId).where('revoked_at', 'is', null).execute();
      await this.audit(tx, session.user.id, 'user.mfa_enabled', meta);
      return { recoveryCodes: codes };
    });
  }

  /**
   * Second step of sign-in. On success the session token is replaced (ADR-006:
   * rotate on MFA completion), so a token captured before the second step is
   * worthless afterwards. Five wrong attempts end the pending session.
   */
  async verifyLogin(session: ResolvedSession, input: z.infer<typeof verifySchema>, meta: RequestMeta): Promise<{ sessionToken: string; csrfToken: string }> {
    const sessionToken = newToken();
    const outcome = await withAppRole(this.db, async (tx) => {
      const factor = await tx
        .selectFrom('mfa_factors')
        .select(['id', 'secret_ciphertext', 'last_used_step'])
        .where('user_id', '=', session.user.id)
        .where('confirmed_at', 'is not', null)
        .forUpdate()
        .executeTakeFirst();
      if (!factor) {
        // Two-factor was turned off meanwhile: complete the session normally.
        await tx.updateTable('sessions').set({ token_hash: hashToken(sessionToken), expires_at: new Date(Date.now() + SESSION_ABSOLUTE_MS) }).where('id', '=', session.sessionId).execute();
        return 'ok' as const;
      }

      let ok = false;
      if (input.code) {
        const secret = this.box.open(factor.secret_ciphertext, `totp:${session.user.id}`);
        const step = verifyCode(secret, input.code, factor.last_used_step === null ? null : Number(factor.last_used_step));
        if (step !== null) {
          ok = true;
          await tx.updateTable('mfa_factors').set({ last_used_step: String(step) }).where('id', '=', factor.id).execute();
        }
      } else if (input.recoveryCode) {
        const used = await tx
          .updateTable('mfa_recovery_codes')
          .set({ used_at: new Date() })
          .where('user_id', '=', session.user.id)
          .where('code_hash', '=', hashToken(normaliseRecoveryCode(input.recoveryCode)))
          .where('used_at', 'is', null)
          .returning('id')
          .executeTakeFirst();
        ok = Boolean(used);
      }

      if (ok) {
        await tx
          .updateTable('sessions')
          .set({ mfa_verified: true, mfa_failures: 0, token_hash: hashToken(sessionToken), expires_at: new Date(Date.now() + SESSION_ABSOLUTE_MS), last_seen_at: new Date() })
          .where('id', '=', session.sessionId)
          .execute();
        await this.audit(tx, session.user.id, input.recoveryCode ? 'user.login_recovery_code' : 'user.login', meta);
        return 'ok' as const;
      }
      const row = await tx
        .updateTable('sessions')
        .set((eb) => ({ mfa_failures: eb('mfa_failures', '+', 1) }))
        .where('id', '=', session.sessionId)
        .returning('mfa_failures')
        .executeTakeFirstOrThrow();
      if (row.mfa_failures >= MAX_MFA_FAILURES) {
        await tx.updateTable('sessions').set({ revoked_at: new Date() }).where('id', '=', session.sessionId).execute();
        await this.audit(tx, session.user.id, 'user.mfa_locked', meta);
        return 'locked' as const;
      }
      await this.audit(tx, session.user.id, 'user.mfa_failed', meta);
      return 'wrong' as const;
    });
    if (outcome === 'locked') {
      throw new ProblemException(401, 'mfa-locked', 'Signed out', 'Too many wrong codes. Sign in again to get a fresh attempt.');
    }
    if (outcome === 'wrong') throw invalidCode(input.recoveryCode ? 'recoveryCode' : 'code');
    return { sessionToken, csrfToken: newToken() };
  }

  async disable(session: ResolvedSession, password: string, meta: RequestMeta) {
    await withAppRole(this.db, async (tx) => {
      await this.assertPassword(tx, session.user.id, password);
      await tx.deleteFrom('mfa_recovery_codes').where('user_id', '=', session.user.id).execute();
      await tx.deleteFrom('mfa_factors').where('user_id', '=', session.user.id).execute();
      await this.audit(tx, session.user.id, 'user.mfa_disabled', meta);
    });
  }

  async regenerateRecoveryCodes(session: ResolvedSession, password: string, meta: RequestMeta) {
    return withAppRole(this.db, async (tx) => {
      await this.assertPassword(tx, session.user.id, password);
      if (!session.user.mfaEnabled) throw new ProblemException(409, 'mfa-not-enabled', 'Not on', 'Turn on two-factor sign-in first.');
      const codes = await this.replaceRecoveryCodes(tx, session.user.id);
      await this.audit(tx, session.user.id, 'user.mfa_recovery_regenerated', meta);
      return { recoveryCodes: codes };
    });
  }

  private async replaceRecoveryCodes(tx: Tx, userId: string): Promise<string[]> {
    const codes = generateRecoveryCodes();
    await tx.deleteFrom('mfa_recovery_codes').where('user_id', '=', userId).execute();
    await tx
      .insertInto('mfa_recovery_codes')
      .values(codes.map((c) => ({ id: randomUUID(), user_id: userId, code_hash: hashToken(normaliseRecoveryCode(c)) })))
      .execute();
    return codes;
  }

  private async assertPassword(tx: Tx, userId: string, password: string) {
    const user = await tx.selectFrom('users').select('password_hash').where('id', '=', userId).executeTakeFirstOrThrow();
    if (!(await verifyPassword(user.password_hash, password))) {
      throw new ProblemException(422, 'validation', 'Invalid request', 'Your password is incorrect.', [{ field: 'password', message: 'is incorrect' }]);
    }
  }

  private async audit(tx: Tx, userId: string, action: string, meta: RequestMeta) {
    await sql`SELECT wnx_record_account_audit(${randomUUID()}::uuid, ${userId}::uuid, ${action}, ${meta.ip}::inet, ${JSON.stringify({ userAgent: meta.userAgent?.slice(0, 200) ?? null })}::jsonb)`.execute(tx);
  }
}
