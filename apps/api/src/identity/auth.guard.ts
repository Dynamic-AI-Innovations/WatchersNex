import { timingSafeEqual } from 'node:crypto';
import { currentRequestContext } from '../common/request-context.js';
import {
  CanActivate,
  createParamDecorator,
  ExecutionContext,
  Inject,
  Injectable,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Request } from 'express';
import { ProblemException } from '../common/problem.filter.js';
import { APP_CONFIG, AppConfig } from '../config/config.js';
import { API_KEY_ACCESS, ApiKeysService } from './api-keys.service.js';
import { AuthService, RequestMeta, ResolvedSession } from './auth.service.js';
import { cookieNames } from './cookies.js';
import { ALLOW_MFA_PENDING } from './mfa.service.js';

export type AuthedRequest = Request & { auth?: ResolvedSession };

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function sameToken(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

/**
 * Requires a valid session. For state-changing methods it also requires the
 * CSRF double-submit token: the X-CSRF-Token header must equal the CSRF cookie,
 * which a page on another site can't read.
 */
@Injectable()
export class AuthGuard implements CanActivate {
  constructor(
    private readonly auth: AuthService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly reflector: Reflector,
    private readonly apiKeys: ApiKeysService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<AuthedRequest>();
    const authorization = req.get('authorization');
    if (authorization !== undefined) return this.apiKey(context, req, authorization);
    const names = cookieNames(this.config);
    const token: unknown = req.cookies?.[names.session];
    const session = typeof token === 'string' && token.length > 0 ? await this.auth.resolveSession(token) : null;
    if (!session) {
      throw new ProblemException(401, 'unauthenticated', 'Sign-in required', 'Sign in to continue.');
    }

    if (!SAFE_METHODS.has(req.method)) {
      const header = req.get('x-csrf-token');
      const cookie: unknown = req.cookies?.[names.csrf];
      if (!header || typeof cookie !== 'string' || !sameToken(header, cookie)) {
        throw new ProblemException(403, 'csrf', 'Request blocked', 'The request is missing a valid CSRF token. Reload the page and try again.');
      }
    }

    if (session.mfaPending) {
      const allowed = this.reflector.getAllAndOverride<boolean>(ALLOW_MFA_PENDING, [context.getHandler(), context.getClass()]);
      if (!allowed) {
        throw new ProblemException(401, 'mfa-required', 'Two-factor code required', 'Enter the code from your authenticator app to finish signing in.');
      }
    }

    req.auth = session;
    return true;
  }

  /**
   * Bearer API keys. Only routes marked @ApiKeyAccess() accept them; no CSRF
   * check, because a bearer header is never sent automatically by a browser.
   */
  private async apiKey(context: ExecutionContext, req: AuthedRequest, authorization: string): Promise<boolean> {
    const match = /^Bearer\s+(\S+)$/i.exec(authorization.trim());
    if (!match) {
      throw new ProblemException(401, 'invalid-api-key', 'API key not valid', 'Send the key as "Authorization: Bearer wnx_…".');
    }
    const allowed = this.reflector.getAllAndOverride<boolean>(API_KEY_ACCESS, [context.getHandler(), context.getClass()]);
    if (!allowed) {
      throw new ProblemException(403, 'api-key-not-allowed', 'Not available with an API key', 'This action is only available when signed in to WatchersNex.');
    }
    const session = await this.apiKeys.resolve(match[1]!, req.ip ?? null);
    if (!session) {
      throw new ProblemException(401, 'invalid-api-key', 'API key not valid', 'The API key is invalid, expired or revoked.');
    }
    await this.apiKeys.consume(session.apiKey!.id);
    req.auth = session;
    // Audit events written while handling this request name the key (TD-014).
    const requestContext = currentRequestContext();
    if (requestContext) requestContext.apiKeyId = session.apiKey!.id;
    return true;
  }
}

/** The authenticated session, set by AuthGuard. */
export const CurrentSession = createParamDecorator((_data: unknown, ctx: ExecutionContext) => {
  const session = ctx.switchToHttp().getRequest<AuthedRequest>().auth;
  if (!session) throw new Error('CurrentSession used on a route without AuthGuard');
  return session;
});

export function requestMeta(req: Request): RequestMeta {
  return { ip: req.ip ?? null, userAgent: req.get('user-agent') ?? null };
}
