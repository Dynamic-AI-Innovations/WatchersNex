import { createHash, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import type { NextFunction, Request, Response } from 'express';

export const CLIENT_IP_HEADER = 'x-wnx-client-ip';
export const PROXY_SECRET_HEADER = 'x-wnx-proxy-secret';

const digest = (value: string) => createHash('sha256').update(value).digest();

/**
 * Takes the visitor's address from the web app's Vercel middleware (TD-016).
 *
 * Vercel's rewrite reaches the API from its own, rotating addresses, so the
 * X-Forwarded-For chain names Vercel, not the visitor. The middleware sends the
 * visitor's address with a secret only it and the API know. Without the secret
 * (any direct caller), the headers are ignored and req.ip stays as Express
 * derives it from the trusted proxy hops. Both headers are removed before
 * anything else, including the request logger, sees the request.
 */
export function trustedClientIp(secret: string | undefined) {
  const expected = secret ? digest(secret) : null;
  return (req: Request, _res: Response, next: NextFunction) => {
    const claimed = req.headers[CLIENT_IP_HEADER];
    const presented = req.headers[PROXY_SECRET_HEADER];
    delete req.headers[CLIENT_IP_HEADER];
    delete req.headers[PROXY_SECRET_HEADER];
    if (
      expected &&
      typeof presented === 'string' &&
      typeof claimed === 'string' &&
      timingSafeEqual(digest(presented), expected) &&
      isIP(claimed.trim()) !== 0
    ) {
      // req.ip is a getter on Express's request prototype; shadow it for this request.
      Object.defineProperty(req, 'ip', { value: claimed.trim(), configurable: true, enumerable: true });
    }
    next();
  };
}
