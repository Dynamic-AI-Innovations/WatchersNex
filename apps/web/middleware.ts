import { ipAddress, rewrite } from '@vercel/functions';

/**
 * Vercel Routing Middleware for /api/* (TD-016).
 *
 * The API sees requests from Vercel's own rotating addresses, so it can't
 * rate-limit or audit by visitor. This forwards the visitor's address in
 * X-WNX-Client-IP, signed with a secret the API also holds
 * (WNX_PROXY_SECRET here, PROXY_SHARED_SECRET on the API). Copies of either
 * header sent by the browser are dropped first, so a visitor can't choose
 * their own address.
 */
export const config = { matcher: '/api/:path*' };

// Vercel provides process.env in middleware; the web app's tsconfig has no Node types.
declare const process: { env: Record<string, string | undefined> };

const DEFAULT_API_ORIGIN = 'https://api-staging-be5c4e56.up.railway.app';

export default function middleware(request: Request): Response {
  const url = new URL(request.url);
  const target = new URL(url.pathname.replace(/^\/api(?=\/|$)/, '') + url.search, process.env.WNX_API_ORIGIN ?? DEFAULT_API_ORIGIN);

  const headers = new Headers(request.headers);
  headers.delete('x-wnx-client-ip');
  headers.delete('x-wnx-proxy-secret');
  const secret = process.env.WNX_PROXY_SECRET;
  const ip = ipAddress(request);
  if (secret && ip) {
    headers.set('x-wnx-client-ip', ip);
    headers.set('x-wnx-proxy-secret', secret);
  }
  return rewrite(target, { request: { headers } });
}
