import { AsyncLocalStorage } from 'node:async_hooks';

/**
 * Per-request facts that database transactions need but service signatures
 * shouldn't carry. Today: the API key a request was made with, so audit
 * events can name it (TD-014). Set once by the auth guard; read by
 * withTenant/withAppRole, which pass it to PostgreSQL for the transaction.
 */
export interface RequestContext {
  apiKeyId?: string;
}

const storage = new AsyncLocalStorage<RequestContext>();

/** Express middleware: every request gets its own, initially empty, context. */
export function requestContextMiddleware(_req: unknown, _res: unknown, next: () => void): void {
  storage.run({}, next);
}

export function currentRequestContext(): RequestContext | undefined {
  return storage.getStore();
}

/** For tests and workers: run `work` as if inside a request with this context. */
export function runWithRequestContext<T>(context: RequestContext, work: () => T): T {
  return storage.run(context, work);
}
