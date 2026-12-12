/**
 * Error-budget arithmetic for SLOs (D-08 incident-time method). Pure and free
 * of framework imports, so the API and the worker share it.
 */
export const HOUR = 3_600_000;
export const DAY = 24 * HOUR;
/** Google SRE workbook: a 1-hour burn rate of 14.4 spends 2% of a 30-day budget in an hour. */
export const FAST_BURN = 14.4;

const round = (n: number) => Math.round(n * 100) / 100;

export interface Span { started_at: Date; resolved_at: Date | null }

/** Milliseconds of incident time inside [from, to). */
export function downtimeWithin(incidents: Span[], from: number, to: number, now = Date.now()): number {
  let total = 0;
  for (const i of incidents) {
    const overlap = Math.min(to, (i.resolved_at?.getTime() ?? now)) - Math.max(from, i.started_at.getTime());
    if (overlap > 0) total += overlap;
  }
  return total;
}

/** Error-budget arithmetic for one SLO; pure, so it is tested directly. */
export function sloStatus(target: number, windowDays: number, createdAt: Date, incidents: Span[], now = Date.now()) {
  const allowed = 1 - target / 100;
  const windowStart = now - windowDays * DAY;
  const start = Math.max(windowStart, createdAt.getTime());
  const period = Math.max(0, now - start);
  const down = downtimeWithin(incidents, start, now, now);
  const budget = allowed * windowDays * DAY;
  const burn = (ms: number) => {
    const from = Math.max(now - ms, createdAt.getTime());
    const span = now - from;
    return span > 0 ? downtimeWithin(incidents, from, now, now) / span / allowed : 0;
  };
  const burnRate1h = burn(HOUR);
  const remaining = budget - down;
  const status = period === 0 ? 'no-data' : remaining <= 0 ? 'exhausted' : remaining < budget * 0.25 || burnRate1h >= FAST_BURN ? 'at-risk' : 'healthy';
  return {
    availability: period > 0 ? Math.max(0, 1 - down / period) : null,
    periodSeconds: Math.round(period / 1000),
    downtimeSeconds: Math.round(down / 1000),
    errorBudgetSeconds: Math.round(budget / 1000),
    errorBudgetRemainingSeconds: Math.round(remaining / 1000),
    errorBudgetRemaining: budget > 0 ? remaining / budget : 0,
    burnRate1h: round(burnRate1h),
    burnRate6h: round(burn(6 * HOUR)),
    status: status as 'no-data' | 'exhausted' | 'at-risk' | 'healthy',
  };
}

export type SloAlertState = 'ok' | 'fast-burn' | 'exhausted';

/**
 * Next alert state for an SLO, and whether moving to it should alert.
 * Alerts fire only when things get worse (ok → fast burn, anything → exhausted).
 * A fast burn clears once the 1-hour burn rate is back under the threshold and
 * at least an hour has passed since it was raised, so one bad hour alerts once.
 */
export function nextAlertState(
  current: SloAlertState,
  changedAt: Date | null,
  status: { burnRate1h: number; errorBudgetRemainingSeconds: number; status: string },
  now = Date.now(),
): { state: SloAlertState; alert: boolean } {
  if (status.status === 'no-data') return { state: current, alert: false };
  if (status.errorBudgetRemainingSeconds <= 0) return { state: 'exhausted', alert: current !== 'exhausted' };
  const burning = status.burnRate1h >= FAST_BURN;
  if (current === 'fast-burn') {
    const settled = !burning && (!changedAt || now - changedAt.getTime() >= HOUR);
    return { state: settled ? 'ok' : 'fast-burn', alert: false };
  }
  if (burning) return { state: 'fast-burn', alert: true };
  return { state: 'ok', alert: false };
}
