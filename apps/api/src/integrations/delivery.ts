import { createHmac, randomUUID } from 'node:crypto';
import { sql } from 'kysely';
import type { Logger } from 'pino';
import type { SecretBox } from '../common/secret-box.js';
import { Db, Tx, withAppRole, withTenant } from '../db/database.js';
import { runHttpCheck } from '../monitoring/checks.js';
import { PUBLIC_ONLY, TargetPolicy } from '../monitoring/ssrf.js';

/**
 * Notifications to Slack, Microsoft Teams and signed webhooks (FR-012).
 *
 * Events are queued in notification_jobs inside the same transaction as the
 * change that caused them (enqueueNotice), and sent by the worker's Notifier
 * with retries and backoff (TD-015). Every delivery goes through the same SSRF
 * guard as monitor checks: public addresses only, the connection pinned to the
 * checked address, and no redirects for POST.
 */
export type ChannelType = 'webhook' | 'slack' | 'teams';
export type Severity = 'sev1' | 'sev2' | 'sev3' | 'sev4';
const SEVERITY_RANK: Record<Severity, number> = { sev1: 1, sev2: 2, sev3: 3, sev4: 4 };

export type NoticeEvent =
  | 'incident.opened' | 'incident.acknowledged' | 'incident.severity_changed' | 'incident.resolved'
  | 'slo.fast_burn' | 'slo.exhausted';

/** What a channel is told. Dates are ISO strings so the notice can be queued as JSON. */
export interface Notice {
  event: NoticeEvent | 'test';
  organisationId: string;
  /** When the event happened (not when it was sent). */
  occurredAt?: string;
  incident?: {
    id: string; number: number; title: string; severity: Severity; status: 'open' | 'acknowledged' | 'resolved';
    startedAt: string; resolvedAt: string | null; url: string;
  };
  service?: { id: string; name: string };
  /** The person behind a manual action; absent for automatic events. */
  actor?: { name: string };
  /** For incident.severity_changed. */
  change?: { from: Severity; to: Severity };
  slo?: {
    id: string; name: string; target: number; windowDays: number; availability: number | null;
    errorBudgetRemaining: number; burnRate1h: number; url: string;
  };
  /** Latest check result in plain words; never response bodies or headers. */
  message?: string;
}
/** @deprecated kept for older imports; use Notice. */
export type IncidentNotice = Notice;

export interface DeliveryResult {
  ok: boolean;
  statusCode?: number;
  detail: string;
}

export const urlContext = (channelId: string) => `channel-url:${channelId}`;
export const secretContext = (channelId: string) => `channel-secret:${channelId}`;

/** Which channel setting (notify_on) an event belongs to. */
export function noticeKind(event: NoticeEvent): 'opened' | 'resolved' | 'updated' | 'slo' {
  if (event === 'incident.opened') return 'opened';
  if (event === 'incident.resolved') return 'resolved';
  if (event.startsWith('slo.')) return 'slo';
  return 'updated';
}

/**
 * The severity a channel threshold is compared with. A severity change counts
 * as the more severe of the two, so a channel that heard about an incident
 * also hears when it is downgraded.
 */
export function noticeSeverity(n: Notice, fallback: Severity = 'sev2'): Severity {
  if (n.change) return SEVERITY_RANK[n.change.from] < SEVERITY_RANK[n.change.to] ? n.change.from : n.change.to;
  return n.incident?.severity ?? fallback;
}

/** Slack mrkdwn: escape the three control characters in customer-typed text. */
function slackEscape(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

const pct = (n: number | null, digits = 3) => (n === null ? 'n/a' : `${(n * 100).toFixed(digits).replace(/\.?0+$/, '')}%`);

function headline(n: Notice): string {
  if (n.slo) {
    const s = n.slo;
    return n.event === 'slo.exhausted'
      ? `[SLO] ${s.name}: error budget used up (target ${s.target}%, ${s.windowDays} days)`
      : `[SLO] ${s.name}: fast burn, ${s.burnRate1h}x the sustainable rate over the last hour`;
  }
  if (!n.incident) return 'Test notification from WatchersNex. This channel is connected.';
  const i = n.incident;
  const by = n.actor ? ` by ${n.actor.name}` : '';
  switch (n.event) {
    case 'incident.opened':
      return `[${i.severity.toUpperCase()}] INC-${i.number}: ${i.title}`;
    case 'incident.acknowledged':
      return `[Acknowledged] INC-${i.number}: ${i.title}, acknowledged${by}`;
    case 'incident.severity_changed':
      return `[${i.severity.toUpperCase()}] INC-${i.number}: ${i.title}, severity changed${n.change ? ` from ${n.change.from.toUpperCase()} to ${n.change.to.toUpperCase()}` : ''}${by}`;
    case 'incident.resolved':
      return n.actor
        ? `[Resolved] INC-${i.number}: ${i.title}, resolved${by}`
        : `[Resolved] INC-${i.number}: ${i.title.replace(/ is down$/, ' has recovered')}`;
    default:
      return `INC-${i.number}: ${i.title}`;
  }
}

function detailLine(n: Notice): string | undefined {
  if (n.slo) {
    return `Availability ${pct(n.slo.availability)}, ${pct(Math.max(0, n.slo.errorBudgetRemaining), 1)} of the error budget left.${n.service ? ` Service: ${n.service.name}.` : ''}`;
  }
  return n.message;
}

function linkFor(n: Notice): { url: string; label: string } | undefined {
  if (n.incident) return { url: n.incident.url, label: 'Open the incident in WatchersNex' };
  if (n.slo) return { url: n.slo.url, label: 'Open SLOs in WatchersNex' };
  return undefined;
}

const SLACK_ICON: Record<Notice['event'], string> = {
  'incident.opened': ':red_circle:',
  'incident.acknowledged': ':eyes:',
  'incident.severity_changed': ':arrows_counterclockwise:',
  'incident.resolved': ':large_green_circle:',
  'slo.fast_burn': ':fire:',
  'slo.exhausted': ':warning:',
  test: ':white_check_mark:',
};

/** Signature header value: t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">. */
export function signPayload(secret: string, timestamp: number, body: string): string {
  return `t=${timestamp},v1=${createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')}`;
}

/**
 * The request body (and extra headers) for one channel type. deliveryId is
 * stable across retries of the same job, so webhook receivers can drop
 * duplicates.
 */
export function buildRequest(
  type: ChannelType, notice: Notice, signingSecret?: string, now = new Date(), deliveryId: string = randomUUID(),
): { headers: Record<string, string>; body: string } {
  const title = headline(notice);
  const detail = detailLine(notice);
  const link = linkFor(notice);
  if (type === 'slack') {
    const lines = [`${SLACK_ICON[notice.event]} *${slackEscape(title)}*`];
    if (detail) lines.push(slackEscape(detail));
    if (link) lines.push(`<${link.url}|${link.label}>`);
    return { headers: {}, body: JSON.stringify({ text: lines.join('\n') }) };
  }
  if (type === 'teams') {
    // Adaptive Card, accepted by Teams "Workflows" webhooks (the successor to Office 365 connectors).
    const body: unknown[] = [{ type: 'TextBlock', text: title, weight: 'Bolder', size: 'Medium', wrap: true }];
    if (detail) body.push({ type: 'TextBlock', text: detail, wrap: true });
    const card = {
      $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
      type: 'AdaptiveCard',
      version: '1.4',
      body,
      ...(link ? { actions: [{ type: 'Action.OpenUrl', title: notice.incident ? 'Open the incident' : 'Open SLOs', url: link.url }] } : {}),
    };
    return { headers: {}, body: JSON.stringify({ type: 'message', attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive', content: card }] }) };
  }
  const payload = JSON.stringify({
    id: deliveryId,
    event: notice.event,
    occurredAt: notice.occurredAt ?? now.toISOString(),
    organisationId: notice.organisationId,
    summary: title,
    incident: notice.incident ?? null,
    service: notice.service ?? null,
    actor: notice.actor ?? null,
    change: notice.change ?? null,
    slo: notice.slo ?? null,
    message: notice.message ?? null,
  });
  const timestamp = Math.floor(now.getTime() / 1000);
  return {
    headers: {
      'X-WatchersNex-Event': notice.event,
      'X-WatchersNex-Delivery': deliveryId,
      ...(signingSecret ? { 'X-WatchersNex-Signature': signPayload(signingSecret, timestamp, payload) } : {}),
    },
    body: payload,
  };
}

/** One POST, 10 s timeout, success on any 2xx. */
export async function deliver(
  url: string, type: ChannelType, notice: Notice, signingSecret: string | undefined, policy: TargetPolicy = PUBLIC_ONLY, deliveryId?: string,
): Promise<DeliveryResult> {
  const { headers, body } = buildRequest(type, notice, signingSecret, new Date(), deliveryId);
  const result = await runHttpCheck(url, { method: 'POST', headers, body, bodyContentType: 'application/json', timeoutMs: 10_000, followRedirects: false, expectedStatus: { min: 200, max: 299 } }, policy);
  const detail = result.outcome === 'up' ? `Delivered (HTTP ${result.statusCode}).` : result.message;
  return { ok: result.outcome === 'up', statusCode: result.statusCode, detail: detail.slice(0, 300) };
}

/**
 * Queues a notice for every enabled channel whose events and severity
 * threshold match. Call it inside the tenant transaction that records the
 * event, so the notification exists if and only if the event does.
 */
export async function enqueueNotice(tx: Tx, notice: Notice & { event: NoticeEvent }, fallbackSeverity: Severity = 'sev2'): Promise<number> {
  const kind = noticeKind(notice.event);
  const severity = noticeSeverity(notice, fallbackSeverity);
  const channels = await tx.selectFrom('notification_channels').select(['id', 'min_severity', 'notify_on']).where('enabled', '=', true).execute();
  // A channel already told about this incident hears its later updates, even
  // if the severity has since dropped below the channel's threshold.
  const told = new Set<string>();
  if (notice.incident && notice.event !== 'incident.opened') {
    const rows = await tx.selectFrom('notification_jobs').select('channel_id').distinct().where('incident_id', '=', notice.incident.id).execute();
    for (const r of rows) told.add(r.channel_id);
  }
  const matching = channels.filter(
    (c) => c.notify_on.includes(kind) && (told.has(c.id) || SEVERITY_RANK[severity] <= SEVERITY_RANK[c.min_severity as Severity]),
  );
  if (!matching.length) return 0;
  const payload = JSON.stringify({ ...notice, occurredAt: notice.occurredAt ?? new Date().toISOString() });
  await tx
    .insertInto('notification_jobs')
    .values(matching.map((c) => ({
      id: randomUUID(), organisation_id: notice.organisationId, channel_id: c.id, incident_id: notice.incident?.id ?? null,
      event: notice.event, payload,
    })))
    .execute();
  return matching.length;
}

/** Wait before attempt n+1 after n failed attempts; 6 attempts over about 2¾ hours. */
export const RETRY_BACKOFF_SECONDS = [30, 120, 600, 1800, 7200];
export const MAX_ATTEMPTS = RETRY_BACKOFF_SECONDS.length + 1;

export interface NotifierOptions {
  db: Db;
  box?: SecretBox;
  logger: Logger;
  policy?: TargetPolicy;
  batchSize?: number;
  concurrency?: number;
  /** Overrides the backoff (tests). */
  backoffSeconds?: number[];
}

/**
 * Sends queued notifications. Runs in the worker beside the check engine;
 * several workers can run it at once because claiming is atomic and leased.
 */
export class Notifier {
  private readonly backoff: number[];

  constructor(private readonly options: NotifierOptions) {
    this.backoff = options.backoffSeconds ?? RETRY_BACKOFF_SECONDS;
  }

  /** Claims and sends one batch; returns how many jobs were processed. */
  async tick(): Promise<number> {
    const jobs = await withAppRole(this.options.db, async (tx) =>
      (await sql<{ id: string; organisation_id: string }>`SELECT * FROM wnx_claim_notification_jobs(${this.options.batchSize ?? 20})`.execute(tx)).rows,
    );
    const concurrency = this.options.concurrency ?? 10;
    for (let i = 0; i < jobs.length; i += concurrency) {
      await Promise.all(jobs.slice(i, i + concurrency).map((j) => this.process(j.id, j.organisation_id)));
    }
    return jobs.length;
  }

  /** Deletes finished jobs older than 30 days. */
  async purge(): Promise<void> {
    await withAppRole(this.options.db, (tx) => sql`SELECT wnx_purge_notification_jobs(30)`.execute(tx));
  }

  private async process(jobId: string, orgId: string): Promise<void> {
    try {
      const loaded = await withTenant(this.options.db, orgId, async (tx) => {
        const job = await tx.selectFrom('notification_jobs').selectAll().where('id', '=', jobId).executeTakeFirst();
        if (!job || job.status !== 'pending') return undefined;
        const channel = await tx.selectFrom('notification_channels').selectAll().where('id', '=', job.channel_id).executeTakeFirst();
        return { job, channel };
      });
      if (!loaded) return;
      const { job, channel } = loaded;
      const notice = (typeof job.payload === 'string' ? JSON.parse(job.payload) : job.payload) as Notice;

      if (!channel || !channel.enabled) {
        await this.finish(orgId, job.id, 'cancelled', job.attempts, 'The channel was turned off before this could be sent.');
        return;
      }

      let result: DeliveryResult;
      try {
        if (!this.options.box) throw new Error('no encryption key configured');
        const url = this.options.box.open(channel.url_ciphertext, urlContext(channel.id)).toString('utf8');
        const secret = channel.signing_secret_ciphertext ? this.options.box.open(channel.signing_secret_ciphertext, secretContext(channel.id)).toString('utf8') : undefined;
        result = await deliver(url, channel.type, notice, secret, this.options.policy, job.id);
      } catch (error) {
        this.options.logger.error({ err: error, channelId: channel.id, jobId: job.id }, 'channel delivery failed');
        result = { ok: false, detail: 'The channel could not be read. Re-enter its URL.' };
      }

      const attempts = job.attempts + 1;
      const final = result.ok || attempts >= MAX_ATTEMPTS;
      const status = result.ok ? 'delivered' : final ? 'failed' : 'pending';
      const retryIn = this.backoff[Math.min(attempts - 1, this.backoff.length - 1)] ?? 60;
      const channelDetail = result.ok || final ? result.detail : `${result.detail} Retrying (attempt ${attempts} of ${MAX_ATTEMPTS}).`.slice(0, 300);

      await withTenant(this.options.db, orgId, async (tx) => {
        await tx
          .updateTable('notification_jobs')
          .set({
            status, attempts, last_error: result.ok ? null : result.detail,
            next_attempt_at: final ? new Date() : new Date(Date.now() + retryIn * 1000),
            finished_at: final ? new Date() : null,
          })
          .where('id', '=', job.id)
          .execute();
        await tx
          .updateTable('notification_channels')
          .set({ last_delivery_at: new Date(), last_delivery_ok: result.ok, last_delivery_detail: channelDetail })
          .where('id', '=', channel.id)
          .execute();
        // The timeline records the outcome once, not every retry.
        if (final && job.incident_id) {
          await tx
            .insertInto('incident_events')
            .values({
              id: randomUUID(), organisation_id: orgId, incident_id: job.incident_id, type: 'notified',
              details: JSON.stringify({ channel: channel.type, name: channel.name, event: job.event.replace(/^incident\./, ''), ok: result.ok, detail: result.detail, attempts }),
            })
            .execute();
        }
      });
    } catch (error) {
      // The lease expires and another tick retries the job.
      this.options.logger.error({ err: error, jobId }, 'notification job failed');
    }
  }

  private async finish(orgId: string, jobId: string, status: 'cancelled', attempts: number, detail: string): Promise<void> {
    await withTenant(this.options.db, orgId, (tx) =>
      tx.updateTable('notification_jobs').set({ status, attempts, last_error: detail, finished_at: new Date() }).where('id', '=', jobId).execute(),
    );
  }
}
