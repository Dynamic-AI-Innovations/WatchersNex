import { createHmac, randomUUID } from 'node:crypto';
import type { Logger } from 'pino';
import type { SecretBox } from '../common/secret-box.js';
import { Db, withTenant } from '../db/database.js';
import { runHttpCheck } from '../monitoring/checks.js';
import { PUBLIC_ONLY, TargetPolicy } from '../monitoring/ssrf.js';

/**
 * Incident notifications to Slack, Microsoft Teams and signed webhooks
 * (FR-012). Every delivery goes through the same SSRF guard as monitor checks:
 * public addresses only, the connection pinned to the checked address, and no
 * redirects for POST.
 */
export type ChannelType = 'webhook' | 'slack' | 'teams';
type Severity = 'sev1' | 'sev2' | 'sev3' | 'sev4';
const SEVERITY_RANK: Record<Severity, number> = { sev1: 1, sev2: 2, sev3: 3, sev4: 4 };

export interface IncidentNotice {
  event: 'incident.opened' | 'incident.resolved' | 'test';
  organisationId: string;
  incident?: { id: string; number: number; title: string; severity: Severity; status: 'open' | 'resolved'; startedAt: Date; resolvedAt: Date | null; url: string };
  service?: { id: string; name: string };
  /** Latest check result in plain words; never response bodies or headers. */
  message?: string;
}

export interface DeliveryResult {
  ok: boolean;
  statusCode?: number;
  detail: string;
}

export const urlContext = (channelId: string) => `channel-url:${channelId}`;
export const secretContext = (channelId: string) => `channel-secret:${channelId}`;

/** Slack mrkdwn: escape the three control characters in customer-typed text. */
function slackEscape(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function headline(n: IncidentNotice): string {
  if (!n.incident) return 'Test notification from WatchersNex. This channel is connected.';
  const i = n.incident;
  return n.event === 'incident.opened'
    ? `[${i.severity.toUpperCase()}] INC-${i.number}: ${i.title}`
    : `[Resolved] INC-${i.number}: ${i.title.replace(/ is down$/, ' has recovered')}`;
}

/** Signature header value: t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">. */
export function signPayload(secret: string, timestamp: number, body: string): string {
  return `t=${timestamp},v1=${createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')}`;
}

/** The request body (and extra headers) for one channel type. */
export function buildRequest(type: ChannelType, notice: IncidentNotice, signingSecret?: string, now = new Date()): { headers: Record<string, string>; body: string } {
  const title = headline(notice);
  const i = notice.incident;
  if (type === 'slack') {
    const icon = notice.event === 'incident.opened' ? ':red_circle:' : notice.event === 'incident.resolved' ? ':large_green_circle:' : ':white_check_mark:';
    const lines = [`${icon} *${slackEscape(title)}*`];
    if (notice.message) lines.push(slackEscape(notice.message));
    if (i) lines.push(`<${i.url}|Open the incident in WatchersNex>`);
    return { headers: {}, body: JSON.stringify({ text: lines.join('\n') }) };
  }
  if (type === 'teams') {
    // Adaptive Card, accepted by Teams "Workflows" webhooks (the successor to Office 365 connectors).
    const body: unknown[] = [{ type: 'TextBlock', text: title, weight: 'Bolder', size: 'Medium', wrap: true }];
    if (notice.message) body.push({ type: 'TextBlock', text: notice.message, wrap: true });
    const card = {
      $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
      type: 'AdaptiveCard',
      version: '1.4',
      body,
      ...(i ? { actions: [{ type: 'Action.OpenUrl', title: 'Open the incident', url: i.url }] } : {}),
    };
    return { headers: {}, body: JSON.stringify({ type: 'message', attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive', content: card }] }) };
  }
  const deliveryId = randomUUID();
  const payload = JSON.stringify({
    id: deliveryId,
    event: notice.event,
    occurredAt: now.toISOString(),
    organisationId: notice.organisationId,
    summary: title,
    incident: i ? { ...i, startedAt: i.startedAt.toISOString(), resolvedAt: i.resolvedAt?.toISOString() ?? null } : null,
    service: notice.service ?? null,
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
export async function deliver(url: string, type: ChannelType, notice: IncidentNotice, signingSecret: string | undefined, policy: TargetPolicy = PUBLIC_ONLY): Promise<DeliveryResult> {
  const { headers, body } = buildRequest(type, notice, signingSecret);
  const result = await runHttpCheck(url, { method: 'POST', headers, body, bodyContentType: 'application/json', timeoutMs: 10_000, followRedirects: false, expectedStatus: { min: 200, max: 299 } }, policy);
  const detail = result.outcome === 'up' ? `Delivered (HTTP ${result.statusCode}).` : result.message;
  return { ok: result.outcome === 'up', statusCode: result.statusCode, detail: detail.slice(0, 300) };
}

export interface ChannelDispatchOptions {
  db: Db;
  box?: SecretBox;
  logger: Logger;
  policy?: TargetPolicy;
  retryDelayMs?: number;
}

/**
 * Sends an incident event to every enabled channel whose severity threshold
 * and events match. Failures are retried once, recorded on the channel and in
 * the incident timeline, and never undo the incident.
 */
export async function dispatchToChannels(options: ChannelDispatchOptions, notice: IncidentNotice): Promise<void> {
  const i = notice.incident;
  if (!i) return;
  const kind = notice.event === 'incident.opened' ? 'opened' : 'resolved';
  const channels = await withTenant(options.db, notice.organisationId, (tx) =>
    tx.selectFrom('notification_channels').selectAll().where('enabled', '=', true).execute(),
  );
  const matching = channels.filter((c) => SEVERITY_RANK[i.severity] <= SEVERITY_RANK[c.min_severity as Severity] && c.notify_on.includes(kind));
  if (!matching.length) return;

  const results = await Promise.all(
    matching.map(async (c) => {
      let result: DeliveryResult;
      try {
        if (!options.box) throw new Error('no encryption key configured');
        const url = options.box.open(c.url_ciphertext, urlContext(c.id)).toString('utf8');
        const secret = c.signing_secret_ciphertext ? options.box.open(c.signing_secret_ciphertext, secretContext(c.id)).toString('utf8') : undefined;
        result = await deliver(url, c.type, notice, secret, options.policy);
        if (!result.ok) {
          await new Promise((r) => setTimeout(r, options.retryDelayMs ?? 2_000));
          result = await deliver(url, c.type, notice, secret, options.policy);
        }
      } catch (error) {
        options.logger.error({ err: error, channelId: c.id }, 'channel delivery failed');
        result = { ok: false, detail: 'The channel could not be read. Re-enter its URL.' };
      }
      return { channel: c, result };
    }),
  );

  await withTenant(options.db, notice.organisationId, async (tx) => {
    for (const { channel, result } of results) {
      await tx
        .updateTable('notification_channels')
        .set({ last_delivery_at: new Date(), last_delivery_ok: result.ok, last_delivery_detail: result.detail })
        .where('id', '=', channel.id)
        .execute();
      await tx
        .insertInto('incident_events')
        .values({
          id: randomUUID(), organisation_id: notice.organisationId, incident_id: i.id, type: 'notified',
          details: JSON.stringify({ channel: channel.type, name: channel.name, event: kind, ok: result.ok, detail: result.detail }),
        })
        .execute();
    }
  });
}
