import { randomBytes, randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { z } from 'zod';
import { ProblemException } from '../common/problem.filter.js';
import { SECRET_BOX, SecretBox } from '../common/secret-box.js';
import { Db, isUuid, Tx, withTenant } from '../db/database.js';
import { DB } from '../db/database.module.js';
import type { RequestMeta } from '../identity/auth.service.js';
import { MONITOR_POLICY } from '../monitoring/policy.js';
import { parseTargetUrl, PUBLIC_ONLY, TargetPolicy, TargetRejected } from '../monitoring/ssrf.js';
import { ChannelType, deliver, DeliveryResult, secretContext, urlContext } from './delivery.js';

const SLACK_HOSTS = new Set(['hooks.slack.com', 'hooks.slack-gov.com']);
/** Teams "Workflows" webhooks (Power Automate) and legacy incoming webhooks. */
const TEAMS_HOST_SUFFIXES = ['.webhook.office.com', '.logic.azure.com', '.api.powerplatform.com'];

const base = {
  name: z.string().trim().min(1).max(120),
  minSeverity: z.enum(['sev1', 'sev2', 'sev3', 'sev4']).default('sev4'),
  notifyOn: z.array(z.enum(['opened', 'resolved', 'updated', 'slo'])).min(1, 'choose at least one event').max(4).transform((a) => [...new Set(a)]).default(['opened', 'resolved']),
  enabled: z.boolean().default(true),
};
export const createChannelSchema = z.object({ ...base, type: z.enum(['webhook', 'slack', 'teams']), url: z.string().trim().min(1).max(2000) });
/** The type can't change; the URL is replaced only when sent. */
export const updateChannelSchema = z.object({ ...base, url: z.string().trim().min(1).max(2000).optional() });

function notFound(): ProblemException {
  return new ProblemException(404, 'not-found', 'Not found', 'Channel not found.');
}

function badUrl(message: string): ProblemException {
  return new ProblemException(422, 'validation', 'Invalid request', message, [{ field: 'url', message }]);
}

/** A short, non-secret label: the host and the last four characters. */
export function urlHint(url: URL): string {
  const tail = `${url.pathname}${url.search}`.replace(/\/+$/, '');
  return tail.length > 4 ? `${url.host}/…${tail.slice(-4)}` : url.host;
}

@Injectable()
export class ChannelsService {
  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(SECRET_BOX) private readonly box: SecretBox,
    @Inject(MONITOR_POLICY) private readonly policy: TargetPolicy,
  ) {}

  /** Checks a channel URL without network access; DNS is checked again on every delivery. */
  validateUrl(type: ChannelType, raw: string): URL {
    let url: URL;
    try {
      url = parseTargetUrl(raw);
    } catch (error) {
      throw badUrl((error as TargetRejected).message);
    }
    // Plain HTTP only where the SSRF policy is a test policy (local fixtures).
    if (url.protocol !== 'https:' && this.policy === PUBLIC_ONLY) throw badUrl('Use an https:// address. Alerts are never sent over plain HTTP.');
    const host = url.hostname.toLowerCase();
    if (type === 'slack' && !(SLACK_HOSTS.has(host) && /^\/(services|triggers)\//.test(url.pathname))) {
      throw badUrl('Paste a Slack incoming webhook URL. It starts with https://hooks.slack.com/services/.');
    }
    if (type === 'teams' && !TEAMS_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
      throw badUrl('Paste a Microsoft Teams Workflows webhook URL (from "Post to a channel when a webhook request is received").');
    }
    return url;
  }

  async list(orgId: string) {
    return withTenant(this.db, orgId, async (tx) => (await tx.selectFrom('notification_channels').selectAll().orderBy('name').execute()).map(shape));
  }

  /** For webhooks, the signing secret is returned here and on rotation only. */
  async create(orgId: string, userId: string, input: z.infer<typeof createChannelSchema>, meta: RequestMeta) {
    const url = this.validateUrl(input.type, input.url);
    const id = randomUUID();
    const signingSecret = input.type === 'webhook' ? `whsec_${randomBytes(32).toString('base64url')}` : undefined;
    const sealedUrl = this.box.seal(url.toString(), urlContext(id));
    const sealedSecret = signingSecret ? this.box.seal(signingSecret, secretContext(id)) : null;
    return withTenant(this.db, orgId, async (tx) => {
      const count = await tx.selectFrom('notification_channels').select((eb) => eb.fn.countAll<number>().as('n')).executeTakeFirstOrThrow();
      if (Number(count.n) >= 20) throw new ProblemException(422, 'limit-reached', 'Too many channels', 'An organisation can have at most 20 alert channels.');
      const row = await tx
        .insertInto('notification_channels')
        .values({
          id, organisation_id: orgId, name: input.name, type: input.type, url_ciphertext: sealedUrl, url_hint: urlHint(url), signing_secret_ciphertext: sealedSecret,
          min_severity: input.minSeverity, notify_on: input.notifyOn, enabled: input.enabled, created_by: userId,
        })
        .returningAll()
        .executeTakeFirstOrThrow();
      await audit(tx, orgId, userId, 'channel.create', id, meta, { name: input.name, type: input.type, host: url.host });
      return { ...shape(row), ...(signingSecret ? { signingSecret } : {}) };
    });
  }

  async update(orgId: string, userId: string, id: string, input: z.infer<typeof updateChannelSchema>, meta: RequestMeta) {
    if (!isUuid(id)) throw notFound();
    return withTenant(this.db, orgId, async (tx) => {
      const current = await tx.selectFrom('notification_channels').select(['type']).where('id', '=', id).executeTakeFirst();
      if (!current) throw notFound();
      const url = input.url !== undefined ? this.validateUrl(current.type, input.url) : undefined;
      const row = await tx
        .updateTable('notification_channels')
        .set({
          name: input.name, min_severity: input.minSeverity, notify_on: input.notifyOn, enabled: input.enabled, updated_at: new Date(),
          ...(url ? { url_ciphertext: this.box.seal(url.toString(), urlContext(id)), url_hint: urlHint(url), last_delivery_at: null, last_delivery_ok: null, last_delivery_detail: null } : {}),
        })
        .where('id', '=', id)
        .returningAll()
        .executeTakeFirstOrThrow();
      await audit(tx, orgId, userId, 'channel.update', id, meta, { name: input.name, enabled: input.enabled, urlChanged: Boolean(url) });
      return shape(row);
    });
  }

  async rotateSecret(orgId: string, userId: string, id: string, meta: RequestMeta) {
    if (!isUuid(id)) throw notFound();
    const signingSecret = `whsec_${randomBytes(32).toString('base64url')}`;
    return withTenant(this.db, orgId, async (tx) => {
      const row = await tx
        .updateTable('notification_channels')
        .set({ signing_secret_ciphertext: this.box.seal(signingSecret, secretContext(id)), updated_at: new Date() })
        .where('id', '=', id)
        .where('type', '=', 'webhook')
        .returningAll()
        .executeTakeFirst();
      if (!row) throw notFound();
      await audit(tx, orgId, userId, 'channel.rotate_secret', id, meta, { name: row.name });
      return { ...shape(row), signingSecret };
    });
  }

  async remove(orgId: string, userId: string, id: string, meta: RequestMeta) {
    if (!isUuid(id)) throw notFound();
    await withTenant(this.db, orgId, async (tx) => {
      const row = await tx.deleteFrom('notification_channels').where('id', '=', id).returning('name').executeTakeFirst();
      if (!row) throw notFound();
      await audit(tx, orgId, userId, 'channel.delete', id, meta, { name: row.name });
    });
  }

  /** Sends a test message now and records the outcome on the channel. */
  async test(orgId: string, userId: string, id: string, meta: RequestMeta): Promise<DeliveryResult> {
    if (!isUuid(id)) throw notFound();
    const channel = await withTenant(this.db, orgId, (tx) => tx.selectFrom('notification_channels').selectAll().where('id', '=', id).executeTakeFirst());
    if (!channel) throw notFound();
    const url = this.box.open(channel.url_ciphertext, urlContext(id)).toString('utf8');
    const secret = channel.signing_secret_ciphertext ? this.box.open(channel.signing_secret_ciphertext, secretContext(id)).toString('utf8') : undefined;
    const result = await deliver(url, channel.type, { event: 'test', organisationId: orgId }, secret, this.policy);
    await withTenant(this.db, orgId, async (tx) => {
      await tx.updateTable('notification_channels').set({ last_delivery_at: new Date(), last_delivery_ok: result.ok, last_delivery_detail: result.detail }).where('id', '=', id).execute();
      await audit(tx, orgId, userId, 'channel.test', id, meta, { ok: result.ok });
    });
    return result;
  }
}

function shape(r: {
  id: string; name: string; type: string; url_hint: string; min_severity: string; notify_on: string[]; enabled: boolean;
  last_delivery_at: Date | null; last_delivery_ok: boolean | null; last_delivery_detail: string | null; signing_secret_ciphertext: Buffer | null; updated_at: Date;
}) {
  return {
    id: r.id, name: r.name, type: r.type, urlHint: r.url_hint, minSeverity: r.min_severity, notifyOn: r.notify_on, enabled: r.enabled,
    signed: r.signing_secret_ciphertext !== null,
    lastDelivery: r.last_delivery_at ? { at: r.last_delivery_at, ok: r.last_delivery_ok, detail: r.last_delivery_detail } : null,
    updatedAt: r.updated_at,
  };
}

async function audit(tx: Tx, orgId: string, userId: string, action: string, id: string, meta: RequestMeta, metadata: unknown) {
  await tx
    .insertInto('audit_events')
    .values({ id: randomUUID(), organisation_id: orgId, actor_id: userId, actor_type: 'user', action, resource_type: 'channel', resource_id: id, ip: meta.ip, metadata: JSON.stringify(metadata) })
    .execute();
}
