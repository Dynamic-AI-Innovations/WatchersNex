import { sql } from 'kysely';
import type { Logger } from 'pino';
import { Db, withAppRole, withTenant } from '../db/database.js';
import type { EmailSender } from '../email/email.js';
import { enqueueNotice, Notice, Severity } from '../integrations/delivery.js';
import { resolveRecipients } from '../monitoring/alert-policies.service.js';
import { severityFor } from '../monitoring/evaluator.js';
import { DAY, nextAlertState, SloAlertState, sloStatus } from './slo-math.js';

export interface SloAlerterOptions {
  db: Db;
  logger: Logger;
  email: EmailSender;
  appBaseUrl: string;
}

interface PendingEmail {
  orgId: string;
  recipients: string[];
  notice: Notice;
}

/**
 * Evaluates every SLO about once a minute and alerts when one starts burning
 * its error budget fast or uses it up. Alerts go to alert rules that include
 * "SLO alerts" (email) and to channels that include them (queued). Each SLO's
 * alert state is stored, so a condition alerts once, not on every pass; rows
 * are locked while evaluated, so two workers never both alert.
 */
export class SloAlerter {
  constructor(private readonly options: SloAlerterOptions) {}

  async tick(now = Date.now()): Promise<number> {
    const orgs = await withAppRole(this.options.db, async (tx) =>
      (await sql<{ organisation_id: string }>`SELECT organisation_id FROM wnx_orgs_with_slos()`.execute(tx)).rows,
    );
    let alerts = 0;
    for (const { organisation_id: orgId } of orgs) {
      try {
        const emails = await this.evaluateOrg(orgId, now);
        alerts += emails.length;
        for (const e of emails) await this.sendEmails(e);
      } catch (error) {
        this.options.logger.error({ err: error, orgId }, 'SLO evaluation failed');
      }
    }
    return alerts;
  }

  private async evaluateOrg(orgId: string, now: number): Promise<PendingEmail[]> {
    return withTenant(this.options.db, orgId, async (tx) => {
      const slos = await tx
        .selectFrom('slos')
        .select(['id', 'name', 'target', 'window_days', 'monitor_id', 'alert_state', 'alert_changed_at'])
        .forUpdate()
        .execute();
      if (!slos.length) return [];
      const monitors = await tx
        .selectFrom('monitors')
        .select(['id', 'name', 'criticality', 'created_at'])
        .where('id', 'in', [...new Set(slos.map((s) => s.monitor_id))])
        .where('deleted_at', 'is', null)
        .execute();
      const since = new Date(now - 90 * DAY);
      const incidents = await tx
        .selectFrom('incidents')
        .select(['monitor_id', 'started_at', 'resolved_at'])
        .where('monitor_id', 'in', monitors.length ? monitors.map((m) => m.id) : ['00000000-0000-0000-0000-000000000000'])
        .where((eb) => eb.or([eb('resolved_at', 'is', null), eb('resolved_at', '>', since)]))
        .execute();

      const pending: PendingEmail[] = [];
      for (const s of slos) {
        const monitor = monitors.find((m) => m.id === s.monitor_id);
        if (!monitor) continue;
        const status = sloStatus(Number(s.target), s.window_days, monitor.created_at, incidents.filter((i) => i.monitor_id === s.monitor_id), now);
        const { state, alert } = nextAlertState(s.alert_state as SloAlertState, s.alert_changed_at, status, now);
        if (state === s.alert_state) continue;
        await tx.updateTable('slos').set({ alert_state: state, alert_changed_at: new Date(now) }).where('id', '=', s.id).execute();
        if (!alert) continue;

        const severity: Severity = severityFor(monitor.criticality);
        const notice: Notice & { event: 'slo.fast_burn' | 'slo.exhausted' } = {
          event: state === 'exhausted' ? 'slo.exhausted' : 'slo.fast_burn',
          organisationId: orgId,
          occurredAt: new Date(now).toISOString(),
          service: { id: monitor.id, name: monitor.name },
          slo: {
            id: s.id, name: s.name, target: Number(s.target), windowDays: s.window_days, availability: status.availability,
            errorBudgetRemaining: status.errorBudgetRemaining, burnRate1h: status.burnRate1h,
            url: `${this.options.appBaseUrl}/o/${orgId}/slos`,
          },
        };
        await enqueueNotice(tx, notice, severity);
        const recipients = await resolveRecipients(tx, severity, 'slo');
        if (recipients.length) pending.push({ orgId, recipients, notice });
      }
      return pending;
    });
  }

  /** Email failures are logged per recipient and never undo the state change. */
  private async sendEmails({ recipients, notice }: PendingEmail): Promise<void> {
    const s = notice.slo!;
    const exhausted = notice.event === 'slo.exhausted';
    const pct = (n: number | null) => (n === null ? 'n/a' : `${(n * 100).toFixed(3)}%`);
    const subject = exhausted ? `[SLO] ${s.name}: error budget used up` : `[SLO] ${s.name}: error budget burning fast`;
    const text = [
      exhausted
        ? `The ${s.target}% target over ${s.windowDays} days for ${notice.service?.name ?? 'this service'} has no error budget left.`
        : `${notice.service?.name ?? 'This service'} is using its error budget ${s.burnRate1h}x faster than the ${s.target}% target allows, measured over the last hour.`,
      `Availability over the window: ${pct(s.availability)}. Error budget left: ${pct(Math.max(0, s.errorBudgetRemaining))}.`,
      '',
      `SLOs: ${s.url}`,
    ].join('\n');
    for (const to of recipients) {
      try {
        await this.options.email.send({ kind: 'slo-alert', to, subject, text });
      } catch (error) {
        this.options.logger.error({ err: error, sloId: s.id }, 'SLO alert email failed');
      }
    }
  }
}
