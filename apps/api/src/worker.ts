import { createLogger } from './common/logger.js';
import { loadConfig } from './config/config.js';
import { sql } from 'kysely';
import { createDb, withAppRole } from './db/database.js';
import { LogEmailSender } from './email/email.js';
import { PostmarkEmailSender } from './email/postmark.js';
import { MonitoringEngine } from './monitoring/engine.js';
import { SecretBox } from './common/secret-box.js';
import { Notifier } from './integrations/delivery.js';
import { SloAlerter } from './reliability/slo-alerts.js';

/**
 * Check worker: a separate process from the API (ADR-001), so check load can
 * never slow user-facing requests. Run several for more capacity: claiming is
 * atomic, so no check runs twice.
 */
async function main(): Promise<void> {
  const config = loadConfig();
  const logger = createLogger(config.LOG_LEVEL).child({ component: 'worker' });
  const { db } = createDb(config.DATABASE_URL, config.DATABASE_POOL_MAX);
  const email =
    config.EMAIL_TRANSPORT === 'postmark'
      ? new PostmarkEmailSender(config.POSTMARK_SERVER_TOKEN as string, config.EMAIL_FROM)
      : new LogEmailSender(logger, config.EMAIL_LOG_LINKS);
  const box = new SecretBox(config.DATA_ENCRYPTION_KEY);
  const engine = new MonitoringEngine({ db, logger, email, box, region: config.PROBE_REGION, appBaseUrl: config.APP_BASE_URL });

  const notifier = new Notifier({ db, box, logger: logger.child({ loop: 'notifier' }) });
  const sloAlerter = new SloAlerter({ db, logger: logger.child({ loop: 'slo' }), email, appBaseUrl: config.APP_BASE_URL });

  let stopping = false;
  const stop = () => {
    stopping = true;
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
  /** Sleeps in short steps so shutdown is never held up by a long idle wait. */
  const sleep = async (ms: number) => {
    for (let waited = 0; waited < ms && !stopping; waited += 1000) await new Promise((r) => setTimeout(r, Math.min(1000, ms - waited)));
  };

  /** Runs one loop until shutdown; a failing pass backs off and never stops the others. */
  const loop = async (name: string, pass: () => Promise<number>, idleMs: number) => {
    while (!stopping) {
      try {
        const processed = await pass();
        if (processed === 0) await sleep(idleMs);
      } catch (error) {
        logger.error({ err: error, loop: name }, 'worker pass failed');
        await sleep(5000);
      }
    }
  };

  await engine.maintainPartitions();
  let lastMaintenance = Date.now();
  logger.info({ region: config.PROBE_REGION }, 'worker started');

  await Promise.all([
    // Checks.
    loop('checks', async () => {
      const processed = await engine.tick();
      if (Date.now() - lastMaintenance > 60 * 60 * 1000) {
        lastMaintenance = Date.now();
        await engine.maintainPartitions();
        await notifier.purge();
        // Retention: long-expired sessions, tokens, invitations and rate-limit windows.
        const purged = await withAppRole(db, async (tx) => (await sql<{ purged: unknown }>`SELECT wnx_purge_expired() AS purged`.execute(tx)).rows[0]?.purged);
        logger.info({ purged }, 'retention purge done');
      }
      return processed;
    }, 1000),
    // Slack, Teams and webhook deliveries, with retries (TD-015).
    loop('notifier', () => notifier.tick(), 1000),
    // SLO burn alerts, once a minute.
    loop('slo', async () => {
      await sloAlerter.tick();
      return 0;
    }, 60_000),
  ]);
  logger.info('worker stopping');
  await db.destroy();
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
