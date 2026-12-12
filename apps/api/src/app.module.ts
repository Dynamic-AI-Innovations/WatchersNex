import { DynamicModule, Module } from '@nestjs/common';
import type { Logger } from 'pino';
import { LOGGER } from './common/logger.js';
import { APP_CONFIG, AppConfig } from './config/config.js';
import { DatabaseModule, DB } from './db/database.module.js';
import type { Db } from './db/database.js';
import { PgRateLimitStore, RATE_LIMIT_STORE, RateLimitStore } from './common/rate-limit.js';
import { EMAIL_SENDER, EmailSender, LogEmailSender } from './email/email.js';
import { PostmarkEmailSender } from './email/postmark.js';
import { HealthController } from './health/health.controller.js';
import { AuthController } from './identity/auth.controller.js';
import { AuthGuard } from './identity/auth.guard.js';
import { AuthService } from './identity/auth.service.js';
import { MfaController } from './identity/mfa.controller.js';
import { MfaService } from './identity/mfa.service.js';
import { SECRET_BOX, SecretBox } from './common/secret-box.js';
import { IncidentsService } from './monitoring/incidents.service.js';
import { MonitoringController } from './monitoring/monitoring.controller.js';
import { MonitorsService } from './monitoring/monitors.service.js';
import { MONITOR_POLICY } from './monitoring/policy.js';
import { PUBLIC_ONLY, TargetPolicy } from './monitoring/ssrf.js';
import { AlertPoliciesService } from './monitoring/alert-policies.service.js';
import { ReportsService } from './monitoring/reports.service.js';
import { DOMAIN_LOOKUP, DomainsService, publicTxtLookup, TxtLookup } from './monitoring/domains.service.js';
import { MaintenanceService } from './monitoring/maintenance.service.js';
import { OperationsController, PublicStatusController } from './monitoring/operations.controller.js';
import { HeartbeatController } from './monitoring/heartbeat.controller.js';
import { StatusPagesService } from './monitoring/status-pages.service.js';
import { MembersService } from './tenancy/members.service.js';
import { OrgsController } from './tenancy/orgs.controller.js';
import { AccountController, InvitationsController, SettingsController } from './tenancy/settings.controller.js';
import { WorkspaceService } from './tenancy/workspace.service.js';
import { ApiKeysService } from './identity/api-keys.service.js';
import { BREACH_CHECKER, BreachChecker, NO_BREACH_CHECK, PwnedPasswordsChecker } from './identity/breach.js';
import { ChannelsService } from './integrations/channels.service.js';
import { IntegrationsController } from './integrations/integrations.controller.js';
import { ReliabilityController } from './reliability/reliability.controller.js';
import { OpenApiController } from './openapi/openapi.controller.js';
import { ReliabilityService } from './reliability/reliability.service.js';
import { OrgsService } from './tenancy/orgs.service.js';

export interface AppOverrides {
  /** Tests replace email delivery with an in-memory sender. */
  emailSender?: EmailSender;
  /** Tests allow loopback targets; production always uses PUBLIC_ONLY. */
  monitorPolicy?: TargetPolicy;
  /** Tests answer DNS TXT lookups for domain verification themselves. */
  domainLookup?: TxtLookup;
  /** Tests decide which passwords count as breached. */
  breachChecker?: BreachChecker;
  /** Tests may isolate rate-limit counters; production shares them in PostgreSQL. */
  rateLimitStore?: RateLimitStore;
}

/** Tests never call the real breach service unless they ask for it. */
function breachCheckerFor(config: AppConfig, logger: Logger): BreachChecker {
  return config.PASSWORD_BREACH_CHECK && config.NODE_ENV !== 'test' ? new PwnedPasswordsChecker(logger) : NO_BREACH_CHECK;
}

function emailSenderFor(config: AppConfig, logger: Logger): EmailSender {
  if (config.EMAIL_TRANSPORT === 'postmark') {
    return new PostmarkEmailSender(config.POSTMARK_SERVER_TOKEN as string, config.EMAIL_FROM);
  }
  return new LogEmailSender(logger, config.EMAIL_LOG_LINKS);
}

@Module({})
export class AppModule {
  static forRoot(config: AppConfig, logger: Logger, overrides: AppOverrides = {}): DynamicModule {
    return {
      module: AppModule,
      global: true,
      imports: [DatabaseModule],
      controllers: [HealthController, AuthController, AccountController, MfaController, OrgsController, SettingsController, InvitationsController, MonitoringController, OperationsController, PublicStatusController, HeartbeatController, IntegrationsController, ReliabilityController, OpenApiController],
      providers: [
        { provide: APP_CONFIG, useValue: config },
        { provide: LOGGER, useValue: logger },
        { provide: EMAIL_SENDER, useValue: overrides.emailSender ?? emailSenderFor(config, logger) },
        AuthService,
        MfaService,
        { provide: SECRET_BOX, useValue: new SecretBox(config.DATA_ENCRYPTION_KEY) },
        AuthGuard,
        OrgsService,
        MonitorsService,
        IncidentsService,
        MembersService,
        WorkspaceService,
        AlertPoliciesService,
        ReportsService,
        DomainsService,
        MaintenanceService,
        StatusPagesService,
        ApiKeysService,
        ChannelsService,
        ReliabilityService,
        { provide: BREACH_CHECKER, useValue: overrides.breachChecker ?? breachCheckerFor(config, logger) },
        { provide: DOMAIN_LOOKUP, useValue: overrides.domainLookup ?? publicTxtLookup },
        { provide: RATE_LIMIT_STORE, useFactory: (db: Db) => overrides.rateLimitStore ?? new PgRateLimitStore(db), inject: [DB] },
        { provide: MONITOR_POLICY, useValue: overrides.monitorPolicy ?? PUBLIC_ONLY },
      ],
      exports: [APP_CONFIG, LOGGER, EMAIL_SENDER, SECRET_BOX],
    };
  }
}
