import { Generated, Kysely, PostgresDialect, sql, Transaction } from 'kysely';
import { currentRequestContext } from '../common/request-context.js';
import { Pool } from 'pg';

/** Table types, added module by module as migrations land. */
export interface Database {
  users: {
    id: string;
    email: string;
    name: string;
    password_hash: string;
    email_verified_at: Date | null;
    status: Generated<'active' | 'locked' | 'deleted'>;
    is_platform_admin: Generated<boolean>;
    failed_login_count: Generated<number>;
    locked_until: Date | null;
    password_changed_at: Generated<Date>;
    created_at: Generated<Date>;
  };
  sessions: {
    id: string;
    user_id: string;
    token_hash: Buffer;
    mfa_verified: Generated<boolean>;
    ip: string | null;
    user_agent: string | null;
    created_at: Generated<Date>;
    last_seen_at: Generated<Date>;
    expires_at: Date;
    revoked_at: Date | null;
    mfa_failures: Generated<number>;
  };
  mfa_factors: {
    id: string;
    user_id: string;
    type: 'totp';
    secret_ciphertext: Buffer;
    confirmed_at: Date | null;
    created_at: Generated<Date>;
    last_used_step: string | null;
  };
  mfa_recovery_codes: {
    id: string;
    user_id: string;
    code_hash: Buffer;
    used_at: Date | null;
    created_at: Generated<Date>;
  };
  verification_tokens: {
    id: string;
    user_id: string;
    purpose: 'verify_email' | 'reset_password';
    token_hash: Buffer;
    expires_at: Date;
    used_at: Date | null;
  };
  organisations: {
    id: string;
    name: string;
    slug: string;
    timezone: Generated<string>;
    plan_id: string;
    status: Generated<string>;
    created_at: Generated<Date>;
    deleted_at: Date | null;
  };
  memberships: {
    organisation_id: string;
    user_id: string;
    role: 'owner' | 'admin' | 'operator' | 'viewer';
    created_at: Generated<Date>;
  };
  monitors: {
    id: string;
    organisation_id: string;
    name: string;
    type: 'http' | 'api' | 'ssl' | 'dns' | 'heartbeat';
    target: string;
    config: unknown;
    interval_seconds: number;
    criticality: Generated<'critical' | 'standard' | 'low'>;
    enabled: Generated<boolean>;
    created_by: string;
    authorisation_attested_at: Date;
    next_check_at: Generated<Date>;
    created_at: Generated<Date>;
    updated_at: Generated<Date>;
    deleted_at: Date | null;
  };
  monitor_states: {
    monitor_id: string;
    organisation_id: string;
    state: Generated<'pending' | 'up' | 'suspected' | 'down' | 'recovering' | 'paused'>;
    consecutive_failures: Generated<number>;
    consecutive_successes: Generated<number>;
    first_failure_at: Date | null;
    open_incident_id: string | null;
    last_checked_at: Date | null;
    last_outcome: string | null;
    last_status_code: number | null;
    last_latency_ms: number | null;
    last_failure_class: string | null;
    last_detail: string | null;
    version: Generated<string>;
  };
  check_results: {
    monitor_id: string;
    organisation_id: string;
    region: string;
    scheduled_at: Date;
    checked_at: Date;
    attempt: number;
    outcome: 'up' | 'down';
    failure_class: string | null;
    status_code: number | null;
    latency_ms: number | null;
    timings_ms: unknown;
    detail: unknown;
  };
  incidents: {
    id: string;
    organisation_id: string;
    number: number;
    monitor_id: string;
    title: string;
    severity: 'sev1' | 'sev2' | 'sev3' | 'sev4';
    status: 'open' | 'acknowledged' | 'resolved';
    started_at: Date;
    detected_at: Date;
    acknowledged_at: Date | null;
    acknowledged_by: string | null;
    resolved_at: Date | null;
    resolved_by: string | null;
    assignee_id: string | null;
  };
  incident_events: {
    id: string;
    organisation_id: string;
    incident_id: string;
    type: 'opened' | 'notified' | 'acknowledged' | 'note' | 'severity_changed' | 'assigned' | 'resolved' | 'reopened';
    actor_id: string | null;
    occurred_at: Generated<Date>;
    details: Generated<unknown>;
  };
  invitations: {
    id: string;
    organisation_id: string;
    email: string;
    role: 'admin' | 'operator' | 'viewer';
    token_hash: Buffer;
    invited_by: string;
    expires_at: Date;
    accepted_at: Date | null;
  };
  alert_policies: {
    id: string;
    organisation_id: string;
    name: string;
    min_severity: Generated<'sev1' | 'sev2' | 'sev3' | 'sev4'>;
    notify_on: Generated<string[]>;
    member_ids: Generated<string[]>;
    external_emails: Generated<string[]>;
    enabled: Generated<boolean>;
    created_by: string;
    created_at: Generated<Date>;
    updated_at: Generated<Date>;
  };
  domain_verifications: {
    id: string;
    organisation_id: string;
    domain: string;
    token: string;
    verified_at: Date | null;
    last_checked_at: Date | null;
    created_by: string;
    created_at: Generated<Date>;
  };
  monitor_secrets: {
    id: string;
    organisation_id: string;
    monitor_id: string;
    header_name: string;
    ciphertext: Buffer;
    created_at: Generated<Date>;
  };
  maintenance_windows: {
    id: string;
    organisation_id: string;
    name: string;
    starts_at: Date;
    ends_at: Date;
    monitor_ids: Generated<string[]>;
    created_by: string;
    created_at: Generated<Date>;
    cancelled_at: Date | null;
  };
  status_pages: {
    id: string;
    organisation_id: string;
    slug: string;
    title: string;
    description: string | null;
    monitor_ids: Generated<string[]>;
    published: Generated<boolean>;
    created_by: string;
    created_at: Generated<Date>;
    updated_at: Generated<Date>;
  };
  notification_channels: {
    id: string;
    organisation_id: string;
    name: string;
    type: 'webhook' | 'slack' | 'teams';
    url_ciphertext: Buffer;
    url_hint: string;
    signing_secret_ciphertext: Buffer | null;
    min_severity: Generated<'sev1' | 'sev2' | 'sev3' | 'sev4'>;
    notify_on: Generated<string[]>;
    enabled: Generated<boolean>;
    last_delivery_at: Date | null;
    last_delivery_ok: boolean | null;
    last_delivery_detail: string | null;
    created_by: string;
    created_at: Generated<Date>;
    updated_at: Generated<Date>;
  };
  api_keys: {
    id: string;
    organisation_id: string;
    name: string;
    prefix: string;
    token_hash: Buffer;
    role: 'viewer' | 'operator' | 'admin';
    created_by: string;
    created_at: Generated<Date>;
    expires_at: Date | null;
    last_used_at: Date | null;
    last_used_ip: string | null;
    revoked_at: Date | null;
    revoked_by: string | null;
  };
  slos: {
    id: string;
    organisation_id: string;
    monitor_id: string;
    name: string;
    /** numeric(6,3): pg returns it as a string */
    target: string | number;
    window_days: number;
    alert_state: Generated<'ok' | 'fast-burn' | 'exhausted'>;
    alert_changed_at: Date | null;
    created_by: string;
    created_at: Generated<Date>;
    updated_at: Generated<Date>;
  };
  notification_jobs: {
    id: string;
    organisation_id: string;
    channel_id: string;
    incident_id: string | null;
    event: 'incident.opened' | 'incident.acknowledged' | 'incident.severity_changed' | 'incident.resolved' | 'slo.fast_burn' | 'slo.exhausted';
    payload: unknown;
    status: Generated<'pending' | 'delivered' | 'failed' | 'cancelled'>;
    attempts: Generated<number>;
    next_attempt_at: Generated<Date>;
    last_error: string | null;
    created_at: Generated<Date>;
    finished_at: Date | null;
  };
  heartbeats: {
    monitor_id: string;
    organisation_id: string;
    token: string;
    last_ping_at: Date | null;
    last_fail_at: Date | null;
    ping_count: Generated<string | number>;
    created_at: Generated<Date>;
  };
  service_dependencies: {
    organisation_id: string;
    monitor_id: string;
    depends_on_id: string;
    created_by: string;
    created_at: Generated<Date>;
  };
  audit_events: {
    id: string;
    organisation_id: string | null;
    actor_id: string | null;
    actor_type: 'user' | 'platform_admin' | 'system' | 'probe' | 'api_key';
    api_key_id: string | null;
    action: string;
    resource_type: string;
    resource_id: string | null;
    ip: string | null;
    metadata: Generated<unknown>;
    occurred_at: Generated<Date>;
  };
}

export type Db = Kysely<Database>;
export type Tx = Transaction<Database>;
/** @deprecated use Tx */
export type TenantTx = Tx;

/** The non-privileged role every application transaction runs as. Created by migration 0001. */
export const APP_ROLE = 'wnx_app';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isUuid(value: unknown): value is string {
  return typeof value === 'string' && UUID.test(value);
}

export function createDb(connectionString: string, max = 10): { db: Db; pool: Pool } {
  const pool = new Pool({ connectionString, max });
  const db = new Kysely<Database>({ dialect: new PostgresDialect({ pool }) });
  return { db, pool };
}

/**
 * Run `work` as the application role with no organisation selected: for
 * account-level work (sign-up, login, sessions) that happens before a tenant
 * is chosen. Tenant tables return no rows in this mode.
 */
/** Requests made with an API key: audit inserts in this transaction name the key (TD-014). */
async function stampApiKey(tx: Tx): Promise<void> {
  const apiKeyId = currentRequestContext()?.apiKeyId;
  if (apiKeyId) await sql`SELECT set_config('app.api_key_id', ${apiKeyId}, true)`.execute(tx);
}

export async function withAppRole<T>(db: Db, work: (tx: Tx) => Promise<T>): Promise<T> {
  return db.transaction().execute(async (tx) => {
    await sql`SET LOCAL ROLE ${sql.raw(APP_ROLE)}`.execute(tx);
    await stampApiKey(tx);
    return work(tx);
  });
}

/**
 * Run `work` inside a transaction scoped to one organisation.
 *
 * Two independent guards make row-level security apply (ADR-003):
 * 1. `SET LOCAL ROLE wnx_app` drops to the non-privileged role, so RLS applies
 *    even if the connection itself is a superuser or the table owner.
 * 2. `app.current_org` is set for this transaction only; every tenant table's
 *    policy compares against it, and an unset value matches no rows.
 */
export async function withTenant<T>(
  db: Db,
  organisationId: string,
  work: (tx: Tx) => Promise<T>,
): Promise<T> {
  if (!isUuid(organisationId)) {
    throw new Error('withTenant: organisationId must be a UUID');
  }
  return db.transaction().execute(async (tx) => {
    await sql`SET LOCAL ROLE ${sql.raw(APP_ROLE)}`.execute(tx);
    await sql`SELECT set_config('app.current_org', ${organisationId}, true)`.execute(tx);
    await stampApiKey(tx);
    return work(tx);
  });
}

/** True when a PostgreSQL error is a unique-constraint violation. */
export function isUniqueViolation(error: unknown): boolean {
  return typeof error === 'object' && error !== null && (error as { code?: string }).code === '23505';
}
