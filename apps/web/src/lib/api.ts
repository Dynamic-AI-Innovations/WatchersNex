/**
 * Thin client for the WatchersNex API. All calls go to /api on the same
 * origin (a Vercel rewrite in production, the Vite proxy in development),
 * so session cookies are first-party and SameSite=Lax applies.
 */

export interface FieldError {
  field: string;
  message: string;
}

/** An RFC 9457 problem returned by the API. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly type: string,
    readonly title: string,
    readonly detail: string | undefined,
    readonly fieldErrors: FieldError[],
    readonly requestId: string | undefined,
  ) {
    super(detail ?? title);
  }

  /** The short problem name, e.g. "email-not-verified". */
  get code(): string {
    return this.type.split('/').pop() ?? '';
  }

  fieldError(field: string): string | undefined {
    return this.fieldErrors.find((e) => e.field === field)?.message;
  }
}

export interface User {
  id: string;
  email: string;
  name: string;
}

export interface OrgSummary {
  id: string;
  name: string;
  slug: string;
  role: 'owner' | 'admin' | 'operator' | 'viewer';
}

export interface Organisation extends OrgSummary {
  timezone: string;
  plan_id: string;
  created_at: string;
}

function csrfToken(): string | undefined {
  // Secure deployments use the __Host- prefixed name; local HTTP uses the plain one.
  const cookies = document.cookie.split('; ');
  for (const name of ['__Host-wnx_csrf', 'wnx_csrf']) {
    const found = cookies.find((c) => c.startsWith(`${name}=`));
    if (found) return decodeURIComponent(found.slice(name.length + 1));
  }
  return undefined;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET') {
    const csrf = csrfToken();
    if (csrf) headers['X-CSRF-Token'] = csrf;
  }

  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, 'network', 'Connection problem', 'We could not reach WatchersNex. Check your connection and try again.', [], undefined);
  }

  if (response.status === 204) return undefined as T;
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    const p = (payload ?? {}) as Partial<{ type: string; title: string; detail: string; errors: FieldError[]; requestId: string }>;
    throw new ApiError(
      response.status,
      p.type ?? 'unknown',
      p.title ?? 'Something went wrong',
      p.detail ?? (response.status >= 500 ? 'Something went wrong on our side. Try again shortly.' : undefined),
      p.errors ?? [],
      p.requestId,
    );
  }
  return payload as T;
}

export type MonitorStatus = 'pending' | 'up' | 'suspected' | 'down' | 'recovering' | 'paused';
export type MonitorType = 'http' | 'api' | 'ssl' | 'dns' | 'heartbeat';

export interface Monitor {
  id: string;
  name: string;
  type: MonitorType;
  target: string;
  config: Record<string, unknown>;
  intervalSeconds: number;
  criticality: 'critical' | 'standard' | 'low';
  enabled: boolean;
  createdAt: string;
  status: MonitorStatus;
  lastCheckedAt: string | null;
  lastOutcome: 'up' | 'down' | null;
  lastStatusCode: number | null;
  lastLatencyMs: number | null;
  lastFailureClass: string | null;
  lastMessage: string | null;
  openIncidentId: string | null;
  checksPassed24h?: number | null;
  secretHeaderNames: string[];
  inMaintenance: boolean;
  /** Heartbeat monitors only: ping history (the ping token is fetched separately, admins only). */
  heartbeat: { lastPingAt: string | null; lastFailAt: string | null; pingCount: number } | null;
}

export interface HeartbeatToken {
  token: string;
  pingPath: string;
  lastPingAt: string | null;
  lastFailAt: string | null;
  pingCount: number;
}

export interface MonitorDetail extends Monitor {
  stats24h: { checks: number; checksPassed: number | null; latencyP50Ms: number | null; latencyP95Ms: number | null };
  recentChecks: Array<{ checked_at: string; outcome: 'up' | 'down'; latency_ms: number | null; failure_class: string | null; status_code: number | null; message: string | null }>;
  series: Array<{ at: string; outcome: 'up' | 'down'; latencyMs: number | null }>;
  incidents: Array<{ id: string; number: number; title: string; severity: Severity; status: IncidentStatus; started_at: string; resolved_at: string | null }>;
}

export type Severity = 'sev1' | 'sev2' | 'sev3' | 'sev4';
export type IncidentStatus = 'open' | 'acknowledged' | 'resolved';

export interface IncidentSummary {
  id: string;
  number: number;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  started_at: string;
  detected_at: string;
  acknowledged_at: string | null;
  resolved_at: string | null;
  monitorId: string;
  monitorName: string;
  acknowledgedByName: string | null;
  assigneeName: string | null;
}

export interface IncidentDetail {
  id: string;
  number: number;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  started_at: string;
  detected_at: string;
  acknowledged_at: string | null;
  resolved_at: string | null;
  monitor_id: string;
  monitorName: string;
  monitorTarget: string;
  assignee_id: string | null;
  assigneeName: string | null;
  durationSeconds: number;
  timeline: Array<{ id: string; type: string; occurred_at: string; details: Record<string, unknown>; actorName: string | null }>;
}

export interface Overview {
  monitors: { total: number; up: number; down: number; degraded: number; pending: number; paused: number };
  openIncidents: Array<{ id: string; number: number; title: string; severity: Severity; status: IncidentStatus; started_at: string; monitorName: string }>;
  needsAttention: Monitor[];
}

export interface Domain {
  id: string;
  domain: string;
  verified: boolean;
  verifiedAt: string | null;
  lastCheckedAt: string | null;
  record: { type: 'TXT'; name: string; value: string };
}

export interface MaintenanceWindow {
  id: string;
  name: string;
  startsAt: string;
  endsAt: string;
  monitorIds: string[];
  allServices: boolean;
  state: 'upcoming' | 'active' | 'ended' | 'cancelled';
}

export interface StatusPage {
  id: string;
  slug: string;
  title: string;
  description: string | null;
  monitorIds: string[];
  published: boolean;
  updatedAt: string;
}
export type StatusPageInput = Omit<StatusPage, 'id' | 'updatedAt'>;

export type PublicStatus = 'operational' | 'degraded' | 'outage' | 'maintenance' | 'unknown';
export interface PublicStatusView {
  title: string;
  description: string | null;
  overall: PublicStatus;
  services: Array<{ name: string; status: PublicStatus; days: Array<{ date: string; availability: number | null }> }>;
  activeIncidents: Array<{ service: string; startedAt: string; acknowledged: boolean }>;
  /** In progress or starting within 14 days. services null = all services on the page. */
  maintenance: Array<{ name: string; startsAt: string; endsAt: string; inProgress: boolean; services: string[] | null }>;
  /** Incidents resolved in the last 14 days, newest first. */
  history: Array<{ service: string; startedAt: string; resolvedAt: string; durationSeconds: number }>;
  generatedAt: string;
}

export interface CreateMonitorInput {
  type: MonitorType;
  name: string;
  /** Not sent for heartbeat monitors. */
  target?: string;
  /** Not sent for heartbeat monitors (they are evaluated every minute). */
  intervalSeconds?: number;
  criticality: 'critical' | 'standard' | 'low';
  config?: Record<string, unknown>;
  /** Not needed for heartbeat monitors: nothing is sent to the customer's systems. */
  authorisationAttested?: boolean;
  secretHeaders?: Array<{ name: string; value: string }>;
}

export type Role = 'owner' | 'admin' | 'operator' | 'viewer';

export interface Member {
  id: string;
  name: string;
  email: string;
  role: Role;
  joinedAt: string;
}

export interface PendingInvitation {
  id: string;
  email: string;
  role: Exclude<Role, 'owner'>;
  expiresAt: string;
  invitedBy: string;
}

export interface AlertPolicy {
  id: string;
  name: string;
  minSeverity: Severity;
  notifyOn: Array<'opened' | 'resolved' | 'slo'>;
  memberIds: string[];
  externalEmails: string[];
  enabled: boolean;
  updatedAt: string;
}
export type AlertPolicyInput = Omit<AlertPolicy, 'id' | 'updatedAt'>;

export interface PlanUsage {
  plan: { id: string; name: string; limits: { monitors: number; min_interval_seconds: number; regions: number; seats: number; retention_days: number } };
  usage: { monitors: number; members: number; invitations: number; fastest: number | null };
}

export interface AuditEvent {
  id: string;
  action: string;
  resourceType: string;
  resourceId: string | null;
  occurredAt: string;
  ip: string | null;
  metadata: Record<string, unknown>;
  actorType: string;
  actorName: string | null;
  actorEmail: string | null;
  /** Set when the action was taken with an API key (actorType 'api_key'); the actor is the key's creator. */
  apiKeyId: string | null;
  apiKeyName: string | null;
  apiKeyPrefix: string | null;
}

export interface AvailabilityReport {
  from: string;
  to: string;
  method: string;
  summary: { services: number; availability: number | null; downtimeSeconds: number; incidents: number };
  services: Array<{
    monitorId: string; name: string; type: MonitorType; target: string; deleted: boolean; periodSeconds: number; downtimeSeconds: number;
    availability: number | null; incidents: number; checks: number; checksPassed: number | null; latencyP50Ms: number | null; latencyP95Ms: number | null;
  }>;
  incidents: Array<{ id: string; number: number; title: string; severity: Severity; status: IncidentStatus; monitorName: string; startedAt: string; resolvedAt: string | null; durationSeconds: number }>;
}

export const api = {
  register: (input: { email: string; name: string; password: string }) => request<void>('POST', '/auth/register', input),
  verifyEmail: (token: string) => request<void>('POST', '/auth/verify-email', { token }),
  resendVerification: (email: string) => request<void>('POST', '/auth/verify-email/resend', { email }),
  login: (input: { email: string; password: string }) => request<{ user: User; mfaRequired: boolean }>('POST', '/auth/login', input),
  verifyMfa: (input: { code?: string; recoveryCode?: string }) => request<void>('POST', '/auth/mfa/verify', input),
  mfaStatus: () => request<{ enabled: boolean; enabledAt: string | null; recoveryCodesRemaining: number }>('GET', '/me/mfa'),
  mfaSetup: () => request<{ secret: string; otpauthUri: string }>('POST', '/me/mfa/setup'),
  mfaConfirm: (code: string) => request<{ recoveryCodes: string[] }>('POST', '/me/mfa/confirm', { code }),
  mfaDisable: (password: string) => request<void>('POST', '/me/mfa/disable', { password }),
  mfaRegenerate: (password: string) => request<{ recoveryCodes: string[] }>('POST', '/me/mfa/recovery-codes', { password }),
  logout: () => request<void>('POST', '/auth/logout'),
  forgotPassword: (email: string) => request<void>('POST', '/auth/password/forgot', { email }),
  resetPassword: (token: string, password: string) => request<void>('POST', '/auth/password/reset', { token, password }),
  me: () => request<{ user: User; organisations: OrgSummary[] }>('GET', '/me'),
  createOrg: (input: { name: string; slug?: string }) => request<Organisation>('POST', '/orgs', input),
  getOrg: (orgId: string) => request<Organisation>('GET', `/orgs/${orgId}`),
  overview: (orgId: string) => request<Overview>('GET', `/orgs/${orgId}/overview`),
  monitors: (orgId: string) => request<{ items: Monitor[] }>('GET', `/orgs/${orgId}/monitors`),
  monitor: (orgId: string, id: string) => request<MonitorDetail>('GET', `/orgs/${orgId}/monitors/${id}`),
  createMonitor: (orgId: string, input: CreateMonitorInput) => request<Monitor>('POST', `/orgs/${orgId}/monitors`, input),
  updateMonitor: (orgId: string, id: string, input: { name?: string; intervalSeconds?: number; criticality?: string; config?: Record<string, unknown>; secretHeaders?: Array<{ name: string; value: string }> }) =>
    request<Monitor>('PATCH', `/orgs/${orgId}/monitors/${id}`, input),
  heartbeat: (orgId: string, id: string) => request<HeartbeatToken>('GET', `/orgs/${orgId}/monitors/${id}/heartbeat`),
  rotateHeartbeat: (orgId: string, id: string) => request<HeartbeatToken>('POST', `/orgs/${orgId}/monitors/${id}/heartbeat/rotate`),
  pauseMonitor: (orgId: string, id: string) => request<Monitor>('POST', `/orgs/${orgId}/monitors/${id}/pause`),
  resumeMonitor: (orgId: string, id: string) => request<Monitor>('POST', `/orgs/${orgId}/monitors/${id}/resume`),
  deleteMonitor: (orgId: string, id: string) => request<void>('DELETE', `/orgs/${orgId}/monitors/${id}`),
  incidents: (orgId: string, status: 'open' | 'resolved' | 'all' = 'all') => request<{ items: IncidentSummary[] }>('GET', `/orgs/${orgId}/incidents?status=${status}`),
  incident: (orgId: string, id: string) => request<IncidentDetail>('GET', `/orgs/${orgId}/incidents/${id}`),
  acknowledge: (orgId: string, id: string) => request<IncidentDetail>('POST', `/orgs/${orgId}/incidents/${id}/acknowledge`),
  resolve: (orgId: string, id: string) => request<IncidentDetail>('POST', `/orgs/${orgId}/incidents/${id}/resolve`),
  assignIncident: (orgId: string, id: string, userId: string | null) => request<IncidentDetail>('POST', `/orgs/${orgId}/incidents/${id}/assign`, { userId }),
  setIncidentSeverity: (orgId: string, id: string, severity: Severity) => request<IncidentDetail>('PATCH', `/orgs/${orgId}/incidents/${id}`, { severity }),
  addNote: (orgId: string, id: string, text: string) => request<IncidentDetail>('POST', `/orgs/${orgId}/incidents/${id}/notes`, { text }),

  updateOrg: (orgId: string, input: { name?: string; timezone?: string }) => request<Organisation>('PATCH', `/orgs/${orgId}`, input),
  members: (orgId: string) => request<{ members: Member[]; invitations: PendingInvitation[] }>('GET', `/orgs/${orgId}/members`),
  invite: (orgId: string, input: { email: string; role: Exclude<Role, 'owner'> }) => request<{ members: Member[]; invitations: PendingInvitation[] }>('POST', `/orgs/${orgId}/invitations`, input),
  revokeInvitation: (orgId: string, id: string) => request<void>('DELETE', `/orgs/${orgId}/invitations/${id}`),
  changeRole: (orgId: string, userId: string, role: Role) => request<{ members: Member[]; invitations: PendingInvitation[] }>('PATCH', `/orgs/${orgId}/members/${userId}`, { role }),
  removeMember: (orgId: string, userId: string) => request<void>('DELETE', `/orgs/${orgId}/members/${userId}`),
  alertPolicies: (orgId: string) => request<{ items: AlertPolicy[] }>('GET', `/orgs/${orgId}/alert-policies`),
  createAlertPolicy: (orgId: string, input: AlertPolicyInput) => request<AlertPolicy>('POST', `/orgs/${orgId}/alert-policies`, input),
  updateAlertPolicy: (orgId: string, id: string, input: AlertPolicyInput) => request<AlertPolicy>('PUT', `/orgs/${orgId}/alert-policies/${id}`, input),
  deleteAlertPolicy: (orgId: string, id: string) => request<void>('DELETE', `/orgs/${orgId}/alert-policies/${id}`),
  plan: (orgId: string) => request<PlanUsage>('GET', `/orgs/${orgId}/plan`),
  auditEvents: (orgId: string, before?: string) => request<{ items: AuditEvent[]; nextBefore: string | null }>('GET', `/orgs/${orgId}/audit-events?limit=50${before ? `&before=${encodeURIComponent(before)}` : ''}`),
  availability: (orgId: string, from: string, to: string) => request<AvailabilityReport>('GET', `/orgs/${orgId}/reports/availability?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`),
  availabilityCsvUrl: (orgId: string, from: string, to: string) => `/api/v1/orgs/${orgId}/reports/availability.csv?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
  updateProfile: (name: string) => request<{ user: User }>('PATCH', '/me', { name }),
  changePassword: (currentPassword: string, newPassword: string) => request<void>('POST', '/me/password', { currentPassword, newPassword }),
  deleteAccount: (password: string) => request<void>('DELETE', '/me', { password }),
  domains: (orgId: string) => request<{ items: Domain[] }>('GET', `/orgs/${orgId}/domains`),
  addDomain: (orgId: string, domain: string) => request<Domain>('POST', `/orgs/${orgId}/domains`, { domain }),
  verifyDomain: (orgId: string, id: string) => request<Domain>('POST', `/orgs/${orgId}/domains/${id}/verify`),
  removeDomain: (orgId: string, id: string) => request<void>('DELETE', `/orgs/${orgId}/domains/${id}`),
  maintenanceWindows: (orgId: string) => request<{ items: MaintenanceWindow[] }>('GET', `/orgs/${orgId}/maintenance-windows`),
  createMaintenance: (orgId: string, input: { name: string; startsAt: string; endsAt: string; monitorIds: string[] }) => request<MaintenanceWindow>('POST', `/orgs/${orgId}/maintenance-windows`, input),
  cancelMaintenance: (orgId: string, id: string) => request<MaintenanceWindow>('POST', `/orgs/${orgId}/maintenance-windows/${id}/cancel`),
  statusPages: (orgId: string) => request<{ items: StatusPage[] }>('GET', `/orgs/${orgId}/status-pages`),
  createStatusPage: (orgId: string, input: StatusPageInput) => request<StatusPage>('POST', `/orgs/${orgId}/status-pages`, input),
  updateStatusPage: (orgId: string, id: string, input: StatusPageInput) => request<StatusPage>('PUT', `/orgs/${orgId}/status-pages/${id}`, input),
  deleteStatusPage: (orgId: string, id: string) => request<void>('DELETE', `/orgs/${orgId}/status-pages/${id}`),
  deleteOrg: (orgId: string, confirmName: string) => request<void>('DELETE', `/orgs/${orgId}`, { confirmName }),
  channels: (orgId: string) => request<{ items: Channel[] }>('GET', `/orgs/${orgId}/channels`),
  createChannel: (orgId: string, input: ChannelInput & { type: ChannelType; url: string }) => request<Channel & { signingSecret?: string }>('POST', `/orgs/${orgId}/channels`, input),
  updateChannel: (orgId: string, id: string, input: ChannelInput & { url?: string }) => request<Channel>('PUT', `/orgs/${orgId}/channels/${id}`, input),
  deleteChannel: (orgId: string, id: string) => request<void>('DELETE', `/orgs/${orgId}/channels/${id}`),
  testChannel: (orgId: string, id: string) => request<{ ok: boolean; statusCode?: number; detail: string }>('POST', `/orgs/${orgId}/channels/${id}/test`),
  rotateChannelSecret: (orgId: string, id: string) => request<Channel & { signingSecret: string }>('POST', `/orgs/${orgId}/channels/${id}/rotate-secret`),
  apiKeys: (orgId: string) => request<{ items: ApiKey[] }>('GET', `/orgs/${orgId}/api-keys`),
  createApiKey: (orgId: string, input: { name: string; role: ApiKey['role']; expiresInDays: number | null }) => request<ApiKey & { key: string }>('POST', `/orgs/${orgId}/api-keys`, input),
  revokeApiKey: (orgId: string, id: string) => request<void>('DELETE', `/orgs/${orgId}/api-keys/${id}`),
  slos: (orgId: string) => request<{ method: string; items: Slo[] }>('GET', `/orgs/${orgId}/slos`),
  createSlo: (orgId: string, input: SloInput) => request<Slo>('POST', `/orgs/${orgId}/slos`, input),
  updateSlo: (orgId: string, id: string, input: SloInput) => request<Slo>('PUT', `/orgs/${orgId}/slos/${id}`, input),
  deleteSlo: (orgId: string, id: string) => request<void>('DELETE', `/orgs/${orgId}/slos/${id}`),
  reliability: (orgId: string, days: number) => request<ReliabilityMetrics>('GET', `/orgs/${orgId}/reliability?days=${days}`),
  dependencies: (orgId: string) => request<DependencyGraph>('GET', `/orgs/${orgId}/dependencies`),
  addDependency: (orgId: string, monitorId: string, dependsOnId: string) => request<DependencyGraph>('POST', `/orgs/${orgId}/dependencies`, { monitorId, dependsOnId }),
  removeDependency: (orgId: string, monitorId: string, dependsOnId: string) => request<void>('DELETE', `/orgs/${orgId}/dependencies/${monitorId}/${dependsOnId}`),
  publicStatus: (slug: string) => request<PublicStatusView>('GET', `/public/status/${encodeURIComponent(slug)}`),
  invitationPreview: (token: string) => request<{ organisationName: string; role: Role; email: string; expiresAt: string }>('GET', `/invitations/preview?token=${encodeURIComponent(token)}`),
  acceptInvitation: (token: string) => request<{ organisationId: string }>('POST', '/invitations/accept', { token }),
};

export type ChannelType = 'webhook' | 'slack' | 'teams';

export interface ChannelInput {
  name: string;
  minSeverity: Severity;
  notifyOn: Array<'opened' | 'resolved' | 'updated' | 'slo'>;
  enabled: boolean;
}

export interface Channel extends ChannelInput {
  id: string;
  type: ChannelType;
  urlHint: string;
  signed: boolean;
  lastDelivery: { at: string; ok: boolean | null; detail: string | null } | null;
  updatedAt: string;
}

export interface ApiKey {
  id: string;
  name: string;
  prefix: string;
  role: 'viewer' | 'operator' | 'admin';
  status: 'active' | 'expired' | 'revoked';
  createdAt: string;
  createdByName: string | null;
  expiresAt: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
}

export interface SloInput {
  monitorId: string;
  name: string;
  target: number;
  windowDays: 7 | 28 | 30 | 90;
}

export interface Slo extends SloInput {
  id: string;
  monitorName: string;
  availability: number | null;
  periodSeconds: number;
  downtimeSeconds: number;
  errorBudgetSeconds: number;
  errorBudgetRemainingSeconds: number;
  errorBudgetRemaining: number;
  burnRate1h: number;
  burnRate6h: number;
  status: 'healthy' | 'at-risk' | 'exhausted' | 'no-data';
}

export interface ReliabilityMetrics {
  from: string;
  to: string;
  days: number;
  incidents: number;
  open: number;
  bySeverity: Record<Severity, number>;
  mttdSeconds: number | null;
  mttaSeconds: number | null;
  mttrSeconds: number | null;
  acknowledgedShare: number | null;
  weeks: Array<{ start: string; incidents: number; mttrSeconds: number | null }>;
  method: string;
}

export interface DependencyNode {
  id: string;
  name: string;
  type: string;
  criticality: string;
  status: MonitorStatus;
  dependsOn: string[];
  impactedBy: string[];
  affects: string[];
}

export interface DependencyGraph {
  nodes: DependencyNode[];
  edges: Array<{ monitorId: string; dependsOnId: string }>;
}
