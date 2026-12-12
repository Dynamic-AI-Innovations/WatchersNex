import { z } from 'zod';
import { createMonitorSchema, updateMonitorSchema } from '../monitoring/monitors.service.js';
import { assignSchema, listIncidentsSchema, noteSchema, severitySchema } from '../monitoring/incidents.service.js';
import { maintenanceSchema } from '../monitoring/maintenance.service.js';
import { reportQuerySchema } from '../monitoring/reports.service.js';
import { dependencySchema, reliabilityQuerySchema, sloSchema } from '../reliability/reliability.service.js';

/**
 * OpenAPI 3.1 description of the public API: every route that accepts an API
 * key, plus the public status page and heartbeat ping endpoints.
 *
 * Request bodies and query strings are generated from the same zod schemas
 * the API validates with, so they cannot drift from the code. A test checks
 * that this list and the routes marked @ApiKeyAccess() match exactly.
 * Response bodies are described in words; docs/integrations.md has examples.
 */
type Method = 'get' | 'post' | 'put' | 'patch' | 'delete';

interface Operation {
  method: Method;
  path: string;
  tag: string;
  summary: string;
  /** Minimum role for the key (the key's role, capped at its creator's current role). */
  role?: 'viewer' | 'operator' | 'admin';
  body?: z.ZodType;
  query?: z.ZodType;
  /** Success status; 200 when omitted. */
  status?: 200 | 201 | 204;
  responseText?: string;
  /** No authentication at all (public endpoints). */
  public?: boolean;
  contentType?: string;
}

const ORG = '/v1/orgs/{orgId}';

export const OPERATIONS: Operation[] = [
  // Services
  { method: 'get', path: `${ORG}/overview`, tag: 'Services', summary: 'Counts by status, open incidents and services that need attention', role: 'viewer' },
  { method: 'get', path: `${ORG}/monitors`, tag: 'Services', summary: 'List services with their current status', role: 'viewer', responseText: '{ items: Monitor[] }' },
  { method: 'post', path: `${ORG}/monitors`, tag: 'Services', summary: 'Add a service (website, API, SSL, DNS or heartbeat)', role: 'admin', body: createMonitorSchema, status: 201 },
  { method: 'get', path: `${ORG}/monitors/{monitorId}`, tag: 'Services', summary: 'One service with 24-hour statistics, recent checks and incidents', role: 'viewer' },
  { method: 'patch', path: `${ORG}/monitors/{monitorId}`, tag: 'Services', summary: 'Change a service. Config is merged; null removes a setting.', role: 'admin', body: updateMonitorSchema },
  { method: 'delete', path: `${ORG}/monitors/{monitorId}`, tag: 'Services', summary: 'Delete a service; its open incident is closed, history stays', role: 'admin', status: 204 },
  { method: 'post', path: `${ORG}/monitors/{monitorId}/pause`, tag: 'Services', summary: 'Pause checks', role: 'admin', status: 201 },
  { method: 'post', path: `${ORG}/monitors/{monitorId}/resume`, tag: 'Services', summary: 'Resume checks', role: 'admin', status: 201 },
  { method: 'get', path: `${ORG}/monitors/{monitorId}/heartbeat`, tag: 'Services', summary: "A heartbeat service's ping token and ping history", role: 'admin' },
  { method: 'post', path: `${ORG}/monitors/{monitorId}/heartbeat/rotate`, tag: 'Services', summary: 'Replace the ping token; the old URL stops working at once', role: 'admin', status: 201 },

  // Incidents
  { method: 'get', path: `${ORG}/incidents`, tag: 'Incidents', summary: 'List incidents (latest 200)', role: 'viewer', query: listIncidentsSchema },
  { method: 'get', path: `${ORG}/incidents/{incidentId}`, tag: 'Incidents', summary: 'One incident with its timeline', role: 'viewer' },
  { method: 'patch', path: `${ORG}/incidents/{incidentId}`, tag: 'Incidents', summary: 'Change severity', role: 'operator', body: severitySchema },
  { method: 'post', path: `${ORG}/incidents/{incidentId}/acknowledge`, tag: 'Incidents', summary: 'Acknowledge an open incident', role: 'operator', status: 201 },
  { method: 'post', path: `${ORG}/incidents/{incidentId}/resolve`, tag: 'Incidents', summary: 'Resolve manually', role: 'operator', status: 201 },
  { method: 'post', path: `${ORG}/incidents/{incidentId}/assign`, tag: 'Incidents', summary: 'Assign to a member, or unassign with null', role: 'operator', body: assignSchema, status: 201 },
  { method: 'post', path: `${ORG}/incidents/{incidentId}/notes`, tag: 'Incidents', summary: 'Add a note to the timeline', role: 'operator', body: noteSchema, status: 201 },

  // Maintenance
  { method: 'get', path: `${ORG}/maintenance-windows`, tag: 'Maintenance', summary: 'List maintenance windows', role: 'viewer' },
  { method: 'post', path: `${ORG}/maintenance-windows`, tag: 'Maintenance', summary: 'Schedule maintenance (for example from a deploy pipeline)', role: 'admin', body: maintenanceSchema, status: 201 },
  { method: 'post', path: `${ORG}/maintenance-windows/{id}/cancel`, tag: 'Maintenance', summary: 'Cancel or end a maintenance window', role: 'admin' },

  // Reliability
  { method: 'get', path: `${ORG}/slos`, tag: 'Reliability', summary: 'SLOs with error budget and burn rates', role: 'viewer' },
  { method: 'post', path: `${ORG}/slos`, tag: 'Reliability', summary: 'Create an SLO', role: 'admin', body: sloSchema, status: 201 },
  { method: 'put', path: `${ORG}/slos/{id}`, tag: 'Reliability', summary: 'Replace an SLO', role: 'admin', body: sloSchema },
  { method: 'delete', path: `${ORG}/slos/{id}`, tag: 'Reliability', summary: 'Delete an SLO', role: 'admin', status: 204 },
  { method: 'get', path: `${ORG}/reliability`, tag: 'Reliability', summary: 'MTTD, MTTA, MTTR and incident trends', role: 'viewer', query: reliabilityQuerySchema },
  { method: 'get', path: `${ORG}/dependencies`, tag: 'Reliability', summary: 'Dependency graph with impact of failing services', role: 'viewer' },
  { method: 'post', path: `${ORG}/dependencies`, tag: 'Reliability', summary: 'Record that one service depends on another (loops refused)', role: 'admin', body: dependencySchema, status: 201 },
  { method: 'delete', path: `${ORG}/dependencies/{monitorId}/{dependsOnId}`, tag: 'Reliability', summary: 'Remove a dependency', role: 'admin', status: 204 },

  // Reports and read-only
  { method: 'get', path: `${ORG}/reports/availability`, tag: 'Reports', summary: 'Availability per service (incident-time method)', role: 'viewer', query: reportQuerySchema },
  { method: 'get', path: `${ORG}/reports/availability.csv`, tag: 'Reports', summary: 'The same report as CSV', role: 'viewer', query: reportQuerySchema, contentType: 'text/csv' },
  { method: 'get', path: `${ORG}/domains`, tag: 'Read only', summary: 'Verified and pending domains', role: 'viewer' },
  { method: 'get', path: `${ORG}/status-pages`, tag: 'Read only', summary: 'Status page settings', role: 'viewer' },

  // Public
  { method: 'get', path: '/v1/public/status/{slug}', tag: 'Public', summary: 'A published status page', public: true },
  { method: 'get', path: '/v1/heartbeat/{token}', tag: 'Public', summary: 'Heartbeat ping: the job ran successfully', public: true },
  { method: 'post', path: '/v1/heartbeat/{token}', tag: 'Public', summary: 'Heartbeat ping: the job ran successfully', public: true },
  { method: 'get', path: '/v1/heartbeat/{token}/fail', tag: 'Public', summary: 'Heartbeat ping: the job failed', public: true },
  { method: 'post', path: '/v1/heartbeat/{token}/fail', tag: 'Public', summary: 'Heartbeat ping: the job failed', public: true },
];

const jsonSchema = (schema: z.ZodType) => z.toJSONSchema(schema, { io: 'input', unrepresentable: 'any', target: 'draft-2020-12' });

function queryParameters(schema: z.ZodType) {
  const js = jsonSchema(schema) as { properties?: Record<string, object>; required?: string[] };
  return Object.entries(js.properties ?? {}).map(([name, s]) => ({ name, in: 'query', required: js.required?.includes(name) ?? false, schema: s }));
}

const PROBLEM = {
  description: 'Problem details (RFC 9457)',
  content: { 'application/problem+json': { schema: { $ref: '#/components/schemas/Problem' } } },
};

export function buildOpenApi(version: string) {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const op of OPERATIONS) {
    const params = [...op.path.matchAll(/\{(\w+)\}/g)].map((m) => ({ name: m[1], in: 'path', required: true, schema: { type: 'string' } }));
    const success = op.status ?? 200;
    const responses: Record<string, unknown> = {
      [success]: success === 204
        ? { description: 'Done; no body' }
        : { description: op.responseText ?? 'JSON object; see docs/integrations.md', content: { [op.contentType ?? 'application/json']: { schema: op.contentType ? { type: 'string' } : { type: 'object' } } } },
      '4XX': PROBLEM,
    };
    paths[op.path] ??= {};
    paths[op.path]![op.method] = {
      tags: [op.tag],
      summary: op.summary,
      operationId: `${op.method}${op.path.replace(/\{(\w+)\}/g, 'By-$1').replace(/[^A-Za-z0-9]+(.)?/g, (_m, c: string | undefined) => (c ? c.toUpperCase() : ''))}`,
      ...(op.role ? { description: `Needs a key with the ${op.role} role or higher.` } : {}),
      parameters: [...params, ...(op.query ? queryParameters(op.query) : [])],
      ...(op.body ? { requestBody: { required: true, content: { 'application/json': { schema: jsonSchema(op.body) } } } } : {}),
      responses,
      security: op.public ? [] : [{ apiKey: [] }],
    };
  }
  return {
    openapi: '3.1.0',
    info: {
      title: 'WatchersNex API',
      version,
      description:
        'Keys are created under Settings → Integrations and sent as "Authorization: Bearer wnx_…". A key acts with the lower of its own role and its creator\'s current role, ' +
        'and may make 600 requests a minute. Errors are RFC 9457 problem details.',
    },
    servers: [{ url: '/', description: 'This API' }],
    security: [{ apiKey: [] }],
    components: {
      securitySchemes: { apiKey: { type: 'http', scheme: 'bearer', bearerFormat: 'wnx_ API key' } },
      schemas: {
        Problem: {
          type: 'object',
          properties: {
            type: { type: 'string' }, title: { type: 'string' }, status: { type: 'integer' }, detail: { type: 'string' },
            instance: { type: 'string' }, requestId: { type: 'string' },
            errors: { type: 'array', items: { type: 'object', properties: { field: { type: 'string' }, message: { type: 'string' } } } },
          },
          required: ['type', 'title', 'status'],
        },
      },
    },
    paths,
  };
}
