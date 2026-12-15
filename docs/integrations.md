# Integrations reference

## API keys

Owners and admins create keys under **Settings → Integrations**. A key is shown
once; WatchersNex stores only its SHA-256 hash.

```
curl -H "Authorization: Bearer wnx_…" https://<api-host>/v1/orgs/<org-id>/monitors
```

- A key works only for its own organisation.
- It acts with the weaker of its own role (viewer, operator or admin) and its
  creator's current role. Demoting or removing the creator demotes or disables
  the key.
- Keys expire after the chosen number of days (default 90) and can be revoked
  at any time. Deleting the organisation revokes every key.
- Limit: 600 requests a minute per key, counted across all API instances.
- Bearer requests need no CSRF token.

Routes that accept keys:

| Area | Routes |
| --- | --- |
| Services | `GET/POST /monitors`, `GET/PATCH/DELETE /monitors/:id`, `POST /monitors/:id/pause`, `POST /monitors/:id/resume`, `GET /monitors/:id/heartbeat`, `POST /monitors/:id/heartbeat/rotate`, `GET /overview` |
| Incidents | `GET /incidents`, `GET /incidents/:id`, `POST .../acknowledge`, `.../resolve`, `.../assign`, `.../notes`, `PATCH /incidents/:id` |
| Maintenance | `GET/POST /maintenance-windows`, `POST /maintenance-windows/:id/cancel` (for example, from a deploy pipeline) |
| Reliability | `GET/POST/PUT/DELETE /slos`, `GET /reliability?days=30`, `GET/POST/DELETE /dependencies` |
| Reports | `GET /reports/availability`, `GET /reports/availability.csv` |
| Read only | `GET /domains`, `GET /status-pages` |

All paths are under `/v1/orgs/:orgId`. The OpenAPI 3.1 description of these
routes is at `GET /v1/openapi.json` (public, no key needed). Request bodies and
query strings in it are generated from the API's own validation schemas;
response bodies are described in words only.

Keys are refused, whatever their role, on these routes:
- account and sign-in
- two-factor authentication
- members and invitations
- alert rules
- channels
- API keys
- organisation settings and deletion

Audit: an action taken with a key is recorded with actor type `api_key`, the
key's ID, and the key's creator as the actor. The audit log shows it as
"<creator> via API key <name> <prefix>…". The key's last use time and IP are
also recorded on the key.

## Rate limits

All rate limits (sign-in, sign-up, password reset, invitations, public status
pages, heartbeat pings and API keys) are counted in Postgres, so they hold
across every API instance. Only a SHA-256 hash of the scope and the address or
key ID is stored, in one-minute windows deleted after a day. Going over a limit
returns 429 with a problem-details body.

Per-address limits need the visitor's real address. Browser traffic reaches
the API through the web app's Vercel middleware (`apps/web/middleware.ts`), so
the API sees Vercel's addresses. The middleware passes the visitor's address
in `X-WNX-Client-IP` with a shared secret in `X-WNX-Proxy-Secret`
(`WNX_PROXY_SECRET` on Vercel, `PROXY_SHARED_SECRET` on the API). The API uses
the address only when the secret matches, and removes both headers before
logging. Without the secret, the address comes from the trusted proxy hops
(`TRUST_PROXY_HOPS`). To rotate, set a new value on both sides, API first.

## Public status pages

`GET /v1/public/status/:slug` returns, for a published page only:
- `services`: name, current status and 30 days of daily availability
- `activeIncidents`: service name, start time and whether it is acknowledged
- `maintenance`: windows in progress or starting within 14 days that cover a
  listed service or all services: name, start, end, `inProgress`, and the
  listed services affected (`null` means all)
- `history`: incidents on listed services resolved in the last 14 days:
  service, start, end and duration

It never includes targets, error messages, incident titles, IDs, or anything
about services not on the page. Maintenance window **names** are public on
pages covering the window, so do not put internal detail in them.

## Data retention

The worker deletes, once an hour:
- sessions 30 days after they expire or are revoked
- email verification and password reset tokens 7 days after expiry or use
- invitations 30 days after expiry, or 90 days after acceptance
- rate-limit counters after a day

## Account deletion

`DELETE /v1/me` with `{ "password": "…" }` (session only; API keys are refused;
five attempts a minute per account), or **Your account → Delete account** in the
app, also reachable at `/account` without an organisation.

- Refused with 409 `sole-owner` while the user is the only owner of a live
  organisation: delete it or make someone else an owner first.
- Erased: name, email address, password, sessions, verification tokens,
  two-factor secrets, memberships, accepted invitations, and the address in
  invitation audit events (shown as `[deleted]`). API keys the user created
  are revoked; open incidents are unassigned; alert rules drop the user.
- Kept: the user row as "Deleted user" (status `deleted`, address
  `deleted-<id>@deleted.invalid`) so incidents, audit events and other
  records still say who acted. The email address can register again.

## Alert channels

Each channel chooses which events it receives (`notifyOn`) and a minimum
severity. Alert-rule emails are sent as well.

| `notifyOn` value | Events |
| --- | --- |
| `opened` | `incident.opened` |
| `resolved` | `incident.resolved`, automatic recovery or resolved by a person (`actor` set) |
| `updated` | `incident.acknowledged`, `incident.severity_changed` |
| `slo` | `slo.fast_burn`, `slo.exhausted` |

A channel that was sent an incident receives that incident's later events even
if the severity drops below the channel's minimum.

| Type | URL accepted |
| --- | --- |
| Slack | `https://hooks.slack.com/services/…` (incoming webhook) or `/triggers/…` (Workflow Builder) |
| Microsoft Teams | A Workflows webhook ("Post to a channel when a webhook request is received"); hosts under `webhook.office.com`, `logic.azure.com` or `api.powerplatform.com` |
| Webhook | Any public `https://` address |

Every channel follows these rules:
- URLs are stored encrypted. Only a short hint (the host and the last four
  characters) is ever shown.
- Deliveries pass the same SSRF guard as monitors and are never redirected.
- A delivery times out after 10 s and counts as successful on any 2xx response.
- Deliveries are queued in the database in the same transaction as the event,
  then sent by the worker, so a slow receiver never delays checks.
- A failed delivery is retried after 30 s, 2 min, 10 min, 30 min and 2 h,
  making 6 attempts in all. Every retry uses the same `X-WatchersNex-Delivery`
  ID.
- The channel shows the latest attempt. The incident timeline records the final
  outcome once.
- Turning a channel off cancels its queued deliveries.

### Webhook payload

```json
{
  "id": "delivery uuid",
  "event": "incident.opened | incident.acknowledged | incident.severity_changed | incident.resolved | slo.fast_burn | slo.exhausted | test",
  "occurredAt": "2026-12-02T10:00:00.000Z",
  "organisationId": "…",
  "summary": "[SEV2] INC-12: Checkout is down",
  "incident": { "id": "…", "number": 12, "title": "Checkout is down", "severity": "sev2", "status": "open",
                "startedAt": "…", "resolvedAt": null, "url": "https://…/incidents/…" },
  "service": { "id": "…", "name": "Checkout" },
  "actor": null,
  "change": null,
  "slo": null,
  "message": "HTTP 503 (expected 200-399)."
}
```

- `actor` is `{ "name": "…" }` for acknowledgements, severity changes and
  manual resolves.
- `change` is `{ "from": "sev1", "to": "sev3" }` for severity changes.
- SLO events have `incident: null` and an `slo` object:
  `{ id, name, target, windowDays, availability, errorBudgetRemaining, burnRate1h, url }`.

Headers sent with each delivery:
- `X-WatchersNex-Event`
- `X-WatchersNex-Delivery`
- `X-WatchersNex-Signature: t=<unix seconds>,v1=<hex>`

### Verifying signatures

The signature is HMAC-SHA256, keyed with the channel's signing secret
(`whsec_…`, shown once at creation or rotation), over `"<t>.<raw body>"`:

```js
import { createHmac, timingSafeEqual } from 'node:crypto';

function verify(secret, header, rawBody, toleranceSeconds = 300) {
  const parts = Object.fromEntries(header.split(',').map((p) => p.split('=')));
  if (Math.abs(Date.now() / 1000 - Number(parts.t)) > toleranceSeconds) return false;
  const expected = createHmac('sha256', secret).update(`${parts.t}.${rawBody}`).digest('hex');
  return timingSafeEqual(Buffer.from(expected), Buffer.from(parts.v1 ?? ''));
}
```

Reject stale timestamps to prevent replays, and de-duplicate on the delivery
`id`.

## SLOs and reliability metrics

- An **SLO** sets an availability target (90–99.999 %) for one service over a
  rolling window of 7, 28, 30 or 90 days.
- **Availability** uses the report method (D-08): confirmed incident time
  divided by monitored time.
- The **error budget** is the downtime the target allows over the whole window.
- The **burn rate** compares how fast the budget is being spent with the rate
  that would use it exactly over the window. A rate of 14.4 or more over the
  last hour counts as a fast burn.
- SLO status values:
  - `healthy`
  - `at-risk`: under 25 % of the budget left, or a fast burn
  - `exhausted`
  - `no-data`
- **SLO alerts.** The worker checks every SLO once a minute. It alerts when an
  SLO starts a fast burn or runs out of budget:
  - by email, to alert rules that include "SLO alerts";
  - to channels whose `notifyOn` includes `slo`.
- Each condition alerts once. A fast burn clears only when the burn rate is
  back under 14.4 and at least an hour has passed. Severity follows the
  service's importance: critical is SEV1, standard SEV2, low SEV3.

`GET /reliability?days=N` (N from 1 to 90) returns MTTD, MTTA and MTTR, along
with incident counts by severity and weekly trends.

## Dependencies

`POST /dependencies {monitorId, dependsOnId}` records that one service depends
on another.
- Loops are refused.
- `GET /dependencies` returns:
  - each service's direct dependencies
  - `impactedBy`: failing services it depends on, directly or through others
  - for a failing service, `affects`: everything downstream of it

## Heartbeat monitors

A heartbeat service watches a job that runs on a schedule, such as a backup, a
cron task or a queue consumer. WatchersNex sends nothing to the job. Instead,
the job calls a private ping URL each time it runs.

```
POST /v1/orgs/:orgId/monitors   {"type": "heartbeat", "name": "Nightly backup",
                     "config": {"periodSeconds": 86400, "graceSeconds": 1800}}
```

- `periodSeconds` is how often the job runs, from 60 s to 30 days.
  `graceSeconds` is extra time allowed for a late run, from 1 minute to 1 day.
- The service goes **down** when no ping arrives within period + grace of the
  last one, or of creation if no ping has arrived yet. It also goes down when
  the job reports a failure. The usual two-check confirmation applies.
  Heartbeats are evaluated every minute, so the plan's check interval does not
  apply.
- Ping URL: `https://<app>/api/v1/heartbeat/<token>`. Append `/fail` to
  report a failed run. GET and POST both work, and no session or API key is
  needed.
- Pings are limited to 60 a minute per token. An unknown token, or a paused or
  deleted service, answers 404.
- The token is a credential. Only owners and admins can read it, from
  `GET /monitors/:id/heartbeat` or the service page. Replacing it with
  `POST /monitors/:id/heartbeat/rotate` retires the old URL at once. Ping URLs
  are left out of request logs.

```
0 2 * * * /usr/local/bin/backup.sh && curl -fsS -m 10 --retry 3 -o /dev/null https://<app>/api/v1/heartbeat/<token> \
  || curl -fsS -m 10 --retry 3 -o /dev/null https://<app>/api/v1/heartbeat/<token>/fail
```
