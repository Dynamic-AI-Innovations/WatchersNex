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
- Limit: 600 requests a minute per key (per API instance).
- Bearer requests need no CSRF token.

Routes that accept keys:

| Area | Routes |
| --- | --- |
| Services | `GET/POST /monitors`, `GET/PATCH/DELETE /monitors/:id`, `POST /monitors/:id/pause`, `POST /monitors/:id/resume`, `GET /overview` |
| Incidents | `GET /incidents`, `GET /incidents/:id`, `POST .../acknowledge`, `.../resolve`, `.../assign`, `.../notes`, `PATCH /incidents/:id` |
| Maintenance | `GET/POST /maintenance-windows`, `POST /maintenance-windows/:id/cancel` (for example, from a deploy pipeline) |
| Reliability | `GET/POST/PUT/DELETE /slos`, `GET /reliability?days=30`, `GET/POST/DELETE /dependencies` |
| Reports | `GET /reports/availability`, `GET /reports/availability.csv` |
| Read only | `GET /domains`, `GET /status-pages` |

All paths are under `/v1/orgs/:orgId`.

Keys are refused, whatever their role, on these routes:
- account and sign-in
- two-factor authentication
- members and invitations
- alert rules
- channels
- API keys
- organisation settings and deletion

Known limitation: audit entries for actions taken with a key name the key's
creator, not the key. The key's last use time and IP are recorded on the key.

## Alert channels

Channels receive incident **opened** and **resolved** events, filtered by a
minimum severity, alongside alert-rule emails.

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
- A failed delivery is retried once. The outcome is recorded on the channel
  and in the incident timeline.

### Webhook payload

```json
{
  "id": "delivery uuid",
  "event": "incident.opened | incident.resolved | test",
  "occurredAt": "2026-12-02T10:00:00.000Z",
  "organisationId": "…",
  "summary": "[SEV2] INC-12: Checkout is down",
  "incident": { "id": "…", "number": 12, "title": "Checkout is down", "severity": "sev2", "status": "open",
                "startedAt": "…", "resolvedAt": null, "url": "https://…/incidents/…" },
  "service": { "id": "…", "name": "Checkout" },
  "message": "HTTP 503 (expected 200-399)."
}
```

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
- Fast-burn **alerts** are not sent yet. The status is visible in the app and
  the API.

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
