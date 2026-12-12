-- Up Migration
--
-- 1. Notification queue (TD-015): Slack, Teams and webhook deliveries are
--    written to notification_jobs in the same transaction as the event that
--    caused them, and a separate loop in the worker sends them with retries
--    and backoff. A slow or failing receiver can no longer delay checks, and
--    a crash between "incident opened" and "message sent" loses nothing.
-- 2. More events: acknowledgements, manual resolves and severity changes
--    ("updated") and SLO burn alerts ("slo") can be chosen per channel and per
--    alert rule.
-- 3. SLO alert state, so each SLO alerts once per worsening, not every minute.
-- 4. Heartbeat monitors: the customer's own job pings a secret URL, and the
--    service goes down when the pings stop or report failure.

-- Events ------------------------------------------------------------------
ALTER TABLE notification_channels DROP CONSTRAINT notification_channels_notify_on_check;
ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_notify_on_check
  CHECK (notify_on <@ ARRAY['opened', 'resolved', 'updated', 'slo']::text[] AND cardinality(notify_on) > 0);
ALTER TABLE alert_policies DROP CONSTRAINT alert_policies_notify_on_check;
ALTER TABLE alert_policies ADD CONSTRAINT alert_policies_notify_on_check
  CHECK (notify_on <@ ARRAY['opened', 'resolved', 'updated', 'slo']::text[] AND cardinality(notify_on) > 0);

-- Queue -------------------------------------------------------------------
CREATE TABLE notification_jobs (
  id uuid PRIMARY KEY,
  organisation_id uuid NOT NULL REFERENCES organisations (id),
  channel_id uuid NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
  -- Set for incident events, so the result can be written to the timeline.
  incident_id uuid REFERENCES incidents (id),
  event text NOT NULL CHECK (event IN (
    'incident.opened', 'incident.acknowledged', 'incident.severity_changed', 'incident.resolved',
    'slo.fast_burn', 'slo.exhausted')),
  -- The notice to send, without secrets (URLs and signing keys are read at send time).
  payload jsonb NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'failed', 'cancelled')),
  attempts int NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error text CHECK (length(last_error) <= 300),
  created_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);
CREATE INDEX notification_jobs_due_idx ON notification_jobs (next_attempt_at) WHERE status = 'pending';
CREATE INDEX notification_jobs_org_idx ON notification_jobs (organisation_id, created_at DESC);

-- SLO alerts --------------------------------------------------------------
ALTER TABLE slos
  ADD COLUMN alert_state text NOT NULL DEFAULT 'ok' CHECK (alert_state IN ('ok', 'fast-burn', 'exhausted')),
  ADD COLUMN alert_changed_at timestamptz;

-- Heartbeats --------------------------------------------------------------
ALTER TABLE monitors DROP CONSTRAINT monitors_type_check;
ALTER TABLE monitors ADD CONSTRAINT monitors_type_check CHECK (type IN ('http', 'api', 'ssl', 'dns', 'heartbeat'));

CREATE TABLE heartbeats (
  monitor_id uuid PRIMARY KEY REFERENCES monitors (id) ON DELETE CASCADE,
  organisation_id uuid NOT NULL REFERENCES organisations (id),
  -- Random 32-byte token in base64url. It is the only credential a ping needs,
  -- so it is shown to admins and operators and can be rotated.
  token text NOT NULL UNIQUE CHECK (length(token) BETWEEN 32 AND 64),
  last_ping_at timestamptz,
  last_fail_at timestamptz,
  ping_count bigint NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX heartbeats_org_idx ON heartbeats (organisation_id);

GRANT SELECT, INSERT, UPDATE, DELETE ON notification_jobs, heartbeats TO wnx_app;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['notification_jobs', 'heartbeats'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I USING (organisation_id = wnx_current_org()) WITH CHECK (organisation_id = wnx_current_org())', t);
  END LOOP;
END
$$;

-- Worker: claims due notification jobs across tenants. Claiming pushes
-- next_attempt_at forward by two minutes as a lease, so a worker that dies
-- mid-send hands the job to another one instead of losing it.
CREATE FUNCTION wnx_claim_notification_jobs(p_limit int)
  RETURNS TABLE (id uuid, organisation_id uuid)
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = public, pg_temp
  AS $$
    WITH due AS (
      SELECT j.id
      FROM notification_jobs j
      WHERE j.status = 'pending' AND j.next_attempt_at <= now()
      ORDER BY j.next_attempt_at
      LIMIT LEAST(GREATEST(p_limit, 1), 100)
      FOR UPDATE SKIP LOCKED
    )
    UPDATE notification_jobs j
       SET next_attempt_at = now() + interval '2 minutes'
      FROM due
     WHERE j.id = due.id
    RETURNING j.id, j.organisation_id
  $$;
REVOKE ALL ON FUNCTION wnx_claim_notification_jobs(int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wnx_claim_notification_jobs(int) TO wnx_app;

-- Worker housekeeping: finished jobs are kept for p_days, then deleted.
CREATE FUNCTION wnx_purge_notification_jobs(p_days int)
  RETURNS void
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = public, pg_temp
  AS $$
    DELETE FROM notification_jobs
     WHERE status <> 'pending' AND finished_at < now() - make_interval(days => GREATEST(p_days, 1))
  $$;
REVOKE ALL ON FUNCTION wnx_purge_notification_jobs(int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wnx_purge_notification_jobs(int) TO wnx_app;

-- Worker: organisations that have at least one SLO on a live service. Only
-- organisation IDs cross the tenant boundary; the SLOs are read under RLS.
CREATE FUNCTION wnx_orgs_with_slos()
  RETURNS TABLE (organisation_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = public, pg_temp
  AS $$
    SELECT DISTINCT s.organisation_id
      FROM slos s
      JOIN monitors m ON m.id = s.monitor_id
      JOIN organisations o ON o.id = s.organisation_id
     WHERE m.deleted_at IS NULL AND o.status = 'active'
  $$;
REVOKE ALL ON FUNCTION wnx_orgs_with_slos() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wnx_orgs_with_slos() TO wnx_app;

-- Public ping endpoint: a ping carries only the token, so the lookup can't run
-- under tenant RLS. Records the ping and makes the monitor due now, so a
-- recovery or a reported failure is seen within seconds. Returns true when
-- the token belongs to an enabled heartbeat in an active organisation.
CREATE FUNCTION wnx_record_heartbeat(p_token text, p_failed boolean)
  RETURNS boolean
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = public, pg_temp
  AS $$
  DECLARE
    v_monitor uuid;
  BEGIN
    SELECT h.monitor_id INTO v_monitor
      FROM heartbeats h
      JOIN monitors m ON m.id = h.monitor_id
      JOIN organisations o ON o.id = h.organisation_id
     WHERE h.token = p_token
       AND m.deleted_at IS NULL AND m.enabled AND o.status = 'active';
    IF NOT FOUND THEN
      RETURN false;
    END IF;
    IF p_failed THEN
      UPDATE heartbeats SET last_fail_at = now(), ping_count = ping_count + 1 WHERE monitor_id = v_monitor;
    ELSE
      UPDATE heartbeats SET last_ping_at = now(), ping_count = ping_count + 1 WHERE monitor_id = v_monitor;
    END IF;
    UPDATE monitors SET next_check_at = now() WHERE id = v_monitor AND next_check_at > now();
    RETURN true;
  END
  $$;
REVOKE ALL ON FUNCTION wnx_record_heartbeat(text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wnx_record_heartbeat(text, boolean) TO wnx_app;

-- Down Migration
DROP FUNCTION IF EXISTS wnx_record_heartbeat(text, boolean);
DROP FUNCTION IF EXISTS wnx_orgs_with_slos();
DROP FUNCTION IF EXISTS wnx_purge_notification_jobs(int);
DROP FUNCTION IF EXISTS wnx_claim_notification_jobs(int);
DROP TABLE IF EXISTS heartbeats, notification_jobs;
DELETE FROM monitors WHERE type = 'heartbeat';
ALTER TABLE monitors DROP CONSTRAINT monitors_type_check;
ALTER TABLE monitors ADD CONSTRAINT monitors_type_check CHECK (type IN ('http', 'api', 'ssl', 'dns'));
ALTER TABLE slos DROP COLUMN IF EXISTS alert_changed_at, DROP COLUMN IF EXISTS alert_state;
UPDATE notification_channels SET notify_on = coalesce(nullif(array_remove(array_remove(notify_on, 'updated'), 'slo'), '{}'), '{opened,resolved}');
UPDATE alert_policies SET notify_on = coalesce(nullif(array_remove(array_remove(notify_on, 'updated'), 'slo'), '{}'), '{opened,resolved}');
ALTER TABLE notification_channels DROP CONSTRAINT notification_channels_notify_on_check;
ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_notify_on_check
  CHECK (notify_on <@ ARRAY['opened', 'resolved']::text[] AND cardinality(notify_on) > 0);
ALTER TABLE alert_policies DROP CONSTRAINT alert_policies_notify_on_check;
ALTER TABLE alert_policies ADD CONSTRAINT alert_policies_notify_on_check
  CHECK (notify_on <@ ARRAY['opened', 'resolved']::text[] AND cardinality(notify_on) > 0);
