-- Up Migration
--
-- 1. TD-014: audit events for actions taken with an API key record the key.
--    The API sets app.api_key_id for the transaction when a request was made
--    with a key; a trigger stamps every audit insert, so no audit call site
--    can forget it. actor_id stays the key's creator (on whose behalf it acts).
-- 2. TD-006: rate limits shared by every API instance. Fixed-window counters
--    keyed by a SHA-256 hash of (scope, key), so no IP address, email or token
--    is stored. UNLOGGED: losing counters in a crash only resets the windows.
-- 3. Retention: expired sessions, tokens, invitations and old counters are
--    deleted by the worker once an hour.

-- 1. Audit attribution ------------------------------------------------------
ALTER TABLE audit_events ADD COLUMN api_key_id uuid;
ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check
  CHECK (actor_type IN ('user', 'platform_admin', 'system', 'probe', 'api_key'));

CREATE FUNCTION wnx_stamp_api_key() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = public, pg_temp
  AS $$
  DECLARE
    v_key text := nullif(current_setting('app.api_key_id', true), '');
  BEGIN
    IF v_key IS NOT NULL AND NEW.actor_type = 'user' THEN
      NEW.actor_type := 'api_key';
      NEW.api_key_id := v_key::uuid;
    END IF;
    RETURN NEW;
  END
  $$;
CREATE TRIGGER audit_events_api_key BEFORE INSERT ON audit_events
  FOR EACH ROW EXECUTE FUNCTION wnx_stamp_api_key();

-- 2. Shared rate limits -----------------------------------------------------
CREATE UNLOGGED TABLE rate_limit_hits (
  bucket bytea NOT NULL CHECK (length(bucket) = 32),
  window_start timestamptz NOT NULL,
  hits int NOT NULL DEFAULT 1,
  PRIMARY KEY (bucket, window_start)
);
CREATE INDEX rate_limit_hits_window_idx ON rate_limit_hits (window_start);
-- No direct access for the application role: only the function below.
REVOKE ALL ON rate_limit_hits FROM PUBLIC;

-- Counts one hit in the current fixed window and returns the window's total.
CREATE FUNCTION wnx_rate_limit_hit(p_bucket bytea, p_window_seconds int)
  RETURNS int
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = public, pg_temp
  AS $$
    INSERT INTO rate_limit_hits AS r (bucket, window_start, hits)
    VALUES (
      p_bucket,
      to_timestamp(floor(extract(epoch FROM clock_timestamp()) / GREATEST(p_window_seconds, 1)) * GREATEST(p_window_seconds, 1)),
      1)
    ON CONFLICT (bucket, window_start) DO UPDATE SET hits = r.hits + 1
    RETURNING hits
  $$;
REVOKE ALL ON FUNCTION wnx_rate_limit_hit(bytea, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wnx_rate_limit_hit(bytea, int) TO wnx_app;

-- 3. Retention ------------------------------------------------------------
-- Returns how many rows went, per table, for the worker's log.
CREATE FUNCTION wnx_purge_expired()
  RETURNS jsonb
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = public, pg_temp
  AS $$
  DECLARE
    v_sessions int;
    v_tokens int;
    v_invitations int;
    v_limits int;
  BEGIN
    -- Kept 30 days after ending, for investigating account activity.
    DELETE FROM sessions
     WHERE expires_at < now() - interval '30 days'
        OR revoked_at < now() - interval '30 days';
    GET DIAGNOSTICS v_sessions = ROW_COUNT;
    DELETE FROM verification_tokens
     WHERE expires_at < now() - interval '7 days'
        OR used_at < now() - interval '7 days';
    GET DIAGNOSTICS v_tokens = ROW_COUNT;
    DELETE FROM invitations
     WHERE (accepted_at IS NULL AND expires_at < now() - interval '30 days')
        OR accepted_at < now() - interval '90 days';
    GET DIAGNOSTICS v_invitations = ROW_COUNT;
    DELETE FROM rate_limit_hits WHERE window_start < now() - interval '1 day';
    GET DIAGNOSTICS v_limits = ROW_COUNT;
    RETURN jsonb_build_object('sessions', v_sessions, 'verificationTokens', v_tokens, 'invitations', v_invitations, 'rateLimitWindows', v_limits);
  END
  $$;
REVOKE ALL ON FUNCTION wnx_purge_expired() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wnx_purge_expired() TO wnx_app;

-- Down Migration
DROP FUNCTION IF EXISTS wnx_purge_expired();
DROP FUNCTION IF EXISTS wnx_rate_limit_hit(bytea, int);
DROP TABLE IF EXISTS rate_limit_hits;
DROP TRIGGER IF EXISTS audit_events_api_key ON audit_events;
DROP FUNCTION IF EXISTS wnx_stamp_api_key();
UPDATE audit_events SET actor_type = 'user' WHERE actor_type = 'api_key';
ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check
  CHECK (actor_type IN ('user', 'platform_admin', 'system', 'probe'));
ALTER TABLE audit_events DROP COLUMN IF EXISTS api_key_id;
