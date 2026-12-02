-- Up Migration
--
-- Integrations (FR-012 alert channels, public API keys), SLOs and service
-- dependencies. All tenant tables have forced row-level security.
--
-- Channel URLs are secrets (a Slack or Teams webhook URL is a bearer
-- credential), so they are stored encrypted like monitor secret headers
-- (DL-010); only a short hint is kept in clear. API keys are stored as
-- SHA-256 hashes, like session tokens.

CREATE TABLE notification_channels (
  id uuid PRIMARY KEY,
  organisation_id uuid NOT NULL REFERENCES organisations (id),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  type text NOT NULL CHECK (type IN ('webhook', 'slack', 'teams')),
  url_ciphertext bytea NOT NULL,
  url_hint text NOT NULL CHECK (length(url_hint) <= 120),
  -- Generic webhooks are signed with HMAC-SHA256; Slack and Teams are not.
  signing_secret_ciphertext bytea,
  min_severity text NOT NULL DEFAULT 'sev4' CHECK (min_severity IN ('sev1', 'sev2', 'sev3', 'sev4')),
  notify_on text[] NOT NULL DEFAULT '{opened,resolved}' CHECK (notify_on <@ ARRAY['opened', 'resolved']::text[] AND cardinality(notify_on) > 0),
  enabled boolean NOT NULL DEFAULT true,
  last_delivery_at timestamptz,
  last_delivery_ok boolean,
  last_delivery_detail text CHECK (length(last_delivery_detail) <= 300),
  created_by uuid NOT NULL REFERENCES users (id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((type = 'webhook') = (signing_secret_ciphertext IS NOT NULL))
);
CREATE INDEX notification_channels_org_idx ON notification_channels (organisation_id);

CREATE TABLE api_keys (
  id uuid PRIMARY KEY,
  organisation_id uuid NOT NULL REFERENCES organisations (id),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  -- The first characters of the key, shown so people can tell keys apart.
  prefix text NOT NULL CHECK (length(prefix) BETWEEN 8 AND 16),
  token_hash bytea NOT NULL UNIQUE,
  -- A key never acts with more than this role, nor more than its creator's current role.
  role text NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
  created_by uuid NOT NULL REFERENCES users (id),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  last_used_at timestamptz,
  last_used_ip text,
  revoked_at timestamptz,
  revoked_by uuid REFERENCES users (id)
);
CREATE INDEX api_keys_org_idx ON api_keys (organisation_id);

CREATE TABLE slos (
  id uuid PRIMARY KEY,
  organisation_id uuid NOT NULL REFERENCES organisations (id),
  monitor_id uuid NOT NULL REFERENCES monitors (id) ON DELETE CASCADE,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  -- Availability target in percent, e.g. 99.900.
  target numeric(6, 3) NOT NULL CHECK (target >= 90 AND target < 100),
  window_days int NOT NULL CHECK (window_days IN (7, 28, 30, 90)),
  created_by uuid NOT NULL REFERENCES users (id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX slos_org_idx ON slos (organisation_id);

-- "monitor_id depends on depends_on_id": when depends_on_id fails, monitor_id is affected.
CREATE TABLE service_dependencies (
  organisation_id uuid NOT NULL REFERENCES organisations (id),
  monitor_id uuid NOT NULL REFERENCES monitors (id) ON DELETE CASCADE,
  depends_on_id uuid NOT NULL REFERENCES monitors (id) ON DELETE CASCADE,
  created_by uuid NOT NULL REFERENCES users (id),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (monitor_id, depends_on_id),
  CHECK (monitor_id <> depends_on_id)
);
CREATE INDEX service_dependencies_org_idx ON service_dependencies (organisation_id);

GRANT SELECT, INSERT, UPDATE, DELETE ON notification_channels, api_keys, slos, service_dependencies TO wnx_app;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['notification_channels', 'api_keys', 'slos', 'service_dependencies'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I USING (organisation_id = wnx_current_org()) WITH CHECK (organisation_id = wnx_current_org())', t);
  END LOOP;
END
$$;

-- An API request names its key before any organisation is selected, so the
-- lookup can't run under tenant RLS. This function does one thing: given the
-- hash of a live key (not revoked, not expired, creator active, organisation
-- active) it returns the key's organisation, role and creator, and records
-- when it was last used (at most once a minute, to avoid a write per request).
CREATE FUNCTION wnx_resolve_api_key(p_token_hash bytea, p_ip text)
  RETURNS TABLE (key_id uuid, key_organisation_id uuid, key_role text, user_id uuid, user_email text, user_name text)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = public, pg_temp
  AS $$
  DECLARE
    r record;
  BEGIN
    SELECT k.id, k.organisation_id, k.role, k.last_used_at, u.id AS uid, u.email::text AS uemail, u.name AS uname INTO r
      FROM api_keys k
      JOIN users u ON u.id = k.created_by
      JOIN organisations o ON o.id = k.organisation_id
     WHERE k.token_hash = p_token_hash
       AND k.revoked_at IS NULL
       AND (k.expires_at IS NULL OR k.expires_at > now())
       AND u.status = 'active'
       AND o.status = 'active';
    IF NOT FOUND THEN
      RETURN;
    END IF;
    IF r.last_used_at IS NULL OR r.last_used_at < now() - interval '1 minute' THEN
      UPDATE api_keys SET last_used_at = now(), last_used_ip = p_ip WHERE api_keys.id = r.id;
    END IF;
    key_id := r.id;
    key_organisation_id := r.organisation_id;
    key_role := r.role;
    user_id := r.uid;
    user_email := r.uemail;
    user_name := r.uname;
    RETURN NEXT;
  END
  $$;
REVOKE ALL ON FUNCTION wnx_resolve_api_key(bytea, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wnx_resolve_api_key(bytea, text) TO wnx_app;

-- Down Migration
DROP FUNCTION IF EXISTS wnx_resolve_api_key(bytea, text);
DROP TABLE IF EXISTS service_dependencies, slos, api_keys, notification_channels;
