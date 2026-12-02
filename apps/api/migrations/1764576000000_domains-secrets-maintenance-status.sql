-- Up Migration
--
-- Domain verification and API-monitor secrets (D-09, FR-005), maintenance
-- windows (FR-019) and public status pages (FR-020). All tenant tables have
-- forced row-level security. The public status page is the only read that
-- starts without a session; it goes through a narrow SECURITY DEFINER lookup
-- by slug that returns only published pages of active organisations.

CREATE TABLE domain_verifications (
  id uuid PRIMARY KEY,
  organisation_id uuid NOT NULL REFERENCES organisations (id),
  domain citext NOT NULL CHECK (domain ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$'),
  token text NOT NULL,
  verified_at timestamptz,
  last_checked_at timestamptz,
  created_by uuid NOT NULL REFERENCES users (id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, domain)
);

CREATE TABLE monitor_secrets (
  id uuid PRIMARY KEY,
  organisation_id uuid NOT NULL REFERENCES organisations (id),
  monitor_id uuid NOT NULL REFERENCES monitors (id) ON DELETE CASCADE,
  header_name text NOT NULL CHECK (header_name ~ '^[A-Za-z0-9!#$%&''*+.^_`|~-]{1,64}$'),
  ciphertext bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX monitor_secrets_one_per_header ON monitor_secrets (monitor_id, lower(header_name));

CREATE TABLE maintenance_windows (
  id uuid PRIMARY KEY,
  organisation_id uuid NOT NULL REFERENCES organisations (id),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  starts_at timestamptz NOT NULL,
  ends_at timestamptz NOT NULL,
  -- Empty means every service in the organisation.
  monitor_ids uuid[] NOT NULL DEFAULT '{}',
  created_by uuid NOT NULL REFERENCES users (id),
  created_at timestamptz NOT NULL DEFAULT now(),
  cancelled_at timestamptz,
  CHECK (ends_at > starts_at),
  CHECK (ends_at - starts_at <= interval '7 days')
);
CREATE INDEX maintenance_windows_active_idx ON maintenance_windows (organisation_id, ends_at) WHERE cancelled_at IS NULL;

CREATE TABLE status_pages (
  id uuid PRIMARY KEY,
  organisation_id uuid NOT NULL REFERENCES organisations (id),
  slug citext NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
  title text NOT NULL CHECK (length(title) BETWEEN 1 AND 120),
  description text CHECK (length(description) <= 500),
  monitor_ids uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(monitor_ids) <= 50),
  published boolean NOT NULL DEFAULT false,
  created_by uuid NOT NULL REFERENCES users (id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON domain_verifications, monitor_secrets, maintenance_windows, status_pages TO wnx_app;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['domain_verifications', 'monitor_secrets', 'maintenance_windows', 'status_pages'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I USING (organisation_id = wnx_current_org()) WITH CHECK (organisation_id = wnx_current_org())', t);
  END LOOP;
END
$$;

-- Public status page lookup: published pages of active organisations only.
CREATE FUNCTION wnx_published_status_page(p_slug citext)
  RETURNS TABLE (id uuid, organisation_id uuid, title text, description text, monitor_ids uuid[], updated_at timestamptz)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = public, pg_temp
  AS $$
    SELECT sp.id, sp.organisation_id, sp.title, sp.description, sp.monitor_ids, sp.updated_at
    FROM status_pages sp JOIN organisations o ON o.id = sp.organisation_id
    WHERE sp.slug = p_slug AND sp.published AND o.status = 'active'
  $$;
REVOKE ALL ON FUNCTION wnx_published_status_page(citext) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wnx_published_status_page(citext) TO wnx_app;

-- Down Migration
DROP FUNCTION IF EXISTS wnx_published_status_page(citext);
DROP TABLE IF EXISTS status_pages, maintenance_windows, monitor_secrets, domain_verifications;
