-- Up Migration
--
-- Incident assignment (PRD: ownership and assignment) and TOTP two-factor
-- sign-in (ADR-006, G-10).

-- Incidents ---------------------------------------------------------------
ALTER TABLE incidents ADD COLUMN assignee_id uuid REFERENCES users (id);
ALTER TABLE incident_events DROP CONSTRAINT incident_events_type_check;
ALTER TABLE incident_events ADD CONSTRAINT incident_events_type_check
  CHECK (type IN ('opened', 'notified', 'acknowledged', 'note', 'severity_changed', 'assigned', 'resolved', 'reopened'));

-- Two-factor sign-in ------------------------------------------------------
-- A session created by a password sign-in for a user with two-factor enabled
-- starts with mfa_verified = false and a short expiry; it can do nothing but
-- complete the second step. Wrong codes are counted per session.
ALTER TABLE sessions ADD COLUMN mfa_failures int NOT NULL DEFAULT 0;

-- The last accepted 30-second time step, so a code can't be replayed.
ALTER TABLE mfa_factors ADD COLUMN last_used_step bigint;
CREATE UNIQUE INDEX mfa_factors_one_confirmed_per_user ON mfa_factors (user_id) WHERE confirmed_at IS NOT NULL;

CREATE TABLE mfa_recovery_codes (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  code_hash bytea NOT NULL UNIQUE,
  used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX mfa_recovery_codes_user_idx ON mfa_recovery_codes (user_id) WHERE used_at IS NULL;

GRANT SELECT, INSERT, UPDATE, DELETE ON mfa_recovery_codes TO wnx_app;
GRANT DELETE ON sessions TO wnx_app;

-- Down Migration
DROP TABLE IF EXISTS mfa_recovery_codes;
DROP INDEX IF EXISTS mfa_factors_one_confirmed_per_user;
ALTER TABLE mfa_factors DROP COLUMN IF EXISTS last_used_step;
ALTER TABLE sessions DROP COLUMN IF EXISTS mfa_failures;
ALTER TABLE incident_events DROP CONSTRAINT incident_events_type_check;
ALTER TABLE incident_events ADD CONSTRAINT incident_events_type_check
  CHECK (type IN ('opened', 'notified', 'acknowledged', 'note', 'severity_changed', 'resolved', 'reopened'));
ALTER TABLE incidents DROP COLUMN IF EXISTS assignee_id;
