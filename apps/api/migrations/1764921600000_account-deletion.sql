-- Up Migration

-- Self-service account deletion (NDPA/GDPR right to erasure; also lets QA
-- accounts remove themselves, TD-009).
--
-- The user row is kept because other records (incidents, audit events, API
-- keys, maintenance windows) must keep pointing at "who did this". Everything
-- that identifies the person is erased instead: email, name and password,
-- along with sessions, tokens and two-factor secrets. Status 'deleted' already
-- blocks sign-in and session use.
--
-- Refused while the user is the only owner of a live organisation: the person
-- must delete it or hand over ownership first, so no organisation is left
-- without an owner and no customer data is removed as a side effect.
-- Returns the names of those organisations; an empty array means done.
CREATE FUNCTION wnx_delete_account(p_user_id uuid, p_ip inet)
  RETURNS text[]
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = public, pg_temp
  AS $$
  DECLARE
    v_blocking text[];
    v_org record;
    v_email citext;
  BEGIN
    PERFORM 1 FROM users WHERE id = p_user_id AND status <> 'deleted' FOR UPDATE;
    IF NOT FOUND THEN
      RETURN ARRAY[]::text[];
    END IF;

    SELECT coalesce(array_agg(o.name ORDER BY o.name), ARRAY[]::text[]) INTO v_blocking
      FROM memberships m
      JOIN organisations o ON o.id = m.organisation_id AND o.deleted_at IS NULL
     WHERE m.user_id = p_user_id AND m.role = 'owner'
       AND NOT EXISTS (
         SELECT 1 FROM memberships other
          WHERE other.organisation_id = m.organisation_id AND other.role = 'owner' AND other.user_id <> p_user_id);
    IF array_length(v_blocking, 1) IS NOT NULL THEN
      RETURN v_blocking;
    END IF;

    -- Each organisation's audit log records that a member's account was deleted.
    FOR v_org IN
      SELECT m.organisation_id, m.role FROM memberships m
        JOIN organisations o ON o.id = m.organisation_id AND o.deleted_at IS NULL
       WHERE m.user_id = p_user_id
    LOOP
      INSERT INTO audit_events (id, organisation_id, actor_id, actor_type, action, resource_type, resource_id, ip, metadata)
      VALUES (gen_random_uuid(), v_org.organisation_id, p_user_id, 'user', 'member.account_deleted', 'user', p_user_id, p_ip,
              jsonb_build_object('role', v_org.role));
    END LOOP;

    -- The address also appears in invitations already accepted and in invitation
    -- audit events. The events stay (who invited whom, when); the address goes.
    SELECT email INTO v_email FROM users WHERE id = p_user_id;
    DELETE FROM invitations WHERE email = v_email AND accepted_at IS NOT NULL;
    UPDATE audit_events SET metadata = metadata || '{"email": "[deleted]"}'::jsonb
     WHERE metadata ? 'email' AND lower(metadata->>'email') = lower(v_email::text);

    UPDATE api_keys SET revoked_at = now(), revoked_by = p_user_id WHERE created_by = p_user_id AND revoked_at IS NULL;
    UPDATE incidents SET assignee_id = NULL WHERE assignee_id = p_user_id AND status <> 'resolved';
    UPDATE alert_policies SET member_ids = array_remove(member_ids, p_user_id), updated_at = now() WHERE p_user_id = ANY (member_ids);
    DELETE FROM memberships WHERE user_id = p_user_id;
    DELETE FROM sessions WHERE user_id = p_user_id;
    DELETE FROM verification_tokens WHERE user_id = p_user_id;
    DELETE FROM mfa_recovery_codes WHERE user_id = p_user_id;
    DELETE FROM mfa_factors WHERE user_id = p_user_id;

    UPDATE users
       SET email = 'deleted-' || id || '@deleted.invalid',
           name = 'Deleted user',
           password_hash = '!deleted',
           email_verified_at = NULL,
           status = 'deleted',
           is_platform_admin = false,
           failed_login_count = 0,
           locked_until = NULL
     WHERE id = p_user_id;

    INSERT INTO audit_events (id, organisation_id, actor_id, actor_type, action, resource_type, resource_id, ip, metadata)
    VALUES (gen_random_uuid(), NULL, p_user_id, 'user', 'user.account_delete', 'user', p_user_id, p_ip, '{}');
    RETURN ARRAY[]::text[];
  END
  $$;
REVOKE ALL ON FUNCTION wnx_delete_account(uuid, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wnx_delete_account(uuid, inet) TO wnx_app;

-- Down Migration
DROP FUNCTION IF EXISTS wnx_delete_account(uuid, inet);
