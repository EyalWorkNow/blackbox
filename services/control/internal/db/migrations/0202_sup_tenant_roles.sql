-- Workstream D review (PR #29, finding 1): the control API must not hold the
-- Supervisor's global admin or auditor roles. Two narrow, TENANT-BOUND entry
-- points instead, for login roles an operator binds to one tenant each
-- (sup.bind_tenant_role, admin path only):
--   kind 'kill'  -> sup.tenant_kill(tenant, subject, actor): engage the kill
--                   switch for that tenant only, recording the acting user;
--                   no unkill, no approver, enforcer or revocation powers.
--   kind 'audit' -> sup.tenant_audit(tenant, limit): read that tenant's audit
--                   chain rows only (no table SELECT).
CREATE TABLE sup.tenant_role_bindings (
  role_name  name NOT NULL,
  tenant_id  uuid NOT NULL,
  kind       text NOT NULL CHECK (kind IN ('kill', 'audit')),
  PRIMARY KEY (role_name, tenant_id, kind)
);

CREATE FUNCTION sup.require_tenant_role(p_tenant uuid, p_kind text) RETURNS void
  LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM sup.tenant_role_bindings b
                  WHERE b.role_name = session_user AND b.tenant_id = p_tenant AND b.kind = p_kind) THEN
    RAISE EXCEPTION 'role is not bound to this tenant for %', p_kind USING ERRCODE = 'BB403';
  END IF;
END $$;

CREATE FUNCTION sup.bind_tenant_role(p_role name, p_tenant uuid, p_kind text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  INSERT INTO sup.tenant_role_bindings(role_name, tenant_id, kind) VALUES (p_role, p_tenant, p_kind) ON CONFLICT DO NOTHING;
  PERFORM sup.audit_append('tenant_role.bind', p_tenant, NULL, NULL, jsonb_build_object('role', p_role, 'kind', p_kind));
END $$;

-- Same effect as sup.kill for one bound tenant; the acting user (an opaque id
-- from the calling application) is written into the same audit entry.
CREATE FUNCTION sup.tenant_kill(p_tenant uuid, p_subject text, p_actor text)
  RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE t timestamptz;
BEGIN
  PERFORM sup.require_tenant_role(p_tenant, 'kill');
  IF p_actor IS NULL OR p_actor !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    RAISE EXCEPTION 'actor must be a canonical uuid' USING ERRCODE = '22023';
  END IF;
  IF p_subject IS NOT NULL AND (length(p_subject) < 1 OR length(p_subject) > 512) THEN
    RAISE EXCEPTION 'bad subject' USING ERRCODE = '22023';
  END IF;
  PERFORM sup.lock_scope(p_tenant, p_subject, true);
  t := clock_timestamp();
  IF p_subject IS NULL THEN
    INSERT INTO sup.tenant_state(tenant_id, revoked_before, killed_at) VALUES (p_tenant, t, t)
      ON CONFLICT (tenant_id) DO UPDATE SET revoked_before = t, killed_at = t;
  ELSE
    INSERT INTO sup.agent_state(tenant_id, subject, revoked_before, killed_at) VALUES (p_tenant, p_subject, t, t)
      ON CONFLICT (tenant_id, subject) DO UPDATE SET revoked_before = t, killed_at = t;
  END IF;
  RETURN sup.audit_append('kill', p_tenant, NULL, p_subject, jsonb_build_object('actor', p_actor, 'via', 'tenant_kill'));
END $$;

CREATE FUNCTION sup.tenant_audit(p_tenant uuid, p_limit integer)
  RETURNS TABLE (seq bigint, payload bytea, prev_hash bytea, hash bytea)
  LANGUAGE plpgsql SECURITY DEFINER STABLE SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM sup.require_tenant_role(p_tenant, 'audit');
  RETURN QUERY SELECT a.seq, a.payload, a.prev_hash, a.hash FROM sup.audit a
    WHERE a.tenant_id = p_tenant ORDER BY a.seq LIMIT least(greatest(p_limit, 1), 100000);
END $$;

REVOKE ALL ON FUNCTION sup.require_tenant_role(uuid, text), sup.bind_tenant_role(name, uuid, text),
  sup.tenant_kill(uuid, text, text), sup.tenant_audit(uuid, integer) FROM PUBLIC;
