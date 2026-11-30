-- Workstream D review (PR #29, finding 1): the control API must not hold the
-- Supervisor's global admin or auditor roles. Two narrow, TENANT-BOUND entry
-- points instead, for login roles an operator binds to one tenant each
-- (sup.bind_tenant_role, admin path only):
--   kind 'kill'  -> sup.tenant_kill(tenant, subject, actor): engage the kill
--                   switch for that tenant only, recording the acting user;
--                   no unkill, no approver, enforcer or revocation powers.
--   kind 'audit' -> sup.tenant_audit(tenant, limit): the NEWEST entries of that
--                   tenant's chain, non-secret fields only (never payload bytes,
--                   tokens or approval signatures); sup.tenant_audit_verify(tenant):
--                   the whole-chain hash check computed here, result only.
-- "Tenant-bound" means bound to the SET of tenants an operator binds to that
-- login role. A multi-tenant API process using one role acts for every tenant
-- it serves: its blast radius is that whole set (one role per tenant needs one
-- DSN per tenant, not built).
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
  RETURNS TABLE (seq bigint, at text, kind text, subject text, cap text, op text, outcome text, actor text)
  LANGUAGE plpgsql SECURITY DEFINER STABLE SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM sup.require_tenant_role(p_tenant, 'audit');
  RETURN QUERY
    SELECT a.seq, left(j ->> 'at', 64), left(j ->> 'kind', 64), left(j ->> 'subject', 512), left(j ->> 'cap', 64),
           left(j #>> '{detail,op}', 64), left(j #>> '{detail,reason}', 512), left(j #>> '{detail,actor}', 64)
      FROM sup.audit a, LATERAL (SELECT convert_from(a.payload, 'UTF8')::jsonb AS j) p
     WHERE a.tenant_id = p_tenant ORDER BY a.seq DESC LIMIT least(greatest(p_limit, 1), 1000);
END $$;

-- Whole-chain check of one tenant, in the database: seq continuity from 0,
-- prev_hash links, and hash = sha256(prev || uuid_send(tenant) || int8send(seq)
-- || payload) (same rule as audit_append and supervisor.VerifyChain). Returns
-- the result only. No external anchor: truncation of the newest entries is
-- not detectable here (cmd/bbauditverify -anchor does that).
CREATE FUNCTION sup.tenant_audit_verify(p_tenant uuid,
    OUT entries bigint, OUT head_seq bigint, OUT head_hash bytea, OUT ok boolean, OUT bad_seq bigint)
  LANGUAGE plpgsql SECURITY DEFINER STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE r record; prev bytea := decode(repeat('00', 32), 'hex'); want bigint := 0;
BEGIN
  PERFORM sup.require_tenant_role(p_tenant, 'audit');
  entries := 0; ok := true;
  FOR r IN SELECT a.seq, a.payload, a.prev_hash, a.hash FROM sup.audit a WHERE a.tenant_id = p_tenant ORDER BY a.seq LOOP
    IF r.seq <> want OR r.prev_hash <> prev OR r.hash <> sha256(prev || uuid_send(p_tenant) || int8send(r.seq) || r.payload) THEN
      ok := false; bad_seq := r.seq; RETURN;
    END IF;
    prev := r.hash; want := want + 1; entries := entries + 1; head_seq := r.seq; head_hash := r.hash;
  END LOOP;
END $$;

REVOKE ALL ON FUNCTION sup.require_tenant_role(uuid, text), sup.bind_tenant_role(name, uuid, text),
  sup.tenant_kill(uuid, text, text), sup.tenant_audit(uuid, integer), sup.tenant_audit_verify(uuid) FROM PUBLIC;
