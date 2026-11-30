-- VAULT F1 (docs/security/vault.md §9, supervisor.md §6.1): the workload-
-- identity issuer is a second enforcement point for the secrets broker.
--
-- 1. Binding kinds. sup.enforcer_bindings gets a kind: 'enforcer' (default,
--    every existing binding), 'secrets-broker' (the broker's enforcer role) or
--    'identity' (the issuer's role). Only an admin sets kinds
--    (sup.bind_enforcer_kind). A role has one kind per tenant.
-- 2. Per-use record. sup.consume (replaced below, same checks as 0200) also
--    records each consumed use: (capability, use number, exact resource,
--    consuming role).
-- 3. sup.mint_identity runs every online check of sup.consume and then pairs
--    the identity with ONE consumed use that (a) was consumed by a role bound
--    as 'secrets-broker' for the tenant, (b) has exactly the requested
--    resource, (c) has no identity yet. So at most one JWT per consumed use,
--    and for a prefix capability the issuer can only mint for the resource
--    the broker consumed (not another resource under the same prefix). The
--    caller must itself be bound as 'identity'.
-- identities <= uses stays as a second, aggregate layer (CHECK).

ALTER TABLE sup.enforcer_bindings ADD COLUMN kind text NOT NULL DEFAULT 'enforcer'
  CHECK (kind IN ('enforcer', 'secrets-broker', 'identity'));

ALTER TABLE sup.capabilities ADD COLUMN identities integer NOT NULL DEFAULT 0;
ALTER TABLE sup.capabilities ADD CONSTRAINT capabilities_identities_le_uses CHECK (identities BETWEEN 0 AND uses);

CREATE TABLE sup.capability_uses (
  cap_id     uuid NOT NULL REFERENCES sup.capabilities(id),
  use_no     integer NOT NULL CHECK (use_no >= 1),
  resource   text NOT NULL CHECK (length(resource) BETWEEN 1 AND 512),
  consumer   name NOT NULL,
  used_at    timestamptz NOT NULL,
  minted_at  timestamptz,
  PRIMARY KEY (cap_id, use_no)
);

-- Admin path: bind a login role to a tenant with a kind (insert or change).
CREATE FUNCTION sup.bind_enforcer_kind(p_role name, p_tenant uuid, p_kind text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  INSERT INTO sup.enforcer_bindings(role_name, tenant_id, kind) VALUES (p_role, p_tenant, p_kind)
    ON CONFLICT (role_name, tenant_id) DO UPDATE SET kind = EXCLUDED.kind;
  PERFORM sup.audit_append('enforcer.bind', p_tenant, NULL, NULL, jsonb_build_object('role', p_role, 'kind', p_kind));
END $$;

-- Same signature, checks and audit as 0200; additionally records the use.
CREATE OR REPLACE FUNCTION sup.consume(p_id uuid, p_tenant uuid, p_subject text, p_operation text, p_approval_ref uuid,
    p_token_sha bytea, p_resource text)
  RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  ts sup.tenant_state; ag sup.agent_state; c sup.capabilities; reason text; v_now timestamptz;
BEGIN
  PERFORM sup.require_enforcer(p_tenant);
  PERFORM sup.lock_scope(p_tenant, p_subject, false);
  SELECT * INTO ts FROM sup.tenant_state WHERE tenant_id = p_tenant;
  SELECT * INTO ag FROM sup.agent_state WHERE tenant_id = p_tenant AND subject = p_subject;
  SELECT * INTO c FROM sup.capabilities WHERE id = p_id FOR UPDATE;
  v_now := clock_timestamp(); -- after the locks
  reason := CASE
    WHEN c.id IS NULL THEN 'unknown capability'
    WHEN c.tenant_id <> p_tenant THEN 'capability is for another tenant'
    WHEN c.subject <> p_subject THEN 'capability is for another subject'
    WHEN c.operation <> p_operation THEN 'operation mismatch'
    WHEN c.token_sha256 <> p_token_sha THEN 'token differs from the registered one'
    WHEN c.request_id IS DISTINCT FROM p_approval_ref THEN 'approval reference mismatch'
    WHEN sup.operation_sensitive(c.operation) AND c.request_id IS NULL THEN 'sensitive capability without approval'
    WHEN ts.killed_at IS NOT NULL THEN 'tenant kill switch'
    WHEN ag.killed_at IS NOT NULL THEN 'agent kill switch'
    WHEN c.revoked_at IS NOT NULL THEN 'capability revoked'
    WHEN ts.revoked_before IS NOT NULL AND c.issued_at <= ts.revoked_before THEN 'tenant capabilities revoked'
    WHEN ag.revoked_before IS NOT NULL AND c.issued_at <= ag.revoked_before THEN 'agent capabilities revoked'
    WHEN v_now < c.not_before - interval '30 seconds' THEN 'not yet valid' -- issuer/DB clock skew allowance (not_before only)
    WHEN v_now >= c.expires_at THEN 'expired'
    WHEN c.uses >= c.max_uses THEN 'already used (replay)'
    WHEN p_resource IS NULL OR length(p_resource) NOT BETWEEN 1 AND 512 THEN 'resource missing or too long'
    ELSE NULL END;
  IF reason IS NULL THEN
    UPDATE sup.capabilities SET uses = uses + 1 WHERE id = p_id;
    INSERT INTO sup.capability_uses(cap_id, use_no, resource, consumer, used_at)
      VALUES (p_id, c.uses + 1, p_resource, session_user, v_now);
    PERFORM sup.audit_append('consume', p_tenant, p_id, p_subject,
      jsonb_build_object('op', p_operation, 'resource', left(p_resource, 512), 'use', c.uses + 1));
    RETURN 'ok';
  END IF;
  PERFORM sup.audit_append('deny', p_tenant, p_id, p_subject,
    jsonb_build_object('op', left(p_operation, 64), 'resource', left(p_resource, 512), 'reason', reason));
  RETURN reason;
END $$;

CREATE FUNCTION sup.mint_identity(p_id uuid, p_tenant uuid, p_subject text, p_operation text, p_approval_ref uuid,
    p_token_sha bytea, p_resource text)
  RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  ts sup.tenant_state; ag sup.agent_state; c sup.capabilities; u sup.capability_uses; reason text; v_now timestamptz;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM sup.enforcer_bindings b
                 WHERE b.role_name = session_user AND b.tenant_id = p_tenant AND b.kind = 'identity') THEN
    RAISE EXCEPTION 'caller is not bound as the identity issuer of this tenant' USING ERRCODE = 'BB403';
  END IF;
  PERFORM sup.lock_scope(p_tenant, p_subject, false);
  SELECT * INTO ts FROM sup.tenant_state WHERE tenant_id = p_tenant;
  SELECT * INTO ag FROM sup.agent_state WHERE tenant_id = p_tenant AND subject = p_subject;
  -- The capability row lock serializes mint against consume and other mints.
  SELECT * INTO c FROM sup.capabilities WHERE id = p_id FOR UPDATE;
  v_now := clock_timestamp(); -- after the locks
  SELECT cu.* INTO u FROM sup.capability_uses cu
    WHERE cu.cap_id = p_id AND cu.resource = p_resource AND cu.minted_at IS NULL
      AND EXISTS (SELECT 1 FROM sup.enforcer_bindings b
                  WHERE b.role_name = cu.consumer AND b.tenant_id = p_tenant AND b.kind = 'secrets-broker')
    ORDER BY cu.use_no LIMIT 1;
  reason := CASE
    WHEN c.id IS NULL THEN 'unknown capability'
    WHEN c.tenant_id <> p_tenant THEN 'capability is for another tenant'
    WHEN c.subject <> p_subject THEN 'capability is for another subject'
    WHEN c.operation <> p_operation THEN 'operation mismatch'
    WHEN c.token_sha256 <> p_token_sha THEN 'token differs from the registered one'
    WHEN c.request_id IS DISTINCT FROM p_approval_ref THEN 'approval reference mismatch'
    WHEN sup.operation_sensitive(c.operation) AND c.request_id IS NULL THEN 'sensitive capability without approval'
    WHEN ts.killed_at IS NOT NULL THEN 'tenant kill switch'
    WHEN ag.killed_at IS NOT NULL THEN 'agent kill switch'
    WHEN c.revoked_at IS NOT NULL THEN 'capability revoked'
    WHEN ts.revoked_before IS NOT NULL AND c.issued_at <= ts.revoked_before THEN 'tenant capabilities revoked'
    WHEN ag.revoked_before IS NOT NULL AND c.issued_at <= ag.revoked_before THEN 'agent capabilities revoked'
    WHEN v_now < c.not_before - interval '30 seconds' THEN 'not yet valid'
    WHEN v_now >= c.expires_at THEN 'expired'
    WHEN c.uses = 0 THEN 'capability not consumed by the enforcement point'
    WHEN u.cap_id IS NULL THEN 'no unminted use consumed by the secrets broker for this resource (replay or resource mismatch)'
    ELSE NULL END;
  IF reason IS NULL THEN
    UPDATE sup.capability_uses SET minted_at = v_now WHERE cap_id = p_id AND use_no = u.use_no;
    UPDATE sup.capabilities SET identities = identities + 1 WHERE id = p_id;
    PERFORM sup.audit_append('identity', p_tenant, p_id, p_subject,
      jsonb_build_object('op', p_operation, 'resource', left(p_resource, 512), 'use', u.use_no));
    RETURN 'ok';
  END IF;
  PERFORM sup.audit_append('deny', p_tenant, p_id, p_subject,
    jsonb_build_object('op', left(p_operation, 64), 'resource', left(p_resource, 512), 'reason', reason, 'at', 'identity'));
  RETURN reason;
END $$;

REVOKE ALL ON FUNCTION sup.mint_identity(uuid, uuid, text, text, uuid, bytea, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION sup.bind_enforcer_kind(name, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION sup.consume(uuid, uuid, text, text, uuid, bytea, text) FROM PUBLIC;
