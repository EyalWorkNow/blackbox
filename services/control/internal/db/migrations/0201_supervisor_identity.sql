-- VAULT F1 (docs/security/vault.md, supervisor.md §6.1): the workload-identity
-- issuer is a second enforcement point for the secrets broker. It verifies the
-- same capability the broker consumed and, before it signs an OpenBao JWT,
-- calls sup.mint_identity in ONE transaction: every online check of
-- sup.consume (registration, token hash, tenant, subject, operation, kill,
-- revocation, database-clock expiry), plus "the broker consumed a use for which
-- no identity was minted yet". identities <= uses <= max_uses, so the issuer
-- mints at most one JWT per consumed use: a replayed capability gets none.
-- The issuer's login role holds RoleIdentity (supervisor.Grant) and must be
-- bound to the tenant (sup.enforcer_bindings, admin path), like an enforcer.

ALTER TABLE sup.capabilities ADD COLUMN identities integer NOT NULL DEFAULT 0;
ALTER TABLE sup.capabilities ADD CONSTRAINT capabilities_identities_le_uses CHECK (identities BETWEEN 0 AND uses);

CREATE FUNCTION sup.mint_identity(p_id uuid, p_tenant uuid, p_subject text, p_operation text, p_approval_ref uuid,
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
    WHEN v_now < c.not_before - interval '30 seconds' THEN 'not yet valid'
    WHEN v_now >= c.expires_at THEN 'expired'
    WHEN c.uses = 0 THEN 'capability not consumed by the enforcement point'
    WHEN c.identities >= c.uses THEN 'identity already minted for every consumed use (replay)'
    ELSE NULL END;
  IF reason IS NULL THEN
    UPDATE sup.capabilities SET identities = identities + 1 WHERE id = p_id;
    PERFORM sup.audit_append('identity', p_tenant, p_id, p_subject,
      jsonb_build_object('op', p_operation, 'resource', left(p_resource, 512), 'identity', c.identities + 1));
    RETURN 'ok';
  END IF;
  PERFORM sup.audit_append('deny', p_tenant, p_id, p_subject,
    jsonb_build_object('op', left(p_operation, 64), 'resource', left(p_resource, 512), 'reason', reason, 'at', 'identity'));
  RETURN reason;
END $$;

REVOKE ALL ON FUNCTION sup.mint_identity(uuid, uuid, text, text, uuid, bytea, text) FROM PUBLIC;
