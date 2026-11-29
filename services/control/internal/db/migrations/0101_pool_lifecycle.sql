-- Workstream D on top of DATA-04 (0004_lifecycle.sql). Review notes:
-- docs/security/pool-privileged-functions.md.
--
--  * pool.authz_ready(): the pool API fails closed (DEPENDENCY_UNAVAILABLE)
--    unless the database was reconciled with the revocation ledger recently,
--    exactly like bb.access_allowed. bb_app keeps no EXECUTE on bb.authz_ready.
--  * pool.redeem_invitation gains p_strong_auth (step-up MFA verified by the API
--    from the access token) and writes a deny audit event (no token, no email)
--    into the inviting tenant for every refused redemption of a KNOWN token.
--    Unknown tokens have no tenant and are not audited in the database.
-- Every tracked change (grant revocation, membership status, asset lifecycle,
-- retention) still goes only through bb.apply_entry (db.Lifecycle); nothing
-- here writes a tracked column.

CREATE FUNCTION pool.authz_ready() RETURNS boolean
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT coalesce(bb.authz_ready(), false)
$$;
REVOKE ALL ON FUNCTION pool.authz_ready() FROM PUBLIC;

-- audit.event with decision deny (packages/contracts/audit-event.schema.json v1).
CREATE FUNCTION pool.audit_deny(p_tenant uuid, p_actor_type text, p_actor uuid, p_action text,
                                p_target_type text, p_target uuid, p_reason text, p_correlation text)
  RETURNS jsonb
  LANGUAGE sql VOLATILE
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT pool.audit_event(p_tenant, p_actor_type, p_actor, p_action, p_target_type, p_target, p_correlation)
         || pg_catalog.jsonb_build_object('decision', 'deny', 'reason_code', p_reason)
$$;
REVOKE ALL ON FUNCTION pool.audit_deny(uuid, text, uuid, text, text, uuid, text, text) FROM PUBLIC;

DROP FUNCTION pool.redeem_invitation(bytea, uuid, text, boolean, boolean, text);

-- Single-use, identity-bound, step-up-protected redemption (ROOM-02, E09).
-- Succeeds only if: the authorization state is reconciled (else BB503); the
-- token hash exists; the subject's VERIFIED email equals the invited address;
-- the invitation is unredeemed and unexpired; any existing membership of the
-- subject in that tenant is active; the caller passed step-up (p_strong_auth);
-- and, if the room requires it, the NDA was accepted. Every refusal returns
-- zero rows (no oracle: unknown, wrong identity, used, expired, inactive and
-- step-up are indistinguishable to the caller) and, for a known token, records
-- a deny event with a reason code in the tenant's outbox. 'nda_required' is
-- returned only to the rightful, strongly authenticated invitee and does not
-- consume the invitation.
-- On success, atomically: invitation redeemed, guest membership (if none), room
-- grant {metadata, view}, NDA acceptance, audit events in bb.outbox.
--
-- Scope: signed inside for the tenant named by the token index, bound to this
-- backend and transaction (same format as db.Scoper); set in a sub-block so an
-- error reverts it, restored explicitly on normal exit.
CREATE FUNCTION pool.redeem_invitation(p_token_sha256 bytea, p_subject uuid, p_email text, p_email_verified boolean,
                                       p_strong_auth boolean, p_nda_accepted boolean, p_correlation text)
  RETURNS TABLE (r_status text, r_tenant uuid, r_room uuid, r_membership uuid, r_invitation uuid)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  prev    pg_catalog.text := COALESCE(pg_catalog.current_setting('bb.scope', true), '');
  idx     pool.invitation_tokens%ROWTYPE;
  inv     bb.invitations%ROWTYPE;
  k       pg_catalog.bytea;
  msg     pg_catalog.text;
  mem     bb.memberships%ROWTYPE;
  nda     pg_catalog.bool;
  reason  pg_catalog.text;
BEGIN
  IF p_token_sha256 IS NULL OR pg_catalog.length(p_token_sha256) <> 32 OR p_subject IS NULL
     OR p_email IS NULL OR pg_catalog.length(p_email) > 320
     OR p_correlation IS NULL OR p_correlation !~ '^[0-9a-f]{32}$' THEN
    RETURN;
  END IF;
  IF NOT coalesce(bb.authz_ready(), false) THEN
    RAISE EXCEPTION 'authorization state not reconciled with the revocation ledger' USING ERRCODE = 'BB503';
  END IF;
  SELECT * INTO idx FROM pool.invitation_tokens t WHERE t.token_sha256 = p_token_sha256;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  SELECT sk.key INTO k FROM bb.scope_key sk WHERE sk.id = 1;
  IF k IS NULL THEN
    RETURN;
  END IF;

  <<scoped>>
  BEGIN
    msg := idx.tenant_id::pg_catalog.text || '.' || (extract(epoch FROM pg_catalog.now())::pg_catalog.int8 + 30)::pg_catalog.text
           || '.' || pg_catalog.pg_backend_pid()::pg_catalog.text
           || '.' || (extract(epoch FROM pg_catalog.transaction_timestamp()) * 1000000)::pg_catalog.int8::pg_catalog.text;
    PERFORM pg_catalog.set_config('bb.scope',
      msg || '.' || pg_catalog.encode(public.hmac(pg_catalog.convert_to(msg, 'UTF8'), k, 'sha256'), 'hex'), true);

    SELECT * INTO inv FROM bb.invitations i
     WHERE i.id = idx.invitation_id AND i.token_sha256 = p_token_sha256 FOR UPDATE;
    IF NOT FOUND THEN
      EXIT scoped;
    END IF;
    SELECT * INTO mem FROM bb.memberships m WHERE m.subject_id = p_subject FOR UPDATE;
    reason := CASE
      WHEN p_email_verified IS NOT TRUE OR pg_catalog.lower(inv.invited_email) <> pg_catalog.lower(p_email) THEN 'IDENTITY_MISMATCH'
      WHEN inv.redeemed_at IS NOT NULL THEN 'INVITATION_USED'
      WHEN inv.expires_at <= pg_catalog.now() THEN 'INVITATION_EXPIRED'
      WHEN mem.id IS NOT NULL AND mem.status <> 'active' THEN 'MEMBERSHIP_INACTIVE'
      WHEN p_strong_auth IS NOT TRUE THEN 'STEP_UP_REQUIRED'
    END;
    IF reason IS NOT NULL THEN
      INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
      SELECT inv.tenant_id, 'audit.event', e, 'deny:' || (e ->> 'event_id')
        FROM pool.audit_deny(inv.tenant_id, CASE WHEN mem.role IS NULL OR mem.role = 'guest' THEN 'guest' ELSE 'user' END,
                             coalesce(mem.id, p_subject), 'invitation.redeem', 'invitation', inv.id, reason, p_correlation) e;
      EXIT scoped;
    END IF;
    SELECT rm.nda_required INTO nda FROM pool.room_meta rm WHERE rm.room_id = inv.room_id;
    IF nda IS NOT FALSE AND p_nda_accepted IS NOT TRUE THEN
      r_status := 'nda_required';
      EXIT scoped;
    END IF;

    UPDATE bb.invitations SET redeemed_by = p_subject, redeemed_at = pg_catalog.now() WHERE id = inv.id;
    IF mem.id IS NULL THEN
      INSERT INTO bb.memberships(tenant_id, subject_id, role) VALUES (inv.tenant_id, p_subject, 'guest')
      RETURNING * INTO mem;
      INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
      VALUES (inv.tenant_id, 'audit.event',
              pool.audit_event(inv.tenant_id, 'guest', mem.id, 'membership.create', 'membership', mem.id, p_correlation),
              'membership.create:' || mem.id::pg_catalog.text);
    END IF;
    INSERT INTO bb.grants(tenant_id, room_id, membership_id, actions)
    VALUES (inv.tenant_id, inv.room_id, mem.id, ARRAY['metadata', 'view']);
    IF nda IS NOT FALSE THEN
      INSERT INTO pool.nda_acceptances(tenant_id, room_id, membership_id, invitation_id)
      VALUES (inv.tenant_id, inv.room_id, mem.id, inv.id);
    END IF;
    INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
    VALUES (inv.tenant_id, 'audit.event',
            pool.audit_event(inv.tenant_id, CASE WHEN mem.role = 'guest' THEN 'guest' ELSE 'user' END, mem.id,
                             'invitation.redeem', 'invitation', inv.id, p_correlation),
            'invitation.redeem:' || inv.id::pg_catalog.text);
    r_status := 'ok'; r_tenant := inv.tenant_id; r_room := inv.room_id; r_membership := mem.id; r_invitation := inv.id;
  EXCEPTION WHEN OTHERS THEN
    RAISE; -- the sub-transaction rollback has already reverted bb.scope
  END scoped;

  PERFORM pg_catalog.set_config('bb.scope', prev, true);
  IF r_status IS NOT NULL THEN
    RETURN NEXT;
  END IF;
END $$;
REVOKE ALL ON FUNCTION pool.redeem_invitation(bytea, uuid, text, boolean, boolean, boolean, text) FROM PUBLIC;

-- Trigger functions of 0100 kept the default PUBLIC EXECUTE (found by the pool
-- catalog test). They are SECURITY INVOKER and refuse direct calls, but the
-- execute surface must be exactly db.PoolFunctions. Firing a trigger does not
-- check EXECUTE.
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA pool FROM PUBLIC;
