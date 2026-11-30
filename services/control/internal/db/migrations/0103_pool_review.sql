-- POOL review fixes (independent review of PR #8).
--  * Every lookup inside pool.redeem_invitation names the invitation's tenant
--    explicitly (tenant_id = inv.tenant_id). RLS under the self-signed scope
--    already confined them; the predicates make that independent of RLS.
--  * The invited address is compared EXACTLY with the asserted email. Both are
--    the canonical form computed in Go (pool.canonicalEmail: trimmed, ASCII
--    A-Z lowered only), not PostgreSQL lower(), which depends on the database
--    locale and lowers non-ASCII letters too.
-- Comments of 0102 on the function body still apply.

CREATE OR REPLACE FUNCTION pool.redeem_invitation(p_token_sha256 bytea, p_nda_accepted boolean, p_correlation text)
  RETURNS TABLE (r_status text, r_tenant uuid, r_room uuid, r_membership uuid, r_invitation uuid)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  prev    pg_catalog.text := COALESCE(pg_catalog.current_setting('bb.scope', true), '');
  who     record;
  idx     pool.invitation_tokens%ROWTYPE;
  inv     bb.invitations%ROWTYPE;
  k       pg_catalog.bytea;
  msg     pg_catalog.text;
  mem     bb.memberships%ROWTYPE;
  nda     pg_catalog.bool;
  rstate  pg_catalog.text;
  reason  pg_catalog.text;
BEGIN
  IF p_token_sha256 IS NULL OR pg_catalog.length(p_token_sha256) <> 32
     OR p_correlation IS NULL OR p_correlation !~ '^[0-9a-f]{32}$' THEN
    RETURN;
  END IF;
  SELECT * INTO who FROM pool.principal();
  IF who.subject IS NULL THEN
    RETURN; -- no authentic, transaction-bound principal assertion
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
     WHERE i.tenant_id = idx.tenant_id AND i.id = idx.invitation_id AND i.token_sha256 = p_token_sha256 FOR UPDATE;
    IF NOT FOUND THEN
      EXIT scoped;
    END IF;
    SELECT r.state INTO rstate FROM bb.rooms r WHERE r.tenant_id = inv.tenant_id AND r.id = inv.room_id FOR SHARE;
    SELECT * INTO mem FROM bb.memberships m WHERE m.tenant_id = inv.tenant_id AND m.subject_id = who.subject FOR UPDATE;
    reason := CASE
      WHEN who.email_verified IS NOT TRUE OR who.email IS NULL OR inv.invited_email <> who.email THEN 'IDENTITY_MISMATCH'
      WHEN inv.redeemed_at IS NOT NULL THEN 'INVITATION_USED'
      WHEN EXISTS (SELECT 1 FROM pool.invitation_revocations x WHERE x.tenant_id = inv.tenant_id AND x.invitation_id = inv.id) THEN 'INVITATION_REVOKED'
      WHEN inv.expires_at <= pg_catalog.now() THEN 'INVITATION_EXPIRED'
      WHEN rstate IS DISTINCT FROM 'draft' AND rstate IS DISTINCT FROM 'published' THEN 'ROOM_CLOSED'
      WHEN mem.id IS NOT NULL AND mem.status <> 'active' THEN 'MEMBERSHIP_INACTIVE'
      WHEN who.strong_auth IS NOT TRUE THEN 'STEP_UP_REQUIRED'
    END;
    IF reason IS NOT NULL THEN
      INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
      SELECT inv.tenant_id, 'audit.event', e, 'deny:' || (e ->> 'event_id')
        FROM pool.audit_deny(inv.tenant_id, CASE WHEN mem.role IS NULL OR mem.role = 'guest' THEN 'guest' ELSE 'user' END,
                             coalesce(mem.id, who.subject), 'invitation.redeem', 'invitation', inv.id, reason, p_correlation) e;
      EXIT scoped;
    END IF;
    SELECT rm.nda_required INTO nda FROM pool.room_meta rm WHERE rm.tenant_id = inv.tenant_id AND rm.room_id = inv.room_id;
    IF nda IS NOT FALSE AND p_nda_accepted IS NOT TRUE THEN
      r_status := 'nda_required';
      EXIT scoped;
    END IF;

    UPDATE bb.invitations SET redeemed_by = who.subject, redeemed_at = pg_catalog.now() WHERE tenant_id = inv.tenant_id AND id = inv.id;
    IF mem.id IS NULL THEN
      INSERT INTO bb.memberships(tenant_id, subject_id, role) VALUES (inv.tenant_id, who.subject, 'guest')
      RETURNING * INTO mem;
      INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
      VALUES (inv.tenant_id, 'audit.event',
              pool.audit_event(inv.tenant_id, 'guest', mem.id, 'membership.create', 'membership', mem.id, p_correlation),
              'membership.create:' || mem.id::pg_catalog.text);
    END IF;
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
REVOKE ALL ON FUNCTION pool.redeem_invitation(bytea, boolean, text) FROM PUBLIC;
