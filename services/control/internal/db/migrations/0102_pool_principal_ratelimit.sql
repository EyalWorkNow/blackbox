-- Workstream D, POOL integration with DATA-04 (review: docs/security/pool-privileged-functions.md).
--
-- R1 (caller-supplied identity). pool.redeem_invitation and pool.subject_tenant_ids
-- no longer take the subject (or its email, email_verified, step-up result) as
-- parameters. They read a PRINCIPAL ASSERTION from the transaction-local setting
-- bb.principal, signed by the API (db.Scoper.BindPrincipal) with the scope key and
-- bound to this backend and transaction, exactly like the tenant scope (0002):
--
--   p1.<subject uuid>.<hex(utf8 email)>.<email_verified 0|1>.<step-up 0|1>.<expiry>.<pid>.<xact_us>.<hmac>
--   hmac = HMAC-SHA256(scope key, 'bb-principal-v1|' || everything before the last '.')
--
-- The domain prefix and the leading "p1." keep principal assertions and scope
-- tokens apart (a scope token starts with a uuid, an assertion with "p1.").
-- Guarantee: SQL execution as bb_app WITHOUT the scope key cannot redeem for, or
-- enumerate the tenants of, any subject. Limit: the API process holds the key, so
-- a compromised API process can still assert any identity (docs: residual R1').
--
-- Invitation revocation (pool.invitation_revocations) and closed rooms are now
-- refused by redemption. Shared rate limiting (pool.rate_buckets, pool.rate_take)
-- replaces the per-process limiter.

CREATE FUNCTION pool.principal(OUT subject uuid, OUT email text, OUT email_verified boolean, OUT strong_auth boolean)
  LANGUAGE plpgsql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  s pg_catalog.text := pg_catalog.current_setting('bb.principal', true);
  p pg_catalog.text[];
  k pg_catalog.bytea;
BEGIN
  IF s IS NULL OR s !~ ('^p1\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[0-9a-f]*\.[01]\.[01]\.'
                        '[0-9]{1,12}\.[1-9][0-9]{0,9}\.[1-9][0-9]{0,19}\.[0-9a-f]{64}$') THEN
    RETURN;
  END IF;
  p := pg_catalog.string_to_array(s, '.');
  IF pg_catalog.length(p[3]) > 640 OR pg_catalog.length(p[3]) % 2 <> 0 THEN
    RETURN;
  END IF;
  IF p[6]::pg_catalog.int8 <= extract(epoch FROM pg_catalog.now())::pg_catalog.int8 THEN
    RETURN; -- expired
  END IF;
  IF p[7] <> pg_catalog.pg_backend_pid()::pg_catalog.text
     OR p[8] <> (extract(epoch FROM pg_catalog.transaction_timestamp()) * 1000000)::pg_catalog.int8::pg_catalog.text THEN
    RETURN; -- signed for another transaction
  END IF;
  SELECT sk.key INTO k FROM bb.scope_key sk WHERE sk.id = 1;
  IF k IS NULL THEN
    RETURN; -- not provisioned: fail closed
  END IF;
  IF public.hmac(pg_catalog.convert_to('bb-principal-v1|' || pg_catalog.array_to_string(p[1:8], '.'), 'UTF8'), k, 'sha256')
     <> pg_catalog.decode(p[9], 'hex') THEN
    RETURN;
  END IF;
  subject := p[2]::pg_catalog.uuid;
  email := pg_catalog.convert_from(pg_catalog.decode(p[3], 'hex'), 'UTF8');
  email_verified := p[4] = '1';
  strong_auth := p[5] = '1';
END $$;
REVOKE ALL ON FUNCTION pool.principal() FROM PUBLIC; -- internal: only the definer functions below call it

DROP FUNCTION pool.subject_tenant_ids(uuid);
-- Tenant ids in which the ASSERTED subject has a membership row. Ids only; the
-- caller must still read the membership under that tenant's scope (status, role).
CREATE FUNCTION pool.subject_tenant_ids() RETURNS SETOF uuid
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT st.tenant_id FROM pool.subject_tenants st
   WHERE st.subject_id = (SELECT pr.subject FROM pool.principal() pr) ORDER BY st.tenant_id LIMIT 64
$$;
REVOKE ALL ON FUNCTION pool.subject_tenant_ids() FROM PUBLIC;

-- Revoked invitations (insert-only; who and when). Not a DATA-04 tracked
-- change: a database restore to before the revocation brings the invitation
-- back until it expires (docs, residual R5).
CREATE TABLE pool.invitation_revocations (
  tenant_id      uuid NOT NULL,
  invitation_id  uuid NOT NULL,
  revoked_by     uuid NOT NULL,
  revoked_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, invitation_id),
  FOREIGN KEY (tenant_id, invitation_id) REFERENCES bb.invitations(tenant_id, id),
  FOREIGN KEY (tenant_id, revoked_by) REFERENCES bb.memberships(tenant_id, id)
);
ALTER TABLE pool.invitation_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE pool.invitation_revocations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_rows ON pool.invitation_revocations AS PERMISSIVE
  USING (tenant_id = (SELECT bb.current_tenant())) WITH CHECK (tenant_id = (SELECT bb.current_tenant()));
CREATE POLICY tenant_guard ON pool.invitation_revocations AS RESTRICTIVE
  USING (tenant_id = (SELECT bb.current_tenant())) WITH CHECK (tenant_id = (SELECT bb.current_tenant()));
CREATE TRIGGER deny_truncate BEFORE TRUNCATE ON pool.invitation_revocations FOR EACH STATEMENT EXECUTE FUNCTION bb.deny_truncate();

DROP FUNCTION pool.redeem_invitation(bytea, uuid, text, boolean, boolean, boolean, text);

-- Single-use, identity-bound, step-up-protected redemption (ROOM-02, E09).
-- Identity (subject, verified email, step-up) comes ONLY from the principal
-- assertion; no assertion = zero rows. Succeeds only if: the authorization state
-- is reconciled (else BB503); the token hash exists; the verified email equals
-- the invited address; the invitation is unredeemed, unexpired and not revoked;
-- the room is not closed; any existing membership of the subject in that tenant
-- is active; step-up passed; and, if the room requires it, the NDA was accepted.
-- Every refusal returns zero rows (no oracle) and, for a known token and an
-- authentic assertion, records a deny event with a reason code in the inviting
-- tenant. 'nda_required' goes only to the rightful, strongly authenticated invitee.
-- On success, atomically: invitation redeemed, guest membership (if none; an
-- existing membership keeps its role, nothing is ever upgraded), room grant
-- {metadata, view}, NDA acceptance, audit events.
--
-- The grant INSERT below is the only direct grant insert in SQL; it moves to the
-- ledgered grant.create path when DATA-04 adds it (see D-pool-rooms.md).
CREATE FUNCTION pool.redeem_invitation(p_token_sha256 bytea, p_nda_accepted boolean, p_correlation text)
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
     WHERE i.id = idx.invitation_id AND i.token_sha256 = p_token_sha256 FOR UPDATE;
    IF NOT FOUND THEN
      EXIT scoped;
    END IF;
    SELECT r.state INTO rstate FROM bb.rooms r WHERE r.id = inv.room_id FOR SHARE;
    SELECT * INTO mem FROM bb.memberships m WHERE m.subject_id = who.subject FOR UPDATE;
    reason := CASE
      WHEN who.email_verified IS NOT TRUE OR who.email IS NULL
           OR pg_catalog.lower(inv.invited_email) <> pg_catalog.lower(who.email) THEN 'IDENTITY_MISMATCH'
      WHEN inv.redeemed_at IS NOT NULL THEN 'INVITATION_USED'
      WHEN EXISTS (SELECT 1 FROM pool.invitation_revocations x WHERE x.invitation_id = inv.id) THEN 'INVITATION_REVOKED'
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
    SELECT rm.nda_required INTO nda FROM pool.room_meta rm WHERE rm.room_id = inv.room_id;
    IF nda IS NOT FALSE AND p_nda_accepted IS NOT TRUE THEN
      r_status := 'nda_required';
      EXIT scoped;
    END IF;

    UPDATE bb.invitations SET redeemed_by = who.subject, redeemed_at = pg_catalog.now() WHERE id = inv.id;
    IF mem.id IS NULL THEN
      INSERT INTO bb.memberships(tenant_id, subject_id, role) VALUES (inv.tenant_id, who.subject, 'guest')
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
REVOKE ALL ON FUNCTION pool.redeem_invitation(bytea, boolean, text) FROM PUBLIC;

-- Shared rate limiting (all API instances use the same database). Token bucket
-- per key: p_burst tokens, one more every p_every_ms. Keys are SHA-256 of
-- "<action>|<tenant>|<subject or address>" (no raw addresses or ids stored).
-- Global like the index tables: no RLS, no runtime privileges; reachable only
-- through pool.rate_take. A full bucket is the same as no row, so rows that
-- are full again are deleted opportunistically.
CREATE TABLE pool.rate_buckets (
  key      bytea PRIMARY KEY CHECK (length(key) = 32),
  tokens   double precision NOT NULL,
  at       timestamptz NOT NULL,
  full_at  timestamptz NOT NULL
);
CREATE INDEX rate_buckets_full ON pool.rate_buckets (full_at);
CREATE TRIGGER deny_truncate BEFORE TRUNCATE ON pool.rate_buckets FOR EACH STATEMENT EXECUTE FUNCTION bb.deny_truncate();

-- Returns 0 when a token was taken (p_consume) or is available (peek), else the
-- milliseconds until the next token. Atomic across sessions: the INSERT ... ON
-- CONFLICT DO UPDATE locks the row and re-evaluates against its latest version.
CREATE FUNCTION pool.rate_take(p_key bytea, p_burst integer, p_every_ms integer, p_consume boolean) RETURNS bigint
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  t  pg_catalog.timestamptz := pg_catalog.clock_timestamp();
  tk pg_catalog.float8;
BEGIN
  IF p_key IS NULL OR pg_catalog.length(p_key) <> 32 OR p_burst IS NULL OR p_burst NOT BETWEEN 1 AND 1000000
     OR p_every_ms IS NULL OR p_every_ms NOT BETWEEN 1 AND 86400000 OR p_consume IS NULL THEN
    RAISE EXCEPTION 'invalid rate limit' USING ERRCODE = '22023';
  END IF;
  IF p_consume THEN
    INSERT INTO pool.rate_buckets AS b (key, tokens, at, full_at)
    VALUES (p_key, p_burst - 1, t, t + p_every_ms * interval '1 millisecond')
    ON CONFLICT (key) DO UPDATE SET
      tokens = least(p_burst::pg_catalog.float8, b.tokens + greatest(0, extract(epoch FROM EXCLUDED.at - b.at)) * 1000 / p_every_ms) - 1,
      at = greatest(b.at, EXCLUDED.at),
      full_at = greatest(b.at, EXCLUDED.at) + (p_burst - (least(p_burst::pg_catalog.float8,
                b.tokens + greatest(0, extract(epoch FROM EXCLUDED.at - b.at)) * 1000 / p_every_ms) - 1)) * p_every_ms * interval '1 millisecond'
    WHERE least(p_burst::pg_catalog.float8, b.tokens + greatest(0, extract(epoch FROM EXCLUDED.at - b.at)) * 1000 / p_every_ms) >= 1
    RETURNING b.tokens INTO tk;
    IF FOUND THEN
      IF pg_catalog.random() < 0.01 THEN
        DELETE FROM pool.rate_buckets b WHERE b.key IN
          (SELECT x.key FROM pool.rate_buckets x WHERE x.full_at < t LIMIT 100 FOR UPDATE SKIP LOCKED);
      END IF;
      RETURN 0;
    END IF;
  END IF;
  SELECT least(p_burst::pg_catalog.float8, b.tokens + greatest(0, extract(epoch FROM t - b.at)) * 1000 / p_every_ms)
    INTO tk FROM pool.rate_buckets b WHERE b.key = p_key;
  IF NOT FOUND OR tk >= 1 THEN
    RETURN 0;
  END IF;
  RETURN greatest(1, pg_catalog.ceil((1 - tk) * p_every_ms))::pg_catalog.int8;
END $$;
REVOKE ALL ON FUNCTION pool.rate_take(bytea, integer, integer, boolean) FROM PUBLIC;
